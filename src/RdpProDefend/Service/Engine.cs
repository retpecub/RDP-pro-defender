using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.IO;
using System.Linq;
using System.Net;
using System.Text;
using System.Threading;
using Microsoft.Win32;
using RdpProDefend.Common;

namespace RdpProDefend.Service
{
    /// <summary>
    /// Ядро службы: принимает события входа, считает попытки, решает кого банить, синхронизирует файрвол.
    /// Вся логика выполняется под одной блокировкой _sync; работа с COM файрвола — отдельно, под _fwLock.
    /// </summary>
    public partial class Engine : IDisposable
    {
        private struct Attempt
        {
            public DateTime Time;
            public char Mode;     // t = ловушка, s = строгий, k = реальная учётка, u = логин неизвестен (событие 140)
            public string User;
        }

        private class Pending
        {
            public RawEvent Event;
            public IPAddress Ip;
            public DateTime ArrivedUtc;
        }

        private readonly object _sync = new object();
        private readonly object _fwLock = new object();

        private Settings _settings;
        private ListsData _lists;
        private StateData _state;

        private readonly FirewallManager _fw = new FirewallManager();
        private EventMonitor _monitor;
        private readonly BlockingCollection<RawEvent> _queue = new BlockingCollection<RawEvent>(100000);
        private Thread _worker;
        private Timer _tick, _fwTimer;
        private volatile bool _fwDirty = true, _portsDirty = true, _fwForce = true;
        private DateTime _resumedUtc = DateTime.MinValue;

        /// <summary>Защита приостановлена прямо сейчас.</summary>
        private bool IsPaused => _settings.Paused;
        private bool _stateDirty;
        private DateTime _startedUtc;
        private int _tickCount;

        private readonly LinkedList<LogEvent> _events = new LinkedList<LogEvent>();
        private long _eventId;
        private readonly List<AlertItem> _alerts = new List<AlertItem>();
        private long _alertId;
        private readonly Dictionary<string, DateTime> _throttle = new Dictionary<string, DateTime>();

        private HashSet<string> _localUsers = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        private HashSet<string> _traps, _extraKnown;
        private List<(Cidr Cidr, ListEntry Entry)> _white, _black, _trusted;
        private Dictionary<string, Cidr> _banCidrs = new Dictionary<string, Cidr>();

        private readonly Dictionary<string, List<Attempt>> _attempts = new Dictionary<string, List<Attempt>>();
        private readonly Dictionary<string, Dictionary<string, DateTime>> _subnetSeen = new Dictionary<string, Dictionary<string, DateTime>>();
        private readonly Dictionary<string, DateTime> _recent4625 = new Dictionary<string, DateTime>();
        private readonly List<Pending> _pending140 = new List<Pending>();
        private readonly Dictionary<string, List<DateTime>> _trustedFails = new Dictionary<string, List<DateTime>>();

        private StreamWriter _logWriter;
        private string _logDate;
        private string _firewallWarning;

        public Action PipeAclChanged;

        // ===================== Запуск / остановка =====================

        public void Start()
        {
            _startedUtc = DateTime.UtcNow;
            Store.EnsureDataDir();
            Store.Log("Запуск службы, версия " + AppInfo.Version);

            _settings = Store.Load<Settings>(Store.SettingsPath);
            _lists = Store.Load<ListsData>(Store.ListsPath);
            _state = Store.Load<StateData>(Store.StatePath);
            AutoBackup();
            _telegram.Check();
            ApplyInstallerSid();
            Store.Save(Store.SettingsPath, _settings);
            RebuildCaches();
            ReconcileStoredLists();
            if (_stateDirty) SaveAll();
            RefreshLocalUsers();
            EnlargeRdpCoreTsLog();

            AddEvent("info", "", "", $"Служба запущена (v{AppInfo.Version}). Активных банов: {_state.Bans.Count}, чёрный список: {_lists.Black.Count}");

            _worker = new Thread(WorkerLoop) { IsBackground = true, Name = "events" };
            _worker.Start();

            // Разбор истории: сразу баним тех, кто атакует прямо сейчас
            _monitor = new EventMonitor(ev =>
            {
                try { if (!_queue.TryAdd(ev)) Interlocked.Increment(ref _dropped); }
                catch (InvalidOperationException) { /* stopping */ }
            }, Store.Log);
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try
                {
                    var history = _monitor.ReadHistory(_settings.StartupScanMinutes, _settings.ExemptAfterSuccessHours);
                    int n = 0;
                    foreach (var ev in history) { _queue.Add(ev); n++; }
                    lock (_sync) AddEvent("info", "", "", $"Прочитано событий из истории: {n} (неудачные входы за {_settings.StartupScanMinutes} мин)");
                }
                catch (Exception ex) { Store.Log("История: " + ex.Message); }
                finally
                {
                    _monitor.Start();
                    lock (_sync)
                    {
                        if (!_monitor.SecurityOk) Alert("Нет доступа к журналу Security", "Служба не может читать события входа. Проверьте, что она запущена от LocalSystem.", true);
                        if (!_monitor.RdpCoreTsOk) AddEvent("info", "", "", "Журнал RdpCoreTS недоступен — работаем только по Security 4625");
                    }
                }
            });

            _tick = new Timer(_ => SafeTick(), null, 1000, 1000);
            _fwTimer = new Timer(_ => SyncFirewall(), null, 1500, 2000);
        }

        public void Stop()
        {
            try { _tick?.Dispose(); _fwTimer?.Dispose(); } catch { }
            try { _monitor?.Dispose(); } catch { }
            _queue.CompleteAdding();
            lock (_sync)
            {
                SaveAll();
                AddEvent("info", "", "", "Служба остановлена");
                try { _logWriter?.Flush(); _logWriter?.Dispose(); _logWriter = null; } catch { }
            }
            Store.Log("Остановка службы");
        }

        public void Dispose() => Stop();

        private void WorkerLoop()
        {
            foreach (var ev in _queue.GetConsumingEnumerable())
            {
                try { lock (_sync) Process(ev); }
                catch (Exception ex) { Store.Log("Обработка события: " + ex); }
            }
        }

        private void SaveAll()
        {
            if (_testMode) return;
            try
            {
                Store.Save(Store.SettingsPath, _settings);
                Store.Save(Store.ListsPath, _lists);
                Store.Save(Store.StatePath, _state);
                _saveFailed = false;
                _stateDirty = false;
            }
            catch (Exception ex)
            {
                _stateDirty = true;
                _saveFailed = true;
                Store.Log("Сохранение: " + ex.Message);
                if (Throttle("save-error", TimeSpan.FromMinutes(5)))
                    Alert("Настройки не сохранены", "Повторим запись автоматически. " + ex.Message, true);
            }
        }

        // ===================== Кэши =====================

        private static List<(Cidr Cidr, ListEntry Entry)> ParseList(List<ListEntry> list) =>
            list.Select(e => { Cidr.TryParse(e.Value, out var c); return (Cidr: c, Entry: e); }).Where(x => x.Cidr != null).ToList();

        private void RebuildCaches()
        {
            _traps = Split(_settings.TrapUsernames);
            _extraKnown = Split(_settings.ExtraKnownUsers);
            _white = ParseList(_lists.White);
            _black = ParseList(_lists.Black);
            _trusted = ParseList(_lists.Trusted);
            RebuildBanCidrs();
        }

        private void RebuildBanCidrs()
        {
            _banCidrs = new Dictionary<string, Cidr>(StringComparer.OrdinalIgnoreCase);
            foreach (var b in _state.Bans)
                if (Cidr.TryParse(b.Target, out var c)) _banCidrs[b.Target] = c;
        }

        private static HashSet<string> Split(string s) =>
            new HashSet<string>((s ?? "").Split(new[] { ',', ';', '\n', '\r' }, StringSplitOptions.RemoveEmptyEntries)
                .Select(x => x.Trim().ToLowerInvariant()).Where(x => x.Length > 0), StringComparer.OrdinalIgnoreCase);

        private void RefreshLocalUsers()
        {
            try
            {
                var names = Native.LocalUserNames();
                if (names.Count > 0) _localUsers = new HashSet<string>(names.Select(n => n.ToLowerInvariant()), StringComparer.OrdinalIgnoreCase);
            }
            catch (Exception ex) { Store.Log("Список учёток: " + ex.Message); }
        }

        private void EnlargeRdpCoreTsLog()
        {
            if (_settings.RdpCoreTsLogSizeMb <= 0) return;
            try
            {
                using (var cfg = new EventLogConfiguration(EventMonitor.RdpCoreTsLog))
                {
                    long want = (long)_settings.RdpCoreTsLogSizeMb * 1024 * 1024;
                    if (cfg.MaximumSizeInBytes < want)
                    {
                        cfg.MaximumSizeInBytes = want;
                        cfg.SaveChanges();
                        Store.Log($"Журнал RdpCoreTS увеличен до {_settings.RdpCoreTsLogSizeMb} МБ");
                    }
                }
            }
            catch (Exception ex) { Store.Log("Размер журнала RdpCoreTS: " + ex.Message); }
        }

        /// <summary>
        /// MSI записывает SID установившего пользователя в HKLM\SOFTWARE\RdpProDefend\InstallerSid —
        /// даём ему доступ к трею (один раз на SID, чтобы отозванный доступ не возвращался).
        /// </summary>
        private void ApplyInstallerSid()
        {
            try
            {
                if (_settings.AppliedInstallerSids == null) _settings.AppliedInstallerSids = new List<string>();
                using (var k = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\RdpProDefend"))
                {
                    string sid = k?.GetValue("InstallerSid") as string;
                    if (string.IsNullOrWhiteSpace(sid) || !sid.StartsWith("S-1-")) return;
                    if (_settings.AppliedInstallerSids.Contains(sid)) return;
                    _settings.AppliedInstallerSids.Add(sid);
                    if (!_settings.AdminSids.Contains(sid)) _settings.AdminSids.Add(sid);
                    Store.Log("Доступ к панели выдан установившему пользователю: " + SidName(sid));
                }
            }
            catch (Exception ex) { Store.Log("InstallerSid: " + ex.Message); }
        }

        public static int ReadRdpPort()
        {
            try
            {
                using (var k = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp"))
                    return Convert.ToInt32(k?.GetValue("PortNumber") ?? 3389);
            }
            catch { return 3389; }
        }

        // ===================== Обработка событий =====================

        private static readonly TimeSpan Correlation = TimeSpan.FromSeconds(3);

        private void Process(RawEvent ev)
        {
            IPAddress ip;
            bool hasIp = IpUtil.TryParseEventIp(ev.IpText, out ip);
            if (ev.Kind != RawKind.Success4624 && _state.CountFailuresFromUtc.HasValue &&
                ev.TimeUtc < _state.CountFailuresFromUtc.Value) return;
            switch (ev.Kind)
            {
                case RawKind.Success4624:
                    if (!hasIp) return;
                    OnSuccess(ip, ev);
                    break;

                case RawKind.Fail4625:
                    if (hasIp)
                    {
                        string key = ip.ToString();
                        _recent4625[key] = ev.TimeUtc;
                        _pending140.RemoveAll(p => p.Ip.Equals(ip) && Near(p.Event.TimeUtc, ev.TimeUtc));
                        OnFail(ip, ev, null);
                    }
                    else
                    {
                        if (ev.FromHistory) return;
                        // Timing alone cannot bind an account to an RDP transport.
                        AddEvent("noip", "", ev.User,
                            $"{SubStatusText(ev.SubStatus)}; тип входа {ev.LogonType}; ПК {Dash(ev.Workstation)} — IP не определён, в бан не идёт");
                    }
                    break;

                case RawKind.Fail140:
                    if (!hasIp) return;
                    {
                        string key = ip.ToString();
                        if (_recent4625.TryGetValue(key, out var t) && Near(t, ev.TimeUtc)) return; // уже учтено по 4625
                        _pending140.Add(new Pending { Event = ev, Ip = ip, ArrivedUtc = DateTime.UtcNow });
                    }
                    break;
            }
        }

        private static bool Near(DateTime a, DateTime b) => (a - b).Duration() <= Correlation;

        private void FlushPending(DateTime? cutoffOverride = null)
        {
            var cutoff = cutoffOverride ?? DateTime.UtcNow - TimeSpan.FromSeconds(4);
            foreach (var p in _pending140.Where(p => p.ArrivedUtc < cutoff).ToList())
            {
                _pending140.Remove(p);
                OnFail(p.Ip, p.Event, "только событие 140, логин неизвестен");
            }
        }

        // Separate observation/pause activity from actionable failures, including replay.
        private void ResetFailureWindow()
        {
            _state.CountFailuresFromUtc = DateTime.UtcNow;
            _attempts.Clear();
            _subnetSeen.Clear();
            _pending140.Clear();
            _recent4625.Clear();
            _stateDirty = true;
        }

        private void OnSuccess(IPAddress ip, RawEvent ev)
        {
            string key = ip.ToString();
            if (_state.RecentSuccess.TryGetValue(key, out var latest) && latest > ev.TimeUtc) return;
            _state.RecentSuccess[key] = ev.TimeUtc;
            _attempts.Remove(key);
            _pending140.RemoveAll(p => p.Ip.Equals(ip) && p.Event.TimeUtc <= ev.TimeUtc);
            _stateDirty = true;
            if (ev.FromHistory) return;
            AddEvent("success", key, ev.User, $"Успешный вход по RDP; ПК {Dash(ev.Workstation)}");
            if (_settings.NotifyExternalLogin && !IpUtil.IsPrivate(ip) && FindIn(_trusted, ip) == null && FindIn(_white, ip) == null)
                Alert("Успешный вход извне", $"{ev.User} вошёл с {key}", false);
        }

        private static string Dash(string s) => string.IsNullOrWhiteSpace(s) || s == "-" ? "—" : s;

        private static string NormalizeUser(string user)
        {
            if (string.IsNullOrWhiteSpace(user)) return null;
            string u = user.Trim();
            if (u == "-") return null;
            int slash = u.LastIndexOf('\\');
            if (slash >= 0) u = u.Substring(slash + 1);
            return u.Length == 0 ? null : u.ToLowerInvariant();
        }

        private static readonly HashSet<uint> ExistingAccountCodes = new HashSet<uint>
        {
            0xC000006A, 0xC0000234, 0xC0000072, 0xC000006F, 0xC0000070, 0xC0000071,
            0xC0000193, 0xC0000224, 0xC000015B, 0xC0000133
        };

        private char Classify(string user, uint sub)
        {
            if (user == null) return 'u';
            if (_traps.Contains(user)) return 't';
            if (sub == 0xC0000064) return 's';                      // Windows: такого пользователя нет
            if (_localUsers.Contains(user) || _extraKnown.Contains(user)) return 'k';
            if (ExistingAccountCodes.Contains(sub)) return 'k';    // неверный пароль к существующей учётке
            return 's';
        }

        private static string ModeText(char m) =>
            m == 't' ? "ловушка" : m == 's' ? "строгий (нет такого логина)" : m == 'k' ? "мягкий (реальная учётка)" : "логин неизвестен";

        public static string SubStatusText(uint code)
        {
            switch (code)
            {
                case 0: return "неудачный вход";
                case 0xC0000064: return "нет такого пользователя";
                case 0xC000006A: return "неверный пароль";
                case 0xC000006D: return "неверное имя или пароль";
                case 0xC0000234: return "учётка заблокирована";
                case 0xC0000072: return "учётка отключена";
                case 0xC000006F: return "вход вне разрешённого времени";
                case 0xC0000070: return "вход с запрещённой станции";
                case 0xC0000071: return "пароль истёк";
                case 0xC0000193: return "срок учётки истёк";
                case 0xC0000224: return "требуется смена пароля";
                case 0xC000015B: return "нет права на этот тип входа";
                case 0xC0000133: return "рассинхрон времени";
                default: return "код 0x" + code.ToString("X8");
            }
        }

        private void OnFail(IPAddress ip, RawEvent ev, string note)
        {
            string key = ip.ToString();
            string user = NormalizeUser(ev.Kind == RawKind.Fail140 ? null : ev.User);
            string shownUser = ev.Kind == RawKind.Fail140 ? "" : (ev.User ?? "");
            var time = ev.TimeUtc;
            string details = ev.Kind == RawKind.Fail140
                ? "неудачный вход (событие 140)"
                : $"{SubStatusText(ev.SubStatus)}; тип входа {ev.LogonType}; ПК {Dash(ev.Workstation)}";
            if (note != null) details += "; " + note;

            // 1. Защищённые адреса — никогда не баним
            if (IsProtected(ip, out string why, out var trustedEntry))
            {
                if (!ev.FromHistory) AddEvent("ignored", key, shownUser, details + " — не баним: " + why);
                if (trustedEntry != null && !ev.FromHistory) TrackTrustedFail(key, trustedEntry, shownUser);
                return;
            }

            // 2. Уже забанен — значит правило файрвола не сработало
            var covering = CoveringBan(ip);
            if (covering != null)
            {
                covering.Attempts++;
                covering.LastAttemptUtc = time;
                if (user != null && covering.Users.Count < 15 && !covering.Users.Contains(shownUser)) covering.Users.Add(shownUser);
                _stateDirty = true;
                if (!ev.FromHistory)
                {
                    AddEvent("fail", key, shownUser, details + " — уже забанен (" + covering.Target + ")" + (IsPaused ? ", защита приостановлена" : ""));
                    var since = covering.CreatedUtc > _resumedUtc ? covering.CreatedUtc : _resumedUtc;
                    if (!IsPaused && (DateTime.UtcNow - since).TotalSeconds > 120 && Throttle("leak:" + covering.Target, TimeSpan.FromMinutes(15)))
                        Alert("Бан не сработал",
                            $"С {key} продолжаются попытки входа, хотя он забанен ({covering.Target}) с {covering.CreatedUtc.ToLocalTime():HH:mm}. Проверьте, включён ли брандмауэр на активном профиле.", true);
                }
                return;
            }
            var black = FindIn(_black, ip);
            if (black != null)
            {
                if (!ev.FromHistory)
                {
                    AddEvent("fail", key, shownUser, details + " — в чёрном списке (" + black.Value + ")");
                    if (!IsPaused && (DateTime.UtcNow - _resumedUtc).TotalSeconds > 120 && Throttle("leak:" + black.Value, TimeSpan.FromMinutes(15)))
                        Alert("Чёрный список не сработал", $"С {key} идут попытки входа, хотя адрес в чёрном списке ({black.Value}).", true);
                }
                return;
            }

            // Повторный разбор истории при перезапуске не должен повышать уровень
            // той же уже учтённой серии; учитываем только события после последнего бана.
            if (ev.FromHistory && _state.History.TryGetValue(key, out var previous) && time <= previous.LastBanUtc)
                return;

            // 3. Учёт попытки
            char mode = Classify(user, ev.SubStatus);
            if (!_attempts.TryGetValue(key, out var list)) _attempts[key] = list = new List<Attempt>();
            list.Add(new Attempt { Time = time, Mode = mode, User = shownUser });

            string subnet = null;
            if (_settings.SubnetBanEnabled)
            {
                subnet = IpUtil.SubnetOf(ip, _settings.SubnetPrefixV4);
                if (!_subnetSeen.TryGetValue(subnet, out var seen)) _subnetSeen[subnet] = seen = new Dictionary<string, DateTime>();
                seen[key] = time;
            }

            AddEvent("fail", key, shownUser, details + " — " + ModeText(mode), ev.FromHistory);

            // При выключенном автобане решения всё равно считаются — Ban() запишет «был бы бан» (режим наблюдения)

            // 4. Решение о бане
            var users = list.Select(a => a.User).Where(u => !string.IsNullOrEmpty(u)).Distinct().Take(15).ToList();
            if (mode == 't')
            {
                Ban(key, false, "trap", $"логин-ловушка «{shownUser}»", users, list.Count, ev.FromHistory);
            }
            else
            {
                var strictCut = time.AddMinutes(-_settings.StrictWindowMinutes);
                var softCut = time.AddMinutes(-_settings.SoftWindowMinutes);
                int strict = list.Count(a => a.Time >= strictCut && (a.Mode == 't' || a.Mode == 's' || (a.Mode == 'u' && !_settings.UnknownUserIsSoft)));
                int soft = list.Count(a => a.Time >= softCut);
                if (strict >= Math.Max(1, _settings.StrictMaxAttempts))
                    Ban(key, false, "strict", $"{strict} попыт. под несуществующими логинами за {_settings.StrictWindowMinutes} мин", users, list.Count, ev.FromHistory);
                else if (soft >= Math.Max(1, _settings.SoftMaxAttempts))
                    Ban(key, false, "soft", $"{soft} неудачных попыток за {_settings.SoftWindowMinutes} мин", users, list.Count, ev.FromHistory);
            }

            if (subnet != null) CheckSubnet(subnet, time, ev.FromHistory);
        }

        private void CheckSubnet(string subnet, DateTime time, bool history)
        {
            if (_banCidrs.ContainsKey(subnet)) return;
            if (history && _state.History.TryGetValue(subnet, out var prior) && time <= prior.LastBanUtc) return;
            if (Cidr.TryParse(subnet, out var range) && _black.Any(x => x.Cidr.Family == range.Family && x.Cidr.Prefix <= range.Prefix && x.Cidr.Contains(range.Network))) return;
            if (!_subnetSeen.TryGetValue(subnet, out var seen)) return;
            var cut = time.AddMinutes(-_settings.SubnetWindowMinutes);
            int distinct = seen.Count(kv => kv.Value >= cut);
            if (distinct < Math.Max(2, _settings.SubnetDistinctIps)) return;
            if (!Cidr.TryParse(subnet, out var c)) return;
            if (OverlapsProtected(c, out string why))
            {
                if (Throttle("subnet-protected:" + subnet, TimeSpan.FromHours(1)))
                    AddEvent("info", subnet, "", $"Атака с {distinct} адресов подсети, но подсеть целиком не баним: {why}");
                return;
            }
            Ban(subnet, true, "subnet", $"{distinct} разных IP из подсети за {_settings.SubnetWindowMinutes} мин", new List<string>(), distinct, history);
        }

        // ===================== Баны =====================

        private BanEntry Ban(string target, bool isSubnet, string mode, string reason, List<string> users, int attempts, bool history, TimeSpan? manualDuration = null, bool useManual = false)
        {
            if (_banCidrs.ContainsKey(target)) return null;
            var now = DateTime.UtcNow;
            bool observeOnly = (!_settings.ProtectionEnabled || IsPaused) && !useManual;

            if (!_state.History.TryGetValue(target, out var h)) h = new BanHistory();
            bool soft = mode == "soft";
            DateTime? last = soft ? h.LastSoftUtc : h.LastStrictUtc;
            int level = 1;
            if (!useManual && last.HasValue && (now - last.Value).TotalDays <= _settings.EscalationResetDays)
                level += soft ? h.SoftCount : h.StrictCount;

            TimeSpan? duration;
            if (useManual) duration = manualDuration;
            else if (mode == "soft") duration = Durations.ForLevel(_settings.SoftBanDurations, level, 15);
            else if (mode == "subnet") duration = Durations.ForLevel(_settings.SubnetBanDurations, level, 1440);
            else duration = Durations.ForLevel(_settings.StrictBanDurations, level, 1440);

            if (observeOnly)
            {
                // Режим наблюдения: ничего не блокируем, только пишем решение (не чаще раза в 30 мин на адрес)
                if (Throttle("wouldban:" + target, TimeSpan.FromMinutes(30)))
                {
                    string w = users != null && users.Count > 0 ? string.Join(", ", users.Take(5)) : "";
                    AddEvent("wouldban", target, w, $"{reason}; при включённой защите — бан №{level} на {Durations.Human(duration)}" + (IsPaused ? " (защита приостановлена)" : ""), history);
                }
                return null;
            }

            var ban = new BanEntry
            {
                Target = target,
                IsSubnet = isSubnet,
                Mode = mode,
                Reason = reason,
                Users = users ?? new List<string>(),
                Attempts = attempts,
                CreatedUtc = now,
                LastAttemptUtc = now,
                ExpiresUtc = duration.HasValue ? now + duration.Value : (DateTime?)null,
                Level = level
            };
            h.LastBanUtc = now;
            h.Count = level;
            if (!useManual)
            {
                if (soft) { h.SoftCount = level; h.LastSoftUtc = now; }
                else { h.StrictCount = level; h.LastStrictUtc = now; }
            }
            _state.History[target] = h;
            // 0 в настройках эскалации = бессрочная запись именно в чёрном списке.
            // Один адрес не должен одновременно числиться временным и постоянным баном.
            if (duration.HasValue)
            {
                _state.Bans.Add(ban);
                if (Cidr.TryParse(target, out var c)) _banCidrs[target] = c;
            }
            else
            {
                PromoteToBlacklist(ban, $"Автоматическое/ручное бессрочное блокирование (уровень {level}): {reason}");
                // Сохраняем списки до состояния, чтобы блокировка пережила перезапуск.
                SaveAll();
            }
            if (!isSubnet) _attempts.Remove(target);
            _stateDirty = true;
            _fwDirty = true;

            string who = users != null && users.Count > 0 ? string.Join(", ", users.Take(5)) : "";
            AddEvent("ban", target, who, $"{reason}; бан №{level} — {Durations.Human(duration)}" +
                (duration.HasValue ? "" : " (в чёрном списке)"));

            if (!history && mode == "soft" && _settings.NotifyKnownUserBan)
                Alert("Перебор пароля к реальной учётке", $"{who} с {target}: {reason}. Бан {Durations.Human(duration)}.", false);
            return ban;
        }

        // Все вызовы под _sync (при запуске — до запуска потоков).
        private void PromoteToBlacklist(BanEntry ban, string comment)
        {
            if (!Cidr.TryParse(ban.Target, out var c)) return;
            string target = c.ToString();
            if (!_lists.Black.Any(e => Cidr.TryParse(e.Value, out var x) && x.ToString() == target))
                _lists.Black.Add(new ListEntry { Value = target, Comment = comment, AddedUtc = DateTime.UtcNow });
            RemoveExactTemporaryBan(target);
            RebuildCaches();
            _stateDirty = true;
            _fwDirty = true;
        }

        private void RemoveExactTemporaryBan(string target)
        {
            _state.Bans.RemoveAll(b => Cidr.TryParse(b.Target, out var x) && x.ToString() == target);
            _banCidrs.Remove(target);
            _attempts.Remove(target);
            _subnetSeen.Remove(target);
        }

        // Белый список и доверенные адреса всегда важнее существующих блокировок.
        // Если правило охватывает защищённый адрес, снимаем всё пересекающееся правило
        // и журналируем это; частично перекрытые подсети необходимо настроить заново.
        private void ReconcileStoredLists()
        {
            bool changed = false;
            foreach (var b in _state.Bans.ToList())
            {
                if (!Cidr.TryParse(b.Target, out var c)) continue;
                if (OverlapsConfiguredProtected(c, out var why))
                {
                    if (Unban(b.Target, "снят: " + why)) changed = true;
                    continue;
                }
                if (!b.ExpiresUtc.HasValue)
                {
                    PromoteToBlacklist(b, "Перенесён бессрочный бан: " + (b.Reason ?? ""));
                    AddEvent("info", c.ToString(), "", "Бессрочный бан перенесён в чёрный список");
                    changed = true;
                }
            }
            foreach (var entry in _lists.Black.ToList())
            {
                if (!Cidr.TryParse(entry.Value, out var c) || !OverlapsConfiguredProtected(c, out var why)) continue;
                _lists.Black.Remove(entry);
                AddEvent("unban", c.ToString(), "", "Удалён из чёрного списка: " + why);
                changed = true;
            }
            if (changed) { RebuildCaches(); _stateDirty = true; _fwDirty = true; }
        }

        private void Pause(int minutes)
        {
            _settings.Paused = true;
            _settings.PausedUntilUtc = minutes > 0 ? DateTime.UtcNow.AddMinutes(minutes) : (DateTime?)null;
            _fwDirty = true;
            AddEvent("alert", "", "", minutes > 0
                ? $"Защита приостановлена на {Durations.Human(TimeSpan.FromMinutes(minutes))} (до {_settings.PausedUntilUtc.Value.ToLocalTime():HH:mm}): баны и чёрный список сняты из брандмауэра"
                : "Защита приостановлена до ручного возобновления: баны и чёрный список сняты из брандмауэра");
            SaveAll();
        }

        private void Resume(string why)
        {
            if (!_settings.Paused) return;
            ResetFailureWindow();
            _settings.Paused = false;
            _settings.PausedUntilUtc = null;
            _resumedUtc = DateTime.UtcNow;
            _fwDirty = true;
            AddEvent("info", "", "", "Защита возобновлена (" + why + "): баны и чёрный список снова в брандмауэре");
            SaveAll();
        }

        private bool Unban(string target, string by)
        {
            var ban = _state.Bans.FirstOrDefault(b => string.Equals(b.Target, target, StringComparison.OrdinalIgnoreCase));
            if (ban == null) return false;
            _state.Bans.Remove(ban);
            _banCidrs.Remove(ban.Target);
            _attempts.Remove(ban.Target);
            if (ban.IsSubnet) _subnetSeen.Remove(ban.Target);
            _stateDirty = true;
            _fwDirty = true;
            AddEvent("unban", ban.Target, "", by);
            return true;
        }

        private BanEntry CoveringBan(IPAddress ip)
        {
            string key = ip.ToString();
            if (_banCidrs.ContainsKey(key)) return _state.Bans.FirstOrDefault(b => b.Target == key);
            foreach (var kv in _banCidrs)
                if (!kv.Value.IsSingle && kv.Value.Contains(ip))
                    return _state.Bans.FirstOrDefault(b => b.Target == kv.Key);
            return null;
        }

        private static ListEntry FindIn(List<(Cidr Cidr, ListEntry Entry)> list, IPAddress ip)
        {
            foreach (var x in list) if (x.Cidr.Contains(ip)) return x.Entry;
            return null;
        }

        private bool IsProtected(IPAddress ip, out string why, out ListEntry trusted)
        {
            trusted = FindIn(_trusted, ip);
            if (trusted != null) { why = "доверенный" + (string.IsNullOrEmpty(trusted.Comment) ? "" : " (" + trusted.Comment + ")"); return true; }
            var w = FindIn(_white, ip);
            if (w != null) { why = "белый список" + (string.IsNullOrEmpty(w.Comment) ? "" : " (" + w.Comment + ")"); return true; }
            if (_settings.NeverBanPrivate && IpUtil.IsPrivate(ip)) { why = "локальная сеть"; return true; }
            if (_settings.ExemptAfterSuccessHours > 0 && _state.RecentSuccess.TryGetValue(ip.ToString(), out var t) &&
                (DateTime.UtcNow - t).TotalHours <= _settings.ExemptAfterSuccessHours)
            { why = $"был успешный вход {t.ToLocalTime():dd.MM HH:mm}"; return true; }
            why = null;
            return false;
        }

        /// <summary>Пересекается ли подсеть/адрес с тем, что банить нельзя.</summary>
        private bool OverlapsConfiguredProtected(Cidr c, out string why)
        {
            foreach (var t in _trusted) if (t.Cidr.Overlaps(c)) { why = "внутри доверенный адрес " + t.Entry.Value; return true; }
            foreach (var w in _white) if (w.Cidr.Overlaps(c)) { why = "пересекается с белым списком " + w.Entry.Value; return true; }
            if (_settings.NeverBanPrivate)
                foreach (var p in IpUtil.PrivateCidrs) if (p.Overlaps(c)) { why = "это локальная сеть"; return true; }
            why = null;
            return false;
        }

        private bool OverlapsProtected(Cidr c, out string why)
        {
            if (OverlapsConfiguredProtected(c, out why)) return true;
            if (_settings.ExemptAfterSuccessHours > 0)
                foreach (var kv in _state.RecentSuccess)
                    if ((DateTime.UtcNow - kv.Value).TotalHours <= _settings.ExemptAfterSuccessHours &&
                        IPAddress.TryParse(kv.Key, out var ip) && c.Contains(ip))
                    { why = "внутри адрес с успешным входом " + kv.Key; return true; }
            why = null;
            return false;
        }

        private void TrackTrustedFail(string key, ListEntry entry, string user)
        {
            int threshold = _settings.TrustedFailNotifyThreshold;
            if (threshold <= 0) return;
            if (!_trustedFails.TryGetValue(key, out var l)) _trustedFails[key] = l = new List<DateTime>();
            var now = DateTime.UtcNow;
            l.Add(now);
            l.RemoveAll(t => (now - t).TotalMinutes > 10);
            if (l.Count >= threshold && Throttle("trusted:" + key, TimeSpan.FromMinutes(30)))
                Alert("Ошибки входа с доверенного адреса",
                    $"{key}{(string.IsNullOrEmpty(entry.Comment) ? "" : " (" + entry.Comment + ")")}: {l.Count} неудачных входов за 10 мин, логин «{user}». Возможно, у скрипта или обмена сменился пароль.", false);
        }

        // ===================== Журнал и уведомления =====================

        private void AddEvent(string kind, string ip, string user, string details, bool fromHistory = false)
        {
            var now = DateTime.UtcNow;
            var e = new LogEvent { Id = ++_eventId, TimeUtc = now, Kind = kind, Ip = ip, User = user, Details = fromHistory ? details + " [из истории]" : details };
            if (!fromHistory) _activity.Record(now, kind);
            if (!_testMode && kind == "ban") _telegram.Count(true);
            _events.AddLast(e);
            while (_events.Count > 5000) _events.RemoveFirst();
            WriteLogLine(e);
        }

        private void WriteLogLine(LogEvent e)
        {
            if (_testMode) return;
            try
            {
                var local = e.TimeUtc.ToLocalTime();
                string date = local.ToString("yyyy-MM-dd");
                if (_logWriter == null || _logDate != date)
                {
                    _logWriter?.Dispose();
                    Directory.CreateDirectory(Store.LogDir);
                    _logWriter = new StreamWriter(Path.Combine(Store.LogDir, date + ".log"), true, new UTF8Encoding(false));
                    _logDate = date;
                }
                _logWriter.WriteLine($"{local:yyyy-MM-dd HH:mm:ss}\t{e.Kind}\t{e.Ip}\t{e.User}\t{e.Details}");
            }
            catch { }
        }

        private void Alert(string title, string text, bool critical)
        {
            var a = new AlertItem { Id = ++_alertId, TimeUtc = DateTime.UtcNow, Title = title, Text = text, Critical = critical };
            if (critical && !_testMode) _telegram.Count(false);
            _alerts.Add(a);
            if (_alerts.Count > 200) _alerts.RemoveAt(0);
            AddEvent("alert", "", "", title + ": " + text);
        }

        private bool Throttle(string key, TimeSpan period)
        {
            var now = DateTime.UtcNow;
            if (_throttle.TryGetValue(key, out var t) && now - t < period) return false;
            _throttle[key] = now;
            return true;
        }

        // ===================== Таймеры =====================

        private void SafeTick()
        {
            try { lock (_sync) Tick(); }
            catch (Exception ex) { Store.Log("Tick: " + ex); }
        }

        private void Tick()
        {
            _tickCount++;
            FlushPending();
            if (_tickCount % 2 == 0) _logWriter?.Flush();
            var now = DateTime.UtcNow;
            if (_settings.Paused && _settings.PausedUntilUtc.HasValue && now >= _settings.PausedUntilUtc.Value)
                Resume("пауза истекла");
            if (_tickCount % 15 != 0) return;

            // Истёкшие баны
            foreach (var b in _state.Bans.Where(b => b.ExpiresUtc.HasValue && b.ExpiresUtc.Value <= now).ToList())
                Unban(b.Target, "срок бана истёк");

            // Чистка счётчиков
            int maxWindow = Math.Max(_settings.StrictWindowMinutes, _settings.SoftWindowMinutes);
            var cut = now.AddMinutes(-maxWindow - 1);
            foreach (var k in _attempts.Keys.ToList())
            {
                var l = _attempts[k];
                l.RemoveAll(a => a.Time < cut);
                if (l.Count == 0) _attempts.Remove(k);
            }
            var scut = now.AddMinutes(-_settings.SubnetWindowMinutes - 1);
            foreach (var k in _subnetSeen.Keys.ToList())
            {
                var d = _subnetSeen[k];
                foreach (var ip in d.Where(kv => kv.Value < scut).Select(kv => kv.Key).ToList()) d.Remove(ip);
                if (d.Count == 0) _subnetSeen.Remove(k);
            }
            foreach (var k in _recent4625.Where(kv => (now - kv.Value).TotalSeconds > 30).Select(kv => kv.Key).ToList()) _recent4625.Remove(k);
            foreach (var k in _throttle.Where(kv => (now - kv.Value).TotalHours > 6).Select(kv => kv.Key).ToList()) _throttle.Remove(k);
            int keepHours = Math.Max(1, _settings.ExemptAfterSuccessHours);
            foreach (var k in _state.RecentSuccess.Where(kv => (now - kv.Value).TotalHours > keepHours).Select(kv => kv.Key).ToList())
            { _state.RecentSuccess.Remove(k); _stateDirty = true; }
            foreach (var k in _state.History.Where(kv => (now - kv.Value.LastBanUtc).TotalDays > Math.Max(1, _settings.EscalationResetDays) * 3).Select(kv => kv.Key).ToList())
            { _state.History.Remove(k); _stateDirty = true; }

            if (_stateDirty) SaveAll();

            if (_tickCount % 60 == 0)
            {
                AutoBackup();
                _telegram.Check();
            }
            if (_tickCount == 15 || _tickCount % 60 == 0)
            {
                _firewallChecked = false;
                var off = FirewallManager.DisabledActiveProfiles();
                _firewallChecked = true;
                string warn = off.Count > 0 ? "Брандмауэр выключен на активном профиле: " + string.Join(", ", off) : null;
                if (warn != null && warn != _firewallWarning) Alert("Брандмауэр выключен", warn + ". Баны не действуют!", true);
                _firewallWarning = warn;
            }
            if (_tickCount % 600 == 0) RefreshLocalUsers();   // раз в 10 минут
            if (_tickCount % 3600 == 0) CleanupLogs();          // раз в час
        }

        private void CleanupLogs()
        {
            try
            {
                var limit = DateTime.Now.AddDays(-Math.Max(1, _settings.LogRetentionDays));
                foreach (var f in Directory.GetFiles(Store.LogDir, "*.log"))
                    if (File.GetLastWriteTime(f) < limit) File.Delete(f);
            }
            catch { }
        }

        /// <summary>Синхронизация правил файрвола. Вызывается таймером и после изменений из GUI.</summary>
        public void SyncFirewall()
        {
            if (_testMode || (!_fwDirty && !_portsDirty)) return;
            lock (_fwLock)
            {
                List<string> entries = null;
                List<PortBlock> ports = null;
                List<Cidr> keep = null;
                bool force;
                lock (_sync)
                {
                    force = _fwForce;
                    if (_fwDirty)
                    {
                        // Пауза: все баны и чёрный список снимаются из брандмауэра (в состоянии остаются)
                        entries = IsPaused ? new List<string>()
                            : _state.Bans.Select(b => b.Target).Concat(_black.Select(b => b.Cidr.ToString())).ToList();
                        _fwDirty = false;
                    }
                    if (_portsDirty)
                    {
                        ports = _state.PortBlocks.ToList();
                        keep = IpUtil.PrivateCidrs.Concat(_trusted.Select(t => t.Cidr)).Concat(_white.Select(w => w.Cidr)).ToList();
                        _portsDirty = false;
                    }
                }
                try
                {
                    if (entries != null) { _fw.SyncBlockRules(entries, force); _fwForce = false; }
                    if (ports != null) _fw.SyncPortRules(ports, keep);
                }
                catch (Exception ex)
                {
                    lock (_sync)
                    {
                        if (entries != null) _fwDirty = true;
                        if (ports != null) _portsDirty = true;
                        if (Throttle("fw-error", TimeSpan.FromMinutes(10)))
                            Alert("Ошибка брандмауэра", ex.Message, true);
                    }
                    Store.Log("Файрвол: " + ex);
                }
            }
        }
    
        // ===================== Хуки для автотестов (tests/) =====================

        private bool _testMode;   // в тестах не трогаем брандмауэр и файлы

        internal void TestInit(Settings s, ListsData l, StateData st, IEnumerable<string> localUsers)
        {
            _testMode = true;
            _settings = s; _lists = l; _state = st;
            _localUsers = new HashSet<string>(localUsers.Select(u => u.ToLowerInvariant()), StringComparer.OrdinalIgnoreCase);
            RebuildCaches();
            ReconcileStoredLists();
        }

        internal void TestFeed(RawEvent ev) { lock (_sync) Process(ev); }
        internal void TestFlushAll() { lock (_sync) FlushPending(DateTime.MaxValue); }
        internal object TestExecute(string cmd, Dictionary<string, string> args) => Execute(cmd, args);
        internal List<BanEntry> TestBans { get { lock (_sync) return _state.Bans.ToList(); } }
        internal List<LogEvent> TestEvents { get { lock (_sync) return _events.ToList(); } }
        internal List<AlertItem> TestAlerts { get { lock (_sync) return _alerts.ToList(); } }
        /// <summary>Что реально ушло бы в брандмауэр сейчас (с учётом паузы).</summary>
        internal List<string> TestFirewallEntriesNow
        {
            get { lock (_sync) return IsPaused ? new List<string>() : _state.Bans.Select(b => b.Target).Concat(_black.Select(b => b.Cidr.ToString())).ToList(); }
        }

        internal List<string> TestFirewallEntries
        {
            get { lock (_sync) return _state.Bans.Select(b => b.Target).Concat(_black.Select(b => b.Cidr.ToString())).ToList(); }
        }
    }
}
