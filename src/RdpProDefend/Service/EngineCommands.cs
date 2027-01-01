using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Security.Principal;
using RdpProDefend.Common;

namespace RdpProDefend.Service
{
    /// <summary>Команды от трея (через named pipe).</summary>
    public partial class Engine
    {
        public List<string> AdminSids
        {
            get { lock (_sync) return _settings?.AdminSids?.ToList() ?? new List<string>(); }
        }

        public PipeResponse Handle(PipeRequest req)
        {
            try
            {
                object result = Execute(req.Cmd ?? "", req.Args ?? new Dictionary<string, string>());
                return new PipeResponse { Ok = true, Payload = Json.Serialize(result) };
            }
            catch (Exception ex)
            {
                return new PipeResponse { Ok = false, Error = ex.Message };
            }
        }

        private static string Arg(Dictionary<string, string> a, string name, string def = null) =>
            a.TryGetValue(name, out var v) && v != null ? v : def;

        private object Execute(string cmd, Dictionary<string, string> a)
        {
            switch (cmd)
            {
                case "dashboard": return Overview();
                case "backup": lock (_sync) return MakeBackup(true);
                case "telegramTest":
                    if (_testMode) throw new InvalidOperationException();
                    lock (_sync)
                    {
                        if (!Throttle("telegram-test", TimeSpan.FromSeconds(30))) throw new InvalidOperationException("Wait 30 s");
                        _telegram.Check(true);
                    }
                    return true;
                case "ping": return "pong";
                case "status": return GetStatus(long.TryParse(Arg(a, "lastAlert", "0"), out var la) ? la : 0);

                case "bans":
                    lock (_sync) return _state.Bans.OrderByDescending(b => b.CreatedUtc).ToList();

                case "events":
                {
                    int count = int.TryParse(Arg(a, "count", "1500"), out var c) ? c : 1500;
                    lock (_sync) return _events.Reverse().Take(Math.Max(1, Math.Min(5000, count))).ToList();
                }

                case "unban":
                {
                    string target = Norm(Arg(a, "target"));
                    lock (_sync)
                    {
                        if (Unban(target, "разбанен вручную")) { SaveAll(); return true; }
                        if (IPAddress.TryParse(target, out var ip))
                        {
                            var cov = CoveringBan(ip);
                            if (cov != null) throw new InvalidOperationException($"{target} входит в забаненную подсеть {cov.Target}. Разбаньте подсеть или добавьте IP в белый список.");
                        }
                        throw new InvalidOperationException("Бан не найден: " + target);
                    }
                }

                case "release":
                {
                    // Разбан «как получится»: снять бан, убрать из чёрного списка
                    string target = Norm(Arg(a, "target"));
                    var done = new List<string>();
                    lock (_sync)
                    {
                        if (Unban(target, "разбанен вручную")) done.Add("бан снят");
                        int n = _lists.Black.RemoveAll(e => string.Equals(e.Value, target, StringComparison.OrdinalIgnoreCase));
                        if (n > 0)
                        {
                            RebuildCaches();
                            _fwDirty = true;
                            AddEvent("unban", target, "", "Удалён из чёрного списка");
                            done.Add("убран из чёрного списка");
                        }
                        if (done.Count == 0)
                        {
                            if (IPAddress.TryParse(target, out var ip))
                            {
                                var cov = CoveringBan(ip);
                                if (cov != null) throw new InvalidOperationException($"{target} входит в забаненную подсеть {cov.Target} — разбаньте подсеть на вкладке «Баны» или добавьте IP в белый список.");
                                var bl = FindIn(_black, ip);
                                if (bl != null) throw new InvalidOperationException($"{target} входит в подсеть {bl.Value} из чёрного списка — уберите её на вкладке «Списки».");
                            }
                            throw new InvalidOperationException(target + " не забанен и не в чёрном списке");
                        }
                        SaveAll();
                    }
                    SyncFirewall();
                    return string.Join(", ", done);
                }

                case "ban":
                {
                    string target = Norm(Arg(a, "target"));
                    if (!Cidr.TryParse(target, out var c)) throw new ArgumentException("Неверный IP или подсеть: " + target);
                    if (!int.TryParse(Arg(a, "minutes", ""), out int minutes) || minutes <= 0)
                        throw new ArgumentException("Укажите положительный срок в минутах. Для бессрочной блокировки используйте чёрный список.");
                    string reason = Arg(a, "reason", "");
                    lock (_sync)
                    {
                        if (OverlapsProtected(c, out string why)) throw new InvalidOperationException("Нельзя забанить: " + why);
                        if (_banCidrs.ContainsKey(c.ToString()) ||
                            _black.Any(x => x.Cidr.Family == c.Family && x.Cidr.Prefix <= c.Prefix && x.Cidr.Contains(c.Network)))
                            throw new InvalidOperationException("Уже забанен или в чёрном списке");
                        Ban(c.ToString(), !c.IsSingle, "manual", "вручную" + (string.IsNullOrWhiteSpace(reason) ? "" : ": " + reason),
                            new List<string>(), 0, false, TimeSpan.FromMinutes(minutes), true);
                        SaveAll();
                    }
                    return true;
                }

                case "lists":
                    lock (_sync) return _lists;

                case "listAdd":
                {
                    string list = Arg(a, "list");
                    string value = Norm(Arg(a, "value"));
                    string comment = Arg(a, "comment", "");
                    if (!Cidr.TryParse(value, out var c)) throw new ArgumentException("Неверный IP или подсеть: " + value);
                    lock (_sync)
                    {
                        var target = ListByName(list);
                        if (target.Any(e => Cidr.TryParse(e.Value, out var x) && x.ToString() == c.ToString()))
                            throw new InvalidOperationException("Уже есть в списке");
                        if (list == "black")
                        {
                            if (OverlapsProtected(c, out string why)) throw new InvalidOperationException("Нельзя добавить в чёрный список: " + why);
                        }
                        target.Add(new ListEntry { Value = c.ToString(), Comment = comment, AddedUtc = DateTime.UtcNow });
                        if (list == "black") RemoveExactTemporaryBan(c.ToString());
                        RebuildCaches();
                        if (list != "black") ReconcileStoredLists();
                        AddEvent("info", c.ToString(), "", $"Добавлен в {ListTitle(list)}" + (string.IsNullOrEmpty(comment) ? "" : ": " + comment));
                        _fwDirty = true;
                        _portsDirty = true;
                        SaveAll();
                    }
                    SyncFirewall();
                    return true;
                }

                case "listRemove":
                {
                    string list = Arg(a, "list");
                    string value = Norm(Arg(a, "value"));
                    lock (_sync)
                    {
                        var target = ListByName(list);
                        int n = target.RemoveAll(e => string.Equals(e.Value, value, StringComparison.OrdinalIgnoreCase));
                        if (n == 0) throw new InvalidOperationException("Не найдено: " + value);
                        RebuildCaches();
                        AddEvent("info", value, "", "Удалён из списка: " + ListTitle(list));
                        _fwDirty = true;
                        _portsDirty = true;
                        SaveAll();
                    }
                    SyncFirewall();
                    return true;
                }

                case "settings":
                    lock (_sync) return _settings;

                case "saveSettings":
                {
                    var s = Json.Deserialize<Settings>(Arg(a, "json"));
                    if (s == null) throw new ArgumentException("Пустые настройки");
                    Validate(s);
                    lock (_sync)
                    {
                        s.AdminSids = _settings.AdminSids;        // список доступа меняется только отдельными командами
                        s.AppliedInstallerSids = _settings.AppliedInstallerSids;
                        s.Paused = _settings.Paused;                 // пауза управляется своими командами
                        s.PausedUntilUtc = _settings.PausedUntilUtc;
                        if (s.ProtectionEnabled && !_settings.ProtectionEnabled) ResetFailureWindow();
                        _settings = s;
                        RebuildCaches();
                        ReconcileStoredLists();
                        _portsDirty = true;
                        AddEvent("info", "", "", "Настройки изменены");
                        SaveAll();
                    }
                    EnlargeRdpCoreTsLog();
                    return true;
                }

                case "protection":
                    lock (_sync)
                    {
                        bool enable = Arg(a, "on") == "1";
                        if (enable && !_settings.ProtectionEnabled) ResetFailureWindow();
                        _settings.ProtectionEnabled = enable;
                        AddEvent("info", "", "", _settings.ProtectionEnabled ? "Режим наблюдения выключен — автобан работает" : "Режим наблюдения включён — служба пишет «был бы бан», сама не банит");
                        SaveAll();
                    }
                    return true;

                case "pause":
                    lock (_sync) Pause(int.TryParse(Arg(a, "minutes", "60"), out var pm) ? Math.Max(0, pm) : 60);
                    SyncFirewall();
                    return true;

                case "resume":
                    lock (_sync) Resume("вручную");
                    SyncFirewall();
                    return true;

                case "ports":
                {
                    List<PortBlock> blocks;
                    lock (_sync) blocks = _state.PortBlocks.ToList();
                    return PortScanner.Scan(ReadRdpPort(), blocks);
                }

                case "portBlock":
                {
                    string proto = (Arg(a, "proto", "TCP") ?? "TCP").ToUpperInvariant();
                    if (proto != "TCP" && proto != "UDP") throw new ArgumentException("Протокол TCP или UDP");
                    if (!int.TryParse(Arg(a, "port"), out int port) || port < 1 || port > 65535) throw new ArgumentException("Неверный порт");
                    bool ext = Arg(a, "mode", "ext") != "all";
                    if (!ext && proto == "TCP" && port == ReadRdpPort())
                        throw new InvalidOperationException("Это порт RDP — полностью закрыть его отсюда нельзя, иначе потеряете доступ к серверу.");
                    lock (_sync)
                    {
                        _state.PortBlocks.RemoveAll(p => p.Port == port && p.Protocol == proto);
                        _state.PortBlocks.Add(new PortBlock { Protocol = proto, Port = port, ExternalOnly = ext, CreatedUtc = DateTime.UtcNow });
                        AddEvent("info", "", "", $"Порт {proto} {port} закрыт {(ext ? "извне (LAN и доверенные остаются)" : "полностью")}");
                        _portsDirty = true;
                        SaveAll();
                    }
                    SyncFirewall();
                    return true;
                }

                case "portUnblock":
                {
                    string proto = (Arg(a, "proto", "TCP") ?? "TCP").ToUpperInvariant();
                    int.TryParse(Arg(a, "port"), out int port);
                    lock (_sync)
                    {
                        int n = _state.PortBlocks.RemoveAll(p => p.Port == port && p.Protocol == proto);
                        if (n == 0) throw new InvalidOperationException("Порт не был закрыт через RDP Pro Defend");
                        AddEvent("info", "", "", $"Порт {proto} {port} снова открыт (правило RDP Pro Defend удалено)");
                        _portsDirty = true;
                        SaveAll();
                    }
                    SyncFirewall();
                    return true;
                }

                case "admins":
                    lock (_sync) return _settings.AdminSids.Select(s => new AdminEntry { Sid = s, Name = SidName(s) }).ToList();

                case "adminAdd":
                {
                    string name = (Arg(a, "name") ?? "").Trim();
                    string sid = ResolveSid(name);
                    lock (_sync)
                    {
                        if (!_settings.AdminSids.Contains(sid)) _settings.AdminSids.Add(sid);
                        AddEvent("info", "", name, "Выдан доступ к панели");
                        SaveAll();
                    }
                    PipeAclChanged?.Invoke();
                    return true;
                }

                case "adminRemove":
                {
                    string sid = Arg(a, "sid");
                    lock (_sync)
                    {
                        _settings.AdminSids.Remove(sid);
                        AddEvent("info", "", SidName(sid), "Доступ к панели отозван");
                        SaveAll();
                    }
                    PipeAclChanged?.Invoke();
                    return true;
                }

                case "importRdpDefender":
                {
                    bool delete = Arg(a, "delete") == "1";
                    int minutes = int.TryParse(Arg(a, "minutes", "10080"), out var mm) ? mm : 10080;
                    var addrs = FirewallManager.ReadRdpDefenderRules(delete);
                    int imported = 0;
                    lock (_sync)
                    {
                        foreach (var s in addrs)
                        {
                            if (!Cidr.TryParse(s, out var c)) continue;
                            if (_banCidrs.ContainsKey(c.ToString()) || OverlapsProtected(c, out _)) continue;
                            Ban(c.ToString(), !c.IsSingle, "import", "импорт из RDPDefender", new List<string>(), 0, true,
                                minutes > 0 ? TimeSpan.FromMinutes(minutes) : (TimeSpan?)null, true);
                            imported++;
                        }
                        AddEvent("info", "", "", $"Импорт из RDPDefender: найдено {addrs.Count}, добавлено {imported}" + (delete ? ", старые правила удалены" : ""));
                        SaveAll();
                    }
                    SyncFirewall();
                    return imported;
                }
            }
            throw new InvalidOperationException("Неизвестная команда: " + cmd);
        }

        private StatusInfo GetStatus(long lastAlert)
        {
            lock (_sync)
            {
                var hourAgo = DateTime.UtcNow.AddHours(-1);
                int fails = 0, bans = 0, simulated = 0;
                foreach (var e in _events.Reverse())
                {
                    if (e.TimeUtc < hourAgo) break;
                    if (e.Kind == "fail") fails++;
                    else if (e.Kind == "ban") bans++;
                    else if (e.Kind == "wouldban") simulated++;
                }
                return new StatusInfo
                {
                    Version = AppInfo.Version,
                    ProtectionEnabled = _settings.ProtectionEnabled,
                    Paused = IsPaused,
                    PausedUntilUtc = IsPaused ? _settings.PausedUntilUtc : null,
                    StartedUtc = _startedUtc,
                    ActiveBans = _state.Bans.Count(b => !b.IsSubnet),
                    SubnetBans = _state.Bans.Count(b => b.IsSubnet),
                    BlacklistCount = _lists.Black.Count,
                    FailsLastHour = fails,
                    BansLastHour = bans,
                    WouldBanLastHour = simulated,
                    HourTruncated = _events.First != null && _events.First.Value.Id > 1 && _events.First.Value.TimeUtc >= hourAgo,
                    RdpPort = ReadRdpPort(),
                    FirewallRules = _fw.BlockRuleCount,
                    FirewallError = _fw.LastError ?? _firewallWarning,
                    WatchSecurity = _monitor != null && _monitor.SecurityOk,
                    WatchRdpCoreTs = _monitor != null && _monitor.RdpCoreTsOk,
                    Alerts = _alerts.Where(x => x.Id > lastAlert).ToList()
                };
            }
        }

        private List<ListEntry> ListByName(string name)
        {
            switch (name)
            {
                case "white": return _lists.White;
                case "black": return _lists.Black;
                case "trusted": return _lists.Trusted;
            }
            throw new ArgumentException("Неизвестный список: " + name);
        }

        private static string ListTitle(string name) =>
            name == "white" ? "белый список" : name == "black" ? "чёрный список" : "доверенные";

        private static string Norm(string s)
        {
            s = (s ?? "").Trim();
            return Cidr.TryParse(s, out var c) ? c.ToString() : s;
        }

        private static void Validate(Settings s)
        {
            if (s.StrictMaxAttempts < 1 || s.SoftMaxAttempts < 1) throw new ArgumentException("Порог попыток должен быть не меньше 1");
            if (s.StrictWindowMinutes < 1 || s.SoftWindowMinutes < 1 || s.SubnetWindowMinutes < 1) throw new ArgumentException("Окно подсчёта — от 1 минуты");
            if (s.SubnetPrefixV4 < 8 || s.SubnetPrefixV4 > 30) throw new ArgumentException("Префикс подсети IPv4 — от 8 до 30");
            if (s.SubnetDistinctIps < 2) throw new ArgumentException("Для бана подсети нужно минимум 2 разных IP");
            if (s.ExemptAfterSuccessHours < 0 || s.StartupScanMinutes < 0 || s.LogRetentionDays < 1) throw new ArgumentException("Отрицательные значения недопустимы");
        }

        public static string ResolveSid(string name)
        {
            if (string.IsNullOrWhiteSpace(name)) throw new ArgumentException("Укажите имя учётной записи или группы");
            if (name.StartsWith("S-1-", StringComparison.OrdinalIgnoreCase)) return new SecurityIdentifier(name).Value;
            try { return ((SecurityIdentifier)new NTAccount(name).Translate(typeof(SecurityIdentifier))).Value; }
            catch { }
            try { return ((SecurityIdentifier)new NTAccount(Environment.MachineName, name).Translate(typeof(SecurityIdentifier))).Value; }
            catch { throw new ArgumentException("Учётная запись не найдена: " + name); }
        }

        public static string SidName(string sid)
        {
            try { return new SecurityIdentifier(sid).Translate(typeof(NTAccount)).Value; }
            catch { return sid; }
        }
    }
}
