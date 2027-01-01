using System;
using static RdpProDefend.Tray.Appearance;
using System.Collections.Generic;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;
using RdpProDefend.Common;

namespace RdpProDefend.Tray
{
    public partial class MainForm : Form
    {
        private readonly TabControl _tabs = new TabControl { Dock = DockStyle.Fill };
        private readonly StatusStrip _status = new StatusStrip();
        private readonly ToolStripStatusLabel _statusText = new ToolStripStatusLabel { Spring = true, TextAlign = ContentAlignment.MiddleLeft };
        private readonly Timer _timer = new Timer { Interval = 5000 };

        // Баны
        private readonly DataGridView _bansGrid = UiUtil.MakeGrid();
        private readonly Label _summary = new Label { Dock = DockStyle.Top, AutoSize = false, Height = 82, Padding = new Padding(8, 6, 8, 0) };
        private readonly TextBox _bansFilter = new TextBox { Width = 200 };
        private List<BanEntry> _bans = new List<BanEntry>();

        // Журнал
        private readonly DataGridView _eventsGrid = UiUtil.MakeGrid();
        private readonly ComboBox _eventsKind = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 170 };
        private readonly TextBox _eventsFilter = new TextBox { Width = 200 };
        private readonly CheckBox _eventsAuto = new CheckBox { Text = "Автообновление", Checked = true, AutoSize = false, Width = 140, Height = 22 };
        private List<LogEvent> _events = new List<LogEvent>();

        // Списки
        private readonly Dictionary<string, DataGridView> _listGrids = new Dictionary<string, DataGridView>();

        // Порты
        private readonly DataGridView _portsGrid = UiUtil.MakeGrid();
        private readonly CheckBox _portsOnlyOpen = new CheckBox { Text = "Только открытые наружу", AutoSize = false, Width = 190, Height = 22 };
        private List<PortInfo> _ports = new List<PortInfo>();

        // Настройки
        private readonly PropertyGrid _props = new PropertyGrid { Dock = DockStyle.Fill, ToolbarVisible = false, PropertySort = PropertySort.Categorized };

        // Доступ
        private readonly DataGridView _adminsGrid = UiUtil.MakeGrid();

        private StatusInfo _lastStatus;
        private bool _painted;

        public MainForm()
        {
            UiLog.Write("MainForm: конструктор");
            Text = AppInfo.Name + " v" + AppInfo.Version + " — " + Environment.MachineName;
            Icon = UiUtil.ShieldIcon(Color.FromArgb(33, 110, 200), 32);
            Size = new Size(1250, 760);
            MinimumSize = new Size(900, 500);
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleMode = AutoScaleMode.Dpi;
            Font = SystemFonts.MessageBoxFont;

            _status.Items.Add(_statusText);
            Controls.Add(_tabs);
            Controls.Add(_status);

            UiLog.Write("MainForm: BuildBansTab");
            BuildOverview();
            BuildBansTab();
            UiLog.Write("MainForm: BuildEventsTab");
            BuildEventsTab();
            UiLog.Write("MainForm: BuildListsTab");
            BuildListsTab();
            UiLog.Write("MainForm: BuildPortsTab");
            BuildPortsTab();
            UiLog.Write("MainForm: BuildSettingsTab");
            BuildSettingsTab();
            UiLog.Write("MainForm: BuildAccessTab");
            BuildAccessTab();
            BuildAbout();
            Appearance.Apply(this);

            UiLog.Write("MainForm: вкладки созданы");
            _tabs.SelectedIndexChanged += (s, e) => RefreshCurrent(true);
            Load += (s, e) => UiLog.Write("MainForm.Load");
            Paint += (s, e) => { if (!_painted) { _painted = true; UiLog.Write("MainForm: первая отрисовка"); } };
            _timer.Tick += (s, e) => RefreshCurrent(false);
            Shown += (s, e) => { UiLog.Write("MainForm.Shown"); RefreshCurrent(true); _timer.Start(); };
            FormClosed += (s, e) => _timer.Stop();
        }

        private void SetStatus(string text, bool error = false)
        {
            _statusText.Text = text;
            _statusText.ForeColor = error ? Appearance.Warning : Appearance.Ink;
        }

        private void Fail(Exception ex) => SetStatus(L("Ошибка: ","Error: ") + ex.Message, true);

        private void RefreshCurrent(bool force)
        {
            var tab = _tabs.SelectedTab?.Tag as string;
            switch (tab)
            {
                case "overview": LoadOverview(); break;
                case "bans": LoadBans(); break;
                case "events": if (force || _eventsAuto.Checked) LoadEvents(); break;
                case "lists": if (force) LoadLists(); break;
                case "ports": if (force && _ports.Count == 0) LoadPorts(); break;
                case "settings": if (force) LoadSettings(); break;
                case "access": if (force) LoadAdmins(); break;
            }
        }

        private TabPage Page(string title, string tag)
        {
            var p = new TabPage(title) { Tag = tag, Padding = new Padding(4), UseVisualStyleBackColor = true };
            _tabs.TabPages.Add(p);
            return p;
        }

        // ============================== Баны ==============================

        private void BuildBansTab()
        {
            var page = Page("Баны", "bans");
            _bansFilter.TextChanged += (s, e) => ShowBans();
            var bar = UiUtil.Toolbar(
                UiUtil.Btn("Обновить", (s, e) => LoadBans()),
                UiUtil.Btn("Разбанить", (s, e) => UnbanSelected()),
                UiUtil.Btn("Разбанить и в белый список", (s, e) => UnbanSelected(true)),
                UiUtil.Btn("Забанить вручную…", (s, e) => ManualBan()),
                UiUtil.Btn("В чёрный список", (s, e) => BlackFromBans()),
                UiUtil.Btn("Импорт из RDPDefender…", (s, e) => ImportRdpDefender()),
                new Label { Text = "Поиск:", AutoSize = true, Margin = new Padding(12, 9, 3, 3) },
                _bansFilter);
            _bansGrid.CellFormatting += (s, e) =>
            {
                var r = UiUtil.ItemAt<BanRow>(_bansGrid, e.RowIndex);
                if (r == null) return;
                var b = r.Entry;
                e.CellStyle.BackColor = b.IsSubnet ? UiUtil.Orange : b.Mode == "soft" ? UiUtil.Yellow :
                                        b.Mode == "manual" || b.Mode == "import" ? UiUtil.Blue : Appearance.Surface;
            };
            var ctx = new ContextMenuStrip();
            ctx.Items.Add("Разбанить", null, (s, e) => UnbanSelected());
            ctx.Items.Add("Разбанить и в белый список", null, (s, e) => UnbanSelected(true));
            ctx.Items.Add("В чёрный список (навсегда)", null, (s, e) => BlackFromBans());
            ctx.Items.Add("Копировать адрес", null, (s, e) => CopySelected(_bansGrid, (BanRow r) => r.Target));
            _bansGrid.ContextMenuStrip = ctx;

            page.Controls.Add(_bansGrid);
            page.Controls.Add(bar);
            page.Controls.Add(_summary);
        }

        private void LoadBans()
        {
            UiLog.Write("LoadBans: запрос");
            UiUtil.Bg(this, () => (PipeClient.Call<StatusInfo>("status", PipeClient.Args("lastAlert", long.MaxValue.ToString())),
                                    PipeClient.Call<List<BanEntry>>("bans")),
                r =>
                {
                    UiLog.Write("LoadBans: ответ получен");
                    _lastStatus = r.Item1;
                    _bans = r.Item2 ?? new List<BanEntry>();
                    UiLog.Write($"Баны загружены: {_bans.Count}");
                    ShowSummary();
                    UiLog.Write("LoadBans: сводка показана");
                    ShowBans();
                    UiLog.Write("LoadBans: таблица показана");
                    SetStatus($"Обновлено {DateTime.Now:HH:mm:ss}");
                }, Fail);
        }

        private void ShowSummary()
        {
            var s = _lastStatus;
            if (s == null) return;
            if (Appearance.English)
            {
                string mode=s.Paused ? "Paused" : s.ProtectionEnabled ? "Auto-blocking enabled" : "Observation mode";
                _summary.Text=$"{mode}    •    IP blocks: {s.ActiveBans}    •    Subnets: {s.SubnetBans}    •    Denylist: {s.BlacklistCount}\n"+
                    $"Last hour: {s.FailsLastHour} failed sign-ins, {s.BansLastHour} blocks, {s.WouldBanLastHour} simulated"+(s.HourTruncated ? " (last 5000 entries)" : "")+
                    $"\nRDP: {s.RdpPort}    •    Block rules: {s.FirewallRules}    •    Security: {s.WatchSecurity}    •    RdpCoreTS: {s.WatchRdpCoreTs}\n{s.FirewallError}";
                _summary.ForeColor=string.IsNullOrEmpty(s.FirewallError) ? Appearance.Ink : Appearance.Warning;
                return;
            }
            string prot = s.Paused
                ? "⏸ ЗАЩИТА ПРИОСТАНОВЛЕНА" + (s.PausedUntilUtc.HasValue ? $" до {s.PausedUntilUtc.Value.ToLocalTime():HH:mm}" : " до ручного включения")
                : s.ProtectionEnabled ? "Автобан: ВКЛ" : "Режим наблюдения (см. «Журнал → Был бы бан»)";
            string src = (s.WatchSecurity ? "Security ✓" : "Security ✗") + "  " + (s.WatchRdpCoreTs ? "RdpCoreTS ✓" : "RdpCoreTS ✗");
            _summary.Text =
                $"{prot}    •    Баны IP: {s.ActiveBans}    •    Подсети: {s.SubnetBans}    •    Чёрный список: {s.BlacklistCount}\n" +
                $"За час по журналу: ошибок {s.FailsLastHour}    •    банов {s.BansLastHour}    •    записей «был бы бан» {s.WouldBanLastHour}" +
                (s.HourTruncated ? "    (последние 5000 событий)" : "") + "\n" +
                $"RDP: {s.RdpPort}    •    Правила блокировки IP: {s.FirewallRules}    •    Журналы: {src}    •    Запуск: {s.StartedUtc.ToLocalTime():dd.MM HH:mm}" +
                (string.IsNullOrEmpty(s.FirewallError) ? "" : "\n⚠ " + s.FirewallError);
            _summary.ForeColor = !string.IsNullOrEmpty(s.FirewallError) || s.Paused ? Appearance.Warning
                               : !s.ProtectionEnabled ? Appearance.Accent : Appearance.Ink;
        }

        private void ShowBans()
        {
            string f = _bansFilter.Text.Trim();
            var rows = _bans.Select(b => new BanRow(b))
                .Where(r => f.Length == 0 || (r.Target + " " + r.Reason + " " + r.Users + " " + r.Mode).IndexOf(f, StringComparison.OrdinalIgnoreCase) >= 0)
                .ToList();
            UiUtil.Rebind(_bansGrid, rows, r => r.Target);
        }

        private void UnbanSelected(bool toWhite = false)
        {
            var sel = UiUtil.Selected<BanRow>(_bansGrid);
            if (sel.Count == 0) return;
            string list = string.Join(", ", sel.Take(10).Select(r => r.Target)) + (sel.Count > 10 ? " …" : "");
            if (!UiUtil.Confirm(this, (toWhite ? L("Разбанить и добавить в белый список: ","Unblock and allow: ") : L("Разбанить: ","Unblock: ")) + list + "?")) return;
            string comment = "";
            if (toWhite)
            {
                using (var p = new PromptForm("Белый список", ("Комментарий", "", null)))
                    if (p.ShowDialog(this) == DialogResult.OK) comment = p[0]; else return;
            }
            UiUtil.Bg(this, () =>
            {
                foreach (var r in sel)
                {
                    if (toWhite) PipeClient.Call("listAdd", PipeClient.Args("list", "white", "value", r.Target, "comment", comment));
                    else PipeClient.Call("unban", PipeClient.Args("target", r.Target));
                }
                return true;
            }, _ => LoadBans());
        }

        private void ManualBan() => BanDialog("", LoadBans);

        private static readonly (string Title, int Minutes)[] BanTerms =
        {
            ("1 час", 60), ("1 сутки", 1440), ("7 дней", 10080), ("30 дней", 43200), ("навсегда — в чёрный список", -1)
        };

        /// <summary>Общий диалог бана: срочный бан (вкладка «Баны») или навсегда (чёрный список).</summary>
        private void BanDialog(string presetIp, Action after)
        {
            using (var p = new PromptForm(string.IsNullOrEmpty(presetIp) ? "Забанить вручную" : L("Забанить ","Block ") + presetIp,
                ("IP или подсеть (192.0.2.4 или 192.0.2.0/24)", presetIp, null),
                ("Срок", Appearance.T("1 сутки"), BanTerms.Select(t => Appearance.T(t.Title)).ToArray()),
                ("Причина / комментарий", "", null)))
            {
                if (p.ShowDialog(this) != DialogResult.OK) return;
                string target = p[0], termText = p[1], reason = p[2];
                int minutes;
                var term = BanTerms.FirstOrDefault(t => Appearance.T(t.Title) == termText);
                if (term.Title != null) minutes = term.Minutes;
                else if (!int.TryParse(termText, out minutes) || minutes <= 0) { UiUtil.Info(this, L("Выберите срок из списка или укажите положительное число минут.","Choose a duration or enter positive minutes.")); return; }
                bool black = term.Title != null && minutes == -1;
                UiUtil.Bg(this, () =>
                {
                    if (black) PipeClient.Call("listAdd", PipeClient.Args("list", "black", "value", target, "comment", reason));
                    else PipeClient.Call("ban", PipeClient.Args("target", target, "minutes", minutes.ToString(), "reason", reason));
                    return true;
                }, _ =>
                {
                    SetStatus(black ? $"{target} добавлен в чёрный список" : $"{target} забанен на {termText}");
                    after?.Invoke();
                });
            }
        }

        private void ImportRdpDefender()
        {
            var ans = MessageBox.Show(this,
                English ? "Import RDP Defender rules for 7 days? Yes removes the old rules, No keeps them, Cancel skips import. Stop the old service first." :
                "Импортировать адреса из правил брандмауэра «RDP Defender - Block …» как баны на 7 дней.\n\n" +
                "Удалить старые правила RDPDefender после импорта?\n(Да — удалить, Нет — оставить, Отмена — не импортировать)\n\n" +
                "Если RDPDefender ещё работает, он создаст правила заново — сначала остановите его.",
                AppInfo.Name, MessageBoxButtons.YesNoCancel, MessageBoxIcon.Question);
            if (ans == DialogResult.Cancel) return;
            string del = ans == DialogResult.Yes ? "1" : "0";
            UiUtil.Bg(this, () => PipeClient.Call<int>("importRdpDefender", PipeClient.Args("delete", del, "minutes", "10080"), 60000),
                n => { UiUtil.Info(this, "Импортировано адресов: " + n); LoadBans(); });
        }

        private static void CopySelected<T>(DataGridView g, Func<T, string> f)
        {
            var s = string.Join(Environment.NewLine, UiUtil.Selected<T>(g).Select(f));
            if (s.Length > 0) Clipboard.SetText(s);
        }

        // ============================== Журнал ==============================

        private static readonly (string Title, string[] Kinds)[] EventFilters =
        {
            ("Все события", null),
            ("Неудачные входы", new[] { "fail" }),
            ("Баны и разбаны", new[] { "ban", "unban", "wouldban" }),
            ("Был бы бан (наблюдение)", new[] { "wouldban" }),
            ("Успешные входы", new[] { "success" }),
            ("Без IP", new[] { "noip" }),
            ("Пропущенные (свои)", new[] { "ignored" }),
            ("Уведомления и инфо", new[] { "alert", "info" }),
        };

        private void BuildEventsTab()
        {
            var page = Page("Журнал", "events");
            foreach (var f in EventFilters) _eventsKind.Items.Add(Appearance.T(f.Title));
            _eventsKind.SelectedIndex = 0;
            _eventsKind.SelectedIndexChanged += (s, e) => ShowEvents();
            _eventsFilter.TextChanged += (s, e) => ShowEvents();
            var bar = UiUtil.Toolbar(
                UiUtil.Btn("Обновить", (s, e) => LoadEvents()),
                _eventsKind,
                new Label { Text = "Поиск:", AutoSize = true, Margin = new Padding(12, 9, 3, 3) },
                _eventsFilter,
                _eventsAuto,
                UiUtil.Btn("Забанить IP", (s, e) => BanFromEvents()),
                UiUtil.Btn("В чёрный список", (s, e) => { var ip = SelectedEventIp(); if (ip != null) AddToList("black", ip); }),
                UiUtil.Btn("Разбанить IP", (s, e) => ReleaseFromEvents()),
                UiUtil.Btn("IP в белый список", (s, e) => WhiteFromEvents()));
            _eventsGrid.CellFormatting += (s, e) =>
            {
                var r = UiUtil.ItemAt<EventRow>(_eventsGrid, e.RowIndex);
                if (r == null) return;
                switch (r.KindCode)
                {
                    case "ban": e.CellStyle.BackColor = UiUtil.Red; break;
                    case "wouldban": e.CellStyle.BackColor = UiUtil.Yellow; break;
                    case "alert": e.CellStyle.BackColor = UiUtil.Orange; break;
                    case "success": e.CellStyle.BackColor = UiUtil.Green; break;
                    case "unban": e.CellStyle.BackColor = UiUtil.Blue; break;
                    case "ignored": case "noip": e.CellStyle.ForeColor = Appearance.Muted; break;
                }
            };
            var ctx = new ContextMenuStrip();
            ctx.Items.Add("Забанить IP", null, (s, e) => BanFromEvents());
            ctx.Items.Add("В чёрный список (навсегда)", null, (s, e) => { var ip = SelectedEventIp(); if (ip != null) AddToList("black", ip); });
            ctx.Items.Add("Разбанить IP", null, (s, e) => ReleaseFromEvents());
            ctx.Items.Add("IP в белый список", null, (s, e) => WhiteFromEvents());
            ctx.Items.Add("Копировать строки", null, (s, e) => CopySelected(_eventsGrid, (EventRow r) => $"{r.Time}\t{r.Kind}\t{r.Ip}\t{r.User}\t{r.Details}"));
            _eventsGrid.ContextMenuStrip = ctx;
            page.Controls.Add(_eventsGrid);
            page.Controls.Add(bar);
        }

        private void LoadEvents()
        {
            UiUtil.Bg(this, () => PipeClient.Call<List<LogEvent>>("events", PipeClient.Args("count", "5000")),
                list => { _events = list ?? new List<LogEvent>(); ShowEvents(); SetStatus($"Событий: {_events.Count}, обновлено {DateTime.Now:HH:mm:ss}"); }, Fail);
        }

        private void ShowEvents()
        {
            var kinds = EventFilters[Math.Max(0, _eventsKind.SelectedIndex)].Kinds;
            string f = _eventsFilter.Text.Trim();
            var rows = _events
                .Where(e => kinds == null || kinds.Contains(e.Kind))
                .Select(e => new EventRow(e))
                .Where(r => f.Length == 0 || (r.Ip + " " + r.User + " " + r.Details).IndexOf(f, StringComparison.OrdinalIgnoreCase) >= 0)
                .ToList();
            UiUtil.Rebind(_eventsGrid, rows, r => r.Id.ToString());
        }

        private string SelectedEventIp() => UiUtil.Selected<EventRow>(_eventsGrid).Select(r => r.Ip).FirstOrDefault(ip => !string.IsNullOrEmpty(ip));

        private void BanFromEvents()
        {
            string ip = SelectedEventIp();
            if (ip == null) return;
            BanDialog(ip, LoadEvents);
        }

        /// <summary>Снять бан и/или убрать из чёрного списка — что найдётся.</summary>
        private void ReleaseFromEvents()
        {
            string ip = SelectedEventIp();
            if (ip == null) return;
            if (!UiUtil.Confirm(this, English ? $"Unblock {ip} and remove it from the denylist?" : $"Разбанить {ip}?\n(снять бан и убрать из чёрного списка, если он там есть)")) return;
            UiUtil.Bg(this, () => PipeClient.Call<string>("release", PipeClient.Args("target", ip), 15000),
                msg => { SetStatus(ip + ": " + msg); LoadEvents(); });
        }

        private void BlackFromBans()
        {
            var sel = UiUtil.Selected<BanRow>(_bansGrid);
            if (sel.Count == 0) return;
            if (sel.Count == 1) { AddToList("black", sel[0].Target); return; }
            using (var p = new PromptForm("В чёрный список: " + sel.Count + " адр.", ("Комментарий", "", null)))
            {
                if (p.ShowDialog(this) != DialogResult.OK) return;
                string c = p[0];
                UiUtil.Bg(this, () =>
                {
                    var errors = new List<string>();
                    foreach (var r in sel)
                        try { PipeClient.Call("listAdd", PipeClient.Args("list", "black", "value", r.Target, "comment", c)); }
                        catch (Exception ex) { errors.Add(r.Target + ": " + ex.Message); }
                    return errors;
                }, errors =>
                {
                    if (errors.Count > 0) UiUtil.Info(this, "Не добавлены:\n" + string.Join("\n", errors));
                    SetStatus($"Добавлено в чёрный список: {sel.Count - errors.Count}");
                });
            }
        }

        private void WhiteFromEvents()
        {
            string ip = SelectedEventIp();
            if (ip == null) return;
            AddToList("white", ip);
        }

        // ============================== Списки ==============================

        private void BuildListsTab()
        {
            var page = Page("Списки", "lists");
            var inner = new TabControl { Dock = DockStyle.Fill };
            AddListPage(inner, "white", "Белый список",
                "Эти адреса никогда не банятся. Неудачные входы с них только пишутся в журнал.");
            AddListPage(inner, "trusted", "Доверенные серверы",
                "Серверы обмена и т.п. Никогда не банятся; если с них идут ошибки входа — придёт уведомление (например, у скрипта сменился пароль). " +
                "Добавляйте конкретные IP, а не подсеть хостера — в ней живут чужие серверы.");
            AddListPage(inner, "black", "Чёрный список",
                "Заблокированы всегда, независимо от попыток входа. Нельзя добавить адрес, пересекающийся с белым/доверенным списком или локальной сетью.");
            page.Controls.Add(inner);
        }

        private void AddListPage(TabControl inner, string name, string title, string hint)
        {
            var p = new TabPage(title) { Padding = new Padding(4), UseVisualStyleBackColor = true };
            var grid = UiUtil.MakeGrid();
            _listGrids[name] = grid;
            var bar = UiUtil.Toolbar(
                UiUtil.Btn("Добавить…", (s, e) => AddToList(name, "")),
                UiUtil.Btn("Удалить", (s, e) => RemoveFromList(name)),
                UiUtil.Btn("Обновить", (s, e) => LoadLists()));
            var lbl = new Label { Text = hint, Dock = DockStyle.Top, Height = 40, Padding = new Padding(6, 6, 6, 0), ForeColor = Appearance.Muted };
            p.Controls.Add(grid);
            p.Controls.Add(bar);
            p.Controls.Add(lbl);
            inner.TabPages.Add(p);
        }

        private void LoadLists()
        {
            UiUtil.Bg(this, () => PipeClient.Call<ListsData>("lists"), l =>
            {
                UiUtil.Rebind(_listGrids["white"], l.White.Select(e => new ListRow(e)).ToList(), r => r.Value);
                UiUtil.Rebind(_listGrids["trusted"], l.Trusted.Select(e => new ListRow(e)).ToList(), r => r.Value);
                UiUtil.Rebind(_listGrids["black"], l.Black.Select(e => new ListRow(e)).ToList(), r => r.Value);
                SetStatus($"Белый: {l.White.Count}, доверенные: {l.Trusted.Count}, чёрный: {l.Black.Count}");
            }, Fail);
        }

        private void AddToList(string list, string value)
        {
            string title = list == "white" ? "белый список" : list == "black" ? "чёрный список" : "доверенные";
            if (English) title = list=="white" ? "allowlist" : list=="black" ? "denylist" : "trusted servers";
            using (var p = new PromptForm(L("Добавить в ","Add to ") + title, (L("IP или подсеть (CIDR)","IP or subnet (CIDR)"), value, null), ("Комментарий", "", null)))
            {
                if (p.ShowDialog(this) != DialogResult.OK) return;
                string v = p[0], c = p[1];
                UiUtil.Bg(this, () => { PipeClient.Call("listAdd", PipeClient.Args("list", list, "value", v, "comment", c)); return true; },
                    _ => { SetStatus($"{v} добавлен в {title}"); if ((_tabs.SelectedTab?.Tag as string) == "lists") LoadLists(); });
            }
        }

        private void RemoveFromList(string list)
        {
            var sel = UiUtil.Selected<ListRow>(_listGrids[list]);
            if (sel.Count == 0 || !UiUtil.Confirm(this, L("Удалить из списка: ","Remove from list: ") + string.Join(", ", sel.Select(r => r.Value)) + "?")) return;
            UiUtil.Bg(this, () => { foreach (var r in sel) PipeClient.Call("listRemove", PipeClient.Args("list", list, "value", r.Value)); return true; },
                _ => LoadLists());
        }

        // ============================== Порты ==============================

        private void BuildPortsTab()
        {
            var page = Page("Порты", "ports");
            _portsOnlyOpen.CheckedChanged += (s, e) => ShowPorts();
            var bar = UiUtil.Toolbar(
                UiUtil.Btn("Сканировать", (s, e) => LoadPorts()),
                UiUtil.Btn("Закрыть извне", (s, e) => BlockPort(true)),
                UiUtil.Btn("Закрыть полностью", (s, e) => BlockPort(false)),
                UiUtil.Btn("Открыть обратно", (s, e) => UnblockPort()),
                _portsOnlyOpen);
            var legend = new Label
            {
                Dock = DockStyle.Top, Height = 40, Padding = new Padding(6, 6, 6, 0), ForeColor = Appearance.Muted,
                Text = "Красный — опасный порт открыт наружу, оранжевый — средний риск, жёлтый — открыт наружу, серый — закрыт или только локально. " +
                       "«Закрыть извне» блокирует всех, кроме локальных сетей, доверенных и белого списка. Служба не останавливается — только правило брандмауэра, откат одной кнопкой."
            };
            _portsGrid.CellFormatting += (s, e) =>
            {
                var r = UiUtil.ItemAt<PortRow>(_portsGrid, e.RowIndex);
                if (r == null) return;
                var p = r.Info;
                if (!p.LikelyOpen) { e.CellStyle.ForeColor = Appearance.Muted; if (!string.IsNullOrEmpty(p.BlockedBy)) e.CellStyle.BackColor = UiUtil.Blue; return; }
                e.CellStyle.BackColor = p.Risk == "high" ? UiUtil.Red : p.Risk == "medium" ? UiUtil.Orange : p.Risk == "info" ? UiUtil.Green : UiUtil.Yellow;
            };
            page.Controls.Add(_portsGrid);
            page.Controls.Add(bar);
            page.Controls.Add(legend);
        }

        private void LoadPorts()
        {
            SetStatus(L("Сканирование портов…","Scanning ports…"));
            UiUtil.Bg(this, () => PipeClient.Call<List<PortInfo>>("ports", null, 60000), list =>
            {
                _ports = list ?? new List<PortInfo>();
                ShowPorts();
                int open = _ports.Count(p => p.LikelyOpen), danger = _ports.Count(p => p.LikelyOpen && p.Risk == "high");
                SetStatus($"Слушающих портов: {_ports.Count}, открыто наружу: {open}, из них опасных: {danger}. Сканировано {DateTime.Now:HH:mm:ss}");
            }, Fail);
        }

        private void ShowPorts()
        {
            var rows = _ports.Where(p => !_portsOnlyOpen.Checked || p.LikelyOpen).Select(p => new PortRow(p)).ToList();
            UiUtil.Rebind(_portsGrid, rows, r => r.Protocol + r.Port + r.Info.Pid);
        }

        private void BlockPort(bool external)
        {
            var sel = UiUtil.Selected<PortRow>(_portsGrid).GroupBy(r => r.Protocol + ":" + r.Port).Select(g => g.First()).ToList();
            if (sel.Count == 0) return;
            int rdp = _lastStatus?.RdpPort ?? RdpProDefend.Service.Engine.ReadRdpPort();
            string what = string.Join(", ", sel.Select(r => r.Protocol + " " + r.Port));
            string warn = sel.Any(r => r.Port == rdp && r.Protocol == "TCP")
                ? "\n\n⚠ Среди выбранных — порт RDP. Если вы подключены не из локальной сети и не с доверенного/белого адреса, потеряете доступ!"
                : "";
            string mode = external ? "извне (локальные сети, доверенные и белый список останутся)" : "ПОЛНОСТЬЮ (в том числе для локальной сети)";
            if (English)
            {
                mode = external ? "externally (LAN, trusted and allowed clients remain)" : "for all clients, including LAN";
                if (warn.Length>0) warn="\nRDP selected. Remote access may be lost.";
            }
            if (!UiUtil.Confirm(this, L("Закрыть ","Block ")+$"{what} {mode}?{warn}")) return;
            UiUtil.Bg(this, () =>
            {
                foreach (var r in sel) PipeClient.Call("portBlock", PipeClient.Args("proto", r.Protocol, "port", r.Port.ToString(), "mode", external ? "ext" : "all"), 30000);
                return true;
            }, _ => LoadPorts());
        }

        private void UnblockPort()
        {
            var sel = UiUtil.Selected<PortRow>(_portsGrid).Where(r => !string.IsNullOrEmpty(r.Info.BlockedBy))
                .GroupBy(r => r.Protocol + ":" + r.Port).Select(g => g.First()).ToList();
            if (sel.Count == 0) { UiUtil.Info(this, "Выберите порт, закрытый через RDP Pro Defend (подсвечен голубым)."); return; }
            if (!UiUtil.Confirm(this, L("Удалить правило и открыть обратно: ","Remove rule and reopen: ") + string.Join(", ", sel.Select(r => r.Protocol + " " + r.Port)) + "?")) return;
            UiUtil.Bg(this, () =>
            {
                foreach (var r in sel) PipeClient.Call("portUnblock", PipeClient.Args("proto", r.Protocol, "port", r.Port.ToString()), 30000);
                return true;
            }, _ => LoadPorts());
        }

        // ============================== Настройки ==============================

        private void BuildSettingsTab()
        {
            var page = Page("Настройки", "settings");
            var bar = UiUtil.Toolbar(
                UiUtil.Btn("Сохранить", (s, e) => SaveSettings()),
                UiUtil.Btn("Отменить изменения", (s, e) => LoadSettings()),
                UiUtil.Btn("По умолчанию…", (s, e) =>
                {
                    if (UiUtil.Confirm(this, L("Заполнить настройки значениями по умолчанию? (сохранятся после нажатия «Сохранить»)","Load defaults? Click Save to apply.")))
                        ShowSettings(new Settings());
                }));
            page.Controls.Add(_props);
            page.Controls.Add(bar);
        }

        private void ShowSettings(Settings value) =>
            _props.SelectedObject = English ? (object)new EnglishSettings(value) : value;

        private void LoadSettings()
        {
            UiUtil.Bg(this, () => PipeClient.Call<Settings>("settings"), s => { ShowSettings(s); SetStatus(L("Настройки загружены","Settings loaded")); }, Fail);
        }

        private void SaveSettings()
        {
            var s = (_props.SelectedObject as EnglishSettings)?.Value ?? _props.SelectedObject as Settings;
            if (s==null) return;
            string json = Json.Serialize(s);
            UiUtil.Bg(this, () => { PipeClient.Call("saveSettings", PipeClient.Args("json", json)); return true; },
                _ => { SetStatus(L("Настройки сохранены ","Settings saved ") + DateTime.Now.ToString("HH:mm:ss")); LoadSettings(); });
        }

        // ============================== Доступ ==============================

        private void BuildAccessTab()
        {
            var page = Page("Доступ", "access");
            var bar = UiUtil.Toolbar(
                UiUtil.Btn("Добавить учётку или группу…", (s, e) => AddAdmin()),
                UiUtil.Btn("Убрать", (s, e) => RemoveAdmin()),
                UiUtil.Btn("Обновить", (s, e) => LoadAdmins()));
            var hint = new Label
            {
                Dock = DockStyle.Top, Height = 64, Padding = new Padding(6, 6, 6, 0), ForeColor = Appearance.Muted,
                Text = "Кому видна иконка в трее и доступно управление. У остальных пользователей сервера трей сразу закрывается — служба их не пускает (права на канал).\n" +
                       "Администраторы без повышения прав (UAC) сюда автоматически не попадают — добавьте их явно. Изменения действуют сразу, трей у пользователя появится при следующем входе."
            };
            page.Controls.Add(_adminsGrid);
            page.Controls.Add(bar);
            page.Controls.Add(hint);
        }

        private void LoadAdmins()
        {
            UiUtil.Bg(this, () => PipeClient.Call<List<AdminEntry>>("admins"),
                l => UiUtil.Rebind(_adminsGrid, (l ?? new List<AdminEntry>()).Select(a => new AdminRow(a)).ToList(), r => r.Sid), Fail);
        }

        private void AddAdmin()
        {
            using (var p = new PromptForm(L("Выдать доступ","Grant access"), (L("Учётка или группа (demo-user, DOMAIN\\user, Администраторы)","Account or group (DOMAIN\\user)"), "", null)))
            {
                if (p.ShowDialog(this) != DialogResult.OK) return;
                string n = p[0];
                UiUtil.Bg(this, () => { PipeClient.Call("adminAdd", PipeClient.Args("name", n)); return true; }, _ => LoadAdmins());
            }
        }

        private void RemoveAdmin()
        {
            var sel = UiUtil.Selected<AdminRow>(_adminsGrid);
            if (sel.Count == 0) return;
            if (!UiUtil.Confirm(this, L("Отозвать доступ: ","Revoke access: ") + string.Join(", ", sel.Select(a => a.Name)) + L("?\nЕсли уберёте себя, после закрытия панели снова открыть её сможете только запустив от администратора.","? Removing your own access will require running the panel as administrator."))) return;
            UiUtil.Bg(this, () => { foreach (var a in sel) PipeClient.Call("adminRemove", PipeClient.Args("sid", a.Sid)); return true; }, _ => LoadAdmins());
        }
    }
}
