using System;
using System.Collections.Generic;
using System.Drawing;
using System.Windows.Forms;
using Microsoft.Win32;

namespace RdpProDefend.Tray
{
    internal static class Appearance
    {
        private const string Key = @"HKEY_CURRENT_USER\Software\RdpProDefend";
        private static bool Read(string name, bool fallback)
        {
            try { return (int)Registry.GetValue(Key, name, fallback ? 1 : 0) != 0; } catch { return fallback; }
        }
        internal static bool Dark = Read("Dark", false);
        internal static bool English = Read("English", false);
        internal static bool Auto = Read("CheckReleases", true);
        internal static void Save()
        {
            Registry.SetValue(Key, "Dark", Dark ? 1 : 0);
            Registry.SetValue(Key, "English", English ? 1 : 0);
            Registry.SetValue(Key, "CheckReleases", Auto ? 1 : 0);
        }
        internal static string L(string ru, string en) => English ? en : ru;
        internal static Color Surface => Dark ? Color.FromArgb(30,40,55) : Color.White;
        internal static Color Canvas => Dark ? Color.FromArgb(17,25,38) : Color.FromArgb(240,244,249);
        internal static Color Ink => Dark ? Color.FromArgb(234,241,250) : Color.FromArgb(23,39,62);
        internal static Color Muted => Dark ? Color.FromArgb(178,195,216) : Color.FromArgb(76,98,124);
        internal static Color Accent => Dark ? Color.FromArgb(94,187,255) : Color.FromArgb(21,101,192);
        internal static Color Warning => Dark ? Color.Salmon : Color.Firebrick;
        internal static Color Good => Dark ? Color.Turquoise : Color.Teal;
        internal static string T(string ru)
        {
            if (!English || string.IsNullOrEmpty(ru)) return ru;
            if (Map.TryGetValue(ru, out var en)) return en;
            if (ru.StartsWith("Эти адреса")) return "Allowlisted addresses are exempt. Failed sign-ins are logged.";
            if (ru.StartsWith("Серверы обмена")) return "Trusted servers cannot be banned. Repeated failures raise an alert. Prefer individual addresses.";
            if (ru.StartsWith("Заблокированы всегда")) return "Permanent blocks cannot overlap trusted, local or allowlisted addresses.";
            if (ru.StartsWith("Красный —")) return "Red: high risk. Orange: medium risk. Yellow: potentially exposed. External blocking exempts LAN, trusted and allowed addresses.";
            if (ru.StartsWith("Кому видна")) return "Accounts and groups with permission to manage the service. Elevated administrators always have access.";
            return ru;
        }
        private static readonly Dictionary<string,string> Map = new Dictionary<string,string>
        {
            { "1 час", "1 hour" }, { "1 сутки", "1 day" }, { "7 дней", "7 days" },
            { "30 дней", "30 days" }, { "навсегда — в чёрный список", "Permanent — denylist" },
            { "Баны", "Blocks" },
            { "Журнал", "Events" },
            { "Списки", "Lists" },
            { "Порты", "Ports" },
            { "Настройки", "Settings" },
            { "Доступ", "Access" },
            { "Обновить", "Refresh" },
            { "Разбанить", "Unblock" },
            { "Разбанить и в белый список", "Unblock and allow" },
            { "Забанить вручную…", "Block manually…" },
            { "В чёрный список", "Denylist" },
            { "Импорт из RDPDefender…", "Import from RDPDefender…" },
            { "Поиск:", "Search:" },
            { "В чёрный список (навсегда)", "Block permanently" },
            { "Копировать адрес", "Copy address" },
            { "Автообновление", "Auto refresh" },
            { "Забанить IP", "Block IP" },
            { "Разбанить IP", "Unblock IP" },
            { "IP в белый список", "Allow IP" },
            { "Копировать строки", "Copy rows" },
            { "Белый список", "Allowlist" },
            { "Доверенные серверы", "Trusted servers" },
            { "Чёрный список", "Denylist" },
            { "Добавить…", "Add…" },
            { "Удалить", "Remove" },
            { "Сканировать", "Scan" },
            { "Закрыть извне", "Block externally" },
            { "Закрыть полностью", "Block all" },
            { "Открыть обратно", "Reopen" },
            { "Только открытые наружу", "Exposed only" },
            { "Сохранить", "Save" },
            { "Отменить изменения", "Discard changes" },
            { "По умолчанию…", "Defaults…" },
            { "Добавить учётку или группу…", "Add account or group…" },
            { "Убрать", "Remove" },
            { "Все события", "All events" },
            { "Неудачные входы", "Failed sign-ins" },
            { "Баны и разбаны", "Blocks and releases" },
            { "Был бы бан (наблюдение)", "Simulated blocks" },
            { "Успешные входы", "Successful sign-ins" },
            { "Без IP", "No IP" },
            { "Пропущенные (свои)", "Exempt" },
            { "Уведомления и инфо", "Alerts and info" },
            { "Адрес", "Address" },
            { "Тип", "Type" },
            { "Режим", "Mode" },
            { "Причина", "Reason" },
            { "Логины", "Accounts" },
            { "Попыток", "Attempts" },
            { "Забанен", "Blocked" },
            { "До", "Until" },
            { "Осталось", "Remaining" },
            { "Бан №", "Level" },
            { "Время", "Time" },
            { "Событие", "Event" },
            { "Логин", "Account" },
            { "Подробности", "Details" },
            { "IP / подсеть", "IP / subnet" },
            { "Комментарий", "Comment" },
            { "Добавлен", "Added" },
            { "Прото", "Protocol" },
            { "Порт", "Port" },
            { "Слушает", "Listening on" },
            { "Процесс (PID)", "Process (PID)" },
            { "Службы", "Services" },
            { "Брандмауэр", "Firewall" },
            { "Риск", "Risk" },
            { "Что это", "Description" },
            { "Учётная запись / группа", "Account / group" },
            { "ловушка", "trap" },
            { "строгий", "strict" },
            { "мягкий", "soft" },
            { "подсеть", "subnet" },
            { "вручную", "manual" },
            { "импорт", "import" },
            { "неудача", "failure" },
            { "вход", "sign-in" },
            { "БАН", "BLOCK" },
            { "был бы бан", "simulated" },
            { "разбан", "unblock" },
            { "внимание", "alert" },
            { "инфо", "info" },
            { "пропущен", "exempt" },
            { "без IP", "no IP" },
            { "Открыть панель", "Open dashboard" },
            { "Режим наблюдения (не банить, только журнал)", "Observe only (no new automatic blocks)" },
            { "Приостановить защиту", "Pause protection" },
            { "на 15 минут", "15 minutes" },
            { "на 1 час", "1 hour" },
            { "на 4 часа", "4 hours" },
            { "до ручного включения", "Until resumed" },
            { "▶ Возобновить защиту", "▶ Resume protection" },
            { "▶ Запустить службу", "▶ Start service" },
            { "Скрыть значок (служба продолжит работу)", "Hide icon (keep service running)" },
            { "Срок", "Duration" },
            { "Причина / комментарий", "Reason / comment" },
            { "IP или подсеть (192.0.2.4 или 192.0.2.0/24)", "IP or subnet (192.0.2.4 or 192.0.2.0/24)" },
            { "Забанить вручную", "Manual block" },
        };

        internal static void Apply(Control c)
        {
            if (c is TabPage page) { page.UseVisualStyleBackColor = false; page.Text = T(page.Text); }
            if (c is Label || c is CheckBox || c is Button) c.Text = T(c.Text);
            c.ForeColor = Ink;
            c.BackColor = c is Form || c is TabPage ? Canvas : Surface;
            if (c is Button b) { b.FlatStyle = FlatStyle.Flat; b.FlatAppearance.BorderColor = Muted; }
            if (c is TabControl tabs)
            {
                if (tabs.DrawMode != TabDrawMode.OwnerDrawFixed)
                {
                    tabs.DrawMode = TabDrawMode.OwnerDrawFixed;
                    tabs.DrawItem += (_,e) =>
                    {
                        if (e.Index < 0 || e.Index >= tabs.TabCount) return;
                        var selected = tabs.SelectedIndex == e.Index;
                        using (var fill = new SolidBrush(selected ? Surface : Canvas)) e.Graphics.FillRectangle(fill, e.Bounds);
                        TextRenderer.DrawText(e.Graphics, tabs.TabPages[e.Index].Text, tabs.Font, e.Bounds,
                            selected ? Accent : Muted, TextFormatFlags.HorizontalCenter | TextFormatFlags.VerticalCenter);
                    };
                }
            }
            if (c is DataGridView g)
            {
                g.BackgroundColor = Canvas;
                g.GridColor = Canvas;
                g.EnableHeadersVisualStyles = false;
                g.ColumnHeadersDefaultCellStyle.BackColor = Canvas;
                g.ColumnHeadersDefaultCellStyle.ForeColor = Ink;
                g.DefaultCellStyle.BackColor = Surface;
                g.DefaultCellStyle.ForeColor = Ink;
                return;
            }
            if (c is PropertyGrid p)
            {
                p.ViewBackColor = p.HelpBackColor = Surface;
                p.ViewForeColor = p.HelpForeColor = p.CategoryForeColor = Ink;
                p.LineColor = Canvas;
                return;
            }
            if (c.ContextMenuStrip != null) StyleMenu(c.ContextMenuStrip.Items);
            if (c is ToolStrip strip)
            {
                strip.Renderer = new PlainRenderer();
                StyleMenu(strip.Items);
                return;
            }
            foreach (Control child in c.Controls) Apply(child);
        }
        private sealed class PlainRenderer : ToolStripProfessionalRenderer
        {
            protected override void OnRenderToolStripBackground(ToolStripRenderEventArgs e)
            { e.Graphics.Clear(Surface); }
            protected override void OnRenderButtonBackground(ToolStripItemRenderEventArgs e)
            { if (e.Item.Selected) e.Graphics.FillRectangle(Brushes.SteelBlue, new Rectangle(Point.Empty, e.Item.Size)); }
            protected override void OnRenderItemText(ToolStripItemTextRenderEventArgs e)
            { e.TextColor = e.Item.Selected && e.Item is ToolStripButton ? Color.White : e.Item.ForeColor; base.OnRenderItemText(e); }
        }
        internal static void StyleMenu(ToolStripItemCollection items)
        {
            foreach (ToolStripItem item in items)
            {
                if (item is ToolStripControlHost host) { Apply(host.Control); continue; }
                item.Text = T(item.Text);
                if (!(item.Owner is ToolStripDropDown)) item.ForeColor = Ink;
                if (item is ToolStripMenuItem menu && menu.HasDropDownItems) StyleMenu(menu.DropDownItems);
            }
        }
    }
}
