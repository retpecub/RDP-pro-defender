using System;
using System.ComponentModel;
using System.Linq;
using RdpProDefend.Common;

namespace RdpProDefend.Tray
{
    // Строки таблиц: DisplayName = заголовок колонки, Browsable(false) = скрытое поле

    public class BanRow
    {
        public BanRow(BanEntry b)
        {
            Entry = b;
            Target = b.Target;
            Kind = b.IsSubnet ? Appearance.T("подсеть") : "IP";
            Mode = Appearance.T(ModeTitle(b.Mode));
            Reason = b.Reason;
            Users = string.Join(", ", b.Users ?? new System.Collections.Generic.List<string>());
            Attempts = b.Attempts;
            Created = b.CreatedUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm:ss");
            Until = b.ExpiresUtc.HasValue ? b.ExpiresUtc.Value.ToLocalTime().ToString("dd.MM.yyyy HH:mm") : "навсегда";
            Left = UiUtil.Left(b.ExpiresUtc);
            Level = b.Level;
        }

        public static string ModeTitle(string m)
        {
            switch (m)
            {
                case "trap": return "ловушка";
                case "strict": return "строгий";
                case "soft": return "мягкий";
                case "subnet": return "подсеть";
                case "manual": return "вручную";
                case "import": return "импорт";
                default: return m;
            }
        }

        [Browsable(false)] public BanEntry Entry { get; }
        [DisplayName("Адрес")] public string Target { get; }
        [DisplayName("Тип")] public string Kind { get; }
        [DisplayName("Режим")] public string Mode { get; }
        [DisplayName("Причина")] public string Reason { get; }
        [DisplayName("Логины")] public string Users { get; }
        [DisplayName("Попыток")] public int Attempts { get; }
        [DisplayName("Забанен")] public string Created { get; }
        [DisplayName("До")] public string Until { get; }
        [DisplayName("Осталось")] public string Left { get; }
        [DisplayName("Бан №")] public int Level { get; }
    }

    public class EventRow
    {
        public EventRow(LogEvent e)
        {
            Id = e.Id;
            KindCode = e.Kind;
            Time = e.TimeUtc.ToLocalTime().ToString("dd.MM HH:mm:ss");
            Kind = Appearance.T(KindTitle(e.Kind));
            Ip = e.Ip;
            User = e.User;
            Details = e.Details;
        }

        public static string KindTitle(string k)
        {
            switch (k)
            {
                case "fail": return "неудача";
                case "success": return "вход";
                case "ban": return "БАН";
                case "wouldban": return "был бы бан";
                case "unban": return "разбан";
                case "alert": return "внимание";
                case "info": return "инфо";
                case "ignored": return "пропущен";
                case "noip": return "без IP";
                default: return k;
            }
        }

        [Browsable(false)] public long Id { get; }
        [Browsable(false)] public string KindCode { get; }
        [DisplayName("Время")] public string Time { get; }
        [DisplayName("Событие")] public string Kind { get; }
        [DisplayName("IP")] public string Ip { get; }
        [DisplayName("Логин")] public string User { get; }
        [DisplayName("Подробности")] public string Details { get; }
    }

    public class ListRow
    {
        public ListRow(ListEntry e)
        {
            Value = e.Value;
            Comment = e.Comment;
            Added = e.AddedUtc == default(DateTime) ? "" : e.AddedUtc.ToLocalTime().ToString("dd.MM.yyyy HH:mm");
        }

        [DisplayName("IP / подсеть")] public string Value { get; }
        [DisplayName("Комментарий")] public string Comment { get; }
        [DisplayName("Добавлен")] public string Added { get; }
    }

    public class PortRow
    {
        public PortRow(PortInfo p)
        {
            Info = p;
            Protocol = p.Protocol;
            Port = p.Port;
            Address = p.LoopbackOnly ? "локально" : p.LocalAddress;
            Process = p.Process + (p.Pid > 0 ? " (" + p.Pid + ")" : "");
            Services = p.Services;
            Firewall = p.Firewall;
            Risk = p.LoopbackOnly ? "" :
                   p.Risk == "high" ? "ВЫСОКИЙ" : p.Risk == "medium" ? "средний" : p.Risk == "info" ? "инфо" : "";
            RiskText = p.RiskText;
        }

        [Browsable(false)] public PortInfo Info { get; }
        [DisplayName("Прото")] public string Protocol { get; }
        [DisplayName("Порт")] public int Port { get; }
        [DisplayName("Слушает")] public string Address { get; }
        [DisplayName("Процесс (PID)")] public string Process { get; }
        [DisplayName("Службы")] public string Services { get; }
        [DisplayName("Брандмауэр")] public string Firewall { get; }
        [DisplayName("Риск")] public string Risk { get; }
        [DisplayName("Что это")] public string RiskText { get; }
    }

    public class AdminRow
    {
        public AdminRow(AdminEntry a) { Name = a.Name; Sid = a.Sid; }
        [DisplayName("Учётная запись / группа")] public string Name { get; }
        [DisplayName("SID")] public string Sid { get; }
    }
}
