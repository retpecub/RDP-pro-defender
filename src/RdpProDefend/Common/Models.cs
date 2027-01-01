using System;
using System.Collections.Generic;
using System.ComponentModel;

namespace RdpProDefend.Common
{
    public static class AppInfo
    {
        public const string Name = "RDP Pro Defend";
        public const string ServiceName = "RdpProDefend";
        public const string PipeName = "RdpProDefend.Pipe";
        public const string FirewallGroup = "RdpProDefend";
        public const string RunKeyName = "RdpProDefendTray";

        public static string Version => typeof(AppInfo).Assembly.GetName().Version.ToString(3);

        public static string DataDir =>
            System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "RdpProDefend");

        public static string InstallDir =>
            System.IO.Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "RdpProDefend");
    }

    /// <summary>Настройки службы. Редактируются в GUI через PropertyGrid.</summary>
    public class Settings
    {
        // ---------- Общие ----------
        [Category("1. Общие"), DisplayName("Автобан (выкл = режим наблюдения)"),
         Description("Выключено — режим наблюдения: служба ничего не банит сама, а пишет в журнал «был бы бан». Действующие баны, ручные баны и чёрный список работают. По умолчанию на новой установке выключено.")]
        public bool ProtectionEnabled { get; set; } = false;

        /// <summary>Защита приостановлена: все баны и чёрный список сняты из брандмауэра.</summary>
        [Browsable(false)]
        public bool Paused { get; set; }

        /// <summary>До какого времени приостановлена (null — до ручного возобновления).</summary>
        [Browsable(false)]
        public DateTime? PausedUntilUtc { get; set; }

        [Category("1. Общие"), DisplayName("Не банить локальные сети"),
         Description("10.0.0.0/8, 172.16.0.0/12, 192.168.0.0/16, 100.64.0.0/10, 127.0.0.0/8, 169.254.0.0/16 и приватные IPv6 никогда не банятся.")]
        public bool NeverBanPrivate { get; set; } = true;

        [Category("1. Общие"), DisplayName("Не банить IP с успешным входом, часов"),
         Description("Если с IP был успешный вход по RDP (событие 4624, тип 10), этот IP не банится автоматически столько часов. 0 — отключить.")]
        public int ExemptAfterSuccessHours { get; set; } = 12;

        [Category("1. Общие"), DisplayName("Разбор истории при старте, минут"),
         Description("При запуске службы прочитать неудачные входы за последние N минут из журнала Security и сразу забанить активных атакующих. 0 — отключить.")]
        public int StartupScanMinutes { get; set; } = 60;

        [Category("1. Общие"), DisplayName("Размер журнала RdpCoreTS, МБ"),
         Description("При старте служба увеличивает журнал Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational до этого размера (по умолчанию в Windows 1 МБ). 0 — не трогать.")]
        public int RdpCoreTsLogSizeMb { get; set; } = 50;

        [Category("1. Общие"), DisplayName("Хранить файлы журнала, дней")]
        public int LogRetentionDays { get; set; } = 30;

        // ---------- Ловушки ----------
        [Category("2. Ловушки"), DisplayName("Логины-ловушки"),
         Description("Попытка входа под любым из этих логинов (через запятую, регистр не важен) — мгновенный бан по строгим срокам. Если вы сами входите извне под одним из них — уберите его из списка.")]
        public string TrapUsernames { get; set; } =
            "administrator, администратор, admin, админ, administrador, root, user, test, test1, guest, гость, " +
            "1c, 1c_user, usr1cv8, admin1c, glavbuh, buh, manager, setevik, scanner, support, backup, sa, owner, server, ftp";

        // ---------- Строгий режим ----------
        [Category("3. Строгий режим (логин не существует)"), DisplayName("Попыток до бана"),
         Description("Неудачные входы под несуществующими логинами (SubStatus 0xC0000064 или логина нет среди локальных учёток).")]
        public int StrictMaxAttempts { get; set; } = 3;

        [Category("3. Строгий режим (логин не существует)"), DisplayName("Окно подсчёта, минут")]
        public int StrictWindowMinutes { get; set; } = 30;

        [Category("3. Строгий режим (логин не существует)"), DisplayName("Сроки бана по эскалации, минут"),
         Description("Через запятую: 1-й бан, 2-й, 3-й... 0 — навсегда. После последнего значения используется последнее.")]
        public string StrictBanDurations { get; set; } = "1440, 10080, 0";

        // ---------- Мягкий режим ----------
        [Category("4. Мягкий режим (реальная учётка)"), DisplayName("Попыток до бана"),
         Description("Неверный пароль к существующей учётке. Это может быть сотрудник, поэтому порог выше, а бан короче.")]
        public int SoftMaxAttempts { get; set; } = 10;

        [Category("4. Мягкий режим (реальная учётка)"), DisplayName("Окно подсчёта, минут")]
        public int SoftWindowMinutes { get; set; } = 30;

        [Category("4. Мягкий режим (реальная учётка)"), DisplayName("Сроки бана по эскалации, минут"),
         Description("Через запятую: 1-й бан, 2-й, 3-й... 0 — навсегда.")]
        public string SoftBanDurations { get; set; } = "15, 60, 1440";

        [Category("4. Мягкий режим (реальная учётка)"), DisplayName("Попытки без логина считать мягкими"),
         Description("Событие 140 (RdpCoreTS) содержит IP, но не логин. Если включено — такие попытки идут по мягким порогам, иначе по строгим.")]
        public bool UnknownUserIsSoft { get; set; } = true;

        [Category("4. Мягкий режим (реальная учётка)"), DisplayName("Доп. известные логины"),
         Description("Через запятую. Логины, которые считать реальными, даже если их нет среди локальных учёток (например, доменные).")]
        public string ExtraKnownUsers { get; set; } = "";

        // ---------- Эскалация ----------
        [Category("5. Эскалация"), DisplayName("Сброс истории банов, дней"),
         Description("Если IP не банился столько дней, эскалация для него начинается заново.")]
        public int EscalationResetDays { get; set; } = 30;

        // ---------- Подсети ----------
        [Category("6. Бан подсети"), DisplayName("Включено"),
         Description("Банить всю подсеть, если из неё атакует несколько разных IP. Подсеть не банится, если в ней есть доверенный/белый адрес.")]
        public bool SubnetBanEnabled { get; set; } = true;

        [Category("6. Бан подсети"), DisplayName("Разных IP до бана подсети")]
        public int SubnetDistinctIps { get; set; } = 5;

        [Category("6. Бан подсети"), DisplayName("Окно подсчёта, минут")]
        public int SubnetWindowMinutes { get; set; } = 10;

        [Category("6. Бан подсети"), DisplayName("Префикс IPv4"),
         Description("24 = /24 (256 адресов).")]
        public int SubnetPrefixV4 { get; set; } = 24;

        [Category("6. Бан подсети"), DisplayName("Сроки бана подсети, минут"),
         Description("Через запятую по эскалации. 0 — навсегда.")]
        public string SubnetBanDurations { get; set; } = "1440, 10080, 0";

        // ---------- Уведомления ----------
        [Category("7. Уведомления в трее"), DisplayName("Успешный вход извне"),
         Description("Всплывающее уведомление при успешном RDP-входе с внешнего (не локального и не доверенного) IP.")]
        public bool NotifyExternalLogin { get; set; } = true;

        [Category("7. Уведомления в трее"), DisplayName("Перебор пароля к реальной учётке")]
        public bool NotifyKnownUserBan { get; set; } = true;

        [Category("7. Уведомления в трее"), DisplayName("Ошибки входа с доверенных IP, порог"),
         Description("Если с доверенного сервера за 10 минут пришло столько неудачных входов — уведомить (например, сломался пароль у скрипта обмена). 0 — не уведомлять.")]
        public int TrustedFailNotifyThreshold { get; set; } = 10;

        // ---------- Служебное ----------
        [Browsable(false)]
        public List<string> AdminSids { get; set; } = new List<string>();

        /// <summary>SID-ы установщиков MSI, уже добавленные в доступ (чтобы не возвращать отозванный доступ при перезапуске).</summary>
        [Browsable(false)]
        public List<string> AppliedInstallerSids { get; set; } = new List<string>();
    }

    public class ListEntry
    {
        public string Value { get; set; }      // IP или CIDR
        public string Comment { get; set; }
        public DateTime AddedUtc { get; set; }
    }

    public class ListsData
    {
        public List<ListEntry> White { get; set; } = new List<ListEntry>();
        public List<ListEntry> Black { get; set; } = new List<ListEntry>();
        public List<ListEntry> Trusted { get; set; } = new List<ListEntry>();
    }

    public class BanEntry
    {
        public string Target { get; set; }        // IP или CIDR
        public bool IsSubnet { get; set; }
        public string Reason { get; set; }
        public string Mode { get; set; }          // trap / strict / soft / subnet / manual / import
        public int Attempts { get; set; }
        public List<string> Users { get; set; } = new List<string>();
        public DateTime CreatedUtc { get; set; }
        public DateTime? ExpiresUtc { get; set; } // null = навсегда
        public int Level { get; set; }            // номер бана по эскалации (1..)
        public DateTime LastAttemptUtc { get; set; }
    }

    public class BanHistory
    {
        // Count is the last displayed level. Old untyped counts cannot prove a strict ban.
        public int Count { get; set; }
        public int StrictCount { get; set; }
        public DateTime? LastStrictUtc { get; set; }
        public int SoftCount { get; set; }
        public DateTime? LastSoftUtc { get; set; }
        public DateTime LastBanUtc { get; set; }
    }

    public class PortBlock
    {
        public string Protocol { get; set; }      // TCP / UDP
        public int Port { get; set; }
        public bool ExternalOnly { get; set; }    // true = LAN и доверенные остаются
        public DateTime CreatedUtc { get; set; }
    }

    public class StateData
    {
        public DateTime? CountFailuresFromUtc { get; set; }
        public List<BanEntry> Bans { get; set; } = new List<BanEntry>();
        public Dictionary<string, BanHistory> History { get; set; } = new Dictionary<string, BanHistory>();
        public List<PortBlock> PortBlocks { get; set; } = new List<PortBlock>();
        public Dictionary<string, DateTime> RecentSuccess { get; set; } = new Dictionary<string, DateTime>();
    }

    public class LogEvent
    {
        public long Id { get; set; }
        public DateTime TimeUtc { get; set; }
        public string Kind { get; set; }      // fail / success / ban / unban / alert / info / ignored
        public string Ip { get; set; }
        public string User { get; set; }
        public string Details { get; set; }
    }

    public class AlertItem
    {
        public long Id { get; set; }
        public DateTime TimeUtc { get; set; }
        public string Title { get; set; }
        public string Text { get; set; }
        public bool Critical { get; set; }
    }

    public class StatusInfo
    {
        public string Version { get; set; }
        public bool ProtectionEnabled { get; set; }
        public bool Paused { get; set; }
        public DateTime? PausedUntilUtc { get; set; }
        public DateTime StartedUtc { get; set; }
        public int ActiveBans { get; set; }
        public int SubnetBans { get; set; }
        public int BlacklistCount { get; set; }
        public int FailsLastHour { get; set; }
        public int BansLastHour { get; set; }
        public int WouldBanLastHour { get; set; }
        public bool HourTruncated { get; set; }
        public int RdpPort { get; set; }
        public int FirewallRules { get; set; }
        public string FirewallError { get; set; }
        public bool WatchSecurity { get; set; }
        public bool WatchRdpCoreTs { get; set; }
        public List<AlertItem> Alerts { get; set; } = new List<AlertItem>();
    }

    public class PortInfo
    {
        public string Protocol { get; set; }
        public string LocalAddress { get; set; }
        public int Port { get; set; }
        public int Pid { get; set; }
        public string Process { get; set; }
        public string ProcessPath { get; set; }
        public string Services { get; set; }
        public bool LoopbackOnly { get; set; }
        public string Firewall { get; set; }     // текстовое состояние
        public bool LikelyOpen { get; set; }      // есть разрешающее правило и нет нашего блока
        public string Risk { get; set; }          // high / medium / info / ""
        public string RiskText { get; set; }
        public string BlockedBy { get; set; }     // "" / "ext" / "all"
    }

    public class AdminEntry
    {
        public string Sid { get; set; }
        public string Name { get; set; }
    }

    public class PipeRequest
    {
        public string Cmd { get; set; }
        public Dictionary<string, string> Args { get; set; } = new Dictionary<string, string>();
    }

    public class PipeResponse
    {
        public bool Ok { get; set; }
        public string Error { get; set; }
        public string Payload { get; set; }
    }
}
