using System;
using System.Collections.Generic;
using System.Linq;
using System.Net.Sockets;
using RdpProDefend.Common;
using RdpProDefend.Service;

/// <summary>
/// Прогон синтетических сценариев с документационными IP (RFC 5737) через движок без Windows-зависимостей.
/// </summary>
internal static partial class Tests
{
    private static int _fail, _ok;

    private static void Check(bool cond, string name)
    {
        if (cond) { _ok++; Console.WriteLine("  OK   " + name); }
        else { _fail++; Console.WriteLine("  FAIL " + name); }
    }

    private static DateTime _t = DateTime.UtcNow;
    private static DateTime Next(double sec = 1) => _t = _t.AddSeconds(sec);

    private static RawEvent F(string ip, string user, uint sub = 0xC0000064, int lt = 3) =>
        new RawEvent { Kind = RawKind.Fail4625, TimeUtc = Next(), IpText = ip, User = user, SubStatus = sub, LogonType = lt, Workstation = "-" };

    private static RawEvent E140(string ip, DateTime? at = null) =>
        new RawEvent { Kind = RawKind.Fail140, TimeUtc = at ?? Next(), IpText = ip };

    private static Engine NewEngine(Action<Settings> tweak = null)
    {
        var s = new Settings { ProtectionEnabled = true };
        tweak?.Invoke(s);
        var lists = new ListsData();
        foreach (var ip in new[] { "192.0.2.148", "192.0.2.158", "203.0.113.54", "203.0.113.72" })
            lists.Trusted.Add(new ListEntry { Value = ip, Comment = "доверенный тестовый клиент" });
        var e = new Engine();
        e.TestInit(s, lists, new StateData(), new[] { "demo-user", "demo-sync", "demo-staff2", "demo-staff3", "demo-import", "Администратор" });
        return e;
    }

    [STAThread]
    private static int Main(string[] args)
    {
        Console.OutputEncoding = System.Text.Encoding.UTF8;
        if (args.Length == 1) return VerifyMsi(args[0]);
        Features();

        Console.WriteLine("Cidr / IpUtil");
        Cidr.TryParse("198.51.100.120/24", out var c24);
        Check(c24.ToString() == "198.51.100.0/24", "нормализация CIDR");
        Check(c24.Contains(System.Net.IPAddress.Parse("198.51.100.5")) && !c24.Contains(System.Net.IPAddress.Parse("203.0.113.5")), "Contains");
        Check(IpUtil.TryParseEventIp("::ffff:203.0.113.92", out var mapped) && mapped.ToString() == "203.0.113.92", "IPv4-mapped IPv6");
        Check(!IpUtil.TryParseEventIp("-", out _), "'-' — не IP");
        Check(IpUtil.IsPrivate(System.Net.IPAddress.Parse("192.168.1.10")) && !IpUtil.IsPrivate(System.Net.IPAddress.Parse("192.0.2.148")), "IsPrivate");
        Cidr.TryParse("192.0.2.148", out var trusted1);
        var compl = IpUtil.Complement(IpUtil.PrivateCidrs.Concat(new[] { trusted1 }), AddressFamily.InterNetwork);
        Check(compl.Contains("192.0.2.147-192.0.2.149") == false && compl.Any(r => r.EndsWith("-192.0.2.147")) && compl.Any(r => r.StartsWith("192.0.2.149-")),
              "закрытие порта «извне» оставляет дырку под доверенный IP");
        Check(!compl.Any(r => r.StartsWith("10.") || r.StartsWith("192.168.")), "закрытие порта «извне» не трогает LAN");

        Console.WriteLine("\nСценарий 1: распределённый перебор АДМИНИСТРАТОР с 198.51.100.110–129");
        var e = NewEngine();
        for (int i = 110; i <= 129; i++)
            for (int k = 0; k < 4; k++) e.TestFeed(F("198.51.100." + i, "АДМИНИСТРАТОР"));
        var bans = e.TestBans;
        Check(bans.Any(b => b.Target == "198.51.100.110" && b.Mode == "trap"), "первый IP забанен как ловушка с 1-й попытки");
        Check(bans.Any(b => b.Target == "198.51.100.0/24" && b.IsSubnet), "подсеть /24 забанена");
        Check(bans.Count(b => !b.IsSubnet && b.Target.StartsWith("198.51.100.")) == 5, "отдельно забанено ровно 5 IP, остальные покрыты подсетью");
        var fails = e.TestEvents.Count(x => x.Kind == "fail" && !x.Details.Contains("уже забанен"));
        Check(fails == 5, $"учтено 5 попыток до бана подсети (синтетический сценарий), факт: {fails}");
        Check(e.TestBans.First(b => b.Target == "198.51.100.110").ExpiresUtc.Value > DateTime.UtcNow.AddHours(23), "бан ловушки — сутки");

        Console.WriteLine("\nСценарий 2: сотрудник ошибся логином, IP пустой (demo.employee)");
        e = NewEngine();
        for (int k = 0; k < 8; k++) e.TestFeed(F("-", "demo.employee", 0xC0000064));
        e.TestFlushAll();
        Check(e.TestBans.Count == 0, "без IP — никого не баним");
        Check(e.TestEvents.Count(x => x.Kind == "noip") == 8, "8 записей «без IP» в журнале");

        Console.WriteLine("\nСценарий 3: тестовый доверенный клиент (192.0.2.148), логин demo-sync, 18 попыток за 16 сек");
        e = NewEngine();
        for (int k = 0; k < 18; k++) e.TestFeed(F("192.0.2.148", "demo-sync", 0xC000006A));
        Check(e.TestBans.Count == 0, "доверенный сервер не забанен");
        Check(e.TestAlerts.Count(a => a.Title.Contains("доверенного")) == 1, "одно уведомление «ошибки входа с доверенного адреса»");

        Console.WriteLine("\nСценарий 4: атака из подсети с доверенным тестовым клиентом (192.0.2.x)");
        e = NewEngine();
        for (int i = 1; i <= 8; i++)
            for (int k = 0; k < 3; k++) e.TestFeed(F("192.0.2." + i, "buhgalter" + k, 0xC0000064));
        Check(!e.TestBans.Any(b => b.IsSubnet), "подсеть 192.0.2.0/24 НЕ забанена (там доверенные серверы)");
        Check(e.TestBans.Count(b => !b.IsSubnet) == 8, "но каждый атакующий IP забанен по отдельности");

        Console.WriteLine("\nСценарий 5: несуществующий логин — строгий режим, эскалация");
        e = NewEngine();
        e.TestFeed(F("203.0.113.5", "glavbuh2")); e.TestFeed(F("203.0.113.5", "glavbuh3"));
        Check(e.TestBans.Count == 0, "2 попытки — ещё не бан");
        e.TestFeed(F("203.0.113.5", "glavbuh4"));
        var b5 = e.TestBans.SingleOrDefault();
        Check(b5 != null && b5.Mode == "strict" && b5.Level == 1, "3-я попытка — строгий бан №1");
        e.TestExecute("unban", PipeClient.Args("target", "203.0.113.5"));
        for (int k = 0; k < 3; k++) e.TestFeed(F("203.0.113.5", "x" + k));
        b5 = e.TestBans.SingleOrDefault();
        Check(b5 != null && b5.Level == 2 && b5.ExpiresUtc.Value > DateTime.UtcNow.AddDays(6), "повторный бан — №2, неделя");

        Console.WriteLine("\nСценарий 6: подбор пароля к реальной учётке demo-user — мягкий режим");
        e = NewEngine();
        for (int k = 0; k < 9; k++) e.TestFeed(F("203.0.113.6", "demo-user", 0xC000006A));
        Check(e.TestBans.Count == 0, "9 ошибок пароля — не бан (может быть сотрудник)");
        e.TestFeed(F("203.0.113.6", "demo-user", 0xC000006A));
        var b6 = e.TestBans.SingleOrDefault();
        Check(b6 != null && b6.Mode == "soft" && b6.ExpiresUtc.Value < DateTime.UtcNow.AddMinutes(16), "10-я — мягкий бан на 15 минут");
        Check(e.TestAlerts.Any(a => a.Title.Contains("реальной учётке")), "уведомление о переборе пароля к реальной учётке");

        Console.WriteLine("\nСценарий 7: события 4625 и 140 об одной попытке — не считаем дважды");
        e = NewEngine(s => s.StrictMaxAttempts = 3);
        var t1 = Next();
        e.TestFeed(new RawEvent { Kind = RawKind.Fail4625, TimeUtc = t1, IpText = "203.0.113.7", User = "zzz1", SubStatus = 0xC0000064 });
        e.TestFeed(E140("203.0.113.7", t1.AddSeconds(1)));
        var t2 = Next(5);
        e.TestFeed(E140("203.0.113.7", t2));
        e.TestFeed(new RawEvent { Kind = RawKind.Fail4625, TimeUtc = t2.AddMilliseconds(500), IpText = "203.0.113.7", User = "zzz2", SubStatus = 0xC0000064 });
        e.TestFlushAll();
        Check(e.TestBans.Count == 0, "2 реальные попытки (4 события) — до бана не дошло");
        Check(e.TestEvents.Count(x => x.Kind == "fail") == 2, "в журнале ровно 2 неудачные попытки");

        Console.WriteLine("\nСценарий 8: 4625 без IP не передаёт логин событию 140");
        e = NewEngine();
        var t3 = Next();
        e.TestFeed(new RawEvent { Kind = RawKind.Fail4625, TimeUtc = t3, IpText = "-", User = "administrator", SubStatus = 0xC0000064 });
        e.TestFeed(E140("203.0.113.8", t3.AddSeconds(1)));
        e.TestFlushAll();
        Check(e.TestBans.Count == 0 && e.TestEvents.Any(x => x.Kind == "noip"), "нет бана по чужому логину");
        Check(e.TestEvents.Count(x => x.Kind == "fail" && x.Ip == "203.0.113.8" && string.IsNullOrEmpty(x.User)) == 1, "140 учитывается самостоятельно");

        Console.WriteLine("\nСценарий 9: списки");
        e = NewEngine();
        bool threw = false;
        try { e.TestExecute("listAdd", PipeClient.Args("list", "black", "value", "192.0.2.0/24", "comment", "")); } catch { threw = true; }
        Check(threw, "чёрный список не принимает подсеть с доверенным сервером");
        e.TestFeed(F("203.0.113.9", "admin"));
        Check(e.TestBans.Any(b => b.Target == "203.0.113.9"), "203.0.113.9 забанен");
        e.TestExecute("listAdd", PipeClient.Args("list", "white", "value", "203.0.113.9", "comment", "офис"));
        Check(!e.TestBans.Any(b => b.Target == "203.0.113.9"), "добавление в белый список снимает бан");
        e.TestFeed(F("203.0.113.9", "admin"));
        Check(!e.TestBans.Any(), "белый список больше не банится");
        e.TestExecute("listAdd", PipeClient.Args("list", "black", "value", "198.51.100.0/24", "comment", "тест"));
        Check(e.TestFirewallEntries.Contains("198.51.100.0/24"), "чёрный список попадает в правила брандмауэра");
        threw = false;
        try { e.TestExecute("ban", PipeClient.Args("target", "192.168.1.5", "minutes", "60")); } catch { threw = true; }
        Check(threw, "ручной бан локального адреса запрещён");

        Console.WriteLine("\nСценарий 10: локальная сеть и успешный вход");
        e = NewEngine();
        for (int k = 0; k < 20; k++) e.TestFeed(F("192.168.0.50", "administrator"));
        Check(e.TestBans.Count == 0, "LAN не банится даже за ловушку");
        e.TestFeed(new RawEvent { Kind = RawKind.Success4624, TimeUtc = Next(), IpText = "203.0.113.77", User = "demo-user", LogonType = 10 });
        Check(e.TestAlerts.Any(a => a.Title.Contains("Успешный вход")), "уведомление об успешном входе извне");
        for (int k = 0; k < 5; k++) e.TestFeed(F("203.0.113.77", "demo-user", 0xC000006A));
        e.TestFeed(F("203.0.113.77", "admin"));
        Check(e.TestBans.Count == 0, "IP с недавним успешным входом не банится");

        Console.WriteLine("\nСценарий 11: автобан выключен");
        e = NewEngine(s => s.ProtectionEnabled = false);
        for (int k = 0; k < 10; k++) e.TestFeed(F("203.0.113.11", "admin"));
        Check(e.TestBans.Count == 0 && e.TestEvents.Count(x => x.Kind == "fail") == 10, "без банов, все попытки в журнале");
        Check(e.TestEvents.Count(x => x.Kind == "wouldban" && x.Ip == "203.0.113.11") == 1, "режим наблюдения: одна запись «был бы бан» (без спама)");
        e = NewEngine(s => s.ProtectionEnabled = false);
        for (int i = 110; i <= 120; i++) e.TestFeed(F("198.51.100." + i, "administrator"));
        Check(e.TestEvents.Any(x => x.Kind == "wouldban" && x.Ip == "198.51.100.0/24"), "режим наблюдения: виден «был бы бан» подсети");
        Check(e.TestFirewallEntries.Count == 0, "режим наблюдения: в брандмауэр ничего не уходит");

        Console.WriteLine("\nСценарий 12: пауза");
        Check(new Settings().ProtectionEnabled == false, "новая установка — режим наблюдения по умолчанию");
        e = NewEngine();
        e.TestFeed(F("203.0.113.12", "admin"));
        Check(e.TestFirewallEntries.Contains("203.0.113.12"), "до паузы бан в брандмауэре");
        e.TestExecute("pause", PipeClient.Args("minutes", "15"));
        Check(e.TestFirewallEntriesNow.Count == 0, "на паузе брандмауэр пустой");
        e.TestFeed(F("203.0.113.13", "admin"));
        Check(!e.TestBans.Any(b => b.Target == "203.0.113.13") && e.TestEvents.Any(x => x.Kind == "wouldban" && x.Ip == "203.0.113.13"), "на паузе новые баны не ставятся, пишется «был бы бан»");
        e.TestExecute("resume", null);
        Check(e.TestFirewallEntriesNow.Contains("203.0.113.12"), "после возобновления баны вернулись");

        Console.WriteLine("\nСценарий 13: разбан из журнала");
        e = NewEngine();
        e.TestFeed(F("203.0.113.14", "admin"));
        Check((string)e.TestExecute("release", PipeClient.Args("target", "203.0.113.14")) == "бан снят", "release снимает бан");
        e.TestExecute("listAdd", PipeClient.Args("list", "black", "value", "203.0.113.15", "comment", "brut"));
        Check((string)e.TestExecute("release", PipeClient.Args("target", "203.0.113.15")) == "убран из чёрного списка", "release убирает из чёрного списка");
        bool thr = false; try { e.TestExecute("release", PipeClient.Args("target", "203.0.113.16")); } catch { thr = true; }
        Check(thr, "release по чистому IP — понятная ошибка");

        Console.WriteLine("\nСценарий 14: третий строгий бан становится постоянным");
        const string repeat = "203.0.113.201";
        e = NewEngine(s => s.SubnetBanEnabled = false);
        for (int level = 1; level <= 3; level++)
        {
            for (int k = 0; k < 3; k++) e.TestFeed(F(repeat, "invalid_demo_" + k));
            if (level < 3)
            {
                Check(e.TestBans.Single().Level == level && e.TestBans.Single().ExpiresUtc.HasValue, $"временный бан №{level}");
                e.TestExecute("unban", PipeClient.Args("target", repeat));
            }
        }
        var lists = (ListsData)e.TestExecute("lists", null);
        Check(lists.Black.Count(x => x.Value == repeat) == 1, "третий строгий бан автоматически добавлен в чёрный список");
        Check(!e.TestBans.Any(b => b.Target == repeat), "нет дубликата в списке временных банов");
        Check(e.TestFirewallEntries.Count(x => x == repeat) == 1, "одна постоянная запись для брандмауэра");
        for (int k = 0; k < 12; k++) e.TestFeed(F(repeat, "administrator"));
        Check(lists.Black.Count(x => x.Value == repeat) == 1, "повторные события не создают дубликатов");
        e.TestExecute("pause", PipeClient.Args("minutes", "15"));
        Check(e.TestFirewallEntriesNow.Count == 0 && lists.Black.Any(x => x.Value == repeat), "пауза не удаляет постоянный список");
        e.TestExecute("resume", null);
        Check(e.TestFirewallEntriesNow.Contains(repeat), "постоянная блокировка возвращается после паузы");
        Check((string)e.TestExecute("release", PipeClient.Args("target", repeat)) == "убран из чёрного списка" && !e.TestFirewallEntries.Contains(repeat), "разбан удаляет постоянную запись");

        Console.WriteLine("\nСценарий 15: существующие бессрочные баны переносятся при запуске");
        var st = new StateData();
        st.Bans.Add(new BanEntry { Target = "198.51.100.200", Mode = "strict", CreatedUtc = DateTime.UtcNow, Reason = "demo" });
        st.Bans.Add(new BanEntry { Target = "198.51.100.201", Mode = "strict", CreatedUtc = DateTime.UtcNow, ExpiresUtc = DateTime.UtcNow.AddDays(1) });
        var ls = new ListsData();
        ls.Black.Add(new ListEntry { Value = "198.51.100.200", Comment = "already" });
        var settings = new Settings { ProtectionEnabled = true, SubnetBanEnabled = false };
        e = new Engine(); e.TestInit(settings, ls, st, new string[0]);
        Check(ls.Black.Count(x => x.Value == "198.51.100.200") == 1 && e.TestBans.Count == 1, "миграция постоянного бана без дублирования, временный сохранён");
        var restarted = new Engine(); restarted.TestInit(settings, ls, st, new string[0]);
        Check(restarted.TestFirewallEntries.Count(x => x == "198.51.100.200") == 1, "повторная инициализация сохраняет единственную постоянную запись");
        restarted.TestExecute("listAdd", PipeClient.Args("list", "white", "value", "198.51.100.200", "comment", "demo allow"));
        Check(!restarted.TestFirewallEntries.Contains("198.51.100.200") && ls.White.Any(x => x.Value == "198.51.100.200"), "белый список удаляет конфликтующую постоянную блокировку");
        restarted.TestFeed(F("198.51.100.200", "administrator"));
        Check(!restarted.TestFirewallEntries.Contains("198.51.100.200"), "добавленный в белый список адрес не блокируется снова");
        restarted.TestExecute("listAdd", PipeClient.Args("list", "black", "value", "198.51.100.201", "comment", "demote"));
        Check(!restarted.TestBans.Any(b => b.Target == "198.51.100.201") && restarted.TestFirewallEntries.Count(x => x == "198.51.100.201") == 1, "ручной перенос из временного бана без дубля");

        Console.WriteLine("\nСценарий 16: приоритет доверенных подсетей");
        e = NewEngine();
        e.TestExecute("listAdd", PipeClient.Args("list", "black", "value", "198.51.100.0/24", "comment", "demo"));
        e.TestExecute("listAdd", PipeClient.Args("list", "trusted", "value", "198.51.100.42", "comment", "demo"));
        Check(!e.TestFirewallEntries.Contains("198.51.100.0/24"), "пересекающийся чёрный диапазон снимается, чтобы не отрезать доверенного клиента");
        e.TestFeed(F("198.51.100.42","administrator"));
        Check(!e.TestFirewallEntries.Contains("198.51.100.42"), "доверенный IP исключён из автоматических банов");

        Console.WriteLine("\nСценарий 17: учёт истории при перезапуске");
        var old = new StateData();
        old.History[repeat] = new BanHistory { Count = 2, StrictCount = 2, LastStrictUtc = DateTime.UtcNow.AddMinutes(-2), LastBanUtc = DateTime.UtcNow.AddMinutes(-2) };
        e = new Engine(); e.TestInit(settings, new ListsData(), old, new string[0]);
        for (int k = 0; k < 4; k++)
        {
            var evt = F(repeat,"invalid_demo"); evt.FromHistory = true; evt.TimeUtc = old.History[repeat].LastBanUtc.AddMinutes(-1);
            e.TestFeed(evt);
        }
        Check(e.TestFirewallEntries.Count == 0 && old.History[repeat].Count == 2, "старые события не создают фиктивный третий бан");
        for (int k = 0; k < 3; k++) e.TestFeed(F(repeat,"invalid_demo"));
        Check(((ListsData)e.TestExecute("lists", null)).Black.Any(x => x.Value == repeat), "новая серия после предыдущего бана учитывается");

        Console.WriteLine("\nСценарий 18: мягкий режим по умолчанию остаётся временным");
        e = NewEngine(s => s.SubnetBanEnabled = false);
        for (int level = 1; level <= 3; level++)
        {
            for (int k = 0; k < 10; k++) e.TestFeed(F(repeat, "demo-user", 0xC000006A));
            Check(e.TestBans.Single().ExpiresUtc.HasValue, "мягкий бан №" + level + " временный");
            e.TestExecute("unban", PipeClient.Args("target", repeat));
        }
        Check(!((ListsData)e.TestExecute("lists", null)).Black.Any(), "ошибки реального пользователя не превращаются в бессрочную блокировку по умолчанию");

        Console.WriteLine("\nСценарий 19: режим наблюдения не создаёт постоянный бан");
        e = NewEngine(s => { s.StrictBanDurations = "0"; s.ProtectionEnabled = false; });
        e.TestFeed(F("203.0.113.202", "administrator"));
        Check(e.TestFirewallEntries.Count == 0 && !((ListsData)e.TestExecute("lists", null)).Black.Any(), "в режиме наблюдения бессрочный бан только журналируется");

        Console.WriteLine("\nСценарий 20: бессрочная подсеть");
        e = NewEngine(s => s.SubnetBanDurations = "0");
        for (int i = 110; i < 115; i++) e.TestFeed(F("198.51.100." + i, "administrator"));
        Check(((ListsData)e.TestExecute("lists", null)).Black.Any(x => x.Value == "198.51.100.0/24") && !e.TestBans.Any(x=>x.Target=="198.51.100.0/24"), "настроенный бессрочный бан подсети находится в чёрном списке");

        Console.WriteLine("\nСценарий 21: сохранение и загрузка постоянного списка с диска");
        string dir = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "RdpProDefend-tests-" + Guid.NewGuid().ToString("N"));
        System.IO.Directory.CreateDirectory(dir);
        try
        {
            var aState = new StateData();
            var aLists = new ListsData();
            var cfg = new Settings { ProtectionEnabled = true, SubnetBanEnabled = false, StrictBanDurations = "0" };
            e = new Engine(); e.TestInit(cfg, aLists, aState, new string[0]);
            e.TestFeed(F(repeat, "administrator"));
            string listsPath = System.IO.Path.Combine(dir, "lists.json"), statePath = System.IO.Path.Combine(dir, "state.json");
            Json.WriteFileAtomic(listsPath, Json.Serialize(aLists));
            Json.WriteFileAtomic(statePath, Json.Serialize(aState));
            // Repeat saving to exercise atomic replace, not just first create.
            Json.WriteFileAtomic(listsPath, Json.Serialize(aLists));
            var loadedLists = Store.Load<ListsData>(listsPath);
            var loadedState = Store.Load<StateData>(statePath);
            var reloaded = new Engine(); reloaded.TestInit(cfg, loadedLists, loadedState, new string[0]);
            Check(loadedLists.Black.Count(x=>x.Value==repeat)==1 && reloaded.TestFirewallEntries.Contains(repeat), "постоянный бан переживает сохранение JSON и загрузку");
            bool duplicate = false;
            try { reloaded.TestExecute("ban", PipeClient.Args("target", repeat, "minutes", "30")); } catch (InvalidOperationException) { duplicate = true; }
            Check(duplicate, "нельзя повторно создать временный бан для чёрного адреса");
            reloaded.TestExecute("release", PipeClient.Args("target", repeat));
            Json.WriteFileAtomic(listsPath, Json.Serialize(loadedLists));
            Check(Store.Load<ListsData>(listsPath).Black.Count==0, "разбан сохраняется после повторной записи файла");
        }
        finally { System.IO.Directory.Delete(dir,true); }

        Console.WriteLine("\nСценарий 22: параллельные подключения и обратный порядок");
        e = NewEngine();
        var parallel = Next();
        e.TestFeed(E140(repeat, parallel));
        e.TestFeed(E140("203.0.113.202", parallel));
        e.TestFeed(F("-", "administrator"));
        e.TestFlushAll();
        Check(!e.TestFirewallEntries.Any() && e.TestEvents.Count(x => x.Kind == "fail") == 2, "два клиента без ложной ловушки");
        e.TestFeed(F(repeat, "administrator"));
        Check(e.TestBans.Any(x => x.Mode == "trap"), "ловушка с собственным IP работает");

        Console.WriteLine("\nСценарий 23: независимые уровни после сохранения");
        var mixed = new StateData();
        e = new Engine();
        e.TestInit(settings, new ListsData(), mixed, new string[0]);
        for (int k = 0; k < 2; k++)
        {
            for (int n = 0; n < 10; n++) e.TestFeed(F(repeat, "demo-user", 0xC000006A));
            Check(e.TestBans.Any(x => x.Level == k + 1 && x.Mode == "soft"), "мягкий уровень " + (k + 1));
            e.TestExecute("unban", PipeClient.Args("target", repeat));
        }
        mixed = Json.Deserialize<StateData>(Json.Serialize(mixed));
        e = new Engine();
        e.TestInit(settings, new ListsData(), mixed, new string[0]);
        e.TestFeed(F(repeat, "administrator"));
        Check(e.TestBans.Any(x => x.Level == 1 && x.ExpiresUtc.HasValue), "две ошибки мягкой серии не повышают строгий уровень");
        e.TestExecute("unban", PipeClient.Args("target", repeat));
        e.TestExecute("ban", PipeClient.Args("target", repeat, "minutes", "30"));
        e.TestExecute("unban", PipeClient.Args("target", repeat));
        e.TestFeed(F(repeat, "administrator"));
        Check(e.TestBans.Any(x => x.Level == 2), "ручной бан не повышает и не сбрасывает строгий уровень");
        Check(mixed.History[repeat].SoftCount == 2, "мягкая история сохранена отдельно");

        Console.WriteLine("\nСценарий 24: граница режима наблюдения");
        e = NewEngine(s => s.ProtectionEnabled = false);
        e.TestFeed(F(repeat, "invalid_demo"));
        e.TestFeed(F(repeat, "invalid_demo"));
        e.TestFeed(E140("203.0.113.202"));
        e.TestExecute("protection", PipeClient.Args("on","1"));
        e.TestFlushAll();
        Check(!e.TestEvents.Any(x => x.Ip == "203.0.113.202"), "отложенное событие не переходит из наблюдения");
        var replay = F(repeat,"administrator");
        replay.FromHistory = true;
        replay.TimeUtc = DateTime.UtcNow.AddMinutes(-1);
        e.TestFeed(replay);
        e.TestFeed(F(repeat, "invalid_demo"));
        Check(!e.TestBans.Any(), "старые события и попытки наблюдения не создают бан");
        e.TestFeed(F(repeat, "invalid_demo"));
        e.TestFeed(F(repeat, "invalid_demo"));
        Check(e.TestBans.Any(x => x.Level == 1), "новая серия учитывается");

        Console.WriteLine("\nСценарий 25: пауза и подсети");
        e = NewEngine();
        e.TestExecute("pause", PipeClient.Args("minutes","10"));
        for (int k = 1; k <= 4; k++) e.TestFeed(F("198.51.100." + k, "invalid_demo"));
        e.TestExecute("resume", null);
        e.TestFeed(F("198.51.100.5", "invalid_demo"));
        Check(!e.TestFirewallEntries.Any(), "после паузы подсеть не блокируется за прошлые попытки");

        Console.WriteLine("\nСценарий 26: ошибочный срок");
        e = NewEngine();
        foreach (var bad in new[] { "", "0", "-1", "abc", "99999999999" })
        {
            bool refused = false;
            try { e.TestExecute("ban", PipeClient.Args("target", repeat, "minutes", bad)); }
            catch (ArgumentException) { refused = true; }
            Check(refused && !e.TestFirewallEntries.Any(), "ошибка ввода не означает вечный бан: " + bad);
        }

        Console.WriteLine("\nСценарий 27: старая история без типа");
        var legacy = new StateData();
        legacy.History[repeat] = new BanHistory { Count = 2, LastBanUtc = DateTime.UtcNow.AddDays(-1) };
        e = new Engine();
        e.TestInit(settings, new ListsData(), legacy, new string[0]);
        e.TestFeed(F(repeat, "administrator"));
        Check(e.TestBans.Any(x => x.Level == 1 && x.ExpiresUtc.HasValue), "старый общий счётчик не доказывает два строгих бана");

        Console.WriteLine("\nСценарий 28: статистика после смены режима");
        e = NewEngine(s => s.ProtectionEnabled = false);
        e.TestFeed(F(repeat, "administrator"));
        e.TestExecute("protection", PipeClient.Args("on","1"));
        e.TestFeed(F(repeat, "administrator"));
        var summary = (StatusInfo)e.TestExecute("status", PipeClient.Args());
        Check(summary.BansLastHour == 1 && summary.WouldBanLastHour == 1 && !summary.HourTruncated,
            "реальная блокировка и симуляция отображаются отдельно");
        for (int k = 0; k < 5000; k++) e.TestFeed(F("-", "demo"));
        summary = (StatusInfo)e.TestExecute("status", PipeClient.Args());
        Check(summary.HourTruncated && summary.BansLastHour == 0 && summary.WouldBanLastHour == 0,
            "сводка показывает ограничение журнала при вытеснении записей");

        Console.WriteLine($"\nИтог: {_ok} OK, {_fail} FAIL");
        return _fail == 0 ? 0 : 1;
    }
}
