using System;
using System.Collections.Generic;
using System.Diagnostics.Eventing.Reader;
using System.Text.RegularExpressions;

namespace RdpProDefend.Service
{
    public enum RawKind { Fail4625, Success4624, Fail140 }

    public class RawEvent
    {
        public RawKind Kind;
        public DateTime TimeUtc;
        public string IpText;
        public string User;
        public string Domain;
        public int LogonType;
        public uint SubStatus;
        public string Workstation;
        public bool FromHistory;
    }

    /// <summary>
    /// Подписка на журналы в реальном времени:
    ///  Security 4625 — неудачный вход (IP, логин, тип входа, причина);
    ///  Security 4624 с LogonType=10 — успешный RDP-вход;
    ///  RdpCoreTS/Operational 140 — неудачный RDP-вход с IP (на случай, если в 4625 IP пустой).
    /// </summary>
    public class EventMonitor : IDisposable
    {
        public const string RdpCoreTsLog = "Microsoft-Windows-RemoteDesktopServices-RdpCoreTS/Operational";

        private const string Q4625 = "*[System[EventID=4625]]";
        private const string Q4624 = "*[System[EventID=4624] and EventData[Data[@Name='LogonType']='10']]";
        private const string Q140 = "*[System[EventID=140]]";

        private readonly Action<RawEvent> _sink;
        private readonly Action<string> _log;
        private readonly List<EventLogWatcher> _watchers = new List<EventLogWatcher>();

        public bool SecurityOk { get; private set; }
        public bool RdpCoreTsOk { get; private set; }

        public EventMonitor(Action<RawEvent> sink, Action<string> log)
        {
            _sink = sink;
            _log = log;
        }

        public void Start()
        {
            SecurityOk = Watch("Security", Q4625) & Watch("Security", Q4624);
            RdpCoreTsOk = Watch(RdpCoreTsLog, Q140);
        }

        private bool Watch(string log, string query)
        {
            try
            {
                var w = new EventLogWatcher(new EventLogQuery(log, PathType.LogName, query));
                w.EventRecordWritten += (s, e) =>
                {
                    if (e.EventRecord == null)
                    {
                        if (e.EventException != null)
                        {
                            if (log == "Security") SecurityOk = false;
                            else RdpCoreTsOk = false;
                            _log("Ошибка чтения события: " + e.EventException.Message);
                        }
                        return;
                    }
                    try
                    {
                        using (var rec = e.EventRecord)
                        {
                            var ev = Parse(rec, false);
                            if (ev != null) _sink(ev);
                        }
                    }
                    catch (Exception ex) { _log("Ошибка разбора события: " + ex.Message); }
                };
                w.Enabled = true;
                _watchers.Add(w);
                return true;
            }
            catch (Exception ex)
            {
                _log($"Не удалось подписаться на журнал {log}: {ex.Message}");
                return false;
            }
        }

        /// <summary>Прочитать историю за последние N минут (от старых к новым).</summary>
        public IEnumerable<RawEvent> ReadHistory(int failMinutes, int successHours)
        {
            var result = new List<RawEvent>();
            if (failMinutes > 0)
                ReadInto(result, "Security",
                    $"*[System[EventID=4625 and TimeCreated[timediff(@SystemTime) <= {(long)failMinutes * 60000}]]]");
            if (successHours > 0)
                ReadInto(result, "Security",
                    $"*[System[EventID=4624 and TimeCreated[timediff(@SystemTime) <= {(long)successHours * 3600000}]] and EventData[Data[@Name='LogonType']='10']]");
            result.Sort((a, b) => a.TimeUtc.CompareTo(b.TimeUtc));
            return result;
        }

        private void ReadInto(List<RawEvent> list, string log, string query)
        {
            try
            {
                using (var reader = new EventLogReader(new EventLogQuery(log, PathType.LogName, query)))
                {
                    EventRecord rec;
                    int n = 0;
                    while ((rec = reader.ReadEvent()) != null && n < 200000)
                    {
                        using (rec)
                        {
                            var ev = Parse(rec, true);
                            if (ev != null) { list.Add(ev); n++; }
                        }
                    }
                }
            }
            catch (Exception ex) { _log("Ошибка чтения истории: " + ex.Message); }
        }

        private static readonly Regex IpRegex = new Regex(@"\b\d{1,3}(?:\.\d{1,3}){3}\b|[0-9a-fA-F:]*:[0-9a-fA-F:]+", RegexOptions.Compiled);

        private static string Prop(EventRecord r, int i)
        {
            var p = r.Properties;
            if (p == null || i >= p.Count) return null;
            return p[i].Value?.ToString();
        }

        private static uint PropUInt(EventRecord r, int i)
        {
            var p = r.Properties;
            if (p == null || i >= p.Count || p[i].Value == null) return 0;
            try { return unchecked((uint)Convert.ToInt64(p[i].Value)); }
            catch
            {
                string s = p[i].Value.ToString();
                if (s.StartsWith("0x", StringComparison.OrdinalIgnoreCase) &&
                    uint.TryParse(s.Substring(2), System.Globalization.NumberStyles.HexNumber, null, out var v)) return v;
                return 0;
            }
        }

        public static RawEvent Parse(EventRecord r, bool history)
        {
            var time = (r.TimeCreated ?? DateTime.Now).ToUniversalTime();
            switch (r.Id)
            {
                case 4625:
                    // 5 TargetUserName, 6 TargetDomainName, 9 SubStatus, 10 LogonType, 13 WorkstationName, 19 IpAddress
                    return new RawEvent
                    {
                        Kind = RawKind.Fail4625,
                        TimeUtc = time,
                        User = Prop(r, 5),
                        Domain = Prop(r, 6),
                        SubStatus = PropUInt(r, 9) != 0 ? PropUInt(r, 9) : PropUInt(r, 7),
                        LogonType = int.TryParse(Prop(r, 10), out var lt) ? lt : 0,
                        Workstation = Prop(r, 13),
                        IpText = Prop(r, 19),
                        FromHistory = history
                    };
                case 4624:
                    // 5 TargetUserName, 6 TargetDomainName, 8 LogonType, 11 WorkstationName, 18 IpAddress
                    return new RawEvent
                    {
                        Kind = RawKind.Success4624,
                        TimeUtc = time,
                        User = Prop(r, 5),
                        Domain = Prop(r, 6),
                        LogonType = int.TryParse(Prop(r, 8), out var lt2) ? lt2 : 0,
                        Workstation = Prop(r, 11),
                        IpText = Prop(r, 18),
                        FromHistory = history
                    };
                case 140:
                    string ip = Prop(r, 0);
                    if (string.IsNullOrEmpty(ip) || !System.Net.IPAddress.TryParse(ip.Trim(), out _))
                    {
                        string msg = null;
                        try { msg = r.FormatDescription(); } catch { }
                        var m = msg == null ? null : IpRegex.Match(msg);
                        ip = m != null && m.Success ? m.Value : null;
                    }
                    return new RawEvent { Kind = RawKind.Fail140, TimeUtc = time, IpText = ip, FromHistory = history };
            }
            return null;
        }

        public void Dispose()
        {
            foreach (var w in _watchers)
            {
                try { w.Enabled = false; w.Dispose(); } catch { }
            }
            _watchers.Clear();
        }
    }
}
