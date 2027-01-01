using System;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Text;
using System.Net;
using System.Security.Cryptography;
using System.Threading;
using System.Text.RegularExpressions;
using RdpProDefend.Common;

namespace RdpProDefend.Service
{
    // One point per processing minute. The capped event viewer cannot serve as a counter.
    internal sealed class ActivityWindow
    {
        private readonly long[] _minute = new long[60];
        private readonly int[] _fail = new int[60], _ban = new int[60], _simulation = new int[60];
        internal void Record(DateTime now, string kind)
        {
            long key = now.Ticks / TimeSpan.TicksPerMinute;
            int i = (int)(key % 60);
            if (_minute[i] != key)
            {
                _minute[i] = key;
                _fail[i] = _ban[i] = _simulation[i] = 0;
            }
            if (kind == "fail") _fail[i]++;
            if (kind == "ban") _ban[i]++;
            if (kind == "wouldban") _simulation[i]++;
        }

        internal Dashboard Snapshot(DateTime now)
        {
            var result = new Dashboard { SampleUtc = now };
            long end = now.Ticks / TimeSpan.TicksPerMinute;
            for (int j = 0; j < 60; j++)
            {
                long key = end - 59 + j;
                if (key < 0) continue;
                int i = (int)(key % 60);
                if (_minute[i] != key) continue;
                result.Failures[j] = _fail[i];
                result.Bans[j] = _ban[i];
                result.Simulated[j] = _simulation[i];
            }
            return result;
        }
    }

    internal static class ConfigBackup
    {
        internal static string Create(string root, Settings settings, ListsData lists, StateData state, bool manual)
        {
            string dir = Path.Combine(root, "backups");
            Directory.CreateDirectory(dir);
            if ((File.GetAttributes(dir) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Invalid backup directory");
            string prefix = manual ? "manual-" : "auto-";
            string name = prefix + DateTime.UtcNow.ToString("yyyyMMdd-HHmmss-fffffff") + ".zip";
            string path = Path.Combine(dir, name);
            string temp = path + "." + Guid.NewGuid().ToString("N");
            try
            {
                using (var stream = new FileStream(temp, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                using (var zip = new ZipArchive(stream, ZipArchiveMode.Create))
                {
                    Write(zip, "settings.json", settings);
                    Write(zip, "lists.json", lists);
                    Write(zip, "state.json", state);
                }
                File.Move(temp, path);
                foreach (var old in Directory.GetFiles(dir, prefix + "*.zip")
                    .Where(x => Regex.IsMatch(Path.GetFileName(x), @"^(auto|manual)-[0-9]{8}-[0-9]{6}-[0-9]{7}\.zip$"))
                    .OrderByDescending(x => x, StringComparer.Ordinal).Skip(manual ? 5 : 14))
                    File.Delete(old);
                return name;
            }
            finally { if (File.Exists(temp)) File.Delete(temp); }
        }
        private static void Write(ZipArchive zip, string name, object data)
        {
            using (var w = new StreamWriter(zip.CreateEntry(name).Open(), new UTF8Encoding(false)))
                w.Write(Json.Serialize(data));
        }
    }

    internal sealed class TelegramAlerts
    {
        private readonly string _file = Path.Combine(AppInfo.DataDir, "telegram.dat");
        private int _busy, _bans, _alerts;
        private volatile string _state = "off";
        internal string State => _state;
        internal void Count(bool ban)
        {
            if (_state == "off") return;
            if (ban) Interlocked.Increment(ref _bans);
            else Interlocked.Increment(ref _alerts);
        }

        internal static string Format(int bans, int alerts) =>
            $"RDP Pro Defender | New blocks: {bans} | Critical alerts: {alerts}";

        internal void Check(bool test = false)
        {
            if (!File.Exists(_file))
            {
                _state = "off";
                Interlocked.Exchange(ref _bans, 0);
                Interlocked.Exchange(ref _alerts, 0);
                if (test) throw new InvalidOperationException("Telegram is not configured");
                return;
            }
            if (_state == "off") _state = "ready";
            if (!test && _bans == 0 && _alerts == 0) return;
            if (Interlocked.CompareExchange(ref _busy, 1, 0) != 0)
            {
                if (test) throw new InvalidOperationException("Telegram is busy");
                return;
            }
            _state = "sending";
            ThreadPool.QueueUserWorkItem(_ =>
            {
                int bans = test ? 0 : Interlocked.Exchange(ref _bans, 0);
                int alerts = test ? 0 : Interlocked.Exchange(ref _alerts, 0);
                try
                {
                    var secret = ProtectedData.Unprotect(File.ReadAllBytes(_file), null, DataProtectionScope.LocalMachine);
                    string[] parts;
                    try { parts = Encoding.UTF8.GetString(secret).Split('|'); }
                    finally { Array.Clear(secret, 0, secret.Length); }
                    if (parts.Length != 2 || !Regex.IsMatch(parts[0], @"\A[0-9]{1,20}:[A-Za-z0-9_-]{20,128}\z") ||
                        !Regex.IsMatch(parts[1], @"\A-?[0-9]{1,20}\z")) throw new InvalidDataException();
                    var req = (HttpWebRequest)WebRequest.Create("https://api.telegram.org/bot" + parts[0] + "/sendMessage");
                    req.Method = "POST";
                    req.AllowAutoRedirect = false;
                    req.Timeout = req.ReadWriteTimeout = 8000;
                    req.ContentType = "application/json";
                    var bytes = Encoding.UTF8.GetBytes(Json.Serialize(new { chat_id = parts[1],
                        text = test ? "RDP Pro Defender | Test" : Format(bans, alerts) }));
                    req.ContentLength = bytes.Length;
                    using (var s = req.GetRequestStream()) s.Write(bytes, 0, bytes.Length);
                    using (var response = (HttpWebResponse)req.GetResponse())
                    using (var reader = new StreamReader(response.GetResponseStream()))
                        if (response.StatusCode != HttpStatusCode.OK || Json.Deserialize<Reply>(reader.ReadToEnd())?.ok != true)
                            throw new IOException();
                    _state = "sent";
                }
                catch
                {
                    // Neither URLs nor raw API errors may reach logs or the tray.
                    Interlocked.Add(ref _bans, bans);
                    Interlocked.Add(ref _alerts, alerts);
                    _state = "error";
                }
                finally { Interlocked.Exchange(ref _busy, 0); }
            });
        }
        public class Reply { public bool ok { get; set; } }
    }
}
