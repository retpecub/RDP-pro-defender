using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using RdpProDefend.Common;

namespace RdpProDefend.Tray
{
    internal static class Updates
    {
        public const string Repo = "https://github.com/retpecub/RDP-pro-defender";
        private const string Api = "https://api.github.com/repos/retpecub/RDP-pro-defender/releases/latest";
        private const int Limit = 64 * 1024 * 1024;
        public sealed class Release
        {
            public string tag_name { get; set; }
            public bool draft { get; set; }
            public bool prerelease { get; set; }
            public Asset[] assets { get; set; }
        }
        public sealed class Asset
        {
            public string name { get; set; }
            public string digest { get; set; }
            public string browser_download_url { get; set; }
            public long size { get; set; }
        }
        internal sealed class Candidate
        {
            internal string Version, Url, Hash;
            internal long Size;
        }
        internal static Candidate Select(Release release, Version current)
        {
            if (release == null || release.draft || release.prerelease ||
                !Regex.IsMatch(release.tag_name ?? "", @"\Av[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,5}\z")) return null;
            var v = new Version(release.tag_name.Substring(1));
            if (v <= current || v.Major > 255 || v.Minor > 255 || v.Build > 65535 || "v" + v != release.tag_name) return null;
            var name = "RdpProDefend-" + v + ".msi";
            var asset = release.assets?.SingleOrDefault(a => a.name == name);
            string url = Repo + "/releases/download/" + release.tag_name + "/" + name;
            if (asset == null || asset.browser_download_url != url || asset.size <= 0 || asset.size > Limit ||
                !Regex.IsMatch(asset.digest ?? "", @"\Asha256:[0-9a-fA-F]{64}\z"))
                throw new InvalidDataException("Missing or invalid GitHub MSI metadata");
            return new Candidate { Version = v.ToString(), Url = url, Size = asset.size, Hash = asset.digest.Substring(7) };
        }

        private static HttpWebResponse Get(string url, bool download)
        {
            for (int i = 0; i < 4; i++)
            {
                var request = (HttpWebRequest)WebRequest.Create(url);
                request.UserAgent = "RDP-Pro-Defender/" + AppInfo.Version;
                request.Timeout = request.ReadWriteTimeout = 15000;
                request.AllowAutoRedirect = false;
                var r = (HttpWebResponse)request.GetResponse();
                if (r.StatusCode == HttpStatusCode.OK) return r;
                using (r)
                {
                    if (!download || (int)r.StatusCode < 300 || (int)r.StatusCode >= 400 ||
                        !Uri.TryCreate(r.Headers["Location"], UriKind.Absolute, out var u) ||
                        u.Scheme != "https" || !u.IsDefaultPort || u.UserInfo.Length != 0 ||
                        (u.Host != "release-assets.githubusercontent.com" && u.Host != "objects.githubusercontent.com"))
                        throw new InvalidDataException("Unexpected release redirect");
                    url = u.AbsoluteUri;
                }
            }
            throw new InvalidDataException("Redirect limit");
        }

        internal static Candidate Check()
        {
            try
            {
                using (var response = Get(Api, false))
                using (var stream = response.GetResponseStream())
                using (var buf = new MemoryStream())
                {
                    Copy(stream, buf, 1024 * 1024);
                    return Select(Json.Deserialize<Release>(Encoding.UTF8.GetString(buf.ToArray())), new Version(AppInfo.Version));
                }
            }
            catch (WebException e) when ((e.Response as HttpWebResponse)?.StatusCode == HttpStatusCode.NotFound)
            { e.Response.Close(); return null; }
        }

        private static void Copy(Stream from, Stream to, long max)
        {
            byte[] buffer = new byte[65536];
            int n;
            while ((n = from.Read(buffer, 0, buffer.Length)) > 0)
            {
                if ((max -= n) < 0) throw new InvalidDataException("Oversized response");
                to.Write(buffer, 0, n);
            }
        }

        internal static void Verify(Stream file, Candidate c)
        {
            using (var sha = SHA256.Create())
            {
                file.Position = 0;
                var hash = BitConverter.ToString(sha.ComputeHash(file)).Replace("-", "");
                if (file.Length != c.Size || !string.Equals(hash, c.Hash, StringComparison.OrdinalIgnoreCase))
                    throw new InvalidDataException("MSI SHA-256 mismatch");
            }
        }

        [DllImport("msi.dll", CharSet = CharSet.Unicode)]
        private static extern uint MsiOpenDatabase(string path, IntPtr mode, out uint db);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)]
        private static extern uint MsiDatabaseOpenView(uint db, string query, out uint view);
        [DllImport("msi.dll")] private static extern uint MsiViewExecute(uint view, uint record);
        [DllImport("msi.dll")] private static extern uint MsiViewFetch(uint view, out uint record);
        [DllImport("msi.dll", CharSet = CharSet.Unicode)]
        private static extern uint MsiRecordGetString(uint record, uint field, StringBuilder value, ref uint length);
        [DllImport("msi.dll")] private static extern uint MsiCloseHandle(uint handle);
        private static string Property(uint db, string key)
        {
            uint view = 0, row = 0, len = 256;
            try
            {
                var value = new StringBuilder(256);
                if (MsiDatabaseOpenView(db, "SELECT `Value` FROM `Property` WHERE `Property`='" + key + "'", out view) != 0 ||
                    MsiViewExecute(view, 0) != 0 || MsiViewFetch(view, out row) != 0 ||
                    MsiRecordGetString(row, 1, value, ref len) != 0) throw new InvalidDataException("MSI: " + key);
                return value.ToString();
            }
            finally { if (row != 0) MsiCloseHandle(row); if (view != 0) MsiCloseHandle(view); }
        }
        internal static void VerifyProduct(string path, string version)
        {
            if (MsiOpenDatabase(path, IntPtr.Zero, out uint db) != 0) throw new InvalidDataException("Invalid MSI");
            try
            {
                if (!string.Equals(Property(db, "UpgradeCode"), "{31263516-D9A7-4C8A-94F1-E93DD948B16B}", StringComparison.OrdinalIgnoreCase)
                    || Property(db, "ProductVersion") != version || Property(db,"ProductName") != "RDP Pro Defend")
                    throw new InvalidDataException("Wrong MSI product or version");
            }
            finally { MsiCloseHandle(db); }
        }
        internal static void Install(Candidate c)
        {
            string path = Path.Combine(Path.GetTempPath(), "RdpProDefend-" + Guid.NewGuid().ToString("N") + ".msi");
            bool created=false;
            try
            {
                using (var response = Get(c.Url, true))
                using (var stream = response.GetResponseStream())
                using (var file = new FileStream(path, FileMode.CreateNew, FileAccess.Write, FileShare.None))
                    { created=true; Copy(stream, file, c.Size); }
                using (var file = File.Open(path, FileMode.Open, FileAccess.Read, FileShare.Read))
                {
                    Verify(file, c);
                    VerifyProduct(path, c.Version);
                    PipeClient.Call<string>("backup", null, 30000);
                    var info = new System.Diagnostics.ProcessStartInfo(Path.Combine(Environment.SystemDirectory, "msiexec.exe"),
                        "/i \"" + path + "\" /norestart") { UseShellExecute = true };
                    using (var proc = System.Diagnostics.Process.Start(info))
                    {
                        proc.WaitForExit();
                        if (proc.ExitCode != 0 && proc.ExitCode != 3010) throw new InvalidOperationException("MSI: " + proc.ExitCode);
                    }
                }
            }
            finally { if (created) { try { File.Delete(path); } catch { } } }
        }
    }
}
