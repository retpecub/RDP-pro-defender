using System;
using System.IO;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using RdpProDefend.Common;

namespace RdpProDefend.Service
{
    /// <summary>Хранение настроек, списков и состояния в C:\ProgramData\RdpProDefend (доступ только SYSTEM и администраторам).</summary>
    public static class Store
    {
        public static string SettingsPath => Path.Combine(AppInfo.DataDir, "settings.json");
        public static string ListsPath => Path.Combine(AppInfo.DataDir, "lists.json");
        public static string StatePath => Path.Combine(AppInfo.DataDir, "state.json");
        public static string LogDir => Path.Combine(AppInfo.DataDir, "logs");
        public static string ServiceLogPath => Path.Combine(AppInfo.DataDir, "service.log");

        public static void EnsureDataDir()
        {
            Directory.CreateDirectory(AppInfo.DataDir);
            if ((File.GetAttributes(AppInfo.DataDir) & FileAttributes.ReparsePoint) != 0)
                throw new IOException("Unexpected data directory link");
            try
            {
                var sec = new DirectorySecurity();
                sec.SetAccessRuleProtection(true, false); // не наследовать права ProgramData (там Users могут читать)
                var inherit = InheritanceFlags.ContainerInherit | InheritanceFlags.ObjectInherit;
                sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                    FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
                sec.AddAccessRule(new FileSystemAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                    FileSystemRights.FullControl, inherit, PropagationFlags.None, AccessControlType.Allow));
                Directory.SetAccessControl(AppInfo.DataDir, sec);
            }
            catch (Exception ex) { throw new IOException("Cannot protect application data", ex); }
            Directory.CreateDirectory(LogDir);
        }

        public static T Load<T>(string path) where T : new()
        {
            // Only a missing file is a first run. Never replace unreadable access lists with defaults.
            try
            {
                var obj = Json.Deserialize<T>(File.ReadAllText(path, Encoding.UTF8));
                if (obj == null) throw new InvalidDataException("Empty configuration");
                return obj;
            }
            catch (FileNotFoundException) { return new T(); }
            catch (Exception ex)
            {
                throw new InvalidDataException("Cannot load " + Path.GetFileName(path) +
                    ". Original file preserved. Verify permissions or restore a trusted backup.", ex);
            }
        }

        public static void Save(string path, object obj) => Json.WriteFileAtomic(path, Json.Serialize(obj));

        private static readonly object LogLock = new object();

        public static void Log(string message)
        {
            try
            {
                lock (LogLock)
                {
                    var fi = new FileInfo(ServiceLogPath);
                    if (fi.Exists && fi.Length > 5 * 1024 * 1024)
                    {
                        File.Copy(ServiceLogPath, ServiceLogPath + ".old", true);
                        File.Delete(ServiceLogPath);
                    }
                    File.AppendAllText(ServiceLogPath, DateTime.Now.ToString("yyyy-MM-dd HH:mm:ss") + "  " + message + Environment.NewLine, Encoding.UTF8);
                }
            }
            catch { }
        }
    }
}
