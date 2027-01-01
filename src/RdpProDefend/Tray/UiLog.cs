using System;
using System.IO;
using System.Text;
using System.Windows.Forms;

namespace RdpProDefend.Tray
{
    /// <summary>Журнал трея/панели: %LOCALAPPDATA%\RdpProDefend\ui.log (ошибки и ключевые шаги).</summary>
    internal static class UiLog
    {
        private static readonly object Lock = new object();
        private static DateTime _lastBox = DateTime.MinValue;
        private static string _lastBoxText;

        public static string Dir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "RdpProDefend");
        public static string PathLog => Path.Combine(Dir, "ui.log");

        public static void Write(string text)
        {
            try
            {
                lock (Lock)
                {
                    Directory.CreateDirectory(Dir);
                    var fi = new FileInfo(PathLog);
                    if (fi.Exists && fi.Length > 2 * 1024 * 1024) fi.Delete();
                    File.AppendAllText(PathLog, $"{DateTime.Now:yyyy-MM-dd HH:mm:ss.fff} [{System.Threading.Thread.CurrentThread.ManagedThreadId}] {text}{Environment.NewLine}", Encoding.UTF8);
                }
            }
            catch { }
        }

        /// <summary>Ошибка в UI: пишем в журнал и показываем поверх всех окон (не чаще раза в 30 с для одинаковых).</summary>
        public static void Error(Exception ex)
        {
            Write("ОШИБКА: " + ex);
            string text = ex.GetType().Name + ": " + ex.Message;
            if (text == _lastBoxText && (DateTime.Now - _lastBox).TotalSeconds < 30) return;
            _lastBoxText = text;
            _lastBox = DateTime.Now;
            try
            {
                using (var owner = new Form { TopMost = true, ShowInTaskbar = false, StartPosition = FormStartPosition.CenterScreen, Size = new System.Drawing.Size(1, 1), Opacity = 0 })
                {
                    owner.Show();
                    MessageBox.Show(owner, text + "\n\nПодробности: " + PathLog, Common.AppInfo.Name, MessageBoxButtons.OK, MessageBoxIcon.Error);
                }
            }
            catch { }
        }
    }
}
