using System;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;
using System.Windows.Forms;

namespace RdpProDefend.Tray
{
    /// <summary>
    /// Диагностика зависаний окна. Два случая:
    ///  1) UI-поток не отвечает вообще (блокировка/бесконечный цикл);
    ///  2) UI-поток отвечает, но очередь сообщений не пустеет (Application.Idle не приходит) —
    ///     окно при этом не перерисовывается, т.к. WM_PAINT обрабатывается только при пустой очереди.
    /// В обоих случаях 3 снимка стека UI-потока пишутся в %LOCALAPPDATA%\RdpProDefend\ui-hang.txt.
    /// </summary>
    internal static class HangWatchdog
    {
        private static Thread _ui;
        private static long _lastPong, _lastIdle;

        public static string ReportPath => Path.Combine(UiLog.Dir, "ui-hang.txt");

        public static void Start(SynchronizationContext ctx)
        {
            _ui = Thread.CurrentThread;
            _lastPong = _lastIdle = Environment.TickCount;
            Application.Idle += (s, e) => Interlocked.Exchange(ref _lastIdle, Environment.TickCount);
            UiLog.Write("Сторож зависаний запущен");
            var t = new Thread(() => Loop(ctx)) { IsBackground = true, Name = "hang-watchdog" };
            t.Start();
        }

        private static void Loop(SynchronizationContext ctx)
        {
            bool reported = false;
            while (true)
            {
                Thread.Sleep(2000);
                ctx.Post(_ => Interlocked.Exchange(ref _lastPong, Environment.TickCount), null);
                long now = Environment.TickCount;
                long noPong = now - Interlocked.Read(ref _lastPong);
                long noIdle = now - Interlocked.Read(ref _lastIdle);
                if (noPong < 8000 && noIdle < 8000) { reported = false; continue; }
                if (reported) continue;
                reported = true;
                Report(noPong >= 8000
                    ? $"UI-поток не отвечает {noPong / 1000} с"
                    : $"UI-поток отвечает, но очередь сообщений не пустеет {noIdle / 1000} с (окно не перерисовывается)");
            }
        }

        /// <summary>Снимок стека UI-потока в отдельном потоке с тайм-аутом (сам снимок тоже может зависнуть).</summary>
        private static string Sample()
        {
            string result = "тайм-аут снятия стека";
            var t = new Thread(() =>
            {
#pragma warning disable 618
                try
                {
                    _ui.Suspend();
                    try { result = new StackTrace(_ui, false).ToString(); }
                    finally { _ui.Resume(); }
                }
                catch (Exception ex) { result = "не удалось снять стек: " + ex.Message; }
#pragma warning restore 618
            }) { IsBackground = true };
            t.Start();
            if (!t.Join(3000))
            {
#pragma warning disable 618
                try { _ui.Resume(); } catch { }
#pragma warning restore 618
            }
            return result;
        }

        private static void Report(string what)
        {
            try
            {
                UiLog.Write("ПОДОЗРЕНИЕ НА ЗАВИСАНИЕ: " + what + " — снимаю стек");
                var sb = new StringBuilder();
                sb.AppendLine($"=== {DateTime.Now:yyyy-MM-dd HH:mm:ss} {what}, версия {Common.AppInfo.Version}");
                for (int i = 1; i <= 3; i++)
                {
                    sb.AppendLine($"--- снимок {i}");
                    sb.AppendLine(Sample());
                    Thread.Sleep(300);
                }
                Directory.CreateDirectory(UiLog.Dir);
                File.AppendAllText(ReportPath, sb.ToString(), Encoding.UTF8);
                UiLog.Write("ЗАВИСАНИЕ: " + what + ". Стек: " + ReportPath);
            }
            catch { }
        }
    }
}
