using System;
using System.Linq;
using System.Security.Principal;
using System.ServiceProcess;
using System.Threading;
using System.Windows.Forms;
using RdpProDefend.Common;
using RdpProDefend.Service;
using RdpProDefend.Tray;

namespace RdpProDefend
{
    internal static class Program
    {
        public const string OpenPanelEvent = @"Local\RdpProDefendOpenPanel";

        /// <summary>
        /// Установка и удаление — только через MSI. Режимы exe:
        ///   --service   запуск как служба (регистрирует MSI)
        ///   --tray      значок в трее (автозапуск у всех пользователей)
        ///   --cleanup   удалить правила брандмауэра RdpProDefend (вызывает MSI при удалении)
        ///   --console   отладочный запуск движка без службы (от администратора, служба должна быть остановлена)
        ///   без ключей  открыть панель (ярлык в меню «Пуск»)
        /// </summary>
        [STAThread]
        private static int Main(string[] args)
        {
            string mode = args.FirstOrDefault()?.ToLowerInvariant() ?? "";

            if (mode == "--service")
            {
                ServiceBase.Run(new DefendService());
                return 0;
            }
            if (mode == "--cleanup")
            {
                try { FirewallManager.RemoveAllOurRules(); return 0; }
                catch { return 1; }
            }

            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += (s, e) => UiLog.Error(e.Exception);
            AppDomain.CurrentDomain.UnhandledException += (s, e) => UiLog.Write("НЕОБРАБОТАННАЯ ОШИБКА: " + e.ExceptionObject);
            UiLog.Write($"Запуск {AppInfo.Version}, режим '{mode}', пользователь {Environment.UserDomainName}\\{Environment.UserName}, сессия {System.Diagnostics.Process.GetCurrentProcess().SessionId}");

            if (mode == "--console") { RunConsole(); return 0; }
            return RunTray(mode != "--tray");
        }

        private static int RunTray(bool openPanel)
        {
            // Один трей на сессию. Повторный запуск (ярлык) просит уже работающий трей открыть панель.
            using (var mutex = new Mutex(true, @"Local\RdpProDefendTray", out bool first))
            {
                if (!first)
                {
                    if (openPanel)
                    {
                        try { using (var ev = EventWaitHandle.OpenExisting(OpenPanelEvent)) ev.Set(); }
                        catch { }
                    }
                    return 0;
                }
                Application.Run(new TrayApp(openPanel));
                return 0;
            }
        }

        private static void RunConsole()
        {
            using (var id = WindowsIdentity.GetCurrent())
                if (!new WindowsPrincipal(id).IsInRole(WindowsBuiltInRole.Administrator))
                {
                    MessageBox.Show("Отладочный режим нужно запускать от администратора.", AppInfo.Name);
                    return;
                }
            bool running = false;
            try
            {
                using (var sc = new ServiceController(AppInfo.ServiceName))
                    running = sc.Status != ServiceControllerStatus.Stopped;
            }
            catch { }
            if (running)
            {
                MessageBox.Show("Служба RdpProDefend запущена — остановите её перед отладочным запуском.", AppInfo.Name);
                return;
            }
            var host = new Host();
            host.Start();
            MessageBox.Show("Движок запущен в отладочном режиме.\nЖурнал: " + Store.LogDir + "\n\nОК — остановить.", AppInfo.Name);
            host.Stop();
        }
    }
}
