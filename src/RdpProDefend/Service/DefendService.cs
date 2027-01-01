using System;
using System.ServiceProcess;
using RdpProDefend.Common;

namespace RdpProDefend.Service
{
    /// <summary>Служба Windows (LocalSystem): движок + канал для трея.</summary>
    public class DefendService : ServiceBase
    {
        private Host _host;

        public DefendService()
        {
            ServiceName = AppInfo.ServiceName;
            CanStop = true;
            CanShutdown = true;
            AutoLog = true;
        }

        protected override void OnStart(string[] args)
        {
            try
            {
                _host = new Host();
                _host.Start();
            }
            catch (Exception ex)
            {
                // Причина в журнал службы и в журнал Windows «Приложение», чтобы было видно, почему не стартовала
                Store.Log("Ошибка запуска службы: " + ex);
                try { EventLog.WriteEntry("Ошибка запуска RDP Pro Defend: " + ex, System.Diagnostics.EventLogEntryType.Error); } catch { }
                throw;
            }
        }

        protected override void OnStop() => _host?.Stop();
        protected override void OnShutdown() => _host?.Stop();
    }

    public class Host
    {
        private Engine _engine;
        private PipeServer _pipe;

        public void Start()
        {
            _engine = new Engine();
            _engine.Start();
            _pipe = new PipeServer(_engine.Handle, () => _engine.AdminSids);
            _engine.PipeAclChanged = () => _pipe.Recycle();
            _pipe.Start();
        }

        public void Stop()
        {
            try { _pipe?.Stop(); } catch { }
            try { _engine?.Stop(); } catch { }
        }
    }
}
