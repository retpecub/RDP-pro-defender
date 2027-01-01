using System;
using System.IO;
using System.Threading;
using RdpProDefend.Common;

namespace RdpProDefend.Service
{
    public partial class Engine
    {
        private readonly ActivityWindow _activity = new ActivityWindow();
        private readonly TelegramAlerts _telegram = new TelegramAlerts();
        private long _dropped;
        private bool _saveFailed, _backupFailed, _firewallChecked;
        private string _lastBackup;
        private DateTime _nextBackup;

        private string MakeBackup(bool manual)
        {
            if (_testMode) throw new InvalidOperationException("No live backup in test mode");
            try
            {
                _lastBackup = ConfigBackup.Create(AppInfo.DataDir, _settings, _lists, _state, manual);
                _backupFailed = false;
                if (!manual) _nextBackup = DateTime.UtcNow.AddDays(1);
                return _lastBackup;
            }
            catch
            {
                _backupFailed = true;
                if (!manual) _nextBackup = DateTime.UtcNow.AddMinutes(15);
                throw;
            }
        }

        private void AutoBackup()
        {
            if (_testMode || DateTime.UtcNow < _nextBackup) return;
            try { MakeBackup(false); }
            catch (Exception ex) { Store.Log("Backup: " + ex.Message); }
        }

        private Dashboard Overview()
        {
            lock (_sync)
            {
                var report = _activity.Snapshot(DateTime.UtcNow);
                report.Status = GetStatus(long.MaxValue);
                report.Dropped = Interlocked.Read(ref _dropped);
                report.Pending = _queue.Count;
                report.Backup = _lastBackup;
                report.BackupFailed = _backupFailed;
                report.SaveFailed = _saveFailed;
                report.Telegram = _telegram.State;
                report.FirewallChecked = _firewallChecked;
                return report;
            }
        }
    }
}
