using System;

namespace RdpProDefend.Common
{
    public sealed class Dashboard
    {
        public StatusInfo Status { get; set; }
        public DateTime SampleUtc { get; set; }
        public int[] Failures { get; set; } = new int[60];
        public int[] Bans { get; set; } = new int[60];
        public int[] Simulated { get; set; } = new int[60];
        public int Pending { get; set; }
        public long Dropped { get; set; }
        public string Telegram { get; set; }
        public string Backup { get; set; }
        public bool BackupFailed { get; set; }
        public bool SaveFailed { get; set; }
        public bool FirewallChecked { get; set; }
    }
}
