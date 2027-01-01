using System;
using System.Drawing;
using System.Linq;
using System.Windows.Forms;
using RdpProDefend.Common;
using static RdpProDefend.Tray.Appearance;

namespace RdpProDefend.Tray
{
    internal sealed class ActivityChart : Control
    {
        internal Dashboard Data;
        public ActivityChart() { DoubleBuffered = true; ResizeRedraw = true; Dock = DockStyle.Fill; }
        protected override void OnPaint(PaintEventArgs e)
        {
            var g = e.Graphics;
            g.Clear(Canvas);
            int w = Width, h = Height;
            if (w < 300 || h < 190) return;
            void TextAt(string text, int x, int y, int width, Color color, Font font)
            {
                TextRenderer.DrawText(g, text, font, new Rectangle(x,y,Math.Max(width,1),font.Height+5), color,
                    TextFormatFlags.NoPadding | TextFormatFlags.SingleLine | TextFormatFlags.EndEllipsis);
            }
            if (Data == null) { TextAt(L("Запрашиваем данные службы…","Waiting for service…"),20,20,w-30,Muted,Font); return; }
            var st = Data.Status;
            int gap = 10, card = (w - 5*gap) / 4;
            int top = Math.Min(h / 3, Math.Max(80,Font.Height*5));
            var numbers = new[] { Data.Failures.Sum(), Data.Bans.Sum(), Data.Simulated.Sum(), st.BlacklistCount };
            var names = English ? new[] { "Failed sign-ins", "New blocks", "Simulated blocks", "Denylist now" }
                                : new[] { "Ошибки входа", "Новые баны", "Был бы бан", "Чёрный список сейчас" };
            using (var large = new Font(Font.FontFamily, Math.Min(top / 2,36), FontStyle.Bold, GraphicsUnit.Pixel))
            using (var fill = new SolidBrush(Surface))
            {
                for (int i=0;i<4;i++)
                {
                    int x = gap + i*(card+gap);
                    g.FillRectangle(fill,x,6,card,top-6);
                    TextAt(names[i],x+13,13,card-22,Muted,Font);
                    TextAt(numbers[i].ToString("N0"),x+12,16+Font.Height,card-22,i==1 ? Warning : Ink,large);
                }
                int y = top + gap;
                g.FillRectangle(fill,gap,y,w-gap*2,h-y-gap);
                int left=70, right=w-30, start=y+Font.Height+26, bottom=h-46;
                if (bottom <= start) return;
                TextAt(L("За 60 минут   /   ошибки входа","Last 60 minutes   /   failed sign-ins"),25,y+9,300,Accent,Font);
                TextAt(L("Блокировки","Blocks"),345,y+9,155,Warning,Font);
                TextAt(L("Наблюдение","Simulations"),505,y+9,170,Good,Font);
                int peak = Math.Max(2,Math.Max(Data.Failures.Max(),Math.Max(Data.Bans.Max(), Data.Simulated.Max())));
                for (int k=0;k<=2;k++)
                {
                    int v=peak*k/2, line=bottom-(int)((double)v/peak*(bottom-start));
                    using (var pen=new Pen(Canvas)) g.DrawLine(pen,left,line,right,line);
                    TextAt(v.ToString(),18,line-Font.Height/2,left-20,Muted,Font);
                }
                float step=(right-left)/60f;
                using (var bar = new SolidBrush(Accent))
                using (var ban = new SolidBrush(Warning))
                using (var sim = new SolidBrush(Good))
                for (int j=0;j<60;j++)
                {
                    float x=left+j*step, scale=(bottom-start)/(float)peak;
                    void Draw(int n, float offset, Brush brush)
                    {
                        if (n==0) return;
                        float size=Math.Max(2,n*scale);
                        g.FillRectangle(brush,x+offset*step,bottom-size,Math.Max(1,step*0.28f),size);
                    }
                    Draw(Data.Failures[j],0,bar); Draw(Data.Bans[j],0.30f,ban); Draw(Data.Simulated[j],0.6f,sim);
                    if (j%10==0 || j==59)
                        TextAt(Data.SampleUtc.AddMinutes(j-59).ToLocalTime().ToString("HH:mm"),
                            Math.Min((int)x-10,right-43),bottom+6,64,Muted,Font);
                }
            }
        }
    }

    public partial class MainForm
    {
        internal event Action Reopen;
        private readonly ActivityChart _chart = new ActivityChart();
        private readonly Label _mode = new Label { Dock=DockStyle.Top, Height=42, TextAlign=ContentAlignment.MiddleLeft, Padding=new Padding(14,0,0,0) };
        private readonly Label _health = new Label { Dock=DockStyle.Bottom, Height=114, Padding=new Padding(14,8,8,0), AutoEllipsis=true };
        private bool _loading;
        private Button _testTelegram;
        private static Button ActionButton(string caption, Action action)
        {
            var b = new Button { Text=caption, AutoSize=true, Padding=new Padding(9,4,9,4), Margin=new Padding(5), Cursor=Cursors.Hand };
            b.Click += (_,e)=>action();
            return b;
        }
        private void BuildOverview()
        {
            var page = Page(L("Обзор","Overview"),"overview");
            var actions = new FlowLayoutPanel { Dock=DockStyle.Top, AutoSize=true, Padding=new Padding(4) };
            actions.Controls.Add(ActionButton(L("Обновить","Refresh"),LoadOverview));
            actions.Controls.Add(ActionButton(L("Создать копию","Back up now"),() =>
                UiUtil.Bg(this,()=>PipeClient.Call<string>("backup",null,30000),
                    name=>{ UiUtil.Info(this,@"%ProgramData%\RdpProDefend\backups\"+name); LoadOverview(); },Fail)));
            _testTelegram=ActionButton(L("Тест Telegram","Test Telegram"),() =>
                UiUtil.Bg(this,()=>PipeClient.Call<bool>("telegramTest"),ok=>LoadOverview(),Fail));
            _testTelegram.Enabled=false;
            actions.Controls.Add(_testTelegram);
            actions.Controls.Add(ActionButton(L("Тема","Theme"),() => { Dark=!Dark; Save(); Apply(this); Invalidate(true); LoadOverview(); }));
            actions.Controls.Add(ActionButton(English ? "Русский" : "English",()=>{ if (!_installing) { English=!English; Save(); Reopen?.Invoke(); } }));
            page.Controls.Add(_chart);
            page.Controls.Add(_health);
            page.Controls.Add(_mode);
            page.Controls.Add(actions);
        }
        private void LoadOverview()
        {
            if (_loading) return;
            _loading=true;
            UiUtil.Bg(this,()=>PipeClient.Call<Dashboard>("dashboard"),d =>
            {
                _loading=false;
                Present(d);
            },ex=>{
                _loading=false;
                _mode.Text=L("Служба недоступна. Данные не обновляются.","Service unavailable. Data is stale.");
                _mode.ForeColor=Warning;
                _health.Text=ex.Message;
                _testTelegram.Enabled=false;
                Fail(ex);
            });
        }
        internal void Present(Dashboard d)
        {
            var s=d.Status;
            _lastStatus=s;
            _chart.Data=d;
            _chart.Invalidate();
            bool warning=!s.WatchSecurity || !s.WatchRdpCoreTs || d.Dropped>0 || d.SaveFailed || d.BackupFailed ||
                !string.IsNullOrEmpty(s.FirewallError) || d.Telegram=="error" || !d.FirewallChecked;
            string mode=s.Paused ? L("Пауза","Paused") : s.ProtectionEnabled ? L("Автобан включён","Auto-blocking enabled") : L("Режим наблюдения","Observation mode");
            _mode.Text=$"{mode}     •     RDP {s.RdpPort}     •     {L("Баны IP","Blocked IPs")}  {s.ActiveBans}     •     {L("Подсети","Subnets")}  {s.SubnetBans}     •     {L("Служба с","Online since")} {s.StartedUtc.ToLocalTime():dd.MM HH:mm}";
            _mode.ForeColor=s.Paused ? Warning : s.ProtectionEnabled ? Good : Accent;
            string Health(bool ok) => ok ? "OK" : L("нет данных","unavailable");
            string fw=s.FirewallError ?? (d.FirewallChecked ? "OK" : L("ожидание проверки","pending check"));
            string backup=d.BackupFailed ? L("ошибка","failed") : d.Backup ?? "—";
            _health.Text=$"Security   {Health(s.WatchSecurity)}       RdpCoreTS   {Health(s.WatchRdpCoreTs)}       {L("Очередь","Queue")}   {d.Pending}       {L("Потери","Dropped")}   {d.Dropped}\n" +
                $"{L("Брандмауэр","Firewall")}   {fw}      •      {L("Правила блокировки","Block rules")}   {s.FirewallRules}\n" +
                $"{L("Последняя копия","Last backup")}   {backup}      •      Telegram   {d.Telegram}      •      {L("Запись настроек","Settings storage")}   {Health(!d.SaveFailed)}";
            _health.ForeColor=warning ? Warning : Ink;
            _testTelegram.Enabled=d.Telegram!="off" && d.Telegram!="sending";
            SetStatus(L("Обновлено ","Updated ")+d.SampleUtc.ToLocalTime().ToString("HH:mm:ss")+
                L("   •   События с запуска службы, без истории Windows","   •   Live events since startup, excluding replay"));
        }
    }
}
