using System;
using System.Drawing;
using System.Threading.Tasks;
using System.Windows.Forms;
using RdpProDefend.Common;
using static RdpProDefend.Tray.Appearance;

namespace RdpProDefend.Tray
{
    internal static class ReleasePoll
    {
        internal static Updates.Candidate Available;
        internal static DateTime Next, Checked;
        internal static bool Busy, Failed;
        internal static event Action Changed;
        internal static async void Check(bool manual)
        {
            if (Busy || (!manual && (!Auto || DateTime.UtcNow < Next))) return;
            Busy=true;
            Changed?.Invoke();
            try { Available=await Task.Run(()=>Updates.Check()); Failed=false; }
            catch { Available=null; Failed=true; }
            finally
            {
                Checked=DateTime.UtcNow;
                Next=Checked.AddHours(6);
                Busy=false;
                Changed?.Invoke();
            }
        }
    }

    public partial class MainForm
    {
        private readonly Label _release = new Label { AutoSize=true, Padding=new Padding(8,12,8,12) };
        private Button _install, _check;
        private bool _installing;
        internal void ShowAbout() { _tabs.SelectedIndex=_tabs.TabCount-1; }
        private void BuildAbout()
        {
            var page=Page(L("О программе","About"),"about");
            var list=new FlowLayoutPanel { Dock=DockStyle.Fill, FlowDirection=FlowDirection.TopDown, WrapContents=false, AutoScroll=true, Padding=new Padding(22) };
            page.Controls.Add(list);
            list.Controls.Add(new Label { Text="RDP Pro Defender   "+AppInfo.Version,AutoSize=true,Font=new Font(Font.FontFamily,18,FontStyle.Bold),Margin=new Padding(6,8,6,12) });
            list.Controls.Add(new Label { Text="retpecub   /   MIT   /   .NET Framework 4.7.2",AutoSize=true,Margin=new Padding(8) });
            var auto=new CheckBox { Text=L("Проверять GitHub при запуске и каждые 6 часов","Check GitHub at startup and every 6 hours"),Checked=Auto,AutoSize=true,Margin=new Padding(8,20,8,6) };
            auto.CheckedChanged+=(_,e)=>{ Auto=auto.Checked; Save(); if (Auto) ReleasePoll.Check(false); };
            list.Controls.Add(auto);
            list.Controls.Add(_release);
            _check=ActionButton(L("Проверить обновления","Check for updates"),()=>ReleasePoll.Check(true));
            _install=ActionButton(L("Обновить","Update"),InstallRelease);
            list.Controls.Add(_check);
            list.Controls.Add(_install);
            list.Controls.Add(ActionButton(L("Релизы на GitHub","GitHub releases"),()=>System.Diagnostics.Process.Start(Updates.Repo+"/releases")));
            list.Controls.Add(new Label { AutoSize=true, Margin=new Padding(8,20,8,6), MaximumSize=new Size(710,0),
                Text=L("Обновления берутся из стабильных релизов. Проверяем SHA-256 и данные MSI. Перед установкой создаём резервную копию. Служба будет перезапущена.",
                       "Stable GitHub releases only. SHA-256 and MSI metadata are checked before backup and installation. The service will restart.") });
            FormClosing+=(_,e)=>{ if (_installing && e.CloseReason==CloseReason.UserClosing) e.Cancel=true; };
            ReleasePoll.Changed+=RenderRelease;
            FormClosed+=(_,e)=>ReleasePoll.Changed-=RenderRelease;
            RenderRelease();
        }
        private void RenderRelease()
        {
            if (IsDisposed) return;
            var c=ReleasePoll.Available;
            _check.Enabled=!ReleasePoll.Busy && !_installing;
            _install.Enabled=_check.Enabled && c!=null;
            _release.Text=_installing ? L("Подготовка MSI…","Preparing MSI…") :
                ReleasePoll.Busy ? L("Проверяем GitHub…","Checking GitHub…") :
                ReleasePoll.Failed ? L("Не удалось проверить релиз. Повторите позже.","Release check failed. Try again later.") :
                c!=null ? L("Доступна версия ","Available version ")+c.Version :
                ReleasePoll.Checked==default(DateTime) ? L("Проверка ещё не выполнялась","Not checked yet") :
                L("Новых стабильных версий нет. Проверено ","No newer stable release. Checked ")+ReleasePoll.Checked.ToLocalTime().ToString("g");
            _tabs.TabPages[_tabs.TabCount-1].Text=L("О программе","About")+(c!=null ? " ↑" : "");
        }
        private void InstallRelease()
        {
            var c=ReleasePoll.Available;
            if (c==null || _installing || !UiUtil.Confirm(this,L("Установить версию ","Install version ")+c.Version+
                L("? Служба перезапустится. Сохраните работу и убедитесь, что есть доступ через консоль.","? The service will restart. Save your work and ensure console access."))) return;
            _installing=true;
            RenderRelease();
            UiUtil.Bg(this,()=>{ Updates.Install(c); return true; },ok=>{
                _installing=false; RenderRelease();
                UiUtil.Info(this,L("Откройте панель заново через меню «Пуск».","Reopen the panel from the Start menu."));
                Application.Exit();
            },ex=>{ _installing=false; RenderRelease(); UiUtil.Info(this,L("Установка не завершена. ","Installation did not complete. ")+ex.Message); });
        }
    }
}
