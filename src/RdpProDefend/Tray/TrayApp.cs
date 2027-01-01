using System;
using System.Drawing;
using System.Linq;
using System.Threading;
using System.Windows.Forms;
using RdpProDefend.Common;

namespace RdpProDefend.Tray
{
    /// <summary>
    /// Значок в трее. Появляется только если служба пустила текущего пользователя в канал.
    /// Если доступа нет — процесс молча завершается (так работает «видно только админам»).
    /// </summary>
    public class TrayApp : ApplicationContext
    {
        private readonly UiContext _ui;
        private NotifyIcon _icon;
        private System.Threading.Timer _poll;
        private MainForm _form;
        private long _lastAlert = -1;
        private DateTime _started;
        private string _notifiedVersion;
        private bool _authorized;
        private int _busy;
        private int _unreachable;
        private string _lastError;
        private readonly EventWaitHandle _openEvent;
        private RegisteredWaitHandle _openWait;
        private readonly Icon _iconOk = UiUtil.ShieldIcon(Color.FromArgb(40, 140, 60));
        private readonly Icon _iconOff = UiUtil.ShieldIcon(Color.FromArgb(220, 140, 20));
        private readonly Icon _iconErr = UiUtil.ShieldIcon(Color.FromArgb(200, 40, 40));
        private readonly Icon _iconGray = UiUtil.ShieldIcon(Color.FromArgb(130, 130, 130));
        private readonly bool _openOnStart;

        public TrayApp(bool openOnStart)
        {
            _openOnStart = openOnStart;
            _ui = new UiContext();
            UiLog.Write("UI-поток: " + _ui.ThreadId);
            // Повторный запуск exe (ярлык в «Пуске») сигналит сюда — открываем панель
            _openEvent = new EventWaitHandle(false, EventResetMode.AutoReset, Program.OpenPanelEvent);
            _openWait = ThreadPool.RegisterWaitForSingleObject(_openEvent, (o, t) => _ui.Post(_ => OnOpenRequest(), null), null, -1, false);
            _poll = new System.Threading.Timer(_ => Poll(), null, 0, 3000);
            HangWatchdog.Start(_ui);
        }

        private void Poll()
        {
            if (Interlocked.Exchange(ref _busy, 1) == 1) return;
            try
            {
                var st = PipeClient.Call<StatusInfo>("status", PipeClient.Args("lastAlert", Math.Max(0, _lastAlert).ToString()), 2000);
                _ui.Post(_ => OnStatus(st), null);
            }
            catch (UnauthorizedAccessException)
            {
                UiLog.Write("Нет доступа к каналу службы");
                // Нет прав на канал — этому пользователю трей не положен
                if (!_authorized)
                    _ui.Post(_ =>
                    {
                        if (_openOnStart)
                            MessageBox.Show("Нет доступа к службе RDP Pro Defend.\nПопросите администратора добавить вашу учётку на вкладке «Доступ».",
                                AppInfo.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        ExitThread();
                    }, null);
                else _ui.Post(_ => OnDisconnected("Доступ к службе отозван"), null);
            }
            catch (Exception ex)
            {
                _lastError = ex.Message;
                // Служба не запущена: до первого успешного ответа значок не показываем, просто ждём
                if (_authorized) _ui.Post(_ => OnDisconnected("Служба недоступна: " + ex.Message), null);
                else if (_openOnStart)
                    _ui.Post(_ =>
                    {
                        MessageBox.Show("Служба RDP Pro Defend не запущена.\n" + ex.Message, AppInfo.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
                        ExitThread();
                    }, null);
                else if (++_unreachable > 20) _ui.Post(_ => ExitThread(), null);   // ~5 минут ждём службу после входа и выходим
                else _poll.Change(15000, 15000);
            }
            finally { Interlocked.Exchange(ref _busy, 0); }
        }

        private ToolStripMenuItem _observeItem, _pauseItem, _resumeItem, _startServiceItem;

        private void EnsureIcon()
        {
            if (_icon != null) return;
            UiLog.Write("Доступ к службе есть, показываю значок");
            _authorized = true;
            _poll.Change(3000, 3000);
            var menu = new ContextMenuStrip();
            menu.Items.Add("Открыть панель", null, (s, e) => OpenForm()).Font = new Font(menu.Font, FontStyle.Bold);
            menu.Items.Add(new ToolStripSeparator());

            _observeItem = new ToolStripMenuItem("Режим наблюдения (не банить, только журнал)", null, (s, e) => ToggleObserve());
            menu.Items.Add(_observeItem);

            _pauseItem = new ToolStripMenuItem("Приостановить защиту");
            foreach (var (title, minutes) in new[] { ("на 15 минут", 15), ("на 1 час", 60), ("на 4 часа", 240), ("до ручного включения", 0) })
                _pauseItem.DropDownItems.Add(title, null, (s, e) => Pause(minutes));
            menu.Items.Add(_pauseItem);

            _resumeItem = new ToolStripMenuItem("▶ Возобновить защиту", null, (s, e) => Command("resume", null)) { Visible = false };
            _resumeItem.Font = new Font(menu.Font, FontStyle.Bold);
            menu.Items.Add(_resumeItem);

            _startServiceItem = new ToolStripMenuItem("▶ Запустить службу", null, (s, e) => StartService()) { Visible = false };
            menu.Items.Add(_startServiceItem);

            menu.Items.Add(new ToolStripSeparator());
            menu.Items.Add("Скрыть значок (служба продолжит работу)", null, (s, e) => { _icon.Visible = false; ExitThread(); });
            menu.Items.Add(Appearance.L("О программе и обновления", "About and updates"), null, (s,e)=>{ OpenForm(); _form?.ShowAbout(); });
            Appearance.StyleMenu(menu.Items);
            _icon = new NotifyIcon { Icon = _iconGray, Text = AppInfo.Name, ContextMenuStrip = menu, Visible = true };
            _icon.DoubleClick += (s, e) => OpenForm();
            _icon.BalloonTipClicked += (s, e) => OpenForm();
            if (_openOnStart) OpenForm();
        }

        private void OnStatus(StatusInfo st)
        {
            EnsureIcon();
            ReleasePoll.Check(false);
            var release=ReleasePoll.Available;
            if (release!=null && _notifiedVersion!=release.Version)
            {
                _notifiedVersion=release.Version;
                _icon.ShowBalloonTip(8000,AppInfo.Name,Appearance.L("Доступна версия ","Update available: ")+release.Version+Appearance.L(" • О программе"," • About"),ToolTipIcon.Info);
            }
            if (_started != st.StartedUtc)
            {
                if (_started != default(DateTime)) { _lastAlert=0; _started=st.StartedUtc; return; }
                _started=st.StartedUtc;
            }
            bool problem = !string.IsNullOrEmpty(st.FirewallError) || !st.WatchSecurity;
            _icon.Icon = problem ? _iconErr : st.Paused ? _iconGray : st.ProtectionEnabled ? _iconOk : _iconOff;

            string mode = st.Paused
                ? "ПАУЗА" + (st.PausedUntilUtc.HasValue ? " до " + st.PausedUntilUtc.Value.ToLocalTime().ToString("HH:mm") : "")
                : st.ProtectionEnabled ? "защита работает" : "режим наблюдения";
            string text = $"{AppInfo.Name}: {mode}\nБанов: {st.ActiveBans + st.SubnetBans}, атак за час: {st.FailsLastHour}" + (problem ? "\n⚠ есть проблема" : "");
            if (Appearance.English) text = AppInfo.Name + " | " + (problem ? "Warning" : st.Paused ? "Paused" : st.ProtectionEnabled ? "Active" : "Observing");
            _icon.Text = text.Length > 63 ? text.Substring(0, 63) : text;

            _observeItem.Checked = !st.ProtectionEnabled;
            _pauseItem.Visible = !st.Paused;
            _resumeItem.Visible = st.Paused;
            _resumeItem.Text = Appearance.T("▶ Возобновить защиту") + (st.PausedUntilUtc.HasValue ? $" (пауза до {st.PausedUntilUtc.Value.ToLocalTime():HH:mm})" : "");
            _startServiceItem.Visible = false;
            _observeItem.Enabled = _pauseItem.Enabled = true;

            var alerts = st.Alerts ?? new System.Collections.Generic.List<AlertItem>();
            if (_lastAlert < 0)
            {
                // Первый опрос: старые уведомления не показываем
                _lastAlert = alerts.Count > 0 ? alerts.Max(a => a.Id) : 0;
                return;
            }
            foreach (var a in alerts.OrderBy(a => a.Id))
            {
                _lastAlert = Math.Max(_lastAlert, a.Id);
                _icon.ShowBalloonTip(10000, a.Title, a.Text, a.Critical ? ToolTipIcon.Error : ToolTipIcon.Info);
            }
        }

        private void OnOpenRequest()
        {
            if (_icon != null) { OpenForm(); return; }
            MessageBox.Show("Служба RDP Pro Defend не отвечает" + (string.IsNullOrEmpty(_lastError) ? "." : ":\n" + _lastError) +
                            "\n\nПроверьте, что служба RdpProDefend запущена (services.msc).", AppInfo.Name, MessageBoxButtons.OK, MessageBoxIcon.Warning);
        }

        private void OnDisconnected(string why)
        {
            if (_icon == null) return;
            _icon.Icon = _iconGray;
            string t = AppInfo.Name + "\n" + why;
            _icon.Text = t.Length > 63 ? t.Substring(0, 63) : t;
            _startServiceItem.Visible = true;
            _resumeItem.Visible = false;
            _pauseItem.Visible = true;
            _observeItem.Enabled = _pauseItem.Enabled = false;
        }

        private void OpenForm()
        {
            if (Thread.CurrentThread.ManagedThreadId != _ui.ThreadId)
            {
                UiLog.Write("OpenForm вызван не из UI-потока — перенаправляю");
                _ui.Post(_ => OpenForm(), null);
                return;
            }
            if (_form == null || _form.IsDisposed)
            {
                UiLog.Write("Открываю панель");
                _form = new MainForm();
                _form.Reopen += () => { _form.Close(); OpenForm(); };
                _form.Show();
                UiLog.Write("Панель показана");
            }
            else
            {
                if (_form.WindowState == FormWindowState.Minimized) _form.WindowState = FormWindowState.Normal;
                _form.Activate();
            }
        }

        private void ToggleObserve()
        {
            bool observeNow = _observeItem.Checked;
            if (observeNow && MessageBox.Show(
                    Appearance.English ? "Enable automatic blocking? Check simulated blocks and your own IP exclusions first." :
                    "Выключить режим наблюдения и включить автобан?\n\nСлужба начнёт сама банить атакующих по настройкам. " +
                    "Перед этим стоит просмотреть «Журнал → Был бы бан», нет ли там своих адресов.",
                    AppInfo.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Question) != DialogResult.Yes) return;
            Command("protection", PipeClient.Args("on", observeNow ? "1" : "0"));
        }

        private void Pause(int minutes)
        {
            string how = minutes > 0 ? "на " + Common.Durations.Human(TimeSpan.FromMinutes(minutes)) : "до ручного включения";
            if (MessageBox.Show(Appearance.English ? $"Pause protection ({minutes} minutes, 0 means indefinitely)? All address blocks will be suspended." : $"Приостановить защиту {how}?\n\nВсе баны и чёрный список будут сняты из брандмауэра, новые баны ставиться не будут. " +
                                (minutes > 0 ? "По истечении времени защита включится сама." : "Не забудьте включить обратно!"),
                    AppInfo.Name, MessageBoxButtons.YesNo, MessageBoxIcon.Warning) != DialogResult.Yes) return;
            Command("pause", PipeClient.Args("minutes", minutes.ToString()));
        }

        private void Command(string cmd, System.Collections.Generic.Dictionary<string, string> args)
        {
            ThreadPool.QueueUserWorkItem(_ =>
            {
                try { PipeClient.Call(cmd, args, 15000); }
                catch (Exception ex) { _ui.Post(__ => MessageBox.Show(ex.Message, AppInfo.Name), null); }
                Poll();
            });
        }

        private void StartService()
        {
            try
            {
                // Управление службами требует прав администратора — запрос UAC
                System.Diagnostics.Process.Start(new System.Diagnostics.ProcessStartInfo("sc.exe", "start " + AppInfo.ServiceName)
                { Verb = "runas", UseShellExecute = true, WindowStyle = System.Diagnostics.ProcessWindowStyle.Hidden });
            }
            catch (System.ComponentModel.Win32Exception) { /* отказ в UAC */ }
            catch (Exception ex) { MessageBox.Show(ex.Message, AppInfo.Name); }
        }

        protected override void ExitThreadCore()
        {
            try { _poll?.Dispose(); _openWait?.Unregister(null); _openEvent?.Dispose(); } catch { }
            if (_icon != null) { _icon.Visible = false; _icon.Dispose(); }
            base.ExitThreadCore();
        }
    }
}
