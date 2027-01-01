using System;
using System.Threading;
using System.Windows.Forms;

namespace RdpProDefend.Tray
{
    /// <summary>
    /// Надёжная передача вызовов в UI-поток через скрытый контрол с созданным окном.
    /// (SynchronizationContext.Current до Application.Run может быть «пустым» контекстом,
    /// который отправляет вызовы в пул потоков — так панель создавалась в чужом потоке и висла.)
    /// </summary>
    internal sealed class UiContext : SynchronizationContext
    {
        private readonly Control _control;
        public int ThreadId { get; }

        public UiContext()
        {
            _control = new Control();
            _control.CreateControl();
            var _ = _control.Handle;        // окно создаётся в текущем (главном) потоке
            ThreadId = Thread.CurrentThread.ManagedThreadId;
        }

        public override void Post(SendOrPostCallback d, object state)
        {
            try { _control.BeginInvoke(d, state); }
            catch (Exception ex) { UiLog.Write("Post в UI-поток не удался: " + ex.Message); }
        }

        public override void Send(SendOrPostCallback d, object state)
        {
            if (Thread.CurrentThread.ManagedThreadId == ThreadId) d(state);
            else _control.Invoke(d, state);
        }

        public override SynchronizationContext CreateCopy() => this;
    }
}
