using System;
using System.Collections.Generic;
using System.IO;
using System.IO.Pipes;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading;
using RdpProDefend.Common;

namespace RdpProDefend.Service
{
    /// <summary>
    /// Named pipe для трея. ACL канала — главная защита: подключиться могут только SYSTEM,
    /// администраторы (с повышенными правами) и учётки/группы из списка доступа. Сетевой доступ запрещён.
    /// </summary>
    public class PipeServer
    {
        private readonly Func<PipeRequest, PipeResponse> _handler;
        private readonly Func<IEnumerable<string>> _allowedSids;
        private Thread _thread;
        private volatile bool _stop;

        public PipeServer(Func<PipeRequest, PipeResponse> handler, Func<IEnumerable<string>> allowedSids)
        {
            _handler = handler;
            _allowedSids = allowedSids;
        }

        public void Start()
        {
            _thread = new Thread(Loop) { IsBackground = true, Name = "pipe" };
            _thread.Start();
        }

        public void Stop()
        {
            _stop = true;
            Recycle();
        }

        /// <summary>
        /// Пересоздать ожидающий экземпляр канала с новым ACL (после изменения списка доступа).
        /// Делается холостым подключением от имени службы.
        /// </summary>
        public void Recycle()
        {
            try
            {
                using (var c = new NamedPipeClientStream(".", AppInfo.PipeName, PipeDirection.InOut))
                    c.Connect(500);
            }
            catch { }
        }

        private PipeSecurity BuildSecurity()
        {
            var sec = new PipeSecurity();
            // Запрет для сетевых подключений (\\server\pipe\...)
            sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.NetworkSid, null),
                PipeAccessRights.FullControl, AccessControlType.Deny));
            sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.LocalSystemSid, null),
                PipeAccessRights.FullControl, AccessControlType.Allow));
            sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid, null),
                PipeAccessRights.ReadWrite, AccessControlType.Allow));
            foreach (var s in _allowedSids())
            {
                try
                {
                    sec.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(s), PipeAccessRights.ReadWrite, AccessControlType.Allow));
                }
                catch { /* битый SID пропускаем */ }
            }
            return sec;
        }

        private void Loop()
        {
            while (!_stop)
            {
                NamedPipeServerStream server = null;
                try
                {
                    server = new NamedPipeServerStream(AppInfo.PipeName, PipeDirection.InOut, NamedPipeServerStream.MaxAllowedServerInstances,
                        PipeTransmissionMode.Byte, PipeOptions.None, 64 * 1024, 64 * 1024, BuildSecurity());
                    server.WaitForConnection();
                    if (_stop) { server.Dispose(); break; }
                    var conn = server;
                    server = null;
                    ThreadPool.QueueUserWorkItem(_ => Serve(conn));
                }
                catch (Exception ex)
                {
                    server?.Dispose();
                    Store.Log("Pipe: " + ex.Message);
                    Thread.Sleep(1000);
                }
            }
        }

        private void Serve(NamedPipeServerStream pipe)
        {
            using (pipe)
            {
                try
                {
                    var enc = new UTF8Encoding(false);
                    var reader = new StreamReader(pipe, enc);
                    var writer = new StreamWriter(pipe, enc) { AutoFlush = true };
                    string line = reader.ReadLine();
                    if (string.IsNullOrEmpty(line)) return;   // холостое подключение (Recycle)
                    PipeResponse resp;
                    try
                    {
                        var req = Json.Deserialize<PipeRequest>(line);
                        resp = _handler(req);
                    }
                    catch (Exception ex)
                    {
                        resp = new PipeResponse { Ok = false, Error = ex.Message };
                    }
                    writer.WriteLine(Json.Serialize(resp));
                    pipe.WaitForPipeDrain();
                }
                catch (IOException) { }
                catch (Exception ex) { Store.Log("Pipe serve: " + ex.Message); }
            }
        }
    }
}
