using System;
using System.Collections.Generic;
using System.Net;
using System.Runtime.InteropServices;
using System.Text;

namespace RdpProDefend.Service
{
    internal static class Native
    {
        // ---------------- Локальные учётные записи ----------------

        [DllImport("netapi32.dll", CharSet = CharSet.Unicode)]
        private static extern int NetUserEnum(string serverName, int level, int filter, out IntPtr bufPtr,
            int prefMaxLen, out int entriesRead, out int totalEntries, ref int resumeHandle);

        [DllImport("netapi32.dll")]
        private static extern int NetApiBufferFree(IntPtr buffer);

        private const int FILTER_NORMAL_ACCOUNT = 2;
        private const int MAX_PREFERRED_LENGTH = -1;
        private const int NERR_Success = 0;
        private const int ERROR_MORE_DATA = 234;

        /// <summary>Имена локальных пользователей (USER_INFO_0).</summary>
        public static List<string> LocalUserNames()
        {
            var names = new List<string>();
            int resume = 0;
            int status;
            do
            {
                status = NetUserEnum(null, 0, FILTER_NORMAL_ACCOUNT, out IntPtr buf, MAX_PREFERRED_LENGTH,
                    out int read, out _, ref resume);
                if (status != NERR_Success && status != ERROR_MORE_DATA) break;
                try
                {
                    for (int i = 0; i < read; i++)
                    {
                        IntPtr p = Marshal.ReadIntPtr(buf, i * IntPtr.Size);
                        string name = Marshal.PtrToStringUni(p);
                        if (!string.IsNullOrEmpty(name)) names.Add(name);
                    }
                }
                finally { if (buf != IntPtr.Zero) NetApiBufferFree(buf); }
            } while (status == ERROR_MORE_DATA);
            return names;
        }

        // ---------------- Слушающие порты ----------------

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedTcpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

        [DllImport("iphlpapi.dll", SetLastError = true)]
        private static extern uint GetExtendedUdpTable(IntPtr table, ref int size, bool order, int af, int tableClass, uint reserved);

        private const int AF_INET = 2;
        private const int AF_INET6 = 23;
        private const int TCP_TABLE_OWNER_PID_LISTENER = 3;
        private const int UDP_TABLE_OWNER_PID = 1;

        public struct Listener
        {
            public string Protocol;
            public IPAddress Address;
            public int Port;
            public int Pid;
        }

        public static List<Listener> GetListeners()
        {
            var list = new List<Listener>();
            ReadTable(true, AF_INET, list);
            ReadTable(true, AF_INET6, list);
            ReadTable(false, AF_INET, list);
            ReadTable(false, AF_INET6, list);
            return list;
        }

        private static int PortFrom(int raw) => ((raw & 0xFF) << 8) | ((raw >> 8) & 0xFF);

        private static void ReadTable(bool tcp, int af, List<Listener> list)
        {
            int size = 0;
            int cls = tcp ? TCP_TABLE_OWNER_PID_LISTENER : UDP_TABLE_OWNER_PID;
            if (tcp) GetExtendedTcpTable(IntPtr.Zero, ref size, false, af, cls, 0);
            else GetExtendedUdpTable(IntPtr.Zero, ref size, false, af, cls, 0);
            if (size <= 0) return;
            size += 4096;
            IntPtr buf = Marshal.AllocHGlobal(size);
            try
            {
                uint rc = tcp ? GetExtendedTcpTable(buf, ref size, false, af, cls, 0)
                              : GetExtendedUdpTable(buf, ref size, false, af, cls, 0);
                if (rc != 0) return;
                int count = Marshal.ReadInt32(buf);
                IntPtr row = buf + 4;
                string proto = tcp ? "TCP" : "UDP";
                for (int i = 0; i < count; i++)
                {
                    var l = new Listener { Protocol = proto };
                    if (af == AF_INET)
                    {
                        if (tcp)
                        {   // MIB_TCPROW_OWNER_PID: state, localAddr, localPort, remoteAddr, remotePort, pid (6 x 4)
                            l.Address = new IPAddress(BitConverter.GetBytes(Marshal.ReadInt32(row, 4)));
                            l.Port = PortFrom(Marshal.ReadInt32(row, 8));
                            l.Pid = Marshal.ReadInt32(row, 20);
                            row += 24;
                        }
                        else
                        {   // MIB_UDPROW_OWNER_PID: localAddr, localPort, pid (3 x 4)
                            l.Address = new IPAddress(BitConverter.GetBytes(Marshal.ReadInt32(row, 0)));
                            l.Port = PortFrom(Marshal.ReadInt32(row, 4));
                            l.Pid = Marshal.ReadInt32(row, 8);
                            row += 12;
                        }
                    }
                    else
                    {
                        var addr = new byte[16];
                        Marshal.Copy(row, addr, 0, 16);
                        l.Address = new IPAddress(addr);
                        if (tcp)
                        {   // localAddr[16], scope, port, remoteAddr[16], scope, port, state, pid = 56
                            l.Port = PortFrom(Marshal.ReadInt32(row, 20));
                            l.Pid = Marshal.ReadInt32(row, 52);
                            row += 56;
                        }
                        else
                        {   // localAddr[16], scope, port, pid = 28
                            l.Port = PortFrom(Marshal.ReadInt32(row, 20));
                            l.Pid = Marshal.ReadInt32(row, 24);
                            row += 28;
                        }
                    }
                    list.Add(l);
                }
            }
            finally { Marshal.FreeHGlobal(buf); }
        }

        // ---------------- Путь к процессу ----------------

        [DllImport("kernel32.dll", SetLastError = true)]
        private static extern IntPtr OpenProcess(int access, bool inherit, int pid);

        [DllImport("kernel32.dll", SetLastError = true, CharSet = CharSet.Unicode)]
        private static extern bool QueryFullProcessImageName(IntPtr hProcess, int flags, StringBuilder name, ref int size);

        [DllImport("kernel32.dll")]
        private static extern bool CloseHandle(IntPtr h);

        private const int PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;

        public static string ProcessPath(int pid)
        {
            if (pid <= 4) return null;
            IntPtr h = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, pid);
            if (h == IntPtr.Zero) return null;
            try
            {
                var sb = new StringBuilder(1024);
                int size = sb.Capacity;
                return QueryFullProcessImageName(h, 0, sb, ref size) ? sb.ToString() : null;
            }
            finally { CloseHandle(h); }
        }
    }
}
