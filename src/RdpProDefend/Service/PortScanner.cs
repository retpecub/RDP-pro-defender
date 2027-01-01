using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Linq;
using System.Management;
using System.Net;
using RdpProDefend.Common;

namespace RdpProDefend.Service
{
    public static class PortScanner
    {
        private static readonly Dictionary<string, (string Risk, string Text)> Known = BuildKnown();

        private static Dictionary<string, (string, string)> BuildKnown()
        {
            var d = new Dictionary<string, (string, string)>();
            void T(int p, string r, string t) => d["TCP:" + p] = (r, t);
            void U(int p, string r, string t) => d["UDP:" + p] = (r, t);
            void TR(int a, int b, string r, string t) { for (int p = a; p <= b; p++) T(p, r, t); }

            T(21, "high", "FTP — пароли открытым текстом");
            T(23, "high", "Telnet — пароли открытым текстом");
            T(25, "medium", "SMTP");
            T(53, "medium", "DNS — открытый резолвер используют для DDoS");
            U(53, "medium", "DNS — открытый резолвер используют для DDoS");
            U(69, "high", "TFTP — без авторизации");
            T(88, "high", "Kerberos — контроллер домена");
            T(110, "medium", "POP3");
            T(111, "medium", "RPCbind/portmapper");
            T(135, "high", "RPC Endpoint Mapper — частая цель атак");
            U(137, "high", "NetBIOS Name");
            U(138, "high", "NetBIOS Datagram");
            T(139, "high", "NetBIOS Session (SMB)");
            U(161, "medium", "SNMP — утечка сведений о системе");
            T(389, "high", "LDAP — контроллер домена");
            U(389, "high", "CLDAP — используют для DDoS-усиления");
            T(445, "high", "SMB — шары, EternalBlue, перебор паролей");
            T(636, "medium", "LDAPS");
            T(1433, "high", "MS SQL Server — перебор пароля sa");
            U(1434, "high", "SQL Browser");
            T(1521, "high", "Oracle");
            TR(1540, 1541, "high", "Кластер 1С (агент/менеджер)");
            T(1545, "high", "1С RAS — администрирование кластера");
            TR(1560, 1591, "high", "Кластер 1С — рабочие процессы");
            T(1723, "medium", "PPTP VPN — устаревший протокол");
            U(1900, "medium", "SSDP/UPnP");
            T(2049, "high", "NFS");
            T(2179, "medium", "Hyper-V VMConnect");
            T(3268, "high", "Global Catalog — контроллер домена");
            T(3306, "high", "MySQL");
            T(3389, "high", "RDP на стандартном порту — сканируется постоянно");
            U(3389, "high", "RDP UDP на стандартном порту");
            T(5432, "high", "PostgreSQL");
            T(5357, "medium", "WSDAPI");
            TR(5900, 5903, "high", "VNC — часто слабые пароли");
            T(5985, "high", "WinRM HTTP — удалённый PowerShell");
            T(5986, "medium", "WinRM HTTPS");
            T(6379, "high", "Redis — часто без пароля");
            T(9200, "high", "Elasticsearch");
            T(11211, "high", "memcached");
            U(11211, "high", "memcached — DDoS-усиление");
            T(27017, "high", "MongoDB");
            T(47001, "medium", "WinRM listener (обычно только локально)");
            T(80, "info", "HTTP");
            T(443, "info", "HTTPS");
            T(8080, "info", "HTTP (альтернативный)");
            U(500, "info", "IPsec IKE");
            U(4500, "info", "IPsec NAT-T");
            T(1194, "info", "OpenVPN");
            U(1194, "info", "OpenVPN");
            return d;
        }

        public static List<PortInfo> Scan(int rdpPort, IList<PortBlock> ourBlocks)
        {
            var listeners = Native.GetListeners();
            var services = ServicesByPid();
            var procCache = new Dictionary<int, (string Name, string Path)>();
            List<FwRuleInfo> rules;
            try { rules = FirewallManager.ReadRules(); } catch { rules = new List<FwRuleInfo>(); }
            int profiles = FirewallManager.CurrentProfiles();

            // Группируем одинаковые порт/протокол/процесс (IPv4 и IPv6 слушают оба)
            var groups = listeners.GroupBy(l => (l.Protocol, l.Port, l.Pid));
            var result = new List<PortInfo>();
            foreach (var g in groups)
            {
                var first = g.First();
                if (!procCache.TryGetValue(first.Pid, out var proc))
                {
                    proc = (ProcName(first.Pid), Native.ProcessPath(first.Pid));
                    procCache[first.Pid] = proc;
                }
                bool loopback = g.All(l => IPAddress.IsLoopback(l.Address));
                // Слушает только на приватных/link-local адресах (не 0.0.0.0 / ::) — из интернета недоступен
                bool lanOnly = !loopback && g.All(l =>
                    !l.Address.Equals(IPAddress.Any) && !l.Address.Equals(IPAddress.IPv6Any) &&
                    (IPAddress.IsLoopback(l.Address) || IpUtil.IsPrivate(l.Address)));
                var info = new PortInfo
                {
                    Protocol = first.Protocol,
                    Port = first.Port,
                    Pid = first.Pid,
                    LocalAddress = string.Join(", ", g.Select(l => l.Address.ToString()).Distinct()),
                    Process = proc.Name,
                    ProcessPath = proc.Path,
                    Services = services.TryGetValue(first.Pid, out var s) ? s : "",
                    LoopbackOnly = loopback
                };

                var block = ourBlocks.FirstOrDefault(b => b.Port == info.Port &&
                                                          b.Protocol.Equals(info.Protocol, StringComparison.OrdinalIgnoreCase));
                info.BlockedBy = block == null ? "" : (block.ExternalOnly ? "ext" : "all");

                if (Known.TryGetValue(info.Protocol + ":" + info.Port, out var k)) { info.Risk = k.Risk; info.RiskText = k.Text; }
                else { info.Risk = ""; info.RiskText = ""; }
                if (info.Port == rdpPort && info.Protocol == "TCP")
                {
                    info.Risk = info.Port == 3389 ? "high" : "info";
                    info.RiskText = info.Port == 3389
                        ? "RDP на стандартном порту — защищается RDP Pro Defend, но лучше сменить порт"
                        : "RDP (нестандартный порт) — защищается RDP Pro Defend";
                }
                else if (info.Protocol == "UDP" && info.Port == rdpPort)
                {
                    info.Risk = "info"; info.RiskText = "RDP UDP — защищается RDP Pro Defend";
                }

                if (loopback)
                {
                    info.Firewall = "только локально (127.0.0.1)";
                    info.LikelyOpen = false;
                }
                else if (lanOnly)
                {
                    info.Firewall = "только локальная сеть (слушает приватный адрес)";
                    info.LikelyOpen = false;
                }
                else if (block != null)
                {
                    info.Firewall = block.ExternalOnly ? "закрыт извне (RDP Pro Defend)" : "закрыт полностью (RDP Pro Defend)";
                    info.LikelyOpen = false;
                }
                else
                {
                    var allow = FindRule(rules, info, profiles, action: 1);
                    var deny = FindRule(rules, info, profiles, action: 0, wholeInternet: true);
                    if (deny != null)
                    {
                        info.Firewall = "закрыт правилом «" + deny.Name + "»";
                        info.LikelyOpen = false;
                    }
                    else if (allow != null)
                    {
                        bool limited = !string.IsNullOrEmpty(allow.RemoteAddresses) && allow.RemoteAddresses != "*";
                        info.Firewall = "открыт правилом «" + allow.Name + "»" + (limited ? " (только с адресов: " + Short(allow.RemoteAddresses) + ")" : "");
                        info.LikelyOpen = !limited || !OnlyPrivate(allow.RemoteAddresses);
                    }
                    else
                    {
                        info.Firewall = "нет разрешающего правила";
                        info.LikelyOpen = false;
                    }
                }
                result.Add(info);
            }
            return result.OrderByDescending(p => p.LikelyOpen)
                         .ThenBy(p => RiskOrder(p.Risk))
                         .ThenBy(p => p.Protocol).ThenBy(p => p.Port).ToList();
        }

        private static int RiskOrder(string r) => r == "high" ? 0 : r == "medium" ? 1 : r == "info" ? 2 : 3;

        private static string Short(string s) => s.Length > 60 ? s.Substring(0, 60) + "…" : s;

        private static bool OnlyPrivate(string remote)
        {
            foreach (var part in remote.Split(','))
            {
                string p = part.Trim();
                if (p.Equals("LocalSubnet", StringComparison.OrdinalIgnoreCase)) continue;
                string ipText = p.Split('-')[0].Split('/')[0];
                if (!IPAddress.TryParse(ipText, out var ip) || !IpUtil.IsPrivate(ip)) return false;
            }
            return true;
        }

        private static FwRuleInfo FindRule(List<FwRuleInfo> rules, PortInfo p, int profiles, int action, bool wholeInternet = false)
        {
            int proto = p.Protocol == "TCP" ? 6 : 17;
            foreach (var r in rules)
            {
                if (!r.Enabled || r.Direction != 1 || r.Action != action) continue;
                if ((r.Profiles & profiles) == 0) continue;
                if (!string.IsNullOrEmpty(r.PackageId)) continue;   // правило Store-приложения, к обычным процессам не относится
                if (r.Protocol != 256 && r.Protocol != proto) continue;
                if (!PortMatches(r.LocalPorts, p)) continue;
                if (!string.IsNullOrEmpty(r.ApplicationName) && r.ApplicationName != "*")
                {
                    if (p.ProcessPath == null) { if (p.Pid != 4) continue; if (!r.ApplicationName.Equals("System", StringComparison.OrdinalIgnoreCase)) continue; }
                    else if (!string.Equals(Environment.ExpandEnvironmentVariables(r.ApplicationName), p.ProcessPath, StringComparison.OrdinalIgnoreCase)) continue;
                }
                if (!string.IsNullOrEmpty(r.ServiceName) && r.ServiceName != "*")
                {
                    if (string.IsNullOrEmpty(p.Services)) continue;
                    if (!p.Services.Split(new[] { ", " }, StringSplitOptions.None).Any(s => s.Equals(r.ServiceName, StringComparison.OrdinalIgnoreCase))) continue;
                }
                if (wholeInternet && !string.IsNullOrEmpty(r.RemoteAddresses) && r.RemoteAddresses != "*") continue;
                return r;
            }
            return null;
        }

        private static bool PortMatches(string localPorts, PortInfo p)
        {
            if (string.IsNullOrEmpty(localPorts) || localPorts == "*") return true;
            foreach (var part in localPorts.Split(','))
            {
                string s = part.Trim();
                if (s.Equals("RPC", StringComparison.OrdinalIgnoreCase)) { if (p.Port >= 49152) return true; continue; }
                if (s.Equals("RPC-EPMap", StringComparison.OrdinalIgnoreCase)) { if (p.Port == 135) return true; continue; }
                int dash = s.IndexOf('-');
                if (dash > 0 && int.TryParse(s.Substring(0, dash), out int a) && int.TryParse(s.Substring(dash + 1), out int b))
                { if (p.Port >= a && p.Port <= b) return true; continue; }
                if (int.TryParse(s, out int one) && one == p.Port) return true;
            }
            return false;
        }

        private static string ProcName(int pid)
        {
            if (pid == 0) return "System Idle";
            if (pid == 4) return "System";
            try { return Process.GetProcessById(pid).ProcessName; } catch { return "?"; }
        }

        private static Dictionary<int, string> ServicesByPid()
        {
            var d = new Dictionary<int, List<string>>();
            try
            {
                using (var searcher = new ManagementObjectSearcher("SELECT Name, ProcessId FROM Win32_Service WHERE State='Running'"))
                    foreach (ManagementObject mo in searcher.Get())
                    {
                        int pid = Convert.ToInt32(mo["ProcessId"]);
                        if (pid == 0) continue;
                        if (!d.TryGetValue(pid, out var l)) d[pid] = l = new List<string>();
                        l.Add((string)mo["Name"]);
                    }
            }
            catch { }
            return d.ToDictionary(kv => kv.Key, kv => string.Join(", ", kv.Value));
        }
    }
}
