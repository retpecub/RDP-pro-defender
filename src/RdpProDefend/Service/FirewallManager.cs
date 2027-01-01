using System;
using System.Collections;
using System.Collections.Generic;
using System.Linq;
using System.Net.Sockets;
using RdpProDefend.Common;

namespace RdpProDefend.Service
{
    /// <summary>Снимок правила файрвола для анализа портов.</summary>
    public class FwRuleInfo
    {
        public string Name;
        public string Grouping;
        public bool Enabled;
        public int Direction;   // 1 = in, 2 = out
        public int Action;      // 0 = block, 1 = allow
        public int Protocol;    // 6 tcp, 17 udp, 256 any
        public string LocalPorts;
        public string RemoteAddresses;
        public string ApplicationName;
        public string ServiceName;
        public int Profiles;
        public string PackageId;   // правило приложения Microsoft Store (AppContainer) — действует только для него
        public string LocalAddresses;
    }

    /// <summary>
    /// Работа с Windows Firewall через COM (HNetCfg.FwPolicy2).
    /// Баны складываются в агрегированные правила по 1000 адресов, а не по правилу на IP.
    /// </summary>
    public class FirewallManager
    {
        public const int ChunkSize = 1000;
        private const string BlockPrefix = "RdpProDefend - Block ";
        private const string PortPrefix = "RdpProDefend - Port ";
        private const int NET_FW_RULE_DIR_IN = 1;
        private const int NET_FW_ACTION_BLOCK = 0;
        private const int NET_FW_PROFILE2_ALL = 0x7FFFFFFF;
        private const int NET_FW_IP_PROTOCOL_ANY = 256;

        private readonly Dictionary<string, string> _applied = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

        public int BlockRuleCount { get; private set; }
        public string LastError { get; private set; }

        private static dynamic Policy() => Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FwPolicy2"));
        private static dynamic NewRule() => Activator.CreateInstance(Type.GetTypeFromProgID("HNetCfg.FWRule"));

        private static List<dynamic> OurRules(object policyObj, string prefix)
        {
            dynamic policy = policyObj;
            var list = new List<dynamic>();
            foreach (dynamic r in (IEnumerable)policy.Rules)
            {
                string name = r.Name as string;
                if (name != null && name.StartsWith(prefix, StringComparison.OrdinalIgnoreCase)) list.Add(r);
            }
            return list;
        }

        /// <summary>Привести блокирующие правила к списку адресов (IP/CIDR).</summary>
        public void SyncBlockRules(IEnumerable<string> entries, bool force = false)
        {
            try
            {
                var all = entries.Distinct(StringComparer.OrdinalIgnoreCase).OrderBy(s => s, StringComparer.Ordinal).ToList();
                var chunks = new List<string>();
                for (int i = 0; i < all.Count; i += ChunkSize)
                    chunks.Add(string.Join(",", all.Skip(i).Take(ChunkSize)));

                dynamic policy = Policy();
                var existing = OurRules((object)policy, BlockPrefix).ToDictionary(r => (string)r.Name, r => r, StringComparer.OrdinalIgnoreCase);

                for (int i = 0; i < chunks.Count; i++)
                {
                    string name = BlockPrefix + (i + 1).ToString("000");
                    if (existing.TryGetValue(name, out dynamic rule))
                    {
                        existing.Remove(name);
                        if (!force && _applied.TryGetValue(name, out var prev) && prev == chunks[i]) continue;
                        rule.RemoteAddresses = chunks[i];
                        if (!Convert.ToBoolean(rule.Enabled)) rule.Enabled = true;
                    }
                    else
                    {
                        rule = NewRule();
                        rule.Name = name;
                        rule.Description = "Баны RDP Pro Defend. Не редактируйте вручную — правило перезаписывается службой.";
                        rule.Grouping = AppInfo.FirewallGroup;
                        rule.Direction = NET_FW_RULE_DIR_IN;
                        rule.Action = NET_FW_ACTION_BLOCK;
                        rule.Protocol = NET_FW_IP_PROTOCOL_ANY;
                        rule.Profiles = NET_FW_PROFILE2_ALL;
                        rule.RemoteAddresses = chunks[i];
                        rule.Enabled = true;
                        policy.Rules.Add(rule);
                    }
                    _applied[name] = chunks[i];
                }
                foreach (var name in existing.Keys.ToList())
                {
                    policy.Rules.Remove(name);
                    _applied.Remove(name);
                }
                BlockRuleCount = chunks.Count;
                LastError = null;
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                throw;
            }
        }

        public static string PortRuleName(string proto, int port) => PortPrefix + proto.ToUpperInvariant() + " " + port;

        /// <summary>Привести правила закрытия портов к списку PortBlock.</summary>
        public void SyncPortRules(IEnumerable<PortBlock> blocks, IEnumerable<Cidr> keepAllowed)
        {
            dynamic policy = Policy();
            var existing = OurRules((object)policy, PortPrefix).Select(r => (string)r.Name).ToList();
            foreach (var name in existing) policy.Rules.Remove(name);

            var allowed = keepAllowed.ToList();
            string external = string.Join(",",
                IpUtil.Complement(allowed, AddressFamily.InterNetwork)
                      .Concat(IpUtil.Complement(allowed, AddressFamily.InterNetworkV6)));

            foreach (var b in blocks)
            {
                dynamic rule = NewRule();
                rule.Name = PortRuleName(b.Protocol, b.Port);
                rule.Description = b.ExternalOnly
                    ? "Закрыт извне через RDP Pro Defend (локальные сети и доверенные адреса остаются)."
                    : "Закрыт полностью через RDP Pro Defend.";
                rule.Grouping = AppInfo.FirewallGroup;
                rule.Direction = NET_FW_RULE_DIR_IN;
                rule.Action = NET_FW_ACTION_BLOCK;
                rule.Protocol = b.Protocol.Equals("UDP", StringComparison.OrdinalIgnoreCase) ? 17 : 6;
                rule.LocalPorts = b.Port.ToString();
                rule.Profiles = NET_FW_PROFILE2_ALL;
                if (b.ExternalOnly) rule.RemoteAddresses = external;
                rule.Enabled = true;
                policy.Rules.Add(rule);
            }
        }

        public static List<FwRuleInfo> ReadRules()
        {
            var list = new List<FwRuleInfo>();
            dynamic policy = Policy();
            foreach (dynamic r in (IEnumerable)policy.Rules)
            {
                try
                {
                    list.Add(new FwRuleInfo
                    {
                        Name = r.Name as string,
                        Grouping = r.Grouping as string,
                        Enabled = Convert.ToBoolean(r.Enabled),
                        Direction = Convert.ToInt32(r.Direction),
                        Action = Convert.ToInt32(r.Action),
                        Protocol = Convert.ToInt32(r.Protocol),
                        LocalPorts = r.LocalPorts as string,
                        RemoteAddresses = r.RemoteAddresses as string,
                        ApplicationName = r.ApplicationName as string,
                        ServiceName = r.ServiceName as string,
                        Profiles = Convert.ToInt32(r.Profiles),
                        LocalAddresses = r.LocalAddresses as string,
                        PackageId = TryGet(() => r.LocalAppPackageId as string)
                    });
                }
                catch { /* некоторые системные правила читаются частично */ }
            }
            return list;
        }

        private static string TryGet(Func<string> f)
        {
            try { return f(); } catch { return null; }   // INetFwRule3 есть не во всех версиях Windows
        }

        public static int CurrentProfiles()
        {
            try { return Convert.ToInt32(Policy().CurrentProfileTypes); } catch { return NET_FW_PROFILE2_ALL; }
        }

        /// <summary>Список активных профилей, на которых файрвол выключен.</summary>
        public static List<string> DisabledActiveProfiles()
        {
            var result = new List<string>();
            try
            {
                dynamic policy = Policy();
                int current = Convert.ToInt32(policy.CurrentProfileTypes);
                foreach (var p in new[] { (1, "Domain"), (2, "Private"), (4, "Public") })
                {
                    if ((current & p.Item1) == 0) continue;
                    bool enabled = Convert.ToBoolean(policy.FirewallEnabled[p.Item1]);
                    if (!enabled) result.Add(p.Item2);
                }
            }
            catch { throw new InvalidOperationException("Cannot query firewall profiles"); }
            return result;
        }

        /// <summary>Адреса из правил RDPDefender ("RDP Defender - Block x.x.x.x").</summary>
        public static List<string> ReadRdpDefenderRules(bool delete)
        {
            var addrs = new List<string>();
            var names = new List<string>();
            dynamic policy = Policy();
            foreach (dynamic r in (IEnumerable)policy.Rules)
            {
                string name = r.Name as string;
                if (name == null || !name.StartsWith("RDP Defender", StringComparison.OrdinalIgnoreCase)) continue;
                if (Convert.ToInt32(r.Action) != NET_FW_ACTION_BLOCK) continue;
                string ra = r.RemoteAddresses as string;
                if (string.IsNullOrEmpty(ra) || ra == "*") continue;
                foreach (var part in ra.Split(','))
                {
                    string a = part.Trim();
                    // Файрвол хранит "192.0.2.4/255.255.255.255"
                    int slash = a.IndexOf('/');
                    if (slash > 0 && a.Substring(slash + 1) == "255.255.255.255") a = a.Substring(0, slash);
                    if (Cidr.TryParse(a, out var c)) addrs.Add(c.ToString());
                }
                names.Add(name);
            }
            if (delete)
                foreach (var n in names.Distinct()) { try { policy.Rules.Remove(n); } catch { } }
            return addrs.Distinct().ToList();
        }

        public static void RemoveAllOurRules()
        {
            dynamic policy = Policy();
            var names = new List<string>();
            foreach (dynamic r in (IEnumerable)policy.Rules)
            {
                string g = r.Grouping as string;
                string n = r.Name as string;
                if (n != null && (string.Equals(g, AppInfo.FirewallGroup, StringComparison.OrdinalIgnoreCase) ||
                                  n.StartsWith("RdpProDefend", StringComparison.OrdinalIgnoreCase)))
                    names.Add(n);
            }
            foreach (var n in names.Distinct()) { try { policy.Rules.Remove(n); } catch { } }
        }
    }
}
