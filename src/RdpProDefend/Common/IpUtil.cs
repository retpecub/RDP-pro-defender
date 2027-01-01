using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Numerics;

namespace RdpProDefend.Common
{
    /// <summary>IP или подсеть в нотации CIDR (IPv4 и IPv6).</summary>
    public sealed class Cidr
    {
        public IPAddress Network { get; }
        public int Prefix { get; }
        public AddressFamily Family => Network.AddressFamily;
        public int MaxPrefix => Family == AddressFamily.InterNetwork ? 32 : 128;
        public bool IsSingle => Prefix == MaxPrefix;

        public Cidr(IPAddress address, int prefix)
        {
            address = IpUtil.Normalize(address);
            int max = address.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            if (prefix < 0 || prefix > max) throw new ArgumentException("Неверный префикс");
            Prefix = prefix;
            Network = Mask(address, prefix);
        }

        public static bool TryParse(string text, out Cidr cidr)
        {
            cidr = null;
            if (string.IsNullOrWhiteSpace(text)) return false;
            text = text.Trim();
            int prefix = -1;
            int slash = text.IndexOf('/');
            string ipPart = text;
            if (slash >= 0)
            {
                ipPart = text.Substring(0, slash);
                if (!int.TryParse(text.Substring(slash + 1), out prefix)) return false;
            }
            if (!IPAddress.TryParse(ipPart, out var ip)) return false;
            ip = IpUtil.Normalize(ip);
            int max = ip.AddressFamily == AddressFamily.InterNetwork ? 32 : 128;
            if (prefix < 0) prefix = max;
            if (prefix > max) return false;
            cidr = new Cidr(ip, prefix);
            return true;
        }

        public bool Contains(IPAddress ip)
        {
            if (ip == null) return false;
            ip = IpUtil.Normalize(ip);
            if (ip.AddressFamily != Family) return false;
            return Mask(ip, Prefix).Equals(Network);
        }

        /// <summary>Пересекается ли с другой подсетью.</summary>
        public bool Overlaps(Cidr other)
        {
            if (other.Family != Family) return false;
            int p = Math.Min(Prefix, other.Prefix);
            return Mask(Network, p).Equals(Mask(other.Network, p));
        }

        public BigInteger First => IpUtil.ToBig(Network);
        public BigInteger Last => First + (BigInteger.One << (MaxPrefix - Prefix)) - 1;

        public override string ToString() => IsSingle ? Network.ToString() : Network + "/" + Prefix;

        private static IPAddress Mask(IPAddress ip, int prefix)
        {
            byte[] b = ip.GetAddressBytes();
            for (int i = 0; i < b.Length; i++)
            {
                int bits = prefix - i * 8;
                if (bits >= 8) continue;
                if (bits <= 0) { b[i] = 0; continue; }
                b[i] &= (byte)(0xFF << (8 - bits));
            }
            return new IPAddress(b);
        }
    }

    public static class IpUtil
    {
        private static readonly Cidr[] PrivateRanges = new[]
        {
            "10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10",
            "127.0.0.0/8", "169.254.0.0/16", "0.0.0.0/8",
            "::1/128", "fe80::/10", "fc00::/7", "::/128"
        }.Select(s => { Cidr.TryParse(s, out var c); return c; }).ToArray();

        public static IEnumerable<Cidr> PrivateCidrs => PrivateRanges;

        public static IPAddress Normalize(IPAddress ip)
        {
            if (ip == null) return null;
            if (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.IsIPv4MappedToIPv6) return ip.MapToIPv4();
            if (ip.AddressFamily == AddressFamily.InterNetworkV6 && ip.ScopeId != 0)
                return new IPAddress(ip.GetAddressBytes());
            return ip;
        }

        /// <summary>Разбор IP из поля события: "-", "", "::ffff:192.0.2.4", "192.0.2.4:5555".</summary>
        public static bool TryParseEventIp(string text, out IPAddress ip)
        {
            ip = null;
            if (string.IsNullOrWhiteSpace(text)) return false;
            text = text.Trim();
            if (text == "-" || text == "::" || text == "0.0.0.0") return false;
            if (IPAddress.TryParse(text, out ip)) { ip = Normalize(ip); return !IsUnspecified(ip); }
            // IPv4 с портом
            int colon = text.LastIndexOf(':');
            if (colon > 0 && text.IndexOf(':') == colon && IPAddress.TryParse(text.Substring(0, colon), out ip))
            {
                ip = Normalize(ip);
                return !IsUnspecified(ip);
            }
            ip = null;
            return false;
        }

        private static bool IsUnspecified(IPAddress ip) =>
            ip.Equals(IPAddress.Any) || ip.Equals(IPAddress.IPv6Any) || ip.Equals(IPAddress.None);

        public static bool IsPrivate(IPAddress ip) => PrivateRanges.Any(r => r.Contains(ip));

        public static string SubnetOf(IPAddress ip, int prefixV4)
        {
            ip = Normalize(ip);
            int prefix = ip.AddressFamily == AddressFamily.InterNetwork ? prefixV4 : 64;
            return new Cidr(ip, prefix).ToString();
        }

        public static BigInteger ToBig(IPAddress ip)
        {
            byte[] be = ip.GetAddressBytes();
            byte[] le = new byte[be.Length + 1];          // +1 нулевой байт = положительное число
            for (int i = 0; i < be.Length; i++) le[i] = be[be.Length - 1 - i];
            return new BigInteger(le);
        }

        public static IPAddress FromBig(BigInteger value, AddressFamily family)
        {
            int len = family == AddressFamily.InterNetwork ? 4 : 16;
            byte[] le = value.ToByteArray();
            byte[] be = new byte[len];
            for (int i = 0; i < len && i < le.Length; i++) be[len - 1 - i] = le[i];
            return new IPAddress(be);
        }

        /// <summary>
        /// Все адреса семейства, КРОМЕ исключённых подсетей, в виде диапазонов "a-b" для правила файрвола.
        /// Используется для закрытия порта "только извне".
        /// </summary>
        public static List<string> Complement(IEnumerable<Cidr> excluded, AddressFamily family)
        {
            int bits = family == AddressFamily.InterNetwork ? 32 : 128;
            BigInteger max = (BigInteger.One << bits) - 1;
            var ranges = excluded.Where(c => c.Family == family)
                                 .Select(c => (Start: c.First, End: c.Last))
                                 .OrderBy(r => r.Start).ToList();
            var result = new List<string>();
            BigInteger cursor = 0;
            foreach (var r in ranges)
            {
                if (r.End < cursor) continue;
                if (r.Start > cursor) result.Add(Range(cursor, r.Start - 1, family));
                cursor = r.End + 1;
                if (cursor > max) return result;
            }
            if (cursor <= max) result.Add(Range(cursor, max, family));
            return result;
        }

        private static string Range(BigInteger a, BigInteger b, AddressFamily f)
        {
            var ia = FromBig(a, f);
            if (a == b) return ia.ToString();
            return ia + "-" + FromBig(b, f);
        }
    }
}
