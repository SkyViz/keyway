// SPDX-License-Identifier: Apache-2.0
// CIDR / subnet resources (panel T1, round 3): a resource can be a whole subnet plus a port list instead of one
// host:port. Hostnames are never accepted for these, only IP literals, always compared after normalisation
// (IPv4-mapped IPv6 becomes IPv4). The connector re-checks every CIDR session against its OWN --allow list
// (entries "cidr:NET/LEN:PORTS"), never against ticket data, and refuses loopback, link-local, unspecified,
// multicast and its own addresses unless an allow entry names that exact address (/32 or /128).
using System;
using System.Collections.Generic;
using System.Globalization;
using System.Net;
using System.Net.Sockets;

namespace Keyway.Core
{
    public static class Cidr
    {
        public static IPAddress Normalize(IPAddress ip) { return ip.IsIPv4MappedToIPv6 ? ip.MapToIPv4() : ip; }

        public static bool TryNetwork(string s, out IPNetwork n)
        {
            n = default(IPNetwork);
            if (string.IsNullOrEmpty(s) || !s.Contains("/")) return false;
            return IPNetwork.TryParse(s.Trim(), out n);
        }

        /// Ports like "22,443,8000-8100" ("+" also separates, for --allow entries that live in a comma list).
        public static bool ValidPorts(string spec)
        {
            if (string.IsNullOrWhiteSpace(spec)) return false;
            foreach (string part in spec.Split(new char[] { ',', '+' }, StringSplitOptions.RemoveEmptyEntries))
            {
                int a, b;
                if (!Range(part.Trim(), out a, out b) || a < 1 || b > 65535 || a > b) return false;
            }
            return true;
        }

        public static bool PortIn(string spec, int port)
        {
            if (string.IsNullOrWhiteSpace(spec)) return false;
            foreach (string part in spec.Split(new char[] { ',', '+' }, StringSplitOptions.RemoveEmptyEntries))
            {
                int a, b;
                if (Range(part.Trim(), out a, out b) && port >= a && port <= b) return true;
            }
            return false;
        }

        static bool Range(string p, out int a, out int b)
        {
            a = b = 0;
            int dash = p.IndexOf('-');
            if (dash < 0) { if (!int.TryParse(p, NumberStyles.None, CultureInfo.InvariantCulture, out a)) return false; b = a; return true; }
            return int.TryParse(p.Substring(0, dash), NumberStyles.None, CultureInfo.InvariantCulture, out a) &&
                   int.TryParse(p.Substring(dash + 1), NumberStyles.None, CultureInfo.InvariantCulture, out b);
        }

        /// Parses "IP:PORT" or "[IPv6]:PORT" strictly: IP literals only, never a hostname.
        public static bool TryTarget(string target, out IPAddress ip, out int port)
        {
            ip = null; port = 0;
            if (string.IsNullOrEmpty(target)) return false;
            int colon = target.LastIndexOf(':');
            if (colon <= 0) return false;
            string h = target.Substring(0, colon);
            if (h.StartsWith("[") && h.EndsWith("]")) h = h.Substring(1, h.Length - 2);
            else if (h.Contains(":")) return false;   // bare IPv6 must be bracketed
            if (!int.TryParse(target.Substring(colon + 1), NumberStyles.None, CultureInfo.InvariantCulture, out port) || port < 1 || port > 65535) return false;
            if (h.Contains("%")) return false;         // no zone ids
            if (!IPAddress.TryParse(h, out ip)) return false;
            ip = Normalize(ip);
            return true;
        }

        public static string Format(IPAddress ip, int port)
        {
            ip = Normalize(ip);
            return (ip.AddressFamily == AddressFamily.InterNetworkV6 ? "[" + ip + "]" : ip.ToString()) + ":" + port;
        }

        public static bool Contains(string cidr, IPAddress ip)
        {
            IPNetwork n;
            return TryNetwork(cidr, out n) && n.Contains(Normalize(ip));
        }

        /// Loopback, link-local, unspecified, multicast or broadcast (IPv4 and IPv6, after normalisation).
        public static bool IsSpecial(IPAddress ip)
        {
            ip = Normalize(ip);
            if (IPAddress.IsLoopback(ip)) return true;
            if (ip.AddressFamily == AddressFamily.InterNetwork)
            {
                byte[] b = ip.GetAddressBytes();
                return b[0] == 0 || (b[0] == 169 && b[1] == 254) || b[0] >= 224;
            }
            return ip.Equals(IPAddress.IPv6None) || ip.Equals(IPAddress.IPv6Any) || ip.IsIPv6LinkLocal || ip.IsIPv6Multicast || ip.IsIPv6SiteLocal;
        }

        /// The connector's own decision for a CIDR session. allow: its --allow entries; only "cidr:NET/LEN:PORTS"
        /// entries count ("*" and host:port entries never cover a CIDR session). own: this machine's addresses.
        public static bool ConnectorAllows(IEnumerable<string> allow, IPAddress ip, int port, IEnumerable<IPAddress> own, out string why)
        {
            why = null;
            ip = Normalize(ip);
            bool special = IsSpecial(ip);
            if (!special && own != null) foreach (IPAddress o in own) if (Normalize(o).Equals(ip)) { special = true; break; }
            foreach (string e in allow)
            {
                if (!e.StartsWith("cidr:", StringComparison.OrdinalIgnoreCase)) continue;
                string rest = e.Substring(5);
                int c = rest.LastIndexOf(':');
                if (c <= 0) continue;
                IPNetwork n;
                if (!TryNetwork(rest.Substring(0, c), out n) || !PortIn(rest.Substring(c + 1), port) || !n.Contains(ip)) continue;
                int full = ip.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32;
                if (special && n.PrefixLength != full) continue;   // special addresses only when named exactly
                return true;
            }
            why = special ? Format(ip, port) + " is a loopback, link-local or this connector's own address; list it exactly (cidr:" + ip + "/" + (ip.AddressFamily == AddressFamily.InterNetworkV6 ? 128 : 32) + ":" + port + ") in --allow to permit it"
                          : Format(ip, port) + " is not covered by this connector's --allow cidr: entries";
            return false;
        }
    }
}
