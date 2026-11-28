using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Net;
using System.Text;

namespace FireBrick.Core.Engine;

/// <summary>
/// High-speed in-memory domain matcher, filter-list parser (Hosts, plain domains, AdGuard ||domain^),
/// DNS wire query parser/sinkhole builder, and TLS ClientHello SNI extractor.
/// </summary>
public sealed class AdblockFilterEngine
{
    private volatile Snapshot _snapshot = new(
        new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase),
        new HashSet<string>(StringComparer.OrdinalIgnoreCase));

    private sealed class Snapshot
    {
        public readonly Dictionary<string, string> BlockedDomains;
        public readonly HashSet<string> AllowlistDomains;

        public Snapshot(Dictionary<string, string> blocked, HashSet<string> allowlist)
        {
            BlockedDomains = blocked;
            AllowlistDomains = allowlist;
        }
    }

    public int BlockedDomainCount => _snapshot.BlockedDomains.Count;

    public void Reload(
        IEnumerable<(string ListName, IEnumerable<string> RawLines)> lists,
        IEnumerable<string> customBlockDomains,
        IEnumerable<string> allowlistDomains)
    {
        var blocked = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        var allow = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (var d in allowlistDomains)
        {
            var norm = NormalizeDomain(d);
            if (!string.IsNullOrEmpty(norm))
                allow.Add(norm);
        }

        foreach (var (listName, lines) in lists)
        {
            foreach (var raw in lines)
            {
                if (!TryParseFilterLine(raw, out var domain, out var isException))
                    continue;

                if (isException)
                    allow.Add(domain);
                else
                    blocked.TryAdd(domain, listName);
            }
        }

        foreach (var d in customBlockDomains)
        {
            var norm = NormalizeDomain(d);
            if (!string.IsNullOrEmpty(norm))
                blocked[norm] = "Custom Blocklist";
        }

        _snapshot = new Snapshot(blocked, allow);
    }

    public IReadOnlyCollection<string> GetAllBlockedDomains()
    {
        var snap = _snapshot;
        if (snap.AllowlistDomains.Count == 0)
            return snap.BlockedDomains.Keys;

        return snap.BlockedDomains.Keys
            .Where(d => !IsDomainInSet(d, snap.AllowlistDomains))
            .ToList();
    }

    public bool IsBlocked(string? domain, out string matchedList)
    {
        matchedList = string.Empty;
        var norm = NormalizeDomain(domain);
        if (string.IsNullOrEmpty(norm))
            return false;

        var snap = _snapshot;
        if (IsDomainInSet(norm, snap.AllowlistDomains))
            return false;

        // Exact or parent-domain suffix match (e.g. sub.ads.example.com -> ads.example.com -> example.com)
        var current = norm;
        while (true)
        {
            if (snap.BlockedDomains.TryGetValue(current, out var listName))
            {
                matchedList = listName;
                return true;
            }

            int dot = current.IndexOf('.');
            if (dot < 0 || dot + 1 >= current.Length)
                break;
            current = current[(dot + 1)..];
        }

        return false;
    }

    private static bool IsDomainInSet(string domain, HashSet<string> set)
    {
        if (set.Count == 0) return false;
        var current = domain;
        while (true)
        {
            if (set.Contains(current))
                return true;

            int dot = current.IndexOf('.');
            if (dot < 0 || dot + 1 >= current.Length)
                break;
            current = current[(dot + 1)..];
        }

        return false;
    }

    public static string NormalizeDomain(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        var s = raw.Trim().TrimEnd('.').ToLowerInvariant();
        if (s.Length == 0 || s.Length > 253) return string.Empty;
        if (s is "localhost" or "localhost.localdomain" or "local" or "broadcasthost" or "ip6-localhost" or "ip6-loopback")
            return string.Empty;
        if (IPAddress.TryParse(s, out _))
            return string.Empty;
        if (!s.Contains('.'))
            return string.Empty;

        foreach (char c in s)
        {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '.' || c == '_'))
                return string.Empty;
        }

        return s;
    }

    /// <summary>
    /// Parses hosts-file lines ("0.0.0.0 ads.com"), plain domains ("ads.com"),
    /// and AdGuard/ABP domain rules ("||ads.com^" or "@@||safe.com^").
    /// </summary>
    public static bool TryParseFilterLine(string? line, out string domain, out bool isException)
    {
        domain = string.Empty;
        isException = false;
        if (string.IsNullOrWhiteSpace(line)) return false;

        var trimmed = line.Trim();
        if (trimmed.StartsWith('#') || trimmed.StartsWith('!') || trimmed.StartsWith('['))
            return false;

        // Strip inline comments
        int hashIdx = trimmed.IndexOf('#');
        if (hashIdx >= 0) trimmed = trimmed[..hashIdx].Trim();
        if (trimmed.Length == 0) return false;

        // AdGuard / ABP exception
        if (trimmed.StartsWith("@@||", StringComparison.Ordinal))
        {
            isException = true;
            trimmed = trimmed[4..];
        }
        else if (trimmed.StartsWith("||", StringComparison.Ordinal))
        {
            trimmed = trimmed[2..];
        }

        // Strip AdGuard modifiers / path / caret
        int caretIdx = trimmed.IndexOf('^');
        if (caretIdx >= 0) trimmed = trimmed[..caretIdx];
        int dollarIdx = trimmed.IndexOf('$');
        if (dollarIdx >= 0) trimmed = trimmed[..dollarIdx];
        int slashIdx = trimmed.IndexOf('/');
        if (slashIdx >= 0) trimmed = trimmed[..slashIdx];

        if (trimmed.Contains('*'))
            return false;

        // Hosts file format: "<ip> <host1> [host2 ...]"
        var parts = trimmed.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        string candidate;
        if (parts.Length >= 2 && IPAddress.TryParse(parts[0], out _))
        {
            candidate = parts[1];
        }
        else if (parts.Length == 1)
        {
            candidate = parts[0];
        }
        else
        {
            return false;
        }

        domain = NormalizeDomain(candidate);
        return domain.Length > 0;
    }

    /// <summary>
    /// Parses a standard UDP DNS query packet (without length prefix) and extracts TxId, QNAME, QTYPE, QCLASS, and question end offset.
    /// </summary>
    public static bool TryParseDnsQuery(
        ReadOnlySpan<byte> packet,
        out ushort txId,
        out string qname,
        out ushort qtype,
        out ushort qclass,
        out int questionEndOffset)
    {
        txId = 0;
        qname = string.Empty;
        qtype = 0;
        qclass = 0;
        questionEndOffset = 0;

        if (packet.Length < 17) return false;

        txId = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(0, 2));
        ushort flags = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(2, 2));
        // QR bit must be 0 (query) and Opcode == 0 (standard query)
        if ((flags & 0xF800) != 0) return false;

        ushort qdCount = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(4, 2));
        if (qdCount < 1) return false;

        int pos = 12;
        var sb = new StringBuilder(64);
        int safety = 0;

        while (pos < packet.Length && safety++ < 64)
        {
            byte len = packet[pos++];
            if (len == 0)
                break;

            // Pointer compression not expected in first question of standard query
            if ((len & 0xC0) != 0)
                return false;

            if (pos + len > packet.Length)
                return false;

            if (sb.Length > 0) sb.Append('.');
            sb.Append(Encoding.ASCII.GetString(packet.Slice(pos, len)));
            pos += len;
        }

        if (pos + 4 > packet.Length || sb.Length == 0)
            return false;

        qtype = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(pos, 2));
        qclass = BinaryPrimitives.ReadUInt16BigEndian(packet.Slice(pos + 2, 2));
        questionEndOffset = pos + 4;
        qname = sb.ToString().ToLowerInvariant();
        return true;
    }

    /// <summary>
    /// Builds a valid DNS sinkhole response for a parsed DNS query:
    /// - Type A (1): returns 0.0.0.0 (TTL 60)
    /// - Type AAAA (28): returns :: (TTL 60)
    /// - Other types: returns NXDOMAIN (RCODE=3)
    /// </summary>
    public static byte[] BuildDnsSinkholeResponse(ReadOnlySpan<byte> queryPacket, int questionEndOffset, ushort qtype)
    {
        bool isA = qtype == 1;
        bool isAaaa = qtype == 28;
        int answerLen = isA ? 16 : (isAaaa ? 28 : 0);

        var resp = new byte[questionEndOffset + answerLen];
        queryPacket[..questionEndOffset].CopyTo(resp);

        // Header flags: QR=1, preserve RD (bit 8), RA=1, RCODE = 0 (NOERROR) for A/AAAA or 3 (NXDOMAIN)
        ushort reqFlags = BinaryPrimitives.ReadUInt16BigEndian(queryPacket.Slice(2, 2));
        ushort respFlags = (ushort)(0x8080 | (reqFlags & 0x0100) | (answerLen > 0 ? 0 : 3));
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(2, 2), respFlags);

        // QDCOUNT = 1, ANCOUNT = 1 or 0, NSCOUNT = 0, ARCOUNT = 0
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(4, 2), 1);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(6, 2), (ushort)(answerLen > 0 ? 1 : 0));
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(8, 2), 0);
        BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(10, 2), 0);

        if (answerLen > 0)
        {
            var ans = resp.AsSpan(questionEndOffset);
            // Pointer to QNAME at offset 12 (0xC00C)
            BinaryPrimitives.WriteUInt16BigEndian(ans.Slice(0, 2), 0xC00C);
            BinaryPrimitives.WriteUInt16BigEndian(ans.Slice(2, 2), qtype);
            BinaryPrimitives.WriteUInt16BigEndian(ans.Slice(4, 2), 1); // IN
            BinaryPrimitives.WriteUInt32BigEndian(ans.Slice(6, 4), 60); // TTL 60s
            ushort rdLen = (ushort)(isA ? 4 : 16);
            BinaryPrimitives.WriteUInt16BigEndian(ans.Slice(10, 2), rdLen);
            // 0.0.0.0 or :: (all zeros) already initialized
        }

        return resp;
    }

    /// <summary>
    /// Extracts the Server Name Indication (SNI) hostname from a TLS ClientHello TCP payload.
    /// </summary>
    public static bool TryExtractTlsSni(ReadOnlySpan<byte> tcpPayload, out string sni)
    {
        sni = string.Empty;
        // Minimum TLS Record (5) + Handshake (4) + Version (2) + Random (32) + SessionIdLen (1)
        if (tcpPayload.Length < 44) return false;

        // ContentType = Handshake (22 / 0x16), HandshakeType = ClientHello (1)
        if (tcpPayload[0] != 0x16 || tcpPayload[5] != 0x01) return false;

        int pos = 5 + 4 + 2 + 32; // Skip record hdr (5), handshake hdr (4), client_version (2), random (32)
        if (pos >= tcpPayload.Length) return false;

        int sessionIdLen = tcpPayload[pos++];
        pos += sessionIdLen;
        if (pos + 2 > tcpPayload.Length) return false;

        int cipherSuitesLen = BinaryPrimitives.ReadUInt16BigEndian(tcpPayload.Slice(pos, 2));
        pos += 2 + cipherSuitesLen;
        if (pos + 1 > tcpPayload.Length) return false;

        int compMethodsLen = tcpPayload[pos++];
        pos += compMethodsLen;
        if (pos + 2 > tcpPayload.Length) return false;

        int extensionsLen = BinaryPrimitives.ReadUInt16BigEndian(tcpPayload.Slice(pos, 2));
        pos += 2;
        int extEnd = Math.Min(tcpPayload.Length, pos + extensionsLen);

        while (pos + 4 <= extEnd)
        {
            ushort extType = BinaryPrimitives.ReadUInt16BigEndian(tcpPayload.Slice(pos, 2));
            ushort extLen = BinaryPrimitives.ReadUInt16BigEndian(tcpPayload.Slice(pos + 2, 2));
            pos += 4;
            if (pos + extLen > extEnd) break;

            if (extType == 0x0000 && extLen >= 5) // server_name
            {
                int listLen = BinaryPrimitives.ReadUInt16BigEndian(tcpPayload.Slice(pos, 2));
                int sniPos = pos + 2;
                int sniEnd = Math.Min(pos + extLen, sniPos + listLen);

                while (sniPos + 3 <= sniEnd)
                {
                    byte nameType = tcpPayload[sniPos];
                    ushort nameLen = BinaryPrimitives.ReadUInt16BigEndian(tcpPayload.Slice(sniPos + 1, 2));
                    sniPos += 3;
                    if (sniPos + nameLen > sniEnd) break;

                    if (nameType == 0x00 && nameLen > 0)
                    {
                        sni = Encoding.ASCII.GetString(tcpPayload.Slice(sniPos, nameLen)).ToLowerInvariant();
                        return true;
                    }

                    sniPos += nameLen;
                }
            }

            pos += extLen;
        }

        return false;
    }
}
