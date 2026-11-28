using System.Buffers.Binary;
using System.Text;
using FireBrick.Core.Engine;
using Xunit;

namespace FireBrick.Tests;

public class AdblockTests
{
    [Fact]
    public void FilterEngine_ParsesHostsPlainAndAdGuardFormats()
    {
        Assert.True(AdblockFilterEngine.TryParseFilterLine("0.0.0.0 ads.example.com", out var d1, out var ex1));
        Assert.Equal("ads.example.com", d1);
        Assert.False(ex1);

        Assert.True(AdblockFilterEngine.TryParseFilterLine("||tracker.example.net^", out var d2, out var ex2));
        Assert.Equal("tracker.example.net", d2);
        Assert.False(ex2);

        Assert.True(AdblockFilterEngine.TryParseFilterLine("@@||safe.example.net^", out var d3, out var ex3));
        Assert.Equal("safe.example.net", d3);
        Assert.True(ex3);

        Assert.False(AdblockFilterEngine.TryParseFilterLine("# 0.0.0.0 commented.com", out _, out _));
        Assert.False(AdblockFilterEngine.TryParseFilterLine("127.0.0.1 localhost", out _, out _));
    }

    [Fact]
    public void FilterEngine_MatchesSubdomainsAndRespectsAllowlist()
    {
        var engine = new AdblockFilterEngine();
        engine.Reload(
            [("Test List", ["0.0.0.0 doubleclick.net", "||telemetry.example.com^"])],
            customBlockDomains: ["custom-ad.org"],
            allowlistDomains: ["safe.telemetry.example.com"]);

        Assert.True(engine.IsBlocked("ad.doubleclick.net", out var list1));
        Assert.Equal("Test List", list1);

        Assert.True(engine.IsBlocked("sub.custom-ad.org", out var list2));
        Assert.Equal("Custom Blocklist", list2);

        Assert.True(engine.IsBlocked("metrics.telemetry.example.com", out _));
        Assert.False(engine.IsBlocked("safe.telemetry.example.com", out _));
        Assert.False(engine.IsBlocked("sub.safe.telemetry.example.com", out _));
    }

    [Fact]
    public void DnsWireParser_ParsesQueryAndBuildsSinkholeResponse()
    {
        // Build a minimal DNS query for "ads.test.com" type A (1) class IN (1)
        var query = new List<byte>
        {
            0x12, 0x34, // TxId
            0x01, 0x00, // Standard query, RD=1
            0x00, 0x01, // QDCOUNT=1
            0x00, 0x00, // ANCOUNT=0
            0x00, 0x00, // NSCOUNT=0
            0x00, 0x00, // ARCOUNT=0
            3, (byte)'a', (byte)'d', (byte)'s',
            4, (byte)'t', (byte)'e', (byte)'s', (byte)'t',
            3, (byte)'c', (byte)'o', (byte)'m',
            0,          // Root
            0x00, 0x01, // QTYPE = A
            0x00, 0x01  // QCLASS = IN
        };

        Assert.True(AdblockFilterEngine.TryParseDnsQuery(query.ToArray(), out var txId, out var qname, out var qtype, out var qclass, out var qEnd));
        Assert.Equal((ushort)0x1234, txId);
        Assert.Equal("ads.test.com", qname);
        Assert.Equal((ushort)1, qtype);
        Assert.Equal((ushort)1, qclass);

        var resp = AdblockFilterEngine.BuildDnsSinkholeResponse(query.ToArray(), qEnd, qtype);
        Assert.Equal(qEnd + 16, resp.Length);
        Assert.Equal((ushort)0x1234, BinaryPrimitives.ReadUInt16BigEndian(resp.AsSpan(0, 2)));
        Assert.Equal((ushort)1, BinaryPrimitives.ReadUInt16BigEndian(resp.AsSpan(6, 2))); // ANCOUNT=1
        // Last 4 bytes are 0.0.0.0
        Assert.Equal(0, resp[^1] | resp[^2] | resp[^3] | resp[^4]);
    }

    [Fact]
    public void TlsSniExtractor_ExtractsHostnameFromClientHello()
    {
        var hostBytes = Encoding.ASCII.GetBytes("ads.example.com");
        // SNI extension body: listLen(2) + nameType(1) + nameLen(2) + hostBytes
        var sniExtBody = new byte[2 + 1 + 2 + hostBytes.Length];
        BinaryPrimitives.WriteUInt16BigEndian(sniExtBody.AsSpan(0, 2), (ushort)(1 + 2 + hostBytes.Length));
        sniExtBody[2] = 0x00;
        BinaryPrimitives.WriteUInt16BigEndian(sniExtBody.AsSpan(3, 2), (ushort)hostBytes.Length);
        hostBytes.CopyTo(sniExtBody.AsSpan(5));

        var payload = new List<byte>
        {
            0x16, 0x03, 0x01, 0x00, 0x50, // TLS Record header
            0x01, 0x00, 0x00, 0x4C,       // ClientHello header
            0x03, 0x03                    // Version TLS 1.2
        };
        payload.AddRange(new byte[32]); // Random
        payload.Add(0);                 // SessionIdLen = 0
        payload.AddRange([0x00, 0x02, 0x13, 0x01]); // CipherSuitesLen=2 + 1 suite
        payload.AddRange([0x01, 0x00]); // CompressionMethodsLen=1 + null

        var extTotalLen = 4 + sniExtBody.Length;
        payload.Add((byte)(extTotalLen >> 8));
        payload.Add((byte)(extTotalLen & 0xFF));
        payload.AddRange([0x00, 0x00]); // server_name extension type
        payload.Add((byte)(sniExtBody.Length >> 8));
        payload.Add((byte)(sniExtBody.Length & 0xFF));
        payload.AddRange(sniExtBody);

        Assert.True(AdblockFilterEngine.TryExtractTlsSni(payload.ToArray(), out var sni));
        Assert.Equal("ads.example.com", sni);
    }

    [Fact]
    public void HostsSyncEngine_PreservesUserEntriesAndCleansUpFencedBlock()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), "FireBrickAdblockTest_" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(tempDir);
        try
        {
            var hostsPath = Path.Combine(tempDir, "hosts");
            var backupPath = Path.Combine(tempDir, "hosts.bak");
            File.WriteAllText(hostsPath, "127.0.0.1 my-local-dev.test\r\n");

            var engine = new AdblockHostsSyncEngine(hostsPath, backupPath);
            Assert.True(engine.Apply(["ads.example.com", "tracker.example.org"], flushDns: false));
            Assert.True(engine.IsApplied);
            Assert.Equal(2, engine.AppliedDomainCount);

            var content = File.ReadAllText(hostsPath);
            Assert.Contains("127.0.0.1 my-local-dev.test", content);
            Assert.Contains(AdblockHostsSyncEngine.BeginMarker, content);
            Assert.Contains("0.0.0.0 ads.example.com", content);

            engine.Clear(flushDns: false);
            Assert.False(engine.IsApplied);
            var cleared = File.ReadAllText(hostsPath);
            Assert.Contains("127.0.0.1 my-local-dev.test", cleared);
            Assert.DoesNotContain(AdblockHostsSyncEngine.BeginMarker, cleared);
            Assert.DoesNotContain("ads.example.com", cleared);
        }
        finally
        {
            Directory.Delete(tempDir, recursive: true);
        }
    }
}
