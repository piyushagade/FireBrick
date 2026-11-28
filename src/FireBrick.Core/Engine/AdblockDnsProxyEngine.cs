using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Http;
using System.Net.Http.Headers;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using FireBrick.Core.Models;

namespace FireBrick.Core.Engine;

/// <summary>
/// Tier 2 (Driverless): Local DNS sinkhole on 127.0.0.1:53 (UDP &amp; TCP) with
/// DoH / UDP upstream forwarding and automatic adapter DNS configuration/restoration.
/// </summary>
public sealed class AdblockDnsProxyEngine : IDisposable
{
    private readonly AdblockFilterEngine _filter;
    private readonly Action<AdblockQueryEventDto> _onQuery;
    private readonly HttpClient _dohClient = new() { Timeout = TimeSpan.FromSeconds(5) };

    private readonly object _lock = new();
    private CancellationTokenSource? _cts;
    private UdpClient? _udpListener;
    private TcpListener? _tcpListener;
    private Task? _udpTask;
    private Task? _tcpTask;
    private readonly List<string> _modifiedInterfaces = new();

    private string _upstreamDns = "1.1.1.1";
    private bool _useDoh = true;

    public bool IsRunning { get; private set; }
    public string? LastError { get; private set; }

    public AdblockDnsProxyEngine(AdblockFilterEngine filter, Action<AdblockQueryEventDto> onQuery)
    {
        _filter = filter;
        _onQuery = onQuery;
    }

    public void UpdateUpstream(string upstreamDns, bool useDoh)
    {
        _upstreamDns = string.IsNullOrWhiteSpace(upstreamDns) ? "1.1.1.1" : upstreamDns.Trim();
        _useDoh = useDoh;
    }

    public bool Start(string upstreamDns, bool useDoh, bool configureSystemDns = true)
    {
        lock (_lock)
        {
            if (IsRunning)
            {
                UpdateUpstream(upstreamDns, useDoh);
                return true;
            }

            try
            {
                LastError = null;
                UpdateUpstream(upstreamDns, useDoh);

                var ep = new IPEndPoint(IPAddress.Loopback, 53);
                _udpListener = new UdpClient(ep);
                _tcpListener = new TcpListener(ep);
                _tcpListener.Start();

                _cts = new CancellationTokenSource();
                var ct = _cts.Token;

                _udpTask = Task.Run(() => RunUdpLoopAsync(ct), ct);
                _tcpTask = Task.Run(() => RunTcpLoopAsync(ct), ct);

                if (configureSystemDns)
                {
                    SetActiveInterfacesDnsToLoopback();
                }

                IsRunning = true;
                return true;
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                StopInternal();
                return false;
            }
        }
    }

    public void Stop()
    {
        lock (_lock)
        {
            StopInternal();
        }
    }

    private void StopInternal()
    {
        try { _cts?.Cancel(); } catch { }
        try { _udpListener?.Close(); _udpListener?.Dispose(); } catch { }
        try { _tcpListener?.Stop(); } catch { }
        _udpListener = null;
        _tcpListener = null;
        _cts?.Dispose();
        _cts = null;

        RestoreModifiedInterfacesDns();
        IsRunning = false;
    }

    private async Task RunUdpLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _udpListener != null)
        {
            try
            {
                var result = await _udpListener.ReceiveAsync(ct).ConfigureAwait(false);
                _ = Task.Run(() => HandleUdpQueryAsync(result.Buffer, result.RemoteEndPoint, ct), ct);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch { }
        }
    }

    private async Task HandleUdpQueryAsync(byte[] query, IPEndPoint clientEp, CancellationToken ct)
    {
        try
        {
            byte[]? response = await ProcessDnsMessageAsync(query, clientEp.Address.ToString(), ct).ConfigureAwait(false);
            if (response != null && _udpListener != null)
            {
                await _udpListener.SendAsync(response, response.Length, clientEp).ConfigureAwait(false);
            }
        }
        catch { }
    }

    private async Task RunTcpLoopAsync(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _tcpListener != null)
        {
            try
            {
                var client = await _tcpListener.AcceptTcpClientAsync(ct).ConfigureAwait(false);
                _ = Task.Run(() => HandleTcpClientAsync(client, ct), ct);
            }
            catch (OperationCanceledException) { break; }
            catch (ObjectDisposedException) { break; }
            catch { }
        }
    }

    private async Task HandleTcpClientAsync(TcpClient client, CancellationToken ct)
    {
        using (client)
        {
            try
            {
                var stream = client.GetStream();
                var lenBuf = new byte[2];
                if (await ReadExactAsync(stream, lenBuf, ct).ConfigureAwait(false) < 2) return;
                ushort len = BinaryPrimitives.ReadUInt16BigEndian(lenBuf);
                if (len < 12 || len > 4096) return;

                var query = new byte[len];
                if (await ReadExactAsync(stream, query, ct).ConfigureAwait(false) < len) return;

                var clientIp = (client.Client.RemoteEndPoint as IPEndPoint)?.Address.ToString() ?? "127.0.0.1";
                var response = await ProcessDnsMessageAsync(query, clientIp, ct).ConfigureAwait(false);
                if (response == null) return;

                var respLen = new byte[2];
                BinaryPrimitives.WriteUInt16BigEndian(respLen, (ushort)response.Length);
                await stream.WriteAsync(respLen, ct).ConfigureAwait(false);
                await stream.WriteAsync(response, ct).ConfigureAwait(false);
            }
            catch { }
        }
    }

    private async Task<byte[]?> ProcessDnsMessageAsync(byte[] query, string clientIp, CancellationToken ct)
    {
        if (AdblockFilterEngine.TryParseDnsQuery(query, out _, out var qname, out var qtype, out _, out var qEnd))
        {
            if (_filter.IsBlocked(qname, out var matchedList))
            {
                _onQuery(new AdblockQueryEventDto
                {
                    TimestampUtc = DateTimeOffset.UtcNow,
                    Domain = qname,
                    Action = "Blocked",
                    MatchedList = matchedList,
                    Source = "DNS Proxy",
                    ClientIp = clientIp
                });

                return AdblockFilterEngine.BuildDnsSinkholeResponse(query, qEnd, qtype);
            }

            _onQuery(new AdblockQueryEventDto
            {
                TimestampUtc = DateTimeOffset.UtcNow,
                Domain = qname,
                Action = "Allowed",
                MatchedList = string.Empty,
                Source = "DNS Proxy",
                ClientIp = clientIp
            });
        }

        return await ForwardUpstreamAsync(query, ct).ConfigureAwait(false);
    }

    private async Task<byte[]?> ForwardUpstreamAsync(byte[] query, CancellationToken ct)
    {
        if (_useDoh)
        {
            try
            {
                var dohUrl = ResolveDohEndpoint(_upstreamDns);
                using var content = new ByteArrayContent(query);
                content.Headers.ContentType = new MediaTypeHeaderValue("application/dns-message");
                using var req = new HttpRequestMessage(HttpMethod.Post, dohUrl) { Content = content };
                req.Headers.Accept.Add(new MediaTypeWithQualityHeaderValue("application/dns-message"));

                using var resp = await _dohClient.SendAsync(req, ct).ConfigureAwait(false);
                if (resp.IsSuccessStatusCode)
                    return await resp.Content.ReadAsByteArrayAsync(ct).ConfigureAwait(false);
            }
            catch { }
        }

        // Fallback or direct UDP upstream
        try
        {
            var upstreamIp = IPAddress.TryParse(_upstreamDns, out var parsed) ? parsed : IPAddress.Parse("1.1.1.1");
            if (IPAddress.IsLoopback(upstreamIp))
                upstreamIp = IPAddress.Parse("1.1.1.1");

            using var udp = new UdpClient();
            udp.Client.ReceiveTimeout = 3000;
            await udp.SendAsync(query, query.Length, new IPEndPoint(upstreamIp, 53)).ConfigureAwait(false);
            using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(ct);
            timeoutCts.CancelAfter(3000);
            var res = await udp.ReceiveAsync(timeoutCts.Token).ConfigureAwait(false);
            return res.Buffer;
        }
        catch
        {
            return null;
        }
    }

    private static string ResolveDohEndpoint(string upstreamDns) => upstreamDns switch
    {
        "8.8.8.8" or "8.8.4.4" => "https://dns.google/dns-query",
        "9.9.9.9" or "149.112.112.112" => "https://dns.quad9.net/dns-query",
        "94.140.14.14" or "94.140.15.15" => "https://dns.adguard-dns.com/dns-query",
        _ => "https://cloudflare-dns.com/dns-query"
    };

    private static async Task<int> ReadExactAsync(Stream stream, byte[] buffer, CancellationToken ct)
    {
        int total = 0;
        while (total < buffer.Length)
        {
            int n = await stream.ReadAsync(buffer.AsMemory(total, buffer.Length - total), ct).ConfigureAwait(false);
            if (n <= 0) break;
            total += n;
        }
        return total;
    }

    private void SetActiveInterfacesDnsToLoopback()
    {
        _modifiedInterfaces.Clear();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType is NetworkInterfaceType.Loopback or NetworkInterfaceType.Tunnel) continue;

                // Point IPv4 DNS to 127.0.0.1 via netsh
                if (RunNetsh($"interface ipv4 set dns name=\"{ni.Name}\" static 127.0.0.1 validate=no"))
                {
                    _modifiedInterfaces.Add(ni.Name);
                }
            }
        }
        catch { }
    }

    private void RestoreModifiedInterfacesDns()
    {
        foreach (var name in _modifiedInterfaces.ToList())
        {
            try
            {
                RunNetsh($"interface ipv4 set dns name=\"{name}\" dhcp");
            }
            catch { }
        }
        _modifiedInterfaces.Clear();
    }

    private static bool RunNetsh(string args)
    {
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "netsh.exe",
                Arguments = args,
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var p = Process.Start(psi);
            if (p == null) return false;
            p.WaitForExit(3000);
            return p.ExitCode == 0;
        }
        catch
        {
            return false;
        }
    }

    public void Dispose()
    {
        Stop();
        _dohClient.Dispose();
    }
}
