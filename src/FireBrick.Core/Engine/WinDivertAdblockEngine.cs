using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Runtime.InteropServices;
using System.Text;
using FireBrick.Core.Interop;
using FireBrick.Core.Models;

namespace FireBrick.Core.Engine;

/// <summary>
/// Tier 3 (WinDivert Add-on): Transparently intercepts outbound DNS (UDP 53) and
/// optional TLS ClientHello SNI (TCP 443) packets with per-application bypass support.
/// </summary>
public sealed class WinDivertAdblockEngine : IDisposable
{
    private readonly record struct FlowKey(byte Protocol, ushort LocalPort, ushort RemotePort);

    private readonly AdblockFilterEngine _filter;
    private readonly Action<AdblockQueryEventDto> _onQuery;
    private readonly LiveConnectionsMonitor? _liveConnections;
    private readonly object _lifecycleLock = new();

    private readonly ConcurrentDictionary<FlowKey, string> _flowAppMap = new();
    private readonly ConcurrentDictionary<uint, string> _pidPathCache = new();
    private volatile HashSet<string> _bypassApps = new(StringComparer.OrdinalIgnoreCase);

    private IntPtr _flowHandle = WinDivertInterop.InvalidHandleValue;
    private IntPtr _networkHandle = WinDivertInterop.InvalidHandleValue;
    private CancellationTokenSource? _cts;
    private Thread? _flowThread;
    private Thread? _networkThread;
    private bool _interceptSni = true;

    public bool IsRunning { get; private set; }
    public string? LastError { get; private set; }

    public WinDivertAdblockEngine(
        AdblockFilterEngine filter,
        Action<AdblockQueryEventDto> onQuery,
        LiveConnectionsMonitor? liveConnections = null)
    {
        _filter = filter;
        _onQuery = onQuery;
        _liveConnections = liveConnections;
    }

    public void UpdateBypassApps(IEnumerable<string> bypassApps)
    {
        var set = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var app in bypassApps)
        {
            if (string.IsNullOrWhiteSpace(app)) continue;
            var trimmed = app.Trim();
            set.Add(trimmed);
            set.Add(Path.GetFileName(trimmed));
        }
        _bypassApps = set;
    }

    public bool Start(bool interceptSni, IEnumerable<string> bypassApps)
    {
        lock (_lifecycleLock)
        {
            if (IsRunning && _interceptSni == interceptSni)
            {
                UpdateBypassApps(bypassApps);
                return true;
            }

            if (IsRunning)
                StopInternal();

            UpdateBypassApps(bypassApps);
            _interceptSni = interceptSni;

            var dir = WinDivertAddonManager.ResolveInstalledDirectory();
            if (dir == null)
            {
                LastError = "WinDivert add-on is not installed.";
                return false;
            }

            WinDivertInterop.SetDllSearchPath(Path.Combine(dir, "WinDivert.dll"));

            try
            {
                string netFilter = interceptSni
                    ? "outbound and ip and ((udp.DstPort == 53 and udp.PayloadLength >= 17) or (tcp.DstPort == 443 and tcp.PayloadLength >= 44))"
                    : "outbound and ip and udp.DstPort == 53 and udp.PayloadLength >= 17";

                _flowHandle = WinDivertInterop.WinDivertOpen(
                    "outbound and ip and (udp.DstPort == 53 or tcp.DstPort == 443)",
                    WinDivertLayer.Flow,
                    10,
                    (ulong)(WinDivertFlags.Sniff | WinDivertFlags.RecvOnly));

                _networkHandle = WinDivertInterop.WinDivertOpen(
                    netFilter,
                    WinDivertLayer.Network,
                    10,
                    0);

                if (_networkHandle == WinDivertInterop.InvalidHandleValue)
                {
                    int err = Marshal.GetLastWin32Error();
                    LastError = $"Failed to open WinDivert network filter (Win32 error {err}).";
                    CloseHandles();
                    return false;
                }

                _cts = new CancellationTokenSource();
                var ct = _cts.Token;

                if (_flowHandle != WinDivertInterop.InvalidHandleValue)
                {
                    _flowThread = new Thread(() => RunFlowLoop(ct))
                    {
                        IsBackground = true,
                        Name = "FireBrick-WinDivert-Adblock-Flow"
                    };
                    _flowThread.Start();
                }

                _networkThread = new Thread(() => RunNetworkLoop(ct))
                {
                    IsBackground = true,
                    Name = "FireBrick-WinDivert-Adblock-Net"
                };
                _networkThread.Start();

                LastError = null;
                IsRunning = true;
                return true;
            }
            catch (Exception ex)
            {
                LastError = ex.Message;
                CloseHandles();
                return false;
            }
        }
    }

    public void Stop()
    {
        lock (_lifecycleLock)
        {
            StopInternal();
        }
    }

    private void StopInternal()
    {
        try { _cts?.Cancel(); } catch { }
        CloseHandles();
        try { _flowThread?.Join(1000); } catch { }
        try { _networkThread?.Join(1000); } catch { }
        _flowThread = null;
        _networkThread = null;
        _cts?.Dispose();
        _cts = null;
        _flowAppMap.Clear();
        IsRunning = false;
    }

    private void CloseHandles()
    {
        if (_flowHandle != WinDivertInterop.InvalidHandleValue)
        {
            WinDivertInterop.WinDivertClose(_flowHandle);
            _flowHandle = WinDivertInterop.InvalidHandleValue;
        }
        if (_networkHandle != WinDivertInterop.InvalidHandleValue)
        {
            WinDivertInterop.WinDivertClose(_networkHandle);
            _networkHandle = WinDivertInterop.InvalidHandleValue;
        }
    }

    private void RunFlowLoop(CancellationToken ct)
    {
        while (!ct.IsCancellationRequested && _flowHandle != WinDivertInterop.InvalidHandleValue)
        {
            if (!WinDivertInterop.WinDivertRecv(_flowHandle, IntPtr.Zero, 0, IntPtr.Zero, out var addr))
            {
                if (ct.IsCancellationRequested) break;
                Thread.Sleep(5);
                continue;
            }

            var key = new FlowKey(addr.Protocol, addr.LocalPort, addr.RemotePort);
            if (addr.Event == WinDivertEvent.FlowEstablished)
            {
                var path = ResolveProcessPath(addr.ProcessId);
                if (!string.IsNullOrEmpty(path))
                    _flowAppMap[key] = path;
            }
            else if (addr.Event == WinDivertEvent.FlowDeleted)
            {
                _flowAppMap.TryRemove(key, out _);
            }
        }
    }

    private void RunNetworkLoop(CancellationToken ct)
    {
        var buffer = new byte[65536];
        while (!ct.IsCancellationRequested && _networkHandle != WinDivertInterop.InvalidHandleValue)
        {
            if (!WinDivertInterop.WinDivertRecv(_networkHandle, buffer, (uint)buffer.Length, out uint readLen, out var addr))
            {
                if (ct.IsCancellationRequested) break;
                Thread.Sleep(2);
                continue;
            }

            bool dropped = false;
            if (readLen >= 28 && (buffer[0] >> 4) == 4)
            {
                int ihl = (buffer[0] & 0x0F) * 4;
                byte proto = buffer[9];

                if (proto == 17 && ihl + 8 < readLen) // UDP
                {
                    ushort srcPort = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(ihl, 2));
                    ushort dstPort = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(ihl + 2, 2));
                    if (dstPort == 53)
                    {
                        var appPath = LookupAppPath(17, srcPort, dstPort);
                        if (!IsAppBypassed(appPath))
                        {
                            var dnsPayload = buffer.AsSpan(ihl + 8, (int)readLen - ihl - 8);
                            if (AdblockFilterEngine.TryParseDnsQuery(dnsPayload, out _, out var qname, out var qtype, out _, out var qEnd))
                            {
                                if (_filter.IsBlocked(qname, out var matchedList))
                                {
                                    EmitQuery(qname, "Blocked", matchedList, "WinDivert DNS", appPath);
                                    var sinkDns = AdblockFilterEngine.BuildDnsSinkholeResponse(dnsPayload, qEnd, qtype);
                                    InjectInboundUdpDnsResponse(buffer, ihl, sinkDns, addr);
                                    dropped = true;
                                }
                                else
                                {
                                    EmitQuery(qname, "Allowed", string.Empty, "WinDivert DNS", appPath);
                                }
                            }
                        }
                    }
                }
                else if (proto == 6 && _interceptSni && ihl + 20 < readLen) // TCP
                {
                    ushort srcPort = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(ihl, 2));
                    ushort dstPort = BinaryPrimitives.ReadUInt16BigEndian(buffer.AsSpan(ihl + 2, 2));
                    int tcpHdrLen = ((buffer[ihl + 12] >> 4) & 0x0F) * 4;
                    int payloadOffset = ihl + tcpHdrLen;

                    if (dstPort == 443 && payloadOffset < readLen)
                    {
                        var appPath = LookupAppPath(6, srcPort, dstPort);
                        if (!IsAppBypassed(appPath))
                        {
                            var tcpPayload = buffer.AsSpan(payloadOffset, (int)readLen - payloadOffset);
                            if (AdblockFilterEngine.TryExtractTlsSni(tcpPayload, out var sni))
                            {
                                if (_filter.IsBlocked(sni, out var matchedList))
                                {
                                    EmitQuery(sni, "Blocked", matchedList, "WinDivert SNI", appPath);
                                    InjectInboundTcpRst(buffer, ihl, tcpPayload.Length, addr);
                                    dropped = true;
                                }
                            }
                        }
                    }
                }
            }

            if (!dropped)
            {
                WinDivertInterop.WinDivertSend(_networkHandle, buffer, readLen, out _, ref addr);
            }
        }
    }

    private void InjectInboundUdpDnsResponse(byte[] origPacket, int ihl, byte[] dnsResponse, WinDivertAddress origAddr)
    {
        try
        {
            int totalLen = ihl + 8 + dnsResponse.Length;
            var resp = new byte[totalLen];
            origPacket.AsSpan(0, ihl + 8).CopyTo(resp);

            // Swap IPv4 src/dst
            origPacket.AsSpan(16, 4).CopyTo(resp.AsSpan(12, 4));
            origPacket.AsSpan(12, 4).CopyTo(resp.AsSpan(16, 4));
            BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(2, 2), (ushort)totalLen);

            // Swap UDP src/dst ports & set UDP length
            origPacket.AsSpan(ihl + 2, 2).CopyTo(resp.AsSpan(ihl, 2));
            origPacket.AsSpan(ihl, 2).CopyTo(resp.AsSpan(ihl + 2, 2));
            BinaryPrimitives.WriteUInt16BigEndian(resp.AsSpan(ihl + 4, 2), (ushort)(8 + dnsResponse.Length));
            dnsResponse.CopyTo(resp.AsSpan(ihl + 8));

            var inAddr = origAddr;
            inAddr.Outbound = false;
            WinDivertInterop.WinDivertHelperCalcChecksums(resp, (uint)totalLen, ref inAddr, 0);
            WinDivertInterop.WinDivertSend(_networkHandle, resp, (uint)totalLen, out _, ref inAddr);
        }
        catch { }
    }

    private void InjectInboundTcpRst(byte[] origPacket, int ihl, int origPayloadLen, WinDivertAddress origAddr)
    {
        try
        {
            int totalLen = ihl + 20;
            var rst = new byte[totalLen];
            origPacket.AsSpan(0, ihl).CopyTo(rst);

            // Swap IPv4 src/dst
            origPacket.AsSpan(16, 4).CopyTo(rst.AsSpan(12, 4));
            origPacket.AsSpan(12, 4).CopyTo(rst.AsSpan(16, 4));
            BinaryPrimitives.WriteUInt16BigEndian(rst.AsSpan(2, 2), (ushort)totalLen);

            // Swap TCP ports
            origPacket.AsSpan(ihl + 2, 2).CopyTo(rst.AsSpan(ihl, 2));
            origPacket.AsSpan(ihl, 2).CopyTo(rst.AsSpan(ihl + 2, 2));

            uint origSeq = BinaryPrimitives.ReadUInt32BigEndian(origPacket.AsSpan(ihl + 4, 4));
            uint origAck = BinaryPrimitives.ReadUInt32BigEndian(origPacket.AsSpan(ihl + 8, 4));

            // Seq = origAck, Ack = origSeq + origPayloadLen, Flags = RST | ACK (0x14)
            BinaryPrimitives.WriteUInt32BigEndian(rst.AsSpan(ihl + 4, 4), origAck);
            BinaryPrimitives.WriteUInt32BigEndian(rst.AsSpan(ihl + 8, 4), origSeq + (uint)origPayloadLen);
            rst[ihl + 12] = 0x50; // 20-byte TCP header
            rst[ihl + 13] = 0x14; // RST + ACK

            var inAddr = origAddr;
            inAddr.Outbound = false;
            WinDivertInterop.WinDivertHelperCalcChecksums(rst, (uint)totalLen, ref inAddr, 0);
            WinDivertInterop.WinDivertSend(_networkHandle, rst, (uint)totalLen, out _, ref inAddr);
        }
        catch { }
    }

    private string LookupAppPath(byte proto, ushort localPort, ushort remotePort)
    {
        if (_flowAppMap.TryGetValue(new FlowKey(proto, localPort, remotePort), out var path))
            return path;
        return string.Empty;
    }

    private bool IsAppBypassed(string appPath)
    {
        if (string.IsNullOrWhiteSpace(appPath)) return false;
        var set = _bypassApps;
        if (set.Count == 0) return false;
        return set.Contains(appPath) || set.Contains(Path.GetFileName(appPath));
    }

    private void EmitQuery(string domain, string action, string matchedList, string source, string appPath)
    {
        _onQuery(new AdblockQueryEventDto
        {
            TimestampUtc = DateTimeOffset.UtcNow,
            Domain = domain,
            Action = action,
            MatchedList = matchedList,
            Source = source,
            ApplicationPath = appPath,
            ApplicationName = string.IsNullOrWhiteSpace(appPath) ? string.Empty : Path.GetFileName(appPath)
        });
    }

    private string ResolveProcessPath(uint pid)
    {
        if (pid == 0) return string.Empty;
        if (_pidPathCache.TryGetValue(pid, out var cached)) return cached;

        try
        {
            using var proc = System.Diagnostics.Process.GetProcessById((int)pid);
            var path = proc.MainModule?.FileName ?? string.Empty;
            if (!string.IsNullOrEmpty(path))
                _pidPathCache[pid] = path;
            return path;
        }
        catch
        {
            return string.Empty;
        }
    }

    public void Dispose() => Stop();
}
