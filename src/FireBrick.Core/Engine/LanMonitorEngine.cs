using System.Diagnostics;
using System.Net;
using System.Text.RegularExpressions;
using FireBrick.Core.Models;

namespace FireBrick.Core.Engine;

/// <summary>
/// Scans the Windows IPv4 ARP/neighbor table to discover LAN devices and flag unknown MAC addresses.
/// </summary>
public sealed class LanMonitorEngine
{
    private static readonly Regex ArpLineRegex = new(
        @"^\s*(\d{1,3}(?:\.\d{1,3}){3})\s+([0-9a-fA-F]{2}(?:-[0-9a-fA-F]{2}){5})\s+(\w+)",
        RegexOptions.Compiled);

    public static List<(string Ip, string Mac, string InterfaceName)> ScanArpTable()
    {
        var results = new List<(string, string, string)>();
        try
        {
            var psi = new ProcessStartInfo
            {
                FileName = "arp.exe",
                Arguments = "-a",
                UseShellExecute = false,
                CreateNoWindow = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true
            };
            using var p = Process.Start(psi);
            if (p == null) return results;
            var output = p.StandardOutput.ReadToEnd();
            p.WaitForExit(3000);

            string currentIface = string.Empty;
            foreach (var rawLine in output.Split('\n'))
            {
                var line = rawLine.Trim();
                if (line.StartsWith("Interface:", StringComparison.OrdinalIgnoreCase))
                {
                    currentIface = line["Interface:".Length..].Trim();
                    continue;
                }

                var m = ArpLineRegex.Match(line);
                if (!m.Success) continue;

                var ip = m.Groups[1].Value;
                var mac = m.Groups[2].Value.ToUpperInvariant().Replace('-', ':');
                var type = m.Groups[3].Value;

                if (mac == "FF:FF:FF:FF:FF:FF" || mac.StartsWith("01:00:5E:", StringComparison.Ordinal))
                    continue;
                if (!IPAddress.TryParse(ip, out var parsed) || IPAddress.IsLoopback(parsed))
                    continue;
                if (string.Equals(type, "invalid", StringComparison.OrdinalIgnoreCase))
                    continue;

                results.Add((ip, mac, currentIface));
            }
        }
        catch { }
        return results;
    }

    public static List<LanDeviceDto> ReconcileDevices(List<LanDeviceDto> knownDevices, IEnumerable<(string Ip, string Mac, string InterfaceName)> observed)
    {
        var now = DateTimeOffset.UtcNow;
        var byMac = knownDevices
            .Where(d => !string.IsNullOrWhiteSpace(d.MacAddress))
            .GroupBy(d => d.MacAddress, StringComparer.OrdinalIgnoreCase)
            .ToDictionary(g => g.Key, g => g.First(), StringComparer.OrdinalIgnoreCase);

        bool firstRun = byMac.Count == 0;

        foreach (var (ip, mac, iface) in observed)
        {
            if (byMac.TryGetValue(mac, out var existing))
            {
                existing.IpAddress = ip;
                existing.InterfaceName = iface;
                existing.LastSeenUtc = now;
            }
            else
            {
                var dev = new LanDeviceDto
                {
                    IpAddress = ip,
                    MacAddress = mac,
                    InterfaceName = iface,
                    IsTrusted = firstRun, // Seed initial LAN on first scan as trusted
                    IsNewAlert = !firstRun,
                    FirstSeenUtc = now,
                    LastSeenUtc = now
                };
                byMac[mac] = dev;
                knownDevices.Add(dev);
            }
        }

        return knownDevices
            .OrderByDescending(d => d.IsNewAlert)
            .ThenBy(d => d.IsTrusted)
            .ThenBy(d => d.IpAddress)
            .ToList();
    }
}
