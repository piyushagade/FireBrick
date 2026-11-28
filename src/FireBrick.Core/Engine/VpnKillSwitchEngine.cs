using System.Net.NetworkInformation;
using FireBrick.Core.Models;

namespace FireBrick.Core.Engine;

/// <summary>
/// Monitors VPN network adapters and switches Windows Firewall to HighFiltering
/// if the VPN tunnel disconnects while the Kill Switch is armed.
/// </summary>
public sealed class VpnKillSwitchEngine
{
    private static readonly string[] VpnKeywords =
    [
        "wireguard", "wintun", "openvpn", "tap-windows", "nordlynx", "protonvpn",
        "mullvad", "tailscale", "zerotier", "cisco", "anyconnect", "fortinet",
        "pulse", "globalprotect", "surfshark", "expressvpn", "windscribe", "vpn"
    ];

    private readonly object _lock = new();
    private FirewallProfileMode? _preKillSwitchProfile;
    private bool _triggered;
    private DateTimeOffset? _lastTriggeredUtc;

    public static List<string> DetectVpnAdapters()
    {
        var result = new List<string>();
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;
                var text = $"{ni.Name} {ni.Description}".ToLowerInvariant();
                if (ni.NetworkInterfaceType is NetworkInterfaceType.Ppp or NetworkInterfaceType.Tunnel ||
                    VpnKeywords.Any(k => text.Contains(k, StringComparison.Ordinal)))
                {
                    result.Add(ni.Name);
                }
            }
        }
        catch { }
        return result.Distinct(StringComparer.OrdinalIgnoreCase).ToList();
    }

    public static bool IsVpnAdapterUp(string targetAdapterName, out string activeName)
    {
        activeName = string.Empty;
        try
        {
            foreach (var ni in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (ni.OperationalStatus != OperationalStatus.Up) continue;
                if (ni.NetworkInterfaceType == NetworkInterfaceType.Loopback) continue;

                if (!string.IsNullOrWhiteSpace(targetAdapterName))
                {
                    if (string.Equals(ni.Name, targetAdapterName, StringComparison.OrdinalIgnoreCase))
                    {
                        activeName = ni.Name;
                        return true;
                    }
                }
                else
                {
                    var text = $"{ni.Name} {ni.Description}".ToLowerInvariant();
                    if (ni.NetworkInterfaceType is NetworkInterfaceType.Ppp or NetworkInterfaceType.Tunnel ||
                        VpnKeywords.Any(k => text.Contains(k, StringComparison.Ordinal)))
                    {
                        activeName = ni.Name;
                        return true;
                    }
                }
            }
        }
        catch { }
        return false;
    }

    public VpnKillSwitchStatusDto EvaluateAndEnforce(
        VpnKillSwitchConfigDto cfg,
        WindowsFirewallManager firewall,
        RuleLockMonitor? ruleLock = null)
    {
        lock (_lock)
        {
            var detected = DetectVpnAdapters();
            bool vpnUp = IsVpnAdapterUp(cfg.TargetAdapterName, out var activeName);

            if (!cfg.Enabled)
            {
                if (_triggered && cfg.AutoRestoreOnReconnect && _preKillSwitchProfile.HasValue)
                {
                    try
                    {
                        firewall.SetProfileMode(_preKillSwitchProfile.Value);
                        if (ruleLock?.IsArmed == true) ruleLock.Arm(firewall.GetRules());
                    }
                    catch { }
                }
                _triggered = false;
                _preKillSwitchProfile = null;

                return new VpnKillSwitchStatusDto
                {
                    Enabled = false,
                    VpnConnected = vpnUp,
                    KillSwitchTriggered = false,
                    ActiveAdapterName = activeName,
                    DetectedVpnAdapters = detected,
                    StatusMessage = vpnUp
                        ? $"Kill Switch disabled (VPN '{activeName}' connected)."
                        : "Kill Switch disabled.",
                    LastTriggeredUtc = _lastTriggeredUtc
                };
            }

            if (vpnUp)
            {
                if (_triggered)
                {
                    _triggered = false;
                    if (cfg.AutoRestoreOnReconnect && _preKillSwitchProfile.HasValue)
                    {
                        try
                        {
                            firewall.SetProfileMode(_preKillSwitchProfile.Value);
                            if (ruleLock?.IsArmed == true) ruleLock.Arm(firewall.GetRules());
                        }
                        catch { }
                    }
                    _preKillSwitchProfile = null;
                }

                return new VpnKillSwitchStatusDto
                {
                    Enabled = true,
                    VpnConnected = true,
                    KillSwitchTriggered = false,
                    ActiveAdapterName = activeName,
                    DetectedVpnAdapters = detected,
                    StatusMessage = $"Armed — VPN '{activeName}' is connected.",
                    LastTriggeredUtc = _lastTriggeredUtc
                };
            }

            // VPN is DOWN while Kill Switch is enabled
            if (!_triggered)
            {
                try
                {
                    var current = firewall.GetCurrentProfileMode();
                    if (current != FirewallProfileMode.HighFiltering)
                    {
                        _preKillSwitchProfile = current;
                        firewall.SetProfileMode(FirewallProfileMode.HighFiltering);
                        if (ruleLock?.IsArmed == true) ruleLock.Arm(firewall.GetRules());
                    }
                    _triggered = true;
                    _lastTriggeredUtc = DateTimeOffset.UtcNow;
                }
                catch { }
            }

            return new VpnKillSwitchStatusDto
            {
                Enabled = true,
                VpnConnected = false,
                KillSwitchTriggered = _triggered,
                ActiveAdapterName = string.Empty,
                DetectedVpnAdapters = detected,
                StatusMessage = "TRIGGERED — VPN disconnected! Outbound traffic locked down (High Filtering).",
                LastTriggeredUtc = _lastTriggeredUtc
            };
        }
    }
}
