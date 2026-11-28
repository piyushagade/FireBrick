using System.Text.Json;
using FireBrick.Core.Models;

namespace FireBrick.Core.Engine;

/// <summary>
/// Unified coordinator for FireBrick's Add-ons suite:
/// - VPN Kill Switch
/// - Scheduled / Time-of-Day Rules
/// - Offline GeoIP Database &amp; Geo-Blocking
/// - LAN / ARP Rogue Device Monitor
/// - VirusTotal / AbuseIPDB Threat Intel
/// </summary>
public sealed class AddonsManager : IDisposable
{
    private readonly string _configPath;
    private readonly object _lock = new();
    private readonly VpnKillSwitchEngine _vpnKillSwitch = new();
    private readonly ScheduledRuleEngine _scheduledRules = new();
    private readonly OfflineGeoIpEngine _offlineGeoIp;
    private readonly ThreatIntelEngine _threatIntel = new();
    private AddonsConfigDto _config = new();
    private VpnKillSwitchStatusDto _lastVpnStatus = new();

    public OfflineGeoIpEngine OfflineGeoIp => _offlineGeoIp;

    public AddonsManager(string? configPath = null, string? geoIpDbPath = null)
    {
        if (!string.IsNullOrWhiteSpace(configPath))
        {
            _configPath = configPath;
        }
        else
        {
            var dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "FireBrick");
            Directory.CreateDirectory(dir);
            _configPath = Path.Combine(dir, "addons_config.json");
        }

        _offlineGeoIp = new OfflineGeoIpEngine(geoIpDbPath);
        Load();
    }

    public AddonsConfigDto GetConfig()
    {
        lock (_lock)
        {
            return JsonSerializer.Deserialize<AddonsConfigDto>(JsonSerializer.Serialize(_config)) ?? new AddonsConfigDto();
        }
    }

    public VpnKillSwitchStatusDto GetVpnKillSwitchStatus(WindowsFirewallManager? firewall = null)
    {
        lock (_lock)
        {
            if (firewall != null)
            {
                _lastVpnStatus = _vpnKillSwitch.EvaluateAndEnforce(_config.VpnKillSwitch, firewall);
                return _lastVpnStatus;
            }

            bool vpnUp = VpnKillSwitchEngine.IsVpnAdapterUp(_config.VpnKillSwitch.TargetAdapterName, out var activeName);
            return new VpnKillSwitchStatusDto
            {
                Enabled = _config.VpnKillSwitch.Enabled,
                VpnConnected = vpnUp,
                KillSwitchTriggered = _lastVpnStatus.KillSwitchTriggered,
                ActiveAdapterName = activeName,
                DetectedVpnAdapters = VpnKillSwitchEngine.DetectVpnAdapters(),
                StatusMessage = _lastVpnStatus.KillSwitchTriggered
                    ? _lastVpnStatus.StatusMessage
                    : (_config.VpnKillSwitch.Enabled
                        ? (vpnUp ? $"Armed — VPN '{activeName}' connected." : "Armed — waiting for VPN.")
                        : "Kill Switch disabled."),
                LastTriggeredUtc = _lastVpnStatus.LastTriggeredUtc
            };
        }
    }

    public VpnKillSwitchStatusDto SaveVpnKillSwitch(VpnKillSwitchConfigDto cfg, WindowsFirewallManager firewall, RuleLockMonitor? ruleLock = null)
    {
        lock (_lock)
        {
            _config.VpnKillSwitch = cfg;
            SaveInternal();
            _lastVpnStatus = _vpnKillSwitch.EvaluateAndEnforce(_config.VpnKillSwitch, firewall, ruleLock);
            return _lastVpnStatus;
        }
    }

    public void RunBackgroundTick(WindowsFirewallManager firewall, RuleLockMonitor? ruleLock = null)
    {
        lock (_lock)
        {
            if (_config.VpnKillSwitch.Enabled)
            {
                _lastVpnStatus = _vpnKillSwitch.EvaluateAndEnforce(_config.VpnKillSwitch, firewall, ruleLock);
            }

            if (_config.ScheduledRules.Count > 0)
            {
                _scheduledRules.Reconcile(_config.ScheduledRules, firewall, ruleLock);
            }
        }
    }

    public List<ScheduledRuleDto> SaveScheduledRule(ScheduledRuleDto rule, WindowsFirewallManager firewall, RuleLockMonitor? ruleLock = null)
    {
        lock (_lock)
        {
            if (string.IsNullOrWhiteSpace(rule.Id))
                rule.Id = Guid.NewGuid().ToString("N");

            var idx = _config.ScheduledRules.FindIndex(r => r.Id == rule.Id);
            if (idx >= 0) _config.ScheduledRules[idx] = rule;
            else _config.ScheduledRules.Add(rule);

            _scheduledRules.Reconcile(_config.ScheduledRules, firewall, ruleLock);
            SaveInternal();
            return _config.ScheduledRules.ToList();
        }
    }

    public List<ScheduledRuleDto> DeleteScheduledRule(string id, WindowsFirewallManager firewall, RuleLockMonitor? ruleLock = null)
    {
        lock (_lock)
        {
            _config.ScheduledRules.RemoveAll(r => r.Id == id);
            _scheduledRules.Reconcile(_config.ScheduledRules, firewall, ruleLock);
            SaveInternal();
            return _config.ScheduledRules.ToList();
        }
    }

    public OfflineGeoIpStatusDto GetGeoIpStatus()
    {
        lock (_lock)
        {
            return new OfflineGeoIpStatusDto
            {
                IsInstalled = _offlineGeoIp.IsInstalled,
                RangeCount = _offlineGeoIp.RangeCount,
                DatabasePath = _offlineGeoIp.DatabasePath,
                LastUpdatedUtc = _offlineGeoIp.LastUpdatedUtc,
                BlockedCountries = _config.GeoBlockedCountries.ToList(),
                StatusMessage = _offlineGeoIp.IsInstalled
                    ? $"Offline GeoIP ready ({_offlineGeoIp.RangeCount:N0} IPv4 ranges)."
                    : "Offline GeoIP database not downloaded yet."
            };
        }
    }

    public async Task<OfflineGeoIpStatusDto> DownloadGeoIpDatabaseAsync(CancellationToken ct = default)
    {
        var (ok, msg) = await _offlineGeoIp.DownloadDatabaseAsync(ct).ConfigureAwait(false);
        var status = GetGeoIpStatus();
        if (!ok) status.StatusMessage = msg;
        return status;
    }

    public OfflineGeoIpStatusDto SetGeoBlockedCountries(List<string> countries, WindowsFirewallManager firewall, RuleLockMonitor? ruleLock = null)
    {
        lock (_lock)
        {
            _config.GeoBlockedCountries = countries
                .Where(c => !string.IsNullOrWhiteSpace(c))
                .Select(c => c.Trim().ToUpperInvariant())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();
            SaveInternal();
        }

        _offlineGeoIp.ApplyGeoBlock(_config.GeoBlockedCountries, firewall, ruleLock);
        return GetGeoIpStatus();
    }

    public List<LanDeviceDto> ScanLanDevices()
    {
        var observed = LanMonitorEngine.ScanArpTable();
        lock (_lock)
        {
            _config.KnownLanDevices = LanMonitorEngine.ReconcileDevices(_config.KnownLanDevices, observed);
            SaveInternal();
            return _config.KnownLanDevices.ToList();
        }
    }

    public List<LanDeviceDto> SetLanDeviceTrusted(string macAddress, bool trusted)
    {
        lock (_lock)
        {
            var dev = _config.KnownLanDevices.FirstOrDefault(d => string.Equals(d.MacAddress, macAddress, StringComparison.OrdinalIgnoreCase));
            if (dev != null)
            {
                dev.IsTrusted = trusted;
                dev.IsNewAlert = false;
                SaveInternal();
            }
            return _config.KnownLanDevices.ToList();
        }
    }

    public void SaveThreatIntelConfig(ThreatIntelConfigDto cfg)
    {
        lock (_lock)
        {
            _config.ThreatIntel = cfg;
            SaveInternal();
        }
    }

    public Task<ThreatIntelResultDto> CheckThreatIntelAsync(string target, CancellationToken ct = default)
    {
        ThreatIntelConfigDto cfg;
        lock (_lock) cfg = _config.ThreatIntel;
        return _threatIntel.CheckAsync(target, cfg, ct);
    }

    private void Load()
    {
        try
        {
            if (File.Exists(_configPath))
            {
                var json = File.ReadAllText(_configPath);
                var loaded = JsonSerializer.Deserialize<AddonsConfigDto>(json);
                if (loaded != null)
                {
                    _config = loaded;
                    return;
                }
            }
        }
        catch { }

        _config = new AddonsConfigDto();
    }

    private void SaveInternal()
    {
        try
        {
            var dir = Path.GetDirectoryName(_configPath);
            if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
            var json = JsonSerializer.Serialize(_config, new JsonSerializerOptions { WriteIndented = true });
            File.WriteAllText(_configPath, json);
        }
        catch { }
    }

    public void Dispose() => _threatIntel.Dispose();
}
