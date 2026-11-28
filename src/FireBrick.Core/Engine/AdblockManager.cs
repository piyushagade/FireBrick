using System.Collections.Concurrent;
using System.Net.Http;
using System.Text.Json;
using FireBrick.Core.Models;

namespace FireBrick.Core.Engine;

/// <summary>
/// Unified coordinator for FireBrick's 3-tier Adblocker Add-on:
/// - Disabled (default)
/// - HostsSync (Tier 1: driverless fenced hosts-file sync)
/// - LocalDnsProxy (Tier 2: driverless local DNS sinkhole on 127.0.0.1:53)
/// - WinDivert (Tier 3: transparent DNS + TLS SNI blocker with per-app bypass)
/// </summary>
public sealed class AdblockManager : IDisposable
{
    private const int MaxQueryLogEntries = 250;

    private readonly string _configPath;
    private readonly string _listsDirectory;
    private readonly object _lock = new();
    private readonly AdblockFilterEngine _filterEngine = new();
    private readonly AdblockHostsSyncEngine _hostsEngine;
    private readonly AdblockDnsProxyEngine _dnsProxyEngine;
    private readonly WinDivertAdblockEngine _winDivertEngine;
    private readonly ConcurrentQueue<AdblockQueryEventDto> _queryLog = new();
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(30) };

    private AdblockConfigDto _config = new();
    private string? _lastError;
    private long _totalQueriesToday;
    private long _blockedQueriesToday;
    private DateOnly _counterDate = DateOnly.FromDateTime(DateTime.Now);

    public AdblockManager(
        LiveConnectionsMonitor? liveConnections = null,
        string? configPath = null,
        string? listsDirectory = null,
        string? hostsPath = null)
    {
        var baseDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "FireBrick");
        Directory.CreateDirectory(baseDir);

        _configPath = !string.IsNullOrWhiteSpace(configPath)
            ? configPath
            : Path.Combine(baseDir, "adblock_config.json");

        _listsDirectory = !string.IsNullOrWhiteSpace(listsDirectory)
            ? listsDirectory
            : Path.Combine(baseDir, "adblock_lists");
        Directory.CreateDirectory(_listsDirectory);

        _hostsEngine = new AdblockHostsSyncEngine(hostsPath);
        _dnsProxyEngine = new AdblockDnsProxyEngine(_filterEngine, RecordQueryEvent);
        _winDivertEngine = new WinDivertAdblockEngine(_filterEngine, RecordQueryEvent, liveConnections);

        _http.DefaultRequestHeaders.UserAgent.ParseAdd("FireBrick/1.2");

        Load();
        ReloadFilterEngineFromDisk();
    }

    public static List<AdblockListSubscriptionDto> GetDefaultSubscriptions() =>
    [
        new AdblockListSubscriptionDto
        {
            Id = "hagezi-light",
            Name = "HaGeZi Multi Light",
            Category = "Ads & Trackers",
            Description = "Balanced, low-false-positive list blocking ads, trackers, and telemetry.",
            SourceUrl = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt",
            Enabled = true
        },
        new AdblockListSubscriptionDto
        {
            Id = "stevenblack-hosts",
            Name = "StevenBlack Unified Hosts",
            Category = "Ads & Malware",
            Description = "Popular consolidated hosts file blocking adware and malware domains.",
            SourceUrl = "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts",
            Enabled = false
        },
        new AdblockListSubscriptionDto
        {
            Id = "oisd-small",
            Name = "OISD Small",
            Category = "Ads & Trackers",
            Description = "Lightweight, zero-breakage ad & tracker blocklist.",
            SourceUrl = "https://small.oisd.nl/",
            Enabled = false
        },
        new AdblockListSubscriptionDto
        {
            Id = "win-telemetry",
            Name = "Windows & App Telemetry",
            Category = "Telemetry",
            Description = "Blocks common OS, browser, and desktop app telemetry endpoints.",
            SourceUrl = "https://raw.githubusercontent.com/crazy-max/WindowsSpyBlocker/master/data/hosts/spy.txt",
            Enabled = false
        }
    ];

    public AdblockStatusDto GetStatus()
    {
        lock (_lock)
        {
            ResetDailyCountersIfNeeded();
            bool winDivertInstalled = WinDivertAddonManager.IsInstalled();
            bool winDivertLoaded = WinDivertAddonManager.IsDriverLoaded();

            bool isActive = _config.Mode switch
            {
                AdblockMode.HostsSync => _hostsEngine.IsApplied,
                AdblockMode.LocalDnsProxy => _dnsProxyEngine.IsRunning,
                AdblockMode.WinDivert => _winDivertEngine.IsRunning,
                _ => false
            };

            string msg = _config.Mode switch
            {
                AdblockMode.Disabled => "Adblocker is disabled.",
                AdblockMode.HostsSync => _hostsEngine.IsApplied
                    ? $"Hosts Sync active ({_hostsEngine.AppliedDomainCount:N0} domains written to hosts file, driverless)."
                    : (_hostsEngine.LastError ?? "Hosts Sync enabled — sync a filter list to apply."),
                AdblockMode.LocalDnsProxy => _dnsProxyEngine.IsRunning
                    ? $"Local DNS Sinkhole active on 127.0.0.1:53 ({_filterEngine.BlockedDomainCount:N0} domains, {(_config.UseDohUpstream ? "DoH" : "UDP")} upstream)."
                    : (_dnsProxyEngine.LastError ?? "Local DNS Sinkhole stopped."),
                AdblockMode.WinDivert => !winDivertInstalled
                    ? "WinDivert add-on is not installed yet."
                    : (_winDivertEngine.IsRunning
                        ? $"WinDivert Adblocker active ({_filterEngine.BlockedDomainCount:N0} domains, DNS{(_config.InterceptSni ? " + SNI" : "")})."
                        : (_winDivertEngine.LastError ?? "WinDivert Adblocker stopped.")),
                _ => "Unknown"
            };

            string? engineErr = _config.Mode switch
            {
                AdblockMode.HostsSync => _hostsEngine.LastError,
                AdblockMode.LocalDnsProxy => _dnsProxyEngine.LastError,
                AdblockMode.WinDivert => _winDivertEngine.LastError,
                _ => null
            };

            return new AdblockStatusDto
            {
                Mode = _config.Mode,
                IsActive = isActive,
                IsWinDivertInstalled = winDivertInstalled,
                IsWinDivertDriverLoaded = winDivertLoaded,
                IsElevatedOrService = WindowsFirewallManager.IsProcessElevated(),
                BlockedDomainCount = _filterEngine.BlockedDomainCount,
                TotalQueriesToday = Interlocked.Read(ref _totalQueriesToday),
                BlockedQueriesToday = Interlocked.Read(ref _blockedQueriesToday),
                UpstreamDns = _config.UpstreamDns,
                UseDohUpstream = _config.UseDohUpstream,
                InterceptSni = _config.InterceptSni,
                StatusMessage = msg,
                LastError = _lastError ?? engineErr
            };
        }
    }

    public AdblockConfigDto GetConfig()
    {
        lock (_lock)
        {
            return new AdblockConfigDto
            {
                Mode = _config.Mode,
                UpstreamDns = _config.UpstreamDns,
                UseDohUpstream = _config.UseDohUpstream,
                InterceptSni = _config.InterceptSni,
                Subscriptions = _config.Subscriptions.Select(CloneSub).ToList(),
                AllowlistDomains = _config.AllowlistDomains.ToList(),
                CustomBlockDomains = _config.CustomBlockDomains.ToList(),
                BypassApps = _config.BypassApps.ToList()
            };
        }
    }

    public List<AdblockQueryEventDto> GetRecentQueries() =>
        _queryLog.Reverse().ToList();

    public void ClearQueryLog()
    {
        while (_queryLog.TryDequeue(out _)) { }
    }

    public async Task<AdblockStatusDto> SetSettingsAsync(
        AdblockMode mode,
        string upstreamDns,
        bool useDohUpstream,
        bool interceptSni,
        CancellationToken ct = default)
    {
        lock (_lock)
        {
            _config.Mode = mode;
            _config.UpstreamDns = string.IsNullOrWhiteSpace(upstreamDns) ? "1.1.1.1" : upstreamDns.Trim();
            _config.UseDohUpstream = useDohUpstream;
            _config.InterceptSni = interceptSni;
            _lastError = null;
            SaveInternal();
        }

        // If enabling an active mode and no cached list exists yet, auto-sync enabled lists
        if (mode != AdblockMode.Disabled && _filterEngine.BlockedDomainCount == 0)
        {
            await SyncAllEnabledListsAsync(ct).ConfigureAwait(false);
        }
        else
        {
            await ReconcileEngineAsync(ct).ConfigureAwait(false);
        }

        return GetStatus();
    }

    public async Task<AdblockStatusDto> SyncAllEnabledListsAsync(CancellationToken ct = default)
    {
        List<AdblockListSubscriptionDto> enabledSubs;
        lock (_lock)
        {
            enabledSubs = _config.Subscriptions.Where(s => s.Enabled && !string.IsNullOrWhiteSpace(s.SourceUrl)).Select(CloneSub).ToList();
        }

        foreach (var sub in enabledSubs)
        {
            if (ct.IsCancellationRequested) break;
            try
            {
                var content = await _http.GetStringAsync(sub.SourceUrl, ct).ConfigureAwait(false);
                var cachePath = GetListCachePath(sub.Id);
                await File.WriteAllTextAsync(cachePath, content, ct).ConfigureAwait(false);

                int count = CountValidDomains(content);
                lock (_lock)
                {
                    var target = _config.Subscriptions.FirstOrDefault(s => s.Id == sub.Id);
                    if (target != null)
                    {
                        target.DomainCount = count;
                        target.LastSyncedUtc = DateTimeOffset.UtcNow;
                        target.LastError = null;
                    }
                    SaveInternal();
                }
            }
            catch (Exception ex)
            {
                lock (_lock)
                {
                    var target = _config.Subscriptions.FirstOrDefault(s => s.Id == sub.Id);
                    if (target != null)
                        target.LastError = ex.Message;
                    SaveInternal();
                }
            }
        }

        ReloadFilterEngineFromDisk();
        await ReconcileEngineAsync(ct).ConfigureAwait(false);
        return GetStatus();
    }

    public async Task<AdblockConfigDto> SaveSubscriptionAsync(AdblockListSubscriptionDto sub, CancellationToken ct = default)
    {
        lock (_lock)
        {
            if (string.IsNullOrWhiteSpace(sub.Id))
                sub.Id = Guid.NewGuid().ToString("N");

            var idx = _config.Subscriptions.FindIndex(s => s.Id == sub.Id);
            if (idx >= 0) _config.Subscriptions[idx] = CloneSub(sub);
            else _config.Subscriptions.Add(CloneSub(sub));
            SaveInternal();
        }

        ReloadFilterEngineFromDisk();
        await ReconcileEngineAsync(ct).ConfigureAwait(false);
        return GetConfig();
    }

    public async Task<AdblockConfigDto> DeleteSubscriptionAsync(string id, CancellationToken ct = default)
    {
        lock (_lock)
        {
            _config.Subscriptions.RemoveAll(s => s.Id == id);
            SaveInternal();
        }

        try
        {
            var cachePath = GetListCachePath(id);
            if (File.Exists(cachePath)) File.Delete(cachePath);
        }
        catch { }

        ReloadFilterEngineFromDisk();
        await ReconcileEngineAsync(ct).ConfigureAwait(false);
        return GetConfig();
    }

    public async Task<AdblockConfigDto> UpdateDomainRuleAsync(string domain, bool isAllowlist, bool add, CancellationToken ct = default)
    {
        var norm = AdblockFilterEngine.NormalizeDomain(domain);
        if (string.IsNullOrEmpty(norm)) return GetConfig();

        lock (_lock)
        {
            var list = isAllowlist ? _config.AllowlistDomains : _config.CustomBlockDomains;
            if (add)
            {
                if (!list.Contains(norm, StringComparer.OrdinalIgnoreCase))
                    list.Add(norm);
            }
            else
            {
                list.RemoveAll(d => string.Equals(d, norm, StringComparison.OrdinalIgnoreCase));
            }
            SaveInternal();
        }

        ReloadFilterEngineFromDisk();
        await ReconcileEngineAsync(ct).ConfigureAwait(false);
        return GetConfig();
    }

    public async Task<AdblockConfigDto> UpdateBypassAppAsync(string appPathOrName, bool add, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(appPathOrName)) return GetConfig();
        var trimmed = appPathOrName.Trim();

        lock (_lock)
        {
            if (add)
            {
                if (!_config.BypassApps.Contains(trimmed, StringComparer.OrdinalIgnoreCase))
                    _config.BypassApps.Add(trimmed);
            }
            else
            {
                _config.BypassApps.RemoveAll(a => string.Equals(a, trimmed, StringComparison.OrdinalIgnoreCase));
            }
            SaveInternal();
        }

        if (_winDivertEngine.IsRunning)
            _winDivertEngine.UpdateBypassApps(_config.BypassApps);

        await Task.CompletedTask;
        return GetConfig();
    }

    public Task ReconcileEngineAsync(CancellationToken ct = default)
    {
        AdblockMode mode;
        string upstream;
        bool useDoh;
        bool interceptSni;
        List<string> bypassApps;

        lock (_lock)
        {
            mode = _config.Mode;
            upstream = _config.UpstreamDns;
            useDoh = _config.UseDohUpstream;
            interceptSni = _config.InterceptSni;
            bypassApps = _config.BypassApps.ToList();
        }

        // Stop inactive engines first
        if (mode != AdblockMode.HostsSync && _hostsEngine.IsApplied)
            _hostsEngine.Clear();
        if (mode != AdblockMode.LocalDnsProxy)
            _dnsProxyEngine.Stop();
        if (mode != AdblockMode.WinDivert)
            _winDivertEngine.Stop();

        switch (mode)
        {
            case AdblockMode.HostsSync:
                _hostsEngine.Apply(_filterEngine.GetAllBlockedDomains());
                break;

            case AdblockMode.LocalDnsProxy:
                _dnsProxyEngine.Start(upstream, useDoh, configureSystemDns: true);
                break;

            case AdblockMode.WinDivert:
                _winDivertEngine.Start(interceptSni, bypassApps);
                break;
        }

        return Task.CompletedTask;
    }

    public void ReloadFilterEngineFromDisk()
    {
        List<AdblockListSubscriptionDto> subs;
        List<string> customBlock;
        List<string> allowlist;

        lock (_lock)
        {
            subs = _config.Subscriptions.Where(s => s.Enabled).Select(CloneSub).ToList();
            customBlock = _config.CustomBlockDomains.ToList();
            allowlist = _config.AllowlistDomains.ToList();
        }

        var loadedLists = new List<(string ListName, IEnumerable<string> RawLines)>();
        foreach (var sub in subs)
        {
            var path = GetListCachePath(sub.Id);
            if (!File.Exists(path)) continue;
            try
            {
                var lines = File.ReadLines(path);
                loadedLists.Add((sub.Name, lines));
            }
            catch { }
        }

        _filterEngine.Reload(loadedLists, customBlock, allowlist);
    }

    private void RecordQueryEvent(AdblockQueryEventDto evt)
    {
        ResetDailyCountersIfNeeded();
        Interlocked.Increment(ref _totalQueriesToday);
        if (evt.IsBlocked)
            Interlocked.Increment(ref _blockedQueriesToday);

        _queryLog.Enqueue(evt);
        while (_queryLog.Count > MaxQueryLogEntries)
            _queryLog.TryDequeue(out _);
    }

    private void ResetDailyCountersIfNeeded()
    {
        var today = DateOnly.FromDateTime(DateTime.Now);
        if (today != _counterDate)
        {
            _counterDate = today;
            Interlocked.Exchange(ref _totalQueriesToday, 0);
            Interlocked.Exchange(ref _blockedQueriesToday, 0);
        }
    }

    private string GetListCachePath(string id)
    {
        var safe = string.Concat(id.Where(c => char.IsLetterOrDigit(c) || c == '-' || c == '_'));
        if (string.IsNullOrEmpty(safe)) safe = "list";
        return Path.Combine(_listsDirectory, $"{safe}.txt");
    }

    private static int CountValidDomains(string content)
    {
        int count = 0;
        using var reader = new StringReader(content);
        while (reader.ReadLine() is { } line)
        {
            if (AdblockFilterEngine.TryParseFilterLine(line, out _, out var isException) && !isException)
                count++;
        }
        return count;
    }

    private void Load()
    {
        try
        {
            if (File.Exists(_configPath))
            {
                var json = File.ReadAllText(_configPath);
                var loaded = JsonSerializer.Deserialize<AdblockConfigDto>(json);
                if (loaded != null)
                {
                    _config = loaded;
                    if (_config.Subscriptions.Count == 0)
                        _config.Subscriptions = GetDefaultSubscriptions();

                    // Migrate broken jsDelivr @latest URL to raw GitHub URL
                    foreach (var sub in _config.Subscriptions)
                    {
                        if (sub.Id == "hagezi-light" &&
                            sub.SourceUrl.Contains("cdn.jsdelivr.net/gh/hagezi", StringComparison.OrdinalIgnoreCase))
                        {
                            sub.SourceUrl = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/light-onlydomains.txt";
                            sub.LastError = null;
                        }
                    }
                    return;
                }
            }
        }
        catch { }

        _config = new AdblockConfigDto
        {
            Subscriptions = GetDefaultSubscriptions()
        };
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

    private static AdblockListSubscriptionDto CloneSub(AdblockListSubscriptionDto s) => new()
    {
        Id = s.Id,
        Name = s.Name,
        Category = s.Category,
        Description = s.Description,
        SourceUrl = s.SourceUrl,
        Enabled = s.Enabled,
        DomainCount = s.DomainCount,
        LastSyncedUtc = s.LastSyncedUtc,
        LastError = s.LastError
    };

    public void Dispose()
    {
        _dnsProxyEngine.Dispose();
        _winDivertEngine.Dispose();
        _http.Dispose();
    }
}
