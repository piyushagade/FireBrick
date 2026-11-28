using System.Text.Json.Serialization;

namespace FireBrick.Core.Models;

/// <summary>
/// Classic WFC 4-level filtering profiles mapped to Windows Defender Firewall policies.
/// </summary>
public enum FirewallProfileMode
{
    /// <summary>Blocks all outbound and inbound connections regardless of rules (lockdown).</summary>
    HighFiltering = 0,

    /// <summary>Blocks outbound connections that do not match an explicit Allow rule (WFC recommended mode).</summary>
    MediumFiltering = 1,

    /// <summary>Allows outbound connections unless an explicit Block rule matches (Windows default).</summary>
    LowFiltering = 2,

    /// <summary>Disables Windows Defender Firewall across active profiles.</summary>
    NoFiltering = 3
}

/// <summary>
/// Notification and learning behavior when blocked outbound connections occur.
/// </summary>
public enum NotificationMode
{
    /// <summary>No notifications are shown; blocked connections are logged silently.</summary>
    Disabled = 0,

    /// <summary>Show interactive Allow/Block notifications for all blocked outbound programs.</summary>
    DisplayNotifications = 1,

    /// <summary>Only show notifications for unsigned or untrusted executables.</summary>
    LowNotification = 2,

    /// <summary>Automatically create Allow rules for digitally signed outbound programs.</summary>
    LearningMode = 3
}

public enum RuleDirection
{
    Inbound = 1,
    Outbound = 2
}

public enum RuleAction
{
    Block = 0,
    Allow = 1
}

[Flags]
public enum FirewallProfileFlags
{
    None = 0,
    Domain = 1,
    Private = 2,
    Public = 4,
    All = Domain | Private | Public
}

public enum SignatureTrustStatus
{
    Unknown = 0,
    Trusted = 1,
    Unsigned = 2,
    Untrusted = 3,
    FileMissing = 4
}

public sealed class SignatureInfoDto
{
    public SignatureTrustStatus Status { get; set; } = SignatureTrustStatus.Unknown;
    public string Publisher { get; set; } = string.Empty;
    public string Subject { get; set; } = string.Empty;
    public string Detail { get; set; } = string.Empty;
}

public sealed class FirewallRuleDto
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string ApplicationName { get; set; } = string.Empty;
    public string ExpandedApplicationPath { get; set; } = string.Empty;
    public string ServiceName { get; set; } = string.Empty;
    public int Protocol { get; set; } = 256; // NET_FW_IP_PROTOCOL_ANY = 256, TCP = 6, UDP = 17, ICMPv4 = 1, ICMPv6 = 58
    public string LocalPorts { get; set; } = "*";
    public string RemotePorts { get; set; } = "*";
    public string LocalAddresses { get; set; } = "*";
    public string RemoteAddresses { get; set; } = "*";
    public RuleDirection Direction { get; set; } = RuleDirection.Outbound;
    public RuleAction Action { get; set; } = RuleAction.Allow;
    public bool Enabled { get; set; } = true;
    public FirewallProfileFlags Profiles { get; set; } = FirewallProfileFlags.All;
    public string Grouping { get; set; } = string.Empty;
    public bool EdgeTraversal { get; set; }
    public bool IsInvalidPath { get; set; }
    public bool IsTemporary { get; set; }
    public DateTimeOffset? ExpiresAtUtc { get; set; }
    public SignatureTrustStatus SignatureStatus { get; set; } = SignatureTrustStatus.Unknown;

    [JsonIgnore]
    public string ProtocolDisplay => Protocol switch
    {
        6 => "TCP",
        17 => "UDP",
        1 => "ICMPv4",
        58 => "ICMPv6",
        256 => "Any",
        _ => Protocol.ToString()
    };

    [JsonIgnore]
    public string DirectionDisplay => Direction == RuleDirection.Outbound ? "Outbound" : "Inbound";

    [JsonIgnore]
    public string ActionDisplay => Action == RuleAction.Allow ? "Allow" : "Block";

    [JsonIgnore]
    public string ProfilesDisplay
    {
        get
        {
            if (Profiles == FirewallProfileFlags.All) return "All";
            var parts = new List<string>(3);
            if (Profiles.HasFlag(FirewallProfileFlags.Domain)) parts.Add("Domain");
            if (Profiles.HasFlag(FirewallProfileFlags.Private)) parts.Add("Private");
            if (Profiles.HasFlag(FirewallProfileFlags.Public)) parts.Add("Public");
            return parts.Count == 0 ? "None" : string.Join(", ", parts);
        }
    }

    [JsonIgnore]
    public string DisplayName => FormatIndirectString(Name);

    [JsonIgnore]
    public string DisplayGrouping => FormatIndirectString(Grouping);

    [JsonIgnore]
    public string ApplicationDisplay => string.IsNullOrWhiteSpace(ApplicationName)
        ? (string.IsNullOrWhiteSpace(ServiceName) ? "System / Any" : $"Service: {ServiceName}")
        : Path.GetFileName(ExpandedApplicationPath.Length > 0 ? ExpandedApplicationPath : ApplicationName);

    private static string FormatIndirectString(string raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return string.Empty;
        if (!raw.StartsWith("@{", StringComparison.Ordinal)) return raw;

        // Clean up UWP/MSIX indirect strings like "@{Microsoft.WindowsStore_1234...?ms-resource://...}"
        int end = raw.IndexOf('_');
        if (end < 0) end = raw.IndexOf('?');
        if (end > 2)
        {
            var pkg = raw[2..end];
            // Strip common publisher prefixes for readability
            if (pkg.StartsWith("Microsoft.", StringComparison.OrdinalIgnoreCase))
                pkg = pkg["Microsoft.".Length..];
            return pkg;
        }
        return raw;
    }

    public string GetDuplicateKey() =>
        $"{(ExpandedApplicationPath.Length > 0 ? ExpandedApplicationPath : ApplicationName).Trim().ToLowerInvariant()}|" +
        $"{ServiceName.Trim().ToLowerInvariant()}|{(int)Direction}|{(int)Action}|{Protocol}|" +
        $"{LocalPorts.Trim()}|{RemotePorts.Trim()}|{LocalAddresses.Trim()}|{RemoteAddresses.Trim()}|{(int)Profiles}";
}

public sealed class DuplicateGroupDto
{
    public string Key { get; set; } = string.Empty;
    public List<FirewallRuleDto> Rules { get; set; } = new();
}

public sealed class ConnectionEventDto
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public int EventId { get; set; }
    public RuleDirection Direction { get; set; } = RuleDirection.Outbound;
    public RuleAction Action { get; set; } = RuleAction.Block;
    public int ProcessId { get; set; }
    public string ApplicationPath { get; set; } = string.Empty;
    public string ApplicationName { get; set; } = string.Empty;
    public string Protocol { get; set; } = "TCP";
    public string LocalAddress { get; set; } = string.Empty;
    public int LocalPort { get; set; }
    public string RemoteAddress { get; set; } = string.Empty;
    public int RemotePort { get; set; }
    public string RemoteHostName { get; set; } = string.Empty;
    public string GeoLocation { get; set; } = string.Empty;
    public string FilterOrigin { get; set; } = string.Empty;
    public SignatureTrustStatus SignatureStatus { get; set; } = SignatureTrustStatus.Unknown;
    public string Publisher { get; set; } = string.Empty;
    public string AutoRuleHandled { get; set; } = string.Empty;

    [JsonIgnore]
    public string LocalEndpoint => LocalPort > 0 ? $"{LocalAddress}:{LocalPort}" : LocalAddress;

    [JsonIgnore]
    public string RemoteEndpoint => RemotePort > 0 ? $"{RemoteAddress}:{RemotePort}" : RemoteAddress;

    [JsonIgnore]
    public string LocalTimeDisplay => TimestampUtc.ToLocalTime().ToString("HH:mm:ss");
}

public sealed class ActiveConnectionDto
{
    public string Protocol { get; set; } = "TCP";
    public string LocalAddress { get; set; } = string.Empty;
    public int LocalPort { get; set; }
    public string RemoteAddress { get; set; } = string.Empty;
    public int RemotePort { get; set; }
    public string State { get; set; } = string.Empty;
    public int ProcessId { get; set; }
    public string ProcessName { get; set; } = string.Empty;
    public string ProcessPath { get; set; } = string.Empty;
    public string RemoteHostName { get; set; } = string.Empty;
    public string GeoLocation { get; set; } = string.Empty;

    [JsonIgnore]
    public string LocalEndpoint => $"{LocalAddress}:{LocalPort}";

    [JsonIgnore]
    public string RemoteEndpoint => RemotePort > 0 ? $"{RemoteAddress}:{RemotePort}" : RemoteAddress;
}

public sealed class TemporaryRuleDto
{
    public string RuleName { get; set; } = string.Empty;
    public string ApplicationPath { get; set; } = string.Empty;
    public RuleDirection Direction { get; set; } = RuleDirection.Outbound;
    public RuleAction Action { get; set; } = RuleAction.Allow;
    public DateTimeOffset CreatedAtUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset ExpiresAtUtc { get; set; }

    [JsonIgnore]
    public TimeSpan Remaining => ExpiresAtUtc > DateTimeOffset.UtcNow
        ? ExpiresAtUtc - DateTimeOffset.UtcNow
        : TimeSpan.Zero;

    [JsonIgnore]
    public string RemainingDisplay
    {
        get
        {
            var r = Remaining;
            if (r <= TimeSpan.Zero) return "Expired";
            if (r.TotalHours >= 1) return $"{(int)r.TotalHours}h {r.Minutes}m";
            return $"{r.Minutes}m {r.Seconds}s";
        }
    }
}

public sealed class FirewallStatusDto
{
    public FirewallProfileMode ProfileMode { get; set; } = FirewallProfileMode.LowFiltering;
    public NotificationMode NotificationMode { get; set; } = NotificationMode.DisplayNotifications;
    public bool DomainFirewallEnabled { get; set; }
    public bool PrivateFirewallEnabled { get; set; }
    public bool PublicFirewallEnabled { get; set; }
    public int TotalRulesCount { get; set; }
    public int EnabledRulesCount { get; set; }
    public int InvalidRulesCount { get; set; }
    public int TemporaryRulesCount { get; set; }
    public int BlockedEventsCount { get; set; }
    public bool IsServiceConnected { get; set; }
    public bool IsElevated { get; set; }
    public bool IsAuditPolicyEnabled { get; set; }
    public bool IsRuleLockEnabled { get; set; }
}

public sealed class AppSettingsDto
{
    public NotificationMode NotificationMode { get; set; } = NotificationMode.DisplayNotifications;
    public int DefaultTempRuleMinutes { get; set; } = 15;
    public bool EnableReverseDns { get; set; } = true;
    public bool EnableGeoIpLookup { get; set; } = true;
    public bool KillConnectionsOnBlock { get; set; } = true;
    public bool EnableShellContextMenu { get; set; }
    public bool EnableRuleLock { get; set; }
    public bool AutoSwitchNetworkProfiles { get; set; }
    public bool StartWithWindows { get; set; }
    public bool ShowAllowedConnections { get; set; } = true;
    public bool CloseToTray { get; set; } = true;
    public bool StartMinimizedToTray { get; set; }
    public bool IsSidebarOpen { get; set; } = false;
    public bool CompactAlertView { get; set; } = false;
    public int? WindowX { get; set; }
    public int? WindowY { get; set; }
    public int? WindowWidth { get; set; }
    public int? WindowHeight { get; set; }
    public bool WindowMaximized { get; set; } = false;
    public string SearchEngine { get; set; } = "Google"; // Google, Bing, DuckDuckGo
    public bool SendDiagnosticsAndUsage { get; set; } = true;
    public string Theme { get; set; } = "System"; // System, Dark, Light
    public string Language { get; set; } = "en";
    public bool HasSelectedLanguage { get; set; } = false;
    public int MaxLogEntries { get; set; } = 1000;
    public List<NetworkProfileRuleDto> NetworkProfileRules { get; set; } = new();
    public List<BlocklistSubscriptionDto> Blocklists { get; set; } = new();
}

public sealed class GeoIpInfoDto
{
    public string IpAddress { get; set; } = string.Empty;
    public string CountryCode { get; set; } = string.Empty;
    public string CountryName { get; set; } = string.Empty;
    public string City { get; set; } = string.Empty;
    public string Org { get; set; } = string.Empty;
    public string Asn { get; set; } = string.Empty;

    [JsonIgnore]
    public string DisplaySummary
    {
        get
        {
            if (string.IsNullOrWhiteSpace(CountryCode) && string.IsNullOrWhiteSpace(Org))
                return string.Empty;
            var parts = new List<string>(2);
            if (!string.IsNullOrWhiteSpace(CountryCode)) parts.Add(CountryCode);
            if (!string.IsNullOrWhiteSpace(Org)) parts.Add(Org);
            return string.Join(" • ", parts);
        }
    }
}

public sealed class AppGroupSummaryDto
{
    public string ApplicationPath { get; set; } = string.Empty;
    public string ApplicationName { get; set; } = string.Empty;
    public int RuleCount { get; set; }
    public int AllowRuleCount { get; set; }
    public int BlockRuleCount { get; set; }
    public int EnabledRuleCount { get; set; }
    public int ActiveConnectionCount { get; set; }
    public int BlockedEventsCount { get; set; }
    public SignatureTrustStatus SignatureStatus { get; set; } = SignatureTrustStatus.Unknown;
    public string Publisher { get; set; } = string.Empty;

    [JsonIgnore]
    public string RulesSummary => $"{AllowRuleCount} Allow  •  {BlockRuleCount} Block  ({EnabledRuleCount} active)";

    [JsonIgnore]
    public string ActivitySummary => $"{ActiveConnectionCount} live socket(s)  •  {BlockedEventsCount} blocked";
}

public sealed class NetworkProfileRuleDto
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string NetworkName { get; set; } = string.Empty;
    public FirewallProfileMode TargetProfileMode { get; set; } = FirewallProfileMode.MediumFiltering;
    public bool Enabled { get; set; } = true;

    [JsonIgnore]
    public string ProfileDisplay => TargetProfileMode switch
    {
        FirewallProfileMode.HighFiltering => "High Filtering",
        FirewallProfileMode.MediumFiltering => "Medium Filtering",
        FirewallProfileMode.LowFiltering => "Low Filtering",
        FirewallProfileMode.NoFiltering => "No Filtering",
        _ => TargetProfileMode.ToString()
    };
}

public sealed class BlocklistSubscriptionDto
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public string SourceUrl { get; set; } = string.Empty;
    public List<string> Domains { get; set; } = new();
    public bool Enabled { get; set; } = true;
    public int RuleEntryCount { get; set; }
    public DateTimeOffset? LastSyncedUtc { get; set; }

    [JsonIgnore]
    public string StatusDisplay => LastSyncedUtc.HasValue
        ? $"{RuleEntryCount} blocked targets  •  Synced {LastSyncedUtc.Value.ToLocalTime():MMM d, HH:mm}"
        : "Not synced yet";
}

public sealed class RuleLockAlertDto
{
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string RuleName { get; set; } = string.Empty;
    public string ChangeType { get; set; } = "Injected";
    public bool Reverted { get; set; }

    [JsonIgnore]
    public string TimeDisplay => TimestampUtc.ToLocalTime().ToString("HH:mm:ss");
}

public sealed class TopAppStatDto
{
    public string ApplicationName { get; set; } = string.Empty;
    public string ApplicationPath { get; set; } = string.Empty;
    public int BlockedCount { get; set; }
    public double BarWidth { get; set; }
    public bool IsAllowed { get; set; }

    [JsonIgnore]
    public string ButtonLabel => IsAllowed ? "Allowed ✓" : "Allow";

    [JsonIgnore]
    public bool CanAllow => !IsAllowed && !string.IsNullOrWhiteSpace(ApplicationPath) && ApplicationPath.Trim() != "-";
}

public sealed class ActivityBucketDto
{
    public string Label { get; set; } = string.Empty;
    public int BlockedCount { get; set; }
    public int AllowedCount { get; set; }
    public double BlockedBarHeight { get; set; }
    public double AllowedBarHeight { get; set; }
}

public sealed class LiveAppSummaryDto
{
    public string ApplicationName { get; set; } = string.Empty;
    public string ApplicationPath { get; set; } = string.Empty;
    public int ConnectionCount { get; set; }
    public string DetailSummary { get; set; } = string.Empty;

    [JsonIgnore]
    public bool CanBlock => !string.IsNullOrWhiteSpace(ApplicationPath) && ApplicationPath.Contains('\\');
}

public sealed class RecentBlockedItemDto
{
    public string TimeDisplay { get; set; } = string.Empty;
    public string ApplicationName { get; set; } = string.Empty;
    public string ApplicationPath { get; set; } = string.Empty;
    public RuleDirection Direction { get; set; } = RuleDirection.Outbound;
    public string DirectionProtocol { get; set; } = string.Empty;
    public string RemoteEndpoint { get; set; } = string.Empty;
    public int HitCount { get; set; } = 1;
    public bool IsAllowed { get; set; }

    [JsonIgnore]
    public string HitCountBadge => HitCount > 1 ? $"{HitCount:N0} blocks" : string.Empty;

    [JsonIgnore]
    public string HitCountTooltip => $"Blocked {HitCount:N0} times in recent event history";

    [JsonIgnore]
    public bool HasMultipleHits => HitCount > 1;

    [JsonIgnore]
    public string AllowButtonLabel => IsAllowed ? "Allowed ✓" : "Allow";

    [JsonIgnore]
    public bool CanAllow => !IsAllowed && !string.IsNullOrWhiteSpace(ApplicationPath) && ApplicationPath.Trim() != "-";
}

public sealed class RulePresetDto
{
    public string Id { get; set; } = string.Empty;
    public string Name { get; set; } = string.Empty;
    public string Category { get; set; } = string.Empty;
    public string Description { get; set; } = string.Empty;
    public List<FirewallRuleDto> Rules { get; set; } = new();
}

public enum AutoRuleMatchField
{
    AppNameOrPath = 0,
    Publisher = 1,
    IpOrCidr = 2,
    DomainOrHost = 3
}

public enum AutoRuleTriggerMode
{
    /// <summary>Silently applies the firewall rule immediately with no notification shown.</summary>
    Instant = 0,

    /// <summary>Shows the connection alert with a live countdown before auto-applying (user can cancel/override).</summary>
    Countdown = 1
}

public enum AutoRuleScope
{
    Any = 0,
    PortOnly = 1,
    IpAndPort = 2
}

public sealed class AutoRuleDto
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
    public AutoRuleMatchField MatchField { get; set; } = AutoRuleMatchField.Publisher;
    public string Pattern { get; set; } = string.Empty;
    public bool RequireTrustedSignature { get; set; } = true;
    public RuleAction Action { get; set; } = RuleAction.Allow;
    public AutoRuleTriggerMode TriggerMode { get; set; } = AutoRuleTriggerMode.Instant;
    public int CountdownSeconds { get; set; } = 5;
    public AutoRuleScope RuleScope { get; set; } = AutoRuleScope.Any;
    public int? TemporaryMinutes { get; set; }
    public int HitCount { get; set; }
    public DateTimeOffset? LastMatchedUtc { get; set; }

    [JsonIgnore]
    public string ActionDisplay => Action == RuleAction.Allow ? "ALLOW" : "BLOCK";

    [JsonIgnore]
    public string MatchFieldDisplay => MatchField switch
    {
        AutoRuleMatchField.AppNameOrPath => "Name / Path",
        AutoRuleMatchField.Publisher => "Publisher",
        AutoRuleMatchField.IpOrCidr => "IP / CIDR",
        AutoRuleMatchField.DomainOrHost => "Domain / Host",
        _ => MatchField.ToString()
    };

    [JsonIgnore]
    public string TriggerDisplay => TriggerMode == AutoRuleTriggerMode.Instant
        ? "Instant (silent)"
        : $"Countdown ({Math.Clamp(CountdownSeconds, 2, 60)}s)";

    [JsonIgnore]
    public string ScopeDisplay => RuleScope switch
    {
        AutoRuleScope.PortOnly => "Port only",
        AutoRuleScope.IpAndPort => "IP & port",
        _ => "Any IP & port"
    };

    [JsonIgnore]
    public string DurationDisplay => TemporaryMinutes.HasValue && TemporaryMinutes.Value > 0
        ? $"Temp ({TemporaryMinutes.Value}m)"
        : "Permanent";

    [JsonIgnore]
    public string SummaryDisplay
    {
        get
        {
            var hits = HitCount > 0 ? $"  •  {HitCount} hit{(HitCount == 1 ? "" : "s")}" : string.Empty;
            var trusted = MatchField == AutoRuleMatchField.Publisher && RequireTrustedSignature ? " (Trusted)" : string.Empty;
            return $"{MatchFieldDisplay}{trusted}: {Pattern}  •  {TriggerDisplay}  •  {ScopeDisplay}  •  {DurationDisplay}{hits}";
        }
    }
}

public sealed class HostsEntryDto
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public bool Enabled { get; set; } = true;
    public string Address { get; set; } = "0.0.0.0";
    public string Hosts { get; set; } = string.Empty;
    public string Comment { get; set; } = string.Empty;
    public int LineIndex { get; set; } = -1;

    [JsonIgnore]
    public bool IsSinkhole => Address is "0.0.0.0" or "127.0.0.1" or "::" or "::1";

    [JsonIgnore]
    public string TypeBadge => Address is "0.0.0.0" or "::"
        ? "BLOCK"
        : (Address is "127.0.0.1" or "::1" ? "LOCAL" : "REDIRECT");

    [JsonIgnore]
    public bool HasComment => !string.IsNullOrWhiteSpace(Comment);
}

public sealed class HostsFileDocumentDto
{
    public string FilePath { get; set; } = string.Empty;
    public string RawContent { get; set; } = string.Empty;
    public List<HostsEntryDto> Entries { get; set; } = new();
    public bool HasBackup { get; set; }
    public DateTimeOffset? LastModifiedUtc { get; set; }
}

public enum BandwidthLimiterMode
{
    /// <summary>Bandwidth limiting is completely disabled (100% driverless, zero overhead).</summary>
    Disabled = 0,

    /// <summary>Built-in Windows QoS Packet Scheduler (driverless, outbound/upload throttling only).</summary>
    WindowsQos = 1,

    /// <summary>Optional WinDivert packet pacer add-on (supports both download and upload throttling).</summary>
    WinDivert = 2
}

public sealed class BandwidthRuleDto
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string ApplicationPath { get; set; } = string.Empty;
    public string ApplicationName { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;

    /// <summary>Maximum download speed in KB/s (1 KB/s = 1024 bytes/s). 0 means unlimited.</summary>
    public int DownloadLimitKBps { get; set; }

    /// <summary>Maximum upload speed in KB/s (1 KB/s = 1024 bytes/s). 0 means unlimited.</summary>
    public int UploadLimitKBps { get; set; }

    public int? TemporaryMinutes { get; set; }
    public DateTimeOffset? ExpiresAtUtc { get; set; }
    public DateTimeOffset UpdatedUtc { get; set; } = DateTimeOffset.UtcNow;

    [JsonIgnore]
    public string DisplayAppName => string.IsNullOrWhiteSpace(ApplicationName)
        ? (string.IsNullOrWhiteSpace(ApplicationPath) ? "Unknown App" : Path.GetFileName(ApplicationPath))
        : ApplicationName;

    [JsonIgnore]
    public string DownloadLimitDisplay => FormatRateKBps(DownloadLimitKBps);

    [JsonIgnore]
    public string UploadLimitDisplay => FormatRateKBps(UploadLimitKBps);

    [JsonIgnore]
    public string DurationDisplay => ExpiresAtUtc.HasValue
        ? $"Temp ({Math.Max(1, (int)Math.Ceiling((ExpiresAtUtc.Value - DateTimeOffset.UtcNow).TotalMinutes))}m left)"
        : "Permanent";

    public static string FormatRateKBps(int kbps)
    {
        if (kbps <= 0) return "Unlimited";
        if (kbps >= 1024)
        {
            double mbps = kbps / 1024.0;
            return $"{mbps:0.##} MB/s";
        }
        return $"{kbps} KB/s";
    }
}

public sealed class BandwidthAppUsageDto
{
    public string ApplicationPath { get; set; } = string.Empty;
    public string ApplicationName { get; set; } = string.Empty;
    public long CurrentDownloadBps { get; set; }
    public long CurrentUploadBps { get; set; }
    public long TotalDownloadedBytes { get; set; }
    public long TotalUploadedBytes { get; set; }
    public bool IsThrottled { get; set; }

    [JsonIgnore]
    public string DownloadSpeedDisplay => FormatBps(CurrentDownloadBps);

    [JsonIgnore]
    public string UploadSpeedDisplay => FormatBps(CurrentUploadBps);

    public static string FormatBps(long bps)
    {
        if (bps <= 0) return "0 B/s";
        if (bps < 1024) return $"{bps} B/s";
        if (bps < 1024 * 1024) return $"{bps / 1024.0:0.#} KB/s";
        return $"{bps / (1024.0 * 1024.0):0.##} MB/s";
    }
}

public sealed class BandwidthLimiterStatusDto
{
    public BandwidthLimiterMode Mode { get; set; } = BandwidthLimiterMode.Disabled;
    public bool AutoUnloadWinDivertWhenIdle { get; set; } = true;
    public bool IsActive { get; set; }
    public bool IsWinDivertInstalled { get; set; }
    public bool IsWinDivertDriverLoaded { get; set; }
    public bool IsElevatedOrService { get; set; }
    public int ActiveRuleCount { get; set; }
    public string WinDivertInstallPath { get; set; } = string.Empty;
    public string StatusMessage { get; set; } = "Disabled";
    public string? LastError { get; set; }
}

public sealed class BandwidthLimiterConfigDto
{
    public BandwidthLimiterMode Mode { get; set; } = BandwidthLimiterMode.Disabled;
    public bool AutoUnloadWinDivertWhenIdle { get; set; } = true;
    public List<BandwidthRuleDto> Rules { get; set; } = new();
}

public enum AdblockMode
{
    Disabled = 0,
    HostsSync = 1,
    LocalDnsProxy = 2,
    WinDivert = 3
}

public sealed class AdblockListSubscriptionDto
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;
    public string Category { get; set; } = "Ads";
    public string Description { get; set; } = string.Empty;
    public string SourceUrl { get; set; } = string.Empty;
    public bool Enabled { get; set; } = true;
    public int DomainCount { get; set; }
    public DateTimeOffset? LastSyncedUtc { get; set; }
    public string? LastError { get; set; }

    [JsonIgnore]
    public string StatusDisplay => !string.IsNullOrWhiteSpace(LastError)
        ? $"Error: {LastError}"
        : (LastSyncedUtc.HasValue
            ? $"{DomainCount:N0} domains  •  Synced {LastSyncedUtc.Value.ToLocalTime():MMM d, HH:mm}"
            : "Not synced yet");
}

public sealed class AdblockQueryEventDto
{
    public DateTimeOffset TimestampUtc { get; set; } = DateTimeOffset.UtcNow;
    public string Domain { get; set; } = string.Empty;
    public string Action { get; set; } = "Blocked";
    public string MatchedList { get; set; } = string.Empty;
    public string Source { get; set; } = "DNS";
    public string ApplicationName { get; set; } = string.Empty;
    public string ApplicationPath { get; set; } = string.Empty;
    public string ClientIp { get; set; } = string.Empty;

    [JsonIgnore]
    public string TimeDisplay => TimestampUtc.ToLocalTime().ToString("HH:mm:ss");

    [JsonIgnore]
    public bool IsBlocked => string.Equals(Action, "Blocked", StringComparison.OrdinalIgnoreCase);

    [JsonIgnore]
    public string AppDisplay => string.IsNullOrWhiteSpace(ApplicationName)
        ? (string.IsNullOrWhiteSpace(ClientIp) ? "System" : ClientIp)
        : ApplicationName;
}

public sealed class AdblockStatusDto
{
    public AdblockMode Mode { get; set; } = AdblockMode.Disabled;
    public bool IsActive { get; set; }
    public bool IsWinDivertInstalled { get; set; }
    public bool IsWinDivertDriverLoaded { get; set; }
    public bool IsElevatedOrService { get; set; }
    public int BlockedDomainCount { get; set; }
    public long TotalQueriesToday { get; set; }
    public long BlockedQueriesToday { get; set; }
    public string UpstreamDns { get; set; } = "1.1.1.1";
    public bool UseDohUpstream { get; set; } = true;
    public bool InterceptSni { get; set; } = true;
    public string StatusMessage { get; set; } = "Disabled";
    public string? LastError { get; set; }
}

public sealed class AdblockConfigDto
{
    public AdblockMode Mode { get; set; } = AdblockMode.Disabled;
    public string UpstreamDns { get; set; } = "1.1.1.1";
    public bool UseDohUpstream { get; set; } = true;
    public bool InterceptSni { get; set; } = true;
    public List<AdblockListSubscriptionDto> Subscriptions { get; set; } = new();
    public List<string> AllowlistDomains { get; set; } = new();
    public List<string> CustomBlockDomains { get; set; } = new();
    public List<string> BypassApps { get; set; } = new();
}

// ── Add-ons Suite Models ──

public sealed class VpnKillSwitchConfigDto
{
    public bool Enabled { get; set; }
    public string TargetAdapterName { get; set; } = string.Empty; // Empty = auto-detect VPN adapter
    public bool AutoRestoreOnReconnect { get; set; } = true;
}

public sealed class VpnKillSwitchStatusDto
{
    public bool Enabled { get; set; }
    public bool VpnConnected { get; set; }
    public bool KillSwitchTriggered { get; set; }
    public string ActiveAdapterName { get; set; } = string.Empty;
    public List<string> DetectedVpnAdapters { get; set; } = new();
    public string StatusMessage { get; set; } = "Disabled";
    public DateTimeOffset? LastTriggeredUtc { get; set; }
}

public sealed class ScheduledRuleDto
{
    public string Id { get; set; } = Guid.NewGuid().ToString("N");
    public string Name { get; set; } = string.Empty;
    public string ApplicationPath { get; set; } = string.Empty;
    public RuleAction Action { get; set; } = RuleAction.Block;
    public RuleDirection Direction { get; set; } = RuleDirection.Outbound;
    public string StartTime { get; set; } = "09:00"; // HH:mm
    public string EndTime { get; set; } = "17:00";   // HH:mm
    public List<DayOfWeek> Days { get; set; } = [DayOfWeek.Monday, DayOfWeek.Tuesday, DayOfWeek.Wednesday, DayOfWeek.Thursday, DayOfWeek.Friday];
    public bool Enabled { get; set; } = true;
    public bool IsCurrentlyActive { get; set; }

    [JsonIgnore]
    public string DisplayApp => string.IsNullOrWhiteSpace(ApplicationPath) ? "All Traffic" : Path.GetFileName(ApplicationPath);

    [JsonIgnore]
    public string ScheduleDisplay => $"{StartTime}–{EndTime} ({Days.Count}d) • {Action}";

    [JsonIgnore]
    public string ActiveBadge => IsCurrentlyActive ? "Active Now" : "Scheduled";
}

public sealed class OfflineGeoIpStatusDto
{
    public bool IsInstalled { get; set; }
    public int RangeCount { get; set; }
    public string DatabasePath { get; set; } = string.Empty;
    public DateTimeOffset? LastUpdatedUtc { get; set; }
    public List<string> BlockedCountries { get; set; } = new();
    public string StatusMessage { get; set; } = "Not installed";
}

public sealed class LanDeviceDto
{
    public string IpAddress { get; set; } = string.Empty;
    public string MacAddress { get; set; } = string.Empty;
    public string InterfaceName { get; set; } = string.Empty;
    public bool IsTrusted { get; set; }
    public bool IsNewAlert { get; set; }
    public DateTimeOffset FirstSeenUtc { get; set; } = DateTimeOffset.UtcNow;
    public DateTimeOffset LastSeenUtc { get; set; } = DateTimeOffset.UtcNow;

    [JsonIgnore]
    public string TrustBadge => IsTrusted ? "Trusted" : (IsNewAlert ? "NEW / Unknown" : "Unknown");
}

public sealed class ThreatIntelConfigDto
{
    public string VirusTotalApiKey { get; set; } = string.Empty;
    public string AbuseIpDbApiKey { get; set; } = string.Empty;
}

public sealed class ThreatIntelResultDto
{
    public string Target { get; set; } = string.Empty;
    public string Provider { get; set; } = string.Empty;
    public bool Success { get; set; }
    public string Summary { get; set; } = string.Empty;
    public int MaliciousCount { get; set; }
    public int TotalEngines { get; set; }
    public int AbuseConfidenceScore { get; set; }
    public string? Error { get; set; }
}

public sealed class AddonsConfigDto
{
    public VpnKillSwitchConfigDto VpnKillSwitch { get; set; } = new();
    public List<ScheduledRuleDto> ScheduledRules { get; set; } = new();
    public List<string> GeoBlockedCountries { get; set; } = new();
    public bool LanMonitorEnabled { get; set; }
    public List<LanDeviceDto> KnownLanDevices { get; set; } = new();
    public ThreatIntelConfigDto ThreatIntel { get; set; } = new();
}
