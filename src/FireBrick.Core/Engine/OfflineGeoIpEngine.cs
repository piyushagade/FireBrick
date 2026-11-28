using System.IO.Compression;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using FireBrick.Core.Models;

namespace FireBrick.Core.Engine;

/// <summary>
/// Offline IPv4-to-Country engine backed by DB-IP Country Lite CSV,
/// plus country-level Windows Firewall Geo-Blocking rule generator.
/// </summary>
public sealed class OfflineGeoIpEngine
{
    public const string GeoBlockRulePrefix = "FireBrick GeoBlock: ";

    private readonly record struct IpRange(uint Start, uint End, string CountryCode);

    private readonly string _dbPath;
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(45) };
    private volatile IpRange[] _ranges = Array.Empty<IpRange>();
    private DateTimeOffset? _lastUpdatedUtc;

    public bool IsInstalled => _ranges.Length > 0;
    public int RangeCount => _ranges.Length;
    public string DatabasePath => _dbPath;
    public DateTimeOffset? LastUpdatedUtc => _lastUpdatedUtc;

    public OfflineGeoIpEngine(string? dbPath = null)
    {
        if (!string.IsNullOrWhiteSpace(dbPath))
        {
            _dbPath = dbPath;
        }
        else
        {
            var dir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                "FireBrick", "addons", "geoip");
            Directory.CreateDirectory(dir);
            _dbPath = Path.Combine(dir, "dbip-country-lite.csv");
        }

        LoadFromDisk();
    }

    public bool TryLookupCountry(string? ipString, out string countryCode)
    {
        countryCode = string.Empty;
        var ranges = _ranges;
        if (ranges.Length == 0 || string.IsNullOrWhiteSpace(ipString))
            return false;

        if (!IPAddress.TryParse(ipString.Trim(), out var ip) || ip.AddressFamily != AddressFamily.InterNetwork)
            return false;

        uint target = IpToUInt32(ip);
        int lo = 0, hi = ranges.Length - 1;
        while (lo <= hi)
        {
            int mid = lo + ((hi - lo) / 2);
            var r = ranges[mid];
            if (target < r.Start)
                hi = mid - 1;
            else if (target > r.End)
                lo = mid + 1;
            else
            {
                countryCode = r.CountryCode;
                return true;
            }
        }

        return false;
    }

    public async Task<(bool Success, string Message)> DownloadDatabaseAsync(CancellationToken ct = default)
    {
        var now = DateTime.UtcNow;
        var candidates = new[]
        {
            $"https://download.db-ip.com/free/dbip-country-lite-{now:yyyy-MM}.csv.gz",
            $"https://download.db-ip.com/free/dbip-country-lite-{now.AddMonths(-1):yyyy-MM}.csv.gz"
        };

        Exception? lastEx = null;
        foreach (var url in candidates)
        {
            try
            {
                using var resp = await _http.GetAsync(url, HttpCompletionOption.ResponseHeadersRead, ct).ConfigureAwait(false);
                if (!resp.IsSuccessStatusCode) continue;

                var dir = Path.GetDirectoryName(_dbPath);
                if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);

                var tmpPath = _dbPath + ".tmp";
                await using (var netStream = await resp.Content.ReadAsStreamAsync(ct).ConfigureAwait(false))
                await using (var gz = new GZipStream(netStream, CompressionMode.Decompress))
                await using (var fs = File.Create(tmpPath))
                {
                    await gz.CopyToAsync(fs, ct).ConfigureAwait(false);
                }

                File.Move(tmpPath, _dbPath, overwrite: true);
                LoadFromDisk();
                return (true, $"Loaded {_ranges.Length:N0} IPv4 GeoIP ranges.");
            }
            catch (Exception ex)
            {
                lastEx = ex;
            }
        }

        return (false, lastEx?.Message ?? "Failed to download DB-IP Country Lite database.");
    }

    public int ApplyGeoBlock(
        IReadOnlyCollection<string> countryCodes,
        WindowsFirewallManager firewall,
        RuleLockMonitor? ruleLock = null)
    {
        // Remove existing GeoBlock rules first
        foreach (var r in firewall.GetRules().Where(r => r.Name.StartsWith(GeoBlockRulePrefix, StringComparison.OrdinalIgnoreCase)))
        {
            try { firewall.DeleteRule(r.Name); } catch { }
        }

        var normalized = countryCodes
            .Where(c => !string.IsNullOrWhiteSpace(c))
            .Select(c => c.Trim().ToUpperInvariant())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        if (normalized.Count == 0 || _ranges.Length == 0)
        {
            if (ruleLock?.IsArmed == true)
            {
                try { ruleLock.Arm(firewall.GetRules()); } catch { }
            }
            return 0;
        }

        int totalRulesCreated = 0;
        const int chunkSize = 250;

        foreach (var cc in normalized)
        {
            var cidrs = _ranges
                .Where(r => string.Equals(r.CountryCode, cc, StringComparison.OrdinalIgnoreCase))
                .SelectMany(r => RangeToCidrs(r.Start, r.End))
                .Take(2000) // Cap per-country to keep Windows Firewall store fast
                .ToList();

            for (int i = 0; i < cidrs.Count; i += chunkSize)
            {
                var chunk = cidrs.Skip(i).Take(chunkSize);
                var joined = string.Join(",", chunk);
                var ruleName = $"{GeoBlockRulePrefix}{cc} (#{(i / chunkSize) + 1})";

                firewall.CreateRule(new FirewallRuleDto
                {
                    Name = ruleName,
                    Description = $"FireBrick Offline Geo-Block for country {cc}",
                    Grouping = "FireBrick Geo-Blocking",
                    Direction = RuleDirection.Outbound,
                    Action = RuleAction.Block,
                    RemoteAddresses = joined,
                    Enabled = true,
                    Profiles = FirewallProfileFlags.All
                });
                totalRulesCreated++;
            }
        }

        if (ruleLock?.IsArmed == true)
        {
            try { ruleLock.Arm(firewall.GetRules()); } catch { }
        }

        return totalRulesCreated;
    }

    public void LoadFromDisk()
    {
        if (!File.Exists(_dbPath))
        {
            _ranges = Array.Empty<IpRange>();
            _lastUpdatedUtc = null;
            return;
        }

        try
        {
            var list = new List<IpRange>(200_000);
            foreach (var line in File.ReadLines(_dbPath))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                var parts = line.Split(',');
                if (parts.Length < 3) continue;

                if (!IPAddress.TryParse(parts[0].Trim(), out var startIp) || startIp.AddressFamily != AddressFamily.InterNetwork)
                    continue;
                if (!IPAddress.TryParse(parts[1].Trim(), out var endIp) || endIp.AddressFamily != AddressFamily.InterNetwork)
                    continue;

                var cc = parts[2].Trim().ToUpperInvariant();
                if (cc.Length != 2 || cc == "ZZ") continue;

                list.Add(new IpRange(IpToUInt32(startIp), IpToUInt32(endIp), cc));
            }

            list.Sort((a, b) => a.Start.CompareTo(b.Start));
            _ranges = list.ToArray();
            _lastUpdatedUtc = new DateTimeOffset(File.GetLastWriteTimeUtc(_dbPath), TimeSpan.Zero);
        }
        catch
        {
            _ranges = Array.Empty<IpRange>();
        }
    }

    public static uint IpToUInt32(IPAddress ip)
    {
        Span<byte> b = stackalloc byte[4];
        ip.TryWriteBytes(b, out _);
        return ((uint)b[0] << 24) | ((uint)b[1] << 16) | ((uint)b[2] << 8) | b[3];
    }

    public static string UInt32ToIp(uint val) =>
        $"{(val >> 24) & 0xFF}.{(val >> 16) & 0xFF}.{(val >> 8) & 0xFF}.{val & 0xFF}";

    public static IEnumerable<string> RangeToCidrs(uint start, uint end)
    {
        while (start <= end)
        {
            byte maxSize = 32;
            while (maxSize > 0)
            {
                int nextPrefix = maxSize - 1;
                int hostBits = 32 - nextPrefix;
                ulong blockSize = 1UL << hostBits;
                uint mask = hostBits == 32 ? 0u : unchecked((uint)(0xFFFFFFFFUL << hostBits));
                if ((start & mask) != start) break;
                ulong blockEnd = start + blockSize - 1;
                if (blockEnd > end) break;
                maxSize--;
            }

            yield return $"{UInt32ToIp(start)}/{maxSize}";
            ulong step = 1UL << (32 - maxSize);
            if (start > uint.MaxValue - step) break;
            start += (uint)step;
        }
    }
}
