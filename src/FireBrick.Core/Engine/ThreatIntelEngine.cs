using System.Net;
using System.Net.Http;
using System.Security.Cryptography;
using System.Text.Json;
using FireBrick.Core.Models;

namespace FireBrick.Core.Engine;

/// <summary>
/// Optional user-keyed Threat Intelligence lookups:
/// - VirusTotal (v3) executable SHA-256 reputation
/// - AbuseIPDB (v2) remote IP reputation
/// </summary>
public sealed class ThreatIntelEngine : IDisposable
{
    private readonly HttpClient _http = new() { Timeout = TimeSpan.FromSeconds(15) };

    public async Task<ThreatIntelResultDto> CheckAsync(string target, ThreatIntelConfigDto cfg, CancellationToken ct = default)
    {
        if (string.IsNullOrWhiteSpace(target))
            return new ThreatIntelResultDto { Success = false, Error = "Enter an IP address or executable path." };

        var trimmed = target.Trim().Trim('"');

        if (IPAddress.TryParse(trimmed, out _))
            return await CheckIpAbuseIpDbAsync(trimmed, cfg.AbuseIpDbApiKey, ct).ConfigureAwait(false);

        if (File.Exists(trimmed))
            return await CheckFileVirusTotalAsync(trimmed, cfg.VirusTotalApiKey, ct).ConfigureAwait(false);

        // Also allow raw 64-char SHA-256 hex string
        if (trimmed.Length == 64 && trimmed.All(Uri.IsHexDigit))
            return await CheckHashVirusTotalAsync(trimmed.ToLowerInvariant(), trimmed, cfg.VirusTotalApiKey, ct).ConfigureAwait(false);

        return new ThreatIntelResultDto
        {
            Target = trimmed,
            Success = false,
            Error = "Target must be an IPv4/IPv6 address, an existing .exe file path, or a SHA-256 hash."
        };
    }

    private async Task<ThreatIntelResultDto> CheckIpAbuseIpDbAsync(string ip, string apiKey, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(apiKey))
            return new ThreatIntelResultDto { Target = ip, Provider = "AbuseIPDB", Success = false, Error = "AbuseIPDB API key is not configured." };

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"https://api.abuseipdb.com/api/v2/check?ipAddress={Uri.EscapeDataString(ip)}&maxAgeInDays=90");
            req.Headers.Add("Key", apiKey.Trim());
            req.Headers.Add("Accept", "application/json");

            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            if (!resp.IsSuccessStatusCode)
                return new ThreatIntelResultDto { Target = ip, Provider = "AbuseIPDB", Success = false, Error = $"HTTP {(int)resp.StatusCode}: {resp.ReasonPhrase}" };

            using var doc = JsonDocument.Parse(json);
            var data = doc.RootElement.GetProperty("data");
            int score = data.TryGetProperty("abuseConfidenceScore", out var s) ? s.GetInt32() : 0;
            int reports = data.TryGetProperty("totalReports", out var r) ? r.GetInt32() : 0;
            string isp = data.TryGetProperty("isp", out var i) ? (i.GetString() ?? "") : "";
            string cc = data.TryGetProperty("countryCode", out var c) ? (c.GetString() ?? "") : "";

            return new ThreatIntelResultDto
            {
                Target = ip,
                Provider = "AbuseIPDB",
                Success = true,
                AbuseConfidenceScore = score,
                Summary = $"Abuse Confidence: {score}% ({reports} reports) • {cc} • {isp}"
            };
        }
        catch (Exception ex)
        {
            return new ThreatIntelResultDto { Target = ip, Provider = "AbuseIPDB", Success = false, Error = ex.Message };
        }
    }

    private async Task<ThreatIntelResultDto> CheckFileVirusTotalAsync(string filePath, string apiKey, CancellationToken ct)
    {
        try
        {
            await using var fs = File.OpenRead(filePath);
            var hashBytes = await SHA256.HashDataAsync(fs, ct).ConfigureAwait(false);
            var sha256 = Convert.ToHexString(hashBytes).ToLowerInvariant();
            return await CheckHashVirusTotalAsync(sha256, Path.GetFileName(filePath), apiKey, ct).ConfigureAwait(false);
        }
        catch (Exception ex)
        {
            return new ThreatIntelResultDto { Target = filePath, Provider = "VirusTotal", Success = false, Error = ex.Message };
        }
    }

    private async Task<ThreatIntelResultDto> CheckHashVirusTotalAsync(string sha256, string displayTarget, string apiKey, CancellationToken ct)
    {
        if (string.IsNullOrWhiteSpace(apiKey))
            return new ThreatIntelResultDto { Target = displayTarget, Provider = "VirusTotal", Success = false, Error = "VirusTotal API key is not configured." };

        try
        {
            using var req = new HttpRequestMessage(HttpMethod.Get, $"https://www.virustotal.com/api/v3/files/{sha256}");
            req.Headers.Add("x-apikey", apiKey.Trim());

            using var resp = await _http.SendAsync(req, ct).ConfigureAwait(false);
            if (resp.StatusCode == HttpStatusCode.NotFound)
            {
                return new ThreatIntelResultDto
                {
                    Target = displayTarget,
                    Provider = "VirusTotal",
                    Success = true,
                    Summary = $"Hash not seen on VirusTotal (SHA-256: {sha256[..12]}...)."
                };
            }

            if (!resp.IsSuccessStatusCode)
                return new ThreatIntelResultDto { Target = displayTarget, Provider = "VirusTotal", Success = false, Error = $"HTTP {(int)resp.StatusCode}: {resp.ReasonPhrase}" };

            var json = await resp.Content.ReadAsStringAsync(ct).ConfigureAwait(false);
            using var doc = JsonDocument.Parse(json);
            var stats = doc.RootElement.GetProperty("data").GetProperty("attributes").GetProperty("last_analysis_stats");
            int malicious = stats.TryGetProperty("malicious", out var m) ? m.GetInt32() : 0;
            int suspicious = stats.TryGetProperty("suspicious", out var sp) ? sp.GetInt32() : 0;
            int harmless = stats.TryGetProperty("harmless", out var h) ? h.GetInt32() : 0;
            int undetected = stats.TryGetProperty("undetected", out var u) ? u.GetInt32() : 0;
            int total = malicious + suspicious + harmless + undetected;

            return new ThreatIntelResultDto
            {
                Target = displayTarget,
                Provider = "VirusTotal",
                Success = true,
                MaliciousCount = malicious + suspicious,
                TotalEngines = total,
                Summary = $"{malicious + suspicious}/{total} engines flagged malicious/suspicious (SHA-256: {sha256[..12]}...)"
            };
        }
        catch (Exception ex)
        {
            return new ThreatIntelResultDto { Target = displayTarget, Provider = "VirusTotal", Success = false, Error = ex.Message };
        }
    }

    public void Dispose() => _http.Dispose();
}
