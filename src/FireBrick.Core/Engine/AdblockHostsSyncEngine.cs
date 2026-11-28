using System.Text;

namespace FireBrick.Core.Engine;

/// <summary>
/// Tier 1 (Driverless): Syncs active adblock domains into a fenced section of the Windows hosts file,
/// preserving all user-managed entries and backing up the original file.
/// </summary>
public sealed class AdblockHostsSyncEngine
{
    public const string BeginMarker = "# BEGIN FIREBRICK ADBLOCK";
    public const string EndMarker = "# END FIREBRICK ADBLOCK";
    public const int MaxHostsDomains = 50_000;
    private const int DomainsPerLine = 9;

    private readonly string _hostsPath;
    private readonly string _backupPath;

    public bool IsApplied { get; private set; }
    public int AppliedDomainCount { get; private set; }
    public string? LastError { get; private set; }

    public AdblockHostsSyncEngine(string? hostsPath = null, string? backupPath = null)
    {
        _hostsPath = hostsPath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.System),
            "drivers", "etc", "hosts");

        _backupPath = backupPath ?? Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
            "FireBrick", "hosts.adblock.bak");
    }

    public bool Apply(IReadOnlyCollection<string> domains, bool flushDns = true)
    {
        try
        {
            LastError = null;
            EnsureBackup();

            string existing = ReadAllTextWithRetry(_hostsPath);
            string stripped = RemoveFencedBlock(existing);

            var capped = domains.Take(MaxHostsDomains).ToList();
            var sb = new StringBuilder(stripped.Length + capped.Count * 24 + 128);
            sb.Append(stripped);

            if (capped.Count > 0)
            {
                if (sb.Length > 0 && !stripped.EndsWith('\n'))
                    sb.AppendLine();

                sb.AppendLine(BeginMarker);
                sb.AppendLine($"# Managed by FireBrick Adblocker ({capped.Count:N0} of {domains.Count:N0} domains) - do not edit inside this block");
                for (int i = 0; i < capped.Count; i += DomainsPerLine)
                {
                    sb.Append("0.0.0.0");
                    int end = Math.Min(i + DomainsPerLine, capped.Count);
                    for (int j = i; j < end; j++)
                        sb.Append(' ').Append(capped[j]);
                    sb.AppendLine();
                }
                sb.AppendLine(EndMarker);
            }

            WriteAllTextWithRetry(_hostsPath, sb.ToString());
            IsApplied = capped.Count > 0;
            AppliedDomainCount = capped.Count;

            if (flushDns)
            {
                try { HostsFileManager.FlushDnsCache(); } catch { }
            }

            return true;
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
            IsApplied = false;
            return false;
        }
    }

    public void Clear(bool flushDns = true)
    {
        try
        {
            LastError = null;
            if (!File.Exists(_hostsPath))
            {
                IsApplied = false;
                AppliedDomainCount = 0;
                return;
            }

            string existing = ReadAllTextWithRetry(_hostsPath);
            if (!existing.Contains(BeginMarker, StringComparison.Ordinal))
            {
                IsApplied = false;
                AppliedDomainCount = 0;
                return;
            }

            string stripped = RemoveFencedBlock(existing);
            WriteAllTextWithRetry(_hostsPath, stripped);
            IsApplied = false;
            AppliedDomainCount = 0;

            if (flushDns)
            {
                try { HostsFileManager.FlushDnsCache(); } catch { }
            }
        }
        catch (Exception ex)
        {
            LastError = ex.Message;
        }
    }

    public static string RemoveFencedBlock(string content)
    {
        if (string.IsNullOrEmpty(content)) return string.Empty;

        var lines = content.Replace("\r\n", "\n").Split('\n');
        var kept = new List<string>(lines.Length);
        bool inside = false;

        foreach (var line in lines)
        {
            var trimmed = line.Trim();
            if (trimmed == BeginMarker)
            {
                inside = true;
                continue;
            }
            if (trimmed == EndMarker)
            {
                inside = false;
                continue;
            }
            if (!inside)
                kept.Add(line);
        }

        // Trim trailing blank lines left by removed block
        while (kept.Count > 0 && string.IsNullOrWhiteSpace(kept[^1]))
            kept.RemoveAt(kept.Count - 1);

        return kept.Count == 0 ? string.Empty : string.Join(Environment.NewLine, kept) + Environment.NewLine;
    }

    private static string ReadAllTextWithRetry(string path)
    {
        if (!File.Exists(path)) return string.Empty;
        for (int attempt = 0; attempt < 4; attempt++)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var sr = new StreamReader(fs, Encoding.UTF8);
                return sr.ReadToEnd();
            }
            catch (IOException) when (attempt < 3)
            {
                Thread.Sleep(150);
            }
        }
        return File.ReadAllText(path, Encoding.UTF8);
    }

    private static void WriteAllTextWithRetry(string path, string content)
    {
        var encoding = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false);
        for (int attempt = 0; attempt < 4; attempt++)
        {
            try
            {
                using var fs = new FileStream(path, FileMode.Create, FileAccess.Write, FileShare.Read);
                using var sw = new StreamWriter(fs, encoding);
                sw.Write(content);
                return;
            }
            catch (IOException) when (attempt < 3)
            {
                Thread.Sleep(150);
            }
        }
        File.WriteAllText(path, content, encoding);
    }

    private void EnsureBackup()
    {
        if (!File.Exists(_hostsPath) || File.Exists(_backupPath)) return;
        var dir = Path.GetDirectoryName(_backupPath);
        if (!string.IsNullOrWhiteSpace(dir)) Directory.CreateDirectory(dir);
        File.Copy(_hostsPath, _backupPath, overwrite: false);
    }
}
