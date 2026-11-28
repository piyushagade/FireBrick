using System.Text.Json;

namespace FireBrick.Core.Localization;

public sealed record LanguageOption(string Code, string NativeName, string EnglishName)
{
    public string DisplayName => string.Equals(NativeName, EnglishName, StringComparison.OrdinalIgnoreCase)
        ? NativeName
        : $"{NativeName} ({EnglishName})";
}

/// <summary>
/// Lightweight JSON-backed localization service with English fallback and live language switching.
/// Locale files live in Assets/Locales/{code}.json next to the executable.
/// </summary>
public sealed class LocalizationService
{
    public static LocalizationService Instance { get; } = new();

    public static IReadOnlyList<LanguageOption> SupportedLanguages { get; } =
    [
        new("en", "English", "English"),
        new("es", "Español", "Spanish"),
        new("fr", "Français", "French"),
        new("de", "Deutsch", "German"),
        new("ja", "日本語", "Japanese"),
        new("ko", "한국어", "Korean"),
        new("zh", "中文 (简体)", "Chinese"),
        new("hi", "हिन्दी", "Hindi")
    ];

    private readonly object _lock = new();
    private string _localesDir;
    private Dictionary<string, string> _fallback = new(StringComparer.OrdinalIgnoreCase);
    private Dictionary<string, string> _active = new(StringComparer.OrdinalIgnoreCase);
    private string _currentLanguage = "en";

    public event EventHandler<string>? LanguageChanged;

    public string CurrentLanguage
    {
        get { lock (_lock) return _currentLanguage; }
    }

    public LocalizationService(string? localesDirectory = null)
    {
        _localesDir = localesDirectory ?? Path.Combine(AppContext.BaseDirectory, "Assets", "Locales");
        ReloadFallback();
    }

    public void Initialize(string languageCode, string? localesDirectory = null)
    {
        lock (_lock)
        {
            if (!string.IsNullOrWhiteSpace(localesDirectory))
                _localesDir = localesDirectory;
            ReloadFallback();
        }
        SetLanguage(languageCode, raiseEvent: false);
    }

    public bool SetLanguage(string languageCode, bool raiseEvent = true)
    {
        var normalized = NormalizeCode(languageCode);
        bool changed;
        lock (_lock)
        {
            if (_fallback.Count == 0)
                ReloadFallback();

            _active = string.Equals(normalized, "en", StringComparison.OrdinalIgnoreCase)
                ? new Dictionary<string, string>(_fallback, StringComparer.OrdinalIgnoreCase)
                : LoadDictionary(normalized);

            changed = !string.Equals(_currentLanguage, normalized, StringComparison.OrdinalIgnoreCase);
            _currentLanguage = normalized;
        }

        if (raiseEvent)
            LanguageChanged?.Invoke(this, normalized);

        return changed;
    }

    public string T(string key)
    {
        if (string.IsNullOrWhiteSpace(key)) return string.Empty;

        lock (_lock)
        {
            if (_active.TryGetValue(key, out var val) && !string.IsNullOrEmpty(val))
                return val;
            if (_fallback.TryGetValue(key, out var fb) && !string.IsNullOrEmpty(fb))
                return fb;
        }

        return key;
    }

    public string T(string key, params object[] args)
    {
        var template = T(key);
        if (args == null || args.Length == 0) return template;
        try
        {
            return string.Format(template, args);
        }
        catch (FormatException)
        {
            return template;
        }
    }

    public string Preview(string languageCode, string key)
    {
        var normalized = NormalizeCode(languageCode);
        var dict = LoadDictionary(normalized);
        if (dict.TryGetValue(key, out var val) && !string.IsNullOrEmpty(val))
            return val;
        return T(key);
    }

    public static string NormalizeCode(string? code)
    {
        if (string.IsNullOrWhiteSpace(code)) return "en";
        var trimmed = code.Trim().ToLowerInvariant();
        foreach (var lang in SupportedLanguages)
        {
            if (string.Equals(lang.Code, trimmed, StringComparison.OrdinalIgnoreCase))
                return lang.Code;
        }
        // Match prefix like "es-ES" -> "es"
        var dash = trimmed.IndexOf('-');
        if (dash > 0)
        {
            var prefix = trimmed[..dash];
            foreach (var lang in SupportedLanguages)
            {
                if (string.Equals(lang.Code, prefix, StringComparison.OrdinalIgnoreCase))
                    return lang.Code;
            }
        }
        return "en";
    }

    private void ReloadFallback()
    {
        _fallback = LoadDictionary("en");
        if (_active.Count == 0)
            _active = new Dictionary<string, string>(_fallback, StringComparer.OrdinalIgnoreCase);
    }

    private Dictionary<string, string> LoadDictionary(string code)
    {
        try
        {
            var path = Path.Combine(_localesDir, $"{code}.json");
            if (!File.Exists(path))
                return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);

            var json = File.ReadAllText(path);
            var parsed = JsonSerializer.Deserialize<Dictionary<string, string>>(json);
            return parsed != null
                ? new Dictionary<string, string>(parsed, StringComparer.OrdinalIgnoreCase)
                : new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }
        catch
        {
            return new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        }
    }
}
