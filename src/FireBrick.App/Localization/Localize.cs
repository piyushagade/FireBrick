using FireBrick.Core.Localization;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;

namespace FireBrick.App.Localization;

/// <summary>
/// Attached-property localization helper for WinUI 3 XAML.
/// Usage: loc:Localize.Key="Settings.Theme.Title" or loc:Localize.Placeholder="Hosts.SearchPlaceholder"
/// Automatically updates controls live whenever LocalizationService.Instance.LanguageChanged fires.
/// </summary>
public static class Localize
{
    private static readonly object TrackLock = new();
    private static readonly List<WeakReference<DependencyObject>> Tracked = new();
    private static bool _subscribed;

    public static readonly DependencyProperty KeyProperty =
        DependencyProperty.RegisterAttached(
            "Key",
            typeof(string),
            typeof(Localize),
            new PropertyMetadata(null, OnKeyChanged));

    public static readonly DependencyProperty PlaceholderProperty =
        DependencyProperty.RegisterAttached(
            "Placeholder",
            typeof(string),
            typeof(Localize),
            new PropertyMetadata(null, OnPlaceholderChanged));

    public static string? GetKey(DependencyObject obj) => (string?)obj.GetValue(KeyProperty);
    public static void SetKey(DependencyObject obj, string? value) => obj.SetValue(KeyProperty, value);

    public static string? GetPlaceholder(DependencyObject obj) => (string?)obj.GetValue(PlaceholderProperty);
    public static void SetPlaceholder(DependencyObject obj, string? value) => obj.SetValue(PlaceholderProperty, value);

    private static void EnsureSubscribed()
    {
        if (_subscribed) return;
        _subscribed = true;
        LocalizationService.Instance.LanguageChanged += (_, _) => RefreshAll();
    }

    private static void Track(DependencyObject obj)
    {
        EnsureSubscribed();
        lock (TrackLock)
        {
            for (int i = Tracked.Count - 1; i >= 0; i--)
            {
                if (!Tracked[i].TryGetTarget(out var existing))
                {
                    Tracked.RemoveAt(i);
                }
                else if (ReferenceEquals(existing, obj))
                {
                    return;
                }
            }
            Tracked.Add(new WeakReference<DependencyObject>(obj));
        }
    }

    private static void OnKeyChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        Track(d);
        ApplyKey(d, e.NewValue as string);
    }

    private static void OnPlaceholderChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        Track(d);
        ApplyPlaceholder(d, e.NewValue as string);
    }

    public static void RefreshAll()
    {
        List<DependencyObject> live;
        lock (TrackLock)
        {
            live = new List<DependencyObject>(Tracked.Count);
            for (int i = Tracked.Count - 1; i >= 0; i--)
            {
                if (Tracked[i].TryGetTarget(out var target))
                    live.Add(target);
                else
                    Tracked.RemoveAt(i);
            }
        }

        foreach (var obj in live)
        {
            if (obj is FrameworkElement fe && fe.DispatcherQueue != null)
            {
                fe.DispatcherQueue.TryEnqueue(() => ApplyToElement(obj));
            }
            else
            {
                try { ApplyToElement(obj); } catch { }
            }
        }
    }

    private static void ApplyToElement(DependencyObject d)
    {
        var key = GetKey(d);
        if (!string.IsNullOrEmpty(key))
            ApplyKey(d, key);

        var ph = GetPlaceholder(d);
        if (!string.IsNullOrEmpty(ph))
            ApplyPlaceholder(d, ph);
    }

    private static void ApplyKey(DependencyObject d, string? key)
    {
        if (string.IsNullOrWhiteSpace(key)) return;
        var text = LocalizationService.Instance.T(key);

        switch (d)
        {
            case TextBlock tb:
                tb.Text = text;
                break;
            case NavigationViewItem nvi:
                nvi.Content = text;
                break;
            case ContentControl cc:
                cc.Content = text;
                break;
        }
    }

    private static void ApplyPlaceholder(DependencyObject d, string? key)
    {
        if (string.IsNullOrWhiteSpace(key)) return;
        var text = LocalizationService.Instance.T(key);

        switch (d)
        {
            case AutoSuggestBox asb:
                asb.PlaceholderText = text;
                break;
            case TextBox tb:
                tb.PlaceholderText = text;
                break;
        }
    }
}
