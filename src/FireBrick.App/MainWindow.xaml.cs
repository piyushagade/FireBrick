using System.Reflection;
using System.Runtime.InteropServices;
using FireBrick.App.Pages;
using FireBrick.App.Services;
using FireBrick.App.Windows;
using FireBrick.Core.Localization;
using FireBrick.Core.Models;
using Microsoft.UI;
using Microsoft.UI.Windowing;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Media;
using Microsoft.UI.Xaml.Media.Imaging;
using Windows.Graphics;
using WinRT.Interop;

namespace FireBrick.App;

public sealed partial class MainWindow : Window
{
    private readonly TrayIconService _trayIcon;
    private readonly IntPtr _hwnd;
    private ConnectionAlertWindow? _alertWindow;
    private TrayFlyoutWindow? _trayFlyout;
    private bool _isExiting;
    private bool _shownMinimizeHint;
    private bool _isRestoringBounds;
    private bool _isMaximized;
    private bool _firstRunDialogShown;
    private PointInt32? _lastRestoredPos;
    private SizeInt32? _lastRestoredSize;
    private CancellationTokenSource? _saveBoundsCts;
    private FirewallProfileMode _lastProfile = FirewallProfileMode.LowFiltering;
    private NotificationMode _lastNotif = NotificationMode.DisplayNotifications;

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool SetForegroundWindow(IntPtr hWnd);

    private const int SW_RESTORE = 9;

    public MainWindow()
    {
        InitializeComponent();

        _hwnd = WindowNative.GetWindowHandle(this);

        ExtendsContentIntoTitleBar = true;
        SetTitleBar(AppTitleBar);

        RestoreWindowBounds();
        var iconPath = Path.Combine(AppContext.BaseDirectory, "Assets", "FireBrick.ico");
        if (File.Exists(iconPath)) AppWindow.SetIcon(iconPath);
        var logoPath = Path.Combine(AppContext.BaseDirectory, "Assets", "FireBrick.png");
        if (File.Exists(logoPath)) TitleLogoImage.Source = new BitmapImage(new Uri(logoPath));
        AppWindow.Changed += OnAppWindowChanged;
        AppWindow.Closing += OnAppWindowClosing;

        ApplyThemeFromSettings();
        var ver = Assembly.GetExecutingAssembly().GetCustomAttribute<AssemblyInformationalVersionAttribute>()?.InformationalVersion ?? "1.0.0";
        VersionBadgeText.Text = $"v{ver}";
        NavView.IsPaneOpen = FirewallBackendService.Instance.GetSettings().IsSidebarOpen;

        // Initialize System Tray Icon & Custom WinUI 3 Flyout Menu
        _trayIcon = new TrayIconService(_hwnd);
        _trayIcon.OpenRequested += () => DispatcherQueue.TryEnqueue(RestoreFromTray);
        _trayIcon.ContextMenuRequested += (x, y) => DispatcherQueue.TryEnqueue(() => ShowTrayFlyout(x, y));

        var svc = FirewallBackendService.Instance;
        svc.BlockedConnectionPromptRequested += OnBlockedConnectionPromptRequested;
        svc.ProfileModeChanged += OnProfileModeChanged;
        svc.NotificationModeChanged += OnNotificationModeChanged;

        NavView.SelectedItem = NavView.MenuItems[0];
        LocalizationService.Instance.LanguageChanged += OnLanguageChanged;
        RootGrid.Loaded += OnRootGridLoaded;

        _ = SyncTrayStateAsync();
    }

    private void OnLanguageChanged(object? sender, string langCode)
    {
        DispatcherQueue.TryEnqueue(UpdateLocalizedChrome);
    }

    private void UpdateLocalizedChrome()
    {
        if (NavView.SettingsItem is NavigationViewItem settingsItem)
        {
            settingsItem.Content = LocalizationService.Instance.T("Nav.Settings");
        }
        Title = $"FireBrick — {LocalizationService.Instance.T("App.Subtitle")}";
    }

    private async void OnRootGridLoaded(object sender, RoutedEventArgs e)
    {
        UpdateLocalizedChrome();
        await MaybeShowFirstRunLanguageDialogAsync();
    }

    private async Task MaybeShowFirstRunLanguageDialogAsync()
    {
        if (_firstRunDialogShown) return;
        var cfg = FirewallBackendService.Instance.GetSettings();
        if (cfg.HasSelectedLanguage) return;
        if (!AppWindow.IsVisible || RootGrid.XamlRoot == null) return;

        _firstRunDialogShown = true;

        var selectedCode = LocalizationService.NormalizeCode(cfg.Language);
        var loc = LocalizationService.Instance;

        var titleText = new TextBlock
        {
            Text = loc.Preview(selectedCode, "FirstRun.Title"),
            FontSize = 18,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            VerticalAlignment = VerticalAlignment.Center
        };

        var headerRow = new StackPanel { Orientation = Orientation.Horizontal, Spacing = 10 };
        headerRow.Children.Add(new FontIcon { Glyph = "\uE774", FontSize = 20, VerticalAlignment = VerticalAlignment.Center });
        headerRow.Children.Add(titleText);

        var subtitleText = new TextBlock
        {
            Text = loc.Preview(selectedCode, "FirstRun.Subtitle"),
            FontSize = 13,
            Opacity = 0.75,
            TextWrapping = TextWrapping.Wrap
        };

        var labelText = new TextBlock
        {
            Text = loc.Preview(selectedCode, "FirstRun.LanguageLabel"),
            FontSize = 12,
            FontWeight = Microsoft.UI.Text.FontWeights.SemiBold,
            Margin = new Thickness(0, 4, 0, 0)
        };

        var langCombo = new ComboBox
        {
            HorizontalAlignment = HorizontalAlignment.Stretch
        };
        int defaultIdx = 0;
        for (int i = 0; i < LocalizationService.SupportedLanguages.Count; i++)
        {
            var lang = LocalizationService.SupportedLanguages[i];
            langCombo.Items.Add(new ComboBoxItem { Content = lang.DisplayName, Tag = lang.Code });
            if (string.Equals(lang.Code, selectedCode, StringComparison.OrdinalIgnoreCase))
                defaultIdx = i;
        }
        langCombo.SelectedIndex = defaultIdx;

        var body = new StackPanel { Spacing = 10, MinWidth = 360 };
        body.Children.Add(subtitleText);
        body.Children.Add(labelText);
        body.Children.Add(langCombo);

        var dialog = new ContentDialog
        {
            Title = headerRow,
            Content = body,
            PrimaryButtonText = loc.Preview(selectedCode, "FirstRun.Continue"),
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = RootGrid.XamlRoot
        };

        langCombo.SelectionChanged += (_, _) =>
        {
            if (langCombo.SelectedItem is ComboBoxItem item && item.Tag is string code)
            {
                selectedCode = LocalizationService.NormalizeCode(code);
                titleText.Text = loc.Preview(selectedCode, "FirstRun.Title");
                subtitleText.Text = loc.Preview(selectedCode, "FirstRun.Subtitle");
                labelText.Text = loc.Preview(selectedCode, "FirstRun.LanguageLabel");
                dialog.PrimaryButtonText = loc.Preview(selectedCode, "FirstRun.Continue");
            }
        };

        await dialog.ShowAsync();

        var latest = FirewallBackendService.Instance.GetSettings();
        latest.Language = selectedCode;
        latest.HasSelectedLanguage = true;
        FirewallBackendService.Instance.SaveSettings(latest);
        LocalizationService.Instance.SetLanguage(selectedCode);
    }

    public void RestoreFromTray()
    {
        AppWindow.Show();
        if (_isMaximized && AppWindow.Presenter is OverlappedPresenter presenter)
        {
            presenter.Maximize();
        }
        else
        {
            ShowWindow(_hwnd, SW_RESTORE);
        }
        SetForegroundWindow(_hwnd);
        _ = MaybeShowFirstRunLanguageDialogAsync();
    }

    public void HideToTray(string? notificationTitle = null, string? notificationMessage = null)
    {
        SaveWindowBounds();
        AppWindow.Hide();
        if (!string.IsNullOrWhiteSpace(notificationTitle) && !string.IsNullOrWhiteSpace(notificationMessage))
        {
            _trayIcon.ShowBalloonTip(notificationTitle, notificationMessage);
        }
    }

    private void RestoreWindowBounds()
    {
        _isRestoringBounds = true;
        try
        {
            var cfg = FirewallBackendService.Instance.GetSettings();
            int width = cfg.WindowWidth is >= 640 and <= 7680 ? cfg.WindowWidth.Value : 1240;
            int height = cfg.WindowHeight is >= 480 and <= 4320 ? cfg.WindowHeight.Value : 820;

            if (cfg.WindowX.HasValue && cfg.WindowY.HasValue)
            {
                var desired = new RectInt32(cfg.WindowX.Value, cfg.WindowY.Value, width, height);
                var display = DisplayArea.GetFromRect(desired, DisplayAreaFallback.Nearest);
                var work = display.WorkArea;

                // Ensure the window fits and is reachable on a connected monitor
                width = Math.Min(width, work.Width);
                height = Math.Min(height, work.Height);
                int x = Math.Clamp(desired.X, work.X, Math.Max(work.X, work.X + work.Width - width));
                int y = Math.Clamp(desired.Y, work.Y, Math.Max(work.Y, work.Y + work.Height - height));

                AppWindow.MoveAndResize(new RectInt32(x, y, width, height));
                _lastRestoredPos = new PointInt32(x, y);
                _lastRestoredSize = new SizeInt32(width, height);
            }
            else
            {
                AppWindow.Resize(new SizeInt32(width, height));
                _lastRestoredPos = AppWindow.Position;
                _lastRestoredSize = new SizeInt32(width, height);
            }

            _isMaximized = cfg.WindowMaximized;
            if (_isMaximized && !cfg.StartMinimizedToTray && AppWindow.Presenter is OverlappedPresenter presenter)
            {
                presenter.Maximize();
            }
        }
        catch
        {
            AppWindow.Resize(new SizeInt32(1240, 820));
        }
        finally
        {
            _isRestoringBounds = false;
        }
    }

    private void OnAppWindowChanged(AppWindow sender, AppWindowChangedEventArgs args)
    {
        if (_isRestoringBounds || _isExiting || !sender.IsVisible)
            return;

        if (!args.DidPositionChange && !args.DidSizeChange && !args.DidPresenterChange)
            return;

        if (sender.Presenter is not OverlappedPresenter presenter)
            return;

        if (presenter.State == OverlappedPresenterState.Minimized)
            return;

        if (presenter.State == OverlappedPresenterState.Maximized)
        {
            _isMaximized = true;
            ScheduleSaveWindowBounds();
        }
        else if (presenter.State == OverlappedPresenterState.Restored)
        {
            _isMaximized = false;
            var size = sender.Size;
            if (size.Width >= 400 && size.Height >= 300)
            {
                _lastRestoredPos = sender.Position;
                _lastRestoredSize = size;
                ScheduleSaveWindowBounds();
            }
        }
    }

    private async void ScheduleSaveWindowBounds()
    {
        _saveBoundsCts?.Cancel();
        _saveBoundsCts?.Dispose();
        var cts = new CancellationTokenSource();
        _saveBoundsCts = cts;

        try
        {
            await Task.Delay(500, cts.Token);
            if (!cts.IsCancellationRequested)
            {
                SaveWindowBounds();
            }
        }
        catch (TaskCanceledException)
        {
            // Superseded by a newer move/resize event
        }
    }

    private void SaveWindowBounds()
    {
        try
        {
            _saveBoundsCts?.Cancel();
            var cfg = FirewallBackendService.Instance.GetSettings();
            bool changed = false;

            if (_lastRestoredPos.HasValue)
            {
                if (cfg.WindowX != _lastRestoredPos.Value.X) { cfg.WindowX = _lastRestoredPos.Value.X; changed = true; }
                if (cfg.WindowY != _lastRestoredPos.Value.Y) { cfg.WindowY = _lastRestoredPos.Value.Y; changed = true; }
            }

            if (_lastRestoredSize.HasValue && _lastRestoredSize.Value.Width >= 400 && _lastRestoredSize.Value.Height >= 300)
            {
                if (cfg.WindowWidth != _lastRestoredSize.Value.Width) { cfg.WindowWidth = _lastRestoredSize.Value.Width; changed = true; }
                if (cfg.WindowHeight != _lastRestoredSize.Value.Height) { cfg.WindowHeight = _lastRestoredSize.Value.Height; changed = true; }
            }

            if (cfg.WindowMaximized != _isMaximized)
            {
                cfg.WindowMaximized = _isMaximized;
                changed = true;
            }

            if (changed)
            {
                FirewallBackendService.Instance.SaveSettings(cfg);
            }
        }
        catch { }
    }

    private void ShowTrayFlyout(int x, int y)
    {
        if (_trayFlyout == null)
        {
            _trayFlyout = new TrayFlyoutWindow();
            _trayFlyout.OpenRequested += RestoreFromTray;
            _trayFlyout.NavigateRequested += tag =>
            {
                RestoreFromTray();
                NavigateToTag(tag);
            };
            _trayFlyout.ProfileSwitchRequested += mode => _ = SwitchProfileFromTrayAsync(mode);
            _trayFlyout.NotificationSwitchRequested += mode => _ = SwitchNotificationFromTrayAsync(mode);
            _trayFlyout.ExitRequested += ExitApplication;
        }

        _trayFlyout.ShowAt(x, y, _lastProfile, _lastNotif);
    }

    public void ExitApplication()
    {
        SaveWindowBounds();
        _isExiting = true;
        _trayFlyout?.ForceClose();
        _alertWindow?.ForceClose();
        _trayIcon.Dispose();
        FirewallBackendService.Instance.Dispose();
        (Application.Current as App)?.ReleaseSingleInstanceLock();
        Close();
        Application.Current.Exit();
    }

    private void OnAppWindowClosing(AppWindow sender, AppWindowClosingEventArgs args)
    {
        SaveWindowBounds();
        if (!_isExiting && FirewallBackendService.Instance.GetSettings().CloseToTray)
        {
            args.Cancel = true;
            if (!_shownMinimizeHint)
            {
                _shownMinimizeHint = true;
                HideToTray("FireBrick is still running", "Minimized to the system tray. Right-click the shield icon to switch profiles or exit.");
            }
            else
            {
                HideToTray();
            }
            return;
        }

        _trayFlyout?.ForceClose();
        _alertWindow?.ForceClose();
        _trayIcon.Dispose();
    }

    private async Task SyncTrayStateAsync()
    {
        try
        {
            var status = await FirewallBackendService.Instance.GetStatusAsync();
            _lastProfile = status.ProfileMode;
            _lastNotif = status.NotificationMode;
            DispatcherQueue.TryEnqueue(() => _trayIcon.UpdateState(_lastProfile, _lastNotif));
        }
        catch { }
    }

    private void OnProfileModeChanged(object? sender, FirewallProfileMode mode)
    {
        _lastProfile = mode;
        DispatcherQueue.TryEnqueue(() => _trayIcon.UpdateState(_lastProfile, _lastNotif));
    }

    private void OnNotificationModeChanged(object? sender, NotificationMode mode)
    {
        _lastNotif = mode;
        DispatcherQueue.TryEnqueue(() => _trayIcon.UpdateState(_lastProfile, _lastNotif));
    }

    private async Task SwitchProfileFromTrayAsync(FirewallProfileMode mode)
    {
        try
        {
            await FirewallBackendService.Instance.SetProfileModeAsync(mode);
        }
        catch
        {
            // If running standard user without service, bring window forward so user sees elevation option
            RestoreFromTray();
        }
    }

    private async Task SwitchNotificationFromTrayAsync(NotificationMode mode)
    {
        try
        {
            await FirewallBackendService.Instance.SetNotificationModeAsync(mode);
        }
        catch { }
    }

    public void ApplyThemeFromSettings()
    {
        var theme = FirewallBackendService.Instance.GetSettings().Theme;
        RootGrid.RequestedTheme = theme switch
        {
            "Dark" => ElementTheme.Dark,
            "Light" => ElementTheme.Light,
            _ => ElementTheme.Default
        };
    }

    public void NavigateToTag(string tag)
    {
        foreach (var item in NavView.MenuItems.OfType<NavigationViewItem>())
        {
            if ((string?)item.Tag == tag)
            {
                NavView.SelectedItem = item;
                return;
            }
        }
    }

    private void NavView_PaneStateChanged(NavigationView sender, object args)
    {
        var cfg = FirewallBackendService.Instance.GetSettings();
        if (cfg.IsSidebarOpen != sender.IsPaneOpen)
        {
            cfg.IsSidebarOpen = sender.IsPaneOpen;
            FirewallBackendService.Instance.SaveSettings(cfg);
        }
    }

    private void NavView_SelectionChanged(NavigationView sender, NavigationViewSelectionChangedEventArgs args)
    {
        if (args.IsSettingsSelected)
        {
            ContentFrame.Navigate(typeof(SettingsPage));
            return;
        }

        var tag = (args.SelectedItem as NavigationViewItem)?.Tag?.ToString();
        switch (tag)
        {
            case "dashboard":
                ContentFrame.Navigate(typeof(DashboardPage));
                break;
            case "apps":
                ContentFrame.Navigate(typeof(AppsPage));
                break;
            case "rules":
                ContentFrame.Navigate(typeof(RulesPage));
                break;
            case "connections":
                ContentFrame.Navigate(typeof(ConnectionsLogPage));
                break;
            case "presets":
                ContentFrame.Navigate(typeof(PresetsPage));
                break;
            case "protection":
                ContentFrame.Navigate(typeof(ProtectionPage));
                break;
            case "hosts":
                ContentFrame.Navigate(typeof(HostsPage));
                break;
            case "bandwidth":
                ContentFrame.Navigate(typeof(BandwidthPage));
                break;
            case "adblocker":
                ContentFrame.Navigate(typeof(AdblockerPage));
                break;
            case "addons":
                ContentFrame.Navigate(typeof(AddonsPage));
                break;
            case "donate":
                ContentFrame.Navigate(typeof(DonatePage));
                break;
        }
    }

    private void OnBlockedConnectionPromptRequested(object? sender, ConnectionEventDto evt)
    {
        DispatcherQueue.TryEnqueue(() =>
        {
            try
            {
                _alertWindow ??= new ConnectionAlertWindow();
                _alertWindow.EnqueueAlert(evt);
            }
            catch { }
        });
    }
}
