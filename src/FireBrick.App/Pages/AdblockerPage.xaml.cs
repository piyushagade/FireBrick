using FireBrick.App.Services;
using FireBrick.Core.Models;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace FireBrick.App.Pages;

public sealed partial class AdblockerPage : Page
{
    private readonly FirewallBackendService _backend = FirewallBackendService.Instance;
    private readonly DispatcherTimer _refreshTimer = new() { Interval = TimeSpan.FromSeconds(2) };
    private bool _isBinding;
    private AdblockConfigDto _config = new();
    private List<AdblockQueryEventDto> _allQueries = new();

    public AdblockerPage()
    {
        InitializeComponent();
        _refreshTimer.Tick += async (_, _) => await RefreshLiveStatsAsync();
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await LoadAllAsync();
        _refreshTimer.Start();
    }

    protected override void OnNavigatedFrom(NavigationEventArgs e)
    {
        base.OnNavigatedFrom(e);
        _refreshTimer.Stop();
    }

    private async Task LoadAllAsync()
    {
        try
        {
            var status = await _backend.GetAdblockStatusAsync();
            _config = await _backend.GetAdblockConfigAsync();
            _allQueries = await _backend.GetAdblockQueriesAsync();

            BindStatus(status);
            BindConfig(_config);
            BindQueryLog();
        }
        catch (Exception ex)
        {
            StatusInfoBar.Severity = InfoBarSeverity.Error;
            StatusInfoBar.Message = $"Failed to load Adblocker status: {ex.Message}";
        }
    }

    private async Task RefreshLiveStatsAsync()
    {
        try
        {
            var status = await _backend.GetAdblockStatusAsync();
            _allQueries = await _backend.GetAdblockQueriesAsync();
            BindStatus(status);
            BindQueryLog();
        }
        catch { }
    }

    private void BindStatus(AdblockStatusDto status)
    {
        DomainsCountText.Text = status.BlockedDomainCount.ToString("N0");
        TotalQueriesText.Text = status.TotalQueriesToday.ToString("N0");
        BlockedQueriesText.Text = status.BlockedQueriesToday.ToString("N0");
        ActiveEngineText.Text = status.Mode switch
        {
            AdblockMode.HostsSync => "Hosts Sync",
            AdblockMode.LocalDnsProxy => "DNS Sinkhole",
            AdblockMode.WinDivert => "WinDivert",
            _ => "Disabled"
        };

        StatusInfoBar.Message = status.StatusMessage;
        if (!string.IsNullOrWhiteSpace(status.LastError))
            StatusInfoBar.Severity = InfoBarSeverity.Error;
        else if (status.Mode == AdblockMode.Disabled)
            StatusInfoBar.Severity = InfoBarSeverity.Informational;
        else if (status.IsActive)
            StatusInfoBar.Severity = InfoBarSeverity.Success;
        else
            StatusInfoBar.Severity = InfoBarSeverity.Warning;

        InstallWinDivertBtn.Visibility = (status.Mode == AdblockMode.WinDivert && !status.IsWinDivertInstalled)
            ? Visibility.Visible
            : Visibility.Collapsed;
    }

    private void BindConfig(AdblockConfigDto cfg)
    {
        _isBinding = true;
        try
        {
            ModeDisabledRadio.IsChecked = cfg.Mode == AdblockMode.Disabled;
            ModeHostsRadio.IsChecked = cfg.Mode == AdblockMode.HostsSync;
            ModeDnsProxyRadio.IsChecked = cfg.Mode == AdblockMode.LocalDnsProxy;
            ModeWinDivertRadio.IsChecked = cfg.Mode == AdblockMode.WinDivert;

            DohToggle.IsOn = cfg.UseDohUpstream;
            SniToggle.IsOn = cfg.InterceptSni;

            foreach (ComboBoxItem item in UpstreamDnsCombo.Items)
            {
                if (string.Equals(item.Tag?.ToString(), cfg.UpstreamDns, StringComparison.OrdinalIgnoreCase))
                {
                    UpstreamDnsCombo.SelectedItem = item;
                    break;
                }
            }
            if (UpstreamDnsCombo.SelectedItem == null && UpstreamDnsCombo.Items.Count > 0)
                UpstreamDnsCombo.SelectedIndex = 0;

            SubscriptionsList.ItemsSource = cfg.Subscriptions;
            AllowlistItems.ItemsSource = cfg.AllowlistDomains;
            CustomBlockItems.ItemsSource = cfg.CustomBlockDomains;
            BypassAppItems.ItemsSource = cfg.BypassApps;
        }
        finally
        {
            _isBinding = false;
        }
    }

    private void BindQueryLog()
    {
        bool blockedOnly = BlockedOnlyCheck.IsChecked == true;
        QueryLogList.ItemsSource = blockedOnly
            ? _allQueries.Where(q => q.IsBlocked).ToList()
            : _allQueries;
    }

    private AdblockMode GetSelectedMode()
    {
        if (ModeHostsRadio.IsChecked == true) return AdblockMode.HostsSync;
        if (ModeDnsProxyRadio.IsChecked == true) return AdblockMode.LocalDnsProxy;
        if (ModeWinDivertRadio.IsChecked == true) return AdblockMode.WinDivert;
        return AdblockMode.Disabled;
    }

    private string GetSelectedUpstreamDns() =>
        (UpstreamDnsCombo.SelectedItem as ComboBoxItem)?.Tag?.ToString() ?? "1.1.1.1";

    private async Task ApplyEngineSettingsAsync()
    {
        if (_isBinding) return;
        SyncProgressRing.IsActive = true;
        SyncProgressRing.Visibility = Visibility.Visible;
        try
        {
            var status = await _backend.SetAdblockSettingsAsync(
                GetSelectedMode(),
                GetSelectedUpstreamDns(),
                DohToggle.IsOn,
                SniToggle.IsOn);
            _config = await _backend.GetAdblockConfigAsync();
            BindStatus(status);
            BindConfig(_config);
        }
        finally
        {
            SyncProgressRing.IsActive = false;
            SyncProgressRing.Visibility = Visibility.Collapsed;
        }
    }

    private async void ModeRadio_Checked(object sender, RoutedEventArgs e)
    {
        if (_isBinding) return;
        await ApplyEngineSettingsAsync();
    }

    private async void EngineOption_Changed(object sender, SelectionChangedEventArgs e)
    {
        if (_isBinding) return;
        await ApplyEngineSettingsAsync();
    }

    private async void EngineOption_Toggled(object sender, RoutedEventArgs e)
    {
        if (_isBinding) return;
        await ApplyEngineSettingsAsync();
    }

    private async void SyncLists_Click(object sender, RoutedEventArgs e)
    {
        SyncListsBtn.IsEnabled = false;
        SyncProgressRing.IsActive = true;
        SyncProgressRing.Visibility = Visibility.Visible;
        try
        {
            var status = await _backend.SyncAdblockListsAsync();
            _config = await _backend.GetAdblockConfigAsync();
            BindStatus(status);
            BindConfig(_config);
        }
        finally
        {
            SyncProgressRing.IsActive = false;
            SyncProgressRing.Visibility = Visibility.Collapsed;
            SyncListsBtn.IsEnabled = true;
        }
    }

    private async void InstallWinDivert_Click(object sender, RoutedEventArgs e)
    {
        InstallWinDivertBtn.IsEnabled = false;
        SyncProgressRing.IsActive = true;
        SyncProgressRing.Visibility = Visibility.Visible;
        try
        {
            await _backend.InstallWinDivertAddonAsync();
            await ApplyEngineSettingsAsync();
        }
        finally
        {
            SyncProgressRing.IsActive = false;
            SyncProgressRing.Visibility = Visibility.Collapsed;
            InstallWinDivertBtn.IsEnabled = true;
        }
    }

    private async void SubscriptionToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_isBinding || sender is not ToggleSwitch ts || ts.Tag is not string id) return;
        var sub = _config.Subscriptions.FirstOrDefault(s => s.Id == id);
        if (sub == null) return;
        sub.Enabled = ts.IsOn;
        _config = await _backend.SaveAdblockSubscriptionAsync(sub);
        var status = await _backend.GetAdblockStatusAsync();
        BindStatus(status);
        BindConfig(_config);
    }

    private async void DeleteSubscription_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string id) return;
        _config = await _backend.DeleteAdblockSubscriptionAsync(id);
        var status = await _backend.GetAdblockStatusAsync();
        BindStatus(status);
        BindConfig(_config);
    }

    private async void AddCustomList_Click(object sender, RoutedEventArgs e)
    {
        var nameBox = new TextBox { PlaceholderText = "List name (e.g. My Custom Ads)" };
        var urlBox = new TextBox { PlaceholderText = "https://example.com/hosts.txt" };
        var catBox = new TextBox { PlaceholderText = "Category (e.g. Ads, Privacy)", Text = "Custom" };

        var panel = new StackPanel { Spacing = 10 };
        panel.Children.Add(nameBox);
        panel.Children.Add(urlBox);
        panel.Children.Add(catBox);

        var dlg = new ContentDialog
        {
            Title = "Add Custom Filter List",
            Content = panel,
            PrimaryButtonText = "Add & Sync",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = XamlRoot
        };

        if (await dlg.ShowAsync() == ContentDialogResult.Primary && !string.IsNullOrWhiteSpace(urlBox.Text))
        {
            var sub = new AdblockListSubscriptionDto
            {
                Name = string.IsNullOrWhiteSpace(nameBox.Text) ? "Custom List" : nameBox.Text.Trim(),
                SourceUrl = urlBox.Text.Trim(),
                Category = string.IsNullOrWhiteSpace(catBox.Text) ? "Custom" : catBox.Text.Trim(),
                Description = "User-added filter list subscription.",
                Enabled = true
            };
            _config = await _backend.SaveAdblockSubscriptionAsync(sub);
            var status = await _backend.SyncAdblockListsAsync();
            _config = await _backend.GetAdblockConfigAsync();
            BindStatus(status);
            BindConfig(_config);
        }
    }

    private void QueryFilter_Changed(object sender, RoutedEventArgs e) => BindQueryLog();

    private async void ClearQueryLog_Click(object sender, RoutedEventArgs e)
    {
        await _backend.ClearAdblockQueriesAsync();
        _allQueries.Clear();
        BindQueryLog();
    }

    private async void AllowDomainFromLog_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string domain) return;
        _config = await _backend.UpdateAdblockDomainRuleAsync(domain, isAllowlist: true, add: true);
        var status = await _backend.GetAdblockStatusAsync();
        BindStatus(status);
        BindConfig(_config);
    }

    private async void AddAllowlist_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(AllowlistInput.Text)) return;
        _config = await _backend.UpdateAdblockDomainRuleAsync(AllowlistInput.Text, isAllowlist: true, add: true);
        AllowlistInput.Text = string.Empty;
        BindConfig(_config);
        BindStatus(await _backend.GetAdblockStatusAsync());
    }

    private async void RemoveAllowlist_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string domain) return;
        _config = await _backend.UpdateAdblockDomainRuleAsync(domain, isAllowlist: true, add: false);
        BindConfig(_config);
        BindStatus(await _backend.GetAdblockStatusAsync());
    }

    private async void AddCustomBlock_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(CustomBlockInput.Text)) return;
        _config = await _backend.UpdateAdblockDomainRuleAsync(CustomBlockInput.Text, isAllowlist: false, add: true);
        CustomBlockInput.Text = string.Empty;
        BindConfig(_config);
        BindStatus(await _backend.GetAdblockStatusAsync());
    }

    private async void RemoveCustomBlock_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string domain) return;
        _config = await _backend.UpdateAdblockDomainRuleAsync(domain, isAllowlist: false, add: false);
        BindConfig(_config);
        BindStatus(await _backend.GetAdblockStatusAsync());
    }

    private async void AddBypassApp_Click(object sender, RoutedEventArgs e)
    {
        if (string.IsNullOrWhiteSpace(BypassAppInput.Text)) return;
        _config = await _backend.UpdateAdblockBypassAppAsync(BypassAppInput.Text, add: true);
        BypassAppInput.Text = string.Empty;
        BindConfig(_config);
    }

    private async void RemoveBypassApp_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string app) return;
        _config = await _backend.UpdateAdblockBypassAppAsync(app, add: false);
        BindConfig(_config);
    }
}
