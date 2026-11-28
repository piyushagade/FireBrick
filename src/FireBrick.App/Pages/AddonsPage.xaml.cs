using FireBrick.App.Services;
using FireBrick.Core.Models;
using Microsoft.UI.Xaml;
using Microsoft.UI.Xaml.Controls;
using Microsoft.UI.Xaml.Navigation;

namespace FireBrick.App.Pages;

public sealed partial class AddonsPage : Page
{
    private readonly FirewallBackendService _backend = FirewallBackendService.Instance;
    private bool _isBinding;
    private AddonsConfigDto _config = new();

    public AddonsPage()
    {
        InitializeComponent();
    }

    protected override async void OnNavigatedTo(NavigationEventArgs e)
    {
        base.OnNavigatedTo(e);
        await LoadAllAsync();
    }

    private async Task LoadAllAsync()
    {
        _isBinding = true;
        try
        {
            _config = await _backend.GetAddonsConfigAsync();
            var vpnStatus = await _backend.GetVpnKillSwitchStatusAsync();
            var geoStatus = await _backend.GetGeoIpStatusAsync();

            BindVpnStatus(vpnStatus);
            BindSchedules(_config.ScheduledRules);
            BindGeoIpStatus(geoStatus);
            BindLanDevices(_config.KnownLanDevices);

            VirusTotalKeyBox.Password = _config.ThreatIntel.VirusTotalApiKey;
            AbuseIpDbKeyBox.Password = _config.ThreatIntel.AbuseIpDbApiKey;
        }
        finally
        {
            _isBinding = false;
        }
    }

    private void BindVpnStatus(VpnKillSwitchStatusDto status)
    {
        bool prev = _isBinding;
        _isBinding = true;
        try
        {
            VpnKillSwitchToggle.IsOn = _config.VpnKillSwitch.Enabled;
            VpnAdapterBox.Text = _config.VpnKillSwitch.TargetAdapterName;
            VpnAutoRestoreCheck.IsChecked = _config.VpnKillSwitch.AutoRestoreOnReconnect;
            VpnStatusText.Text = status.StatusMessage;
            VpnDetectedText.Text = status.DetectedVpnAdapters.Count > 0
                ? $"Detected adapters: {string.Join(", ", status.DetectedVpnAdapters)}"
                : "No VPN adapters currently detected.";

            VpnBadgeBorder.Visibility = status.VpnConnected || status.KillSwitchTriggered
                ? Visibility.Visible
                : Visibility.Collapsed;
            VpnBadgeText.Text = status.KillSwitchTriggered
                ? "LOCKED DOWN"
                : (status.VpnConnected ? $"VPN Up ({status.ActiveAdapterName})" : "Disconnected");

            SummaryVpnText.Text = status.KillSwitchTriggered
                ? "Triggered"
                : (_config.VpnKillSwitch.Enabled ? "Armed" : (status.VpnConnected ? "VPN Connected" : "Off"));
        }
        finally
        {
            _isBinding = prev;
        }
    }

    private void BindSchedules(List<ScheduledRuleDto> rules)
    {
        ScheduledRulesList.ItemsSource = rules;
        SchedulesEmptyText.Visibility = rules.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        int activeCount = rules.Count(r => r.IsCurrentlyActive);
        SummarySchedulesText.Text = activeCount > 0
            ? $"{activeCount} active / {rules.Count}"
            : $"{rules.Count} rule(s)";
    }

    private void BindGeoIpStatus(OfflineGeoIpStatusDto status)
    {
        GeoIpStatusText.Text = status.StatusMessage;
        GeoBlockCountriesBox.Text = string.Join(", ", status.BlockedCountries);
        SummaryGeoIpText.Text = status.IsInstalled
            ? $"{status.RangeCount:N0} ranges"
            : "Not installed";
    }

    private void BindLanDevices(List<LanDeviceDto> devices)
    {
        LanDevicesList.ItemsSource = devices;
        LanEmptyText.Visibility = devices.Count == 0 ? Visibility.Visible : Visibility.Collapsed;
        int alerts = devices.Count(d => d.IsNewAlert);
        SummaryLanText.Text = alerts > 0
            ? $"{alerts} new alert(s)"
            : $"{devices.Count} known";
    }

    private async Task SaveVpnAsync()
    {
        if (_isBinding) return;
        _config.VpnKillSwitch = new VpnKillSwitchConfigDto
        {
            Enabled = VpnKillSwitchToggle.IsOn,
            TargetAdapterName = VpnAdapterBox.Text.Trim(),
            AutoRestoreOnReconnect = VpnAutoRestoreCheck.IsChecked == true
        };
        var status = await _backend.SaveVpnKillSwitchAsync(_config.VpnKillSwitch);
        BindVpnStatus(status);
    }

    private async void VpnSetting_Changed(object sender, RoutedEventArgs e) => await SaveVpnAsync();
    private async void VpnAdapter_LostFocus(object sender, RoutedEventArgs e) => await SaveVpnAsync();

    private async void AddSchedule_Click(object sender, RoutedEventArgs e)
    {
        var nameBox = new TextBox { Header = "Rule Name", PlaceholderText = "e.g. Work Focus Mode" };
        var appBox = new TextBox { Header = "Application Path (blank = all traffic)", PlaceholderText = @"C:\Path\To\App.exe" };
        var actionCombo = new ComboBox { Header = "Action", SelectedIndex = 1 };
        actionCombo.Items.Add(new ComboBoxItem { Content = "Allow", Tag = RuleAction.Allow });
        actionCombo.Items.Add(new ComboBoxItem { Content = "Block", Tag = RuleAction.Block });
        var startBox = new TextBox { Header = "Start Time (24h HH:mm)", Text = "09:00" };
        var endBox = new TextBox { Header = "End Time (24h HH:mm)", Text = "17:00" };

        var panel = new StackPanel { Spacing = 10 };
        panel.Children.Add(nameBox);
        panel.Children.Add(appBox);
        panel.Children.Add(actionCombo);
        panel.Children.Add(startBox);
        panel.Children.Add(endBox);

        var dlg = new ContentDialog
        {
            Title = "New Scheduled Rule",
            Content = panel,
            PrimaryButtonText = "Save",
            CloseButtonText = "Cancel",
            DefaultButton = ContentDialogButton.Primary,
            XamlRoot = XamlRoot
        };

        if (await dlg.ShowAsync() == ContentDialogResult.Primary)
        {
            var action = (actionCombo.SelectedItem as ComboBoxItem)?.Tag is RuleAction ra ? ra : RuleAction.Block;
            var rule = new ScheduledRuleDto
            {
                Name = string.IsNullOrWhiteSpace(nameBox.Text) ? "Scheduled Rule" : nameBox.Text.Trim(),
                ApplicationPath = appBox.Text.Trim(),
                Action = action,
                StartTime = startBox.Text.Trim(),
                EndTime = endBox.Text.Trim(),
                Enabled = true
            };
            _config.ScheduledRules = await _backend.SaveScheduledRuleAsync(rule);
            BindSchedules(_config.ScheduledRules);
        }
    }

    private async void ScheduleToggle_Toggled(object sender, RoutedEventArgs e)
    {
        if (_isBinding || sender is not ToggleSwitch ts || ts.Tag is not string id) return;
        var rule = _config.ScheduledRules.FirstOrDefault(r => r.Id == id);
        if (rule == null) return;
        rule.Enabled = ts.IsOn;
        _config.ScheduledRules = await _backend.SaveScheduledRuleAsync(rule);
        BindSchedules(_config.ScheduledRules);
    }

    private async void DeleteSchedule_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string id) return;
        _config.ScheduledRules = await _backend.DeleteScheduledRuleAsync(id);
        BindSchedules(_config.ScheduledRules);
    }

    private async void DownloadGeoIp_Click(object sender, RoutedEventArgs e)
    {
        DownloadGeoIpBtn.IsEnabled = false;
        GeoIpProgressRing.IsActive = true;
        GeoIpProgressRing.Visibility = Visibility.Visible;
        try
        {
            var status = await _backend.DownloadGeoIpDbAsync();
            BindGeoIpStatus(status);
        }
        finally
        {
            GeoIpProgressRing.IsActive = false;
            GeoIpProgressRing.Visibility = Visibility.Collapsed;
            DownloadGeoIpBtn.IsEnabled = true;
        }
    }

    private async void ApplyGeoBlock_Click(object sender, RoutedEventArgs e)
    {
        var list = GeoBlockCountriesBox.Text
            .Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries)
            .ToList();
        var status = await _backend.SetGeoBlockedCountriesAsync(list);
        BindGeoIpStatus(status);
    }

    private async void ScanLan_Click(object sender, RoutedEventArgs e)
    {
        _config.KnownLanDevices = await _backend.ScanLanDevicesAsync();
        BindLanDevices(_config.KnownLanDevices);
    }

    private async void TrustLanDevice_Click(object sender, RoutedEventArgs e)
    {
        if (sender is not Button btn || btn.Tag is not string mac) return;
        _config.KnownLanDevices = await _backend.SetLanDeviceTrustedAsync(mac, trusted: true);
        BindLanDevices(_config.KnownLanDevices);
    }

    private async void SaveThreatIntelKeys_Click(object sender, RoutedEventArgs e)
    {
        _config.ThreatIntel = new ThreatIntelConfigDto
        {
            VirusTotalApiKey = VirusTotalKeyBox.Password,
            AbuseIpDbApiKey = AbuseIpDbKeyBox.Password
        };
        await _backend.SaveThreatIntelConfigAsync(_config.ThreatIntel);
        ThreatResultText.Text = "API keys saved.";
        ThreatResultText.Visibility = Visibility.Visible;
    }

    private async void CheckThreatIntel_Click(object sender, RoutedEventArgs e)
    {
        ThreatResultText.Text = "Checking...";
        ThreatResultText.Visibility = Visibility.Visible;
        var res = await _backend.CheckThreatIntelAsync(ThreatTargetBox.Text);
        ThreatResultText.Text = res.Success
            ? $"[{res.Provider}] {res.Summary}"
            : $"[{res.Provider}] Error: {res.Error}";
    }
}
