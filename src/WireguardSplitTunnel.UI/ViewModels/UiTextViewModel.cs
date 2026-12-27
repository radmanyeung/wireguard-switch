using System.ComponentModel;
using WireguardSplitTunnel.Core.Localization;

namespace WireguardSplitTunnel.UI.ViewModels;

public sealed class UiTextViewModel : INotifyPropertyChanged
{
    private readonly LocalizationService localization;
    private readonly bool isMacOs;

    public UiTextViewModel(LocalizationService localization, bool isMacOs)
    {
        this.localization = localization ?? throw new ArgumentNullException(nameof(localization));
        this.isMacOs = isMacOs;
        this.localization.LanguageChanged += (_, _) => RaiseAllChanged();
    }

    public event PropertyChangedEventHandler? PropertyChanged;

    public string NavDashboard => localization["nav.dashboard"];
    public string NavRules => localization["nav.rules"];
    public string NavMonitor => localization["nav.monitor"];
    public string NavSettings => localization["nav.settings"];

    public string DashboardProfileLabel => localization["dashboard.profile_label"];
    public string TrafficTitle => localization["dashboard.traffic_title"];
    public string VpnRate => localization["dashboard.vpn_rate"];
    public string DirectRate => localization["dashboard.direct_rate"];
    public string SparkNote => localization["dashboard.spark_note"];
    public string SinglePromptBadge => isMacOs
        ? localization["dashboard.single_prompt_mac"]
        : localization["dashboard.single_prompt_win"];

    public string AiTitle => localization["ai.title"];
    public string AiSubtitle => isMacOs
        ? localization["ai.subtitle_mac"]
        : localization["ai.subtitle_win"];
    public string AiCustomPlaceholder => localization["ai.custom_placeholder"];
    public string ShowDomains => localization["action.show_domains"];
    public string HideDomains => localization["action.hide_domains"];

    public string ApplyChanges => localization["action.apply_changes"];
    public string Discard => localization["action.discard"];
    public string Add => localization["action.add"];
    public string Remove => localization["action.remove"];
    public string Refresh => localization["action.refresh"];
    public string Browse => localization["action.browse"];
    public string TestConfig => localization["action.test_config"];
    public string CleanupTunnel => localization["action.cleanup_tunnel"];
    public string OpenDashboard => localization["action.open_dashboard"];
    public string QuitRestore => localization["action.quit_restore"];
    public string RepairNow => localization["action.repair_now"];
    public string CheckUpdate => localization["action.check_update"];
    public string EnableFullTunnel => localization["action.enable_full_tunnel"];

    public string HealthTitle => localization["health.title"];
    public string RefCountTitle => localization["rules.refcount_title"];
    public string RefCountSub => localization["rules.refcount_sub"];
    public string CustomTitle => localization["rules.custom_title"];
    public string CustomEmpty => localization["rules.custom_empty"];
    public string SoftwareTitle => localization["rules.software_title"];
    public string SoftwareMacBadge => localization["rules.software_mac_badge"];
    public string SoftwareMacDesc => localization["rules.software_mac_desc"];
    public string SoftwareWinBadge => localization["rules.software_win_badge"];
    public string SoftwareWinDesc => localization["rules.software_win_desc"];

    public string MonitorTitle => localization["monitor.title"];
    public string MonitorBanner => localization["monitor.banner"];
    public string FilterAll => localization["monitor.filter_all"];
    public string FilterVpn => localization["monitor.filter_vpn"];
    public string FilterOther => localization["monitor.filter_other"];
    public string ColProcess => localization["monitor.col_process"];
    public string ColDomain => localization["monitor.col_domain"];
    public string ColRoute => localization["monitor.col_route"];
    public string ColSource => localization["monitor.col_source"];
    public string ColConns => localization["monitor.col_conns"];
    public string MonitorEmpty => localization["monitor.empty"];

    public string SettingsGeneral => localization["settings.general"];
    public string SettingsLanguage => localization["settings.language"];
    public string SettingsTheme => localization["settings.theme"];
    public string SettingsThemeDesc => localization["settings.theme_desc"];
    public string SettingsCloseTray => isMacOs
        ? localization["settings.close_tray_mac"]
        : localization["settings.close_tray_win"];
    public string SettingsCloseTrayDesc => localization["settings.close_tray_desc"];
    public string SettingsRestoreExit => localization["settings.restore_exit"];
    public string SettingsRestoreExitDesc => localization["settings.restore_exit_desc"];
    public string SettingsEnvTitle => localization["settings.env_title"];
    public string SettingsConfigDir => localization["settings.config_dir"];
    public string SettingsExtraFolders => localization["settings.extra_folders"];
    public string SettingsUpdaterTitle => localization["settings.updater_title"];
    public string SettingsAutoUpdate => localization["settings.auto_update"];
    public string SettingsUpdaterDesc => isMacOs
        ? localization["settings.updater_mac_desc"]
        : localization["settings.updater_win_desc"];

    public string AdvancedTitle => localization["advanced.title"];
    public string AdvancedBadge => localization["advanced.badge"];
    public string RepairTitle => localization["advanced.repair_title"];
    public string RepairDesc => localization["advanced.repair_desc"];
    public string FullTunnelTitle => localization["advanced.full_tunnel_title"];
    public string FullTunnelDesc => localization["advanced.full_tunnel_desc"];
    public string FullTunnelWarn => localization["advanced.full_tunnel_warn"];
    public string UnlockFullTunnel => localization["advanced.unlock_full_tunnel"];

    public string TrayAiToggles => localization["tray.ai_toggles"];

    public string InstallUpdate => localization["action.install_update"];
    public string HealRoutesAction => isMacOs
        ? localization["action.heal_routes_mac"]
        : localization["action.heal_routes_win"];
    public string SettingsHealTitle => localization["settings.heal_title"];
    public string SettingsHealMode => localization["settings.heal_mode"];
    public string SettingsHealModeDesc => localization["settings.heal_mode_desc_mac"];
    public string SettingsRefreshInterval => localization["settings.refresh_interval"];

    public string ConnectFastest => localization["action.connect_fastest"];
    public string SettingsProfilesTitle => localization["settings.profiles_title"];
    public string SettingsProfilesDesc => localization["settings.profiles_desc"];
    public string ProfileColFav => localization["settings.profile_col_fav"];
    public string ProfileColName => localization["settings.profile_col_name"];
    public string ProfileColRegion => localization["settings.profile_col_region"];
    public string ProfileColLatency => localization["settings.profile_col_latency"];

    public string Get(string key) => localization[key];

    public string Format(string key, params object[] args) => localization.Format(key, args);

    public string CurrentLanguage => localization.CurrentLanguage;

    public void RaiseAllChanged() =>
        PropertyChanged?.Invoke(this, new PropertyChangedEventArgs(string.Empty));
}
