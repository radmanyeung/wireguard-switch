using System.Collections.ObjectModel;
using System.Net.NetworkInformation;
using System.Reflection;
using Avalonia.Controls;
using Avalonia.Media;
using Avalonia.Threading;
using WireguardSplitTunnel.Core.Localization;
using WireguardSplitTunnel.Core.Models;
using WireguardSplitTunnel.Core.Services;
using WireguardSplitTunnel.Core.Updates;
using WireguardSplitTunnel.UI.Abstractions;

namespace WireguardSplitTunnel.UI.ViewModels;

public sealed record ConfigOptionViewModel(
    string Path,
    string DisplayName,
    string ShortPath,
    string RegionTag = "VPN",
    string LatencyBadgeText = "--",
    bool IsFavorite = false)
{
    public override string ToString() => DisplayName;
}

public sealed class ProfileManagerRowViewModel : ViewModelBase
{
    private readonly Action<string, string?, string?, bool> onChanged;
    private string displayName;
    private string regionTag;
    private bool isFavorite;
    private string latencyText;
    private bool suppressCallbacks;

    public ProfileManagerRowViewModel(
        ResolvedTunnelProfile profile,
        string latencyText,
        Action<string, string?, string?, bool> onChanged)
    {
        ConfigPath = profile.ConfigPath;
        FileStem = profile.TunnelName;
        displayName = profile.EffectiveDisplayName;
        regionTag = profile.RegionTag;
        isFavorite = profile.IsFavorite;
        this.latencyText = latencyText;
        this.onChanged = onChanged;
    }

    public string ConfigPath { get; }
    public string FileStem { get; }

    public bool IsFavorite
    {
        get => isFavorite;
        set
        {
            if (SetProperty(ref isFavorite, value) && !suppressCallbacks)
            {
                onChanged(ConfigPath, displayName, regionTag, value);
            }
        }
    }

    public string DisplayName
    {
        get => displayName;
        set
        {
            if (SetProperty(ref displayName, value) && !suppressCallbacks)
            {
                onChanged(ConfigPath, value, regionTag, isFavorite);
            }
        }
    }

    public string RegionTag
    {
        get => regionTag;
        set
        {
            if (SetProperty(ref regionTag, value) && !suppressCallbacks)
            {
                onChanged(ConfigPath, displayName, value, isFavorite);
            }
        }
    }

    public string LatencyText
    {
        get => latencyText;
        private set => SetProperty(ref latencyText, value);
    }

    public void UpdateLatencyText(string text)
    {
        suppressCallbacks = true;
        try
        {
            LatencyText = text;
        }
        finally
        {
            suppressCallbacks = false;
        }
    }
}

public sealed record LanguageOptionViewModel(string Code, string DisplayName)
{
    public override string ToString() => DisplayName;
}

public sealed record HealModeOptionViewModel(MacHealMode Mode, string DisplayName)
{
    public override string ToString() => DisplayName;
}

public sealed record RefreshIntervalOptionViewModel(int Minutes, string DisplayName)
{
    public override string ToString() => DisplayName;
}

public sealed class AiServiceToggleViewModel : ViewModelBase
{
    private readonly Action<string, bool> onToggled;
    private readonly Action<bool> onGoogleAuthToggled;
    private bool isEnabled;
    private bool includeGoogleAccountAuth;
    private bool showDomains;
    private string displayName;
    private string noteText;
    private string badgeText;
    private bool suppressCallbacks;

    public AiServiceToggleViewModel(
        AiServiceDefinition definition,
        Action<string, bool> onToggled,
        Action<bool> onGoogleAuthToggled)
    {
        Definition = definition;
        this.onToggled = onToggled;
        this.onGoogleAuthToggled = onGoogleAuthToggled;
        displayName = definition.DisplayNameZh;
        noteText = string.Empty;
        badgeText = string.Empty;
        HasOptionalGoogleAuth = definition.OptionalSharedDomains.Count > 0;
        DomainChips = new ObservableCollection<string>(definition.Domains);
        DomainCountSummary = $"{definition.Domains.Count} domains";
    }

    public AiServiceDefinition Definition { get; }

    public string Id => Definition.Id;

    public bool HasOptionalGoogleAuth { get; }

    public ObservableCollection<string> DomainChips { get; }

    public string DomainCountSummary { get; private set; }

    public string DisplayName
    {
        get => displayName;
        private set => SetProperty(ref displayName, value);
    }

    public string NoteText
    {
        get => noteText;
        private set
        {
            if (SetProperty(ref noteText, value))
            {
                RaisePropertyChanged(nameof(HasNote));
            }
        }
    }

    public bool HasNote => !string.IsNullOrWhiteSpace(noteText);

    public string BadgeText
    {
        get => badgeText;
        private set => SetProperty(ref badgeText, value);
    }

    public bool IsEnabled
    {
        get => isEnabled;
        set
        {
            if (SetProperty(ref isEnabled, value))
            {
                RaisePropertyChanged(nameof(CanToggleGoogleAuth));
                if (!suppressCallbacks)
                {
                    onToggled(Id, value);
                }
            }
        }
    }

    public bool IncludeGoogleAccountAuth
    {
        get => includeGoogleAccountAuth;
        set
        {
            if (SetProperty(ref includeGoogleAccountAuth, value) && !suppressCallbacks)
            {
                onGoogleAuthToggled(value);
            }
        }
    }

    public bool CanToggleGoogleAuth => HasOptionalGoogleAuth && IsEnabled;

    public bool ShowDomains
    {
        get => showDomains;
        set => SetProperty(ref showDomains, value);
    }

    public void SyncFromState(bool enabled, bool includeGoogleAuth, bool showAllDomains, UiTextViewModel text)
    {
        suppressCallbacks = true;
        try
        {
            IsEnabled = enabled;
            IncludeGoogleAccountAuth = includeGoogleAuth;
            ShowDomains = showAllDomains;
            DisplayName = Definition.GetDisplayName(text.CurrentLanguage);
            NoteText = Definition.NoteLocalizationKey is null ? string.Empty : text.Get(Definition.NoteLocalizationKey);
            BadgeText = enabled ? text.Get("ai.status_on") : text.Get("ai.status_off");
            var count = Definition.Domains.Count + (HasOptionalGoogleAuth && includeGoogleAuth ? 1 : 0);
            DomainCountSummary = $"{count} domains";
            RaisePropertyChanged(nameof(DomainCountSummary));
            RaisePropertyChanged(nameof(CanToggleGoogleAuth));
        }
        finally
        {
            suppressCallbacks = false;
        }
    }
}

public sealed class CustomDomainItemViewModel : ViewModelBase
{
    private readonly Action<string, bool> onToggled;
    private readonly Action<string> onRemove;
    private bool enabled;
    private bool suppressCallbacks;

    public CustomDomainItemViewModel(
        string domain,
        bool enabled,
        Action<string, bool> onToggled,
        Action<string> onRemove)
    {
        Domain = domain;
        this.enabled = enabled;
        this.onToggled = onToggled;
        this.onRemove = onRemove;
        RemoveCommand = new RelayCommand(() => this.onRemove(Domain));
    }

    public string Domain { get; }

    public bool Enabled
    {
        get => enabled;
        set
        {
            if (SetProperty(ref enabled, value) && !suppressCallbacks)
            {
                onToggled(Domain, value);
            }
        }
    }

    public RelayCommand RemoveCommand { get; }

    public void SyncEnabled(bool value)
    {
        suppressCallbacks = true;
        try
        {
            Enabled = value;
        }
        finally
        {
            suppressCallbacks = false;
        }
    }
}

public sealed record SharedDomainRefViewModel(
    string Domain,
    string RefCountBadge,
    string OwnersSummary,
    bool IsSharedMultiple,
    bool IsActive);

public sealed record HealthItemViewModel(
    string Key,
    string Title,
    string Detail,
    HealthCheckStatus Status,
    string Glyph,
    IBrush DotBrush)
{
    public bool IsHealthy => Status == HealthCheckStatus.Healthy;
    public bool IsStandby => Status == HealthCheckStatus.Standby;
    public bool IsWarning => Status == HealthCheckStatus.Warning;
    public bool IsError => Status == HealthCheckStatus.Error;
}

public sealed class SoftwareRuleItemViewModel : ViewModelBase
{
    private readonly Action<string, bool, bool> onUpdated;
    private readonly Action<string> onRemove;
    private bool enabled;
    private bool includeSubprocesses;
    private bool suppressCallbacks;

    public SoftwareRuleItemViewModel(
        PlatformSoftwareRuleRow row,
        Action<string, bool, bool> onUpdated,
        Action<string> onRemove)
    {
        Id = row.Id;
        DisplayName = row.DisplayName;
        SecondaryDetail = row.SecondaryDetail;
        LearnedIpCount = row.LearnedIpCount;
        LearnedSummary = $"{row.LearnedIpCount} IPs";
        enabled = row.Enabled;
        includeSubprocesses = row.IncludeSubprocesses;
        this.onUpdated = onUpdated;
        this.onRemove = onRemove;
        RemoveCommand = new RelayCommand(() => this.onRemove(Id));
    }

    public string Id { get; }
    public string DisplayName { get; }
    public string SecondaryDetail { get; }
    public int LearnedIpCount { get; }
    public string LearnedSummary { get; }
    public RelayCommand RemoveCommand { get; }

    public bool Enabled
    {
        get => enabled;
        set
        {
            if (SetProperty(ref enabled, value) && !suppressCallbacks)
            {
                onUpdated(Id, value, IncludeSubprocesses);
            }
        }
    }

    public bool IncludeSubprocesses
    {
        get => includeSubprocesses;
        set
        {
            if (SetProperty(ref includeSubprocesses, value) && !suppressCallbacks)
            {
                onUpdated(Id, Enabled, value);
            }
        }
    }

    public void SyncFrom(PlatformSoftwareRuleRow row)
    {
        suppressCallbacks = true;
        try
        {
            Enabled = row.Enabled;
            IncludeSubprocesses = row.IncludeSubprocesses;
        }
        finally
        {
            suppressCallbacks = false;
        }
    }
}

public sealed record MonitorRowViewModel(
    string ProcessName,
    string DomainOrAddress,
    string RouteLabel,
    string SourceAddress,
    int Connections,
    NetworkPathKind RouteKind)
{
    public bool IsVpn => RouteKind == NetworkPathKind.Vpn;
}

public sealed class MainShellViewModel : ViewModelBase, IDisposable
{
    private static readonly IBrush HealthyBrush = new SolidColorBrush(Color.FromRgb(16, 185, 129));
    private static readonly IBrush StandbyBrush = new SolidColorBrush(Color.FromRgb(148, 163, 184));
    private static readonly IBrush PrimaryBrush = new SolidColorBrush(Color.FromRgb(59, 130, 246));
    private static readonly IBrush WarningBrush = new SolidColorBrush(Color.FromRgb(245, 158, 11));
    private static readonly IBrush ErrorBrush = new SolidColorBrush(Color.FromRgb(239, 68, 68));

    private readonly IPlatformShellBridge bridge;
    private readonly LocalizationService localization;
    private readonly LightweightTrafficSampler trafficSampler;
    private readonly WakeAndNetworkChangeMonitor wakeMonitor;
    private readonly AiRouteRepairPlanner repairPlanner;
    private readonly bool enableBackgroundTimers;
    private readonly DispatcherTimer? trafficTimer;
    private readonly DispatcherTimer? monitorTimer;

    private AppState appState;
    private SplitRuleSelectionSnapshot appliedSnapshot;
    private SplitTunnelHealthSnapshot healthSnapshot;
    private RouteDriftReport? pendingDriftReport;
    private string? lastDefaultRouteInterface;
    private bool lastTunnelStalled;
    private bool lastLiveExitNodeConflict;
    private int lastHealthMissingCount;
    private int lastHealthPendingNewIpCount;
    private bool driftCheckBusy;
    private bool healInProgress;
    private bool installUpdateBusy;
    private bool isProbingLatency;
    private bool switchingProfile;
    private string? activeConnectedConfigPath;
    private string latencyProbingStatusText = string.Empty;
    private string latencySummaryHeaderText = string.Empty;
    private string latencyTopFastestText = string.Empty;
    private bool hasLatencySummary;
    private bool hasReachableLatencyResults;
    private bool networkChangeHooked;
    private IReadOnlyList<NetworkActivityRow> lastMonitorRows = [];
    private int selectedTabIndex;
    private bool isMainWindowVisible = true;
    private bool isConnecting;
    private bool isVerifying;
    private bool isDisconnecting;
    private bool lastStartBlockedByExitNode;
    private bool lastRouteApplyFailed;
    private bool showAllDomains;
    private bool isAdvancedExpanded;
    private bool isFullTunnelUnlocked;
    private bool suppressPropertyCallbacks;
    private string customDomainInput = string.Empty;
    private string monitorFilter = "all";
    private string monitorLastUpdatedText = "--:--:--";
    private string vpnDownText = "↓ 0.0 MB/s";
    private string vpnUpText = "↑ 0.0 MB/s";
    private string directDownText = "↓ 0.0 MB/s";
    private string directUpText = "↑ 0.0 MB/s";
    private string pingText = "-- ms";
    private string statusLogText = "ready";
    private string alertBannerTitle = string.Empty;
    private string alertBannerBody = string.Empty;
    private bool hasAlertBanner;
    private bool isAlertError;
    private IReadOnlyList<NetworkGraphSample> sparklineSamples = [];
    private ConfigOptionViewModel? selectedConfig;
    private LanguageOptionViewModel? selectedLanguage;
    private HealModeOptionViewModel? selectedHealMode;
    private RefreshIntervalOptionViewModel? selectedRefreshInterval;
    private string? selectedExtraFolder;
    private bool monitorRefreshBusy;
    private bool healthRefreshBusy;
    private int healthPollTick;
    private bool disposed;

    public MainShellViewModel(
        IPlatformShellBridge bridge,
        bool enableBackgroundTimers = true,
        LightweightTrafficSampler? trafficSampler = null,
        WakeAndNetworkChangeMonitor? wakeMonitor = null,
        AiRouteRepairPlanner? repairPlanner = null)
    {
        this.bridge = bridge ?? throw new ArgumentNullException(nameof(bridge));
        this.enableBackgroundTimers = enableBackgroundTimers;
        this.trafficSampler = trafficSampler ?? new LightweightTrafficSampler();

        appState = AiSplitStateService.EnsureInitialized(bridge.LoadInitialState());
        localization = new LocalizationService(appState.UiLanguage);
        Text = new UiTextViewModel(localization, bridge.Platform == UiPlatformKind.MacOS);
        appliedSnapshot = PendingRouteDeltaTracker.CaptureSnapshot(appState);

        this.wakeMonitor = wakeMonitor ?? new WakeAndNetworkChangeMonitor(
            periodicInterval: TimeSpan.FromMinutes(AppState.NormalizeRouteRefreshMinutes(appState.RouteRefreshMinutes)));
        this.repairPlanner = repairPlanner ?? new AiRouteRepairPlanner();

        AppVersionBadgeText = "v" + VersionDisplay.FromAssembly(
            Assembly.GetEntryAssembly() ?? Assembly.GetExecutingAssembly()).TrimStart('v', 'V');

        Languages =
        [
            new LanguageOptionViewModel(LocalizationCatalog.TraditionalChinese, "繁體中文 (Traditional Chinese)"),
            new LanguageOptionViewModel(LocalizationCatalog.English, "English")
        ];
        selectedLanguage = Languages.FirstOrDefault(option =>
            string.Equals(option.Code, localization.CurrentLanguage, StringComparison.Ordinal))
            ?? Languages[0];

        HealModes = BuildHealModeOptions();
        selectedHealMode = HealModes.FirstOrDefault(o => o.Mode == appState.MacHealMode) ?? HealModes[1];
        RefreshIntervals = BuildRefreshIntervalOptions();
        selectedRefreshInterval = RefreshIntervals.FirstOrDefault(o => o.Minutes == appState.RouteRefreshMinutes) ?? RefreshIntervals[1];

        ConfigOptions = [];
        ManagedProfiles = [];
        ExtraFolders = [];
        CustomDomains = [];
        HealthItems = [];
        SharedDomainReferences = [];
        SoftwareRules = [];
        MonitorRows = [];

        AiServices = new ObservableCollection<AiServiceToggleViewModel>(
            AiServiceCatalog.All.Select(definition =>
                new AiServiceToggleViewModel(definition, OnAiServiceToggled, OnGoogleAccountAuthToggled)));

        healthSnapshot = SplitTunnelHealthEvaluator.Evaluate(new SplitTunnelHealthInput());

        SelectDashboardCommand = new RelayCommand(() => SelectedTabIndex = 0);
        SelectRulesCommand = new RelayCommand(() => SelectedTabIndex = 1);
        SelectMonitorCommand = new RelayCommand(() => SelectedTabIndex = 2);
        SelectSettingsCommand = new RelayCommand(() => SelectedTabIndex = 3);

        PrimaryConnectCommand = new AsyncRelayCommand(ExecutePrimaryConnectOrDisconnectAsync);
        RefreshConfigsCommand = new RelayCommand(RefreshConfigOptions);
        BrowseConfigCommand = new AsyncRelayCommand(BrowseConfigAsync);
        ProbeLatenciesCommand = new AsyncRelayCommand(ProbeLatenciesAsync, () => !isProbingLatency);
        ConnectFastestProfileCommand = new AsyncRelayCommand(ConnectFastestProfileAsync, () => !isProbingLatency && !switchingProfile);
        AddExtraFolderCommand = new AsyncRelayCommand(AddExtraFolderAsync);
        RemoveExtraFolderCommand = new RelayCommand(RemoveSelectedExtraFolder);
        ToggleShowAllDomainsCommand = new RelayCommand(() =>
        {
            ShowAllDomains = !ShowAllDomains;
            RefreshAiServiceRows();
        });
        AddCustomDomainCommand = new RelayCommand(AddCustomDomainFromInput);
        ApplyPendingChangesCommand = new AsyncRelayCommand(ApplyPendingChangesAsync, () => HasPendingChanges);
        DiscardPendingChangesCommand = new RelayCommand(DiscardPendingChanges, () => HasPendingChanges);
        ForceRepairCommand = new AsyncRelayCommand(ForceRepairAsync);
        CleanupTunnelCommand = new AsyncRelayCommand(DisconnectInternalAsync);
        EnableFullTunnelCommand = new AsyncRelayCommand(EnableFullTunnelAsync, () => IsFullTunnelUnlocked);
        AddSoftwareRuleCommand = new AsyncRelayCommand(AddSoftwareRuleAsync, () => SupportsSoftwareRules);
        RunConfigTestCommand = new AsyncRelayCommand(RunConfigTestAsync, () => SupportsConfigTest);
        CheckForUpdatesCommand = new AsyncRelayCommand(CheckForUpdatesAsync);
        InstallUpdateCommand = new AsyncRelayCommand(InstallUpdateAsync, () => InstallUpdateButtonEnabled);
        HealRoutesCommand = new AsyncRelayCommand(HealRoutesNowAsync, () => !healInProgress);
        SetAutoUpdateCommand = new AsyncRelayCommand(async () => await bridge.SetAutoUpdateEnabledAsync(appState, AutoUpdateEnabled));
        ToggleAdvancedCommand = new RelayCommand(() => IsAdvancedExpanded = !IsAdvancedExpanded);
        SetMonitorFilterAllCommand = new RelayCommand(() => MonitorFilter = "all");
        SetMonitorFilterVpnCommand = new RelayCommand(() => MonitorFilter = "vpn");
        SetMonitorFilterOtherCommand = new RelayCommand(() => MonitorFilter = "other");
        OpenDashboardCommand = new RelayCommand(() => LifecycleController?.ShowMainWindow());
        QuitAndRestoreCommand = new AsyncRelayCommand(async () =>
        {
            if (LifecycleController is not null)
            {
                await LifecycleController.RequestQuitAndRestoreAsync();
            }
        });

        localization.LanguageChanged += (_, _) => OnLanguageChanged();
        bridge.ExternalStateChanged += OnBridgeExternalStateChanged;

        if (!string.IsNullOrWhiteSpace(bridge.GetActiveManagedInterface(appState)))
        {
            activeConnectedConfigPath = appState.ActiveSplitTunnelConfigPath ?? appState.SelectedTunnelConfigPath;
        }

        RefreshConfigOptions();
        RefreshExtraFolders();
        RefreshAiServiceRows();
        RefreshCustomDomainRows();
        RefreshSharedDomainReferences();
        RefreshSoftwareRuleRows();
        RefreshUpdateUiState();
        ApplyHealthSnapshot(healthSnapshot);

        if (this.enableBackgroundTimers)
        {
            trafficTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(1) };
            trafficTimer.Tick += OnTrafficTimerTick;
            trafficTimer.Start();

            monitorTimer = new DispatcherTimer { Interval = TimeSpan.FromSeconds(2) };
            monitorTimer.Tick += OnMonitorTimerTick;

            try
            {
                NetworkChange.NetworkAddressChanged += OnOsNetworkAddressChanged;
                networkChangeHooked = true;
            }
            catch
            {
                // Non-fatal on restricted environments.
            }
        }
    }

    public event EventHandler? TrayStateChanged;

    public Func<TopLevel?>? TopLevelProvider { get; set; }

    public IApplicationLifecycleController? LifecycleController { get; set; }

    public UiTextViewModel Text { get; }

    public AppState CurrentState => appState;

    public UiPlatformKind Platform => bridge.Platform;

    public bool IsMacOs => bridge.Platform == UiPlatformKind.MacOS;

    public bool IsWindows => bridge.Platform == UiPlatformKind.Windows;

    public string PlatformEngineBadge => bridge.PlatformEngineBadge;

    public string DefaultConfigDirectoryDisplay => bridge.DefaultConfigDirectoryDisplay;

    public bool SupportsConfigTest => bridge.SupportsConfigTest;

    public bool SupportsSoftwareRules => bridge.SupportsSoftwareRules;

    public bool ShowMacSoftwareLimitation => !bridge.SupportsSoftwareRules;

    public ObservableCollection<ConfigOptionViewModel> ConfigOptions { get; }

    public ObservableCollection<ProfileManagerRowViewModel> ManagedProfiles { get; }

    public bool HasManagedProfiles => ManagedProfiles.Count > 0;

    public ObservableCollection<string> ExtraFolders { get; }

    public ObservableCollection<AiServiceToggleViewModel> AiServices { get; }

    public ObservableCollection<CustomDomainItemViewModel> CustomDomains { get; }

    public ObservableCollection<SharedDomainRefViewModel> SharedDomainReferences { get; }

    public ObservableCollection<HealthItemViewModel> HealthItems { get; }

    public ObservableCollection<SoftwareRuleItemViewModel> SoftwareRules { get; }

    public ObservableCollection<MonitorRowViewModel> MonitorRows { get; }

    public IReadOnlyList<LanguageOptionViewModel> Languages { get; }

    public ObservableCollection<HealModeOptionViewModel> HealModes { get; private set; }

    public ObservableCollection<RefreshIntervalOptionViewModel> RefreshIntervals { get; private set; }

    public string AppVersionBadgeText { get; }

    public RelayCommand SelectDashboardCommand { get; }
    public RelayCommand SelectRulesCommand { get; }
    public RelayCommand SelectMonitorCommand { get; }
    public RelayCommand SelectSettingsCommand { get; }
    public AsyncRelayCommand PrimaryConnectCommand { get; }
    public RelayCommand RefreshConfigsCommand { get; }
    public AsyncRelayCommand BrowseConfigCommand { get; }
    public AsyncRelayCommand ProbeLatenciesCommand { get; }
    public AsyncRelayCommand ConnectFastestProfileCommand { get; }
    public AsyncRelayCommand AddExtraFolderCommand { get; }
    public RelayCommand RemoveExtraFolderCommand { get; }
    public RelayCommand ToggleShowAllDomainsCommand { get; }
    public RelayCommand AddCustomDomainCommand { get; }
    public AsyncRelayCommand ApplyPendingChangesCommand { get; }
    public RelayCommand DiscardPendingChangesCommand { get; }
    public AsyncRelayCommand ForceRepairCommand { get; }
    public AsyncRelayCommand CleanupTunnelCommand { get; }
    public AsyncRelayCommand EnableFullTunnelCommand { get; }
    public AsyncRelayCommand AddSoftwareRuleCommand { get; }
    public AsyncRelayCommand RunConfigTestCommand { get; }
    public AsyncRelayCommand CheckForUpdatesCommand { get; }
    public AsyncRelayCommand InstallUpdateCommand { get; }
    public AsyncRelayCommand HealRoutesCommand { get; }
    public AsyncRelayCommand SetAutoUpdateCommand { get; }
    public RelayCommand ToggleAdvancedCommand { get; }
    public RelayCommand SetMonitorFilterAllCommand { get; }
    public RelayCommand SetMonitorFilterVpnCommand { get; }
    public RelayCommand SetMonitorFilterOtherCommand { get; }
    public RelayCommand OpenDashboardCommand { get; }
    public AsyncRelayCommand QuitAndRestoreCommand { get; }

    public int SelectedTabIndex
    {
        get => selectedTabIndex;
        set
        {
            if (SetProperty(ref selectedTabIndex, Math.Clamp(value, 0, 3)))
            {
                RaisePropertyChanged(nameof(IsDashboardTab));
                RaisePropertyChanged(nameof(IsRulesTab));
                RaisePropertyChanged(nameof(IsMonitorTab));
                RaisePropertyChanged(nameof(IsSettingsTab));
                SyncDetailedMonitorTimer();
            }
        }
    }

    public bool IsDashboardTab => SelectedTabIndex == 0;
    public bool IsRulesTab => SelectedTabIndex == 1;
    public bool IsMonitorTab => SelectedTabIndex == 2;
    public bool IsSettingsTab => SelectedTabIndex == 3;

    public bool IsMainWindowVisible
    {
        get => isMainWindowVisible;
        private set
        {
            if (SetProperty(ref isMainWindowVisible, value))
            {
                SyncDetailedMonitorTimer();
            }
        }
    }

    public bool IsDetailedMonitorActive => IsMonitorTab && IsMainWindowVisible;

    public ConfigOptionViewModel? SelectedConfig
    {
        get => selectedConfig;
        set
        {
            var previousPath = selectedConfig?.Path;
            if (SetProperty(ref selectedConfig, value) && !suppressPropertyCallbacks && value is not null)
            {
                var pathChanged = !string.Equals(previousPath, value.Path, StringComparison.OrdinalIgnoreCase);
                appState = appState with { SelectedTunnelConfigPath = value.Path };
                bridge.SaveState(appState);
                AppendLog($"selected config: {value.DisplayName}");
                TrayStateChanged?.Invoke(this, EventArgs.Empty);

                if (pathChanged
                    && LifecycleState is ConnectionLifecycleState.Connected or ConnectionLifecycleState.Degraded
                    && !switchingProfile)
                {
                    _ = SwitchToProfileAsync(value.Path);
                }
            }
        }
    }

    public bool IsProbingLatency
    {
        get => isProbingLatency;
        private set
        {
            if (SetProperty(ref isProbingLatency, value))
            {
                if (value)
                {
                    LatencyProbingStatusText = Text.Format("latency.testing_progress", ConfigOptions.Count);
                }

                RaisePropertyChanged(nameof(ProbeLatencyButtonText));
                RaisePropertyChanged(nameof(ShowLatencyStatusStrip));
                RaisePropertyChanged(nameof(ShowLatencySummaryResult));
                ProbeLatenciesCommand.RaiseCanExecuteChanged();
                ConnectFastestProfileCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public string ProbeLatencyButtonText =>
        isProbingLatency ? Text.Get("action.probing_latency") : Text.Get("action.probe_latency");

    public bool HasActiveProfileBanner =>
        LifecycleState is ConnectionLifecycleState.Connected
            or ConnectionLifecycleState.Degraded
            or ConnectionLifecycleState.Connecting
            or ConnectionLifecycleState.Verifying
        && !string.IsNullOrWhiteSpace(ResolveActiveProfileOption()?.DisplayName);

    public string ActiveProfileLabelText =>
        LifecycleState is ConnectionLifecycleState.Connecting or ConnectionLifecycleState.Verifying
            ? Text.Get("dashboard.connecting_node_label")
            : Text.Get("dashboard.active_node_label");

    public string ActiveProfileRegionTag => ResolveActiveProfileOption()?.RegionTag ?? "VPN";

    public string ActiveProfileDisplayName => ResolveActiveProfileOption()?.DisplayName ?? "--";

    public string ActiveProfileLatencyText => ResolveActiveProfileOption()?.LatencyBadgeText ?? "--";

    public bool HasActiveProfileLatency =>
        !string.IsNullOrWhiteSpace(ActiveProfileLatencyText)
        && !string.Equals(ActiveProfileLatencyText, "--", StringComparison.Ordinal);

    public bool ShowLatencyStatusStrip => isProbingLatency || hasLatencySummary;

    public bool ShowLatencySummaryResult => !isProbingLatency && hasLatencySummary;

    public bool HasLatencySummary
    {
        get => hasLatencySummary;
        private set
        {
            if (SetProperty(ref hasLatencySummary, value))
            {
                RaisePropertyChanged(nameof(ShowLatencyStatusStrip));
                RaisePropertyChanged(nameof(ShowLatencySummaryResult));
            }
        }
    }

    public bool HasReachableLatencyResults
    {
        get => hasReachableLatencyResults;
        private set
        {
            if (SetProperty(ref hasReachableLatencyResults, value))
            {
                RaisePropertyChanged(nameof(LatencySummaryAccentBrush));
            }
        }
    }

    public IBrush LatencySummaryAccentBrush => hasReachableLatencyResults ? HealthyBrush : WarningBrush;

    public string LatencyProbingStatusText
    {
        get => latencyProbingStatusText;
        private set => SetProperty(ref latencyProbingStatusText, value);
    }

    public string LatencySummaryHeaderText
    {
        get => latencySummaryHeaderText;
        private set => SetProperty(ref latencySummaryHeaderText, value);
    }

    public string LatencyTopFastestText
    {
        get => latencyTopFastestText;
        private set => SetProperty(ref latencyTopFastestText, value);
    }

    public string? SelectedExtraFolder
    {
        get => selectedExtraFolder;
        set => SetProperty(ref selectedExtraFolder, value);
    }

    public LanguageOptionViewModel? SelectedLanguage
    {
        get => selectedLanguage;
        set
        {
            if (SetProperty(ref selectedLanguage, value) && !suppressPropertyCallbacks && value is not null)
            {
                localization.CurrentLanguage = value.Code;
                appState = appState with { UiLanguage = value.Code };
                bridge.SaveState(appState);
            }
        }
    }

    public HealModeOptionViewModel? SelectedHealMode
    {
        get => selectedHealMode;
        set
        {
            if (SetProperty(ref selectedHealMode, value) && !suppressPropertyCallbacks && value is not null)
            {
                appState = appState with { MacHealMode = value.Mode };
                bridge.SaveState(appState);
                AppendLog($"heal mode: {value.Mode}");
            }
        }
    }

    public RefreshIntervalOptionViewModel? SelectedRefreshInterval
    {
        get => selectedRefreshInterval;
        set
        {
            if (SetProperty(ref selectedRefreshInterval, value) && !suppressPropertyCallbacks && value is not null)
            {
                var normalized = AppState.NormalizeRouteRefreshMinutes(value.Minutes);
                appState = appState with { RouteRefreshMinutes = normalized };
                wakeMonitor.SetPeriodicInterval(TimeSpan.FromMinutes(normalized));
                bridge.SaveState(appState);
                AppendLog($"refresh interval: {normalized}m");
            }
        }
    }

    public bool CloseToTrayEnabled
    {
        get => appState.CloseToTrayEnabled;
        set
        {
            if (appState.CloseToTrayEnabled == value)
            {
                return;
            }

            appState = appState with { CloseToTrayEnabled = value };
            bridge.SaveState(appState);
            RaisePropertyChanged();
        }
    }

    public bool RestoreNormalRoutingOnExit
    {
        get => appState.RestoreNormalRoutingOnExit;
        set
        {
            if (appState.RestoreNormalRoutingOnExit == value)
            {
                return;
            }

            appState = appState with { RestoreNormalRoutingOnExit = value };
            bridge.SaveState(appState);
            RaisePropertyChanged();
        }
    }

    public bool ShowAllDomains
    {
        get => showAllDomains;
        set
        {
            if (SetProperty(ref showAllDomains, value))
            {
                RaisePropertyChanged(nameof(ToggleDomainsButtonText));
            }
        }
    }

    public string ToggleDomainsButtonText => showAllDomains ? Text.HideDomains : Text.ShowDomains;

    public string CustomDomainInput
    {
        get => customDomainInput;
        set => SetProperty(ref customDomainInput, value);
    }

    public string MonitorFilter
    {
        get => monitorFilter;
        set
        {
            if (SetProperty(ref monitorFilter, value))
            {
                RaisePropertyChanged(nameof(IsMonitorFilterAll));
                RaisePropertyChanged(nameof(IsMonitorFilterVpn));
                RaisePropertyChanged(nameof(IsMonitorFilterOther));
                ApplyMonitorFilter();
            }
        }
    }

    public bool IsMonitorFilterAll => string.Equals(monitorFilter, "all", StringComparison.Ordinal);
    public bool IsMonitorFilterVpn => string.Equals(monitorFilter, "vpn", StringComparison.Ordinal);
    public bool IsMonitorFilterOther => string.Equals(monitorFilter, "other", StringComparison.Ordinal);

    public string MonitorLastUpdatedText
    {
        get => monitorLastUpdatedText;
        private set => SetProperty(ref monitorLastUpdatedText, value);
    }

    public bool HasMonitorRows => MonitorRows.Count > 0;
    public bool HasCustomDomains => CustomDomains.Count > 0;
    public bool HasSoftwareRules => SoftwareRules.Count > 0;

    public ConnectionLifecycleState LifecycleState => healthSnapshot.LifecycleState;

    public HealthCheckStatus OverallHealthStatus => healthSnapshot.OverallStatus;

    public string HeroStatusTitle => LifecycleState switch
    {
        ConnectionLifecycleState.Connecting => Text.Get("status.connecting"),
        ConnectionLifecycleState.Verifying => Text.Get("status.verifying"),
        ConnectionLifecycleState.Connected => Text.Get("status.connected"),
        ConnectionLifecycleState.Degraded => Text.Get("status.degraded"),
        ConnectionLifecycleState.BlockedByExitNode => Text.Get("status.blocked_exit_node"),
        ConnectionLifecycleState.RouteApplyFailed => Text.Get("status.route_apply_failed"),
        ConnectionLifecycleState.Disconnecting => Text.Get("status.disconnecting"),
        _ => Text.Get("status.disconnected")
    };

    public string HeroStatusDescription => LifecycleState switch
    {
        ConnectionLifecycleState.Connecting => Text.Get("desc.connecting"),
        ConnectionLifecycleState.Verifying => Text.Get("desc.verifying"),
        ConnectionLifecycleState.Connected => Text.Get("desc.connected"),
        ConnectionLifecycleState.Degraded => Text.Get("desc.degraded"),
        ConnectionLifecycleState.BlockedByExitNode => Text.Get("desc.blocked_exit_node"),
        ConnectionLifecycleState.RouteApplyFailed => Text.Get("desc.route_apply_failed"),
        ConnectionLifecycleState.Disconnecting => Text.Get("desc.disconnecting"),
        _ => Text.Get("desc.disconnected")
    };

    public string PrimaryActionButtonText => LifecycleState switch
    {
        ConnectionLifecycleState.Connected or ConnectionLifecycleState.Degraded => Text.Get("action.disconnect"),
        ConnectionLifecycleState.Connecting or ConnectionLifecycleState.Verifying or ConnectionLifecycleState.Disconnecting => Text.Get("action.connecting"),
        ConnectionLifecycleState.BlockedByExitNode or ConnectionLifecycleState.RouteApplyFailed => Text.Get("action.retry"),
        _ => Text.Get("action.connect")
    };

    public IBrush HeroStatusDotBrush => LifecycleState switch
    {
        ConnectionLifecycleState.Connected => HealthyBrush,
        ConnectionLifecycleState.Connecting or ConnectionLifecycleState.Verifying or ConnectionLifecycleState.Disconnecting => PrimaryBrush,
        ConnectionLifecycleState.BlockedByExitNode or ConnectionLifecycleState.Degraded => WarningBrush,
        ConnectionLifecycleState.RouteApplyFailed => ErrorBrush,
        _ => StandbyBrush
    };

    public string OverallHealthPillText => OverallHealthStatus switch
    {
        HealthCheckStatus.Healthy => Text.Get("health.ok"),
        HealthCheckStatus.Warning => Text.Get("health.warning"),
        HealthCheckStatus.Error => Text.Get("health.error"),
        _ => Text.Get("health.standby")
    };

    public IBrush OverallHealthDotBrush => OverallHealthStatus switch
    {
        HealthCheckStatus.Healthy => HealthyBrush,
        HealthCheckStatus.Warning => WarningBrush,
        HealthCheckStatus.Error => ErrorBrush,
        _ => StandbyBrush
    };

    public bool HasAlertBanner
    {
        get => hasAlertBanner;
        private set => SetProperty(ref hasAlertBanner, value);
    }

    public string AlertBannerTitle
    {
        get => alertBannerTitle;
        private set => SetProperty(ref alertBannerTitle, value);
    }

    public string AlertBannerBody
    {
        get => alertBannerBody;
        private set => SetProperty(ref alertBannerBody, value);
    }

    public bool IsAlertError
    {
        get => isAlertError;
        private set => SetProperty(ref isAlertError, value);
    }

    public string VpnDownText
    {
        get => vpnDownText;
        private set => SetProperty(ref vpnDownText, value);
    }

    public string VpnUpText
    {
        get => vpnUpText;
        private set => SetProperty(ref vpnUpText, value);
    }

    public string DirectDownText
    {
        get => directDownText;
        private set => SetProperty(ref directDownText, value);
    }

    public string DirectUpText
    {
        get => directUpText;
        private set => SetProperty(ref directUpText, value);
    }

    public string PingText
    {
        get => pingText;
        private set => SetProperty(ref pingText, value);
    }

    public IReadOnlyList<NetworkGraphSample> SparklineSamples
    {
        get => sparklineSamples;
        private set => SetProperty(ref sparklineSamples, value);
    }

    public string AiActiveSummaryText
    {
        get
        {
            var compiled = AiSplitRuleCompiler.Compile(
                appState.EnabledAiServiceIds,
                appState.IncludeGoogleAccountAuth,
                appState.CustomDomainRules);
            var activeServices = appState.EnabledAiServiceIds.Count;
            var activeDomains = compiled.DomainReferences.Count;
            return Text.Format("ai.active_summary", activeServices, AiServiceCatalog.All.Count, activeDomains);
        }
    }

    public int PendingChangeCount =>
        LifecycleState is ConnectionLifecycleState.Connected or ConnectionLifecycleState.Degraded
            ? PendingRouteDeltaTracker.CalculateDiff(appliedSnapshot, appState).ChangedItemCount
            : 0;

    public bool HasPendingChanges => PendingChangeCount > 0;

    public string PendingChangesBannerText => Text.Format("ai.pending_changes", PendingChangeCount);

    public string TrayApplyBatchText => Text.Format("tray.apply_batch", PendingChangeCount);

    public string TrayTailscaleSummary => LifecycleState switch
    {
        ConnectionLifecycleState.Connected => Text.Get("tray.tailscale_ok"),
        ConnectionLifecycleState.Degraded => lastLiveExitNodeConflict
            ? Text.Get("tray.tailscale_conflict")
            : Text.Get("tray.degraded"),
        ConnectionLifecycleState.BlockedByExitNode => Text.Get("tray.tailscale_conflict"),
        ConnectionLifecycleState.RouteApplyFailed => Text.Get("tray.no_routes"),
        _ => Text.Get("tray.tailscale_standby")
    };

    public bool HasHealBanner =>
        pendingDriftReport is { NeedsRepair: true }
        || ((LifecycleState is ConnectionLifecycleState.Connected or ConnectionLifecycleState.Degraded)
            && (lastTunnelStalled || lastHealthMissingCount > 0 || lastHealthPendingNewIpCount > 0));

    public string HealBannerTitle => Text.Get("heal.banner_title");

    public string HealBannerBody
    {
        get
        {
            var parts = new List<string>();
            if (pendingDriftReport is { TunnelInterfaceMissing: true })
            {
                parts.Add(Text.Get("heal.banner_tunnel_missing"));
            }

            if (lastTunnelStalled)
            {
                parts.Add(Text.Get("heal.banner_stalled"));
            }

            var missing = Math.Max(pendingDriftReport?.MissingCount ?? 0, lastHealthMissingCount);
            if (missing > 0)
            {
                parts.Add(Text.Format("heal.banner_missing", missing));
            }

            var newIps = Math.Max(pendingDriftReport?.NewIpCount ?? 0, lastHealthPendingNewIpCount);
            if (newIps > 0)
            {
                parts.Add(Text.Format("heal.banner_new_ips", newIps));
            }

            return string.Join(" · ", parts);
        }
    }

    public string HealActionButtonText => Text.HealRoutesAction;

    public bool HasLiveExitNodeBanner => lastLiveExitNodeConflict;

    public string LiveExitNodeBannerTitle => Text.Get("heal.exit_node_live_title");

    public string LiveExitNodeBannerBody => Text.Get("heal.exit_node_live_body");

    public bool IsAdvancedExpanded
    {
        get => isAdvancedExpanded;
        set
        {
            if (SetProperty(ref isAdvancedExpanded, value))
            {
                RaisePropertyChanged(nameof(AdvancedChevron));
                if (!value)
                {
                    IsFullTunnelUnlocked = false;
                }
            }
        }
    }

    public string AdvancedChevron => isAdvancedExpanded ? "▾" : "▸";

    public bool IsFullTunnelUnlocked
    {
        get => isFullTunnelUnlocked;
        set
        {
            if (SetProperty(ref isFullTunnelUnlocked, value))
            {
                EnableFullTunnelCommand.RaiseCanExecuteChanged();
            }
        }
    }

    public bool AutoUpdateSupported => GetSafeUpdateState().IsSupported;
    public bool AutoUpdateConfigurable => GetSafeUpdateState().IsAutoUpdateConfigurable;
    public bool AutoUpdateInteractive => GetSafeUpdateState().IsInteractive;
    public bool CheckUpdateEnabled => GetSafeUpdateState().CheckButtonEnabled;
    public bool CanInstallMacUpdate => bridge.SupportsInAppInstall && GetSafeUpdateState().CanInstallUpdate;
    public bool InstallUpdateButtonEnabled =>
        CanInstallMacUpdate && !installUpdateBusy && !GetSafeUpdateState().InstallInProgress;
    public string UpdateBadgeText => GetSafeUpdateState().BadgeText;
    public string UpdateStatusText => GetSafeUpdateState().StatusText;

    public bool AutoUpdateEnabled
    {
        get => appState.AutoUpdateEnabled;
        set
        {
            if (appState.AutoUpdateEnabled == value)
            {
                return;
            }

            appState = appState with { AutoUpdateEnabled = value };
            bridge.SaveState(appState);
            RaisePropertyChanged();
            _ = bridge.SetAutoUpdateEnabledAsync(appState, value);
        }
    }

    public string StatusLogText
    {
        get => statusLogText;
        private set => SetProperty(ref statusLogText, value);
    }

    public void SetMainWindowVisible(bool visible)
    {
        IsMainWindowVisible = visible;
    }

    public void SetServiceEnabledFromTray(string serviceId, bool enabled)
    {
        OnAiServiceToggled(serviceId, enabled);
    }

    public void SwitchOrSelectProfileFromTray(string configPath)
    {
        if (string.IsNullOrWhiteSpace(configPath))
        {
            return;
        }

        var option = ConfigOptions.FirstOrDefault(o =>
            string.Equals(o.Path, configPath, StringComparison.OrdinalIgnoreCase));
        if (option is null)
        {
            return;
        }

        if (LifecycleState is ConnectionLifecycleState.Connected or ConnectionLifecycleState.Degraded)
        {
            SelectedConfig = option;
        }
        else
        {
            SelectedConfig = option;
            _ = ConnectInternalAsync();
        }
    }

    public void ReplaceState(AppState newState, bool resetAppliedSnapshot = false)
    {
        appState = AiSplitStateService.EnsureInitialized(newState);
        if (resetAppliedSnapshot)
        {
            appliedSnapshot = PendingRouteDeltaTracker.CaptureSnapshot(appState);
        }

        RefreshAiServiceRows();
        RefreshCustomDomainRows();
        RefreshSharedDomainReferences();
        RefreshSoftwareRuleRows();
        RefreshExtraFolders();
        RefreshConfigOptions();
        RefreshUpdateUiState();
        NotifyPendingChanged();
        TrayStateChanged?.Invoke(this, EventArgs.Empty);
    }

    public void SampleLightweightTraffic()
    {
        var activeIface = bridge.GetActiveManagedInterface(appState);
        var sample = trafficSampler.Capture(activeIface);
        VpnDownText = $"↓ {FormatMbpsAsMBps(sample.VpnDownloadMbps):0.0} MB/s";
        VpnUpText = $"↑ {FormatMbpsAsMBps(sample.VpnUploadMbps):0.0} MB/s";
        DirectDownText = $"↓ {FormatMbpsAsMBps(sample.DirectDownloadMbps):0.0} MB/s";
        DirectUpText = $"↑ {FormatMbpsAsMBps(sample.DirectUploadMbps):0.0} MB/s";
        SparklineSamples = sample.HistorySamples;
        TrayStateChanged?.Invoke(this, EventArgs.Empty);
    }

    public async Task RefreshHealthAsync(CancellationToken cancellationToken = default)
    {
        if (healthRefreshBusy)
        {
            return;
        }

        healthRefreshBusy = true;
        try
        {
            var input = await bridge.ProbeHealthInputAsync(
                appState,
                isConnecting,
                isVerifying,
                isDisconnecting,
                cancellationToken);
            var merged = input with
            {
                LastStartBlockedByExitNode = lastStartBlockedByExitNode || input.LastStartBlockedByExitNode,
                LastRouteApplyFailed = lastRouteApplyFailed || input.LastRouteApplyFailed
            };
            var evaluated = SplitTunnelHealthEvaluator.Evaluate(merged);
            lastDefaultRouteInterface = merged.DefaultRouteInterface;
            lastTunnelStalled = merged.TunnelStalled;
            lastHealthMissingCount = Math.Max(merged.MissingRouteCount, Math.Max(0, merged.ExpectedRouteCount - merged.VerifiedRouteCount));
            lastHealthPendingNewIpCount = merged.PendingNewIpCount;
            lastLiveExitNodeConflict = merged.ManagedInterfaceUp
                && DefaultRouteInspector.IsVpnInterface(merged.DefaultRouteInterface)
                && !string.Equals(
                    merged.DefaultRouteInterface?.Trim(),
                    merged.ManagedInterfaceName?.Trim(),
                    StringComparison.OrdinalIgnoreCase);
            if (!merged.ManagedInterfaceUp && string.IsNullOrWhiteSpace(appState.ActiveSplitTunnelConfigPath))
            {
                pendingDriftReport = null;
            }

            ApplyHealthSnapshot(evaluated);
            NotifyHealStateChanged();
            PingText = merged.TunnelPingMs.HasValue
                       && evaluated.LifecycleState is ConnectionLifecycleState.Connected or ConnectionLifecycleState.Degraded
                ? $"{merged.TunnelPingMs.Value:0} ms"
                : "-- ms";
        }
        catch (OperationCanceledException)
        {
            // Ignore transient shutdown cancellations.
        }
        catch (Exception ex)
        {
            AppendLog($"health probe warning: {ex.Message}");
        }
        finally
        {
            healthRefreshBusy = false;
        }
    }

    public async Task RefreshMonitorOnceAsync(CancellationToken cancellationToken = default)
    {
        if (monitorRefreshBusy)
        {
            return;
        }

        monitorRefreshBusy = true;
        try
        {
            var snapshot = await bridge.CaptureDetailedMonitorAsync(appState, cancellationToken);
            lastMonitorRows = snapshot.Activities;
            MonitorLastUpdatedText = snapshot.CapturedAt.ToString("HH:mm:ss");
            ApplyMonitorFilter();
        }
        catch (OperationCanceledException)
        {
            // Expected on tab switch / shutdown.
        }
        catch (Exception ex)
        {
            AppendLog($"monitor failed: {ex.Message}");
        }
        finally
        {
            monitorRefreshBusy = false;
        }
    }

    public void RefreshUpdateUiState()
    {
        RaisePropertyChanged(nameof(AutoUpdateSupported));
        RaisePropertyChanged(nameof(AutoUpdateConfigurable));
        RaisePropertyChanged(nameof(AutoUpdateInteractive));
        RaisePropertyChanged(nameof(CheckUpdateEnabled));
        RaisePropertyChanged(nameof(CanInstallMacUpdate));
        RaisePropertyChanged(nameof(InstallUpdateButtonEnabled));
        RaisePropertyChanged(nameof(UpdateBadgeText));
        RaisePropertyChanged(nameof(UpdateStatusText));
        RaisePropertyChanged(nameof(AutoUpdateEnabled));
        InstallUpdateCommand.RaiseCanExecuteChanged();
    }

    public async Task TriggerDriftCheckAsync(HealTrigger trigger, CancellationToken cancellationToken = default)
    {
        if (disposed || driftCheckBusy || healInProgress || isConnecting || isVerifying || isDisconnecting)
        {
            return;
        }

        var sessionActive = LifecycleState is ConnectionLifecycleState.Connected or ConnectionLifecycleState.Degraded
            || !string.IsNullOrWhiteSpace(bridge.GetActiveManagedInterface(appState))
            || !string.IsNullOrWhiteSpace(appState.ActiveSplitTunnelConfigPath);
        if (!sessionActive)
        {
            return;
        }

        driftCheckBusy = true;
        try
        {
            var report = await bridge.DetectAiRouteDriftAsync(appState, cancellationToken);
            if (!report.NeedsRepair && !lastTunnelStalled)
            {
                pendingDriftReport = null;
                NotifyHealStateChanged();
                return;
            }

            var decision = repairPlanner.Decide(
                appState,
                report,
                trigger,
                appState.MacHealMode,
                bridge.SupportsSilentRouteRepair,
                bridge.GetActiveManagedInterface(appState));

            if (decision.Action is RouteRepairActionKind.ReconnectSplitTunnel or RouteRepairActionKind.ApplyIncrementalRouteBatch)
            {
                await ExecuteRepairAsync(report, cancellationToken);
            }
            else if (decision.Action == RouteRepairActionKind.PromptUserOnMac)
            {
                pendingDriftReport = report;
                NotifyHealStateChanged();
                AppendLog($"drift detected ({trigger}): {HealBannerBody}");
                TrayStateChanged?.Invoke(this, EventArgs.Empty);
            }
        }
        catch (OperationCanceledException)
        {
            // Ignore shutdown cancellations.
        }
        catch (Exception ex)
        {
            AppendLog($"drift check warning: {ex.Message}");
        }
        finally
        {
            driftCheckBusy = false;
        }
    }

    public void AppendLog(string message)
    {
        var stamp = DateTime.Now.ToString("HH:mm:ss");
        StatusLogText = $"[{stamp}] {message}";
    }

    public void Dispose()
    {
        if (disposed)
        {
            return;
        }

        disposed = true;
        if (trafficTimer is not null)
        {
            trafficTimer.Stop();
            trafficTimer.Tick -= OnTrafficTimerTick;
        }

        if (monitorTimer is not null)
        {
            monitorTimer.Stop();
            monitorTimer.Tick -= OnMonitorTimerTick;
        }

        if (networkChangeHooked)
        {
            networkChangeHooked = false;
            try
            {
                NetworkChange.NetworkAddressChanged -= OnOsNetworkAddressChanged;
            }
            catch
            {
                // Ignore cleanup failure.
            }
        }

        bridge.ExternalStateChanged -= OnBridgeExternalStateChanged;
    }

    private async Task ExecutePrimaryConnectOrDisconnectAsync()
    {
        if (LifecycleState is ConnectionLifecycleState.Connected or ConnectionLifecycleState.Degraded)
        {
            await DisconnectInternalAsync();
            return;
        }

        await ConnectInternalAsync();
    }

    private async Task ConnectInternalAsync()
    {
        var configPath = SelectedConfig?.Path ?? appState.SelectedTunnelConfigPath ?? string.Empty;
        activeConnectedConfigPath = string.IsNullOrWhiteSpace(configPath) ? null : configPath;
        lastStartBlockedByExitNode = false;
        lastRouteApplyFailed = false;
        HasAlertBanner = false;
        isConnecting = true;
        NotifyActiveProfileChanged();
        await RefreshHealthAsync();

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            var outcome = await bridge.ConnectAiSplitTunnelAsync(appState, configPath, cts.Token);
            appState = AiSplitStateService.EnsureInitialized(outcome.UpdatedState);
            bridge.SaveState(appState);

            isConnecting = false;
            if (!outcome.Succeeded)
            {
                if (string.IsNullOrWhiteSpace(bridge.GetActiveManagedInterface(appState)))
                {
                    activeConnectedConfigPath = null;
                }
                else
                {
                    activeConnectedConfigPath = appState.ActiveSplitTunnelConfigPath ?? configPath;
                }

                if (outcome.Message.Contains("Exit Node", StringComparison.OrdinalIgnoreCase)
                    || outcome.Message.Contains("another VPN", StringComparison.OrdinalIgnoreCase))
                {
                    lastStartBlockedByExitNode = true;
                    ShowAlert(Text.Get("status.blocked_exit_node"), outcome.Message, isError: false);
                }
                else if (!outcome.Cancelled)
                {
                    lastRouteApplyFailed = true;
                    ShowAlert(Text.Get("status.route_apply_failed"), outcome.Message, isError: true);
                }
                else
                {
                    ShowAlert(Text.Get("status.route_apply_failed"), outcome.Message, isError: true);
                    lastRouteApplyFailed = !string.IsNullOrWhiteSpace(bridge.GetActiveManagedInterface(appState));
                }

                AppendLog(outcome.Message);
                NotifyActiveProfileChanged();
                await RefreshHealthAsync();
                return;
            }

            activeConnectedConfigPath = !string.IsNullOrWhiteSpace(appState.ActiveSplitTunnelConfigPath)
                ? appState.ActiveSplitTunnelConfigPath
                : configPath;
            isVerifying = true;
            NotifyActiveProfileChanged();
            await RefreshHealthAsync(cts.Token);
            isVerifying = false;

            appliedSnapshot = PendingRouteDeltaTracker.CaptureSnapshot(appState);
            await RefreshHealthAsync(cts.Token);

            if (LifecycleState == ConnectionLifecycleState.RouteApplyFailed)
            {
                lastRouteApplyFailed = true;
                ShowAlert(Text.Get("status.route_apply_failed"), Text.Get("desc.route_apply_failed"), isError: true);
            }
            else if (LifecycleState == ConnectionLifecycleState.Connected)
            {
                HasAlertBanner = false;
            }

            AppendLog(outcome.Message);
            RefreshAiServiceRows();
            RefreshSharedDomainReferences();
            NotifyPendingChanged();
            NotifyActiveProfileChanged();
        }
        finally
        {
            isConnecting = false;
            isVerifying = false;
        }
    }

    private async Task DisconnectInternalAsync()
    {
        isDisconnecting = true;
        HasAlertBanner = false;
        await RefreshHealthAsync();
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            var outcome = await bridge.DisconnectAsync(appState, cts.Token);
            appState = AiSplitStateService.EnsureInitialized(outcome.UpdatedState);
            bridge.SaveState(appState);
            appliedSnapshot = PendingRouteDeltaTracker.CaptureSnapshot(appState);
            lastStartBlockedByExitNode = false;
            lastRouteApplyFailed = false;
            lastTunnelStalled = false;
            lastLiveExitNodeConflict = false;
            lastHealthMissingCount = 0;
            lastHealthPendingNewIpCount = 0;
            pendingDriftReport = null;
            activeConnectedConfigPath = null;
            PingText = "-- ms";
            AppendLog(outcome.Message);
        }
        finally
        {
            isDisconnecting = false;
            await RefreshHealthAsync();
            NotifyPendingChanged();
            NotifyHealStateChanged();
            NotifyActiveProfileChanged();
        }
    }

    private async Task ApplyPendingChangesAsync()
    {
        if (!HasPendingChanges)
        {
            return;
        }

        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var outcome = await bridge.ApplyPendingSplitRoutesAsync(appState, cts.Token);
        appState = AiSplitStateService.EnsureInitialized(outcome.UpdatedState);
        bridge.SaveState(appState);

        if (outcome.Succeeded)
        {
            appliedSnapshot = PendingRouteDeltaTracker.CaptureSnapshot(appState);
            HasAlertBanner = false;
        }
        else
        {
            ShowAlert(Text.Get("status.route_apply_failed"), outcome.Message, isError: true);
        }

        AppendLog(outcome.Message);
        RefreshAiServiceRows();
        RefreshSharedDomainReferences();
        NotifyPendingChanged();
        await RefreshHealthAsync(cts.Token);
    }

    private void DiscardPendingChanges()
    {
        appState = PendingRouteDeltaTracker.DiscardPendingChanges(appState, appliedSnapshot);
        bridge.SaveState(appState);
        RefreshAiServiceRows();
        RefreshCustomDomainRows();
        RefreshSharedDomainReferences();
        NotifyPendingChanged();
    }

    private async Task ForceRepairAsync()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var outcome = await bridge.ForceRepairNetworkAsync(appState, cts.Token);
        appState = AiSplitStateService.EnsureInitialized(outcome.UpdatedState);
        bridge.SaveState(appState);
        lastStartBlockedByExitNode = false;
        lastRouteApplyFailed = false;
        activeConnectedConfigPath = null;
        HasAlertBanner = false;
        AppendLog(outcome.Message);
        NotifyActiveProfileChanged();
        await RefreshHealthAsync(cts.Token);
    }

    private async Task EnableFullTunnelAsync()
    {
        if (!IsFullTunnelUnlocked)
        {
            return;
        }

        var configPath = SelectedConfig?.Path ?? appState.SelectedTunnelConfigPath ?? string.Empty;
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var outcome = await bridge.EnableFullTunnelAsync(appState, configPath, cts.Token);
        appState = AiSplitStateService.EnsureInitialized(outcome.UpdatedState);
        bridge.SaveState(appState);
        AppendLog(outcome.Message);
        await RefreshHealthAsync(cts.Token);
    }

    private async Task BrowseConfigAsync()
    {
        var picked = await bridge.PickConfigFileAsync(TopLevelProvider?.Invoke(), appState);
        if (string.IsNullOrWhiteSpace(picked))
        {
            return;
        }

        appState = appState with { SelectedTunnelConfigPath = picked };
        bridge.SaveState(appState);
        RefreshConfigOptions();
        AppendLog($"selected config: {Path.GetFileName(picked)}");
    }

    private async Task AddExtraFolderAsync()
    {
        var folder = await bridge.PickCustomConfigFolderAsync(TopLevelProvider?.Invoke(), appState);
        if (string.IsNullOrWhiteSpace(folder)
            || appState.CustomConfigDirectories.Contains(folder, StringComparer.OrdinalIgnoreCase))
        {
            return;
        }

        appState = appState with
        {
            CustomConfigDirectories = [.. appState.CustomConfigDirectories, folder]
        };
        bridge.SaveState(appState);
        RefreshExtraFolders();
        RefreshConfigOptions();
        AppendLog($"extra folder added: {folder}");
    }

    private void RemoveSelectedExtraFolder()
    {
        if (string.IsNullOrWhiteSpace(SelectedExtraFolder))
        {
            return;
        }

        var target = SelectedExtraFolder;
        appState = appState with
        {
            CustomConfigDirectories = appState.CustomConfigDirectories
                .Where(dir => !string.Equals(dir, target, StringComparison.OrdinalIgnoreCase))
                .ToList()
        };
        bridge.SaveState(appState);
        RefreshExtraFolders();
        RefreshConfigOptions();
    }

    private void OnAiServiceToggled(string serviceId, bool enabled)
    {
        appState = AiSplitStateService.SetServiceEnabled(appState, serviceId, enabled);
        HandleRuleMutation();
    }

    private void OnGoogleAccountAuthToggled(bool include)
    {
        appState = AiSplitStateService.SetIncludeGoogleAccountAuth(appState, include);
        HandleRuleMutation();
    }

    private void AddCustomDomainFromInput()
    {
        if (!AiSplitStateService.TryAddCustomDomain(appState, CustomDomainInput, out var updated))
        {
            AppendLog($"invalid or duplicate domain: {CustomDomainInput}");
            return;
        }

        appState = updated;
        CustomDomainInput = string.Empty;
        RefreshCustomDomainRows();
        HandleRuleMutation();
    }

    private void OnCustomDomainToggled(string domain, bool enabled)
    {
        appState = AiSplitStateService.SetCustomDomainEnabled(appState, domain, enabled);
        HandleRuleMutation();
    }

    private void OnCustomDomainRemoved(string domain)
    {
        appState = AiSplitStateService.RemoveCustomDomain(appState, domain);
        RefreshCustomDomainRows();
        HandleRuleMutation();
    }

    private void HandleRuleMutation()
    {
        bridge.SaveState(appState);
        if (LifecycleState is not (ConnectionLifecycleState.Connected or ConnectionLifecycleState.Degraded))
        {
            appliedSnapshot = PendingRouteDeltaTracker.CaptureSnapshot(appState);
        }

        RefreshAiServiceRows();
        RefreshSharedDomainReferences();
        NotifyPendingChanged();
        TrayStateChanged?.Invoke(this, EventArgs.Empty);
    }

    private async Task AddSoftwareRuleAsync()
    {
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(1));
        var outcome = await bridge.AddSoftwareRuleFromPickerAsync(TopLevelProvider?.Invoke(), appState, cts.Token);
        appState = AiSplitStateService.EnsureInitialized(outcome.UpdatedState);
        bridge.SaveState(appState);
        RefreshSoftwareRuleRows();
        AppendLog(outcome.Message);
    }

    private async Task RunConfigTestAsync()
    {
        var configPath = SelectedConfig?.Path ?? appState.SelectedTunnelConfigPath ?? string.Empty;
        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(5));
        var outcome = await bridge.RunConfigTestAsync(TopLevelProvider?.Invoke(), appState, configPath, cts.Token);
        appState = AiSplitStateService.EnsureInitialized(outcome.UpdatedState);
        bridge.SaveState(appState);
        RefreshConfigOptions();
        AppendLog(outcome.Message);
    }

    private async Task CheckForUpdatesAsync()
    {
        await bridge.CheckForUpdatesAsync(appState);
        RefreshUpdateUiState();
    }

    private async Task InstallUpdateAsync()
    {
        if (installUpdateBusy || !CanInstallMacUpdate)
        {
            return;
        }

        installUpdateBusy = true;
        RefreshUpdateUiState();
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(5));
            var outcome = await bridge.InstallUpdateAsync(appState, cts.Token);
            appState = AiSplitStateService.EnsureInitialized(outcome.UpdatedState);
            bridge.SaveState(appState);
            AppendLog(outcome.Message);
            if (!outcome.Succeeded)
            {
                ShowAlert(Text.Get("settings.updater_title"), outcome.Message, isError: !outcome.Cancelled);
            }
        }
        finally
        {
            installUpdateBusy = false;
            RefreshUpdateUiState();
        }
    }

    private async Task HealRoutesNowAsync()
    {
        if (healInProgress)
        {
            return;
        }

        using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(2));
        var report = pendingDriftReport;
        if (report is null || (!report.NeedsRepair && !lastTunnelStalled))
        {
            report = await bridge.DetectAiRouteDriftAsync(appState, cts.Token);
            if (lastTunnelStalled && !report.TunnelInterfaceMissing)
            {
                report = report with { TunnelInterfaceMissing = true };
            }
        }

        await ExecuteRepairAsync(report, cts.Token);
    }

    private async Task ExecuteRepairAsync(RouteDriftReport report, CancellationToken cancellationToken)
    {
        healInProgress = true;
        HealRoutesCommand.RaiseCanExecuteChanged();
        try
        {
            var outcome = await bridge.RepairAiRoutesAsync(appState, report, cancellationToken);
            appState = AiSplitStateService.EnsureInitialized(outcome.UpdatedState);
            bridge.SaveState(appState);
            if (outcome.Succeeded)
            {
                pendingDriftReport = null;
                lastTunnelStalled = false;
                lastHealthMissingCount = 0;
                lastHealthPendingNewIpCount = 0;
                HasAlertBanner = false;
            }
            else if (!outcome.Cancelled)
            {
                ShowAlert(Text.Get("heal.banner_title"), outcome.Message, isError: true);
            }

            AppendLog(outcome.Message);
            await RefreshHealthAsync(cancellationToken);
            NotifyHealStateChanged();
        }
        finally
        {
            healInProgress = false;
            HealRoutesCommand.RaiseCanExecuteChanged();
        }
    }

    private async Task ProbeLatenciesAsync()
    {
        if (isProbingLatency)
        {
            return;
        }

        var paths = ConfigOptions.Select(o => o.Path).ToArray();
        if (paths.Length == 0)
        {
            return;
        }

        IsProbingLatency = true;
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(45));
            var results = await bridge.ProbeProfileLatenciesAsync(paths, cts.Token);
            var now = DateTimeOffset.UtcNow;
            var updated = appState;
            foreach (var result in results)
            {
                updated = TunnelProfileCatalog.UpsertMetadata(
                    updated,
                    result.ConfigPath,
                    meta => meta with
                    {
                        LastLatencyMs = result.Reachable ? result.MedianLatencyMs : null,
                        LastProbedAt = now
                    });
            }

            appState = updated;
            bridge.SaveState(appState);
            RefreshConfigOptions();
            var reachable = results.Count(r => r.Reachable);
            AppendLog($"latency test completed: {reachable}/{results.Count} reachable");
        }
        catch (OperationCanceledException)
        {
            AppendLog("latency test cancelled");
        }
        catch (Exception ex)
        {
            AppendLog($"latency test warning: {ex.Message}");
        }
        finally
        {
            IsProbingLatency = false;
        }
    }

    private async Task ConnectFastestProfileAsync()
    {
        if (isProbingLatency || switchingProfile)
        {
            return;
        }

        var now = DateTimeOffset.UtcNow;
        var merged = TunnelProfileCatalog.MergeDiscoveredConfigs(
            ConfigOptions.Select(o => o.Path),
            appState.TunnelProfiles);
        var hasFreshReachable = merged.Any(p =>
            p.LastLatencyMs is > 0
            && p.LastProbedAt.HasValue
            && (now - p.LastProbedAt.Value) < TimeSpan.FromMinutes(2));

        if (!hasFreshReachable)
        {
            await ProbeLatenciesAsync();
            merged = TunnelProfileCatalog.MergeDiscoveredConfigs(
                ConfigOptions.Select(o => o.Path),
                appState.TunnelProfiles);
        }

        var fastest = TunnelProfileCatalog.SelectFastestReachable(merged);
        if (fastest is null)
        {
            ShowAlert(Text.Get("settings.profiles_title"), Text.Get("profile.no_reachable"), isError: false);
            AppendLog(Text.Get("profile.no_reachable"));
            return;
        }

        var fastestOption = ConfigOptions.FirstOrDefault(o =>
            string.Equals(o.Path, fastest.ConfigPath, StringComparison.OrdinalIgnoreCase));
        if (fastestOption is not null)
        {
            suppressPropertyCallbacks = true;
            try
            {
                SelectedConfig = fastestOption;
            }
            finally
            {
                suppressPropertyCallbacks = false;
            }
        }

        await SwitchToProfileAsync(fastest.ConfigPath);
    }

    public async Task SwitchToProfileAsync(string targetConfigPath)
    {
        if (switchingProfile || string.IsNullOrWhiteSpace(targetConfigPath))
        {
            return;
        }

        switchingProfile = true;
        ConnectFastestProfileCommand.RaiseCanExecuteChanged();
        isConnecting = true;
        activeConnectedConfigPath = targetConfigPath;
        lastStartBlockedByExitNode = false;
        lastRouteApplyFailed = false;
        HasAlertBanner = false;
        NotifyActiveProfileChanged();
        await RefreshHealthAsync();

        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            var outcome = await bridge.SwitchActiveProfileAsync(appState, targetConfigPath, cts.Token);
            appState = AiSplitStateService.EnsureInitialized(outcome.UpdatedState with
            {
                SelectedTunnelConfigPath = targetConfigPath
            });
            bridge.SaveState(appState);
            RefreshConfigOptions();

            isConnecting = false;
            if (!outcome.Succeeded)
            {
                if (string.IsNullOrWhiteSpace(bridge.GetActiveManagedInterface(appState)))
                {
                    activeConnectedConfigPath = null;
                }
                else
                {
                    activeConnectedConfigPath = appState.ActiveSplitTunnelConfigPath;
                }

                if (!outcome.Cancelled)
                {
                    lastRouteApplyFailed = true;
                    ShowAlert(Text.Get("status.route_apply_failed"), outcome.Message, isError: true);
                }

                AppendLog(outcome.Message);
                NotifyActiveProfileChanged();
                await RefreshHealthAsync(cts.Token);
                return;
            }

            activeConnectedConfigPath = targetConfigPath;
            isVerifying = true;
            NotifyActiveProfileChanged();
            await RefreshHealthAsync(cts.Token);
            isVerifying = false;
            appliedSnapshot = PendingRouteDeltaTracker.CaptureSnapshot(appState);
            await RefreshHealthAsync(cts.Token);

            var label = ConfigOptions.FirstOrDefault(o =>
                string.Equals(o.Path, targetConfigPath, StringComparison.OrdinalIgnoreCase))?.DisplayName
                ?? WireguardConfigCatalog.GetTunnelName(targetConfigPath);
            AppendLog(Text.Format("profile.switched", label));
            NotifyPendingChanged();
            NotifyHealStateChanged();
            NotifyActiveProfileChanged();
        }
        finally
        {
            isConnecting = false;
            isVerifying = false;
            switchingProfile = false;
            ConnectFastestProfileCommand.RaiseCanExecuteChanged();
        }
    }

    private void OnProfileMetadataEdited(string configPath, string? displayName, string? regionTag, bool isFavorite)
    {
        appState = TunnelProfileCatalog.UpsertMetadata(
            appState,
            configPath,
            meta => meta with
            {
                DisplayName = string.IsNullOrWhiteSpace(displayName) ? null : displayName.Trim(),
                RegionTag = string.IsNullOrWhiteSpace(regionTag) ? null : TunnelProfileCatalog.NormalizeRegionTag(regionTag),
                IsFavorite = isFavorite
            });
        bridge.SaveState(appState);
        RefreshConfigOptions();
        TrayStateChanged?.Invoke(this, EventArgs.Empty);
    }

    private void RefreshConfigOptions()
    {
        var paths = bridge.DiscoverConfigPaths(appState)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        if (!string.IsNullOrWhiteSpace(appState.SelectedTunnelConfigPath)
            && File.Exists(appState.SelectedTunnelConfigPath)
            && !paths.Contains(appState.SelectedTunnelConfigPath, StringComparer.OrdinalIgnoreCase))
        {
            paths.Add(appState.SelectedTunnelConfigPath);
        }

        var merged = TunnelProfileCatalog.MergeDiscoveredConfigs(paths, appState.TunnelProfiles);

        suppressPropertyCallbacks = true;
        try
        {
            ConfigOptions.Clear();
            ManagedProfiles.Clear();
            foreach (var profile in merged)
            {
                var latencyBadge = FormatLatencyBadge(profile);
                ConfigOptions.Add(new ConfigOptionViewModel(
                    profile.ConfigPath,
                    profile.EffectiveDisplayName,
                    ShortenPath(profile.ConfigPath),
                    profile.RegionTag,
                    latencyBadge,
                    profile.IsFavorite));
                ManagedProfiles.Add(new ProfileManagerRowViewModel(
                    profile,
                    latencyBadge,
                    OnProfileMetadataEdited));
            }

            RaisePropertyChanged(nameof(HasManagedProfiles));

            SelectedConfig = ConfigOptions.FirstOrDefault(option =>
                !string.IsNullOrWhiteSpace(appState.SelectedTunnelConfigPath)
                && string.Equals(option.Path, appState.SelectedTunnelConfigPath, StringComparison.OrdinalIgnoreCase))
                ?? ConfigOptions.FirstOrDefault();
        }
        finally
        {
            suppressPropertyCallbacks = false;
        }

        RefreshLatencySummary(merged);
        NotifyActiveProfileChanged();
    }

    private ConfigOptionViewModel? ResolveActiveProfileOption()
    {
        var path = !string.IsNullOrWhiteSpace(activeConnectedConfigPath)
            ? activeConnectedConfigPath
            : !string.IsNullOrWhiteSpace(appState.ActiveSplitTunnelConfigPath)
                ? appState.ActiveSplitTunnelConfigPath
                : appState.SelectedTunnelConfigPath;
        if (string.IsNullOrWhiteSpace(path))
        {
            return null;
        }

        var existing = ConfigOptions.FirstOrDefault(option =>
            string.Equals(option.Path, path, StringComparison.OrdinalIgnoreCase));
        if (existing is not null)
        {
            return existing;
        }

        var resolved = TunnelProfileCatalog.MergeDiscoveredConfigs([path], appState.TunnelProfiles).FirstOrDefault();
        if (resolved is null)
        {
            return null;
        }

        return new ConfigOptionViewModel(
            resolved.ConfigPath,
            resolved.EffectiveDisplayName,
            ShortenPath(resolved.ConfigPath),
            resolved.RegionTag,
            FormatLatencyBadge(resolved),
            resolved.IsFavorite);
    }

    private void NotifyActiveProfileChanged()
    {
        RaisePropertyChanged(nameof(HasActiveProfileBanner));
        RaisePropertyChanged(nameof(ActiveProfileLabelText));
        RaisePropertyChanged(nameof(ActiveProfileRegionTag));
        RaisePropertyChanged(nameof(ActiveProfileDisplayName));
        RaisePropertyChanged(nameof(ActiveProfileLatencyText));
        RaisePropertyChanged(nameof(HasActiveProfileLatency));
        TrayStateChanged?.Invoke(this, EventArgs.Empty);
    }

    private void RefreshLatencySummary(IReadOnlyList<ResolvedTunnelProfile>? mergedProfiles = null)
    {
        var merged = mergedProfiles ?? TunnelProfileCatalog.MergeDiscoveredConfigs(
            ConfigOptions.Select(o => o.Path),
            appState.TunnelProfiles);

        if (isProbingLatency)
        {
            LatencyProbingStatusText = Text.Format("latency.testing_progress", merged.Count);
        }

        var probed = merged.Where(p => p.LastProbedAt.HasValue).ToArray();
        if (probed.Length == 0)
        {
            HasReachableLatencyResults = false;
            LatencySummaryHeaderText = string.Empty;
            LatencyTopFastestText = string.Empty;
            HasLatencySummary = false;
            return;
        }

        var reachable = merged
            .Where(p => p.LastLatencyMs is > 0)
            .OrderBy(p => p.LastLatencyMs!.Value)
            .ThenByDescending(p => p.IsFavorite)
            .ThenBy(p => p.EffectiveDisplayName, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        if (reachable.Length > 0)
        {
            var latestTime = probed.Max(p => p.LastProbedAt!.Value).ToLocalTime().ToString("HH:mm:ss");
            HasReachableLatencyResults = true;
            LatencySummaryHeaderText = Text.Format("latency.done_summary", reachable.Length, merged.Count, latestTime);
            var topThree = reachable
                .Take(3)
                .Select(p => $"[{p.RegionTag}] {p.EffectiveDisplayName} {p.LastLatencyMs!.Value:0} ms");
            LatencyTopFastestText = Text.Format("latency.top_fastest", string.Join(" · ", topThree));
        }
        else
        {
            HasReachableLatencyResults = false;
            LatencySummaryHeaderText = Text.Format("latency.done_none", merged.Count);
            LatencyTopFastestText = string.Empty;
        }

        HasLatencySummary = true;
        RaisePropertyChanged(nameof(ShowLatencyStatusStrip));
        RaisePropertyChanged(nameof(ShowLatencySummaryResult));
    }

    private string FormatLatencyBadge(ResolvedTunnelProfile profile)
    {
        if (profile.LastLatencyMs is > 0)
        {
            return $"{profile.LastLatencyMs.Value:0} ms";
        }

        return profile.LastProbedAt.HasValue
            ? Text.Get("profile.unreachable")
            : "--";
    }

    private void RefreshExtraFolders()
    {
        ExtraFolders.Clear();
        foreach (var dir in appState.CustomConfigDirectories)
        {
            ExtraFolders.Add(dir);
        }

        SelectedExtraFolder = ExtraFolders.FirstOrDefault();
    }

    private void RefreshAiServiceRows()
    {
        var enabledSet = appState.EnabledAiServiceIds.ToHashSet(StringComparer.OrdinalIgnoreCase);
        foreach (var row in AiServices)
        {
            row.SyncFromState(
                enabledSet.Contains(row.Id),
                appState.IncludeGoogleAccountAuth,
                ShowAllDomains,
                Text);
        }

        RaisePropertyChanged(nameof(AiActiveSummaryText));
    }

    private void RefreshCustomDomainRows()
    {
        CustomDomains.Clear();
        foreach (var rule in appState.CustomDomainRules.OrderBy(r => r.Domain, StringComparer.OrdinalIgnoreCase))
        {
            CustomDomains.Add(new CustomDomainItemViewModel(
                rule.Domain,
                rule.Enabled,
                OnCustomDomainToggled,
                OnCustomDomainRemoved));
        }

        RaisePropertyChanged(nameof(HasCustomDomains));
    }

    private void RefreshSharedDomainReferences()
    {
        var compiled = AiSplitRuleCompiler.Compile(
            appState.EnabledAiServiceIds,
            appState.IncludeGoogleAccountAuth,
            appState.CustomDomainRules);

        string[] trackedShared =
        [
            "challenges.cloudflare.com",
            "cdn.auth0.com",
            AiServiceCatalog.GoogleAccountAuthDomain
        ];

        SharedDomainReferences.Clear();
        foreach (var domain in trackedShared)
        {
            var info = compiled.DomainReferences.FirstOrDefault(entry =>
                string.Equals(entry.Domain, domain, StringComparison.OrdinalIgnoreCase));
            var owners = new List<string>();
            if (info is not null)
            {
                foreach (var id in info.OwnerServiceIds)
                {
                    var def = AiServiceCatalog.FindById(id);
                    owners.Add(def is null ? id : def.GetDisplayName(localization.CurrentLanguage));
                }

                if (info.IncludesCustomRule)
                {
                    owners.Add(localization.CurrentLanguage == LocalizationCatalog.English ? "Custom" : "自訂");
                }
            }

            var total = info?.TotalReferenceCount ?? 0;
            var ownerSummary = owners.Count > 0
                ? string.Join(" · ", owners)
                : (localization.CurrentLanguage == LocalizationCatalog.English ? "Released" : "目前已釋放");
            SharedDomainReferences.Add(new SharedDomainRefViewModel(
                domain,
                $"ref: {total}",
                ownerSummary,
                total > 1,
                total > 0));
        }
    }

    private void RefreshSoftwareRuleRows()
    {
        SoftwareRules.Clear();
        foreach (var row in bridge.GetSoftwareRuleRows(appState))
        {
            SoftwareRules.Add(new SoftwareRuleItemViewModel(
                row,
                async (id, enabled, sub) =>
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(1));
                    var outcome = await bridge.ToggleSoftwareRuleAsync(appState, id, enabled, sub, cts.Token);
                    appState = AiSplitStateService.EnsureInitialized(outcome.UpdatedState);
                    bridge.SaveState(appState);
                    AppendLog(outcome.Message);
                },
                async id =>
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(1));
                    var outcome = await bridge.RemoveSoftwareRuleAsync(appState, id, cts.Token);
                    appState = AiSplitStateService.EnsureInitialized(outcome.UpdatedState);
                    bridge.SaveState(appState);
                    RefreshSoftwareRuleRows();
                    AppendLog(outcome.Message);
                }));
        }

        RaisePropertyChanged(nameof(HasSoftwareRules));
    }

    private void ApplyHealthSnapshot(SplitTunnelHealthSnapshot snapshot)
    {
        healthSnapshot = snapshot;
        HealthItems.Clear();
        foreach (var item in snapshot.Items)
        {
            var titleKey = item.Key switch
            {
                "tunnel" => "health.item.tunnel",
                "tailscale" => "health.item.tailscale",
                "dns" => "health.item.dns",
                "routes" => "health.item.routes",
                _ => "health.title"
            };
            var (glyph, brush) = item.Status switch
            {
                HealthCheckStatus.Healthy => ("✓", HealthyBrush),
                HealthCheckStatus.Warning => ("!", WarningBrush),
                HealthCheckStatus.Error => ("✕", ErrorBrush),
                _ => ("○", StandbyBrush)
            };
            HealthItems.Add(new HealthItemViewModel(item.Key, Text.Get(titleKey), item.Detail, item.Status, glyph, brush));
        }

        RaisePropertyChanged(nameof(LifecycleState));
        RaisePropertyChanged(nameof(OverallHealthStatus));
        RaisePropertyChanged(nameof(HeroStatusTitle));
        RaisePropertyChanged(nameof(HeroStatusDescription));
        RaisePropertyChanged(nameof(PrimaryActionButtonText));
        RaisePropertyChanged(nameof(HeroStatusDotBrush));
        RaisePropertyChanged(nameof(OverallHealthPillText));
        RaisePropertyChanged(nameof(OverallHealthDotBrush));
        RaisePropertyChanged(nameof(TrayTailscaleSummary));
        NotifyPendingChanged();
        NotifyActiveProfileChanged();
    }

    private void ApplyMonitorFilter()
    {
        MonitorRows.Clear();
        foreach (var row in lastMonitorRows.Take(200))
        {
            var include = monitorFilter switch
            {
                "vpn" => row.Route == NetworkPathKind.Vpn,
                "other" => row.Route != NetworkPathKind.Vpn,
                _ => true
            };
            if (!include)
            {
                continue;
            }

            var routeLabel = row.Route == NetworkPathKind.Vpn
                ? "AI VPN"
                : row.Route == NetworkPathKind.Normal
                    ? "Direct"
                    : "Other";
            MonitorRows.Add(new MonitorRowViewModel(
                row.ProcessName,
                row.DomainOrAddress,
                routeLabel,
                row.SourceAddress,
                row.Connections,
                row.Route));
        }

        RaisePropertyChanged(nameof(HasMonitorRows));
    }

    private void NotifyPendingChanged()
    {
        RaisePropertyChanged(nameof(PendingChangeCount));
        RaisePropertyChanged(nameof(HasPendingChanges));
        RaisePropertyChanged(nameof(PendingChangesBannerText));
        RaisePropertyChanged(nameof(TrayApplyBatchText));
        ApplyPendingChangesCommand.RaiseCanExecuteChanged();
        DiscardPendingChangesCommand.RaiseCanExecuteChanged();
    }

    private void ShowAlert(string title, string body, bool isError)
    {
        AlertBannerTitle = title;
        AlertBannerBody = body;
        IsAlertError = isError;
        HasAlertBanner = true;
    }

    private void NotifyHealStateChanged()
    {
        RaisePropertyChanged(nameof(HasHealBanner));
        RaisePropertyChanged(nameof(HealBannerTitle));
        RaisePropertyChanged(nameof(HealBannerBody));
        RaisePropertyChanged(nameof(HealActionButtonText));
        RaisePropertyChanged(nameof(HasLiveExitNodeBanner));
        RaisePropertyChanged(nameof(LiveExitNodeBannerTitle));
        RaisePropertyChanged(nameof(LiveExitNodeBannerBody));
        TrayStateChanged?.Invoke(this, EventArgs.Empty);
    }

    private void OnLanguageChanged()
    {
        suppressPropertyCallbacks = true;
        try
        {
            var currentMode = appState.MacHealMode;
            HealModes = BuildHealModeOptions();
            RaisePropertyChanged(nameof(HealModes));
            selectedHealMode = HealModes.FirstOrDefault(o => o.Mode == currentMode) ?? HealModes[1];
            RaisePropertyChanged(nameof(SelectedHealMode));

            var currentInterval = appState.RouteRefreshMinutes;
            RefreshIntervals = BuildRefreshIntervalOptions();
            RaisePropertyChanged(nameof(RefreshIntervals));
            selectedRefreshInterval = RefreshIntervals.FirstOrDefault(o => o.Minutes == currentInterval) ?? RefreshIntervals[1];
            RaisePropertyChanged(nameof(SelectedRefreshInterval));
        }
        finally
        {
            suppressPropertyCallbacks = false;
        }

        RefreshAiServiceRows();
        RefreshSharedDomainReferences();
        ApplyHealthSnapshot(healthSnapshot);
        RefreshUpdateUiState();
        RaisePropertyChanged(nameof(ToggleDomainsButtonText));
        RaisePropertyChanged(nameof(ProbeLatencyButtonText));
        RaisePropertyChanged(nameof(PendingChangesBannerText));
        RaisePropertyChanged(nameof(TrayApplyBatchText));
        RaisePropertyChanged(nameof(TrayTailscaleSummary));
        RefreshConfigOptions();
        RefreshLatencySummary();
        NotifyHealStateChanged();
    }

    private void OnBridgeExternalStateChanged(object? sender, EventArgs e)
    {
        Dispatcher.UIThread.Post(() =>
        {
            RefreshUpdateUiState();
            RefreshSoftwareRuleRows();
            TrayStateChanged?.Invoke(this, EventArgs.Empty);
        });
    }

    private void OnOsNetworkAddressChanged(object? sender, EventArgs e)
    {
        wakeMonitor.NotifyNetworkAddressChanged();
    }

    private void OnTrafficTimerTick(object? sender, EventArgs e)
    {
        SampleLightweightTraffic();
        healthPollTick++;
        if (healthPollTick >= 5)
        {
            healthPollTick = 0;
            _ = RefreshHealthAsync();
        }

        var trigger = wakeMonitor.OnTick(lastDefaultRouteInterface);
        if (trigger != HealTrigger.None)
        {
            _ = TriggerDriftCheckAsync(trigger);
        }
    }

    private ObservableCollection<HealModeOptionViewModel> BuildHealModeOptions() =>
        new([
            new HealModeOptionViewModel(MacHealMode.Off, Text.Get("settings.heal_mode_off")),
            new HealModeOptionViewModel(MacHealMode.Prompt, Text.Get("settings.heal_mode_prompt")),
            new HealModeOptionViewModel(MacHealMode.Auto, Text.Get("settings.heal_mode_auto"))
        ]);

    private ObservableCollection<RefreshIntervalOptionViewModel> BuildRefreshIntervalOptions() =>
        new([
            new RefreshIntervalOptionViewModel(5, Text.Get("settings.refresh_5m")),
            new RefreshIntervalOptionViewModel(10, Text.Get("settings.refresh_10m")),
            new RefreshIntervalOptionViewModel(30, Text.Get("settings.refresh_30m"))
        ]);

    private void OnMonitorTimerTick(object? sender, EventArgs e)
    {
        if (IsDetailedMonitorActive)
        {
            _ = RefreshMonitorOnceAsync();
        }
    }

    private void SyncDetailedMonitorTimer()
    {
        if (monitorTimer is null)
        {
            return;
        }

        if (IsDetailedMonitorActive)
        {
            if (!monitorTimer.IsEnabled)
            {
                monitorTimer.Start();
            }

            _ = RefreshMonitorOnceAsync();
        }
        else if (monitorTimer.IsEnabled)
        {
            monitorTimer.Stop();
        }
    }

    private PlatformUpdateUiState GetSafeUpdateState() => bridge.GetUpdateUiState(appState);

    private static double FormatMbpsAsMBps(double mbps) => Math.Max(0, mbps) / 8d;

    private static string ShortenPath(string path)
    {
        var directory = Path.GetDirectoryName(path);
        var fileName = Path.GetFileName(path);
        if (string.IsNullOrWhiteSpace(directory) || string.IsNullOrWhiteSpace(fileName))
        {
            return path;
        }

        return $"{directory}/.../{fileName}";
    }
}
