using Avalonia.Controls;
using FluentAssertions;
using WireguardSplitTunnel.Core.Models;
using WireguardSplitTunnel.Core.Services;
using WireguardSplitTunnel.UI.Abstractions;
using WireguardSplitTunnel.UI.ViewModels;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class MainShellViewModelTests
{
    [Fact]
    public void Init_HydratesFiveAiServicesAndSwitchesLanguageLive()
    {
        var bridge = new FakePlatformShellBridge();
        using var vm = new MainShellViewModel(bridge, enableBackgroundTimers: false);

        vm.AiServices.Select(service => service.Id)
            .Should().Equal("openai", "claude", "gemini", "grok", "perplexity");
        vm.AiServices.Single(service => service.Id == "openai").IsEnabled.Should().BeTrue();
        vm.AiServices.Single(service => service.Id == "grok").IsEnabled.Should().BeFalse();
        vm.Text.NavDashboard.Should().Be("首頁");

        var english = vm.Languages.Single(lang => lang.Code == "en");
        vm.SelectedLanguage = english;

        vm.Text.NavDashboard.Should().Be("Dashboard");
        bridge.LastSavedState?.UiLanguage.Should().Be("en");
    }

    [Fact]
    public async Task Connect_ZeroVerifiedRoutes_EntersRouteApplyFailedNotConnected()
    {
        var bridge = new FakePlatformShellBridge
        {
            VerifiedRouteCount = 0,
            ExpectedRouteCount = 10,
            TunnelUpAfterConnect = true
        };
        using var vm = new MainShellViewModel(bridge, enableBackgroundTimers: false);

        await vm.PrimaryConnectCommand.ExecuteAsync();

        vm.LifecycleState.Should().Be(ConnectionLifecycleState.RouteApplyFailed);
        vm.HasAlertBanner.Should().BeTrue();
    }

    [Fact]
    public async Task Connected_ServiceTogglesStageUntilSingleBatchApply()
    {
        var bridge = new FakePlatformShellBridge
        {
            VerifiedRouteCount = 10,
            ExpectedRouteCount = 10,
            TunnelUpAfterConnect = true
        };
        using var vm = new MainShellViewModel(bridge, enableBackgroundTimers: false);

        await vm.PrimaryConnectCommand.ExecuteAsync();
        vm.LifecycleState.Should().Be(ConnectionLifecycleState.Connected);

        vm.AiServices.Single(service => service.Id == "grok").IsEnabled = true;
        vm.AiServices.Single(service => service.Id == "perplexity").IsEnabled = true;

        bridge.ApplyBatchCalls.Should().Be(0);
        vm.HasPendingChanges.Should().BeTrue();
        vm.PendingChangeCount.Should().Be(2);

        await vm.ApplyPendingChangesCommand.ExecuteAsync();

        bridge.ApplyBatchCalls.Should().Be(1);
        vm.HasPendingChanges.Should().BeFalse();

        // Now verify Discard reverts staged toggles.
        vm.AiServices.Single(service => service.Id == "claude").IsEnabled = false;
        vm.HasPendingChanges.Should().BeTrue();
        vm.DiscardPendingChangesCommand.Execute(null);
        vm.HasPendingChanges.Should().BeFalse();
        vm.AiServices.Single(service => service.Id == "claude").IsEnabled.Should().BeTrue();
    }

    [Fact]
    public void DetailedMonitorActivation_FollowsMonitorTabAndWindowVisibility()
    {
        var bridge = new FakePlatformShellBridge();
        using var vm = new MainShellViewModel(bridge, enableBackgroundTimers: false);

        vm.IsDetailedMonitorActive.Should().BeFalse();

        vm.SelectedTabIndex = 2;
        vm.IsDetailedMonitorActive.Should().BeTrue();

        vm.SetMainWindowVisible(false);
        vm.IsDetailedMonitorActive.Should().BeFalse();

        vm.SetMainWindowVisible(true);
        vm.IsDetailedMonitorActive.Should().BeTrue();

        vm.SelectedTabIndex = 0;
        vm.IsDetailedMonitorActive.Should().BeFalse();
    }

    [Fact]
    public async Task DriftCheck_MacPromptModeShowsBannerAndManualHealRepairs()
    {
        var bridge = new FakePlatformShellBridge
        {
            VerifiedRouteCount = 10,
            ExpectedRouteCount = 10,
            TunnelUpAfterConnect = true,
            PendingDrift = new RouteDriftReport(
                false,
                ["198.51.100.2", "198.51.100.3"],
                [new ManagedRouteEntry("chatgpt.com", "203.0.113.9", "utun6")],
                [])
        };
        using var vm = new MainShellViewModel(bridge, enableBackgroundTimers: false);

        await vm.PrimaryConnectCommand.ExecuteAsync();
        await vm.TriggerDriftCheckAsync(HealTrigger.Wake);

        vm.HasHealBanner.Should().BeTrue();
        bridge.RepairCalls.Should().Be(0);

        await vm.HealRoutesCommand.ExecuteAsync();
        bridge.RepairCalls.Should().Be(1);
        vm.HasHealBanner.Should().BeFalse();
    }

    [Fact]
    public async Task DriftCheck_MacAutoMode_AutoRepairsOnWakeAndUpdateButtonReflectsBridge()
    {
        var bridge = new FakePlatformShellBridge
        {
            VerifiedRouteCount = 10,
            ExpectedRouteCount = 10,
            TunnelUpAfterConnect = true,
            CanInstallUpdate = true,
            PendingDrift = new RouteDriftReport(false, ["198.51.100.2"], [], [])
        };
        using var vm = new MainShellViewModel(bridge, enableBackgroundTimers: false);
        vm.CanInstallMacUpdate.Should().BeTrue();
        vm.SelectedHealMode = vm.HealModes.Single(m => m.Mode == MacHealMode.Auto);

        await vm.PrimaryConnectCommand.ExecuteAsync();
        await vm.TriggerDriftCheckAsync(HealTrigger.Wake);

        bridge.RepairCalls.Should().Be(1);
        await vm.InstallUpdateCommand.ExecuteAsync();
        bridge.InstallUpdateCalls.Should().Be(1);
    }

    [Fact]
    public async Task Profiles_ProbeConnectFastestAndLiveSwitchWork()
    {
        var bridge = new FakePlatformShellBridge
        {
            TunnelUpAfterConnect = true,
            VerifiedRouteCount = 5,
            ExpectedRouteCount = 5,
            Configs = ["/tmp/hk.conf", "/tmp/jp.conf"],
            LatencyResults =
            [
                new ProfileLatencyResult("/tmp/hk.conf", true, 90),
                new ProfileLatencyResult("/tmp/jp.conf", true, 28)
            ]
        };
        using var vm = new MainShellViewModel(bridge, enableBackgroundTimers: false);

        await vm.ConnectFastestProfileCommand.ExecuteAsync();
        bridge.LastSwitchedPath.Should().Be("/tmp/jp.conf");
        vm.HasActiveProfileBanner.Should().BeTrue();
        vm.ActiveProfileDisplayName.Should().Be("jp");
        vm.SelectedConfig?.Path.Should().Be("/tmp/jp.conf");
        vm.HasLatencySummary.Should().BeTrue();
        vm.HasReachableLatencyResults.Should().BeTrue();
        vm.LatencyTopFastestText.Should().Contain("jp 28 ms").And.Contain("hk 90 ms");

        // Edit metadata for HK and mark favorite.
        var hkRow = vm.ManagedProfiles.Single(p => p.ConfigPath == "/tmp/hk.conf");
        hkRow.DisplayName = "Hong Kong Home";
        hkRow.IsFavorite = true;
        vm.ConfigOptions[0].DisplayName.Should().Be("Hong Kong Home");
    }

    [Fact]
    public async Task ConnectFastest_ReusesFreshProbeResultsWithoutReProbing()
    {
        var bridge = new FakePlatformShellBridge
        {
            TunnelUpAfterConnect = true,
            VerifiedRouteCount = 5,
            ExpectedRouteCount = 5,
            Configs = ["/tmp/hk.conf", "/tmp/jp.conf"],
            LatencyResults =
            [
                new ProfileLatencyResult("/tmp/hk.conf", true, 90),
                new ProfileLatencyResult("/tmp/jp.conf", true, 28)
            ]
        };
        using var vm = new MainShellViewModel(bridge, enableBackgroundTimers: false);

        await vm.ProbeLatenciesCommand.ExecuteAsync();
        bridge.ProbeCalls.Should().Be(1);
        vm.ShowLatencySummaryResult.Should().BeTrue();
        vm.LatencyTopFastestText.Should().Contain("jp 28 ms");

        await vm.ConnectFastestProfileCommand.ExecuteAsync();
        bridge.ProbeCalls.Should().Be(1);
        bridge.LastSwitchedPath.Should().Be("/tmp/jp.conf");
        vm.HasActiveProfileBanner.Should().BeTrue();
        vm.ActiveProfileDisplayName.Should().Be("jp");
    }

    private sealed class FakePlatformShellBridge : IPlatformShellBridge
    {
        public bool TunnelUpAfterConnect { get; set; }
        public int ExpectedRouteCount { get; set; }
        public int VerifiedRouteCount { get; set; }
        public int ApplyBatchCalls { get; private set; }
        public int RepairCalls { get; private set; }
        public int InstallUpdateCalls { get; private set; }
        public int ProbeCalls { get; private set; }
        public bool CanInstallUpdate { get; set; }
        public string? LastSwitchedPath { get; private set; }
        public IReadOnlyList<string> Configs { get; set; } = ["/tmp/hk.conf"];
        public IReadOnlyList<ProfileLatencyResult> LatencyResults { get; set; } = [];
        public RouteDriftReport PendingDrift { get; set; } = RouteDriftReport.Clean;
        public AppState? LastSavedState { get; private set; }
        private bool tunnelUp;

        public UiPlatformKind Platform => UiPlatformKind.MacOS;
        public string PlatformEngineBadge => "macOS · wg-quick";
        public string DefaultConfigDirectoryDisplay => "/opt/homebrew/etc/wireguard";
        public bool SupportsConfigTest => false;
        public bool SupportsSoftwareRules => false;
        public bool SupportsSilentRouteRepair => false;
        public bool SupportsInAppInstall => true;

        public event EventHandler? ExternalStateChanged
        {
            add { }
            remove { }
        }

        public AppState LoadInitialState() =>
            new([], new Dictionary<string, List<string>>(), []);

        public void SaveState(AppState state) => LastSavedState = state;

        public AppState RollbackToAppliedState(AppState currentState) => currentState;

        public IReadOnlyList<string> DiscoverConfigPaths(AppState state) => Configs;

        public Task<string?> PickConfigFileAsync(TopLevel? topLevel, AppState state) => Task.FromResult<string?>(null);

        public Task<string?> PickCustomConfigFolderAsync(TopLevel? topLevel, AppState state) => Task.FromResult<string?>(null);

        public string? GetActiveManagedInterface(AppState state) => tunnelUp ? "utun6" : null;

        public Task<SplitTunnelHealthInput> ProbeHealthInputAsync(
            AppState state,
            bool isConnecting,
            bool isVerifying,
            bool isDisconnecting,
            CancellationToken cancellationToken) =>
            Task.FromResult(new SplitTunnelHealthInput(
                IsConnecting: isConnecting,
                IsVerifying: isVerifying,
                IsDisconnecting: isDisconnecting,
                ManagedInterfaceName: tunnelUp ? "utun6" : null,
                ManagedInterfaceUp: tunnelUp,
                ExpectedRouteCount: ExpectedRouteCount,
                VerifiedRouteCount: VerifiedRouteCount,
                TunnelPingMs: tunnelUp ? 25 : null,
                DefaultRouteInterface: "en0",
                TailscaleInterfaceDetected: true));

        public Task<PlatformOperationOutcome> ConnectAiSplitTunnelAsync(
            AppState state,
            string selectedConfigPath,
            CancellationToken cancellationToken)
        {
            tunnelUp = TunnelUpAfterConnect;
            return Task.FromResult(new PlatformOperationOutcome(true, false, "connected", state));
        }

        public Task<PlatformOperationOutcome> DisconnectAsync(AppState state, CancellationToken cancellationToken)
        {
            tunnelUp = false;
            return Task.FromResult(new PlatformOperationOutcome(true, false, "disconnected", state));
        }

        public Task<PlatformOperationOutcome> ApplyPendingSplitRoutesAsync(AppState state, CancellationToken cancellationToken)
        {
            ApplyBatchCalls++;
            return Task.FromResult(new PlatformOperationOutcome(true, false, "applied", state));
        }

        public Task<PlatformOperationOutcome> ForceRepairNetworkAsync(AppState state, CancellationToken cancellationToken) =>
            DisconnectAsync(state, cancellationToken);

        public Task<PlatformOperationOutcome> EnableFullTunnelAsync(AppState state, string selectedConfigPath, CancellationToken cancellationToken) =>
            Task.FromResult(new PlatformOperationOutcome(false, false, "blocked", state));

        public Task<NetworkMonitorSnapshot> CaptureDetailedMonitorAsync(AppState state, CancellationToken cancellationToken) =>
            Task.FromResult(new NetworkMonitorSnapshot(
                DateTimeOffset.UtcNow,
                "utun6",
                tunnelUp,
                new NetworkTrafficSummary("utun6", "WG", tunnelUp, 0, 0, 0, 0),
                new NetworkTrafficSummary("en0", "Wi-Fi", true, 0, 0, 0, 0),
                new NetworkQualitySnapshot(
                    NetworkLatencyWindow.Unavailable("VPN", "1.1.1.1"),
                    NetworkLatencyWindow.Unavailable("Normal", "Gateway")),
                [],
                []));

        public IReadOnlyList<PlatformSoftwareRuleRow> GetSoftwareRuleRows(AppState state) => [];

        public Task<PlatformOperationOutcome> AddSoftwareRuleFromPickerAsync(TopLevel? topLevel, AppState state, CancellationToken cancellationToken) =>
            Task.FromResult(new PlatformOperationOutcome(false, false, "unsupported", state));

        public Task<PlatformOperationOutcome> ToggleSoftwareRuleAsync(AppState state, string ruleId, bool enabled, bool includeSubprocesses, CancellationToken cancellationToken) =>
            Task.FromResult(new PlatformOperationOutcome(false, false, "unsupported", state));

        public Task<PlatformOperationOutcome> RemoveSoftwareRuleAsync(AppState state, string ruleId, CancellationToken cancellationToken) =>
            Task.FromResult(new PlatformOperationOutcome(false, false, "unsupported", state));

        public Task<PlatformOperationOutcome> RunConfigTestAsync(TopLevel? topLevel, AppState state, string selectedConfigPath, CancellationToken cancellationToken) =>
            Task.FromResult(new PlatformOperationOutcome(false, false, "unsupported", state));

        public PlatformUpdateUiState GetUpdateUiState(AppState state) =>
            new(true, false, false, true, true, "Up to date", "OK", CanInstallUpdate: CanInstallUpdate);

        public Task SetAutoUpdateEnabledAsync(AppState state, bool enabled) => Task.CompletedTask;

        public Task CheckForUpdatesAsync(AppState state) => Task.CompletedTask;

        public Task<RouteDriftReport> DetectAiRouteDriftAsync(AppState state, CancellationToken cancellationToken) =>
            Task.FromResult(PendingDrift);

        public Task<PlatformOperationOutcome> RepairAiRoutesAsync(AppState state, RouteDriftReport report, CancellationToken cancellationToken)
        {
            RepairCalls++;
            PendingDrift = RouteDriftReport.Clean;
            return Task.FromResult(new PlatformOperationOutcome(true, false, "repaired", state));
        }

        public Task<PlatformOperationOutcome> InstallUpdateAsync(AppState state, CancellationToken cancellationToken)
        {
            InstallUpdateCalls++;
            return Task.FromResult(new PlatformOperationOutcome(true, false, "installing", state));
        }

        public Task<IReadOnlyList<ProfileLatencyResult>> ProbeProfileLatenciesAsync(
            IReadOnlyList<string> configPaths,
            CancellationToken cancellationToken)
        {
            ProbeCalls++;
            return Task.FromResult(LatencyResults);
        }

        public Task<PlatformOperationOutcome> SwitchActiveProfileAsync(
            AppState state,
            string targetConfigPath,
            CancellationToken cancellationToken)
        {
            LastSwitchedPath = targetConfigPath;
            tunnelUp = TunnelUpAfterConnect;
            return Task.FromResult(new PlatformOperationOutcome(true, false, "switched", state with { SelectedTunnelConfigPath = targetConfigPath }));
        }
    }
}
