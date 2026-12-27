using System.Diagnostics;
using System.Net.Http.Headers;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.Versioning;
using System.Text;
using Avalonia.Controls;
using Avalonia.Platform.Storage;
using WireguardSplitTunnel.Core.Models;
using WireguardSplitTunnel.Core.Platform;
using WireguardSplitTunnel.Core.Services;
using WireguardSplitTunnel.Core.Updates;
using WireguardSplitTunnel.UI.Abstractions;

namespace WireguardSplitTunnel.MacApp.Services;

[SupportedOSPlatform("macos")]
public sealed class MacPlatformShellBridge : IPlatformShellBridge
{
    private const string LatestReleaseApiUrl = "https://api.github.com/repos/radmanyeung/wireguard-switch/releases/latest";
    private const string MacInstallCommand =
        "curl -fsSL https://raw.githubusercontent.com/radmanyeung/wireguard-switch/main/scripts/install-mac.sh | bash";

    private readonly string dataDirectory;
    private readonly Func<AppState> loadInitialState;
    private readonly Action<AppState> saveState;
    private readonly Func<AppState, AppState> rollbackState;
    private readonly Action? requestCleanExitForUpdate;
    private readonly IDomainResolver resolver = new SystemDomainResolver();
    private readonly ITunnelControlService tunnelControl = new TunnelControlService();
    private readonly IRouteService routeService = new RouteService();
    private readonly INetworkMonitorService networkMonitorService = new SystemNetworkMonitorService();
    private readonly TunnelStallDetector stallDetector = new();
    private readonly HttpClient httpClient;

    private DateTimeOffset lastPingAt = DateTimeOffset.MinValue;
    private DateTimeOffset lastDnsProbeAt = DateTimeOffset.MinValue;
    private int pingTargetIndex;
    private double? lastTunnelPingMs;
    private bool lastSourceProbeTimedOut;
    private bool lastTunnelStalled;
    private bool? lastDnsResolutionHealthy;
    private bool lastStaleVpnDnsDetected;
    private bool lastMagicDnsMissing;
    private RouteDriftReport? lastDriftReport;
    private MacReleaseCandidate? latestReleaseCandidate;
    private bool canInstallUpdate;
    private bool installInProgress;
    private string updateBadgeText = "v" + VersionDisplay.FromAssembly(Assembly.GetExecutingAssembly()).TrimStart('v');
    private string updateStatusText = "Click Check Now to query GitHub Releases.";
    private bool updateChecking;

    public MacPlatformShellBridge(
        string dataDirectory,
        Func<AppState> loadInitialState,
        Action<AppState> saveState,
        Func<AppState, AppState> rollbackState,
        Action? requestCleanExitForUpdate = null)
    {
        this.dataDirectory = dataDirectory;
        this.loadInitialState = loadInitialState;
        this.saveState = saveState;
        this.rollbackState = rollbackState;
        this.requestCleanExitForUpdate = requestCleanExitForUpdate;
        var handler = new HttpClientHandler { AllowAutoRedirect = false };
        httpClient = new HttpClient(handler) { Timeout = TimeSpan.FromSeconds(15) };
        httpClient.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("WireguardSplitTunnel", "0.5.0"));
    }

    public UiPlatformKind Platform => UiPlatformKind.MacOS;
    public string PlatformEngineBadge => "macOS · wg-quick";
    public string DefaultConfigDirectoryDisplay => "/opt/homebrew/etc/wireguard";
    public bool SupportsConfigTest => false;
    public bool SupportsSoftwareRules => false;
    public bool SupportsSilentRouteRepair => false;
    public bool SupportsInAppInstall => true;

    public event EventHandler? ExternalStateChanged;

    public AppState LoadInitialState() => loadInitialState();

    public void SaveState(AppState state) => saveState(state);

    public AppState RollbackToAppliedState(AppState currentState) => rollbackState(currentState);

    public IReadOnlyList<string> DiscoverConfigPaths(AppState state) =>
        WireguardConfigCatalog.DiscoverConfigPaths(
            WireguardConfigCatalog.GetEffectiveConfigDirectories(state.CustomConfigDirectories));

    public async Task<string?> PickConfigFileAsync(TopLevel? topLevel, AppState state)
    {
        if (topLevel is null)
        {
            return null;
        }

        var initialFolder = await ResolveInitialFolderAsync(topLevel, state);
        var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Select WireGuard config",
            AllowMultiple = false,
            SuggestedStartLocation = initialFolder,
            FileTypeFilter =
            [
                new FilePickerFileType("WireGuard config") { Patterns = ["*.conf"] },
                new FilePickerFileType("All files") { Patterns = ["*"] }
            ]
        });

        return files.Count == 0 ? null : files[0].Path.LocalPath;
    }

    public async Task<string?> PickCustomConfigFolderAsync(TopLevel? topLevel, AppState state)
    {
        if (topLevel is null)
        {
            return null;
        }

        var folders = await topLevel.StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = "Select extra folder to scan for WireGuard configs",
            AllowMultiple = false
        });

        return folders.Count == 0 ? null : folders[0].Path.LocalPath;
    }

    public string? GetActiveManagedInterface(AppState state) =>
        MacManagedTunnelInterfaceResolver.TryGetManagedInterface(state.ActiveRawTunnelName);

    public async Task<SplitTunnelHealthInput> ProbeHealthInputAsync(
        AppState state,
        bool isConnecting,
        bool isVerifying,
        bool isDisconnecting,
        CancellationToken cancellationToken)
    {
        var managedIface = GetActiveManagedInterface(state);
        var managedUp = !string.IsNullOrWhiteSpace(managedIface);
        var defaultRoute = await DefaultRouteInspector.GetDefaultRouteInterfaceAsync(cancellationToken);
        var tailscaleDetected = DetectTailscaleInterface(managedIface);

        var expectedIps = state.ManagedRouteSnapshot
            .Where(entry => !string.IsNullOrWhiteSpace(entry.IpAddress))
            .Select(entry => entry.IpAddress)
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        var verifiedCount = 0;
        var missingCount = 0;
        if (managedUp && expectedIps.Length > 0)
        {
            try
            {
                var netstat = await MacAdminShell.RunAsync("/usr/sbin/netstat", "-rn -f inet", cancellationToken);
                if (netstat.ExitCode == 0)
                {
                    verifiedCount = MacNetstatRouteVerifier.CountVerifiedHostRoutes(
                        netstat.StandardOutput,
                        managedIface!,
                        expectedIps);
                    missingCount = Math.Max(0, expectedIps.Length - verifiedCount);
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch
            {
                verifiedCount = 0;
                missingCount = expectedIps.Length;
            }

            var pingAttempted = false;
            var pingSucceeded = false;
            if (DateTimeOffset.UtcNow - lastPingAt >= TimeSpan.FromSeconds(10))
            {
                lastPingAt = DateTimeOffset.UtcNow;
                pingAttempted = true;
                pingSucceeded = await ProbeTunnelPingAsync(managedIface!, expectedIps, cancellationToken);
            }

            var rxBytes = ReadInterfaceRxBytes(managedIface!);
            var stallResult = stallDetector.EvaluateMacSample(pingAttempted, pingSucceeded, rxBytes, DateTimeOffset.UtcNow);
            lastTunnelStalled = stallResult.IsStalled;
        }
        else if (!managedUp)
        {
            lastTunnelPingMs = null;
            lastSourceProbeTimedOut = false;
            lastTunnelStalled = false;
            stallDetector.Reset();
        }

        if (DateTimeOffset.UtcNow - lastDnsProbeAt >= TimeSpan.FromSeconds(15))
        {
            lastDnsProbeAt = DateTimeOffset.UtcNow;
            await ProbeDnsHealthAsync(state, tailscaleDetected, cancellationToken);
        }

        return new SplitTunnelHealthInput(
            IsConnecting: isConnecting,
            IsVerifying: isVerifying,
            IsDisconnecting: isDisconnecting,
            ManagedInterfaceName: managedIface,
            ManagedInterfaceUp: managedUp,
            ExpectedRouteCount: expectedIps.Length,
            VerifiedRouteCount: verifiedCount,
            TunnelPingMs: lastTunnelPingMs,
            SourceProbeTimedOut: lastSourceProbeTimedOut,
            DefaultRouteInterface: defaultRoute,
            TailscaleInterfaceDetected: tailscaleDetected,
            HasPendingDnsCleanupDebt: state.RawTunnelDnsCleanupDebt is not null,
            TunnelStalled: lastTunnelStalled,
            DnsResolutionHealthy: lastDnsResolutionHealthy,
            StaleVpnDnsDetected: lastStaleVpnDnsDetected,
            MagicDnsExpectedButMissing: lastMagicDnsMissing,
            MissingRouteCount: missingCount,
            PendingNewIpCount: lastDriftReport?.NewIpCount ?? 0);
    }

    public async Task<PlatformOperationOutcome> ConnectAiSplitTunnelAsync(
        AppState state,
        string selectedConfigPath,
        CancellationToken cancellationToken)
    {
        var initialized = AiSplitStateService.EnsureInitialized(state);
        var discoveredConfigs = DiscoverConfigPaths(initialized);
        var defaultRoute = await DefaultRouteInspector.GetDefaultRouteInterfaceAsync(cancellationToken);
        var startPlan = MacQuickStartService.PlanStart(defaultRoute, selectedConfigPath, discoveredConfigs);
        if (startPlan.Status != MacQuickStartStatus.Success || string.IsNullOrWhiteSpace(startPlan.SelectedConfigPath))
        {
            return new PlatformOperationOutcome(false, false, startPlan.Message, initialized);
        }

        var configPath = startPlan.SelectedConfigPath;
        var updated = initialized with { SelectedTunnelConfigPath = configPath };

        // Resolve AI domain IPs before elevating so tunnel up + routes run in ONE password prompt.
        var enabledRules = updated.DomainRules
            .Where(rule => rule.Enabled && rule.Mode == DomainRouteMode.UseWireGuard)
            .ToList();
        var coordinator = new RuleResolutionCoordinator(resolver);
        var resolvedRules = await coordinator.ResolveEnabledRulesAsync(enabledRules, cancellationToken);

        var splitConfigPath = MacSplitTunnelConfigService.WriteSplitTunnelConfig(configPath, dataDirectory);
        updated = updated with { ActiveSplitTunnelConfigPath = splitConfigPath };
        saveState(updated);

        var plan = DomainRouteApplyPlanner.Build(
            updated.ManagedRouteSnapshot,
            resolvedRules,
            MacSplitTunnelConfigService.SplitTunnelName);
        var targetIps = resolvedRules
            .SelectMany(rule => rule.ResolvedIps)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        var staleIps = plan.ToRemove
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        var batchResult = await MacBatchedSplitStartService.StartAndApplyRoutesAsync(
            splitConfigPath,
            targetIps,
            staleIps,
            "WireGuard Switch needs to start the AI split tunnel and apply routes",
            cancellationToken);

        if (!batchResult.Succeeded || string.IsNullOrWhiteSpace(batchResult.InterfaceName))
        {
            var friendly = MacErrorPresenter.ToFriendly(batchResult.ErrorMessage);
            return new PlatformOperationOutcome(false, batchResult.Cancelled, friendly, updated);
        }

        var iface = batchResult.InterfaceName;
        var finalSnapshot = DomainRouteApplyPlanner.Build(
            updated.ManagedRouteSnapshot,
            resolvedRules,
            iface).Snapshot.ToList();

        ResolutionStateUpdater.Apply(updated, resolvedRules);
        updated = updated with { ManagedRouteSnapshot = finalSnapshot };
        saveState(updated);
        SaveAppliedSnapshot(updated);
        lastPingAt = DateTimeOffset.MinValue;
        lastTunnelStalled = false;
        lastDriftReport = null;
        stallDetector.Reset();

        return new PlatformOperationOutcome(
            true,
            false,
            $"AI split tunnel active on {iface} ({batchResult.AppliedRouteCount} routes applied in 1 prompt).",
            updated);
    }

    public async Task<PlatformOperationOutcome> DisconnectAsync(
        AppState state,
        CancellationToken cancellationToken)
    {
        var splitConfigPath = Path.Combine(dataDirectory, MacSplitTunnelConfigService.SplitTunnelConfigFileName);
        var targets = MacTunnelDisablePlanner.BuildTargets(
            File.Exists(splitConfigPath) ? splitConfigPath : null,
            state.ActiveRawTunnelName,
            state.SelectedTunnelConfigPath);
        var managedRoutes = state.ManagedRouteSnapshot.ToList();
        if (targets.Count == 0 && managedRoutes.Count == 0 && state.RawTunnelDnsCleanupDebt is null)
        {
            return new PlatformOperationOutcome(true, false, "Nothing to disconnect.", state);
        }

        var rawTunnelName = state.ActiveRawTunnelName;
        var splitTarget = targets.FirstOrDefault(target =>
            string.Equals(target, splitConfigPath, StringComparison.OrdinalIgnoreCase));
        var rawTarget = targets.FirstOrDefault(target =>
            !string.IsNullOrWhiteSpace(rawTunnelName)
            && string.Equals(target, rawTunnelName, StringComparison.OrdinalIgnoreCase));
        var additionalTargets = targets
            .Where(target =>
                !string.Equals(target, splitTarget, StringComparison.OrdinalIgnoreCase)
                && !string.Equals(target, rawTarget, StringComparison.OrdinalIgnoreCase))
            .ToList();

        var request = new MacCleanupRequest
        {
            SplitConfigPath = splitTarget,
            RawTunnelName = rawTarget,
            AdditionalTunnelTargets = additionalTargets,
            ManagedRoutesToRemove = managedRoutes,
            DnsRestorePlan = await BuildDnsRestorePlanAsync(state, cancellationToken)
        };
        var result = await MacExitCleanupService.RunAsync(
            request,
            "WireGuard Switch needs to stop the AI split tunnel and restore routes",
            cancellationToken);

        var journalPath = state.RawTunnelDnsCleanupDebt?.JournalPath;
        var reduced = MacCleanupStateReducer.Apply(state, request, result);
        saveState(reduced);
        if (reduced.RawTunnelDnsCleanupDebt is null)
        {
            MacDnsJournalService.TryDeleteJournal(journalPath);
        }

        lastTunnelPingMs = null;
        lastSourceProbeTimedOut = false;
        lastTunnelStalled = false;
        lastDriftReport = null;
        stallDetector.Reset();
        return new PlatformOperationOutcome(
            !result.Cancelled && result.BatchCompleted,
            result.Cancelled,
            result.Cancelled ? "Cleanup cancelled; remaining state kept for retry." : "Disconnected and restored routes.",
            reduced);
    }

    public async Task<PlatformOperationOutcome> ApplyPendingSplitRoutesAsync(
        AppState state,
        CancellationToken cancellationToken)
    {
        var iface = GetActiveManagedInterface(state);
        if (string.IsNullOrWhiteSpace(iface))
        {
            return new PlatformOperationOutcome(false, false, "No active wgst-split tunnel detected.", state);
        }

        var initialized = AiSplitStateService.EnsureInitialized(state);
        var enabledRules = initialized.DomainRules
            .Where(rule => rule.Enabled && rule.Mode == DomainRouteMode.UseWireGuard)
            .ToList();
        var coordinator = new RuleResolutionCoordinator(resolver);
        var resolvedRules = await coordinator.ResolveEnabledRulesAsync(enabledRules, cancellationToken);
        var plan = DomainRouteApplyPlanner.Build(initialized.ManagedRouteSnapshot, resolvedRules, iface);

        try
        {
            await routeService.ApplyAsync(iface, plan.ToAdd, plan.ToRemove, cancellationToken);
        }
        catch (Exception ex)
        {
            return new PlatformOperationOutcome(false, ex.Message.Contains("User canceled", StringComparison.OrdinalIgnoreCase), MacErrorPresenter.ToFriendly(ex.Message), initialized);
        }

        ResolutionStateUpdater.Apply(initialized, resolvedRules);
        var updated = initialized with { ManagedRouteSnapshot = plan.Snapshot.ToList() };
        saveState(updated);
        SaveAppliedSnapshot(updated);
        return new PlatformOperationOutcome(
            true,
            false,
            $"Applied +{plan.ToAdd.Count} / -{plan.ToRemove.Count} AI routes on {iface} in 1 batch.",
            updated);
    }

    public async Task<PlatformOperationOutcome> ForceRepairNetworkAsync(
        AppState state,
        CancellationToken cancellationToken) =>
        await DisconnectAsync(state, cancellationToken);

    public async Task<PlatformOperationOutcome> EnableFullTunnelAsync(
        AppState state,
        string selectedConfigPath,
        CancellationToken cancellationToken)
    {
        if (string.IsNullOrWhiteSpace(selectedConfigPath) || !File.Exists(selectedConfigPath))
        {
            return new PlatformOperationOutcome(false, false, "Select a valid WireGuard .conf file first.", state);
        }

        var defaultRoute = await DefaultRouteInspector.GetDefaultRouteInterfaceAsync(cancellationToken);
        if (DefaultRouteInspector.IsVpnInterface(defaultRoute))
        {
            return new PlatformOperationOutcome(
                false,
                false,
                $"Another VPN or Tailscale Exit Node owns the default route ({defaultRoute}).",
                state);
        }

        if (state.RawTunnelDnsCleanupDebt is not null)
        {
            return new PlatformOperationOutcome(
                false,
                false,
                "DNS cleanup from a previous full tunnel is still pending. Run Force Repair first.",
                state);
        }

        var rawTunnelName = WireguardConfigCatalog.GetTunnelName(selectedConfigPath);
        var configText = await File.ReadAllTextAsync(selectedConfigPath, cancellationToken);
        MacRawTunnelDnsCleanupDebt? dnsDebt = null;
        string? dnsJournalPath = null;
        if (MacSplitTunnelConfigService.ExtractDnsServers(configText).Count > 0)
        {
            dnsJournalPath = MacDnsJournalService.CreateJournalPath(dataDirectory);
            dnsDebt = MacDnsRepairService.CreatePendingCleanupDebt(rawTunnelName, selectedConfigPath, configText, dnsJournalPath);
        }

        var updated = state with
        {
            ActiveRawTunnelName = rawTunnelName,
            RawTunnelDnsCleanupDebt = dnsDebt
        };
        saveState(updated);

        try
        {
            await tunnelControl.InstallAndStartAsync(selectedConfigPath, dnsJournalPath, cancellationToken);
        }
        catch (Exception ex)
        {
            return new PlatformOperationOutcome(false, ex.Message.Contains("User canceled", StringComparison.OrdinalIgnoreCase), MacErrorPresenter.ToFriendly(ex.Message), updated);
        }

        if (dnsDebt is not null && dnsJournalPath is not null)
        {
            try
            {
                var journalContent = await File.ReadAllTextAsync(dnsJournalPath, cancellationToken);
                updated = updated with
                {
                    RawTunnelDnsCleanupDebt = MacDnsJournalService.RecoverDebt(
                        dnsDebt,
                        journalContent,
                        MacTunnelNameResolver.GetExactMappingPresence(rawTunnelName))
                };
                saveState(updated);
            }
            catch
            {
                // Keep journal path for startup recovery.
            }
        }

        return new PlatformOperationOutcome(true, false, $"Full tunnel '{rawTunnelName}' enabled.", updated);
    }

    public Task<NetworkMonitorSnapshot> CaptureDetailedMonitorAsync(
        AppState state,
        CancellationToken cancellationToken) =>
        networkMonitorService.CaptureAsync(state, GetActiveManagedInterface(state), cancellationToken);

    public IReadOnlyList<PlatformSoftwareRuleRow> GetSoftwareRuleRows(AppState state) => [];

    public Task<PlatformOperationOutcome> AddSoftwareRuleFromPickerAsync(TopLevel? topLevel, AppState state, CancellationToken cancellationToken) =>
        Task.FromResult(new PlatformOperationOutcome(false, false, "Per-app routing on macOS requires an Apple Network Extension entitlement.", state));

    public Task<PlatformOperationOutcome> ToggleSoftwareRuleAsync(AppState state, string ruleId, bool enabled, bool includeSubprocesses, CancellationToken cancellationToken) =>
        Task.FromResult(new PlatformOperationOutcome(false, false, "Per-app routing is unavailable on macOS.", state));

    public Task<PlatformOperationOutcome> RemoveSoftwareRuleAsync(AppState state, string ruleId, CancellationToken cancellationToken) =>
        Task.FromResult(new PlatformOperationOutcome(false, false, "Per-app routing is unavailable on macOS.", state));

    public Task<PlatformOperationOutcome> RunConfigTestAsync(TopLevel? topLevel, AppState state, string selectedConfigPath, CancellationToken cancellationToken) =>
        Task.FromResult(new PlatformOperationOutcome(false, false, "NordVPN Config Test is currently Windows-only.", state));

    public PlatformUpdateUiState GetUpdateUiState(AppState state) =>
        new(
            IsSupported: true,
            IsAutoUpdateConfigurable: false,
            AutoUpdateEnabled: false,
            IsInteractive: !updateChecking && !installInProgress,
            CheckButtonEnabled: !updateChecking && !installInProgress,
            BadgeText: updateBadgeText,
            StatusText: updateStatusText,
            CanInstallUpdate: canInstallUpdate && latestReleaseCandidate is not null,
            InstallInProgress: installInProgress);

    public Task SetAutoUpdateEnabledAsync(AppState state, bool enabled) => Task.CompletedTask;

    public async Task CheckForUpdatesAsync(AppState state)
    {
        if (updateChecking || installInProgress)
        {
            return;
        }

        updateChecking = true;
        canInstallUpdate = false;
        latestReleaseCandidate = null;
        updateStatusText = "Checking GitHub Releases...";
        ExternalStateChanged?.Invoke(this, EventArgs.Empty);

        try
        {
            using var response = await httpClient.GetAsync(LatestReleaseApiUrl);
            if (!response.IsSuccessStatusCode)
            {
                updateBadgeText = "Check failed";
                updateStatusText = $"GitHub API returned {(int)response.StatusCode}.";
                return;
            }

            var json = await response.Content.ReadAsStringAsync();
            var currentRaw = VersionDisplay.FromAssembly(Assembly.GetExecutingAssembly()).TrimStart('v', 'V');
            if (!SemanticVersion.TryParseNormalized(currentRaw, out var current))
            {
                updateBadgeText = "Unknown";
                updateStatusText = "Unable to parse current version.";
                return;
            }

            var parsed = GitHubReleaseAssetParser.ParseLatestMacRelease(json, current);
            if (!parsed.Succeeded)
            {
                updateBadgeText = parsed.LatestVersion is not null ? $"Check {parsed.LatestVersion}" : "Check failed";
                updateStatusText = $"{parsed.ErrorMessage} Manual upgrade: {MacInstallCommand}";
                return;
            }

            if (!parsed.IsUpdateAvailable || parsed.Candidate is null)
            {
                updateBadgeText = "Up to date";
                updateStatusText = $"Running latest version (v{currentRaw}).";
                return;
            }

            latestReleaseCandidate = parsed.Candidate;
            var installCheck = MacSelfUpdatePlanner.ValidateInstallTarget(Environment.ProcessPath);
            if (installCheck.IsValid)
            {
                canInstallUpdate = true;
                updateBadgeText = $"Update {parsed.Candidate.TagName}";
                updateStatusText = $"New release {parsed.Candidate.TagName} ready (SHA-256 verified). Click Install Update.";
            }
            else
            {
                canInstallUpdate = false;
                updateBadgeText = $"Update {parsed.Candidate.TagName}";
                updateStatusText = $"New release {parsed.Candidate.TagName} available. {installCheck.ErrorMessage} Run: {MacInstallCommand}";
            }
        }
        catch (Exception ex)
        {
            updateBadgeText = "Offline";
            updateStatusText = $"Unable to check updates: {ex.Message}";
        }
        finally
        {
            updateChecking = false;
            ExternalStateChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    public async Task<RouteDriftReport> DetectAiRouteDriftAsync(
        AppState state,
        CancellationToken cancellationToken)
    {
        var managedIface = GetActiveManagedInterface(state);
        if (string.IsNullOrWhiteSpace(managedIface))
        {
            var missing = new RouteDriftReport(true, [], [], []);
            lastDriftReport = missing;
            return missing;
        }

        var initialized = AiSplitStateService.EnsureInitialized(state);
        var enabledRules = initialized.DomainRules
            .Where(rule => rule.Enabled && rule.Mode == DomainRouteMode.UseWireGuard)
            .ToList();
        var coordinator = new RuleResolutionCoordinator(resolver);
        var resolvedRules = await coordinator.ResolveEnabledRulesAsync(enabledRules, cancellationToken);
        var netstat = await MacAdminShell.RunAsync("/usr/sbin/netstat", "-rn -f inet", cancellationToken);
        var report = netstat.ExitCode == 0
            ? AiRouteDriftDetector.DetectOnMac(initialized, managedIface, netstat.StandardOutput, resolvedRules)
            : RouteDriftReport.Clean;
        lastDriftReport = report;
        return report;
    }

    public async Task<PlatformOperationOutcome> RepairAiRoutesAsync(
        AppState state,
        RouteDriftReport report,
        CancellationToken cancellationToken)
    {
        var managedIface = GetActiveManagedInterface(state);
        if (report.TunnelInterfaceMissing || string.IsNullOrWhiteSpace(managedIface))
        {
            var configPath = state.SelectedTunnelConfigPath ?? string.Empty;
            var reconnect = await ConnectAiSplitTunnelAsync(state, configPath, cancellationToken);
            if (reconnect.Succeeded)
            {
                lastDriftReport = null;
                lastTunnelStalled = false;
                stallDetector.Reset();
            }

            return reconnect;
        }

        var planner = new AiRouteRepairPlanner();
        var decision = planner.Decide(state, report, HealTrigger.Manual, state.MacHealMode, supportsSilentRepair: false, managedIface);
        if (decision.Action != RouteRepairActionKind.ApplyIncrementalRouteBatch)
        {
            return new PlatformOperationOutcome(true, false, "No route changes needed.", state);
        }

        var script = AiRouteRepairPlanner.BuildMacIncrementalRouteScript(
            managedIface,
            decision.IpsToAdd,
            decision.IpsToRemove);
        var shell = await MacAdminShell.RunAsAdminAsync(
            script,
            "WireGuard Switch needs to repair AI split-tunnel routes",
            cancellationToken);
        if (shell.ExitCode != 0)
        {
            var cancelled = shell.Combined.Contains("User canceled", StringComparison.OrdinalIgnoreCase)
                || shell.Combined.Contains("-128", StringComparison.Ordinal);
            return new PlatformOperationOutcome(false, cancelled, MacErrorPresenter.ToFriendly(shell.Combined), state);
        }

        var verify = await MacAdminShell.RunAsync("/usr/sbin/netstat", "-rn -f inet", cancellationToken);
        var expectedAfter = decision.UpdatedSnapshot
            .Select(e => e.IpAddress)
            .Distinct(StringComparer.Ordinal)
            .ToArray();
        var verifiedCount = verify.ExitCode == 0
            ? MacNetstatRouteVerifier.CountVerifiedHostRoutes(verify.StandardOutput, managedIface, expectedAfter)
            : 0;
        var updated = state with { ManagedRouteSnapshot = decision.UpdatedSnapshot.ToList() };
        saveState(updated);
        SaveAppliedSnapshot(updated);
        lastDriftReport = null;
        lastTunnelStalled = false;
        lastPingAt = DateTimeOffset.MinValue;
        stallDetector.Reset();

        return new PlatformOperationOutcome(
            verifiedCount > 0 || expectedAfter.Length == 0,
            false,
            $"Repaired AI routes on {managedIface} (+{decision.IpsToAdd.Count} / -{decision.IpsToRemove.Count}, verified {verifiedCount}/{expectedAfter.Length}).",
            updated);
    }

    public async Task<PlatformOperationOutcome> InstallUpdateAsync(
        AppState state,
        CancellationToken cancellationToken)
    {
        if (installInProgress || latestReleaseCandidate is null)
        {
            return new PlatformOperationOutcome(false, false, "No verified update candidate is ready.", state);
        }

        var targetCheck = MacSelfUpdatePlanner.ValidateInstallTarget(Environment.ProcessPath);
        if (!targetCheck.IsValid || targetCheck.Target is null)
        {
            return new PlatformOperationOutcome(false, false, targetCheck.ErrorMessage, state);
        }

        installInProgress = true;
        updateStatusText = $"Preparing update to {latestReleaseCandidate.TagName}...";
        ExternalStateChanged?.Invoke(this, EventArgs.Empty);

        var workRoot = Path.Combine(Path.GetTempPath(), $"wgst-update-{Guid.NewGuid():N}");
        var zipPath = Path.Combine(workRoot, GitHubReleaseAssetParser.MacAssetName);
        var extractRoot = Path.Combine(workRoot, "extract");
        Directory.CreateDirectory(extractRoot);

        try
        {
            var currentState = state;
            if (!string.IsNullOrWhiteSpace(GetActiveManagedInterface(currentState))
                || !string.IsNullOrWhiteSpace(currentState.ActiveSplitTunnelConfigPath)
                || currentState.ManagedRouteSnapshot.Count > 0)
            {
                updateStatusText = "Disconnecting active AI split tunnel before updating...";
                ExternalStateChanged?.Invoke(this, EventArgs.Empty);
                var disconnected = await DisconnectAsync(currentState, cancellationToken);
                currentState = disconnected.UpdatedState;
                if (!disconnected.Succeeded)
                {
                    updateStatusText = "Update cancelled because tunnel cleanup did not complete.";
                    return new PlatformOperationOutcome(false, disconnected.Cancelled, updateStatusText, currentState);
                }
            }

            updateStatusText = $"Downloading {latestReleaseCandidate.TagName}...";
            ExternalStateChanged?.Invoke(this, EventArgs.Empty);
            await DownloadWithAllowlistedRedirectsAsync(latestReleaseCandidate.DownloadUri, zipPath, latestReleaseCandidate.AssetSizeBytes, cancellationToken);

            updateStatusText = "Verifying SHA-256 digest...";
            ExternalStateChanged?.Invoke(this, EventArgs.Empty);
            await using (var verifyStream = File.OpenRead(zipPath))
            {
                if (!MacSelfUpdatePlanner.VerifySha256Hex(verifyStream, latestReleaseCandidate.ExpectedSha256Hex))
                {
                    throw new InvalidDataException("SHA-256 verification failed for downloaded macOS update.");
                }
            }

            updateStatusText = "Extracting and verifying bundle...";
            ExternalStateChanged?.Invoke(this, EventArgs.Empty);
            var ditto = await MacAdminShell.RunAsync("/usr/bin/ditto", $"-x -k {QuoteArg(zipPath)} {QuoteArg(extractRoot)}", cancellationToken);
            if (ditto.ExitCode != 0)
            {
                throw new InvalidOperationException("Failed to extract update archive.");
            }

            var candidatePlist = Path.Combine(
                extractRoot,
                MacSelfUpdatePlanner.ReleaseFolderName,
                MacSelfUpdatePlanner.AppBundleName,
                "Contents",
                "Info.plist");
            var bundleIdResult = await MacAdminShell.RunAsync("/usr/bin/plutil", $"-extract CFBundleIdentifier raw -o - {QuoteArg(candidatePlist)}", cancellationToken);
            var shortVerResult = await MacAdminShell.RunAsync("/usr/bin/plutil", $"-extract CFBundleShortVersionString raw -o - {QuoteArg(candidatePlist)}", cancellationToken);
            if (!MacSelfUpdatePlanner.ValidateExtractedBundleStructure(
                    extractRoot,
                    latestReleaseCandidate.Version,
                    bundleIdResult.ExitCode == 0 ? bundleIdResult.StandardOutput : null,
                    shortVerResult.ExitCode == 0 ? shortVerResult.StandardOutput : null,
                    out var extractedReleaseFolder,
                    out var extractedAppBundle,
                    out var validationError))
            {
                throw new InvalidDataException(validationError);
            }

            var codesign = await MacAdminShell.RunAsync("/usr/bin/codesign", $"--verify --deep --strict {QuoteArg(extractedAppBundle)}", cancellationToken);
            if (codesign.ExitCode != 0)
            {
                throw new InvalidDataException("Downloaded app bundle failed codesign verification.");
            }

            var target = targetCheck.Target;
            var targetParent = Path.GetDirectoryName(target.ReplaceTargetPath)!;
            var stagedPath = Path.Combine(targetParent, $".wgst-staged-{Guid.NewGuid():N}");
            var sourceToMove = target.IsReleaseFolderLayout ? extractedReleaseFolder : extractedAppBundle;
            var moveIn = await MacAdminShell.RunAsync("/usr/bin/ditto", $"{QuoteArg(sourceToMove)} {QuoteArg(stagedPath)}", cancellationToken);
            if (moveIn.ExitCode != 0)
            {
                throw new IOException("Unable to stage new version beside existing installation.");
            }

            var appToOpen = target.IsReleaseFolderLayout
                ? Path.Combine(target.ReplaceTargetPath, MacSelfUpdatePlanner.AppBundleName)
                : target.ReplaceTargetPath;
            var journalPath = Path.Combine(dataDirectory, MacSelfUpdatePlanner.JournalFileName);
            var scriptPath = Path.Combine(Path.GetTempPath(), $"wgst-apply-update-{Guid.NewGuid():N}.sh");
            var script = MacSelfUpdatePlanner.BuildApplyUpdateScript(
                Environment.ProcessId,
                target.ReplaceTargetPath,
                stagedPath,
                appToOpen,
                journalPath,
                latestReleaseCandidate.Version);
            await File.WriteAllTextAsync(scriptPath, script, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false), cancellationToken);
            File.SetUnixFileMode(scriptPath, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);

            var startInfo = new ProcessStartInfo
            {
                FileName = "/bin/zsh",
                Arguments = QuoteArg(scriptPath),
                UseShellExecute = false,
                CreateNoWindow = true
            };
            Process.Start(startInfo);

            updateStatusText = $"Restarting into {latestReleaseCandidate.TagName}...";
            ExternalStateChanged?.Invoke(this, EventArgs.Empty);
            requestCleanExitForUpdate?.Invoke();
            return new PlatformOperationOutcome(true, false, updateStatusText, currentState);
        }
        catch (Exception ex)
        {
            updateStatusText = $"Update aborted: {ex.Message} Manual upgrade: {MacInstallCommand}";
            return new PlatformOperationOutcome(false, false, updateStatusText, state);
        }
        finally
        {
            installInProgress = false;
            try
            {
                if (Directory.Exists(workRoot))
                {
                    Directory.Delete(workRoot, recursive: true);
                }
            }
            catch
            {
                // Ignore temp cleanup error.
            }

            ExternalStateChanged?.Invoke(this, EventArgs.Empty);
        }
    }

    public Task<IReadOnlyList<ProfileLatencyResult>> ProbeProfileLatenciesAsync(
        IReadOnlyList<string> configPaths,
        CancellationToken cancellationToken) =>
        new EndpointLatencyProbe().ProbeAllAsync(configPaths, cancellationToken);

    public async Task<PlatformOperationOutcome> SwitchActiveProfileAsync(
        AppState state,
        string targetConfigPath,
        CancellationToken cancellationToken)
    {
        var updated = state with { SelectedTunnelConfigPath = targetConfigPath };
        saveState(updated);
        // MacBatchedSplitStartService performs wg-quick down + up + /32 route add in 1 prompt.
        return await ConnectAiSplitTunnelAsync(updated, targetConfigPath, cancellationToken);
    }

    public async Task<MacDnsRestorePlan> BuildDnsRestorePlanAsync(AppState state, CancellationToken ct)
    {
        var debt = state.RawTunnelDnsCleanupDebt;
        if (debt is null)
        {
            return new MacDnsRestorePlan();
        }

        try
        {
            var current = await MacDnsRepairService.CaptureSnapshotAsync(ct);
            return MacDnsRepairService.PlanSnapshotRestore(debt, MacDnsRepairService.ToSnapshotMap(current));
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return new MacDnsRestorePlan
            {
                TunnelName = debt.TunnelName,
                ConfigPath = debt.ConfigPath
            };
        }
    }

    public AppState ReconcileStartupState(AppState state)
    {
        var updated = state;
        var adopted = MacManagedTunnelInterfaceResolver.TryGetSplitTunnelInterface();
        var splitConfigPath = Path.Combine(dataDirectory, MacSplitTunnelConfigService.SplitTunnelConfigFileName);
        if (adopted is not null && File.Exists(splitConfigPath))
        {
            updated = updated with { ActiveSplitTunnelConfigPath = splitConfigPath };
        }
        else if (!string.IsNullOrWhiteSpace(updated.ActiveSplitTunnelConfigPath)
                 && MacTunnelNameResolver.GetExactMappingPresence(MacSplitTunnelConfigService.SplitTunnelName) == MacTunnelMappingPresence.Absent)
        {
            updated = updated with { ActiveSplitTunnelConfigPath = null };
        }

        if (updated.RawTunnelDnsCleanupDebt is { JournalPath.Length: > 0 } debt)
        {
            try
            {
                var content = File.Exists(debt.JournalPath) ? File.ReadAllText(debt.JournalPath) : null;
                var recovered = MacDnsJournalService.RecoverDebt(
                    debt,
                    content,
                    MacTunnelNameResolver.GetExactMappingPresence(debt.TunnelName));
                updated = updated with { RawTunnelDnsCleanupDebt = recovered };
            }
            catch
            {
                // Keep conservative debt.
            }
        }

        if (!string.IsNullOrWhiteSpace(updated.ActiveRawTunnelName))
        {
            var rawIface = MacTunnelNameResolver.TryGetExactInterfaceForTunnel(updated.ActiveRawTunnelName);
            if (rawIface is null)
            {
                var presence = MacTunnelNameResolver.GetExactMappingPresence(updated.ActiveRawTunnelName);
                if (!MacTunnelLifecyclePlanner.ShouldPreserveUnresolvedRawTunnel(presence))
                {
                    updated = updated with { ActiveRawTunnelName = null };
                }
            }
        }

        if (!ReferenceEquals(updated, state))
        {
            saveState(updated);
        }

        return updated;
    }

    private void SaveAppliedSnapshot(AppState state)
    {
        var appliedStore = new StateStore(Path.Combine(dataDirectory, "applied-state.json"));
        appliedStore.Save(RuleStateMutations.Clone(state));
    }

    private async Task<IStorageFolder?> ResolveInitialFolderAsync(TopLevel topLevel, AppState state)
    {
        foreach (var dir in WireguardConfigCatalog.GetEffectiveConfigDirectories(state.CustomConfigDirectories))
        {
            if (!Directory.Exists(dir))
            {
                continue;
            }

            try
            {
                return await topLevel.StorageProvider.TryGetFolderFromPathAsync(new Uri(dir));
            }
            catch
            {
                // Best-effort only.
            }
        }

        return null;
    }

    private async Task<bool> ProbeTunnelPingAsync(
        string managedIface,
        IReadOnlyList<string> verifiedOrExpectedIps,
        CancellationToken cancellationToken)
    {
        try
        {
            var wgIp = NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(nic => string.Equals(nic.Name, managedIface, StringComparison.OrdinalIgnoreCase))
                ?.GetIPProperties().UnicastAddresses
                .FirstOrDefault(addr => addr.Address.AddressFamily == AddressFamily.InterNetwork)
                ?.Address.ToString();
            if (string.IsNullOrWhiteSpace(wgIp))
            {
                lastTunnelPingMs = null;
                lastSourceProbeTimedOut = false;
                return false;
            }

            // Table=off leaves 1.1.1.1 off-tunnel; rotate across AI host IPs that actually traverse utun.
            var targetIp = verifiedOrExpectedIps.Count > 0
                ? verifiedOrExpectedIps[pingTargetIndex++ % verifiedOrExpectedIps.Count]
                : "1.1.1.1";
            var result = await MacAdminShell.RunAsync(
                "/sbin/ping",
                $"-c 1 -W 1000 -S {wgIp} {targetIp}",
                cancellationToken);
            var parsed = NetworkPingOutputParser.Parse((result.StandardOutput + "\n" + result.StandardError).Trim(), result.ExitCode);
            lastTunnelPingMs = parsed.Success ? parsed.RoundTripMs : null;
            lastSourceProbeTimedOut = !parsed.Success;
            return parsed.Success;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            lastTunnelPingMs = null;
            lastSourceProbeTimedOut = true;
            return false;
        }
    }

    private async Task ProbeDnsHealthAsync(AppState currentState, bool tailscaleDetected, CancellationToken cancellationToken)
    {
        try
        {
            var enabledDomains = currentState.DomainRules
                .Where(r => r.Enabled && r.Mode == DomainRouteMode.UseWireGuard)
                .Select(r => r.Domain);
            lastDnsResolutionHealthy = await DnsHealthProbe.ProbeAiDomainResolutionAsync(
                resolver,
                enabledDomains,
                TimeSpan.FromSeconds(3),
                cancellationToken);

            IReadOnlyList<string> configuredDns = [];
            if (!string.IsNullOrWhiteSpace(currentState.SelectedTunnelConfigPath)
                && File.Exists(currentState.SelectedTunnelConfigPath))
            {
                var configText = await File.ReadAllTextAsync(currentState.SelectedTunnelConfigPath, cancellationToken);
                configuredDns = MacSplitTunnelConfigService.ExtractDnsServers(configText);
            }

            var scutil = await MacAdminShell.RunAsync("/usr/sbin/scutil", "--dns", cancellationToken);
            if (scutil.ExitCode == 0)
            {
                var analysis = DnsHealthProbe.AnalyzeScutilDns(
                    scutil.StandardOutput,
                    configuredDns,
                    rawFullTunnelActive: !string.IsNullOrWhiteSpace(currentState.ActiveRawTunnelName));
                lastStaleVpnDnsDetected = analysis.HasStaleVpnDns;
                lastMagicDnsMissing = tailscaleDetected && !analysis.HasTailscaleMagicDns;
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            // Leave prior DNS probe reading intact on transient errors.
        }
    }

    private async Task DownloadWithAllowlistedRedirectsAsync(
        Uri initialUri,
        string destinationPath,
        long expectedSizeBytes,
        CancellationToken cancellationToken)
    {
        var currentUri = initialUri;
        for (var hop = 0; hop < 5; hop++)
        {
            if (!GitHubReleaseAssetParser.IsAllowedReleaseUri(currentUri))
            {
                throw new InvalidOperationException("Download redirect targeted a disallowed host.");
            }

            using var response = await httpClient.GetAsync(
                currentUri,
                HttpCompletionOption.ResponseHeadersRead,
                cancellationToken);
            if ((int)response.StatusCode is >= 300 and < 400 && response.Headers.Location is { } location)
            {
                currentUri = location.IsAbsoluteUri ? location : new Uri(currentUri, location);
                continue;
            }

            response.EnsureSuccessStatusCode();
            await using var input = await response.Content.ReadAsStreamAsync(cancellationToken);
            await using var output = new FileStream(destinationPath, FileMode.Create, FileAccess.Write, FileShare.None);
            var buffer = new byte[81920];
            long total = 0;
            int read;
            while ((read = await input.ReadAsync(buffer, cancellationToken)) > 0)
            {
                total += read;
                if (total > UpdateNetworkLimits.ArchiveBytes || total > expectedSizeBytes + 1024)
                {
                    throw new InvalidDataException("Downloaded update archive exceeded expected size.");
                }

                await output.WriteAsync(buffer.AsMemory(0, read), cancellationToken);
            }

            if (total != expectedSizeBytes)
            {
                throw new InvalidDataException("Downloaded update archive size did not match GitHub metadata.");
            }

            return;
        }

        throw new InvalidOperationException("Too many redirects while downloading update.");
    }

    private static long ReadInterfaceRxBytes(string interfaceName)
    {
        try
        {
            var nic = NetworkInterface.GetAllNetworkInterfaces()
                .FirstOrDefault(n => string.Equals(n.Name, interfaceName, StringComparison.OrdinalIgnoreCase));
            return nic?.GetIPStatistics().BytesReceived ?? 0;
        }
        catch
        {
            return 0;
        }
    }

    private static string QuoteArg(string value) =>
        "\"" + value
            .Replace("\\", "\\\\", StringComparison.Ordinal)
            .Replace("\"", "\\\"", StringComparison.Ordinal)
            .Replace("$", "\\$", StringComparison.Ordinal)
            .Replace("`", "\\`", StringComparison.Ordinal) + "\"";

    private static bool DetectTailscaleInterface(string? managedWireGuardIface)
    {
        try
        {
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.OperationalStatus != OperationalStatus.Up
                    || !nic.Name.StartsWith("utun", StringComparison.OrdinalIgnoreCase)
                    || string.Equals(nic.Name, managedWireGuardIface, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                var hasCgnatIpv4 = nic.GetIPProperties().UnicastAddresses.Any(addr =>
                {
                    if (addr.Address.AddressFamily != AddressFamily.InterNetwork)
                    {
                        return false;
                    }

                    var bytes = addr.Address.GetAddressBytes();
                    return bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127;
                });

                if (hasCgnatIpv4)
                {
                    return true;
                }
            }
        }
        catch
        {
            // Read-only health check hint only.
        }

        return false;
    }
}
