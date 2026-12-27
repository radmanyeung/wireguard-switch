using System.Net.Http.Headers;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Runtime.Versioning;
using System.Text.Json;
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
    private readonly IDomainResolver resolver = new SystemDomainResolver();
    private readonly ITunnelControlService tunnelControl = new TunnelControlService();
    private readonly IRouteService routeService = new RouteService();
    private readonly INetworkMonitorService networkMonitorService = new SystemNetworkMonitorService();
    private readonly HttpClient httpClient;

    private DateTimeOffset lastPingAt = DateTimeOffset.MinValue;
    private double? lastTunnelPingMs;
    private bool lastSourceProbeTimedOut;
    private string updateBadgeText = "v" + VersionDisplay.FromAssembly(Assembly.GetExecutingAssembly()).TrimStart('v');
    private string updateStatusText = "Click Check Now to query GitHub Releases (install-mac.sh upgrade).";
    private bool updateChecking;

    public MacPlatformShellBridge(
        string dataDirectory,
        Func<AppState> loadInitialState,
        Action<AppState> saveState,
        Func<AppState, AppState> rollbackState)
    {
        this.dataDirectory = dataDirectory;
        this.loadInitialState = loadInitialState;
        this.saveState = saveState;
        this.rollbackState = rollbackState;
        httpClient = new HttpClient { Timeout = TimeSpan.FromSeconds(10) };
        httpClient.DefaultRequestHeaders.UserAgent.Add(new ProductInfoHeaderValue("WireguardSplitTunnel", "0.3.0"));
    }

    public UiPlatformKind Platform => UiPlatformKind.MacOS;
    public string PlatformEngineBadge => "macOS · wg-quick";
    public string DefaultConfigDirectoryDisplay => "/opt/homebrew/etc/wireguard";
    public bool SupportsConfigTest => false;
    public bool SupportsSoftwareRules => false;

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
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch
            {
                verifiedCount = 0;
            }

            if (DateTimeOffset.UtcNow - lastPingAt >= TimeSpan.FromSeconds(10))
            {
                lastPingAt = DateTimeOffset.UtcNow;
                await ProbeTunnelPingAsync(managedIface!, cancellationToken);
            }
        }
        else if (!managedUp)
        {
            lastTunnelPingMs = null;
            lastSourceProbeTimedOut = false;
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
            HasPendingDnsCleanupDebt: state.RawTunnelDnsCleanupDebt is not null);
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
            IsInteractive: !updateChecking,
            CheckButtonEnabled: !updateChecking,
            BadgeText: updateBadgeText,
            StatusText: updateStatusText);

    public Task SetAutoUpdateEnabledAsync(AppState state, bool enabled) => Task.CompletedTask;

    public async Task CheckForUpdatesAsync(AppState state)
    {
        if (updateChecking)
        {
            return;
        }

        updateChecking = true;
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

            await using var stream = await response.Content.ReadAsStreamAsync();
            using var doc = await JsonDocument.ParseAsync(stream);
            if (!doc.RootElement.TryGetProperty("tag_name", out var tagEl))
            {
                updateBadgeText = "Unknown";
                updateStatusText = "Latest release tag was not found.";
                return;
            }

            var tag = tagEl.GetString()?.Trim() ?? string.Empty;
            var normalizedTag = tag.TrimStart('v', 'V');
            var currentRaw = VersionDisplay.FromAssembly(Assembly.GetExecutingAssembly()).TrimStart('v', 'V');
            if (SemanticVersion.TryParseNormalized(normalizedTag, out var latest)
                && SemanticVersion.TryParseNormalized(currentRaw, out var current)
                && latest.CompareTo(current) > 0)
            {
                updateBadgeText = $"Update {tag}";
                updateStatusText = $"New release {tag} available. Run in Terminal: {MacInstallCommand}";
            }
            else
            {
                updateBadgeText = "Up to date";
                updateStatusText = $"Running latest version (v{currentRaw}).";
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

    private async Task ProbeTunnelPingAsync(string managedIface, CancellationToken cancellationToken)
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
                return;
            }

            var result = await MacAdminShell.RunAsync(
                "/sbin/ping",
                $"-c 1 -W 1000 -S {wgIp} 1.1.1.1",
                cancellationToken);
            var parsed = NetworkPingOutputParser.Parse((result.StandardOutput + "\n" + result.StandardError).Trim(), result.ExitCode);
            lastTunnelPingMs = parsed.Success ? parsed.RoundTripMs : null;
            lastSourceProbeTimedOut = !parsed.Success;
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            lastTunnelPingMs = null;
            lastSourceProbeTimedOut = true;
        }
    }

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
