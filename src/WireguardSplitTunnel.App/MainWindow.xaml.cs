using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Reflection;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Interactivity;
using Avalonia.Platform.Storage;
using Avalonia.Threading;
using WireguardSplitTunnel.App.Services;
using WireguardSplitTunnel.Core.ConfigCheck;
using WireguardSplitTunnel.Core.Models;
using WireguardSplitTunnel.Core.Services;
using WireguardSplitTunnel.Core.Updates;
using WireguardSplitTunnel.UI.Abstractions;
using WireguardSplitTunnel.UI.Dialogs;
using WireguardSplitTunnel.UI.ViewModels;

namespace WireguardSplitTunnel.App;

public partial class MainWindow : Window, IPlatformShellBridge, IApplicationLifecycleController
{
    private readonly IWireguardDetector detector = new SystemWireguardDetector();
    private readonly IDomainResolver domainResolver = new SystemDomainResolver();
    private readonly IRouteService routeService = new RouteService();
    private readonly BypassRouteLeaseService bypassRouteLeases = new(new WindowsBypassRouteTable());
    private readonly IDnsCacheReader dnsCacheReader = OperatingSystem.IsWindows() ? new WindowsDnsCacheReader() : new NoOpDnsCacheReader();
    private readonly ISoftwarePolicyService softwarePolicyService = new SoftwareFirewallPolicyService();
    private readonly ISoftwareExecutableLocator softwareExecutableLocator = new SystemSoftwareExecutableLocator();
    private readonly IRunningSoftwareDiscovery runningSoftwareDiscovery = new SystemRunningSoftwareDiscovery();
    private readonly INetworkMonitorService networkMonitorService = new SystemNetworkMonitorService();
    private readonly DispatcherTimer dnsCacheLearningTimer = new() { Interval = TimeSpan.FromSeconds(10) };
    private readonly IncrementalDnsRouteReconciler incrementalDnsRouteReconciler;
    private readonly IAppLogger logger;
    private readonly ApplicationCloseIntentTracker closeIntentTracker;
    private readonly IUpdateCloseParticipant updateCloseParticipant;
    private readonly WpfApplicationCloseActions closeActions;
    private readonly FileCloseDisconnectJournal closeDisconnectJournal;
    private readonly CloseDisconnectCoordinator closeDisconnectCoordinator;
    private readonly ApplicationCloseAttemptLifecycle applicationCloseAttemptLifecycle = new();
    private ApplicationCloseOrchestrator? applicationCloseOrchestrator;
    private Task<ApplicationCloseResult>? applicationCloseRunTask;
    private bool applicationCloseAttemptLatched;
    private readonly StateStore stateStore;
    private readonly StateStore appliedStateStore;
    private AppState state;
    private bool suppressSettingsEvents;
    private bool allowCloseWithoutRestore;
    private bool isWindowClosing;
    private bool isExplicitQuitRequested;
    private bool isSystemOrMaintenanceCloseRequested;
    private bool closeDisconnectStartupReconciliationActive = true;
    private bool closeDisconnectStartupCloseDeferred;
    private readonly ConfigCheckCoordinator configCheckCoordinator;
    private readonly ConfigCheckStartupRecoveryCoordinator configCheckStartupRecoveryCoordinator;
    private readonly EnableTunnelCoordinator enableTunnelCoordinator;
    private readonly bool runPostInstallSelfTestOnLoad;
    private readonly InstallStartupHandshake? installStartupHandshake;
    private readonly EventWaitHandle? installCommitEvent;
    private readonly SemaphoreSlim renewSemaphore = new(1, 1);
    private readonly SemaphoreSlim softwareApplySemaphore = new(1, 1);
    private readonly SoftwareApplyCoordinator softwareApplyCoordinator;
    private CancellationTokenSource? softwareReapplyDebounceCts;
    private readonly object softwareReapplyGate = new();
    private readonly CancellationTokenSource dnsCacheLearningCts = new();
    private readonly CancellationTokenSource routingWorkCts = new();
    private int softwareApplyInProgress;
    private int renewInProgress;
    private volatile bool suppressAutoSoftwareReapply = true;
    private bool mode2RoutingWarningShownThisSession;
    private bool incrementalDomainStateSavePending;
    private bool startupInitialized;
    private DateTimeOffset lastPingAt = DateTimeOffset.MinValue;
    private double? lastTunnelPingMs;
    private bool lastSourceProbeTimedOut;
    private IClassicDesktopStyleApplicationLifetime? desktopLifetime;
    private const int BypassHalfDefaultMetric = BypassRouteLeaseService.HalfDefaultMetric;
    private const int WireGuardHalfDefaultMetric = 35;
    private static readonly string[] SafeDnsFallbackServers = ["8.8.8.8", "1.1.1.1"];

    public MainWindow()
        : this(runPostInstallSelfTestOnLoad: false)
    {
    }

    internal MainWindow(
        bool runPostInstallSelfTestOnLoad = false,
        ApplicationCloseIntentTracker? closeIntentTracker = null,
        IUpdateCloseParticipant? updateCloseParticipant = null,
        WindowsUpdateCompositionRoot? windowsUpdate = null,
        UpdateStartupHealthContext? updateStartupHealthContext = null,
        InstallStartupHandshake? installStartupHandshake = null,
        EventWaitHandle? installCommitEvent = null,
        IEnableTunnelProcessFactory? enableTunnelProcessFactory = null)
    {
        this.runPostInstallSelfTestOnLoad = runPostInstallSelfTestOnLoad;
        this.installStartupHandshake = installStartupHandshake;
        this.installCommitEvent = installCommitEvent;
        this.windowsUpdate = windowsUpdate;
        this.updateStartupHealthContext = updateStartupHealthContext;
        this.closeIntentTracker = closeIntentTracker ?? new ApplicationCloseIntentTracker();

        InitializeComponent();
        incrementalDnsRouteReconciler = new IncrementalDnsRouteReconciler(dnsCacheReader);

        var versionText = VersionDisplay.FromAssembly(Assembly.GetExecutingAssembly());
        Title = $"WireGuard Switch {versionText}";
        var dataDirectory = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WireguardSplitTunnel");

        var runtimeLogCandidates = new List<string>
        {
            Path.Combine(Environment.CurrentDirectory, "runtime.log"),
            Path.Combine(AppContext.BaseDirectory, "runtime.log"),
            Path.Combine(dataDirectory, "runtime.log")
        };
        var baseDirParent = Directory.GetParent(AppContext.BaseDirectory)?.FullName;
        if (!string.IsNullOrWhiteSpace(baseDirParent))
        {
            runtimeLogCandidates.Add(Path.Combine(baseDirParent, "runtime.log"));
        }

        var protectedRuntimeLogRoots = new[]
        {
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86)
        };
        var allowedRuntimeLogs = RuntimeLogCandidatePolicy.ExcludeProtectedRoots(
            runtimeLogCandidates,
            protectedRuntimeLogRoots);
        logger = new FileAppLogger(
            new[] { Path.Combine(dataDirectory, "app.log") }
                .Concat(allowedRuntimeLogs)
                .ToArray());
        logger.Info("MainWindow initializing.");

        stateStore = new StateStore(Path.Combine(dataDirectory, "state.json"));
        appliedStateStore = new StateStore(Path.Combine(dataDirectory, "applied-state.json"));
        state = PrimaryAppStateLoader.Load(stateStore);
        InitializeWindowsUpdate();
        this.updateCloseParticipant = updateCloseParticipant ?? NoOpUpdateCloseParticipant.Instance;
        closeActions = new WpfApplicationCloseActions(
            softwareApplySemaphore,
            renewSemaphore,
            () => stateStore.Save(state));
        var tunnelProcessFactory = enableTunnelProcessFactory ?? new WindowsEnableTunnelProcessFactory();
        enableTunnelCoordinator = new EnableTunnelCoordinator(
            renewSemaphore,
            tunnelProcessFactory);
        closeDisconnectJournal = new FileCloseDisconnectJournal(
            Path.Combine(dataDirectory, "close-disconnect.json"));
        closeDisconnectCoordinator = new CloseDisconnectCoordinator(
            new RegistryWindowsTunnelServiceEnumerator(),
            new WindowsElevatedTunnelStopAdapter(
                tunnelProcessFactory,
                ResolveWireguardExecutablePath),
            closeDisconnectJournal,
            enableTunnelCoordinator,
            Guid.NewGuid,
            new WindowsEnableTunnelProcessSettlementProbe());
        softwareApplyCoordinator = new SoftwareApplyCoordinator(softwareApplySemaphore);
        configCheckCoordinator = new ConfigCheckCoordinator(
            softwareApplySemaphore,
            renewSemaphore,
            ResumeWindowCloseAfterConfigCheck);
        configCheckStartupRecoveryCoordinator = new ConfigCheckStartupRecoveryCoordinator(
            softwareApplySemaphore,
            renewSemaphore,
            ResumeWindowCloseAfterConfigCheck);

        ViewModel = new MainShellViewModel(this, enableBackgroundTimers: true)
        {
            LifecycleController = this
        };
        DataContext = ViewModel;

        Opened += OnLoaded;
        Closing += OnWindowClosing;

        NetworkChange.NetworkAddressChanged += OnNetworkAddressChanged;
        NetworkChange.NetworkAvailabilityChanged += OnNetworkAvailabilityChanged;
        dnsCacheLearningTimer.Tick += OnDnsCacheLearningTimerTick;
    }

    public MainShellViewModel ViewModel { get; }

    public bool IsReadyToCloseWithoutRestore => allowCloseWithoutRestore;

    public UiPlatformKind Platform => UiPlatformKind.Windows;
    public string PlatformEngineBadge => "Windows 11 · wg service";
    public string DefaultConfigDirectoryDisplay => @"C:\Program Files\WireGuard\Data\Configurations";
    public bool SupportsConfigTest => true;
    public bool SupportsSoftwareRules => true;

    public event EventHandler? ExternalStateChanged;

    public void AttachDesktopLifetime(IClassicDesktopStyleApplicationLifetime desktop)
    {
        desktopLifetime = desktop;
    }

    public void ShowMainWindow()
    {
        Show();
        WindowState = WindowState.Normal;
        Activate();
        ViewModel.SetMainWindowVisible(true);
    }

    public void HideMainWindowToTray()
    {
        ViewModel.SetMainWindowVisible(false);
        Hide();
    }

    public Task RequestQuitAndRestoreAsync()
    {
        isExplicitQuitRequested = true;
        Close();
        return Task.CompletedTask;
    }

    public void RequestExplicitQuitAndShutdown()
    {
        isExplicitQuitRequested = true;
        Close();
    }

    public void RequestSystemOrMaintenanceClose()
    {
        isSystemOrMaintenanceCloseRequested = true;
        Close();
    }

    private void RaiseExternalStateChanged() =>
        ExternalStateChanged?.Invoke(this, EventArgs.Empty);

    private void LogApplicationCloseResult(ApplicationCloseResult result)
    {
        var authorization = result.AuthorizationResult;
        logger.Info(
            $"Application close completed. "
            + $"outcome={result.Outcome}, "
            + $"failures={result.Failures}, "
            + $"authorizationPresent={authorization is not null}, "
            + $"authorizationOutcome={authorization?.Outcome.ToString() ?? "none"}, "
            + $"authorizationError={authorization?.ErrorCode ?? "none"}, "
            + $"{CloseDisconnectDiagnosticFormatter.Format(result.DisconnectResult)}.");
    }

    private ApplicationCloseOrchestrator CreateApplicationCloseOrchestrator() =>
        new(
            updateCloseParticipant,
            closeActions,
            closeIntentTracker,
            CreateApplicationCloseRequest(runPostInstallSelfTestOnLoad),
            token => RestoreNormalRoutingOnExitAsync(token),
            closeIntentTracker.Current == ApplicationCloseIntent.UserOrApplicationClose
                ? closeDisconnectCoordinator
                : null);

    private async void OnWindowClosing(object? sender, WindowClosingEventArgs e)
    {
        if (allowCloseWithoutRestore)
        {
            return;
        }

        if (e.CloseReason == WindowCloseReason.OSShutdown)
        {
            closeIntentTracker.RecordSessionEnding();
        }

        if (!isExplicitQuitRequested
            && !isSystemOrMaintenanceCloseRequested
            && !isWindowClosing
            && closeIntentTracker.Current == ApplicationCloseIntent.UnknownOrAbnormal
            && ViewModel.CloseToTrayEnabled
            && installStartupHandshake is null
            && !runPostInstallSelfTestOnLoad)
        {
            e.Cancel = true;
            HideMainWindowToTray();
            return;
        }

        e.Cancel = true;
        var configCheckCloseDeferred = configCheckCoordinator.TryDeferClose();
        var startupRecoveryCloseDeferred = configCheckStartupRecoveryCoordinator.TryDeferClose();
        var closeDisconnectStartupCloseDeferred = TryDeferCloseDisconnectStartup();
        if (configCheckCloseDeferred || startupRecoveryCloseDeferred || closeDisconnectStartupCloseDeferred)
        {
            isWindowClosing = true;
            routingWorkCts.Cancel();
            return;
        }

        if (isWindowClosing && applicationCloseAttemptLatched)
        {
            if (applicationCloseRunTask is not { } activeAttempt)
            {
                return;
            }

            var transitionToNonUserClose =
                closeIntentTracker.Current != ApplicationCloseIntent.UserOrApplicationClose &&
                activeAttempt.IsCompleted &&
                (!activeAttempt.IsCompletedSuccessfully || !activeAttempt.Result.CanClose);
            if (!transitionToNonUserClose)
            {
                try
                {
                    await activeAttempt;
                }
                catch
                {
                    // The owning handler observes the same task and presents its failure.
                }

                return;
            }

            ReleaseApplicationCloseAttempt(activeAttempt);
        }

        isWindowClosing = true;
        applicationCloseAttemptLatched = true;
        routingWorkCts.Cancel();
        PrepareWindowsUpdateForClose();
        closeIntentTracker.ResolveNormalClose();
        NetworkChange.NetworkAddressChanged -= OnNetworkAddressChanged;
        NetworkChange.NetworkAvailabilityChanged -= OnNetworkAvailabilityChanged;
        lock (softwareReapplyGate) softwareReapplyDebounceCts?.Cancel();
        dnsCacheLearningTimer.Stop();
        dnsCacheLearningCts.Cancel();

        Task<ApplicationCloseResult>? runTask = null;
        while (!allowCloseWithoutRestore)
        {
            ApplicationCloseResult? result = null;
            try
            {
                using var closeTimeoutCts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                await StopSoftwareLearningAsync().WaitAsync(closeTimeoutCts.Token);
                if (!ReferenceEquals(applicationCloseRunTask, runTask))
                {
                    return;
                }

                if (runTask is not null &&
                    closeIntentTracker.Current == ApplicationCloseIntent.UserOrApplicationClose)
                {
                    ReleaseApplicationCloseAttempt(runTask);
                    applicationCloseAttemptLatched = true;
                }

                runTask = applicationCloseAttemptLifecycle.RunAsync(
                    () => applicationCloseOrchestrator = CreateApplicationCloseOrchestrator(),
                    closeIntentTracker,
                    closeTimeoutCts.Token);
                applicationCloseRunTask = runTask;
                var completedTask = await Task.WhenAny(
                    runTask,
                    Task.Delay(TimeSpan.FromSeconds(20)));
                if (completedTask != runTask)
                {
                    logger.Error(
                        "Application close orchestration is still running; "
                        + "window close remains blocked until cleanup finishes.");
                }

                result = await runTask;
                LogApplicationCloseResult(result);
            }
            catch (Exception ex)
            {
                logger.Error("Application close orchestration failed.", ex);
            }

            if (!ReferenceEquals(applicationCloseRunTask, runTask))
            {
                return;
            }

            if (result is null)
            {
                logger.Error("Application close returned no result; cleanup remains unresolved.");
            }
            else if (result.CanClose)
            {
                ReleaseApplicationCloseAttempt(runTask);
                FinishWindowClose();
                return;
            }

            if (closeIntentTracker.Current != ApplicationCloseIntent.UserOrApplicationClose)
            {
                continue;
            }

            var serviceNames = FormatCloseDisconnectServiceNames(result?.DisconnectResult);
            var answer = await AvaloniaModalDialog.ShowYesNoCancelAsync(
                this,
                "WireGuard cleanup did not complete; normal networking was not restored. "
                + "Normal networking may still use WireGuard.\n\n"
                + "Unresolved WireGuard services:\n"
                + serviceNames
                + "\n\nYes = Retry cleanup. No = Close anyway. Cancel = Keep this guarded window open.",
                "Wireguard Split Tunnel - Cleanup incomplete");

            if (!ReferenceEquals(applicationCloseRunTask, runTask))
            {
                return;
            }

            if (closeIntentTracker.Current != ApplicationCloseIntent.UserOrApplicationClose)
            {
                continue;
            }

            if (answer == ModalDialogResult.Yes)
            {
                continue;
            }

            if (answer == ModalDialogResult.No)
            {
                var closeAnyway = await AvaloniaModalDialog.ConfirmYesNoDefaultNoAsync(
                    this,
                    "Close anyway without restoring normal networking?\n\n"
                    + "WireGuard may still route traffic; no staged update installs; "
                    + "cleanup is not marked successful.",
                    "Wireguard Split Tunnel - Close without cleanup");
                if (!ReferenceEquals(applicationCloseRunTask, runTask))
                {
                    return;
                }

                if (closeIntentTracker.Current != ApplicationCloseIntent.UserOrApplicationClose)
                {
                    continue;
                }

                if (closeAnyway)
                {
                    // Deliberately do not complete the journal, save final state,
                    // disconnect again, or authorize a staged update on this path.
                    ReleaseApplicationCloseAttempt(runTask);
                    FinishWindowClose();
                    return;
                }
            }

            // Cancel and a declined second warning release only after every dialog
            // is dismissed. Mutation guards remain held for the next fresh close.
            ReleaseApplicationCloseAttempt(runTask);
            return;
        }
    }

    private void ReleaseApplicationCloseAttempt(Task<ApplicationCloseResult>? attempt)
    {
        if (attempt is not null)
        {
            applicationCloseAttemptLifecycle.Release(attempt);
        }

        applicationCloseRunTask = null;
        applicationCloseAttemptLatched = false;
    }

    private void FinishWindowClose()
    {
        if (allowCloseWithoutRestore) return;
        DisposeWindowsUpdate();
        ViewModel.Dispose();
        allowCloseWithoutRestore = true;
        Close();
        desktopLifetime?.Shutdown();
    }

    private void ResumeWindowCloseAfterConfigCheck()
    {
        if (allowCloseWithoutRestore)
        {
            return;
        }

        isWindowClosing = false;
        isExplicitQuitRequested = true;
        Close();
    }

    private async void OnLoaded(object? sender, EventArgs e)
    {
        if (startupInitialized)
        {
            return;
        }

        startupInitialized = true;
        suppressAutoSoftwareReapply = true;
        var installCommitted = installStartupHandshake is null;
        var startupRecoveryCompleted = false;
        var closeDisconnectReconciliationCompleted = false;
        try
        {
            logger.Info("Window loaded. Starting initialization.");

            NormalizeUnifiedGlobalModeOnLoad();
            LoadWindowsUpdateSettingsToUi();

            if (installStartupHandshake is not null)
            {
                installStartupHandshake.WriteReady(
                    VersionDisplay.FromAssembly(Assembly.GetExecutingAssembly())
                        .TrimStart('v', 'V'),
                    Environment.ProcessId,
                    Environment.ProcessPath ?? AppContext.BaseDirectory);
                await WaitForInstallCommitAsync();
                installCommitted = true;
            }

            try
            {
                await RecoverConfigCheckTransactionsOnStartupAsync();
                startupRecoveryCompleted = true;
            }
            catch (Exception ex)
            {
                configCheckStartupRecoveryCoordinator.CompletePending();
                CompleteCloseDisconnectStartupReconciliation();
                logger.Error(
                    "Config-check startup recovery is incomplete. Automatic enable, route renewal, DNS learning, and software reapply are paused. Preserve the config-check journals and restart the app to retry; review the recovery files before manual changes.",
                    ex);
                if (configCheckStartupRecoveryCoordinator.CloseWasRequested) return;
                ViewModel.AppendLog("Recovery blocked; preserve journals, review app.log, restart to retry");
                return;
            }

            if (!await ReconcileCloseDisconnectOnStartupAsync()) return;
            closeDisconnectReconciliationCompleted = true;
            if (isWindowClosing) return;
            if (configCheckStartupRecoveryCoordinator.CloseWasRequested) return;

            var isConnected = detector.TryGetActiveInterface(out var interfaceName);
            ViewModel.AppendLog(isConnected ? $"Tunnel connected ({interfaceName})" : "Tunnel disconnected");

            if (!isConnected && state.AutoEnableTunnel)
            {
                logger.Info("Auto enable tunnel triggered on startup.");
                TryEnableSelectedTunnel(autoTriggered: true);
            }

            var routingOutcome = await AutoRenewDomainRoutesOnStartAsync();
            await RunWindowsUpdateStartupAsync(routingOutcome);

            if (runPostInstallSelfTestOnLoad)
            {
                await RunPostInstallSelfTestsAsync();
            }

            await ViewModel.RefreshHealthAsync();
        }
        catch (Exception ex)
        {
            configCheckStartupRecoveryCoordinator.CompletePending();
            CompleteCloseDisconnectStartupReconciliation();
            logger.Error("Unhandled startup exception.", ex);
            if (configCheckStartupRecoveryCoordinator.CloseWasRequested) return;
            ViewModel.AppendLog($"Startup renew failed: {ex.Message}");
            if (installStartupHandshake is null)
            {
                await AvaloniaModalDialog.ShowWarningAsync(
                    this,
                    $"Startup renew failed: {ex.Message}",
                    "Wireguard Split Tunnel");
            }
        }
        finally
        {
            suppressAutoSoftwareReapply = !startupRecoveryCompleted ||
                !closeDisconnectReconciliationCompleted ||
                configCheckStartupRecoveryCoordinator.CloseWasRequested;
            if (installCommitted && startupRecoveryCompleted && !isWindowClosing &&
                closeDisconnectReconciliationCompleted &&
                !configCheckStartupRecoveryCoordinator.CloseWasRequested)
            {
                dnsCacheLearningTimer.Start();
                StartSoftwareLearning();
                ScheduleSoftwareReapply("startup");
            }
        }
    }

    private async Task<bool> ReconcileCloseDisconnectOnStartupAsync()
    {
        CloseDisconnectResult? result = null;
        try
        {
            await closeActions.RunRoutingExclusiveAsync(
                async _ =>
                {
                    result = await closeDisconnectCoordinator.ReconcileAsync(CancellationToken.None);
                },
                CancellationToken.None);
            if (result is { Success: true })
            {
                logger.Info("Close-disconnect startup reconciliation completed.");
                return true;
            }

            var unresolvedServiceNames = result?.UnresolvedTargets
                .Select(target => target.ServiceName)
                .ToArray() ?? [];
            logger.Error(
                "Close-disconnect startup reconciliation is unresolved. "
                + "Automatic enable, route renewal, DNS/software work, and update startup are blocked.");
            await ShowCloseDisconnectStartupFailureAsync(
                unresolvedServiceNames.Length == 0
                    ? FormatCloseDisconnectServiceNames(result)
                    : string.Join(Environment.NewLine, unresolvedServiceNames));
            return false;
        }
        catch (Exception ex)
        {
            logger.Error(
                "Close-disconnect startup reconciliation failed. Startup routing and update work remain blocked.",
                ex);
            await ShowCloseDisconnectStartupFailureAsync(FormatCloseDisconnectServiceNames(result));
            return false;
        }
        finally
        {
            CompleteCloseDisconnectStartupReconciliation();
        }
    }

    private async Task ShowCloseDisconnectStartupFailureAsync(string serviceNames)
    {
        if (isWindowClosing) return;
        ViewModel.AppendLog("Close cleanup unresolved; restart to retry");
        await AvaloniaModalDialog.ShowWarningAsync(
            this,
            "An interrupted WireGuard close cleanup is unresolved. Startup changes are blocked; "
            + "normal networking may still use WireGuard.\n\n"
            + "Unresolved WireGuard services:\n"
            + serviceNames
            + "\n\nThe close-disconnect journal was retained. Restart to retry.",
            "Wireguard Split Tunnel - Close cleanup unresolved");
    }

    private bool TryDeferCloseDisconnectStartup()
    {
        if (!closeDisconnectStartupReconciliationActive) return false;
        closeDisconnectStartupCloseDeferred = true;
        return true;
    }

    private void CompleteCloseDisconnectStartupReconciliation()
    {
        if (!closeDisconnectStartupReconciliationActive) return;
        closeDisconnectStartupReconciliationActive = false;
        if (!closeDisconnectStartupCloseDeferred) return;
        closeDisconnectStartupCloseDeferred = false;
        ResumeWindowCloseAfterConfigCheck();
    }

    private static string FormatCloseDisconnectServiceNames(CloseDisconnectResult? result)
    {
        var names = result?.UnresolvedTargets
            .Select(target => target.ServiceName)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(name => name, StringComparer.OrdinalIgnoreCase)
            .ToArray() ?? [];
        return names.Length == 0
            ? "(unresolved service names unavailable; cleanup remains pending)"
            : string.Join(Environment.NewLine, names);
    }

    private async Task WaitForInstallCommitAsync()
    {
        if (installCommitEvent is null)
        {
            throw new InvalidOperationException("The authenticated installer commit event is unavailable.");
        }

        var committed = await Task.Run(() => installCommitEvent.WaitOne(TimeSpan.FromSeconds(90)));
        if (!committed)
        {
            throw new TimeoutException("The installer did not commit startup within 90 seconds.");
        }

        await WaitForInstallTransactionCompletionAsync();
    }

    private static async Task WaitForInstallTransactionCompletionAsync()
    {
        var journalPath = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles),
            "WireguardSplitTunnel.install-transaction.json");
        var deadline = DateTime.UtcNow.AddSeconds(30);
        while (File.Exists(journalPath) && DateTime.UtcNow < deadline)
        {
            await Task.Delay(100);
        }

        if (File.Exists(journalPath))
        {
            throw new TimeoutException("The installer transaction did not finish within 30 seconds.");
        }
    }

    private void OnNetworkAddressChanged(object? sender, EventArgs e) =>
        ScheduleSoftwareReapply("network address changed");

    private void OnNetworkAvailabilityChanged(object? sender, NetworkAvailabilityEventArgs e)
    {
        if (e.IsAvailable)
        {
            ScheduleSoftwareReapply("network availability changed");
        }
    }

    private async void OnDnsCacheLearningTimerTick(object? sender, EventArgs e)
    {
        if (isWindowClosing || configCheckCoordinator.IsActive)
        {
            return;
        }

        if (!await renewSemaphore.WaitAsync(0))
        {
            return;
        }

        Interlocked.Exchange(ref renewInProgress, 1);
        try
        {
            if (configCheckCoordinator.IsActive || !detector.TryGetActiveInterface(out _))
            {
                return;
            }

            var result = await incrementalDnsRouteReconciler.ReconcileAsync(
                state,
                async (toAdd, token) =>
                {
                    if (configCheckCoordinator.IsActive)
                    {
                        throw new OperationCanceledException("Config check started before incremental route application.");
                    }

                    await ApplyRoutesViaCurrentWireGuardAsync(toAdd, [], token);
                    if (configCheckCoordinator.IsActive)
                    {
                        throw new OperationCanceledException("Config check started before incremental route healing.");
                    }

                    await HealMissingDomainRoutesAsync(toAdd.ToList(), token);
                },
                dnsCacheLearningCts.Token);

            if (result.StateChanged)
            {
                incrementalDomainStateSavePending = true;
            }

            if (!result.StateChanged && !incrementalDomainStateSavePending)
            {
                return;
            }

            stateStore.Save(state);
            appliedStateStore.Save(RuleStateMutations.Clone(state));
            incrementalDomainStateSavePending = false;
            RaiseExternalStateChanged();
        }
        catch (OperationCanceledException) when (
            dnsCacheLearningCts.IsCancellationRequested || configCheckCoordinator.IsActive)
        {
            logger.Info("Incremental DNS learning canceled.");
        }
        catch (Exception ex)
        {
            logger.Error("Incremental DNS learning failed.", ex);
        }
        finally
        {
            Interlocked.Exchange(ref renewInProgress, 0);
            renewSemaphore.Release();
        }
    }

    private void NormalizeUnifiedGlobalModeOnLoad()
    {
        if (state.DomainGlobalDefaultMode != state.SoftwareGlobalDefaultMode)
        {
            state = state with { SoftwareGlobalDefaultMode = state.DomainGlobalDefaultMode };
            stateStore.Save(state);
        }
    }

    private DomainRouteMode GetUnifiedGlobalMode() => state.DomainGlobalDefaultMode;

    // ------------------------------------------------------------------
    // IPlatformShellBridge implementation
    // ------------------------------------------------------------------

    public AppState LoadInitialState() => state;

    public void SaveState(AppState updatedState)
    {
        state = updatedState;
        stateStore.Save(state);
    }

    public AppState RollbackToAppliedState(AppState currentState)
    {
        state = RuleStateMutations.CloneForAppliedRollback(state, appliedStateStore.Load());
        stateStore.Save(state);
        return state;
    }

    public IReadOnlyList<string> DiscoverConfigPaths(AppState currentState) =>
        WireguardConfigCatalog.DiscoverConfigPaths(
            WireguardConfigCatalog.GetEffectiveConfigDirectories(currentState.CustomConfigDirectories));

    public async Task<string?> PickConfigFileAsync(TopLevel? topLevel, AppState currentState)
    {
        if (topLevel is null) return null;
        var files = await topLevel.StorageProvider.OpenFilePickerAsync(new FilePickerOpenOptions
        {
            Title = "Select WireGuard config",
            AllowMultiple = false,
            FileTypeFilter =
            [
                new FilePickerFileType("WireGuard Config") { Patterns = ["*.conf", "*.conf.dpapi"] },
                new FilePickerFileType("All files") { Patterns = ["*"] }
            ]
        });
        return files.Count == 0 ? null : files[0].Path.LocalPath;
    }

    public async Task<string?> PickCustomConfigFolderAsync(TopLevel? topLevel, AppState currentState)
    {
        if (topLevel is null) return null;
        var folders = await topLevel.StorageProvider.OpenFolderPickerAsync(new FolderPickerOpenOptions
        {
            Title = "Select extra folder to scan for WireGuard configs",
            AllowMultiple = false
        });
        return folders.Count == 0 ? null : folders[0].Path.LocalPath;
    }

    public string? GetActiveManagedInterface(AppState currentState) =>
        detector.TryGetActiveInterface(out var name) ? name : null;

    public async Task<SplitTunnelHealthInput> ProbeHealthInputAsync(
        AppState currentState,
        bool isConnecting,
        bool isVerifying,
        bool isDisconnecting,
        CancellationToken cancellationToken)
    {
        var active = detector.TryGetActiveInterface(out var wgName);
        var expectedIps = currentState.ManagedRouteSnapshot
            .Where(entry => entry.Domain != SoftwareSharedDomainDebt && !string.IsNullOrWhiteSpace(entry.IpAddress))
            .Select(entry => entry.IpAddress)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var verifiedCount = 0;
        var tailscaleDetected = false;
        try
        {
            tailscaleDetected = NetworkInterface.GetAllNetworkInterfaces()
                .Any(nic => nic.OperationalStatus == OperationalStatus.Up
                    && (nic.Name.Contains("tailscale", StringComparison.OrdinalIgnoreCase)
                        || nic.Description.Contains("tailscale", StringComparison.OrdinalIgnoreCase)));
        }
        catch
        {
            // Hint only.
        }

        if (active && expectedIps.Length > 0)
        {
            var wgIps = GetInterfaceIpv4Addresses(wgName);
            var allRoutes = GetAllIpv4Routes();
            verifiedCount = expectedIps.Count(ip => allRoutes.Any(route =>
                string.Equals(route.Destination, ip, StringComparison.OrdinalIgnoreCase)
                && string.Equals(route.Netmask, "255.255.255.255", StringComparison.Ordinal)
                && wgIps.Contains(route.InterfaceIp)));

            if (DateTimeOffset.UtcNow - lastPingAt >= TimeSpan.FromSeconds(10))
            {
                lastPingAt = DateTimeOffset.UtcNow;
                var ping = await RunProcessCaptureAsync("ping", "-n 1 -w 1000 1.1.1.1", cancellationToken);
                var parsed = NetworkPingOutputParser.Parse((ping.Stdout + "\n" + ping.Stderr).Trim(), ping.ExitCode);
                lastTunnelPingMs = parsed.Success ? parsed.RoundTripMs : null;
                lastSourceProbeTimedOut = !parsed.Success;
            }
        }
        else if (!active)
        {
            lastTunnelPingMs = null;
            lastSourceProbeTimedOut = false;
        }

        var baseInput = new SplitTunnelHealthInput(
            IsConnecting: isConnecting,
            IsVerifying: isVerifying,
            IsDisconnecting: isDisconnecting,
            ManagedInterfaceName: active ? wgName : null,
            ManagedInterfaceUp: active,
            ExpectedRouteCount: expectedIps.Length,
            VerifiedRouteCount: verifiedCount,
            TunnelPingMs: lastTunnelPingMs,
            SourceProbeTimedOut: lastSourceProbeTimedOut,
            DefaultRouteInterface: active ? "Ethernet" : null,
            TailscaleInterfaceDetected: tailscaleDetected,
            HasPendingDnsCleanupDebt: false);
        return await EnrichWindowsHealthInputAsync(baseInput, wgName, active, currentState, cancellationToken);
    }

    public async Task<PlatformOperationOutcome> ConnectAiSplitTunnelAsync(
        AppState currentState,
        string selectedConfigPath,
        CancellationToken cancellationToken)
    {
        state = AiSplitStateService.EnsureInitialized(currentState) with
        {
            SelectedTunnelConfigPath = selectedConfigPath,
            DomainGlobalDefaultMode = DomainRouteMode.BypassWireGuard,
            SoftwareGlobalDefaultMode = DomainRouteMode.BypassWireGuard
        };
        stateStore.Save(state);

        TryEnableSelectedTunnel(autoTriggered: false);
        await Task.Delay(TimeSpan.FromSeconds(4), cancellationToken);
        var active = detector.TryGetActiveInterface(out var iface);
        return new PlatformOperationOutcome(
            active,
            false,
            active ? $"AI split tunnel connected ({iface})." : "Tunnel start requested; waiting for adapter.",
            state);
    }

    public async Task<PlatformOperationOutcome> DisconnectAsync(
        AppState currentState,
        CancellationToken cancellationToken)
    {
        var preparation = await closeDisconnectCoordinator.PrepareAsync(cancellationToken);
        CloseDisconnectResult? disconnectResult = null;
        await closeActions.RunRoutingExclusiveAsync(
            async token =>
            {
                await RestoreBypassRoutesOnExitAsync(token);
                await CleanupSoftwareRoutesOnExitAsync();
                if (detector.TryGetActiveInterface(out var wgName))
                {
                    foreach (var entry in state.ManagedRouteSnapshot.Where(r => r.Domain != SoftwareSharedDomainDebt).ToArray())
                    {
                        if (entry.InterfaceIndex is int idx && entry.NextHop is string hop && entry.RouteMetric is int metric)
                        {
                            await softwareRouteWriter.DeleteAsync(new(entry.IpAddress, idx, hop, metric), CancellationToken.None);
                        }
                        else
                        {
                            await routeService.ApplyAsync(wgName, [], [entry.IpAddress], CancellationToken.None);
                        }

                        state.ManagedRouteSnapshot.Remove(entry);
                        stateStore.Save(state);
                    }
                }

                disconnectResult = await closeDisconnectCoordinator.DisconnectAsync(preparation, token);
            },
            cancellationToken);

        var succeeded = disconnectResult is { Success: true };
        return new PlatformOperationOutcome(
            succeeded,
            false,
            succeeded
                ? "Disconnected and restored routes."
                : "WireGuard service disconnect incomplete; review unresolved services.",
            state);
    }

    public async Task<PlatformOperationOutcome> ApplyPendingSplitRoutesAsync(
        AppState currentState,
        CancellationToken cancellationToken)
    {
        await DomainRouteOperationSerializer.RunAsync(renewSemaphore, () =>
        {
            if (isWindowClosing)
            {
                return;
            }

            state = AiSplitStateService.EnsureInitialized(currentState);
            stateStore.Save(state);
        });

        var renewed = await RenewDomainRoutesLockedAsync(showMessage: false, fromStartup: false);
        return new PlatformOperationOutcome(
            renewed,
            false,
            renewed ? "AI split routes applied." : "Route renewal skipped or failed.",
            state);
    }

    public Task<PlatformOperationOutcome> ForceRepairNetworkAsync(
        AppState currentState,
        CancellationToken cancellationToken) =>
        DisconnectAsync(currentState, cancellationToken);

    public async Task<PlatformOperationOutcome> EnableFullTunnelAsync(
        AppState currentState,
        string selectedConfigPath,
        CancellationToken cancellationToken)
    {
        state = currentState with
        {
            SelectedTunnelConfigPath = selectedConfigPath,
            DomainGlobalDefaultMode = DomainRouteMode.UseWireGuard,
            SoftwareGlobalDefaultMode = DomainRouteMode.UseWireGuard
        };
        stateStore.Save(state);
        TryEnableSelectedTunnel(autoTriggered: false);
        await Task.Delay(TimeSpan.FromSeconds(3), cancellationToken);
        return new PlatformOperationOutcome(true, false, "Full tunnel enable requested (Mode 1).", state);
    }

    public Task<NetworkMonitorSnapshot> CaptureDetailedMonitorAsync(
        AppState currentState,
        CancellationToken cancellationToken)
    {
        detector.TryGetActiveInterface(out var wgName);
        return networkMonitorService.CaptureAsync(currentState, wgName, cancellationToken);
    }

    public IReadOnlyList<PlatformSoftwareRuleRow> GetSoftwareRuleRows(AppState currentState) =>
        (currentState.SoftwareRules ?? [])
            .Select(rule => new PlatformSoftwareRuleRow(
                Id: SoftwareRoutePlanner.Fingerprint(rule),
                DisplayName: rule.ProcessName,
                SecondaryDetail: rule.ExecutablePath ?? string.Empty,
                Enabled: rule.Enabled,
                IncludeSubprocesses: rule.IncludeSubprocesses,
                LearnedIpCount: currentState.SoftwareLearnedDestinations
                    .FirstOrDefault(entry => entry.Fingerprint == SoftwareRoutePlanner.Fingerprint(rule))
                    ?.IpAddresses.Count ?? 0))
            .OrderBy(row => row.DisplayName, StringComparer.OrdinalIgnoreCase)
            .ToArray();

    public async Task<PlatformOperationOutcome> AddSoftwareRuleFromPickerAsync(
        TopLevel? topLevel,
        AppState currentState,
        CancellationToken cancellationToken)
    {
        IReadOnlyList<RunningSoftwareCandidate> candidates;
        try
        {
            candidates = runningSoftwareDiscovery.DiscoverRunningSoftware();
        }
        catch (Exception ex)
        {
            return new PlatformOperationOutcome(false, false, $"Could not list running apps: {ex.Message}", state);
        }

        var dialog = new RunningSoftwarePickerDialog(candidates);
        var addedOk = await dialog.ShowDialog<bool>(this);
        if (!addedOk)
        {
            return new PlatformOperationOutcome(false, true, "Software picker cancelled.", state);
        }

        var added = 0;
        foreach (var candidate in dialog.SelectedCandidates)
        {
            if (string.IsNullOrWhiteSpace(candidate.ExecutablePath) || !File.Exists(candidate.ExecutablePath))
            {
                continue;
            }

            var mutation = SoftwareRuleMutations.UpsertSoftwareRulePath(
                state,
                candidate.ProcessName,
                DomainRouteMode.UseWireGuard,
                includeSubprocesses: true,
                candidate.ExecutablePath);
            if (mutation is SoftwareRulePathMutationResult.Added or SoftwareRulePathMutationResult.Updated)
            {
                added++;
            }
        }

        stateStore.Save(state);
        ScheduleSoftwareReapply("software rule added");
        return new PlatformOperationOutcome(true, false, $"Software rules updated (+{added}).", state);
    }

    public Task<PlatformOperationOutcome> ToggleSoftwareRuleAsync(
        AppState currentState,
        string ruleId,
        bool enabled,
        bool includeSubprocesses,
        CancellationToken cancellationToken)
    {
        var rule = (state.SoftwareRules ?? []).FirstOrDefault(r => SoftwareRoutePlanner.Fingerprint(r) == ruleId);
        if (rule is null)
        {
            return Task.FromResult(new PlatformOperationOutcome(false, false, "Software rule not found.", state));
        }

        SoftwareRuleMutations.TrySetEnabled(state, rule.ProcessName, rule.ExecutablePath, enabled);
        SoftwareRuleMutations.TrySetIncludeSubprocesses(state, rule.ProcessName, rule.ExecutablePath, includeSubprocesses);
        stateStore.Save(state);
        ScheduleSoftwareReapply("software rule toggled");
        return Task.FromResult(new PlatformOperationOutcome(true, false, $"Updated rule for {rule.ProcessName}.", state));
    }

    public Task<PlatformOperationOutcome> RemoveSoftwareRuleAsync(
        AppState currentState,
        string ruleId,
        CancellationToken cancellationToken)
    {
        var rule = (state.SoftwareRules ?? []).FirstOrDefault(r => SoftwareRoutePlanner.Fingerprint(r) == ruleId);
        if (rule is null)
        {
            return Task.FromResult(new PlatformOperationOutcome(false, false, "Software rule not found.", state));
        }

        SoftwareRuleMutations.Remove(state, rule.ProcessName, rule.ExecutablePath);
        stateStore.Save(state);
        ScheduleSoftwareReapply("software rule removed");
        return Task.FromResult(new PlatformOperationOutcome(true, false, $"Removed rule for {rule.ProcessName}.", state));
    }

    public Task<PlatformOperationOutcome> RunConfigTestAsync(
        TopLevel? topLevel,
        AppState currentState,
        string selectedConfigPath,
        CancellationToken cancellationToken) =>
        RunConfigCheckCoreAsync(selectedConfigPath, cancellationToken);

    public PlatformUpdateUiState GetUpdateUiState(AppState currentState) =>
        BuildPlatformUpdateUiState(currentState);

    public Task SetAutoUpdateEnabledAsync(AppState currentState, bool enabled) =>
        SetAutoUpdatePreferenceAsync(enabled);

    public Task CheckForUpdatesAsync(AppState currentState) =>
        CheckForUpdatesInternalAsync();

    // ------------------------------------------------------------------
    // Serialized rollback & core Windows tunnel/route/software engines
    // ------------------------------------------------------------------

    private async Task RollbackToAppliedStateAsync()
    {
        await DomainRouteOperationSerializer.RunAsync(renewSemaphore, () =>
        {
            if (isWindowClosing)
            {
                return;
            }

            state = RuleStateMutations.CloneForAppliedRollback(state, appliedStateStore.Load());
            stateStore.Save(state);
            ViewModel.ReplaceState(state, resetAppliedSnapshot: true);
        });
    }

    private void TryEnableSelectedTunnel(bool autoTriggered)
    {
        if (isWindowClosing || configCheckCoordinator.IsActive ||
            configCheckStartupRecoveryCoordinator.IsTunnelEnableBlocked)
        {
            return;
        }

        var selectedPath = state.SelectedTunnelConfigPath;
        if (string.IsNullOrWhiteSpace(selectedPath) || !File.Exists(selectedPath))
        {
            return;
        }

        var wireguardExePath = ResolveWireguardExecutablePath();
        if (string.IsNullOrWhiteSpace(wireguardExePath))
        {
            return;
        }

        _ = TrackEnableTunnelProcessAsync(
            () =>
            {
                var installPath = WireguardAllowedIpsSanitizer.EnsureSanitizedConfigFile(
                    selectedPath,
                    WireguardAllowedIpsSanitizer.GetDefaultDerivedConfigDirectory());
                var installedTunnels = WindowsTunnelServiceDiscovery.ListInstalledTunnelNames();
                return new ProcessStartInfo
                {
                    FileName = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "cmd.exe"),
                    Arguments = "/c \"" + WindowsEnableTunnelCommandBuilder.BuildArguments(
                        wireguardExePath,
                        installPath,
                        installedTunnels) + "\"",
                    UseShellExecute = true,
                    Verb = "runas",
                    WindowStyle = ProcessWindowStyle.Hidden
                };
            },
            selectedPath,
            autoTriggered);
    }

    private static string? ResolveWireguardExecutablePath()
    {
        var candidates = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WireGuard", "wireguard.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "WireGuard", "wireguard.exe")
        };
        return candidates.FirstOrDefault(File.Exists);
    }

    private async Task TrackEnableTunnelProcessAsync(
        Func<ProcessStartInfo> startInfoFactory,
        string selectedPath,
        bool autoTriggered)
    {
        try
        {
            await enableTunnelCoordinator.RunAsync(
                startInfoFactory,
                () => !isWindowClosing && !configCheckCoordinator.IsActive &&
                    !configCheckStartupRecoveryCoordinator.IsTunnelEnableBlocked,
                () =>
                {
                    if (!isWindowClosing)
                    {
                        ViewModel.AppendLog($"Enabling ({WireguardConfigCatalog.GetTunnelName(selectedPath)})...");
                    }
                },
                async cancellationToken =>
                {
                    await Task.Delay(3000, cancellationToken);
                    var renewed = await RenewDomainRoutesAsync(
                        showMessage: false,
                        fromStartup: false,
                        cancellationToken);
                    if (isWindowClosing) return;
                    if (renewed)
                    {
                        ViewModel.AppendLog("Connected (Domain IP auto-renewed after enable).");
                        await ViewModel.RefreshHealthAsync(cancellationToken);
                    }
                },
                routingWorkCts.Token,
                selectedTunnel: WindowsTunnelServiceIdentity.FromTunnelName(
                    WireguardConfigCatalog.GetTunnelName(selectedPath)));
        }
        catch (OperationCanceledException) when (routingWorkCts.IsCancellationRequested)
        {
            logger.Info("Enable tunnel follow-on renewal canceled for application close.");
        }
        catch (Exception ex)
        {
            logger.Error("Failed to enable selected tunnel.", ex);
            if (!autoTriggered && !isWindowClosing)
            {
                ViewModel.AppendLog($"Failed to enable tunnel: {ex.Message}");
            }
        }
    }

    private async Task<bool> RenewDomainRoutesLockedAsync(bool showMessage, bool fromStartup)
    {
        if (configCheckCoordinator.IsActive) return false;
        var cancellationToken = routingWorkCts.Token;
        try
        {
            await renewSemaphore.WaitAsync(cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return false;
        }

        Interlocked.Exchange(ref renewInProgress, 1);
        try
        {
            if (isWindowClosing || configCheckCoordinator.IsActive) return false;
            return await RenewDomainRoutesAsync(showMessage, fromStartup, cancellationToken);
        }
        catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
        {
            return false;
        }
        finally
        {
            Interlocked.Exchange(ref renewInProgress, 0);
            renewSemaphore.Release();
        }
    }

    private async Task WaitForDomainRenewIdleAsync(CancellationToken cancellationToken)
    {
        while (Interlocked.CompareExchange(ref renewInProgress, 0, 0) == 1)
        {
            await Task.Delay(500, cancellationToken);
        }
    }

    private async Task<ApplicationStartupRoutingOutcome> AutoRenewDomainRoutesOnStartAsync()
    {
        try
        {
            await RenewDomainRoutesLockedAsync(showMessage: false, fromStartup: true);
            return ApplicationStartupRoutingOutcome.Completed;
        }
        catch (Exception ex)
        {
            logger.Error("Auto renew on startup failed.", ex);
            return ApplicationStartupRoutingOutcome.HandledFailure;
        }
    }

    private async Task RunPostInstallSelfTestsAsync()
    {
        try
        {
            await RenewDomainRoutesLockedAsync(showMessage: false, fromStartup: false);
            await Task.Delay(3000);
            logger.Info("Post-install self test completed.");
        }
        catch (Exception ex)
        {
            logger.Error("Post-install self test failed.", ex);
        }
    }

    private async Task<bool> RenewDomainRoutesAsync(bool showMessage, bool fromStartup, CancellationToken cancellationToken)
    {
        if (!await WaitForWireguardInterfaceAsync(TimeSpan.FromSeconds(20), cancellationToken))
        {
            return false;
        }

        detector.TryGetActiveInterface(out var wireguardInterfaceName);
        var forceBypassDefault = state.DomainGlobalDefaultMode == DomainRouteMode.BypassWireGuard;
        if (forceBypassDefault)
        {
            if (!IsRunningAsAdministrator()) return false;
            if (!TryGetBypassDefaultGateway(wireguardInterfaceName, out var bypassTarget)) return false;

            await EnsureDefaultRouteToBypassGatewayAsync(bypassTarget, cancellationToken);
            await EnsureMode2DualHalfDefaultRoutesAsync(wireguardInterfaceName, bypassTarget, cancellationToken);
            await EnsureWireGuardDnsReachableAsync(wireguardInterfaceName, cancellationToken);
            await VerifyBypassNotBlockedAsync(bypassTarget, cancellationToken);

            var compatibility = EvaluateRoutingCompatibility(wireguardInterfaceName, enabledSoftwareRuleCount: 0);
            if (compatibility.Status != RoutingStatus.Pass && !mode2RoutingWarningShownThisSession)
            {
                mode2RoutingWarningShownThisSession = true;
                logger.Info($"Mode2 routing {compatibility.Status}: {compatibility.Reason}");
            }
        }

        var coordinator = new RuleResolutionCoordinator(domainResolver);
        var enabledRules = state.DomainRules
            .Where(rule => rule.Enabled && rule.Mode == DomainRouteMode.UseWireGuard)
            .ToList();

        var directResolvedRules = await coordinator.ResolveEnabledRulesAsync(enabledRules, cancellationToken);
        var learnedRules = await LearnDnsCacheRulesAsync(enabledRules, cancellationToken).WaitAsync(cancellationToken);
        var resolvedRules = ResolvedRuleMergeService.Merge(directResolvedRules, learnedRules);

        var previousManagedIps = state.ManagedRouteSnapshot
            .Select(entry => entry.IpAddress)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

        var newSnapshot = resolvedRules
            .SelectMany(result => result.ResolvedIps.Select(ip => new ManagedRouteEntry(result.Rule.Domain, ip)))
            .GroupBy(entry => entry.IpAddress, StringComparer.OrdinalIgnoreCase)
            .Select(group => group.First())
            .ToList();

        var softwareNeeded = DesiredSoftwareIps();
        newSnapshot = SoftwareDomainRouteOwnership.RetainSharedDebt(newSnapshot, state.ManagedRouteSnapshot, softwareNeeded, state.SoftwareOwnedRoutes);
        var newIps = newSnapshot.Select(entry => entry.IpAddress).Distinct(StringComparer.OrdinalIgnoreCase).ToList();

        var toAdd = newSnapshot.Where(r => r.Domain != SoftwareSharedDomainDebt).Select(r => r.IpAddress).Distinct().ToList();
        var toRemove = previousManagedIps.Except(newIps, StringComparer.OrdinalIgnoreCase).ToList();

        await ApplyRoutesViaCurrentWireGuardAsync(toAdd, toRemove, cancellationToken);
        await HealMissingDomainRoutesAsync(toAdd, cancellationToken);

        newSnapshot = SoftwareDomainRouteOwnership.PreserveMetadata(newSnapshot, state.ManagedRouteSnapshot);
        ResolutionStateUpdater.Apply(state, resolvedRules);
        state = state with { ManagedRouteSnapshot = newSnapshot };
        stateStore.Save(state);
        appliedStateStore.Save(RuleStateMutations.Clone(state));
        return true;
    }

    private async Task<IReadOnlyCollection<ResolvedRule>> LearnDnsCacheRulesAsync(
        IReadOnlyCollection<DomainRule> enabledRules,
        CancellationToken cancellationToken)
    {
        try
        {
            var entries = await dnsCacheReader.ReadAsync(cancellationToken);
            return DnsCacheLearningService.LearnFromCache(enabledRules, entries);
        }
        catch (Exception ex) when (ex is not OperationCanceledException)
        {
            return [];
        }
    }

    private async Task HealMissingDomainRoutesAsync(List<string> expectedIps, CancellationToken cancellationToken)
    {
        if (expectedIps.Count == 0) return;
        for (var attempt = 1; attempt <= 3; attempt++)
        {
            if (!detector.TryGetActiveInterface(out var currentWireGuardInterfaceName))
            {
                await Task.Delay(1000, cancellationToken);
                continue;
            }

            var wireguardIps = GetInterfaceIpv4Addresses(currentWireGuardInterfaceName);
            if (wireguardIps.Count == 0)
            {
                await Task.Delay(1000, cancellationToken);
                continue;
            }

            var allRoutes = GetAllIpv4Routes();
            var missing = expectedIps
                .Where(ip => !allRoutes.Any(route =>
                    string.Equals(route.Destination, ip, StringComparison.OrdinalIgnoreCase)
                    && string.Equals(route.Netmask, "255.255.255.255", StringComparison.Ordinal)
                    && wireguardIps.Contains(route.InterfaceIp)))
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList();

            if (missing.Count == 0) return;
            await ApplyRoutesViaCurrentWireGuardAsync(missing, [], cancellationToken);
            await Task.Delay(2000, cancellationToken);
        }
    }

    private async Task ApplyRoutesViaCurrentWireGuardAsync(IEnumerable<string> toAdd, IEnumerable<string> toRemove, CancellationToken cancellationToken)
    {
        InvalidOperationException? lastInterfaceError = null;
        for (var attempt = 1; attempt <= 8; attempt++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!detector.TryGetActiveInterface(out var currentWireGuardInterfaceName)
                || string.IsNullOrWhiteSpace(currentWireGuardInterfaceName))
            {
                await Task.Delay(1000, cancellationToken);
                continue;
            }

            try
            {
                var protectedIps = DesiredSoftwareIps();
                protectedIps.UnionWith(state.SoftwareOwnedRoutes.Select(r => r.IpAddress));
                protectedIps.UnionWith(state.ManagedRouteSnapshot.Where(r => r.Domain == SoftwareSharedDomainDebt).Select(r => r.IpAddress));
                var additions = toAdd.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
                var shared = additions.Where(protectedIps.Contains).ToArray();
                if (shared.Length > 0)
                {
                    var targetInterface = state.SoftwareGlobalDefaultMode == DomainRouteMode.BypassWireGuard
                        ? SelectedSoftwareInterface() : FindNetworkInterface(currentWireGuardInterfaceName);
                    var index = targetInterface?.GetIPProperties().GetIPv4Properties()?.Index
                        ?? throw new InvalidOperationException("WireGuard interface does not expose an IPv4 interface index");
                    foreach (var ip in shared)
                    {
                        var owned = new SoftwareOwnedRoute(ip, index, "0.0.0.0", 3);
                        if (await softwareRouteWriter.EnsureAsync(owned, cancellationToken) && !state.SoftwareOwnedRoutes.Contains(owned))
                        {
                            state.SoftwareOwnedRoutes.Add(owned);
                            stateStore.Save(state);
                        }

                        if (!state.ManagedRouteSnapshot.Any(r => r.IpAddress == ip) && state.SoftwareOwnedRoutes.Contains(owned))
                        {
                            state.ManagedRouteSnapshot.Add(new("__domain_pending__", ip, targetInterface!.Name, index, owned.NextHop, owned.Metric));
                            stateStore.Save(state);
                        }
                    }
                }

                foreach (var ip in toRemove)
                {
                    var recorded = state.ManagedRouteSnapshot.FirstOrDefault(r => r.IpAddress == ip);
                    if (recorded is null || !SoftwareDomainRouteOwnership.CanRemoveDomainRoute(recorded, DesiredSoftwareIps(), state.SoftwareOwnedRoutes)) continue;
                    if (recorded.InterfaceIndex is int oldIndex && recorded.NextHop is string oldHop && recorded.RouteMetric is int oldMetric)
                    {
                        await softwareRouteWriter.DeleteAsync(new(ip, oldIndex, oldHop, oldMetric), cancellationToken);
                    }
                    else
                    {
                        await routeService.ApplyAsync(currentWireGuardInterfaceName, [], [ip], cancellationToken);
                    }
                }

                foreach (var ip in additions.Where(ip => !protectedIps.Contains(ip)))
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var actualIndex = FindNetworkInterface(currentWireGuardInterfaceName)?.GetIPProperties().GetIPv4Properties()?.Index
                        ?? throw new InvalidOperationException("WireGuard interface does not expose an IPv4 interface index");
                    await routeService.ApplyAsync(currentWireGuardInterfaceName, [ip], [], CancellationToken.None);
                    if (FindNetworkInterface(currentWireGuardInterfaceName)?.GetIPProperties().GetIPv4Properties()?.Index != actualIndex)
                    {
                        throw new InvalidOperationException("WireGuard interface changed during domain route installation");
                    }

                    var exact = await softwareRouteWriter.ReadExactAsync(new(ip, actualIndex, "0.0.0.0", 3), CancellationToken.None)
                        ?? throw new InvalidOperationException("Domain route could not be confirmed on its installation interface");
                    var existing = state.ManagedRouteSnapshot.FindIndex(r => r.IpAddress == ip);
                    var metadata = new ManagedRouteEntry(existing >= 0 ? state.ManagedRouteSnapshot[existing].Domain : "__domain_pending__",
                        ip, currentWireGuardInterfaceName, exact.InterfaceIndex, exact.NextHop, exact.Metric);
                    if (existing >= 0) state.ManagedRouteSnapshot[existing] = metadata; else state.ManagedRouteSnapshot.Add(metadata);
                    stateStore.Save(state);
                }

                return;
            }
            catch (InvalidOperationException ex) when (IsTransientWireGuardInterfaceError(ex))
            {
                lastInterfaceError = ex;
                await Task.Delay(1000, cancellationToken);
            }
        }

        throw lastInterfaceError ?? new InvalidOperationException("WireGuard interface is not ready for route apply.");
    }

    private static bool IsTransientWireGuardInterfaceError(InvalidOperationException ex) =>
        (ex.Message ?? string.Empty).Contains("was not found", StringComparison.OrdinalIgnoreCase)
        || (ex.Message ?? string.Empty).Contains("does not expose an IPv4 interface index", StringComparison.OrdinalIgnoreCase);

    private async Task<bool> WaitForWireguardInterfaceAsync(TimeSpan timeout, CancellationToken cancellationToken)
    {
        var started = DateTime.UtcNow;
        while (DateTime.UtcNow - started < timeout)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (detector.TryGetActiveInterface(out _)) return true;
            await Task.Delay(1000, cancellationToken);
        }

        return false;
    }

    private async Task RestoreNormalRoutingOnExitAsync(CancellationToken cancellationToken)
    {
        logger.Info("Restore on exit started.");
        if (!state.RestoreNormalRoutingOnExit)
        {
            logger.Info("Restore on exit disabled; close restore is a no-op.");
            return;
        }

        await RestoreBypassRoutesOnExitAsync(cancellationToken);
        var softwareOwnedBeforeCleanup = state.SoftwareOwnedRoutes.ToArray();
        await CleanupSoftwareRoutesOnExitAsync();
        if (!detector.TryGetActiveInterface(out var wireguardInterfaceName))
        {
            logger.Info("Restore on exit skipped: WireGuard interface not detected.");
            return;
        }

        state.ManagedRouteSnapshot.RemoveAll(r => softwareOwnedBeforeCleanup.Any(s => s.IpAddress == r.IpAddress
            && s.InterfaceIndex == r.InterfaceIndex && s.NextHop == r.NextHop && s.Metric == r.RouteMetric));
        for (var i = 0; i < state.ManagedRouteSnapshot.Count; i++)
        {
            var entry = state.ManagedRouteSnapshot[i];
            if (entry.InterfaceIndex is null && softwareOwnedBeforeCleanup.Any(s => s.IpAddress == entry.IpAddress))
            {
                state.ManagedRouteSnapshot[i] = entry with { Domain = SoftwareSharedDomainDebt };
            }
        }

        foreach (var entry in state.ManagedRouteSnapshot.Where(r => r.Domain != SoftwareSharedDomainDebt).ToArray())
        {
            if (entry.InterfaceIndex is int oldIndex && entry.NextHop is string oldHop && entry.RouteMetric is int oldMetric)
            {
                await softwareRouteWriter.DeleteAsync(new(entry.IpAddress, oldIndex, oldHop, oldMetric), CancellationToken.None);
            }
            else
            {
                await routeService.ApplyAsync(wireguardInterfaceName, [], [entry.IpAddress], CancellationToken.None);
            }

            state.ManagedRouteSnapshot.Remove(entry);
            stateStore.Save(state);
        }

        await RemoveWireGuardDnsHostRoutesAsync(wireguardInterfaceName, CancellationToken.None);
        stateStore.Save(state);
    }

    private Task RestoreBypassRoutesOnExitAsync(CancellationToken cancellationToken)
    {
        if (!state.LegacyBypassRoutesMigrated
            && GetUnifiedGlobalMode() == DomainRouteMode.BypassWireGuard
            && TryGetBypassDefaultGateway(string.Empty, out var target))
        {
            bypassRouteLeases.AdoptLegacyPair(BypassHalfDefaultKeys(target),
                state.BypassRouteChanges, () => stateStore.Save(state), enabled: true);
            state = state with { LegacyBypassRoutesMigrated = true };
            stateStore.Save(state);
        }

        bypassRouteLeases.Restore(state.BypassRouteChanges, () => stateStore.Save(state), cancellationToken);
        return Task.CompletedTask;
    }

    private async Task RemoveWireGuardDnsHostRoutesAsync(string wireguardInterfaceName, CancellationToken cancellationToken)
    {
        var nic = FindNetworkInterface(wireguardInterfaceName);
        var ipv4 = nic?.GetIPProperties().GetIPv4Properties();
        if (nic is null || ipv4 is null) return;

        foreach (var dnsIp in nic.GetIPProperties().DnsAddresses
                     .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
                     .Select(a => a.ToString())
                     .Distinct(StringComparer.OrdinalIgnoreCase))
        {
            await RunRouteCommandAsync($"delete {dnsIp} mask 255.255.255.255 0.0.0.0 if {ipv4.Index}", cancellationToken);
        }
    }

    private bool CanApplySoftwarePolicies() =>
        !isWindowClosing && !configCheckCoordinator.IsActive && !suppressAutoSoftwareReapply;

    private void ScheduleSoftwareReapply(string reason)
    {
        if (!CanApplySoftwarePolicies()) return;
        if (!(state.SoftwareRules ?? []).Any(rule => rule.Enabled)) return;
        if (!detector.TryGetActiveInterface(out _)) return;
        if (!IsRunningAsAdministrator()) return;

        var nextCts = new CancellationTokenSource();
        lock (softwareReapplyGate)
        {
            softwareReapplyDebounceCts?.Cancel();
            softwareReapplyDebounceCts = nextCts;
        }

        _ = Task.Run(async () =>
        {
            try
            {
                await Task.Delay(TimeSpan.FromSeconds(3), nextCts.Token);
                if (nextCts.IsCancellationRequested || !CanApplySoftwarePolicies()) return;

                if (Interlocked.CompareExchange(ref renewInProgress, 0, 0) == 1)
                {
                    await WaitForDomainRenewIdleAsync(nextCts.Token);
                    if (nextCts.IsCancellationRequested || !CanApplySoftwarePolicies()) return;
                }

                await Dispatcher.UIThread.InvokeAsync(() =>
                    ApplySoftwarePoliciesAsync(showMessage: false, triggerReason: $"auto re-apply ({reason})", nextCts.Token));
            }
            catch (OperationCanceledException)
            {
            }
            catch (Exception ex)
            {
                logger.Error($"Auto software rules re-apply failed ({reason}).", ex);
            }
            finally
            {
                lock (softwareReapplyGate)
                {
                    if (ReferenceEquals(softwareReapplyDebounceCts, nextCts)) softwareReapplyDebounceCts = null;
                    nextCts.Dispose();
                }
            }
        });
    }

    private async Task ApplySoftwarePoliciesAsync(bool showMessage, string triggerReason, CancellationToken cancellationToken)
    {
        using var linked = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, routingWorkCts.Token);
        cancellationToken = linked.Token;
        try
        {
            await softwareApplyCoordinator.RunAsync(
                CanApplySoftwarePolicies,
                async applyToken =>
                {
                    Interlocked.Exchange(ref softwareApplyInProgress, 1);
                    try
                    {
                        var selectedSoftwareInterface = SelectedSoftwareInterface();
                        if (selectedSoftwareInterface is null) return;
                        var wireguardInterfaceName = selectedSoftwareInterface.Name;
                        SoftwareRulePathRepair.RepairEnabledRulePaths(state, softwareExecutableLocator);
                        stateStore.Save(state);

                        var effectiveRules = (state.SoftwareRules ?? []).Where(rule => rule.Enabled).ToList();
                        await softwarePolicyService.ApplyAsync(
                            wireguardInterfaceName,
                            effectiveRules,
                            GetUnifiedGlobalMode(),
                            applyToken);
                    }
                    finally
                    {
                        Interlocked.Exchange(ref softwareApplyInProgress, 0);
                    }
                },
                cancellationToken);
        }
        catch (OperationCanceledException) when (routingWorkCts.IsCancellationRequested)
        {
            logger.Info("Software apply canceled for application close.");
        }
    }

    private RoutingCompatibility EvaluateRoutingCompatibility(string wireguardInterfaceName, int enabledSoftwareRuleCount)
    {
        var hasWireGuardHalfDefaults = HasWireGuardHalfDefaultRoute(wireguardInterfaceName);
        var defaultViaWireGuard = IsDefaultRouteViaWireGuard(wireguardInterfaceName);
        var hasBypassHalfDefaults = TryGetBypassDefaultGateway(wireguardInterfaceName, out var bypassTarget)
            && HasBypassHalfDefaultPreference(bypassTarget);
        return Mode2RoutingEvaluator.Evaluate(
            GetUnifiedGlobalMode(),
            enabledSoftwareRuleCount,
            hasWireGuardHalfDefaults,
            hasBypassHalfDefaults,
            defaultViaWireGuard);
    }

    private static List<Ipv4RouteEntry> GetAllIpv4Routes()
    {
        var startInfo = new ProcessStartInfo
        {
            FileName = "route",
            Arguments = "print -4",
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        using var process = Process.Start(startInfo)
            ?? throw new InvalidOperationException("Unable to start route print process.");
        var output = process.StandardOutput.ReadToEnd();
        process.WaitForExit();

        var routes = new List<Ipv4RouteEntry>();
        foreach (var line in output.Split(["\r\n", "\n"], StringSplitOptions.None))
        {
            var parts = line.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 5 || !IPAddress.TryParse(parts[0], out _) || !IPAddress.TryParse(parts[1], out _) || !IPAddress.TryParse(parts[3], out _))
            {
                continue;
            }

            routes.Add(new Ipv4RouteEntry(parts[0], parts[1], parts[2], parts[3], int.TryParse(parts[4], out var metric) ? metric : int.MaxValue));
        }

        return routes;
    }

    private static List<DefaultRouteEntry> GetDefaultRoutes()
    {
        return GetAllIpv4Routes()
            .Where(r => (r.Destination == "0.0.0.0" && r.Netmask == "0.0.0.0")
                        || (r.Destination == "0.0.0.0" && r.Netmask == "128.0.0.0")
                        || (r.Destination == "128.0.0.0" && r.Netmask == "128.0.0.0"))
            .Select(r => new DefaultRouteEntry(r.Destination, r.Netmask, r.Gateway, r.InterfaceIp, r.Metric))
            .ToList();
    }

    private static int PrefixLengthFromMask(string netmask) => netmask switch
    {
        "255.255.255.255" => 32,
        "255.255.255.0" => 24,
        "255.255.0.0" => 16,
        "255.0.0.0" => 8,
        "128.0.0.0" => 1,
        _ => 0
    };

    private static HashSet<string> GetInterfaceIpv4Addresses(string interfaceName)
    {
        var nic = FindNetworkInterface(interfaceName);
        if (nic is null) return new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        return nic.GetIPProperties().UnicastAddresses
            .Where(item => item.Address.AddressFamily == AddressFamily.InterNetwork)
            .Select(item => item.Address.ToString())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
    }

    private static bool TryGetBypassDefaultGateway(string wireguardInterfaceName, out DefaultGatewayTarget target)
    {
        foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
        {
            if (nic.OperationalStatus != OperationalStatus.Up) continue;
            if (string.Equals(nic.Name, wireguardInterfaceName, StringComparison.OrdinalIgnoreCase)
                || nic.Name.Contains("wireguard", StringComparison.OrdinalIgnoreCase)
                || nic.Description.Contains("wireguard", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var ipv4 = nic.GetIPProperties().GetIPv4Properties();
            var gateway = nic.GetIPProperties().GatewayAddresses
                .Select(item => item?.Address)
                .FirstOrDefault(address =>
                    address is not null
                    && address.AddressFamily == AddressFamily.InterNetwork
                    && !IPAddress.Any.Equals(address)
                    && !IPAddress.None.Equals(address));
            if (ipv4 is null || gateway is null) continue;

            target = new DefaultGatewayTarget(nic.Name, ipv4.Index, gateway.ToString());
            return true;
        }

        target = new DefaultGatewayTarget(string.Empty, -1, string.Empty);
        return false;
    }

    private Task EnsureDefaultRouteToBypassGatewayAsync(DefaultGatewayTarget target, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        bypassRouteLeases.EnsureDefault(BypassKey(target, "0.0.0.0", 0), state.BypassRouteChanges, () => stateStore.Save(state));
        return Task.CompletedTask;
    }

    private async Task EnsureMode2DualHalfDefaultRoutesAsync(string wireguardInterfaceName, DefaultGatewayTarget bypassTarget, CancellationToken cancellationToken)
    {
        bypassRouteLeases.EnsureHalfDefaults(
            BypassHalfDefaultKeys(bypassTarget),
            state.BypassRouteChanges,
            () => stateStore.Save(state),
            migrateLegacyPair: !state.LegacyBypassRoutesMigrated);
        if (!state.LegacyBypassRoutesMigrated)
        {
            state = state with { LegacyBypassRoutesMigrated = true };
            stateStore.Save(state);
        }

        var index = FindNetworkInterface(wireguardInterfaceName)?.GetIPProperties().GetIPv4Properties()?.Index;
        if (index is int wgIndex && wgIndex > 0)
        {
            await EnsureRouteChangeOrAddAsync($"0.0.0.0 mask 128.0.0.0 0.0.0.0 if {wgIndex} metric {WireGuardHalfDefaultMetric}", cancellationToken);
            await EnsureRouteChangeOrAddAsync($"128.0.0.0 mask 128.0.0.0 0.0.0.0 if {wgIndex} metric {WireGuardHalfDefaultMetric}", cancellationToken);
        }

        await Task.Delay(300, cancellationToken);
    }

    private static BypassRouteKey BypassKey(DefaultGatewayTarget target, string destination, int prefixLength)
    {
        var nic = FindNetworkInterface(target.InterfaceName)
            ?? throw new InvalidOperationException("The normal network adapter is no longer available.");
        return new(destination, prefixLength, target.InterfaceIndex, nic.Id, target.Gateway);
    }

    private static BypassRouteKey[] BypassHalfDefaultKeys(DefaultGatewayTarget target) =>
        [BypassKey(target, "0.0.0.0", 1), BypassKey(target, "128.0.0.0", 1)];

    private bool IsDefaultRouteViaWireGuard(string wireguardInterfaceName)
    {
        var defaults = GetDefaultRoutes();
        if (defaults.Count == 0) return false;
        var wgIps = GetInterfaceIpv4Addresses(wireguardInterfaceName);
        var best = defaults.OrderByDescending(r => PrefixLengthFromMask(r.Netmask)).ThenBy(r => r.Metric).First();
        return wgIps.Contains(best.InterfaceIp);
    }

    private bool HasWireGuardHalfDefaultRoute(string wireguardInterfaceName)
    {
        var wgIps = GetInterfaceIpv4Addresses(wireguardInterfaceName);
        return GetDefaultRoutes().Any(r => PrefixLengthFromMask(r.Netmask) == 1 && wgIps.Contains(r.InterfaceIp));
    }

    private bool HasBypassHalfDefaultPreference(DefaultGatewayTarget target)
    {
        var defaults = GetDefaultRoutes();
        var bypassIps = GetInterfaceIpv4Addresses(target.InterfaceName);
        if (defaults.Count == 0 || bypassIps.Count == 0) return false;
        var low = defaults.Where(r => r.Destination == "0.0.0.0" && r.Netmask == "128.0.0.0").OrderBy(r => r.Metric).FirstOrDefault();
        var high = defaults.Where(r => r.Destination == "128.0.0.0" && r.Netmask == "128.0.0.0").OrderBy(r => r.Metric).FirstOrDefault();
        return low is not null && high is not null && bypassIps.Contains(low.InterfaceIp) && bypassIps.Contains(high.InterfaceIp);
    }

    private async Task EnsureRouteChangeOrAddAsync(string args, CancellationToken cancellationToken)
    {
        var change = await RunRouteCommandAsync($"change {args}", cancellationToken);
        if (change.Success) return;
        var add = await RunRouteCommandAsync($"add {args}", cancellationToken);
        if (!add.Success && !(add.Stdout + add.Stderr).Contains("already exists", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException($"Failed to configure route {args}: {add.Stderr}");
        }
    }

    private async Task VerifyBypassNotBlockedAsync(DefaultGatewayTarget bypassTarget, CancellationToken cancellationToken)
    {
        var result = await RunProcessCaptureAsync("ping", $"{bypassTarget.Gateway} -n 1", cancellationToken);
        if ((result.Stdout + result.Stderr).Contains("General failure", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("Bypass route blocked by WireGuard kill switch.");
        }
    }

    private async Task EnsureWireGuardDnsReachableAsync(string wireguardInterfaceName, CancellationToken cancellationToken)
    {
        var nic = FindNetworkInterface(wireguardInterfaceName);
        if (nic is null || !IsRunningAsAdministrator()) return;
        var dnsServers = nic.GetIPProperties().DnsAddresses
            .Where(a => a.AddressFamily == AddressFamily.InterNetwork)
            .Select(a => a.ToString())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();
        if (dnsServers.Count == SafeDnsFallbackServers.Length && !SafeDnsFallbackServers.Except(dnsServers, StringComparer.OrdinalIgnoreCase).Any()) return;
        var escaped = nic.Name.Replace("\"", "\"\"", StringComparison.Ordinal);
        await RunProcessCaptureAsync("netsh", $"interface ip set dns name=\"{escaped}\" static {SafeDnsFallbackServers[0]} primary", cancellationToken);
        for (var i = 1; i < SafeDnsFallbackServers.Length; i++)
        {
            await RunProcessCaptureAsync("netsh", $"interface ip add dns name=\"{escaped}\" {SafeDnsFallbackServers[i]} index={i + 1}", cancellationToken);
        }

        await RunProcessCaptureAsync("ipconfig", "/flushdns", cancellationToken);
    }

    private static NetworkInterface? FindNetworkInterface(string interfaceName)
    {
        if (string.IsNullOrWhiteSpace(interfaceName)) return null;
        var all = NetworkInterface.GetAllNetworkInterfaces();
        return all.FirstOrDefault(n => string.Equals(n.Name, interfaceName, StringComparison.OrdinalIgnoreCase))
            ?? all.FirstOrDefault(n => string.Equals(n.Description, interfaceName, StringComparison.OrdinalIgnoreCase))
            ?? all.FirstOrDefault(n => n.Name.Contains(interfaceName, StringComparison.OrdinalIgnoreCase))
            ?? all.FirstOrDefault(n => n.Description.Contains(interfaceName, StringComparison.OrdinalIgnoreCase));
    }

    private static async Task<RouteCommandResult> RunProcessCaptureAsync(string fileName, string arguments, CancellationToken cancellationToken)
    {
        var info = new ProcessStartInfo
        {
            FileName = fileName,
            Arguments = arguments,
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardError = true,
            RedirectStandardOutput = true
        };
        using var process = Process.Start(info)
            ?? throw new InvalidOperationException($"Unable to start process: {fileName} {arguments}");
        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync(cancellationToken);
        return new RouteCommandResult(process.ExitCode == 0, process.ExitCode, (await stdoutTask).Trim(), (await stderrTask).Trim());
    }

    private static async Task<RouteCommandResult> RunRouteCommandAsync(string arguments, CancellationToken cancellationToken)
    {
        var result = await RunProcessCaptureAsync("route", arguments, cancellationToken);
        var combined = (result.Stdout + Environment.NewLine + result.Stderr).Trim();
        var failed = combined.Contains("failed", StringComparison.OrdinalIgnoreCase)
            || combined.Contains("not found", StringComparison.OrdinalIgnoreCase);
        return new RouteCommandResult(result.ExitCode == 0 && string.IsNullOrWhiteSpace(result.Stderr) && !failed, result.ExitCode, result.Stdout, result.Stderr);
    }

    private static ApplicationCloseRequest CreateApplicationCloseRequest(bool isPostInstallSelfTest)
    {
        var creationTimeFileTimeUtc = 0L;
        try
        {
            using var process = Process.GetCurrentProcess();
            creationTimeFileTimeUtc = process.StartTime.ToUniversalTime().ToFileTimeUtc();
        }
        catch
        {
        }

        return new ApplicationCloseRequest(
            IsElevated: IsRunningAsAdministrator(),
            IsPostInstallSelfTest: isPostInstallSelfTest,
            ProcessId: Environment.ProcessId,
            CreationTimeFileTimeUtc: creationTimeFileTimeUtc,
            ImagePath: Environment.ProcessPath ?? string.Empty);
    }

    private static bool IsRunningAsAdministrator()
    {
        using var identity = WindowsIdentity.GetCurrent();
        return new WindowsPrincipal(identity).IsInRole(WindowsBuiltInRole.Administrator);
    }

    private sealed record RouteCommandResult(bool Success, int ExitCode, string Stdout, string Stderr);
    private sealed record DefaultGatewayTarget(string InterfaceName, int InterfaceIndex, string Gateway);
    private sealed record DefaultRouteEntry(string Destination, string Netmask, string Gateway, string InterfaceIp, int Metric);
    private sealed record Ipv4RouteEntry(string Destination, string Netmask, string Gateway, string InterfaceIp, int Metric);
}
