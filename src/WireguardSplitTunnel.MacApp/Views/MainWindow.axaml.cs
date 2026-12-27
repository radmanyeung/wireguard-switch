using System.Diagnostics;
using System.Reflection;
using System.Runtime.Versioning;
using Avalonia.Controls;
using Avalonia.Controls.ApplicationLifetimes;
using Avalonia.Threading;
using WireguardSplitTunnel.Core.Models;
using WireguardSplitTunnel.Core.Services;
using WireguardSplitTunnel.Core.Updates;
using WireguardSplitTunnel.MacApp.Services;
using WireguardSplitTunnel.UI.Abstractions;
using WireguardSplitTunnel.UI.ViewModels;

namespace WireguardSplitTunnel.MacApp.Views;

[SupportedOSPlatform("macos")]
public partial class MainWindow : Window, IApplicationLifecycleController
{
    private readonly StateStore stateStore;
    private readonly StateStore appliedStateStore;
    private readonly MacPlatformShellBridge bridge;
    private AppState appState;
    private bool allowCloseWithoutRestore;
    private bool isExplicitQuitRequested;
    private bool exitCleanupInProgress;
    private IClassicDesktopStyleApplicationLifetime? desktopLifetime;

    public MainWindow()
    {
        InitializeComponent();

        var dataDirectory = GetDataDirectory();
        stateStore = new StateStore(Path.Combine(dataDirectory, "state.json"));
        appliedStateStore = new StateStore(Path.Combine(dataDirectory, "applied-state.json"));
        appState = PrimaryAppStateLoader.Load(stateStore);

        bridge = new MacPlatformShellBridge(
            dataDirectory,
            () => appState,
            updated =>
            {
                appState = updated;
                stateStore.Save(appState);
            },
            currentState => RuleStateMutations.CloneForAppliedRollback(appState, appliedStateStore.Load()),
            () => Dispatcher.UIThread.Post(() => { _ = RequestQuitAndRestoreAsync(); }));

        appState = bridge.ReconcileStartupState(appState);
        ViewModel = new MainShellViewModel(bridge, enableBackgroundTimers: true)
        {
            LifecycleController = this
        };
        DataContext = ViewModel;

        var currentRaw = VersionDisplay.FromAssembly(Assembly.GetExecutingAssembly()).TrimStart('v', 'V');
        if (SemanticVersion.TryParseNormalized(currentRaw, out var currentVersion))
        {
            var updateNotice = MacSelfUpdatePlanner.ReconcileStartupUpdateJournal(dataDirectory, currentVersion);
            if (!string.IsNullOrWhiteSpace(updateNotice))
            {
                ViewModel.AppendLog(updateNotice);
            }
        }

        _ = ViewModel.RefreshHealthAsync();
    }

    public MainShellViewModel ViewModel { get; }

    public bool IsReadyToCloseWithoutCleanup => allowCloseWithoutRestore;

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

    protected override void OnClosing(WindowClosingEventArgs e)
    {
        if (allowCloseWithoutRestore)
        {
            ViewModel.Dispose();
            base.OnClosing(e);
            return;
        }

        if (!isExplicitQuitRequested && ViewModel.CloseToTrayEnabled)
        {
            e.Cancel = true;
            HideMainWindowToTray();
            return;
        }

        if (!ViewModel.CurrentState.RestoreNormalRoutingOnExit)
        {
            allowCloseWithoutRestore = true;
            ViewModel.Dispose();
            base.OnClosing(e);
            desktopLifetime?.Shutdown();
            return;
        }

        e.Cancel = true;
        base.OnClosing(e);
        _ = CleanupThenCloseAsync();
    }

    private async Task CleanupThenCloseAsync()
    {
        if (exitCleanupInProgress)
        {
            return;
        }

        exitCleanupInProgress = true;
        try
        {
            using var cts = new CancellationTokenSource(TimeSpan.FromMinutes(2));
            var state = ViewModel.CurrentState;
            var generatedSplitConfigPath = Path.Combine(
                GetDataDirectory(),
                MacSplitTunnelConfigService.SplitTunnelConfigFileName);
            var splitMappingPresence = MacTunnelNameResolver.GetExactMappingPresence(
                MacSplitTunnelConfigService.SplitTunnelName);
            var splitTunnelPossiblyUp =
                MacTunnelLifecyclePlanner.ShouldAttemptCleanup(splitMappingPresence);
            var splitConfigPath = state.ActiveSplitTunnelConfigPath
                                  ?? (File.Exists(generatedSplitConfigPath)
                                      ? generatedSplitConfigPath
                                      : null);
            var rawTunnelName = state.ActiveRawTunnelName;
            var rawTunnelPossiblyUp = !string.IsNullOrWhiteSpace(rawTunnelName)
                && MacTunnelLifecyclePlanner.ShouldAttemptCleanup(
                    MacTunnelNameResolver.GetExactMappingPresence(rawTunnelName!));
            var managedRoutes = state.ManagedRouteSnapshot.ToList();
            var dnsRestorePlan = await bridge.BuildDnsRestorePlanAsync(state, cts.Token);

            var request = new MacCleanupRequest
            {
                SplitConfigPath = splitTunnelPossiblyUp
                                  && splitConfigPath is not null
                                  && File.Exists(splitConfigPath)
                    ? splitConfigPath
                    : null,
                RawTunnelName = rawTunnelPossiblyUp ? rawTunnelName : null,
                ManagedRoutesToRemove = managedRoutes,
                DnsRestorePlan = dnsRestorePlan
            };

            if (request.SplitConfigPath is not null
                || request.RawTunnelName is not null
                || request.ManagedRoutesToRemove.Count > 0
                || request.DnsRestorePlan.ServicesToRestore.Count > 0)
            {
                var result = await MacExitCleanupService.RunAsync(
                    request,
                    "WireGuard Switch is restoring normal routing before quitting",
                    cts.Token);
                var journalPath = state.RawTunnelDnsCleanupDebt?.JournalPath;
                appState = MacCleanupStateReducer.Apply(state, request, result);
                stateStore.Save(appState);
                if (appState.RawTunnelDnsCleanupDebt is null)
                {
                    MacDnsJournalService.TryDeleteJournal(journalPath);
                }
            }
        }
        catch (Exception ex)
        {
            Debug.WriteLine(ex);
        }
        finally
        {
            allowCloseWithoutRestore = true;
            Dispatcher.UIThread.Post(() =>
            {
                ViewModel.Dispose();
                Close();
                desktopLifetime?.Shutdown();
            });
        }
    }

    private static string GetDataDirectory() =>
        Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.UserProfile),
            "Library",
            "Application Support",
            "WireguardSplitTunnel");
}
