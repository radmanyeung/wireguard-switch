using Avalonia.Controls;
using WireguardSplitTunnel.Core.Models;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.UI.Abstractions;

public enum UiPlatformKind
{
    MacOS = 1,
    Windows = 2
}

public sealed record PlatformOperationOutcome(
    bool Succeeded,
    bool Cancelled,
    string Message,
    AppState UpdatedState);

public sealed record PlatformSoftwareRuleRow(
    string Id,
    string DisplayName,
    string SecondaryDetail,
    bool Enabled,
    bool IncludeSubprocesses,
    int LearnedIpCount);

public sealed record PlatformUpdateUiState(
    bool IsSupported,
    bool IsAutoUpdateConfigurable,
    bool AutoUpdateEnabled,
    bool IsInteractive,
    bool CheckButtonEnabled,
    string BadgeText,
    string StatusText,
    bool CanInstallUpdate = false,
    bool InstallInProgress = false);

public interface IPlatformShellBridge
{
    UiPlatformKind Platform { get; }

    string PlatformEngineBadge { get; }

    string DefaultConfigDirectoryDisplay { get; }

    bool SupportsConfigTest { get; }

    bool SupportsSoftwareRules { get; }

    bool SupportsSilentRouteRepair { get; }

    bool SupportsInAppInstall { get; }

    AppState LoadInitialState();

    void SaveState(AppState state);

    AppState RollbackToAppliedState(AppState currentState);

    IReadOnlyList<string> DiscoverConfigPaths(AppState state);

    Task<string?> PickConfigFileAsync(TopLevel? topLevel, AppState state);

    Task<string?> PickCustomConfigFolderAsync(TopLevel? topLevel, AppState state);

    string? GetActiveManagedInterface(AppState state);

    Task<SplitTunnelHealthInput> ProbeHealthInputAsync(
        AppState state,
        bool isConnecting,
        bool isVerifying,
        bool isDisconnecting,
        CancellationToken cancellationToken);

    Task<PlatformOperationOutcome> ConnectAiSplitTunnelAsync(
        AppState state,
        string selectedConfigPath,
        CancellationToken cancellationToken);

    Task<PlatformOperationOutcome> DisconnectAsync(
        AppState state,
        CancellationToken cancellationToken);

    Task<PlatformOperationOutcome> ApplyPendingSplitRoutesAsync(
        AppState state,
        CancellationToken cancellationToken);

    Task<PlatformOperationOutcome> ForceRepairNetworkAsync(
        AppState state,
        CancellationToken cancellationToken);

    Task<PlatformOperationOutcome> EnableFullTunnelAsync(
        AppState state,
        string selectedConfigPath,
        CancellationToken cancellationToken);

    Task<NetworkMonitorSnapshot> CaptureDetailedMonitorAsync(
        AppState state,
        CancellationToken cancellationToken);

    IReadOnlyList<PlatformSoftwareRuleRow> GetSoftwareRuleRows(AppState state);

    Task<PlatformOperationOutcome> AddSoftwareRuleFromPickerAsync(
        TopLevel? topLevel,
        AppState state,
        CancellationToken cancellationToken);

    Task<PlatformOperationOutcome> ToggleSoftwareRuleAsync(
        AppState state,
        string ruleId,
        bool enabled,
        bool includeSubprocesses,
        CancellationToken cancellationToken);

    Task<PlatformOperationOutcome> RemoveSoftwareRuleAsync(
        AppState state,
        string ruleId,
        CancellationToken cancellationToken);

    Task<PlatformOperationOutcome> RunConfigTestAsync(
        TopLevel? topLevel,
        AppState state,
        string selectedConfigPath,
        CancellationToken cancellationToken);

    PlatformUpdateUiState GetUpdateUiState(AppState state);

    Task SetAutoUpdateEnabledAsync(AppState state, bool enabled);

    Task CheckForUpdatesAsync(AppState state);

    Task<RouteDriftReport> DetectAiRouteDriftAsync(
        AppState state,
        CancellationToken cancellationToken);

    Task<PlatformOperationOutcome> RepairAiRoutesAsync(
        AppState state,
        RouteDriftReport report,
        CancellationToken cancellationToken);

    Task<PlatformOperationOutcome> InstallUpdateAsync(
        AppState state,
        CancellationToken cancellationToken);

    Task<IReadOnlyList<ProfileLatencyResult>> ProbeProfileLatenciesAsync(
        IReadOnlyList<string> configPaths,
        CancellationToken cancellationToken);

    Task<PlatformOperationOutcome> SwitchActiveProfileAsync(
        AppState state,
        string targetConfigPath,
        CancellationToken cancellationToken);

    event EventHandler? ExternalStateChanged;
}

public interface IApplicationLifecycleController
{
    void ShowMainWindow();

    void HideMainWindowToTray();

    Task RequestQuitAndRestoreAsync();
}
