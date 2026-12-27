using System.IO;
using WireguardSplitTunnel.Core.ConfigCheck;
using WireguardSplitTunnel.Core.Services;
using WireguardSplitTunnel.UI.Abstractions;
using WireguardSplitTunnel.UI.Dialogs;

namespace WireguardSplitTunnel.App;

public partial class MainWindow
{
    private async Task<PlatformOperationOutcome> RunConfigCheckCoreAsync(
        string? selectedPath,
        CancellationToken cancellationToken)
    {
        if (isWindowClosing)
        {
            return new PlatformOperationOutcome(false, true, "Window is closing.", state);
        }

        string? selectedFullPath = null;
        CheckedConfig? config = null;
        WindowsConfigCheckAdapter? adapter = null;
        ConfigCheckResult? result = null;
        var summaryMessage = "Config test finished.";
        var succeeded = false;

        try
        {
            await configCheckCoordinator.RunAsync(
                _ => ConfirmInterruptionAsync(),
                RunWorkflowAsync,
                CompleteAsync,
                _ => { },
                cancellationToken);
        }
        catch (Exception)
        {
            LogConfigCheck(
                "Fatal",
                config?.Path ?? selectedFullPath ?? selectedPath ?? string.Empty,
                config?.Endpoint ?? string.Empty,
                "CoordinatorFailed");
            summaryMessage =
                "Config test could not be completed safely. Review the selected file, saved selection, and network state before retrying.";
            await AvaloniaModalDialog.ShowWarningAsync(this, summaryMessage, "Wireguard Split Tunnel");
        }

        return new PlatformOperationOutcome(succeeded, false, summaryMessage, state);

        async Task<bool> ConfirmInterruptionAsync()
        {
            if (string.IsNullOrWhiteSpace(selectedPath))
            {
                summaryMessage = "Select a plaintext .conf config first.";
                await AvaloniaModalDialog.ShowWarningAsync(this, summaryMessage, "Wireguard Split Tunnel");
                return false;
            }

            try
            {
                selectedFullPath = Path.GetFullPath(selectedPath);
                config = CheckedConfig.Parse(selectedFullPath);
            }
            catch (Exception)
            {
                LogConfigCheck("ParseFailed", selectedPath, string.Empty, "InvalidConfig");
                summaryMessage =
                    "The selected config cannot be tested. Select a valid plaintext single-peer NordVPN .conf file.";
                await AvaloniaModalDialog.ShowWarningAsync(this, summaryMessage, "Wireguard Split Tunnel");
                return false;
            }

            var confirmed = await AvaloniaModalDialog.ConfirmYesNoDefaultNoAsync(
                this,
                $"Testing the selected config means internet access may be interrupted while WireGuard tunnels are stopped and restored:\n{selectedFullPath}\n\nContinue?",
                "Wireguard Split Tunnel");
            return confirmed && !isWindowClosing;
        }

        async Task RunWorkflowAsync(CancellationToken workflowToken)
        {
            adapter = new WindowsConfigCheckAdapter(Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "WireguardSplitTunnel"));
            try
            {
                result = await ConfigCheckWorkflow.RunAsync(
                    config!,
                    adapter,
                    workflowToken,
                    restoreRoutesAsync: RestoreRoutesAsync,
                    derivedConfigPath: WireguardAllowedIpsSanitizer.SanitizeText(config!.Text).Changed
                        ? Path.Combine(
                            WireguardAllowedIpsSanitizer.GetDefaultDerivedConfigDirectory(),
                            Path.GetFileName(config.Path))
                        : null,
                    reconcileDerivedConfigAsync: ReconcileDerivedConfigAsync);
            }
            catch (OperationCanceledException) when (workflowToken.IsCancellationRequested)
            {
                LogConfigCheck("Canceled", config!.Path, config.Endpoint, "WorkflowCanceled");
                summaryMessage = "Config test was canceled. No Recycle Bin action was taken.";
                await AvaloniaModalDialog.ShowWarningAsync(this, summaryMessage, "Wireguard Split Tunnel");
            }
            catch (Exception ex)
            {
                logger.Error("Config check workflow failed.", ex);
                LogConfigCheck("Fatal", config!.Path, config.Endpoint, "WorkflowFailed");
                summaryMessage =
                    "Config test failed. No Recycle Bin action was taken. Review the selected config and network state before retrying.";
                await AvaloniaModalDialog.ShowWarningAsync(this, summaryMessage, "Wireguard Split Tunnel");
            }
        }

        async Task RestoreRoutesAsync(CancellationToken _)
        {
            var restored = await RenewDomainRoutesAsync(
                showMessage: false,
                fromStartup: false,
                CancellationToken.None);
            if (!restored)
            {
                throw new InvalidOperationException("Application routes could not be restored after config testing.");
            }
        }

        async Task CompleteAsync(CancellationToken completeToken)
        {
            if (result is not ConfigCheckResult completed
                || config is null
                || adapter is null
                || selectedFullPath is null
                || isWindowClosing)
            {
                return;
            }

            LogConfigCheck(completed.Status.ToString(), completed.ConfigPath, completed.Endpoint, completed.Reason, config.Country, completed.ObservedCountry);
            summaryMessage = $"Config test completed: {completed.Status} ({completed.Reason})";
            succeeded = completed.Status != ConfigCheckStatus.Unrepaired;

            if (!ConfigCheckDeletePolicy.MayOffer(completed.Status))
            {
                await AvaloniaModalDialog.ShowInfoAsync(
                    this,
                    $"Config test completed: {completed.Status}\n{completed.ConfigPath}\nEndpoint: {completed.Endpoint}\nReason: {completed.Reason}",
                    "Wireguard Split Tunnel");
                return;
            }

            if (!string.Equals(completed.ConfigPath, selectedFullPath, StringComparison.OrdinalIgnoreCase))
            {
                LogConfigCheck(completed.Status.ToString(), selectedFullPath, completed.Endpoint, "ResultPathMismatch");
                summaryMessage =
                    "Config test returned an unexpected file path. Nothing was recycled and the saved selection was kept.";
                await AvaloniaModalDialog.ShowWarningAsync(this, summaryMessage, "Wireguard Split Tunnel");
                return;
            }

            var recycle = await AvaloniaModalDialog.ConfirmYesNoDefaultNoAsync(
                this,
                $"Connection could not be repaired:\n{completed.ConfigPath}\n\nMove this file to the Recycle Bin?",
                "Wireguard Split Tunnel");
            if (!recycle || isWindowClosing)
            {
                return;
            }

            try
            {
                await adapter.RecycleUnrepairedAsync(config, completeToken);
            }
            catch (OperationCanceledException) when (completeToken.IsCancellationRequested)
            {
                LogConfigCheck("Canceled", completed.ConfigPath, completed.Endpoint, "RecycleCanceled");
                summaryMessage = "Recycling was canceled. The saved selection was kept.";
                await AvaloniaModalDialog.ShowWarningAsync(this, summaryMessage, "Wireguard Split Tunnel");
                return;
            }
            catch (Exception)
            {
                LogConfigCheck(completed.Status.ToString(), completed.ConfigPath, completed.Endpoint, "RecycleFailed");
                summaryMessage =
                    "The config could not be moved to the Recycle Bin. The saved selection was kept. Review the file and recovery state before retrying.";
                await AvaloniaModalDialog.ShowWarningAsync(this, summaryMessage, "Wireguard Split Tunnel");
                return;
            }

            var clearedState = state with { SelectedTunnelConfigPath = null };
            try
            {
                stateStore.Save(clearedState);
            }
            catch (Exception)
            {
                LogConfigCheck(completed.Status.ToString(), completed.ConfigPath, completed.Endpoint, "SelectionSaveFailed");
                summaryMessage =
                    "The file was moved to the Recycle Bin, but saving the selection could not be confirmed. The current selection was kept; review the config selection before continuing.";
                await AvaloniaModalDialog.ShowWarningAsync(this, summaryMessage, "Wireguard Split Tunnel");
                return;
            }

            state = clearedState;
        }
    }

    private async Task RecoverConfigCheckTransactionsOnStartupAsync()
    {
        var adapter = new WindowsConfigCheckAdapter(Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
            "WireguardSplitTunnel"));
        await configCheckStartupRecoveryCoordinator.RunAsync(
            adapter,
            reconcileDerivedConfigAsync: ReconcileDerivedConfigAsync,
            shouldRestoreRoutes: ShouldRestoreRecoveredRoutes,
            restoreRoutesAsync: RestoreRecoveredRoutesAsync,
            cancellationToken: routingWorkCts.Token);
    }

    private bool ShouldRestoreRecoveredRoutes(ConfigCheckRecoveredService service)
    {
        var tunnelName = WireguardConfigCatalog.GetTunnelName(service.SourcePath);
        return string.Equals(service.ServiceName, "WireGuardTunnel$" + tunnelName, StringComparison.OrdinalIgnoreCase)
            && SoftwareTunnelSelector.Select(state.SelectedTunnelConfigPath, [tunnelName]) is not null;
    }

    private async Task RestoreRecoveredRoutesAsync(CancellationToken _)
    {
        var restored = await RenewDomainRoutesAsync(
            showMessage: false,
            fromStartup: false,
            CancellationToken.None);
        if (!restored)
        {
            throw new IOException("Application routes could not be restored after config-check recovery.");
        }
    }

    private static Task ReconcileDerivedConfigAsync(ConfigCheckRestoreContext context, CancellationToken _)
    {
        WireguardAllowedIpsSanitizer.ReconcileRepairedConfigFile(
            context.SourcePath,
            context.DerivedConfigPath,
            context.SourceFingerprint);
        return Task.CompletedTask;
    }

    private void LogConfigCheck(
        string status,
        string path,
        string endpoint,
        string reason,
        string expectedCountry = "",
        string observedCountry = "")
    {
        var countries = expectedCountry.Length == 2 && observedCountry.Length == 2
            ? $", expected={expectedCountry}, observed={observedCountry}"
            : string.Empty;
        logger.Info($"Config check. status={status}, path={path}, endpoint={endpoint}, reason={reason}{countries}");
    }
}
