using Avalonia.Threading;
using WireguardSplitTunnel.App.Services;
using WireguardSplitTunnel.Core.Models;
using WireguardSplitTunnel.Core.Updates;
using WireguardSplitTunnel.UI.Abstractions;
using WireguardSplitTunnel.WindowsUpdate.Staging;

namespace WireguardSplitTunnel.App;

public partial class MainWindow
{
    private WindowsUpdateCompositionRoot? windowsUpdate;
    private readonly UpdateStartupHealthContext?
        updateStartupHealthContext;
    private ApplicationUpdateStartupOrchestrator?
        updateStartupOrchestrator;
    private bool updateStartupCompleted;
    private bool updateStatusIsBusy;
    private bool updateEventsDetached;
    private bool updateControlInteractive;
    private bool checkButtonEnabled;
    private string updateBadgeText = "v0.3.0";
    private string updateStatusText = "Automatic update checks will start after routing is ready";

    private void InitializeWindowsUpdate()
    {
        if (windowsUpdate is null)
        {
            updateControlInteractive = false;
            checkButtonEnabled = false;
            updateBadgeText = "Unavailable";
            updateStatusText = "Automatic updates are unavailable in this run";
            return;
        }

        windowsUpdate.ConfigureAutomaticEnabled(state.AutoUpdateEnabled);
        updateControlInteractive = false;
        checkButtonEnabled = false;
        if (runPostInstallSelfTestOnLoad || windowsUpdate.IsPostInstallSelfTest)
        {
            updateBadgeText = "Self-test";
            updateStatusText = "Update work is disabled during post-install self test";
            return;
        }

        windowsUpdate.StatusChanged += OnWindowsUpdateStatusChanged;
        updateBadgeText = state.AutoUpdateEnabled ? "Auto" : "Manual";
        updateStatusText = state.AutoUpdateEnabled
            ? "Automatic update checks will start after routing is ready"
            : "Automatic update checks are disabled";
    }

    private void LoadWindowsUpdateSettingsToUi()
    {
        suppressSettingsEvents = true;
        try
        {
            RaiseExternalStateChanged();
        }
        finally
        {
            suppressSettingsEvents = false;
        }
    }

    private async Task RunWindowsUpdateStartupAsync(
        ApplicationStartupRoutingOutcome routingOutcome)
    {
        if (windowsUpdate is null)
        {
            return;
        }

        windowsUpdate.ConfigureAutomaticEnabled(state.AutoUpdateEnabled);
        updateStartupOrchestrator ??=
            new ApplicationUpdateStartupOrchestrator(
                windowsUpdate,
                new ApplicationUpdateStartupRequest(
                    InteractiveWindowInitialized: true,
                    PrimaryStateLoaded: true,
                    routingOutcome,
                    runPostInstallSelfTestOnLoad,
                    updateStartupHealthContext),
                () => isWindowClosing);
        var result = await updateStartupOrchestrator
            .RunOnceAsync(CancellationToken.None);
        logger.Info(
            $"Update startup completed. "
            + $"outcome={result.Outcome}, "
            + $"health={result.HealthDisposition}, "
            + $"failure={result.Failure}, "
            + $"checksStarted={result.ChecksStarted}.");
        updateStartupCompleted =
            !isWindowClosing
            && (result.Outcome == ApplicationUpdateStartupOutcome.ChecksStarted
                || result.Outcome == ApplicationUpdateStartupOutcome.RecoverableFailure
                && result.Failure == ApplicationUpdateStartupFailure.StartChecks);
        ApplyWindowsUpdateControlAvailability();
        if (result.Outcome == ApplicationUpdateStartupOutcome.RecoverableFailure
            && !isWindowClosing)
        {
            updateStatusText = updateStartupCompleted
                ? "Update startup failed; retry with Check now"
                : "Update startup safety check failed; restart the application";
            RaiseExternalStateChanged();
        }
    }

    private async Task SetAutoUpdatePreferenceAsync(bool enabled)
    {
        if (suppressSettingsEvents
            || !updateStartupCompleted
            || isWindowClosing
            || windowsUpdate is null
            || runPostInstallSelfTestOnLoad)
        {
            return;
        }

        var prior = state;
        if (prior.AutoUpdateEnabled == enabled)
        {
            return;
        }

        var operation = windowsUpdate.BeginAutomaticEnabledChange();
        var updated = prior with { AutoUpdateEnabled = enabled };
        try
        {
            stateStore.Save(updated);
            state = updated;
        }
        catch (Exception ex)
        {
            logger.Error("Saving automatic update preference failed.", ex);
            if (operation.IsLatest)
            {
                RestoreAutomaticUpdatePreference(prior);
                updateStatusText = "Could not save the update preference";
            }

            try
            {
                await windowsUpdate.SetAutomaticEnabledAsync(
                    prior.AutoUpdateEnabled,
                    operation,
                    CancellationToken.None);
            }
            catch (Exception reconcileException)
            {
                logger.Error(
                    "Reconciling the unsaved automatic update preference failed.",
                    reconcileException);
            }

            if (operation.IsLatest)
            {
                updateStatusIsBusy = windowsUpdate.LatestRuntimeStatusIsBusy;
                ApplyWindowsUpdateControlAvailability();
                updateStatusText = "Could not save the update preference";
                RaiseExternalStateChanged();
            }

            return;
        }

        try
        {
            await windowsUpdate.SetAutomaticEnabledAsync(
                enabled,
                operation,
                CancellationToken.None);
            if (operation.IsLatest)
            {
                updateStatusIsBusy = windowsUpdate.LatestRuntimeStatusIsBusy;
                updateBadgeText = enabled ? "Auto" : "Manual";
                updateStatusText = enabled
                    ? "Automatic update checks are enabled"
                    : "Automatic update checks are disabled";
                ApplyWindowsUpdateControlAvailability();
            }
        }
        catch (Exception ex)
        {
            logger.Error("Applying automatic update preference failed.", ex);
            if (!operation.IsLatest)
            {
                return;
            }

            if (!enabled)
            {
                state = updated;
                updateBadgeText = "Manual";
                updateStatusText = "Automatic updates are disabled; cleanup will retry later";
                RaiseExternalStateChanged();
                return;
            }

            try
            {
                stateStore.Save(prior);
                state = prior;
            }
            catch (Exception rollbackException)
            {
                logger.Error("Rolling back automatic update preference failed.", rollbackException);
            }

            RestoreAutomaticUpdatePreference(prior);
            updateStatusText = "Could not enable automatic updates";
            RaiseExternalStateChanged();
        }
    }

    private async Task CheckForUpdatesInternalAsync()
    {
        if (isWindowClosing
            || !updateStartupCompleted
            || windowsUpdate is null
            || runPostInstallSelfTestOnLoad)
        {
            return;
        }

        checkButtonEnabled = false;
        RaiseExternalStateChanged();
        try
        {
            await windowsUpdate.CheckNowAsync(CancellationToken.None);
        }
        catch (Exception ex)
        {
            logger.Error("Manual update check failed.", ex);
            updateStatusText = "Update check failed; try again";
        }
        finally
        {
            ApplyWindowsUpdateControlAvailability();
        }
    }

    private void OnWindowsUpdateStatusChanged(
        object? sender,
        StampedWindowsUpdateStatus update)
    {
        if (!Dispatcher.UIThread.CheckAccess())
        {
            Dispatcher.UIThread.Post(() =>
                ApplyWindowsUpdateStatus(update.Status, update.GenerationStamp));
            return;
        }

        ApplyWindowsUpdateStatus(update.Status, update.GenerationStamp);
    }

    private void ApplyWindowsUpdateStatus(
        WindowsUpdateStatus status,
        LatestOperationStatusGate.Stamp generationStamp)
    {
        if (isWindowClosing || updateEventsDetached || !generationStamp.IsLatest)
        {
            return;
        }

        updateStatusIsBusy = status.IsBusy;
        updateStatusText = status.Message;
        ApplyWindowsUpdateControlAvailability();
    }

    private void PrepareWindowsUpdateForClose()
    {
        updateStartupCompleted = false;
        updateControlInteractive = false;
        checkButtonEnabled = false;
        if (windowsUpdate is null || updateEventsDetached)
        {
            return;
        }

        updateEventsDetached = true;
        windowsUpdate.StatusChanged -= OnWindowsUpdateStatusChanged;
    }

    private void ApplyWindowsUpdateControlAvailability()
    {
        var interactive =
            updateStartupCompleted
            && !isWindowClosing
            && !updateEventsDetached
            && windowsUpdate is not null
            && !runPostInstallSelfTestOnLoad
            && !windowsUpdate.IsPostInstallSelfTest;
        updateControlInteractive = interactive;
        checkButtonEnabled = interactive && !updateStatusIsBusy;
        RaiseExternalStateChanged();
    }

    private void DisposeWindowsUpdate()
    {
        PrepareWindowsUpdateForClose();
        windowsUpdate?.Dispose();
        windowsUpdate = null;
    }

    private void RestoreAutomaticUpdatePreference(AppState prior)
    {
        suppressSettingsEvents = true;
        try
        {
            state = prior;
            RaiseExternalStateChanged();
        }
        finally
        {
            suppressSettingsEvents = false;
        }
    }

    private PlatformUpdateUiState BuildPlatformUpdateUiState(AppState currentState) =>
        new(
            IsSupported: true,
            IsAutoUpdateConfigurable: windowsUpdate is not null,
            AutoUpdateEnabled: currentState.AutoUpdateEnabled,
            IsInteractive: updateControlInteractive,
            CheckButtonEnabled: checkButtonEnabled,
            BadgeText: updateBadgeText,
            StatusText: updateStatusText);
}
