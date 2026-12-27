using WireguardSplitTunnel.Core.Models;
using WireguardSplitTunnel.Core.Services;
using WireguardSplitTunnel.UI.Abstractions;

namespace WireguardSplitTunnel.App;

public partial class MainWindow
{
    public Task<IReadOnlyList<ProfileLatencyResult>> ProbeProfileLatenciesAsync(
        IReadOnlyList<string> configPaths,
        CancellationToken cancellationToken) =>
        new EndpointLatencyProbe().ProbeAllAsync(configPaths, cancellationToken);

    public async Task<PlatformOperationOutcome> SwitchActiveProfileAsync(
        AppState currentState,
        string targetConfigPath,
        CancellationToken cancellationToken)
    {
        var updated = currentState with { SelectedTunnelConfigPath = targetConfigPath };
        if (detector.TryGetActiveInterface(out _))
        {
            var disconnected = await DisconnectAsync(updated, cancellationToken);
            if (!disconnected.Succeeded)
            {
                return disconnected;
            }

            updated = disconnected.UpdatedState with { SelectedTunnelConfigPath = targetConfigPath };
        }

        return await ConnectAiSplitTunnelAsync(updated, targetConfigPath, cancellationToken);
    }
}
