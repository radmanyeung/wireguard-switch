using WireguardSplitTunnel.Core.Models;
using WireguardSplitTunnel.Core.Services;
using WireguardSplitTunnel.UI.Abstractions;

namespace WireguardSplitTunnel.App;

public partial class MainWindow
{
    private DateTimeOffset lastHandshakePollAt = DateTimeOffset.MinValue;
    private int? lastHandshakeAgeSeconds;

    public bool SupportsSilentRouteRepair => true;

    public bool SupportsInAppInstall => false;

    public async Task<RouteDriftReport> DetectAiRouteDriftAsync(
        AppState currentState,
        CancellationToken cancellationToken)
    {
        if (!detector.TryGetActiveInterface(out var wgName))
        {
            return new RouteDriftReport(true, [], [], []);
        }

        var initialized = AiSplitStateService.EnsureInitialized(currentState);
        var enabledRules = initialized.DomainRules
            .Where(rule => rule.Enabled && rule.Mode == DomainRouteMode.UseWireGuard)
            .ToList();
        var coordinator = new RuleResolutionCoordinator(domainResolver);
        var resolvedRules = await coordinator.ResolveEnabledRulesAsync(enabledRules, cancellationToken);

        var wgIps = GetInterfaceIpv4Addresses(wgName);
        var allRoutes = GetAllIpv4Routes();
        var verified = initialized.ManagedRouteSnapshot
            .Where(entry => entry.Domain != SoftwareDomainRouteOwnership.SharedDebtDomain
                            && !string.IsNullOrWhiteSpace(entry.IpAddress))
            .Select(entry => entry.IpAddress.Trim())
            .Where(ip => allRoutes.Any(route =>
                string.Equals(route.Destination, ip, StringComparison.OrdinalIgnoreCase)
                && string.Equals(route.Netmask, "255.255.255.255", StringComparison.Ordinal)
                && wgIps.Contains(route.InterfaceIp)))
            .ToHashSet(StringComparer.Ordinal);

        return AiRouteDriftDetector.Detect(initialized, wgName, verified, resolvedRules);
    }

    public Task<PlatformOperationOutcome> RepairAiRoutesAsync(
        AppState currentState,
        RouteDriftReport report,
        CancellationToken cancellationToken) =>
        ApplyPendingSplitRoutesAsync(currentState, cancellationToken);

    public Task<PlatformOperationOutcome> InstallUpdateAsync(
        AppState currentState,
        CancellationToken cancellationToken) =>
        Task.FromResult(new PlatformOperationOutcome(
            false,
            false,
            "Use the built-in Windows transactional auto-updater.",
            state));

    private async Task<SplitTunnelHealthInput> EnrichWindowsHealthInputAsync(
        SplitTunnelHealthInput baseInput,
        string? wgName,
        bool active,
        AppState currentState,
        CancellationToken cancellationToken)
    {
        if (!active || string.IsNullOrWhiteSpace(wgName))
        {
            lastHandshakeAgeSeconds = null;
            return baseInput;
        }

        if (DateTimeOffset.UtcNow - lastHandshakePollAt >= TimeSpan.FromSeconds(15))
        {
            lastHandshakePollAt = DateTimeOffset.UtcNow;
            try
            {
                // Read only peer latest-handshakes timestamps, never `wg show ... dump`.
                var wgExe = ResolveWgCliPath();
                if (!string.IsNullOrWhiteSpace(wgExe))
                {
                    var result = await RunProcessCaptureAsync(wgExe, $"show {wgName} latest-handshakes", cancellationToken);
                    lastHandshakeAgeSeconds = result.ExitCode == 0
                        ? TunnelStallDetector.ParseLatestHandshakeAgeSeconds(result.Stdout, DateTimeOffset.UtcNow)
                        : null;
                }
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch
            {
                lastHandshakeAgeSeconds = null;
            }
        }

        return baseInput with
        {
            HandshakeAgeSeconds = lastHandshakeAgeSeconds,
            TunnelStalled = TunnelStallDetector.IsWindowsHandshakeStalled(lastHandshakeAgeSeconds),
            MissingRouteCount = Math.Max(0, baseInput.ExpectedRouteCount - baseInput.VerifiedRouteCount)
        };
    }

    private static string? ResolveWgCliPath()
    {
        var candidates = new[]
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "WireGuard", "wg.exe"),
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFilesX86), "WireGuard", "wg.exe")
        };
        return candidates.FirstOrDefault(File.Exists);
    }
}
