using FluentAssertions;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class SplitTunnelHealthEvaluatorTests
{
    [Fact]
    public void Evaluate_TunnelUpWithZeroVerifiedRoutes_NeverReportsConnected()
    {
        var snapshot = SplitTunnelHealthEvaluator.Evaluate(new SplitTunnelHealthInput(
            ManagedInterfaceName: "utun6",
            ManagedInterfaceUp: true,
            ExpectedRouteCount: 12,
            VerifiedRouteCount: 0,
            DefaultRouteInterface: "en0",
            TailscaleInterfaceDetected: true));

        snapshot.LifecycleState.Should().Be(ConnectionLifecycleState.RouteApplyFailed);
        snapshot.OverallStatus.Should().Be(HealthCheckStatus.Error);
        snapshot.Items.Single(item => item.Key == "routes").Status.Should().Be(HealthCheckStatus.Error);
        snapshot.Items.Single(item => item.Key == "tailscale").Status.Should().Be(HealthCheckStatus.Healthy);
    }

    [Fact]
    public void Evaluate_ConnectedWithTailscaleCoexistence_ReportsHealthy()
    {
        var snapshot = SplitTunnelHealthEvaluator.Evaluate(new SplitTunnelHealthInput(
            ManagedInterfaceName: "utun6",
            ManagedInterfaceUp: true,
            ExpectedRouteCount: 10,
            VerifiedRouteCount: 10,
            TunnelPingMs: 28,
            DefaultRouteInterface: "en0",
            TailscaleInterfaceDetected: true,
            HasPendingDnsCleanupDebt: false));

        snapshot.LifecycleState.Should().Be(ConnectionLifecycleState.Connected);
        snapshot.OverallStatus.Should().Be(HealthCheckStatus.Healthy);
        snapshot.Items.Should().OnlyContain(item => item.Status == HealthCheckStatus.Healthy);
        snapshot.Items.Single(item => item.Key == "tunnel").Detail.Should().Contain("28 ms");
    }

    [Fact]
    public void Evaluate_BlockedByExitNode_ReportsBlockedStateAndConflict()
    {
        var snapshot = SplitTunnelHealthEvaluator.Evaluate(new SplitTunnelHealthInput(
            LastStartBlockedByExitNode: true,
            DefaultRouteInterface: "utun4",
            TailscaleInterfaceDetected: true));

        snapshot.LifecycleState.Should().Be(ConnectionLifecycleState.BlockedByExitNode);
        snapshot.OverallStatus.Should().Be(HealthCheckStatus.Error);
        snapshot.Items.Single(item => item.Key == "tailscale").Status.Should().Be(HealthCheckStatus.Error);
    }

    [Fact]
    public void Evaluate_PendingDnsDebt_FlagsDnsWarning()
    {
        var snapshot = SplitTunnelHealthEvaluator.Evaluate(new SplitTunnelHealthInput(
            ManagedInterfaceName: "utun6",
            ManagedInterfaceUp: true,
            ExpectedRouteCount: 5,
            VerifiedRouteCount: 5,
            DefaultRouteInterface: "en0",
            HasPendingDnsCleanupDebt: true));

        snapshot.LifecycleState.Should().Be(ConnectionLifecycleState.Connected);
        snapshot.OverallStatus.Should().Be(HealthCheckStatus.Warning);
        snapshot.Items.Single(item => item.Key == "dns").Status.Should().Be(HealthCheckStatus.Warning);
    }

    [Fact]
    public void CountVerifiedHostRoutes_MatchesOnlyExactInterfaceAndHostEntries()
    {
        const string netstatOutput = """
            Routing tables

            Internet:
            Destination        Gateway            Flags               Netif Expire
            default            192.168.1.1        UGScg                 en0
            104.18.32.47       link#22            UHS                 utun6
            172.64.155.209/32  link#22            UHS                 utun6
            198.51.100.10      link#18            UHS                 utun4
            104.18/16          link#22            UCS                 utun6
            """;

        var count = MacNetstatRouteVerifier.CountVerifiedHostRoutes(
            netstatOutput,
            "utun6",
            ["104.18.32.47", "172.64.155.209", "198.51.100.10", "104.18.1.1"]);

        count.Should().Be(2);
    }

    [Fact]
    public void Evaluate_TunnelStalledOrLiveExitNodeOrMissingRoutes_EntersDegraded()
    {
        var stalled = SplitTunnelHealthEvaluator.Evaluate(new SplitTunnelHealthInput(
            ManagedInterfaceName: "utun8",
            ManagedInterfaceUp: true,
            ExpectedRouteCount: 5,
            VerifiedRouteCount: 5,
            DefaultRouteInterface: "en0",
            TunnelStalled: true));
        stalled.LifecycleState.Should().Be(ConnectionLifecycleState.Degraded);
        stalled.Items.Single(i => i.Key == "tunnel").Status.Should().Be(HealthCheckStatus.Error);

        var exitNodeLive = SplitTunnelHealthEvaluator.Evaluate(new SplitTunnelHealthInput(
            ManagedInterfaceName: "utun8",
            ManagedInterfaceUp: true,
            ExpectedRouteCount: 5,
            VerifiedRouteCount: 5,
            DefaultRouteInterface: "utun7",
            TailscaleInterfaceDetected: true));
        exitNodeLive.LifecycleState.Should().Be(ConnectionLifecycleState.Degraded);
        exitNodeLive.Items.Single(i => i.Key == "tailscale").Status.Should().Be(HealthCheckStatus.Error);

        var missing = SplitTunnelHealthEvaluator.Evaluate(new SplitTunnelHealthInput(
            ManagedInterfaceName: "utun8",
            ManagedInterfaceUp: true,
            ExpectedRouteCount: 5,
            VerifiedRouteCount: 3,
            DefaultRouteInterface: "en0",
            MissingRouteCount: 2));
        missing.LifecycleState.Should().Be(ConnectionLifecycleState.Degraded);
        missing.Items.Single(i => i.Key == "routes").Detail.Should().Contain("2 missing");
    }

    [Fact]
    public void Evaluate_DnsFailureAndMagicDnsMissing_FlagsExpectedStatuses()
    {
        var dnsFail = SplitTunnelHealthEvaluator.Evaluate(new SplitTunnelHealthInput(
            ManagedInterfaceName: "utun8",
            ManagedInterfaceUp: true,
            ExpectedRouteCount: 5,
            VerifiedRouteCount: 5,
            DefaultRouteInterface: "en0",
            DnsResolutionHealthy: false));
        dnsFail.LifecycleState.Should().Be(ConnectionLifecycleState.Degraded);
        dnsFail.Items.Single(i => i.Key == "dns").Status.Should().Be(HealthCheckStatus.Error);

        var magicMissing = SplitTunnelHealthEvaluator.Evaluate(new SplitTunnelHealthInput(
            ManagedInterfaceName: "utun8",
            ManagedInterfaceUp: true,
            ExpectedRouteCount: 5,
            VerifiedRouteCount: 5,
            DefaultRouteInterface: "en0",
            TailscaleInterfaceDetected: true,
            MagicDnsExpectedButMissing: true));
        magicMissing.LifecycleState.Should().Be(ConnectionLifecycleState.Connected);
        magicMissing.OverallStatus.Should().Be(HealthCheckStatus.Warning);
        magicMissing.Items.Single(i => i.Key == "dns").Status.Should().Be(HealthCheckStatus.Warning);
    }
}
