using FluentAssertions;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class TunnelStallDetectorTests
{
    [Fact]
    public void EvaluateMacSample_RequiresTwoPingFailuresAnd60SecondsIdleRx()
    {
        var detector = new TunnelStallDetector();
        var t0 = DateTimeOffset.Parse("2026-12-27T08:00:00Z");

        detector.EvaluateMacSample(pingAttempted: true, pingSucceeded: false, rxBytes: 1000, t0)
            .IsStalled.Should().BeFalse();

        // Still under 60s idle even after second failure.
        detector.EvaluateMacSample(pingAttempted: true, pingSucceeded: false, rxBytes: 1000, t0.AddSeconds(20))
            .IsStalled.Should().BeFalse();

        // Over 60s idle and >= 2 consecutive failures -> stalled.
        detector.EvaluateMacSample(pingAttempted: false, pingSucceeded: false, rxBytes: 1000, t0.AddSeconds(65))
            .IsStalled.Should().BeTrue();

        // Receiving bytes clears stall.
        detector.EvaluateMacSample(pingAttempted: false, pingSucceeded: false, rxBytes: 2500, t0.AddSeconds(70))
            .IsStalled.Should().BeFalse();
    }

    [Fact]
    public void ParseLatestHandshakeAgeSeconds_ParsesFreshestPeerTimestamp()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_700_000_200);
        const string output = "peerA=\t1699999900\npeerB=\t1700000150\npeerC=\t0\n";

        var age = TunnelStallDetector.ParseLatestHandshakeAgeSeconds(output, now);
        age.Should().Be(50);
        TunnelStallDetector.IsWindowsHandshakeStalled(age).Should().BeFalse();
        TunnelStallDetector.IsWindowsHandshakeStalled(181).Should().BeTrue();
    }
}
