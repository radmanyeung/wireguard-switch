using FluentAssertions;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class LightweightTrafficSamplerTests
{
    [Fact]
    public void Capture_ExcludesTailscaleAndOtherUtunFromDirectTraffic()
    {
        var current = new List<NetworkAdapterSample>
        {
            new("utun6", "WireGuard Tunnel", 10, true, 1_000, 500, ["10.5.0.2"]),
            new("utun4", "Tailscale", 11, true, 900_000, 900_000, ["100.84.12.9"]),
            new("en0", "Wi-Fi", 12, true, 5_000, 2_000, ["192.168.1.20"])
        };

        var sampler = new LightweightTrafficSampler(() => current);
        var t0 = DateTimeOffset.Parse("2026-12-24T12:00:00Z");

        var first = sampler.Capture("utun6", t0);
        first.VpnTraffic.IsAvailable.Should().BeTrue();
        first.VpnDownloadMbps.Should().Be(0);
        first.DirectDownloadMbps.Should().Be(0);

        current =
        [
            new("utun6", "WireGuard Tunnel", 10, true, 1_001_000, 250_500, ["10.5.0.2"]),
            new("utun4", "Tailscale", 11, true, 5_900_000, 5_900_000, ["100.84.12.9"]),
            new("en0", "Wi-Fi", 12, true, 505_000, 127_000, ["192.168.1.20"])
        ];

        var second = sampler.Capture("utun6", t0.AddSeconds(1));
        second.VpnDownloadMbps.Should().BeApproximately(8.0, 0.01);
        second.VpnUploadMbps.Should().BeApproximately(2.0, 0.01);
        second.DirectDownloadMbps.Should().BeApproximately(4.0, 0.01);
        second.DirectUploadMbps.Should().BeApproximately(1.0, 0.01);
        second.HistorySamples.Should().HaveCount(2);
    }

    [Fact]
    public void Capture_WhenManagedTunnelAbsent_ReturnsUnavailableVpnAndZeroRates()
    {
        var adapters = new List<NetworkAdapterSample>
        {
            new("utun4", "Tailscale", 11, true, 1_000, 1_000, ["100.84.12.9"]),
            new("en0", "Wi-Fi", 12, true, 2_000, 1_000, ["192.168.1.20"])
        };

        var sampler = new LightweightTrafficSampler(() => adapters);
        var result = sampler.Capture("utun6", DateTimeOffset.UtcNow);

        result.VpnTraffic.IsAvailable.Should().BeFalse();
        result.VpnDownloadMbps.Should().Be(0);
        result.DirectTraffic.IsAvailable.Should().BeTrue();
    }
}
