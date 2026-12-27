using FluentAssertions;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class WakeAndNetworkChangeMonitorTests
{
    [Fact]
    public void OnTick_WallClockJumpAboveThreshold_TriggersWake()
    {
        var now = DateTimeOffset.Parse("2026-12-27T08:00:00Z");
        var monitor = new WakeAndNetworkChangeMonitor(() => now, TimeSpan.FromMinutes(10));

        monitor.OnTick("en0").Should().Be(HealTrigger.None);
        now = now.AddSeconds(1);
        monitor.OnTick("en0").Should().Be(HealTrigger.None);

        now = now.AddSeconds(45);
        monitor.OnTick("en0").Should().Be(HealTrigger.Wake);
    }

    [Fact]
    public void OnTick_DefaultRouteChange_TriggersDefaultRouteChanged()
    {
        var now = DateTimeOffset.Parse("2026-12-27T08:00:00Z");
        var monitor = new WakeAndNetworkChangeMonitor(() => now, TimeSpan.FromMinutes(10));

        monitor.OnTick("en0").Should().Be(HealTrigger.None);
        now = now.AddSeconds(1);
        monitor.OnTick("utun7").Should().Be(HealTrigger.DefaultRouteChanged);
    }

    [Fact]
    public void NotifyNetworkAddressChanged_IsDebouncedBeforeFiring()
    {
        var now = DateTimeOffset.Parse("2026-12-27T08:00:00Z");
        var monitor = new WakeAndNetworkChangeMonitor(() => now, TimeSpan.FromMinutes(10));

        monitor.OnTick("en0").Should().Be(HealTrigger.None);
        monitor.NotifyNetworkAddressChanged();
        now = now.AddSeconds(2);
        monitor.OnTick("en0").Should().Be(HealTrigger.None);
        now = now.AddSeconds(4);
        monitor.OnTick("en0").Should().Be(HealTrigger.NetworkChanged);
        now = now.AddSeconds(6);
        monitor.OnTick("en0").Should().Be(HealTrigger.None);
    }

    [Fact]
    public void OnTick_PeriodicInterval_TriggersPeriodicAndRespectsIntervalUpdate()
    {
        var now = DateTimeOffset.Parse("2026-12-27T08:00:00Z");
        var monitor = new WakeAndNetworkChangeMonitor(() => now, TimeSpan.FromMinutes(10));

        monitor.OnTick("en0").Should().Be(HealTrigger.None);
        monitor.SetPeriodicInterval(TimeSpan.FromMinutes(5));
        now = now.AddSeconds(15);
        monitor.OnTick("en0").Should().Be(HealTrigger.None);

        // Advance in small ticks to avoid triggering wake jump.
        for (var i = 0; i < 20; i++)
        {
            now = now.AddSeconds(15);
            var trigger = monitor.OnTick("en0");
            if (i < 18)
            {
                trigger.Should().Be(HealTrigger.None);
            }
            else if (i == 18)
            {
                trigger.Should().Be(HealTrigger.Periodic);
            }
        }
    }
}
