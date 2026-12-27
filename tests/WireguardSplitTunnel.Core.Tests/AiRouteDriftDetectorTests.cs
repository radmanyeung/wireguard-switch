using FluentAssertions;
using WireguardSplitTunnel.Core.Models;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class AiRouteDriftDetectorTests
{
    [Fact]
    public void Detect_MissingInterface_ReportsTunnelInterfaceMissing()
    {
        var state = new AppState([], new Dictionary<string, List<string>>(), []);
        var report = AiRouteDriftDetector.Detect(state, null, new HashSet<string>(), []);

        report.TunnelInterfaceMissing.Should().BeTrue();
        report.NeedsRepair.Should().BeTrue();
    }

    [Fact]
    public void Detect_ReportsMissingRoutesAndNewIpsWithoutDroppingOldOnes()
    {
        var rule = new DomainRule("chatgpt.com", true, DomainRouteMode.UseWireGuard);
        var state = new AppState(
            [rule],
            new Dictionary<string, List<string>>(),
            [
                new ManagedRouteEntry("chatgpt.com", "198.51.100.1", "utun8"),
                new ManagedRouteEntry("chatgpt.com", "198.51.100.2", "utun8")
            ]);

        var verified = new HashSet<string>(StringComparer.Ordinal) { "198.51.100.1" };
        var resolved = new[] { new ResolvedRule(rule, ["198.51.100.1", "203.0.113.9"]) };

        var report = AiRouteDriftDetector.Detect(state, "utun8", verified, resolved);

        report.TunnelInterfaceMissing.Should().BeFalse();
        report.MissingRouteIps.Should().Equal("198.51.100.2");
        report.NewEntries.Should().ContainSingle().Which.IpAddress.Should().Be("203.0.113.9");
        report.EvictableEntries.Should().BeEmpty();
        report.NeedsRepair.Should().BeTrue();
    }

    [Fact]
    public void Detect_OverflowAbove24PerDomain_MarksUnresolvedOldestEntriesEvictable()
    {
        var rule = new DomainRule("claude.ai", true, DomainRouteMode.UseWireGuard);
        var existing = Enumerable.Range(1, 24)
            .Select(i => new ManagedRouteEntry("claude.ai", $"198.51.100.{i}", "utun8"))
            .ToList();
        var state = new AppState([rule], new Dictionary<string, List<string>>(), existing);

        var verified = existing.Select(e => e.IpAddress).ToHashSet(StringComparer.Ordinal);
        var resolved = new[] { new ResolvedRule(rule, ["203.0.113.10", "203.0.113.11"]) };

        var report = AiRouteDriftDetector.Detect(state, "utun8", verified, resolved);

        report.NewIpCount.Should().Be(2);
        report.EvictableEntries.Select(e => e.IpAddress).Should().Equal("198.51.100.1", "198.51.100.2");
    }
}
