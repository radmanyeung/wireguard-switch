using FluentAssertions;
using WireguardSplitTunnel.Core.Models;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class TunnelProfileCatalogTests
{
    [Fact]
    public void MergeDiscoveredConfigs_AppliesMetadataInfersRegionAndSortsFavoritesFirst()
    {
        var saved = new[]
        {
            new TunnelProfileMetadata("/cfg/us-west.conf", "US Fast", null, IsFavorite: true, LastLatencyMs: 140),
            new TunnelProfileMetadata("/cfg/missing.conf", "Deleted Node", "DE", IsFavorite: true, LastLatencyMs: 20)
        };

        var merged = TunnelProfileCatalog.MergeDiscoveredConfigs(
            ["/cfg/jp102.conf", "/cfg/us-west.conf", "/cfg/hk-main.conf"],
            saved);

        merged.Select(p => p.ConfigPath).Should().Equal("/cfg/us-west.conf", "/cfg/hk-main.conf", "/cfg/jp102.conf");
        merged[0].EffectiveDisplayName.Should().Be("US Fast");
        merged[0].RegionTag.Should().Be("US");
        merged[1].RegionTag.Should().Be("HK");
        merged[2].RegionTag.Should().Be("JP");
    }

    [Fact]
    public void UpsertMetadata_PreservesDeletedConfigMetadataAndUpdatesTarget()
    {
        var initial = new AppState([], new Dictionary<string, List<string>>(), [])
        {
            TunnelProfiles = [new TunnelProfileMetadata("/cfg/deleted.conf", "Old", "SG", true)]
        };

        var updated = TunnelProfileCatalog.UpsertMetadata(
            initial,
            "/cfg/jp.conf",
            meta => meta with { DisplayName = "Tokyo", RegionTag = "JP", LastLatencyMs = 45.2 });

        updated.TunnelProfiles.Should().HaveCount(2);
        updated.TunnelProfiles.Should().Contain(p => p.ConfigPath == "/cfg/deleted.conf");
        updated.TunnelProfiles.Single(p => p.ConfigPath == "/cfg/jp.conf").LastLatencyMs.Should().Be(45.2);
    }

    [Fact]
    public void SelectFastestReachable_IgnoresUnreachableAndPicksLowestLatency()
    {
        var profiles = new[]
        {
            new ResolvedTunnelProfile("/cfg/a.conf", "a", "A", "HK", true, null, DateTimeOffset.UtcNow),
            new ResolvedTunnelProfile("/cfg/b.conf", "b", "B", "JP", false, 62.5, DateTimeOffset.UtcNow),
            new ResolvedTunnelProfile("/cfg/c.conf", "c", "C", "SG", false, 38.0, DateTimeOffset.UtcNow)
        };

        TunnelProfileCatalog.SelectFastestReachable(profiles)?.ConfigPath.Should().Be("/cfg/c.conf");
    }

    [Fact]
    public void MergeDiscoveredConfigs_OrdersReachableFastestFirstAheadOfUnprobedAndUnreachable()
    {
        var now = DateTimeOffset.UtcNow;
        var saved = new[]
        {
            new TunnelProfileMetadata("/cfg/fav.conf", "Fav Slow", "US", IsFavorite: true, LastLatencyMs: 180, LastProbedAt: now),
            new TunnelProfileMetadata("/cfg/slow.conf", "Slow Node", "UK", IsFavorite: false, LastLatencyMs: 170, LastProbedAt: now),
            new TunnelProfileMetadata("/cfg/fast.conf", "Fast Node", "JP", IsFavorite: false, LastLatencyMs: 22, LastProbedAt: now),
            new TunnelProfileMetadata("/cfg/dead.conf", "Dead Node", "SG", IsFavorite: false, LastLatencyMs: null, LastProbedAt: now)
        };

        var merged = TunnelProfileCatalog.MergeDiscoveredConfigs(
            ["/cfg/dead.conf", "/cfg/unprobed.conf", "/cfg/slow.conf", "/cfg/fast.conf", "/cfg/fav.conf"],
            saved);

        merged.Select(p => p.ConfigPath).Should().Equal(
            "/cfg/fav.conf",
            "/cfg/fast.conf",
            "/cfg/slow.conf",
            "/cfg/unprobed.conf",
            "/cfg/dead.conf");
    }
}
