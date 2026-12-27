using FluentAssertions;
using WireguardSplitTunnel.Core.Models;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class PendingRouteDeltaTrackerTests
{
    [Fact]
    public void CalculateDiff_MultipleToggles_ComputesMinimalAddedAndRemovedSets()
    {
        var initial = AiSplitStateService.EnsureInitialized(
            new AppState([], new Dictionary<string, List<string>>(), []));
        var snapshot = PendingRouteDeltaTracker.CaptureSnapshot(initial);

        var working = AiSplitStateService.SetServiceEnabled(initial, AiServiceCatalog.GrokId, true);
        working = AiSplitStateService.SetServiceEnabled(working, AiServiceCatalog.ClaudeId, false);
        AiSplitStateService.TryAddCustomDomain(working, "api.mistral.ai", out working).Should().BeTrue();

        var diff = PendingRouteDeltaTracker.CalculateDiff(snapshot, working);

        diff.HasChanges.Should().BeTrue();
        diff.ChangedItemCount.Should().Be(3);
        diff.AddedDomains.Should().Contain(["grok.com", "x.ai", "api.mistral.ai"]);
        diff.RemovedDomains.Should().Contain(["claude.ai", "anthropic.com"]);
        diff.RemovedDomains.Should().NotContain("challenges.cloudflare.com", "openai still owns it");
    }

    [Fact]
    public void CalculateDiff_RevertingManually_ReturnsZeroChanges()
    {
        var initial = AiSplitStateService.EnsureInitialized(
            new AppState([], new Dictionary<string, List<string>>(), []));
        var snapshot = PendingRouteDeltaTracker.CaptureSnapshot(initial);

        var toggled = AiSplitStateService.SetServiceEnabled(initial, AiServiceCatalog.PerplexityId, true);
        var reverted = AiSplitStateService.SetServiceEnabled(toggled, AiServiceCatalog.PerplexityId, false);

        var diff = PendingRouteDeltaTracker.CalculateDiff(snapshot, reverted);

        diff.HasChanges.Should().BeFalse();
        diff.ChangedItemCount.Should().Be(0);
        diff.AddedDomains.Should().BeEmpty();
        diff.RemovedDomains.Should().BeEmpty();
    }

    [Fact]
    public void DiscardPendingChanges_RestoresAppliedSnapshotAndPreservesOtherSettings()
    {
        var initial = AiSplitStateService.EnsureInitialized(
            new AppState([], new Dictionary<string, List<string>>(), []) with { UiLanguage = "en" });
        var snapshot = PendingRouteDeltaTracker.CaptureSnapshot(initial);

        var working = AiSplitStateService.SetServiceEnabled(initial, AiServiceCatalog.GrokId, true);
        working = working with { UiLanguage = "zh-Hant" };

        var discarded = PendingRouteDeltaTracker.DiscardPendingChanges(working, snapshot);

        discarded.EnabledAiServiceIds.Should().BeEquivalentTo(snapshot.EnabledAiServiceIds);
        discarded.DomainRules.Select(rule => rule.Domain).Should().NotContain("grok.com");
        discarded.UiLanguage.Should().Be("zh-Hant");
    }

    [Fact]
    public void CalculateDiff_GoogleAuthIgnoredWhenGeminiDisabled()
    {
        var initial = AiSplitStateService.EnsureInitialized(
            new AppState([], new Dictionary<string, List<string>>(), []));
        initial = AiSplitStateService.SetServiceEnabled(initial, AiServiceCatalog.GeminiId, false);
        var snapshot = PendingRouteDeltaTracker.CaptureSnapshot(initial);

        var working = AiSplitStateService.SetIncludeGoogleAccountAuth(initial, false);

        PendingRouteDeltaTracker.CalculateDiff(snapshot, working).HasChanges.Should().BeFalse();
    }
}
