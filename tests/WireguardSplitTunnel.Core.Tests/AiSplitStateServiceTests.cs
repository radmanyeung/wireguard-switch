using FluentAssertions;
using WireguardSplitTunnel.Core.Models;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class AiSplitStateServiceTests
{
    [Fact]
    public void Catalog_DefinesFiveExpectedServicesAndGrokExcludesXCom()
    {
        AiServiceCatalog.All.Select(service => service.Id)
            .Should().Equal("openai", "claude", "gemini", "grok", "perplexity");

        var grok = AiServiceCatalog.FindById(AiServiceCatalog.GrokId);
        grok.Should().NotBeNull();
        grok!.Domains.Should().Contain(["grok.com", "x.ai", "api.x.ai"]);
        grok.Domains.Should().NotContain(["x.com", "*.x.com"]);
    }

    [Fact]
    public void EnsureInitialized_EmptyState_SelectsDefaultServicesAndSyncsDomainRules()
    {
        var state = new AppState([], new Dictionary<string, List<string>>(), []);

        var initialized = AiSplitStateService.EnsureInitialized(state);

        initialized.AiSplitStateInitialized.Should().BeTrue();
        initialized.EnabledAiServiceIds.Should().BeEquivalentTo(["openai", "claude", "gemini"]);
        initialized.IncludeGoogleAccountAuth.Should().BeTrue();
        initialized.DomainRules.Select(rule => rule.Domain).Should().Contain([
            "chatgpt.com",
            "claude.ai",
            "gemini.google.com",
            "accounts.google.com",
            "challenges.cloudflare.com"
        ]);
        initialized.DomainRules.Select(rule => rule.Domain).Should().NotContain("grok.com");
        initialized.DomainRules.Select(rule => rule.Domain).Should().NotContain("perplexity.ai");
    }

    [Fact]
    public void SharedDomainReferenceCount_DisablingClaudeKeepsCloudflareForOpenAi()
    {
        var state = AiSplitStateService.EnsureInitialized(
            new AppState([], new Dictionary<string, List<string>>(), []));

        var bothCompiled = AiSplitRuleCompiler.Compile(
            state.EnabledAiServiceIds,
            state.IncludeGoogleAccountAuth,
            state.CustomDomainRules);
        var cfBoth = bothCompiled.DomainReferences
            .Single(info => info.Domain == "challenges.cloudflare.com");
        cfBoth.OwnerServiceIds.Should().BeEquivalentTo(["openai", "claude"]);
        cfBoth.TotalReferenceCount.Should().Be(2);

        var withoutClaude = AiSplitStateService.SetServiceEnabled(state, AiServiceCatalog.ClaudeId, false);
        var oneCompiled = AiSplitRuleCompiler.Compile(
            withoutClaude.EnabledAiServiceIds,
            withoutClaude.IncludeGoogleAccountAuth,
            withoutClaude.CustomDomainRules);
        var cfOne = oneCompiled.DomainReferences
            .Single(info => info.Domain == "challenges.cloudflare.com");
        cfOne.OwnerServiceIds.Should().Equal("openai");
        withoutClaude.DomainRules.Select(rule => rule.Domain).Should().Contain("challenges.cloudflare.com");
        withoutClaude.DomainRules.Select(rule => rule.Domain).Should().NotContain("claude.ai");

        var withoutBoth = AiSplitStateService.SetServiceEnabled(withoutClaude, AiServiceCatalog.OpenAiId, false);
        withoutBoth.DomainRules.Select(rule => rule.Domain).Should().NotContain("challenges.cloudflare.com");
    }

    [Fact]
    public void GeminiOptionalGoogleAuth_TogglesAccountsGoogleComOnlyWhenEnabled()
    {
        var state = AiSplitStateService.EnsureInitialized(
            new AppState([], new Dictionary<string, List<string>>(), []));

        var disabledAuth = AiSplitStateService.SetIncludeGoogleAccountAuth(state, false);
        disabledAuth.DomainRules.Select(rule => rule.Domain).Should().NotContain("accounts.google.com");
        disabledAuth.DomainRules.Select(rule => rule.Domain).Should().Contain("gemini.google.com");

        var withoutGemini = AiSplitStateService.SetServiceEnabled(state, AiServiceCatalog.GeminiId, false);
        withoutGemini.DomainRules.Select(rule => rule.Domain).Should().NotContain("accounts.google.com");
    }

    [Fact]
    public void EnsureInitialized_LegacyFlatRules_InfersServicesAndPreservesCustomDomains()
    {
        var legacy = new AppState(
            [
                new DomainRule("chatgpt.com", true, DomainRouteMode.UseWireGuard),
                new DomainRule("gemini.google.com", true, DomainRouteMode.UseWireGuard),
                new DomainRule("api.mistral.ai", true, DomainRouteMode.UseWireGuard),
                new DomainRule("internal.example.com", false, DomainRouteMode.UseWireGuard)
            ],
            new Dictionary<string, List<string>>(),
            []);

        var migrated = AiSplitStateService.EnsureInitialized(legacy);

        migrated.AiSplitStateInitialized.Should().BeTrue();
        migrated.EnabledAiServiceIds.Should().BeEquivalentTo(["openai", "gemini"]);
        migrated.IncludeGoogleAccountAuth.Should().BeFalse(
            "legacy gemini without accounts.google.com should preserve that opt-out");
        migrated.CustomDomainRules.Should().BeEquivalentTo([
            new DomainRule("api.mistral.ai", true, DomainRouteMode.UseWireGuard),
            new DomainRule("internal.example.com", false, DomainRouteMode.UseWireGuard)
        ]);
        migrated.DomainRules.Select(rule => rule.Domain).Should().Contain(["chatgpt.com", "api.mistral.ai"]);
        migrated.DomainRules.Select(rule => rule.Domain).Should().NotContain("claude.ai");
        migrated.DomainRules.Select(rule => rule.Domain).Should().NotContain("accounts.google.com");
    }

    [Fact]
    public void TryAddCustomDomain_NormalizesUrlsRejectsDuplicatesAndSyncsDomainRules()
    {
        var state = AiSplitStateService.EnsureInitialized(
            new AppState([], new Dictionary<string, List<string>>(), []));

        var added = AiSplitStateService.TryAddCustomDomain(
            state,
            "https://API.Mistral.ai:443/v1/chat?foo=bar",
            out var updated);

        added.Should().BeTrue();
        updated.CustomDomainRules.Should().ContainSingle(rule => rule.Domain == "api.mistral.ai" && rule.Enabled);
        updated.DomainRules.Should().Contain(rule => rule.Domain == "api.mistral.ai" && rule.Enabled);

        AiSplitStateService.TryAddCustomDomain(updated, "api.mistral.ai", out _).Should().BeFalse();
        AiSplitStateService.TryAddCustomDomain(updated, "not a domain", out _).Should().BeFalse();

        var disabled = AiSplitStateService.SetCustomDomainEnabled(updated, "api.mistral.ai", false);
        disabled.DomainRules.Single(rule => rule.Domain == "api.mistral.ai").Enabled.Should().BeFalse();

        var removed = AiSplitStateService.RemoveCustomDomain(disabled, "api.mistral.ai");
        removed.CustomDomainRules.Should().BeEmpty();
        removed.DomainRules.Select(rule => rule.Domain).Should().NotContain("api.mistral.ai");
    }
}
