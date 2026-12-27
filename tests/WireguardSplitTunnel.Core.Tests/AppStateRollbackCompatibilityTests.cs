using System.Text.Json;
using FluentAssertions;
using WireguardSplitTunnel.Core.Models;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class AppStateRollbackCompatibilityTests
{
    [Fact]
    public void V019Reader_IgnoresAutoUpdateEnabledAndPreservesRuleDomainAndIpSemantics()
    {
        var currentState = new AppState(
            [new DomainRule("chatgpt.com", true, DomainRouteMode.UseWireGuard)],
            new Dictionary<string, List<string>> { ["chatgpt.com"] = ["203.0.113.40"] },
            [new ManagedRouteEntry("chatgpt.com", "203.0.113.40", "wg0")]) with
            {
                AutoUpdateEnabled = false,
                SoftwareRules = [new SoftwareRule("chatgpt.exe", true, DomainRouteMode.UseWireGuard, true)]
            };

        var json = JsonSerializer.Serialize(currentState);
        var v019State = JsonSerializer.Deserialize<V019AppState>(json);

        json.Should().Contain("\"AutoUpdateEnabled\":false");
        v019State.Should().NotBeNull();
        v019State!.DomainRules.Should().ContainSingle()
            .Which.Should().BeEquivalentTo(new DomainRule("chatgpt.com", true, DomainRouteMode.UseWireGuard));
        v019State.LastKnownResolvedIps["chatgpt.com"].Should().Equal("203.0.113.40");
        v019State.ManagedRouteSnapshot.Should().ContainSingle()
            .Which.Should().BeEquivalentTo(new ManagedRouteEntry("chatgpt.com", "203.0.113.40", "wg0"));
        v019State.SoftwareRules.Should().ContainSingle()
            .Which.Should().BeEquivalentTo(new SoftwareRule("chatgpt.exe", true, DomainRouteMode.UseWireGuard, true));
    }

    [Fact]
    public void V030Reader_IgnoresV040HealAndProfileFieldsAndPreservesSplitState()
    {
        var currentState = new AppState(
            [new DomainRule("claude.ai", true, DomainRouteMode.UseWireGuard)],
            new Dictionary<string, List<string>>(),
            [new ManagedRouteEntry("claude.ai", "198.51.100.7", "utun8")]) with
            {
                EnabledAiServiceIds = ["openai", "claude"],
                UiLanguage = "en",
                MacHealMode = MacHealMode.Auto,
                RouteRefreshMinutes = 5,
                TunnelProfiles = [new TunnelProfileMetadata("/opt/homebrew/etc/wireguard/jp.conf", "Japan", "JP", true, 32.5)]
            };

        var json = JsonSerializer.Serialize(currentState);
        var v030State = JsonSerializer.Deserialize<V030AppState>(json);

        json.Should().Contain("\"MacHealMode\":2");
        json.Should().Contain("\"RouteRefreshMinutes\":5");
        v030State.Should().NotBeNull();
        v030State!.EnabledAiServiceIds.Should().Equal("openai", "claude");
        v030State.UiLanguage.Should().Be("en");
        v030State.ManagedRouteSnapshot.Should().ContainSingle();
    }

    private sealed record V030AppState(
        List<DomainRule> DomainRules,
        Dictionary<string, List<string>> LastKnownResolvedIps,
        List<ManagedRouteEntry> ManagedRouteSnapshot,
        string? SelectedTunnelConfigPath = null,
        bool AutoEnableTunnel = false,
        List<SoftwareRule>? SoftwareRules = null,
        DomainRouteMode DomainGlobalDefaultMode = DomainRouteMode.BypassWireGuard,
        DomainRouteMode SoftwareGlobalDefaultMode = DomainRouteMode.BypassWireGuard,
        bool RestoreNormalRoutingOnExit = false,
        Dictionary<string, List<ResolvedIpDetail>>? LastKnownResolvedIpDetails = null,
        List<MacTunnelProfile>? MacTunnelProfiles = null,
        List<MacSoftwareRule>? MacSoftwareRules = null,
        List<MacDomainProfileAssignment>? MacDomainProfileAssignments = null,
        string? ActiveRawTunnelName = null,
        string? ActiveSplitTunnelConfigPath = null,
        MacRawTunnelDnsCleanupDebt? RawTunnelDnsCleanupDebt = null,
        bool AutoUpdateEnabled = true,
        List<string>? CustomConfigDirectories = null,
        List<SoftwareLearnedDestinations>? SoftwareLearnedDestinations = null,
        List<SoftwareOwnedRoute>? SoftwareOwnedRoutes = null,
        List<BypassRouteChange>? BypassRouteChanges = null,
        bool LegacyBypassRoutesMigrated = false,
        List<string>? EnabledAiServiceIds = null,
        List<DomainRule>? CustomDomainRules = null,
        bool IncludeGoogleAccountAuth = true,
        string UiLanguage = "zh-Hant",
        bool CloseToTrayEnabled = true,
        bool AiSplitStateInitialized = false);

    private sealed record V019AppState(
        List<DomainRule> DomainRules,
        Dictionary<string, List<string>> LastKnownResolvedIps,
        List<ManagedRouteEntry> ManagedRouteSnapshot,
        string? SelectedTunnelConfigPath = null,
        bool AutoEnableTunnel = false,
        List<SoftwareRule>? SoftwareRules = null,
        DomainRouteMode DomainGlobalDefaultMode = DomainRouteMode.BypassWireGuard,
        DomainRouteMode SoftwareGlobalDefaultMode = DomainRouteMode.BypassWireGuard,
        bool RestoreNormalRoutingOnExit = false,
        Dictionary<string, List<ResolvedIpDetail>>? LastKnownResolvedIpDetails = null,
        List<MacTunnelProfile>? MacTunnelProfiles = null,
        List<MacSoftwareRule>? MacSoftwareRules = null,
        List<MacDomainProfileAssignment>? MacDomainProfileAssignments = null,
        string? ActiveRawTunnelName = null,
        string? ActiveSplitTunnelConfigPath = null,
        MacRawTunnelDnsCleanupDebt? RawTunnelDnsCleanupDebt = null);
}
