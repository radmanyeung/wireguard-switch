using FluentAssertions;
using WireguardSplitTunnel.Core.Models;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class AiRouteRepairPlannerTests
{
    [Fact]
    public void Decide_MacPromptMode_PromptsForAutomaticTriggersAndExecutesForManual()
    {
        var planner = new AiRouteRepairPlanner();
        var state = new AppState([], new Dictionary<string, List<string>>(), [new ManagedRouteEntry("chatgpt.com", "198.51.100.1", "utun8")]);
        var report = new RouteDriftReport(false, ["198.51.100.1"], [], []);

        planner.Decide(state, report, HealTrigger.Wake, MacHealMode.Prompt, supportsSilentRepair: false, "utun8")
            .Action.Should().Be(RouteRepairActionKind.PromptUserOnMac);

        planner.Decide(state, report, HealTrigger.Manual, MacHealMode.Prompt, supportsSilentRepair: false, "utun8")
            .Action.Should().Be(RouteRepairActionKind.ApplyIncrementalRouteBatch);
    }

    [Fact]
    public void Decide_MacAutoMode_OnlyAutoRunsOnWakeOrNetworkChangeAndThrottles10Minutes()
    {
        var now = DateTimeOffset.Parse("2026-12-27T08:00:00Z");
        var planner = new AiRouteRepairPlanner(() => now, TimeSpan.FromMinutes(10));
        var state = new AppState([], new Dictionary<string, List<string>>(), [new ManagedRouteEntry("chatgpt.com", "198.51.100.1", "utun8")]);
        var report = new RouteDriftReport(false, ["198.51.100.1"], [], []);

        // Periodic never auto-prompts on Mac.
        planner.Decide(state, report, HealTrigger.Periodic, MacHealMode.Auto, supportsSilentRepair: false, "utun8")
            .Action.Should().Be(RouteRepairActionKind.PromptUserOnMac);

        // First wake executes automatically.
        planner.Decide(state, report, HealTrigger.Wake, MacHealMode.Auto, supportsSilentRepair: false, "utun8")
            .Action.Should().Be(RouteRepairActionKind.ApplyIncrementalRouteBatch);

        // Within 10-minute cooldown, downgrade to prompt.
        now = now.AddMinutes(4);
        planner.Decide(state, report, HealTrigger.NetworkChanged, MacHealMode.Auto, supportsSilentRepair: false, "utun8")
            .Action.Should().Be(RouteRepairActionKind.PromptUserOnMac);

        // After cooldown expires, auto-executes again.
        now = now.AddMinutes(7);
        planner.Decide(state, report, HealTrigger.DefaultRouteChanged, MacHealMode.Auto, supportsSilentRepair: false, "utun8")
            .Action.Should().Be(RouteRepairActionKind.ApplyIncrementalRouteBatch);
    }

    [Fact]
    public void Decide_TunnelMissing_ChoosesReconnectOnSilentOrManual()
    {
        var planner = new AiRouteRepairPlanner();
        var state = new AppState([], new Dictionary<string, List<string>>(), []);
        var report = new RouteDriftReport(true, [], [], []);

        planner.Decide(state, report, HealTrigger.Periodic, MacHealMode.Off, supportsSilentRepair: true, null)
            .Action.Should().Be(RouteRepairActionKind.ReconnectSplitTunnel);
    }

    [Fact]
    public void BuildMacIncrementalRouteScript_ValidatesUtunAndIpv4AndBatchesCommands()
    {
        var script = AiRouteRepairPlanner.BuildMacIncrementalRouteScript("utun8", ["203.0.113.5"], ["198.51.100.9"]);

        script.Should().Contain("/sbin/route -n delete -host 198.51.100.9");
        script.Should().Contain("/sbin/route -n add -host 203.0.113.5 -interface utun8");

        var act = () => AiRouteRepairPlanner.BuildMacIncrementalRouteScript("en0;whoami", ["203.0.113.5"], []);
        act.Should().Throw<ArgumentException>();
    }
}
