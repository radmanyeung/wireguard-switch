using FluentAssertions;
using WireguardSplitTunnel.Core.Platform;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.Core.Tests;

[System.Diagnostics.CodeAnalysis.SuppressMessage(
    "Interoperability",
    "CA1416:Validate platform compatibility",
    Justification = "Tests exercise platform-neutral script builders and fake elevation delegates without running macOS commands.")]
public sealed class MacBatchedSplitStartServiceTests
{
    [Fact]
    public void BuildStartAndRouteScript_OrdersDownUpChmodReadVerifyAndRoutesInOneScript()
    {
        var script = MacBatchedSplitStartService.BuildStartAndRouteScript(
            "/opt/homebrew/bin/wg-quick",
            "/Users/u/Library/Application Support/WireguardSplitTunnel/wgst-split.conf",
            ["104.18.32.47", "172.64.155.209", "104.18.32.47"],
            ["198.51.100.10", "104.18.32.47"]);

        var downIndex = script.IndexOf("wg-quick\" down", StringComparison.Ordinal);
        var upIndex = script.IndexOf("wg-quick\" up", StringComparison.Ordinal);
        var chmodIndex = script.IndexOf("/bin/chmod 0644 \"/var/run/wireguard/wgst-split.name\"", StringComparison.Ordinal);
        var readIndex = script.IndexOf("wgst_iface=", StringComparison.Ordinal);
        var staleDeleteIndex = script.IndexOf("/sbin/route -n delete -host 198.51.100.10", StringComparison.Ordinal);
        var addFirstIndex = script.IndexOf("/sbin/route -n add -host 104.18.32.47 -interface \"$wgst_iface\"", StringComparison.Ordinal);
        var addSecondIndex = script.IndexOf("/sbin/route -n add -host 172.64.155.209 -interface \"$wgst_iface\"", StringComparison.Ordinal);
        var markerIndex = script.IndexOf("echo \"WGST_IFACE=$wgst_iface\"", StringComparison.Ordinal);

        downIndex.Should().BeGreaterThanOrEqualTo(0);
        upIndex.Should().BeGreaterThan(downIndex);
        chmodIndex.Should().BeGreaterThan(upIndex);
        readIndex.Should().BeGreaterThan(chmodIndex);
        staleDeleteIndex.Should().BeGreaterThan(readIndex);
        addFirstIndex.Should().BeGreaterThan(staleDeleteIndex);
        addSecondIndex.Should().BeGreaterThan(addFirstIndex);
        markerIndex.Should().BeGreaterThan(addSecondIndex);
        script.Should().Contain("echo \"WGST_APPLIED_COUNT=2\"");
        script.Split("/sbin/route -n add -host 104.18.32.47", StringSplitOptions.None)
            .Should().HaveCount(2, "duplicate target IPs must be deduplicated");
    }

    [Fact]
    public void BuildStartAndRouteScript_RejectsInvalidOrInjectionIpv4Addresses()
    {
        var act = () => MacBatchedSplitStartService.BuildStartAndRouteScript(
            "/opt/homebrew/bin/wg-quick",
            "/tmp/wgst-split.conf",
            ["104.18.32.47; touch /tmp/pwned"]);

        act.Should().Throw<ArgumentException>()
            .WithMessage("*Invalid IPv4*");
    }

    [Fact]
    public void BuildStartAndRouteScript_RejectsIpv6Address()
    {
        var act = () => MacBatchedSplitStartService.BuildStartAndRouteScript(
            "/opt/homebrew/bin/wg-quick",
            "/tmp/wgst-split.conf",
            ["2606:4700::6812:202f"]);

        act.Should().Throw<ArgumentException>()
            .WithMessage("*Invalid IPv4*");
    }

    [Fact]
    public void TryParseBatchResult_ParsesValidInterfaceAndCount()
    {
        const string stdout = """
            [#] ip link add wgst-split
            WGST_IFACE=utun6
            WGST_APPLIED_COUNT=12
            """;

        var ok = MacBatchedSplitStartService.TryParseBatchResult(stdout, out var iface, out var count);

        ok.Should().BeTrue();
        iface.Should().Be("utun6");
        count.Should().Be(12);
    }

    [Theory]
    [InlineData("WGST_IFACE=en0\nWGST_APPLIED_COUNT=2")]
    [InlineData("WGST_IFACE=utunX\nWGST_APPLIED_COUNT=2")]
    [InlineData("WGST_IFACE=utun6\nWGST_APPLIED_COUNT=-1")]
    [InlineData("WGST_IFACE=utun6")]
    public void TryParseBatchResult_RejectsMalformedMarkers(string stdout)
    {
        MacBatchedSplitStartService.TryParseBatchResult(stdout, out _, out _)
            .Should().BeFalse();
    }

    [Fact]
    public async Task StartAndApplyRoutesAsync_SingleElevationCall_ReturnsInterfaceAndCount()
    {
        var invocationCount = 0;
        var result = await MacBatchedSplitStartService.StartAndApplyRoutesAsync(
            "/opt/homebrew/bin/wg-quick",
            "/tmp/wgst-split.conf",
            ["104.18.32.47", "172.64.155.209"],
            staleIpv4AddressesToRemove: null,
            promptReason: "test prompt",
            runElevatedAsync: (_, _, _) =>
            {
                invocationCount++;
                return Task.FromResult(new MacShellResult(
                    0,
                    "WGST_IFACE=utun7\nWGST_APPLIED_COUNT=2\n",
                    string.Empty));
            },
            CancellationToken.None);

        invocationCount.Should().Be(1);
        result.Succeeded.Should().BeTrue();
        result.Cancelled.Should().BeFalse();
        result.InterfaceName.Should().Be("utun7");
        result.AppliedRouteCount.Should().Be(2);
    }

    [Fact]
    public async Task StartAndApplyRoutesAsync_UserCancelledPrompt_ReportsCancelledFailure()
    {
        var result = await MacBatchedSplitStartService.StartAndApplyRoutesAsync(
            "/opt/homebrew/bin/wg-quick",
            "/tmp/wgst-split.conf",
            ["104.18.32.47"],
            staleIpv4AddressesToRemove: null,
            promptReason: "test prompt",
            runElevatedAsync: (_, _, _) => Task.FromResult(new MacShellResult(
                1,
                string.Empty,
                "execution error: User canceled. (-128)")),
            CancellationToken.None);

        result.Succeeded.Should().BeFalse();
        result.Cancelled.Should().BeTrue();
        result.InterfaceName.Should().BeNull();
        result.AppliedRouteCount.Should().Be(0);
    }

    [Fact]
    public async Task StartAndApplyRoutesAsync_MissingMappingOutput_ReturnsFailure()
    {
        var result = await MacBatchedSplitStartService.StartAndApplyRoutesAsync(
            "/opt/homebrew/bin/wg-quick",
            "/tmp/wgst-split.conf",
            ["104.18.32.47"],
            staleIpv4AddressesToRemove: null,
            promptReason: "test prompt",
            runElevatedAsync: (_, _, _) => Task.FromResult(new MacShellResult(
                0,
                "started without markers",
                string.Empty)),
            CancellationToken.None);

        result.Succeeded.Should().BeFalse();
        result.Cancelled.Should().BeFalse();
        result.ErrorMessage.Should().Contain("utun");
    }
}
