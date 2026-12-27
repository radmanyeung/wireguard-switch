using FluentAssertions;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class DnsHealthProbeTests
{
    [Fact]
    public void AnalyzeScutilDns_DetectsMagicDnsAndPrivateStaleVpnDns()
    {
        const string scutil = """
            DNS configuration
            resolver #1
              nameserver[0] : 100.100.100.100
              nameserver[1] : 10.5.0.2
            """;

        var analysis = DnsHealthProbe.AnalyzeScutilDns(scutil, ["10.5.0.2"], rawFullTunnelActive: false);
        analysis.HasTailscaleMagicDns.Should().BeTrue();
        analysis.HasStaleVpnDns.Should().BeTrue();

        var rawActive = DnsHealthProbe.AnalyzeScutilDns(scutil, ["10.5.0.2"], rawFullTunnelActive: true);
        rawActive.HasStaleVpnDns.Should().BeFalse();
    }

    [Fact]
    public void AnalyzeScutilDns_IgnoresCommonPublicResolversAndMissingMagicDns()
    {
        const string scutil = """
            resolver #1
              nameserver[0] : 1.1.1.1
            """;

        var analysis = DnsHealthProbe.AnalyzeScutilDns(scutil, ["1.1.1.1", "8.8.8.8"], rawFullTunnelActive: false);
        analysis.HasTailscaleMagicDns.Should().BeFalse();
        analysis.HasStaleVpnDns.Should().BeFalse();
    }

    [Fact]
    public async Task ProbeAiDomainResolutionAsync_ReturnsTrueWhenOneResolvesAndFalseWhenAllFail()
    {
        var ok = await DnsHealthProbe.ProbeAiDomainResolutionAsync(
            new FakeResolver(d => d == "claude.ai" ? ["198.51.100.5"] : []),
            ["chatgpt.com", "claude.ai"],
            TimeSpan.FromSeconds(1),
            CancellationToken.None);
        ok.Should().BeTrue();

        var fail = await DnsHealthProbe.ProbeAiDomainResolutionAsync(
            new FakeResolver(_ => []),
            ["chatgpt.com", "claude.ai"],
            TimeSpan.FromSeconds(1),
            CancellationToken.None);
        fail.Should().BeFalse();
    }

    private sealed class FakeResolver(Func<string, IReadOnlyCollection<string>> resolve) : IDomainResolver
    {
        public Task<IReadOnlyCollection<string>> ResolveAsync(string domain, CancellationToken cancellationToken) =>
            Task.FromResult(resolve(domain));
    }
}
