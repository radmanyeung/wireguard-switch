using FluentAssertions;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class WireguardEndpointParserTests
{
    [Fact]
    public void TryExtractEndpointHost_SupportsIpv4HostnameAndIpv6()
    {
        const string ipv4 = "[Interface]\nPrivateKey = abc\n[Peer]\nEndpoint = 198.51.100.12:51820\n";
        WireguardEndpointParser.TryExtractEndpointHost(ipv4, out var host1).Should().BeTrue();
        host1.Should().Be("198.51.100.12");

        const string hostname = "[Peer]\nEndpoint = vpn-jp.example.com:51820 # comment\n";
        WireguardEndpointParser.TryExtractEndpointHost(hostname, out var host2).Should().BeTrue();
        host2.Should().Be("vpn-jp.example.com");

        const string ipv6 = "[Peer]\nEndpoint = [2001:db8::42]:51820\n";
        WireguardEndpointParser.TryExtractEndpointHost(ipv6, out var host3).Should().BeTrue();
        host3.Should().Be("2001:db8::42");
    }

    [Fact]
    public void TryExtractEndpointHost_RejectsInjectionAndCommentedEndpoints()
    {
        const string commented = "[Peer]\n# Endpoint = 198.51.100.1:51820\n";
        WireguardEndpointParser.TryExtractEndpointHost(commented, out _).Should().BeFalse();

        const string injected = "[Peer]\nEndpoint = 198.51.100.1;whoami:51820\n";
        WireguardEndpointParser.TryExtractEndpointHost(injected, out _).Should().BeFalse();
    }
}
