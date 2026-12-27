using FluentAssertions;
using WireguardSplitTunnel.Core.Services;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class EndpointLatencyProbeTests
{
    [Fact]
    public async Task ProbeAllAsync_ComputesMedianAndMarksUnreachableOrDpapi()
    {
        var sender = new FakePingSender(host => host switch
        {
            "198.51.100.1" => [80, 30, 50],
            _ => [null, null, null]
        });

        var probe = new EndpointLatencyProbe(
            sender,
            path => path switch
            {
                "/cfg/fast.conf" => "[Peer]\nEndpoint = 198.51.100.1:51820\n",
                "/cfg/dead.conf" => "[Peer]\nEndpoint = 203.0.113.9:51820\n",
                _ => null
            });

        var results = await probe.ProbeAllAsync(
            ["/cfg/fast.conf", "/cfg/dead.conf", "/cfg/secret.conf.dpapi"],
            CancellationToken.None);

        var fast = results.Single(r => r.ConfigPath == "/cfg/fast.conf");
        fast.Reachable.Should().BeTrue();
        fast.MedianLatencyMs.Should().Be(50.0);

        results.Single(r => r.ConfigPath == "/cfg/dead.conf").Reachable.Should().BeFalse();
        results.Single(r => r.ConfigPath == "/cfg/secret.conf.dpapi").Reachable.Should().BeFalse();
    }

    [Fact]
    public async Task ProbeAllAsync_RespectsConcurrencyLimit()
    {
        var current = 0;
        var maxSeen = 0;
        var sender = new SlowConcurrencyPingSender(async () =>
        {
            var now = Interlocked.Increment(ref current);
            int prev;
            while (now > (prev = Volatile.Read(ref maxSeen)))
            {
                Interlocked.CompareExchange(ref maxSeen, now, prev);
            }

            await Task.Delay(25);
            Interlocked.Decrement(ref current);
            return 20.0;
        });

        var paths = Enumerable.Range(1, 10).Select(i => $"/cfg/n{i}.conf").ToArray();
        var probe = new EndpointLatencyProbe(sender, _ => "[Peer]\nEndpoint = 198.51.100.1:51820\n");

        var results = await probe.ProbeAllAsync(paths, CancellationToken.None);
        results.Should().HaveCount(10);
        maxSeen.Should().BeLessThanOrEqualTo(EndpointLatencyProbe.MaxConcurrency);
    }

    private sealed class FakePingSender(Func<string, double?[]> sequenceForHost) : IHostPingSender
    {
        private readonly Dictionary<string, int> counters = new(StringComparer.Ordinal);

        public Task<double?> SendOnceAsync(string host, int timeoutMs, CancellationToken cancellationToken)
        {
            var seq = sequenceForHost(host);
            var idx = counters.GetValueOrDefault(host);
            counters[host] = idx + 1;
            return Task.FromResult(idx < seq.Length ? seq[idx] : null);
        }
    }

    private sealed class SlowConcurrencyPingSender(Func<Task<double?>> run) : IHostPingSender
    {
        public Task<double?> SendOnceAsync(string host, int timeoutMs, CancellationToken cancellationToken) => run();
    }
}
