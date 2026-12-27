using System.Net;
using System.Net.Sockets;

namespace WireguardSplitTunnel.Core.Services;

public sealed record ScutilDnsAnalysis(
    bool HasTailscaleMagicDns,
    bool HasStaleVpnDns);

/// <summary>
/// Non-privileged DNS health checks. Compares resolver IP tokens in memory only
/// and never logs, stores, or renders raw DNS server addresses.
/// </summary>
public static class DnsHealthProbe
{
    public const string TailscaleMagicDnsIp = "100.100.100.100";

    private static readonly HashSet<string> CommonPublicResolvers = new(StringComparer.Ordinal)
    {
        "1.1.1.1",
        "1.0.0.1",
        "8.8.8.8",
        "8.8.4.4",
        "9.9.9.9",
        "149.112.112.112",
        "208.67.222.222",
        "208.67.220.220"
    };

    public static ScutilDnsAnalysis AnalyzeScutilDns(
        string? scutilDnsOutput,
        IEnumerable<string>? configuredVpnDnsServers,
        bool rawFullTunnelActive)
    {
        if (string.IsNullOrWhiteSpace(scutilDnsOutput))
        {
            return new ScutilDnsAnalysis(false, false);
        }

        var activeNameservers = new HashSet<string>(StringComparer.Ordinal);
        foreach (var rawLine in scutilDnsOutput.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (!line.StartsWith("nameserver[", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var colon = line.IndexOf(':');
            if (colon < 0 || colon + 1 >= line.Length)
            {
                continue;
            }

            var candidate = line[(colon + 1)..].Trim();
            if (IPAddress.TryParse(candidate, out var parsed))
            {
                activeNameservers.Add(parsed.ToString());
            }
        }

        var hasMagicDns = activeNameservers.Contains(TailscaleMagicDnsIp);
        var hasStaleVpnDns = false;

        if (!rawFullTunnelActive && configuredVpnDnsServers is not null)
        {
            foreach (var rawVpnDns in configuredVpnDnsServers)
            {
                if (!IPAddress.TryParse(rawVpnDns?.Trim(), out var parsed)
                    || parsed.AddressFamily != AddressFamily.InterNetwork)
                {
                    continue;
                }

                var canonical = parsed.ToString();
                if (string.Equals(canonical, TailscaleMagicDnsIp, StringComparison.Ordinal)
                    || CommonPublicResolvers.Contains(canonical)
                    || !IsPrivateOrCgnatIpv4(parsed))
                {
                    continue;
                }

                if (activeNameservers.Contains(canonical))
                {
                    hasStaleVpnDns = true;
                    break;
                }
            }
        }

        return new ScutilDnsAnalysis(hasMagicDns, hasStaleVpnDns);
    }

    public static async Task<bool?> ProbeAiDomainResolutionAsync(
        IDomainResolver resolver,
        IEnumerable<string> enabledDomains,
        TimeSpan timeout,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(resolver);

        var targets = enabledDomains
            .Where(d => !string.IsNullOrWhiteSpace(d))
            .Select(d => d.Trim())
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(2)
            .ToArray();

        if (targets.Length == 0)
        {
            return null;
        }

        foreach (var domain in targets)
        {
            cancellationToken.ThrowIfCancellationRequested();
            try
            {
                using var timeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                timeoutCts.CancelAfter(timeout);
                var resolved = await resolver.ResolveAsync(domain, timeoutCts.Token).WaitAsync(timeoutCts.Token);
                if (resolved.Any(ip => IPAddress.TryParse(ip, out var parsed) && parsed.AddressFamily == AddressFamily.InterNetwork))
                {
                    return true;
                }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                throw;
            }
            catch
            {
                // Try the next sample domain before reporting resolution unhealthy.
            }
        }

        return false;
    }

    private static bool IsPrivateOrCgnatIpv4(IPAddress address)
    {
        var bytes = address.GetAddressBytes();
        return bytes[0] == 10
            || (bytes[0] == 172 && bytes[1] >= 16 && bytes[1] <= 31)
            || (bytes[0] == 192 && bytes[1] == 168)
            || (bytes[0] == 100 && bytes[1] >= 64 && bytes[1] <= 127);
    }
}
