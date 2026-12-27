using System.Net;
using System.Net.Sockets;
using WireguardSplitTunnel.Core.Models;

namespace WireguardSplitTunnel.Core.Services;

public sealed record RouteDriftReport(
    bool TunnelInterfaceMissing,
    IReadOnlyList<string> MissingRouteIps,
    IReadOnlyList<ManagedRouteEntry> NewEntries,
    IReadOnlyList<ManagedRouteEntry> EvictableEntries)
{
    public static RouteDriftReport Clean { get; } = new(false, [], [], []);

    public int MissingCount => MissingRouteIps.Count;

    public int NewIpCount => NewEntries.Count;

    public bool NeedsRepair => TunnelInterfaceMissing || MissingRouteIps.Count > 0 || NewEntries.Count > 0;
}

/// <summary>
/// Compares the persisted AI route snapshot and active kernel routing table
/// against freshly resolved DNS answers. Old IPs are retained to avoid dropping
/// live connections; only overflow entries above MaxIpsPerDomain that are no
/// longer resolved by DNS become evictable.
/// </summary>
public static class AiRouteDriftDetector
{
    public const int MaxIpsPerDomain = 24;

    public static RouteDriftReport DetectOnMac(
        AppState state,
        string? activeInterface,
        string netstatOutput,
        IReadOnlyCollection<ResolvedRule> freshlyResolvedRules)
    {
        ArgumentNullException.ThrowIfNull(state);
        if (string.IsNullOrWhiteSpace(activeInterface))
        {
            return new RouteDriftReport(true, [], [], []);
        }

        var expectedIps = state.ManagedRouteSnapshot
            .Where(entry => entry.Domain != SoftwareDomainRouteOwnership.SharedDebtDomain
                            && !string.IsNullOrWhiteSpace(entry.IpAddress))
            .Select(entry => entry.IpAddress.Trim())
            .Distinct(StringComparer.Ordinal);

        var verified = MacNetstatRouteVerifier.GetVerifiedHostRoutes(
            netstatOutput,
            activeInterface,
            expectedIps);

        return Detect(state, activeInterface, verified, freshlyResolvedRules);
    }

    public static RouteDriftReport Detect(
        AppState state,
        string? activeInterface,
        IReadOnlySet<string> verifiedHostRoutes,
        IReadOnlyCollection<ResolvedRule> freshlyResolvedRules)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(verifiedHostRoutes);
        ArgumentNullException.ThrowIfNull(freshlyResolvedRules);

        if (string.IsNullOrWhiteSpace(activeInterface))
        {
            return new RouteDriftReport(true, [], [], []);
        }

        var iface = activeInterface.Trim();
        var domainOwnedSnapshot = state.ManagedRouteSnapshot
            .Where(entry => entry.Domain != SoftwareDomainRouteOwnership.SharedDebtDomain
                            && !string.IsNullOrWhiteSpace(entry.IpAddress))
            .ToList();

        var missingIps = domainOwnedSnapshot
            .Select(entry => entry.IpAddress.Trim())
            .Where(ip => IsCanonicalIpv4(ip) && !verifiedHostRoutes.Contains(ip))
            .Distinct(StringComparer.Ordinal)
            .ToList();

        var existingIps = state.ManagedRouteSnapshot
            .Where(entry => !string.IsNullOrWhiteSpace(entry.IpAddress))
            .Select(entry => entry.IpAddress.Trim())
            .ToHashSet(StringComparer.Ordinal);

        var newEntries = new List<ManagedRouteEntry>();
        var pendingNewIps = new HashSet<string>(StringComparer.Ordinal);
        var freshIpsByDomain = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);

        foreach (var resolved in freshlyResolvedRules)
        {
            if (!resolved.Rule.Enabled || resolved.Rule.Mode != DomainRouteMode.UseWireGuard)
            {
                continue;
            }

            if (!freshIpsByDomain.TryGetValue(resolved.Rule.Domain, out var domainSet))
            {
                domainSet = new HashSet<string>(StringComparer.Ordinal);
                freshIpsByDomain[resolved.Rule.Domain] = domainSet;
            }

            foreach (var rawIp in resolved.ResolvedIps)
            {
                var ip = CanonicalizeIpv4(rawIp);
                if (ip is null)
                {
                    continue;
                }

                domainSet.Add(ip);
                if (!existingIps.Contains(ip) && pendingNewIps.Add(ip))
                {
                    newEntries.Add(new ManagedRouteEntry(resolved.Rule.Domain, ip, iface));
                }
            }
        }

        // Compute evictable entries only when a domain exceeds MaxIpsPerDomain.
        var allLiveIps = freshIpsByDomain.Values
            .SelectMany(set => set)
            .ToHashSet(StringComparer.Ordinal);
        var evictable = new List<ManagedRouteEntry>();
        var evictedIps = new HashSet<string>(StringComparer.Ordinal);

        foreach (var group in domainOwnedSnapshot.GroupBy(e => e.Domain, StringComparer.OrdinalIgnoreCase))
        {
            var freshForDomain = freshIpsByDomain.TryGetValue(group.Key, out var set)
                ? set
                : new HashSet<string>(StringComparer.Ordinal);
            var newForDomain = newEntries.Count(e => string.Equals(e.Domain, group.Key, StringComparison.OrdinalIgnoreCase));
            var totalForDomain = group.Count() + newForDomain;
            if (totalForDomain <= MaxIpsPerDomain)
            {
                continue;
            }

            var excess = totalForDomain - MaxIpsPerDomain;
            foreach (var entry in group)
            {
                if (excess <= 0)
                {
                    break;
                }

                var ip = entry.IpAddress.Trim();
                // Never evict an IP currently resolved by this or any other enabled domain.
                if (freshForDomain.Contains(ip) || allLiveIps.Contains(ip))
                {
                    continue;
                }

                if (evictedIps.Add(ip))
                {
                    evictable.Add(entry);
                    excess--;
                }
            }
        }

        return new RouteDriftReport(
            TunnelInterfaceMissing: false,
            MissingRouteIps: missingIps,
            NewEntries: newEntries,
            EvictableEntries: evictable);
    }

    private static bool IsCanonicalIpv4(string value) => CanonicalizeIpv4(value) is not null;

    private static string? CanonicalizeIpv4(string? raw)
    {
        var trimmed = raw?.Trim() ?? string.Empty;
        if (!IPAddress.TryParse(trimmed, out var parsed)
            || parsed.AddressFamily != AddressFamily.InterNetwork)
        {
            return null;
        }

        return parsed.ToString();
    }
}
