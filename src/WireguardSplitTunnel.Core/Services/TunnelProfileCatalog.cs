using System.Text.RegularExpressions;
using WireguardSplitTunnel.Core.Models;

namespace WireguardSplitTunnel.Core.Services;

public sealed record ResolvedTunnelProfile(
    string ConfigPath,
    string TunnelName,
    string EffectiveDisplayName,
    string RegionTag,
    bool IsFavorite,
    double? LastLatencyMs,
    DateTimeOffset? LastProbedAt);

/// <summary>
/// Merges discovered WireGuard .conf/.conf.dpapi paths with non-sensitive
/// user display metadata. Never reads or duplicates config file contents.
/// </summary>
public static partial class TunnelProfileCatalog
{
    private static readonly (string Token, string Region)[] RegionKeywords =
    [
        ("hongkong", "HK"),
        ("hong-kong", "HK"),
        ("singapore", "SG"),
        ("taiwan", "TW"),
        ("tokyo", "JP"),
        ("osaka", "JP"),
        ("japan", "JP"),
        ("korea", "KR"),
        ("seoul", "KR"),
        ("united-states", "US"),
        ("usa", "US"),
        ("lax", "US"),
        ("sjc", "US"),
        ("nyc", "US"),
        ("sea", "US"),
        ("lon", "UK"),
        ("fra", "DE"),
        ("ams", "NL"),
        ("syd", "AU"),
        ("tor", "CA"),
        ("yvr", "CA"),
        ("hk", "HK"),
        ("jp", "JP"),
        ("sg", "SG"),
        ("tw", "TW"),
        ("us", "US"),
        ("uk", "UK"),
        ("gb", "UK"),
        ("kr", "KR"),
        ("de", "DE"),
        ("nl", "NL"),
        ("au", "AU"),
        ("ca", "CA")
    ];

    public static IReadOnlyList<ResolvedTunnelProfile> MergeDiscoveredConfigs(
        IEnumerable<string> discoveredConfigPaths,
        IEnumerable<TunnelProfileMetadata>? savedMetadata)
    {
        var metadataMap = new Dictionary<string, TunnelProfileMetadata>(StringComparer.OrdinalIgnoreCase);
        if (savedMetadata is not null)
        {
            foreach (var item in savedMetadata)
            {
                if (item is not null && !string.IsNullOrWhiteSpace(item.ConfigPath))
                {
                    metadataMap[item.ConfigPath.Trim()] = item;
                }
            }
        }

        var results = new List<ResolvedTunnelProfile>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rawPath in discoveredConfigPaths)
        {
            if (string.IsNullOrWhiteSpace(rawPath))
            {
                continue;
            }

            var path = rawPath.Trim();
            if (!seen.Add(path))
            {
                continue;
            }

            var tunnelName = WireguardConfigCatalog.GetTunnelName(path);
            metadataMap.TryGetValue(path, out var meta);

            var displayName = string.IsNullOrWhiteSpace(meta?.DisplayName)
                ? tunnelName
                : meta!.DisplayName!.Trim();
            var region = string.IsNullOrWhiteSpace(meta?.RegionTag)
                ? InferRegionTag(tunnelName)
                : NormalizeRegionTag(meta!.RegionTag);

            results.Add(new ResolvedTunnelProfile(
                ConfigPath: path,
                TunnelName: tunnelName,
                EffectiveDisplayName: displayName,
                RegionTag: region,
                IsFavorite: meta?.IsFavorite ?? false,
                LastLatencyMs: meta?.LastLatencyMs is > 0 ? meta.LastLatencyMs : null,
                LastProbedAt: meta?.LastProbedAt));
        }

        return results
            .OrderByDescending(p => p.IsFavorite)
            .ThenBy(p => p.LastLatencyMs is > 0 ? 0 : (p.LastProbedAt.HasValue ? 2 : 1))
            .ThenBy(p => p.LastLatencyMs ?? double.MaxValue)
            .ThenBy(p => p.EffectiveDisplayName, StringComparer.OrdinalIgnoreCase)
            .ThenBy(p => p.ConfigPath, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    public static string InferRegionTag(string tunnelName)
    {
        if (string.IsNullOrWhiteSpace(tunnelName))
        {
            return "VPN";
        }

        var lower = tunnelName.Trim().ToLowerInvariant();
        foreach (var (token, region) in RegionKeywords)
        {
            if (Regex.IsMatch(lower, $@"(^|[^a-z]){Regex.Escape(token)}([^a-z]|$)"))
            {
                return region;
            }
        }

        var prefixMatch = LeadingTwoLetterRegex().Match(lower);
        if (prefixMatch.Success)
        {
            return prefixMatch.Groups[1].Value.ToUpperInvariant();
        }

        return "VPN";
    }

    public static string NormalizeRegionTag(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw))
        {
            return "VPN";
        }

        var letters = new string(raw.Trim().Where(char.IsLetterOrDigit).Take(6).ToArray());
        return letters.Length == 0 ? "VPN" : letters.ToUpperInvariant();
    }

    public static AppState UpsertMetadata(
        AppState state,
        string configPath,
        Func<TunnelProfileMetadata, TunnelProfileMetadata> update)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(update);
        if (string.IsNullOrWhiteSpace(configPath))
        {
            return state;
        }

        var trimmedPath = configPath.Trim();
        var list = state.TunnelProfiles.ToList();
        var index = list.FindIndex(item =>
            string.Equals(item.ConfigPath, trimmedPath, StringComparison.OrdinalIgnoreCase));
        var existing = index >= 0
            ? list[index]
            : new TunnelProfileMetadata(trimmedPath);
        var updated = update(existing) with { ConfigPath = trimmedPath };

        if (index >= 0)
        {
            list[index] = updated;
        }
        else
        {
            list.Add(updated);
        }

        return state with { TunnelProfiles = list };
    }

    public static ResolvedTunnelProfile? SelectFastestReachable(
        IEnumerable<ResolvedTunnelProfile> profiles) =>
        profiles
            .Where(p => p.LastLatencyMs is > 0)
            .OrderBy(p => p.LastLatencyMs!.Value)
            .ThenByDescending(p => p.IsFavorite)
            .ThenBy(p => p.EffectiveDisplayName, StringComparer.OrdinalIgnoreCase)
            .FirstOrDefault();

    [GeneratedRegex(@"^([a-z]{2})(?:[0-9]|-|_|$)")]
    private static partial Regex LeadingTwoLetterRegex();
}
