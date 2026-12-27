using WireguardSplitTunnel.Core.Models;

namespace WireguardSplitTunnel.Core.Services;

public sealed record SharedDomainReferenceInfo(
    string Domain,
    IReadOnlyList<string> OwnerServiceIds,
    bool IncludesCustomRule)
{
    public int TotalReferenceCount => OwnerServiceIds.Count + (IncludesCustomRule ? 1 : 0);
}

public sealed record CompiledAiSplitRules(
    IReadOnlyList<DomainRule> EffectiveRules,
    IReadOnlyList<SharedDomainReferenceInfo> DomainReferences);

public static class AiSplitRuleCompiler
{
    public static CompiledAiSplitRules Compile(
        IEnumerable<string> enabledServiceIds,
        bool includeGoogleAccountAuth,
        IEnumerable<DomainRule> customDomainRules)
    {
        var enabledSet = enabledServiceIds
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .Select(id => id.Trim().ToLowerInvariant())
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var ownerServicesByDomain = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var activeCustomDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var orderedDomains = new List<string>();

        void EnsureTracked(string domain)
        {
            if (!ownerServicesByDomain.ContainsKey(domain))
            {
                ownerServicesByDomain[domain] = [];
                orderedDomains.Add(domain);
            }
        }

        foreach (var service in AiServiceCatalog.All)
        {
            if (!enabledSet.Contains(service.Id))
            {
                continue;
            }

            foreach (var domain in service.Domains)
            {
                EnsureTracked(domain);
                if (!ownerServicesByDomain[domain].Contains(service.Id, StringComparer.OrdinalIgnoreCase))
                {
                    ownerServicesByDomain[domain].Add(service.Id);
                }
            }

            if (service.OptionalSharedDomains.Count > 0 && includeGoogleAccountAuth)
            {
                foreach (var sharedDomain in service.OptionalSharedDomains)
                {
                    EnsureTracked(sharedDomain);
                    if (!ownerServicesByDomain[sharedDomain].Contains(service.Id, StringComparer.OrdinalIgnoreCase))
                    {
                        ownerServicesByDomain[sharedDomain].Add(service.Id);
                    }
                }
            }
        }

        var preservedInactiveCustomRules = new List<DomainRule>();
        var seenCustomDomains = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (var rule in customDomainRules)
        {
            var domain = rule.Domain.Trim().ToLowerInvariant();
            if (string.IsNullOrWhiteSpace(domain) || !seenCustomDomains.Add(domain))
            {
                continue;
            }

            if (rule.Enabled && rule.Mode == DomainRouteMode.UseWireGuard)
            {
                EnsureTracked(domain);
                activeCustomDomains.Add(domain);
            }
            else
            {
                preservedInactiveCustomRules.Add(rule with { Domain = domain });
            }
        }

        var effectiveRules = new List<DomainRule>(orderedDomains.Count + preservedInactiveCustomRules.Count);
        var references = new List<SharedDomainReferenceInfo>(orderedDomains.Count);

        foreach (var domain in orderedDomains)
        {
            effectiveRules.Add(new DomainRule(domain, Enabled: true, Mode: DomainRouteMode.UseWireGuard));
            references.Add(new SharedDomainReferenceInfo(
                domain,
                ownerServicesByDomain[domain].ToArray(),
                activeCustomDomains.Contains(domain)));
        }

        foreach (var rule in preservedInactiveCustomRules)
        {
            if (!ownerServicesByDomain.ContainsKey(rule.Domain))
            {
                effectiveRules.Add(rule);
            }
        }

        return new CompiledAiSplitRules(effectiveRules, references);
    }
}

public static class AiSplitStateService
{
    public static AppState EnsureInitialized(AppState state)
    {
        ArgumentNullException.ThrowIfNull(state);

        if (state.AiSplitStateInitialized)
        {
            return SyncEffectiveDomainRules(state);
        }

        if (state.DomainRules.Count == 0)
        {
            return SyncEffectiveDomainRules(state with
            {
                EnabledAiServiceIds = AiServiceCatalog.DefaultEnabledServiceIds.ToList(),
                CustomDomainRules = [],
                IncludeGoogleAccountAuth = true,
                AiSplitStateInitialized = true
            });
        }

        var enabledServiceIds = new List<string>();
        foreach (var service in AiServiceCatalog.All)
        {
            var matched = state.DomainRules.Any(rule =>
                rule.Enabled
                && rule.Mode == DomainRouteMode.UseWireGuard
                && service.LegacyAnchorDomains.Contains(rule.Domain, StringComparer.OrdinalIgnoreCase));
            if (matched)
            {
                enabledServiceIds.Add(service.Id);
            }
        }

        var geminiEnabled = enabledServiceIds.Contains(AiServiceCatalog.GeminiId, StringComparer.OrdinalIgnoreCase);
        var googleAuthRulePresentAndEnabled = state.DomainRules.Any(rule =>
            string.Equals(rule.Domain, AiServiceCatalog.GoogleAccountAuthDomain, StringComparison.OrdinalIgnoreCase)
            && rule.Enabled
            && rule.Mode == DomainRouteMode.UseWireGuard);
        var includeGoogleAccountAuth = !geminiEnabled || googleAuthRulePresentAndEnabled;

        var customDomainRules = state.DomainRules
            .Where(rule => !AiServiceCatalog.KnownCatalogDomains.Contains(rule.Domain))
            .Select(rule => rule with { Domain = rule.Domain.Trim().ToLowerInvariant() })
            .GroupBy(rule => rule.Domain, StringComparer.OrdinalIgnoreCase)
            .Select(group => group.First())
            .ToList();

        return SyncEffectiveDomainRules(state with
        {
            EnabledAiServiceIds = enabledServiceIds,
            CustomDomainRules = customDomainRules,
            IncludeGoogleAccountAuth = includeGoogleAccountAuth,
            AiSplitStateInitialized = true
        });
    }

    public static AppState SyncEffectiveDomainRules(AppState state)
    {
        var normalizedEnabled = NormalizeServiceIds(state.EnabledAiServiceIds);
        var normalizedCustom = NormalizeCustomRules(state.CustomDomainRules);
        var compiled = AiSplitRuleCompiler.Compile(
            normalizedEnabled,
            state.IncludeGoogleAccountAuth,
            normalizedCustom);

        return state with
        {
            EnabledAiServiceIds = normalizedEnabled,
            CustomDomainRules = normalizedCustom,
            DomainRules = compiled.EffectiveRules.ToList()
        };
    }

    public static AppState SetServiceEnabled(AppState state, string serviceId, bool enabled)
    {
        var initialized = EnsureInitialized(state);
        var definition = AiServiceCatalog.FindById(serviceId);
        if (definition is null)
        {
            return initialized;
        }

        var nextIds = initialized.EnabledAiServiceIds
            .Where(id => !string.Equals(id, definition.Id, StringComparison.OrdinalIgnoreCase))
            .ToList();
        if (enabled)
        {
            nextIds.Add(definition.Id);
        }

        return SyncEffectiveDomainRules(initialized with { EnabledAiServiceIds = nextIds });
    }

    public static AppState SetIncludeGoogleAccountAuth(AppState state, bool include)
    {
        var initialized = EnsureInitialized(state);
        return SyncEffectiveDomainRules(initialized with { IncludeGoogleAccountAuth = include });
    }

    public static bool TryAddCustomDomain(
        AppState state,
        string rawDomain,
        out AppState updatedState,
        DomainRouteMode mode = DomainRouteMode.UseWireGuard)
    {
        var initialized = EnsureInitialized(state);
        var normalized = NormalizeCustomDomainInput(rawDomain);
        if (string.IsNullOrWhiteSpace(normalized) || !DomainValidator.IsValidDomain(normalized))
        {
            updatedState = initialized;
            return false;
        }

        if (initialized.CustomDomainRules.Any(rule =>
                string.Equals(rule.Domain, normalized, StringComparison.OrdinalIgnoreCase)))
        {
            updatedState = initialized;
            return false;
        }

        var nextCustom = initialized.CustomDomainRules
            .Select(rule => rule with { })
            .ToList();
        nextCustom.Add(new DomainRule(normalized, Enabled: true, Mode: mode));

        updatedState = SyncEffectiveDomainRules(initialized with { CustomDomainRules = nextCustom });
        return true;
    }

    public static AppState SetCustomDomainEnabled(AppState state, string domain, bool enabled)
    {
        var initialized = EnsureInitialized(state);
        var normalized = domain.Trim().ToLowerInvariant();
        var nextCustom = initialized.CustomDomainRules
            .Select(rule => string.Equals(rule.Domain, normalized, StringComparison.OrdinalIgnoreCase)
                ? rule with { Enabled = enabled }
                : rule with { })
            .ToList();

        return SyncEffectiveDomainRules(initialized with { CustomDomainRules = nextCustom });
    }

    public static AppState RemoveCustomDomain(AppState state, string domain)
    {
        var initialized = EnsureInitialized(state);
        var normalized = domain.Trim().ToLowerInvariant();
        var nextCustom = initialized.CustomDomainRules
            .Where(rule => !string.Equals(rule.Domain, normalized, StringComparison.OrdinalIgnoreCase))
            .Select(rule => rule with { })
            .ToList();

        return SyncEffectiveDomainRules(initialized with { CustomDomainRules = nextCustom });
    }

    public static string NormalizeCustomDomainInput(string? rawInput)
    {
        if (string.IsNullOrWhiteSpace(rawInput))
        {
            return string.Empty;
        }

        var value = rawInput.Trim().ToLowerInvariant();
        if (value.StartsWith("https://", StringComparison.Ordinal))
        {
            value = value["https://".Length..];
        }
        else if (value.StartsWith("http://", StringComparison.Ordinal))
        {
            value = value["http://".Length..];
        }

        var slashIndex = value.IndexOfAny(['/', '?', '#']);
        if (slashIndex >= 0)
        {
            value = value[..slashIndex];
        }

        var portSeparator = value.LastIndexOf(':');
        if (portSeparator > 0 && value[(portSeparator + 1)..].All(char.IsAsciiDigit))
        {
            value = value[..portSeparator];
        }

        return value.Trim().TrimEnd('.');
    }

    private static List<string> NormalizeServiceIds(IEnumerable<string>? ids) =>
        (ids ?? [])
            .Where(id => !string.IsNullOrWhiteSpace(id))
            .Select(id => id.Trim().ToLowerInvariant())
            .Where(id => AiServiceCatalog.FindById(id) is not null)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToList();

    private static List<DomainRule> NormalizeCustomRules(IEnumerable<DomainRule>? rules) =>
        (rules ?? [])
            .Where(rule => !string.IsNullOrWhiteSpace(rule.Domain))
            .Select(rule => rule with { Domain = rule.Domain.Trim().ToLowerInvariant() })
            .GroupBy(rule => rule.Domain, StringComparer.OrdinalIgnoreCase)
            .Select(group => group.First())
            .ToList();
}
