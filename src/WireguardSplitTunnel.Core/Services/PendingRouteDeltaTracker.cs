using WireguardSplitTunnel.Core.Models;

namespace WireguardSplitTunnel.Core.Services;

public sealed record SplitRuleSelectionSnapshot(
    IReadOnlyList<string> EnabledAiServiceIds,
    bool IncludeGoogleAccountAuth,
    IReadOnlyList<DomainRule> CustomDomainRules);

public sealed record PendingSplitChangeSummary(
    int ChangedItemCount,
    IReadOnlyList<string> AddedDomains,
    IReadOnlyList<string> RemovedDomains)
{
    public bool HasChanges => ChangedItemCount > 0;
}

public static class PendingRouteDeltaTracker
{
    public static SplitRuleSelectionSnapshot CaptureSnapshot(AppState state)
    {
        var initialized = AiSplitStateService.EnsureInitialized(state);
        return new SplitRuleSelectionSnapshot(
            initialized.EnabledAiServiceIds.ToArray(),
            initialized.IncludeGoogleAccountAuth,
            initialized.CustomDomainRules.Select(rule => rule with { }).ToArray());
    }

    public static PendingSplitChangeSummary CalculateDiff(
        SplitRuleSelectionSnapshot appliedSnapshot,
        AppState currentWorkingState)
    {
        ArgumentNullException.ThrowIfNull(appliedSnapshot);
        var current = AiSplitStateService.EnsureInitialized(currentWorkingState);

        var appliedServices = appliedSnapshot.EnabledAiServiceIds
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var currentServices = current.EnabledAiServiceIds
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var changedItems = 0;
        foreach (var service in AiServiceCatalog.All)
        {
            if (appliedServices.Contains(service.Id) != currentServices.Contains(service.Id))
            {
                changedItems++;
            }
        }

        var geminiRelevant = appliedServices.Contains(AiServiceCatalog.GeminiId)
            || currentServices.Contains(AiServiceCatalog.GeminiId);
        if (geminiRelevant && appliedSnapshot.IncludeGoogleAccountAuth != current.IncludeGoogleAccountAuth)
        {
            changedItems++;
        }

        var appliedCustomMap = appliedSnapshot.CustomDomainRules
            .ToDictionary(rule => rule.Domain, rule => rule, StringComparer.OrdinalIgnoreCase);
        var currentCustomMap = current.CustomDomainRules
            .ToDictionary(rule => rule.Domain, rule => rule, StringComparer.OrdinalIgnoreCase);

        var customKeys = appliedCustomMap.Keys
            .Union(currentCustomMap.Keys, StringComparer.OrdinalIgnoreCase);
        foreach (var key in customKeys)
        {
            var hasApplied = appliedCustomMap.TryGetValue(key, out var appliedRule);
            var hasCurrent = currentCustomMap.TryGetValue(key, out var currentRule);
            if (!hasApplied || !hasCurrent
                || appliedRule!.Enabled != currentRule!.Enabled
                || appliedRule.Mode != currentRule.Mode)
            {
                changedItems++;
            }
        }

        var appliedCompiled = AiSplitRuleCompiler.Compile(
            appliedSnapshot.EnabledAiServiceIds,
            appliedSnapshot.IncludeGoogleAccountAuth,
            appliedSnapshot.CustomDomainRules);
        var currentCompiled = AiSplitRuleCompiler.Compile(
            current.EnabledAiServiceIds,
            current.IncludeGoogleAccountAuth,
            current.CustomDomainRules);

        var appliedActiveDomains = appliedCompiled.EffectiveRules
            .Where(rule => rule.Enabled && rule.Mode == DomainRouteMode.UseWireGuard)
            .Select(rule => rule.Domain)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        var currentActiveDomains = currentCompiled.EffectiveRules
            .Where(rule => rule.Enabled && rule.Mode == DomainRouteMode.UseWireGuard)
            .Select(rule => rule.Domain)
            .ToHashSet(StringComparer.OrdinalIgnoreCase);

        var addedDomains = currentActiveDomains
            .Except(appliedActiveDomains, StringComparer.OrdinalIgnoreCase)
            .OrderBy(domain => domain, StringComparer.OrdinalIgnoreCase)
            .ToArray();
        var removedDomains = appliedActiveDomains
            .Except(currentActiveDomains, StringComparer.OrdinalIgnoreCase)
            .OrderBy(domain => domain, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        return new PendingSplitChangeSummary(changedItems, addedDomains, removedDomains);
    }

    public static AppState DiscardPendingChanges(
        AppState currentWorkingState,
        SplitRuleSelectionSnapshot appliedSnapshot)
    {
        ArgumentNullException.ThrowIfNull(currentWorkingState);
        ArgumentNullException.ThrowIfNull(appliedSnapshot);

        return AiSplitStateService.SyncEffectiveDomainRules(currentWorkingState with
        {
            EnabledAiServiceIds = appliedSnapshot.EnabledAiServiceIds.ToList(),
            IncludeGoogleAccountAuth = appliedSnapshot.IncludeGoogleAccountAuth,
            CustomDomainRules = appliedSnapshot.CustomDomainRules.Select(rule => rule with { }).ToList(),
            AiSplitStateInitialized = true
        });
    }
}
