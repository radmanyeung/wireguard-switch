using System.Text.Json;
using WireguardSplitTunnel.Core.Localization;
using WireguardSplitTunnel.Core.Models;

namespace WireguardSplitTunnel.Core.Services;

public sealed class StateStore
{
    private static readonly JsonSerializerOptions JsonOptions = new()
    {
        WriteIndented = true
    };

    private readonly string filePath;

    public StateStore(string filePath)
    {
        this.filePath = filePath;
    }

    public AppState Load() => LoadWithMetadata().State;

    public StateLoadResult LoadWithMetadata()
    {
        if (!File.Exists(filePath))
        {
            return new StateLoadResult(CreateDefaultState(), new HashSet<string>(StringComparer.Ordinal));
        }

        var json = File.ReadAllText(filePath);
        if (string.IsNullOrWhiteSpace(json))
        {
            return new StateLoadResult(CreateDefaultState(), new HashSet<string>(StringComparer.Ordinal));
        }

        try
        {
            using var document = JsonDocument.Parse(json);
            var presentPropertyNames = new HashSet<string>(StringComparer.Ordinal);
            if (document.RootElement.ValueKind == JsonValueKind.Object)
            {
                foreach (var property in document.RootElement.EnumerateObject())
                {
                    presentPropertyNames.Add(property.Name);
                }
            }

            var state = NormalizeState(document.RootElement.Deserialize<AppState>(JsonOptions));
            return new StateLoadResult(state, presentPropertyNames);
        }
        catch (JsonException ex)
        {
            throw new InvalidDataException($"State file '{filePath}' contains invalid JSON.", ex);
        }
    }

    public void Save(AppState state)
    {
        var directory = Path.GetDirectoryName(filePath);
        if (!string.IsNullOrWhiteSpace(directory))
        {
            Directory.CreateDirectory(directory);
        }

        var tempFilePath = Path.Combine(
            directory ?? string.Empty,
            $".{Path.GetFileName(filePath)}.{Guid.NewGuid():N}.tmp");

        var json = JsonSerializer.Serialize(NormalizeState(state), JsonOptions);
        File.WriteAllText(tempFilePath, json);

        if (File.Exists(filePath))
        {
            File.Replace(tempFilePath, filePath, destinationBackupFileName: null);
        }
        else
        {
            File.Move(tempFilePath, filePath);
        }
    }

    private static AppState NormalizeState(AppState? state)
    {
        if (state is null)
        {
            return CreateDefaultState();
        }

        var domainMode = Enum.IsDefined(state.DomainGlobalDefaultMode)
            ? state.DomainGlobalDefaultMode
            : DomainRouteMode.BypassWireGuard;

        var softwareMode = Enum.IsDefined(state.SoftwareGlobalDefaultMode)
            ? state.SoftwareGlobalDefaultMode
            : DomainRouteMode.BypassWireGuard;

        var rawDnsDebt = state.RawTunnelDnsCleanupDebt is { } debt
            ? debt with
            {
                TunnelDnsServers = debt.TunnelDnsServers ?? [],
                TunnelSearchDomains = debt.TunnelSearchDomains ?? [],
                Services = (debt.Services ?? [])
                    .Where(service => service is not null)
                    .Select(service => service with
                    {
                        DnsServers = service.DnsServers ?? [],
                        SearchDomains = service.SearchDomains ?? []
                    })
                    .ToList()
            }
            : null;

        return state with
        {
            DomainRules = state.DomainRules ?? [],
            LastKnownResolvedIps = state.LastKnownResolvedIps ?? new Dictionary<string, List<string>>(),
            ManagedRouteSnapshot = state.ManagedRouteSnapshot ?? [],
            BypassRouteChanges = state.BypassRouteChanges ?? [],
            LastKnownResolvedIpDetails = state.LastKnownResolvedIpDetails ?? new Dictionary<string, List<ResolvedIpDetail>>(),
            SoftwareRules = state.SoftwareRules ?? [],
            MacTunnelProfiles = state.MacTunnelProfiles ?? [],
            MacSoftwareRules = state.MacSoftwareRules ?? [],
            MacDomainProfileAssignments = state.MacDomainProfileAssignments ?? [],
            DomainGlobalDefaultMode = domainMode,
            SoftwareGlobalDefaultMode = softwareMode,
            RestoreNormalRoutingOnExit = state.RestoreNormalRoutingOnExit,
            RawTunnelDnsCleanupDebt = rawDnsDebt,
            EnabledAiServiceIds = (state.EnabledAiServiceIds ?? [])
                .Where(id => !string.IsNullOrWhiteSpace(id))
                .Select(id => id.Trim().ToLowerInvariant())
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToList(),
            CustomDomainRules = state.CustomDomainRules ?? [],
            UiLanguage = LocalizationCatalog.NormalizeLanguageCode(state.UiLanguage),
            MacHealMode = Enum.IsDefined(state.MacHealMode) ? state.MacHealMode : MacHealMode.Prompt,
            RouteRefreshMinutes = AppState.NormalizeRouteRefreshMinutes(state.RouteRefreshMinutes),
            TunnelProfiles = (state.TunnelProfiles ?? [])
                .Where(p => p is not null && !string.IsNullOrWhiteSpace(p.ConfigPath))
                .ToList()
        };
    }

    private static AppState CreateDefaultState() =>
        new(
            [],
            new Dictionary<string, List<string>>(),
            [],
            null,
            false,
            [],
            DomainRouteMode.BypassWireGuard,
            DomainRouteMode.BypassWireGuard,
            false,
            new Dictionary<string, List<ResolvedIpDetail>>(),
            [],
            [],
            []);
}
