using System.Net;
using System.Net.Sockets;
using System.Text;
using WireguardSplitTunnel.Core.Models;

namespace WireguardSplitTunnel.Core.Services;

public enum RouteRepairActionKind
{
    None = 0,
    ReconnectSplitTunnel = 1,
    ApplyIncrementalRouteBatch = 2,
    PromptUserOnMac = 3
}

public sealed record RouteRepairDecision(
    RouteRepairActionKind Action,
    IReadOnlyList<string> IpsToAdd,
    IReadOnlyList<string> IpsToRemove,
    IReadOnlyList<ManagedRouteEntry> UpdatedSnapshot);

public sealed class AiRouteRepairPlanner
{
    private readonly Func<DateTimeOffset> utcNow;
    private readonly TimeSpan autoPromptCooldown;
    private DateTimeOffset? lastAutoAttemptAtUtc;

    public AiRouteRepairPlanner(
        Func<DateTimeOffset>? utcNow = null,
        TimeSpan? autoPromptCooldown = null)
    {
        this.utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
        this.autoPromptCooldown = autoPromptCooldown is { TotalSeconds: >= 0 }
            ? autoPromptCooldown.Value
            : TimeSpan.FromMinutes(10);
    }

    public RouteRepairDecision Decide(
        AppState state,
        RouteDriftReport report,
        HealTrigger trigger,
        MacHealMode healMode,
        bool supportsSilentRepair,
        string? activeInterface)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(report);

        if (!report.NeedsRepair)
        {
            return new RouteRepairDecision(RouteRepairActionKind.None, [], [], state.ManagedRouteSnapshot.ToList());
        }

        var ipsToAdd = report.MissingRouteIps
            .Concat(report.NewEntries.Select(entry => entry.IpAddress))
            .Where(ip => !string.IsNullOrWhiteSpace(ip))
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        var ipsToRemove = report.EvictableEntries
            .Select(entry => entry.IpAddress)
            .Where(ip => !string.IsNullOrWhiteSpace(ip) && !ipsToAdd.Contains(ip, StringComparer.Ordinal))
            .Distinct(StringComparer.Ordinal)
            .ToArray();

        var updatedSnapshot = BuildUpdatedSnapshot(state.ManagedRouteSnapshot, report, activeInterface, ipsToRemove);

        var executeNow = trigger == HealTrigger.Manual || supportsSilentRepair;
        if (!executeNow)
        {
            var isWakeOrNetworkTrigger = trigger is HealTrigger.Wake
                or HealTrigger.NetworkChanged
                or HealTrigger.DefaultRouteChanged;

            if (healMode == MacHealMode.Auto && isWakeOrNetworkTrigger)
            {
                var now = utcNow();
                if (lastAutoAttemptAtUtc is null || now - lastAutoAttemptAtUtc.Value >= autoPromptCooldown)
                {
                    lastAutoAttemptAtUtc = now;
                    executeNow = true;
                }
            }
        }

        if (!executeNow)
        {
            return new RouteRepairDecision(RouteRepairActionKind.PromptUserOnMac, ipsToAdd, ipsToRemove, updatedSnapshot);
        }

        var action = report.TunnelInterfaceMissing
            ? RouteRepairActionKind.ReconnectSplitTunnel
            : RouteRepairActionKind.ApplyIncrementalRouteBatch;
        return new RouteRepairDecision(action, ipsToAdd, ipsToRemove, updatedSnapshot);
    }

    public static string BuildMacIncrementalRouteScript(
        string interfaceName,
        IEnumerable<string> ipsToAdd,
        IEnumerable<string> ipsToRemove)
    {
        var safeIface = MacTunnelNameResolver.ParseUtunName(interfaceName?.Trim() ?? string.Empty)
            ?? throw new ArgumentException($"Invalid WireGuard utun interface name: '{interfaceName}'.", nameof(interfaceName));

        var addList = NormalizeIpv4List(ipsToAdd, nameof(ipsToAdd));
        var addSet = addList.ToHashSet(StringComparer.Ordinal);
        var removeList = NormalizeIpv4List(ipsToRemove, nameof(ipsToRemove))
            .Where(ip => !addSet.Contains(ip))
            .ToArray();

        var script = new StringBuilder();
        foreach (var staleIp in removeList)
        {
            script.AppendLine($"/sbin/route -n delete -host {staleIp} >/dev/null 2>&1 || true");
        }

        foreach (var ip in addList)
        {
            script.AppendLine($"/sbin/route -n delete -host {ip} >/dev/null 2>&1 || true");
            script.AppendLine($"/sbin/route -n add -host {ip} -interface {safeIface}");
        }

        return script.ToString();
    }

    private static List<ManagedRouteEntry> BuildUpdatedSnapshot(
        IReadOnlyList<ManagedRouteEntry> current,
        RouteDriftReport report,
        string? activeInterface,
        IReadOnlyCollection<string> removedIps)
    {
        var removedSet = removedIps.ToHashSet(StringComparer.Ordinal);
        var output = current
            .Where(entry => !removedSet.Contains(entry.IpAddress))
            .Select(entry => entry with { InterfaceName = string.IsNullOrWhiteSpace(activeInterface) ? entry.InterfaceName : activeInterface })
            .ToList();

        var existingSet = output
            .Select(entry => entry.IpAddress)
            .ToHashSet(StringComparer.Ordinal);
        foreach (var newEntry in report.NewEntries)
        {
            if (existingSet.Add(newEntry.IpAddress))
            {
                output.Add(string.IsNullOrWhiteSpace(activeInterface)
                    ? newEntry
                    : newEntry with { InterfaceName = activeInterface });
            }
        }

        return output;
    }

    private static List<string> NormalizeIpv4List(IEnumerable<string> values, string parameterName)
    {
        var output = new List<string>();
        var seen = new HashSet<string>(StringComparer.Ordinal);
        foreach (var raw in values)
        {
            var trimmed = raw?.Trim() ?? string.Empty;
            if (!IPAddress.TryParse(trimmed, out var parsed)
                || parsed.AddressFamily != AddressFamily.InterNetwork)
            {
                throw new ArgumentException($"Invalid IPv4 host address: '{raw}'.", parameterName);
            }

            var canonical = parsed.ToString();
            if (seen.Add(canonical))
            {
                output.Add(canonical);
            }
        }

        return output;
    }
}
