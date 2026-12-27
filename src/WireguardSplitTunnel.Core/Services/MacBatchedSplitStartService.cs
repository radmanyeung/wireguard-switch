using System.Net;
using System.Net.Sockets;
using System.Runtime.Versioning;
using System.Text;
using WireguardSplitTunnel.Core.Platform;

namespace WireguardSplitTunnel.Core.Services;

public sealed record MacBatchedSplitStartResult(
    bool Succeeded,
    bool Cancelled,
    string? InterfaceName,
    int AppliedRouteCount,
    string ErrorMessage);

public static class MacBatchedSplitStartService
{
    private const string InterfaceMarker = "WGST_IFACE=";
    private const string AppliedCountMarker = "WGST_APPLIED_COUNT=";

    [SupportedOSPlatform("macos")]
    public static Task<MacBatchedSplitStartResult> StartAndApplyRoutesAsync(
        string splitConfigPath,
        IEnumerable<string> targetIpv4Addresses,
        IEnumerable<string>? staleIpv4AddressesToRemove,
        string promptReason,
        CancellationToken cancellationToken)
    {
        var wgQuick = MacTunnelControlService.TryResolveWgQuick();
        if (string.IsNullOrWhiteSpace(wgQuick))
        {
            return Task.FromResult(new MacBatchedSplitStartResult(
                Succeeded: false,
                Cancelled: false,
                InterfaceName: null,
                AppliedRouteCount: 0,
                ErrorMessage: "wg-quick not found. Install WireGuard tools via 'brew install wireguard-tools'."));
        }

        return StartAndApplyRoutesAsync(
            wgQuick,
            splitConfigPath,
            targetIpv4Addresses,
            staleIpv4AddressesToRemove,
            promptReason,
            MacAdminShell.RunAsAdminAsync,
            cancellationToken);
    }

    internal static async Task<MacBatchedSplitStartResult> StartAndApplyRoutesAsync(
        string wgQuickPath,
        string splitConfigPath,
        IEnumerable<string> targetIpv4Addresses,
        IEnumerable<string>? staleIpv4AddressesToRemove,
        string promptReason,
        Func<string, string, CancellationToken, Task<MacShellResult>> runElevatedAsync,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(runElevatedAsync);

        var script = BuildStartAndRouteScript(
            wgQuickPath,
            splitConfigPath,
            targetIpv4Addresses,
            staleIpv4AddressesToRemove);

        var result = await runElevatedAsync(script, promptReason, cancellationToken);
        if (result.ExitCode != 0)
        {
            var combined = result.Combined;
            var cancelled = combined.Contains("User canceled", StringComparison.OrdinalIgnoreCase)
                || combined.Contains("-128", StringComparison.Ordinal);
            return new MacBatchedSplitStartResult(
                Succeeded: false,
                Cancelled: cancelled,
                InterfaceName: null,
                AppliedRouteCount: 0,
                ErrorMessage: string.IsNullOrWhiteSpace(combined)
                    ? $"Batched split-tunnel start failed (exit {result.ExitCode})."
                    : combined);
        }

        if (!TryParseBatchResult(result.StandardOutput, out var interfaceName, out var appliedCount))
        {
            return new MacBatchedSplitStartResult(
                Succeeded: false,
                Cancelled: false,
                InterfaceName: null,
                AppliedRouteCount: 0,
                ErrorMessage: "Split tunnel started, but the script did not return a valid utun mapping.");
        }

        return new MacBatchedSplitStartResult(
            Succeeded: true,
            Cancelled: false,
            InterfaceName: interfaceName,
            AppliedRouteCount: appliedCount,
            ErrorMessage: string.Empty);
    }

    internal static string BuildStartAndRouteScript(
        string wgQuickPath,
        string splitConfigPath,
        IEnumerable<string> targetIpv4Addresses,
        IEnumerable<string>? staleIpv4AddressesToRemove = null)
    {
        if (string.IsNullOrWhiteSpace(wgQuickPath))
        {
            throw new ArgumentException("wg-quick path is required.", nameof(wgQuickPath));
        }

        if (string.IsNullOrWhiteSpace(splitConfigPath))
        {
            throw new ArgumentException("Split tunnel config path is required.", nameof(splitConfigPath));
        }

        var targets = NormalizeAndValidateIpv4List(targetIpv4Addresses, nameof(targetIpv4Addresses));
        var targetSet = targets.ToHashSet(StringComparer.Ordinal);
        var stale = NormalizeAndValidateIpv4List(
                staleIpv4AddressesToRemove ?? [],
                nameof(staleIpv4AddressesToRemove))
            .Where(ip => !targetSet.Contains(ip))
            .ToArray();

        var tunnelName = WireguardConfigCatalog.GetTunnelName(splitConfigPath);
        var nameFile = MacTunnelNameResolver.GetNameFilePath(tunnelName);
        var quotedWgQuick = ShellQuoting.Quote(wgQuickPath);
        var quotedConfig = ShellQuoting.Quote(splitConfigPath);
        var quotedNameFile = ShellQuoting.Quote(nameFile);

        var script = new StringBuilder();
        script.AppendLine($"{quotedWgQuick} down {quotedConfig} >/dev/null 2>&1 || true");
        script.AppendLine($"{quotedWgQuick} up {quotedConfig}");
        script.AppendLine($"/bin/chmod 0644 {quotedNameFile}");
        script.AppendLine($"wgst_iface=\"$(/usr/bin/tr -d '[:space:]' < {quotedNameFile})\"");
        script.AppendLine("case \"$wgst_iface\" in");
        script.AppendLine("  utun[0-9]*) ;;");
        script.AppendLine("  *) echo \"Invalid WireGuard interface mapping: $wgst_iface\" >&2; exit 1 ;;");
        script.AppendLine("esac");

        foreach (var staleIp in stale)
        {
            script.AppendLine($"/sbin/route -n delete -host {staleIp} >/dev/null 2>&1 || true");
        }

        foreach (var targetIp in targets)
        {
            script.AppendLine($"/sbin/route -n delete -host {targetIp} >/dev/null 2>&1 || true");
            script.AppendLine($"/sbin/route -n add -host {targetIp} -interface \"$wgst_iface\"");
        }

        script.AppendLine($"echo \"{InterfaceMarker}$wgst_iface\"");
        script.AppendLine($"echo \"{AppliedCountMarker}{targets.Count}\"");
        return script.ToString();
    }

    public static bool TryParseBatchResult(
        string stdout,
        out string interfaceName,
        out int appliedRouteCount)
    {
        interfaceName = string.Empty;
        appliedRouteCount = 0;
        if (string.IsNullOrWhiteSpace(stdout))
        {
            return false;
        }

        string? parsedIface = null;
        int? parsedCount = null;
        foreach (var rawLine in stdout.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var line = rawLine.Trim();
            if (line.StartsWith(InterfaceMarker, StringComparison.Ordinal))
            {
                var value = line[InterfaceMarker.Length..].Trim();
                parsedIface = MacTunnelNameResolver.ParseUtunName(value);
            }
            else if (line.StartsWith(AppliedCountMarker, StringComparison.Ordinal))
            {
                var countText = line[AppliedCountMarker.Length..].Trim();
                if (int.TryParse(countText, out var count) && count >= 0)
                {
                    parsedCount = count;
                }
            }
        }

        if (parsedIface is null || parsedCount is null)
        {
            return false;
        }

        interfaceName = parsedIface;
        appliedRouteCount = parsedCount.Value;
        return true;
    }

    private static List<string> NormalizeAndValidateIpv4List(
        IEnumerable<string> values,
        string parameterName)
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
