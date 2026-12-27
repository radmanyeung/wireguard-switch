namespace WireguardSplitTunnel.Core.Services;

public enum ConnectionLifecycleState
{
    Disconnected = 0,
    Connecting = 1,
    Verifying = 2,
    Connected = 3,
    BlockedByExitNode = 4,
    RouteApplyFailed = 5,
    Disconnecting = 6
}

public enum HealthCheckStatus
{
    Healthy = 0,
    Standby = 1,
    Warning = 2,
    Error = 3
}

public sealed record HealthCheckItem(
    string Key,
    HealthCheckStatus Status,
    string Detail);

public sealed record SplitTunnelHealthInput(
    bool IsConnecting = false,
    bool IsVerifying = false,
    bool IsDisconnecting = false,
    bool LastStartBlockedByExitNode = false,
    bool LastRouteApplyFailed = false,
    string? ManagedInterfaceName = null,
    bool ManagedInterfaceUp = false,
    int ExpectedRouteCount = 0,
    int VerifiedRouteCount = 0,
    double? TunnelPingMs = null,
    bool SourceProbeTimedOut = false,
    string? DefaultRouteInterface = null,
    bool TailscaleInterfaceDetected = false,
    bool HasPendingDnsCleanupDebt = false);

public sealed record SplitTunnelHealthSnapshot(
    ConnectionLifecycleState LifecycleState,
    HealthCheckStatus OverallStatus,
    IReadOnlyList<HealthCheckItem> Items);

public static class SplitTunnelHealthEvaluator
{
    public static SplitTunnelHealthSnapshot Evaluate(SplitTunnelHealthInput input)
    {
        ArgumentNullException.ThrowIfNull(input);

        var exitNodeConflict = input.LastStartBlockedByExitNode
            || DefaultRouteInspector.IsVpnInterface(input.DefaultRouteInterface);

        ConnectionLifecycleState lifecycle;
        if (input.IsDisconnecting)
        {
            lifecycle = ConnectionLifecycleState.Disconnecting;
        }
        else if (input.IsConnecting)
        {
            lifecycle = ConnectionLifecycleState.Connecting;
        }
        else if (input.IsVerifying)
        {
            lifecycle = ConnectionLifecycleState.Verifying;
        }
        else if (input.LastStartBlockedByExitNode)
        {
            lifecycle = ConnectionLifecycleState.BlockedByExitNode;
        }
        else if (input.LastRouteApplyFailed
                 || (input.ManagedInterfaceUp && input.ExpectedRouteCount > 0 && input.VerifiedRouteCount == 0))
        {
            lifecycle = ConnectionLifecycleState.RouteApplyFailed;
        }
        else if (input.ManagedInterfaceUp
                 && (input.ExpectedRouteCount == 0 || input.VerifiedRouteCount > 0))
        {
            lifecycle = ConnectionLifecycleState.Connected;
        }
        else
        {
            lifecycle = ConnectionLifecycleState.Disconnected;
        }

        var tunnelItem = BuildTunnelItem(input, lifecycle);
        var tailscaleItem = BuildTailscaleItem(input, exitNodeConflict, lifecycle);
        var dnsItem = BuildDnsItem(input);
        var routesItem = BuildRoutesItem(input, lifecycle);

        HealthCheckItem[] items = [tunnelItem, tailscaleItem, dnsItem, routesItem];
        var overall = ComputeOverallStatus(lifecycle, items);

        return new SplitTunnelHealthSnapshot(lifecycle, overall, items);
    }

    private static HealthCheckItem BuildTunnelItem(
        SplitTunnelHealthInput input,
        ConnectionLifecycleState lifecycle)
    {
        if (lifecycle == ConnectionLifecycleState.RouteApplyFailed && input.ManagedInterfaceUp)
        {
            var iface = string.IsNullOrWhiteSpace(input.ManagedInterfaceName) ? "wgst-split" : input.ManagedInterfaceName;
            return new HealthCheckItem("tunnel", HealthCheckStatus.Warning, $"{iface} up · 0 AI routes");
        }

        if (input.ManagedInterfaceUp)
        {
            var iface = string.IsNullOrWhiteSpace(input.ManagedInterfaceName) ? "wgst-split" : input.ManagedInterfaceName;
            if (input.SourceProbeTimedOut)
            {
                return new HealthCheckItem("tunnel", HealthCheckStatus.Warning, $"{iface} up · probe timeout");
            }

            var detail = input.TunnelPingMs.HasValue
                ? $"{iface} · {input.TunnelPingMs.Value:0} ms"
                : $"{iface} up";
            return new HealthCheckItem("tunnel", HealthCheckStatus.Healthy, detail);
        }

        return new HealthCheckItem("tunnel", HealthCheckStatus.Standby, "standby");
    }

    private static HealthCheckItem BuildTailscaleItem(
        SplitTunnelHealthInput input,
        bool exitNodeConflict,
        ConnectionLifecycleState lifecycle)
    {
        if (exitNodeConflict)
        {
            var iface = string.IsNullOrWhiteSpace(input.DefaultRouteInterface)
                ? "utun"
                : input.DefaultRouteInterface.Trim();
            var status = lifecycle == ConnectionLifecycleState.BlockedByExitNode
                ? HealthCheckStatus.Error
                : HealthCheckStatus.Warning;
            return new HealthCheckItem("tailscale", status, $"Exit Node active ({iface})");
        }

        var defaultRoute = string.IsNullOrWhiteSpace(input.DefaultRouteInterface)
            ? "normal"
            : input.DefaultRouteInterface.Trim();
        var label = input.TailscaleInterfaceDetected
            ? $"Coexist OK · Exit Node off · {defaultRoute}"
            : $"Exit Node off · {defaultRoute}";
        return new HealthCheckItem("tailscale", HealthCheckStatus.Healthy, label);
    }

    private static HealthCheckItem BuildDnsItem(SplitTunnelHealthInput input)
    {
        if (input.HasPendingDnsCleanupDebt)
        {
            return new HealthCheckItem("dns", HealthCheckStatus.Warning, "Pending DNS cleanup");
        }

        return new HealthCheckItem("dns", HealthCheckStatus.Healthy, "Table=off · System DNS / MagicDNS preserved");
    }

    private static HealthCheckItem BuildRoutesItem(
        SplitTunnelHealthInput input,
        ConnectionLifecycleState lifecycle)
    {
        if (lifecycle == ConnectionLifecycleState.RouteApplyFailed)
        {
            return new HealthCheckItem("routes", HealthCheckStatus.Error, $"0 / {input.ExpectedRouteCount} /32 routes active");
        }

        if (lifecycle == ConnectionLifecycleState.Connected)
        {
            if (input.ExpectedRouteCount > 0 && input.VerifiedRouteCount < input.ExpectedRouteCount)
            {
                return new HealthCheckItem(
                    "routes",
                    HealthCheckStatus.Warning,
                    $"{input.VerifiedRouteCount} / {input.ExpectedRouteCount} /32 routes verified");
            }

            return new HealthCheckItem(
                "routes",
                HealthCheckStatus.Healthy,
                $"{input.VerifiedRouteCount} /32 routes verified");
        }

        return new HealthCheckItem("routes", HealthCheckStatus.Standby, $"{input.ExpectedRouteCount} ready");
    }

    private static HealthCheckStatus ComputeOverallStatus(
        ConnectionLifecycleState lifecycle,
        IReadOnlyList<HealthCheckItem> items)
    {
        if (lifecycle == ConnectionLifecycleState.RouteApplyFailed
            || items.Any(item => item.Status == HealthCheckStatus.Error))
        {
            return HealthCheckStatus.Error;
        }

        if (lifecycle == ConnectionLifecycleState.BlockedByExitNode
            || items.Any(item => item.Status == HealthCheckStatus.Warning))
        {
            return HealthCheckStatus.Warning;
        }

        if (lifecycle == ConnectionLifecycleState.Connected)
        {
            return HealthCheckStatus.Healthy;
        }

        return HealthCheckStatus.Standby;
    }
}

public static class MacNetstatRouteVerifier
{
    public static int CountVerifiedHostRoutes(
        string netstatOutput,
        string expectedInterface,
        IEnumerable<string> expectedIpv4Addresses)
    {
        if (string.IsNullOrWhiteSpace(netstatOutput) || string.IsNullOrWhiteSpace(expectedInterface))
        {
            return 0;
        }

        var expectedSet = expectedIpv4Addresses
            .Where(ip => !string.IsNullOrWhiteSpace(ip))
            .Select(ip => ip.Trim())
            .ToHashSet(StringComparer.Ordinal);
        if (expectedSet.Count == 0)
        {
            return 0;
        }

        var matched = new HashSet<string>(StringComparer.Ordinal);
        var ifaceTarget = expectedInterface.Trim();

        foreach (var rawLine in netstatOutput.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = rawLine.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 4)
            {
                continue;
            }

            var destination = parts[0];
            if (destination.EndsWith("/32", StringComparison.Ordinal))
            {
                destination = destination[..^3];
            }

            if (!expectedSet.Contains(destination))
            {
                continue;
            }

            var hasMatchingInterface = parts.Skip(3)
                .Any(token => string.Equals(token, ifaceTarget, StringComparison.OrdinalIgnoreCase));
            if (hasMatchingInterface)
            {
                matched.Add(destination);
            }
        }

        return matched.Count;
    }
}
