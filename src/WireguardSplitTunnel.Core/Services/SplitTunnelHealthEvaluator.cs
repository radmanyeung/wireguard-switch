namespace WireguardSplitTunnel.Core.Services;

public enum ConnectionLifecycleState
{
    Disconnected = 0,
    Connecting = 1,
    Verifying = 2,
    Connected = 3,
    BlockedByExitNode = 4,
    RouteApplyFailed = 5,
    Disconnecting = 6,
    Degraded = 7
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
    bool HasPendingDnsCleanupDebt = false,
    bool TunnelStalled = false,
    int? HandshakeAgeSeconds = null,
    bool? DnsResolutionHealthy = null,
    bool StaleVpnDnsDetected = false,
    bool MagicDnsExpectedButMissing = false,
    int MissingRouteCount = 0,
    int PendingNewIpCount = 0);

public sealed record SplitTunnelHealthSnapshot(
    ConnectionLifecycleState LifecycleState,
    HealthCheckStatus OverallStatus,
    IReadOnlyList<HealthCheckItem> Items);

public static class SplitTunnelHealthEvaluator
{
    public static SplitTunnelHealthSnapshot Evaluate(SplitTunnelHealthInput input)
    {
        ArgumentNullException.ThrowIfNull(input);

        var liveExitNodeConflict = input.ManagedInterfaceUp
            && DefaultRouteInspector.IsVpnInterface(input.DefaultRouteInterface)
            && !string.Equals(
                input.DefaultRouteInterface?.Trim(),
                input.ManagedInterfaceName?.Trim(),
                StringComparison.OrdinalIgnoreCase);

        var exitNodeConflict = input.LastStartBlockedByExitNode
            || liveExitNodeConflict
            || DefaultRouteInspector.IsVpnInterface(input.DefaultRouteInterface);

        var hasMissingRoutes = input.MissingRouteCount > 0
            || (input.ExpectedRouteCount > 0 && input.VerifiedRouteCount < input.ExpectedRouteCount);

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
            lifecycle = (input.TunnelStalled
                         || liveExitNodeConflict
                         || hasMissingRoutes
                         || input.DnsResolutionHealthy == false)
                ? ConnectionLifecycleState.Degraded
                : ConnectionLifecycleState.Connected;
        }
        else
        {
            lifecycle = ConnectionLifecycleState.Disconnected;
        }

        var tunnelItem = BuildTunnelItem(input, lifecycle);
        var tailscaleItem = BuildTailscaleItem(input, exitNodeConflict, liveExitNodeConflict, lifecycle);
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
            if (input.TunnelStalled)
            {
                var suffix = input.HandshakeAgeSeconds.HasValue
                    ? $"stalled · handshake {input.HandshakeAgeSeconds.Value}s"
                    : "stalled · no traffic/probe";
                return new HealthCheckItem("tunnel", HealthCheckStatus.Error, $"{iface} · {suffix}");
            }

            if (input.SourceProbeTimedOut)
            {
                return new HealthCheckItem("tunnel", HealthCheckStatus.Warning, $"{iface} up · probe timeout");
            }

            var detailParts = new List<string> { iface };
            if (input.TunnelPingMs.HasValue)
            {
                detailParts.Add($"{input.TunnelPingMs.Value:0} ms");
            }
            else
            {
                detailParts.Add("up");
            }

            if (input.HandshakeAgeSeconds.HasValue)
            {
                detailParts.Add($"hs {input.HandshakeAgeSeconds.Value}s");
            }

            return new HealthCheckItem("tunnel", HealthCheckStatus.Healthy, string.Join(" · ", detailParts));
        }

        return new HealthCheckItem("tunnel", HealthCheckStatus.Standby, "standby");
    }

    private static HealthCheckItem BuildTailscaleItem(
        SplitTunnelHealthInput input,
        bool exitNodeConflict,
        bool liveExitNodeConflict,
        ConnectionLifecycleState lifecycle)
    {
        if (exitNodeConflict)
        {
            var iface = string.IsNullOrWhiteSpace(input.DefaultRouteInterface)
                ? "utun"
                : input.DefaultRouteInterface.Trim();
            var status = lifecycle == ConnectionLifecycleState.BlockedByExitNode || liveExitNodeConflict
                ? HealthCheckStatus.Error
                : HealthCheckStatus.Warning;
            var label = liveExitNodeConflict
                ? $"Exit Node activated mid-session ({iface})"
                : $"Exit Node active ({iface})";
            return new HealthCheckItem("tailscale", status, label);
        }

        if (input.MagicDnsExpectedButMissing)
        {
            var defaultRoute = string.IsNullOrWhiteSpace(input.DefaultRouteInterface)
                ? "normal"
                : input.DefaultRouteInterface.Trim();
            return new HealthCheckItem("tailscale", HealthCheckStatus.Warning, $"MagicDNS missing · {defaultRoute}");
        }

        var defaultIface = string.IsNullOrWhiteSpace(input.DefaultRouteInterface)
            ? "normal"
            : input.DefaultRouteInterface.Trim();
        var okLabel = input.TailscaleInterfaceDetected
            ? $"Coexist OK · Exit Node off · {defaultIface}"
            : $"Exit Node off · {defaultIface}";
        return new HealthCheckItem("tailscale", HealthCheckStatus.Healthy, okLabel);
    }

    private static HealthCheckItem BuildDnsItem(SplitTunnelHealthInput input)
    {
        if (input.DnsResolutionHealthy == false)
        {
            return new HealthCheckItem("dns", HealthCheckStatus.Error, "AI DNS resolution failed");
        }

        if (input.HasPendingDnsCleanupDebt)
        {
            return new HealthCheckItem("dns", HealthCheckStatus.Warning, "Pending DNS cleanup");
        }

        if (input.StaleVpnDnsDetected)
        {
            return new HealthCheckItem("dns", HealthCheckStatus.Warning, "Stale VPN DNS detected in system resolvers");
        }

        if (input.MagicDnsExpectedButMissing)
        {
            return new HealthCheckItem("dns", HealthCheckStatus.Warning, "Tailscale active · MagicDNS resolver missing");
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

        if (lifecycle is ConnectionLifecycleState.Connected or ConnectionLifecycleState.Degraded)
        {
            var missing = Math.Max(input.MissingRouteCount, Math.Max(0, input.ExpectedRouteCount - input.VerifiedRouteCount));
            if (missing > 0)
            {
                var detail = input.PendingNewIpCount > 0
                    ? $"{input.VerifiedRouteCount} / {input.ExpectedRouteCount} verified · {missing} missing · +{input.PendingNewIpCount} new"
                    : $"{input.VerifiedRouteCount} / {input.ExpectedRouteCount} /32 routes verified · {missing} missing";
                return new HealthCheckItem("routes", HealthCheckStatus.Warning, detail);
            }

            if (input.PendingNewIpCount > 0)
            {
                return new HealthCheckItem(
                    "routes",
                    HealthCheckStatus.Warning,
                    $"{input.VerifiedRouteCount} verified · +{input.PendingNewIpCount} new IPs");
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

        if (lifecycle is ConnectionLifecycleState.BlockedByExitNode or ConnectionLifecycleState.Degraded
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
        IEnumerable<string> expectedIpv4Addresses) =>
        GetVerifiedHostRoutes(netstatOutput, expectedInterface, expectedIpv4Addresses).Count;

    public static IReadOnlySet<string> GetVerifiedHostRoutes(
        string netstatOutput,
        string expectedInterface,
        IEnumerable<string> expectedIpv4Addresses)
    {
        var matched = new HashSet<string>(StringComparer.Ordinal);
        if (string.IsNullOrWhiteSpace(netstatOutput) || string.IsNullOrWhiteSpace(expectedInterface))
        {
            return matched;
        }

        var expectedSet = expectedIpv4Addresses
            .Where(ip => !string.IsNullOrWhiteSpace(ip))
            .Select(ip => ip.Trim())
            .ToHashSet(StringComparer.Ordinal);
        if (expectedSet.Count == 0)
        {
            return matched;
        }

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

        return matched;
    }
}
