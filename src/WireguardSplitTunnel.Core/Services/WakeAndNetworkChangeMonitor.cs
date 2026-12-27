namespace WireguardSplitTunnel.Core.Services;

public enum HealTrigger
{
    None = 0,
    Wake = 1,
    NetworkChanged = 2,
    DefaultRouteChanged = 3,
    Periodic = 4,
    Manual = 5
}

/// <summary>
/// Detects macOS/Windows sleep-wake jumps, debounced network changes,
/// default-route interface transitions, and periodic AI IP refresh ticks.
/// </summary>
public sealed class WakeAndNetworkChangeMonitor
{
    private readonly Func<DateTimeOffset> utcNow;
    private readonly TimeSpan wakeJumpThreshold;
    private readonly TimeSpan networkDebounce;
    private readonly object gate = new();

    private TimeSpan periodicInterval;
    private DateTimeOffset? lastTickAtUtc;
    private DateTimeOffset lastPeriodicAtUtc;
    private DateTimeOffset? pendingNetworkChangeAtUtc;
    private string? lastDefaultRouteInterface;

    public WakeAndNetworkChangeMonitor(
        Func<DateTimeOffset>? utcNow = null,
        TimeSpan? periodicInterval = null,
        TimeSpan? wakeJumpThreshold = null,
        TimeSpan? networkDebounce = null)
    {
        this.utcNow = utcNow ?? (() => DateTimeOffset.UtcNow);
        this.periodicInterval = periodicInterval is { TotalSeconds: >= 30 }
            ? periodicInterval.Value
            : TimeSpan.FromMinutes(10);
        this.wakeJumpThreshold = wakeJumpThreshold is { TotalSeconds: >= 1 }
            ? wakeJumpThreshold.Value
            : TimeSpan.FromSeconds(20);
        this.networkDebounce = networkDebounce is { TotalMilliseconds: >= 0 }
            ? networkDebounce.Value
            : TimeSpan.FromSeconds(5);
    }

    public void SetPeriodicInterval(TimeSpan interval)
    {
        if (interval <= TimeSpan.Zero)
        {
            return;
        }

        lock (gate)
        {
            periodicInterval = interval;
        }
    }

    public void NotifyNetworkAddressChanged()
    {
        lock (gate)
        {
            pendingNetworkChangeAtUtc = utcNow();
        }
    }

    public HealTrigger OnTick(string? currentDefaultRouteInterface)
    {
        var normalizedDefault = string.IsNullOrWhiteSpace(currentDefaultRouteInterface)
            ? null
            : currentDefaultRouteInterface.Trim();

        lock (gate)
        {
            var now = utcNow();
            if (lastTickAtUtc is null)
            {
                lastTickAtUtc = now;
                lastPeriodicAtUtc = now;
                lastDefaultRouteInterface = normalizedDefault;
                return HealTrigger.None;
            }

            var elapsedSinceLastTick = now - lastTickAtUtc.Value;
            lastTickAtUtc = now;

            var previousDefault = lastDefaultRouteInterface;
            if (normalizedDefault is not null)
            {
                lastDefaultRouteInterface = normalizedDefault;
            }

            // 1. Sleep/wake wall-clock jump takes highest priority.
            if (elapsedSinceLastTick > wakeJumpThreshold)
            {
                pendingNetworkChangeAtUtc = null;
                lastPeriodicAtUtc = now;
                return HealTrigger.Wake;
            }

            // 2. Default-route interface switch (e.g., Wi-Fi <-> Ethernet or Exit Node).
            if (previousDefault is not null
                && normalizedDefault is not null
                && !string.Equals(previousDefault, normalizedDefault, StringComparison.OrdinalIgnoreCase))
            {
                pendingNetworkChangeAtUtc = null;
                lastPeriodicAtUtc = now;
                return HealTrigger.DefaultRouteChanged;
            }

            // 3. Debounced OS network-address change event.
            if (pendingNetworkChangeAtUtc is { } changedAt
                && now - changedAt >= networkDebounce)
            {
                pendingNetworkChangeAtUtc = null;
                lastPeriodicAtUtc = now;
                return HealTrigger.NetworkChanged;
            }

            // 4. Periodic AI domain IP drift refresh.
            if (now - lastPeriodicAtUtc >= periodicInterval)
            {
                lastPeriodicAtUtc = now;
                return HealTrigger.Periodic;
            }

            return HealTrigger.None;
        }
    }
}
