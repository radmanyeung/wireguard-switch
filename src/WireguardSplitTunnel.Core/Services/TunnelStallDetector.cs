namespace WireguardSplitTunnel.Core.Services;

public sealed record TunnelStallResult(
    bool IsStalled,
    int ConsecutivePingFailures,
    TimeSpan RxIdleDuration);

/// <summary>
/// Detects silent WireGuard tunnel stalls ("utun exists but no traffic flows").
/// On macOS (non-root), combines consecutive source-routed AI IP ping failures
/// with stagnant utun RX byte counters. On Windows (admin), parses
/// `wg show &lt;tunnel&gt; latest-handshakes` timestamps.
/// </summary>
public sealed class TunnelStallDetector
{
    public const int WindowsHandshakeStaleThresholdSeconds = 180;
    public static readonly TimeSpan MacRxIdleThreshold = TimeSpan.FromSeconds(60);
    public const int MacPingFailureThreshold = 2;

    private long? lastRxBytes;
    private DateTimeOffset? lastRxAdvanceAtUtc;
    private int consecutivePingFailures;

    public void Reset()
    {
        lastRxBytes = null;
        lastRxAdvanceAtUtc = null;
        consecutivePingFailures = 0;
    }

    public TunnelStallResult EvaluateMacSample(
        bool pingAttempted,
        bool pingSucceeded,
        long rxBytes,
        DateTimeOffset nowUtc)
    {
        if (lastRxBytes is null || rxBytes > lastRxBytes.Value || rxBytes < lastRxBytes.Value)
        {
            lastRxBytes = rxBytes;
            lastRxAdvanceAtUtc = nowUtc;
            if (pingAttempted && !pingSucceeded)
            {
                consecutivePingFailures = 0;
            }
        }

        if (pingAttempted)
        {
            if (pingSucceeded)
            {
                consecutivePingFailures = 0;
            }
            else
            {
                consecutivePingFailures++;
            }
        }

        var idleDuration = lastRxAdvanceAtUtc.HasValue
            ? nowUtc - lastRxAdvanceAtUtc.Value
            : TimeSpan.Zero;
        if (idleDuration < TimeSpan.Zero)
        {
            idleDuration = TimeSpan.Zero;
        }

        var stalled = consecutivePingFailures >= MacPingFailureThreshold
            && idleDuration >= MacRxIdleThreshold;
        return new TunnelStallResult(stalled, consecutivePingFailures, idleDuration);
    }

    /// <summary>
    /// Parses `wg show &lt;tunnel&gt; latest-handshakes` (lines of `&lt;pubkey&gt;\t&lt;unix_epoch&gt;`).
    /// Never inspects private keys or dumps. Returns the freshest peer handshake age in seconds,
    /// or null when no valid handshake timestamp is present.
    /// </summary>
    public static int? ParseLatestHandshakeAgeSeconds(string? wgLatestHandshakesOutput, DateTimeOffset nowUtc)
    {
        if (string.IsNullOrWhiteSpace(wgLatestHandshakesOutput))
        {
            return null;
        }

        var nowUnix = nowUtc.ToUnixTimeSeconds();
        long? newestEpoch = null;

        foreach (var rawLine in wgLatestHandshakesOutput.Split(['\r', '\n'], StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = rawLine.Trim().Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
            if (parts.Length < 2)
            {
                continue;
            }

            if (long.TryParse(parts[^1], out var epoch) && epoch > 0)
            {
                if (newestEpoch is null || epoch > newestEpoch.Value)
                {
                    newestEpoch = epoch;
                }
            }
        }

        if (newestEpoch is null)
        {
            return null;
        }

        var age = nowUnix - newestEpoch.Value;
        return age < 0 ? 0 : (int)Math.Min(age, int.MaxValue);
    }

    public static bool IsWindowsHandshakeStalled(int? handshakeAgeSeconds) =>
        handshakeAgeSeconds is > WindowsHandshakeStaleThresholdSeconds;
}
