using System.Net.NetworkInformation;
using System.Net.Sockets;
using WireguardSplitTunnel.Core.Platform;

namespace WireguardSplitTunnel.Core.Services;

public sealed record ProfileLatencyResult(
    string ConfigPath,
    bool Reachable,
    double? MedianLatencyMs);

public interface IHostPingSender
{
    Task<double?> SendOnceAsync(string host, int timeoutMs, CancellationToken cancellationToken);
}

public sealed class SystemHostPingSender : IHostPingSender
{
    public async Task<double?> SendOnceAsync(string host, int timeoutMs, CancellationToken cancellationToken)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            using var ping = new Ping();
            var reply = await ping.SendPingAsync(host, timeoutMs).WaitAsync(cancellationToken);
            if (reply.Status == IPStatus.Success)
            {
                return Math.Max(0.1, reply.RoundtripTime);
            }
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch (Exception ex) when (ex is PingException or SocketException or PlatformNotSupportedException)
        {
            // Fallback to /sbin/ping on macOS when raw ICMP socket fails under sandbox/permissions.
        }

        if (OperatingSystem.IsMacOS())
        {
            try
            {
                var safeHost = host.Trim();
                if (safeHost.IndexOfAny(['"', '\'', ';', '|', '&', '`', '$', ' ']) >= 0)
                {
                    return null;
                }

                var result = await MacAdminShell.RunAsync(
                    "/sbin/ping",
                    $"-c 1 -W {Math.Clamp(timeoutMs, 200, 5000)} {safeHost}",
                    cancellationToken);
                var parsed = NetworkPingOutputParser.Parse((result.StandardOutput + "\n" + result.StandardError).Trim(), result.ExitCode);
                return parsed.Success ? parsed.RoundTripMs : null;
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch
            {
                return null;
            }
        }

        return null;
    }
}

/// <summary>
/// Measures approximate ICMP endpoint latency across discovered WireGuard configs
/// without requiring elevation or exposing endpoint addresses.
/// </summary>
public sealed class EndpointLatencyProbe
{
    public const int SamplesPerProfile = 3;
    public const int TimeoutMs = 1000;
    public const int MaxConcurrency = 4;
    public const int MaxProfilesPerRun = 30;

    private readonly IHostPingSender pingSender;
    private readonly Func<string, string?> readConfigText;

    public EndpointLatencyProbe(
        IHostPingSender? pingSender = null,
        Func<string, string?>? readConfigText = null)
    {
        this.pingSender = pingSender ?? new SystemHostPingSender();
        this.readConfigText = readConfigText ?? DefaultReadConfigText;
    }

    public async Task<IReadOnlyList<ProfileLatencyResult>> ProbeAllAsync(
        IReadOnlyList<string> configPaths,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(configPaths);
        var targets = configPaths
            .Where(path => !string.IsNullOrWhiteSpace(path))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .Take(MaxProfilesPerRun)
            .ToArray();

        if (targets.Length == 0)
        {
            return [];
        }

        using var gate = new SemaphoreSlim(MaxConcurrency, MaxConcurrency);
        var tasks = targets.Select(async path =>
        {
            await gate.WaitAsync(cancellationToken);
            try
            {
                return await ProbeSingleAsync(path, cancellationToken);
            }
            finally
            {
                gate.Release();
            }
        });

        return await Task.WhenAll(tasks);
    }

    private async Task<ProfileLatencyResult> ProbeSingleAsync(
        string configPath,
        CancellationToken cancellationToken)
    {
        if (configPath.EndsWith(".conf.dpapi", StringComparison.OrdinalIgnoreCase))
        {
            return new ProfileLatencyResult(configPath, Reachable: false, MedianLatencyMs: null);
        }

        string? configText;
        try
        {
            configText = readConfigText(configPath);
        }
        catch
        {
            return new ProfileLatencyResult(configPath, Reachable: false, MedianLatencyMs: null);
        }

        if (!WireguardEndpointParser.TryExtractEndpointHost(configText, out var host))
        {
            return new ProfileLatencyResult(configPath, Reachable: false, MedianLatencyMs: null);
        }

        var samples = new List<double>(SamplesPerProfile);
        for (var i = 0; i < SamplesPerProfile; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var rtt = await pingSender.SendOnceAsync(host, TimeoutMs, cancellationToken);
            if (rtt.HasValue && rtt.Value > 0)
            {
                samples.Add(rtt.Value);
            }
        }

        if (samples.Count == 0)
        {
            return new ProfileLatencyResult(configPath, Reachable: false, MedianLatencyMs: null);
        }

        samples.Sort();
        var mid = samples.Count / 2;
        var median = samples.Count % 2 == 1
            ? samples[mid]
            : (samples[mid - 1] + samples[mid]) / 2.0;

        return new ProfileLatencyResult(configPath, Reachable: true, Math.Round(median, 1));
    }

    private static string? DefaultReadConfigText(string path) =>
        File.Exists(path) ? File.ReadAllText(path) : null;
}
