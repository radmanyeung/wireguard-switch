using System.Net.NetworkInformation;
using System.Net.Sockets;
using WireguardSplitTunnel.Core.Models;

namespace WireguardSplitTunnel.Core.Services;

public sealed record LightweightTrafficSampleResult(
    DateTimeOffset CapturedAt,
    NetworkTrafficSummary VpnTraffic,
    NetworkTrafficSummary DirectTraffic,
    double VpnDownloadMbps,
    double VpnUploadMbps,
    double DirectDownloadMbps,
    double DirectUploadMbps,
    IReadOnlyList<NetworkGraphSample> HistorySamples);

public sealed class LightweightTrafficSampler
{
    private readonly Func<IReadOnlyList<NetworkAdapterSample>> sampleProvider;
    private readonly NetworkTrafficCalculator vpnCalculator = new();
    private readonly NetworkTrafficCalculator directCalculator = new();

    public LightweightTrafficSampler(
        Func<IReadOnlyList<NetworkAdapterSample>>? sampleProvider = null,
        TimeSpan? historyWindow = null)
    {
        this.sampleProvider = sampleProvider ?? CaptureSystemAdapters;
        History = new NetworkGraphHistory(historyWindow ?? TimeSpan.FromSeconds(60));
    }

    public NetworkGraphHistory History { get; }

    public LightweightTrafficSampleResult Capture(
        string? managedInterfaceName,
        DateTimeOffset? capturedAt = null)
    {
        var timestamp = capturedAt ?? DateTimeOffset.UtcNow;
        var adapters = sampleProvider();

        var vpnAdapter = FindManagedAdapter(adapters, managedInterfaceName);
        var vpnTraffic = vpnAdapter is null
            ? new NetworkTrafficSummary(
                managedInterfaceName ?? string.Empty,
                "WireGuard",
                IsAvailable: false,
                BytesReceived: 0,
                BytesSent: 0,
                DownloadBytesPerSecond: 0,
                UploadBytesPerSecond: 0)
            : vpnCalculator.Calculate(vpnAdapter, timestamp);

        var directAdapter = BuildAggregateDirectAdapter(adapters, vpnAdapter?.Name);
        var directTraffic = directCalculator.Calculate(directAdapter, timestamp);

        var vpnDownMbps = BytesPerSecondToMbps(vpnTraffic.DownloadBytesPerSecond);
        var vpnUpMbps = BytesPerSecondToMbps(vpnTraffic.UploadBytesPerSecond);
        var directDownMbps = BytesPerSecondToMbps(directTraffic.DownloadBytesPerSecond);
        var directUpMbps = BytesPerSecondToMbps(directTraffic.UploadBytesPerSecond);

        History.Add(new NetworkGraphSample(timestamp, vpnDownMbps + vpnUpMbps, directDownMbps + directUpMbps));

        return new LightweightTrafficSampleResult(
            timestamp,
            vpnTraffic,
            directTraffic,
            vpnDownMbps,
            vpnUpMbps,
            directDownMbps,
            directUpMbps,
            History.Samples.ToArray());
    }

    private static NetworkAdapterSample? FindManagedAdapter(
        IReadOnlyList<NetworkAdapterSample> adapters,
        string? managedInterfaceName)
    {
        if (string.IsNullOrWhiteSpace(managedInterfaceName))
        {
            return null;
        }

        return adapters.FirstOrDefault(adapter =>
            adapter.IsAvailable
            && string.Equals(adapter.Name, managedInterfaceName.Trim(), StringComparison.OrdinalIgnoreCase));
    }

    private static NetworkAdapterSample BuildAggregateDirectAdapter(
        IReadOnlyList<NetworkAdapterSample> adapters,
        string? managedAdapterName)
    {
        long totalRx = 0;
        long totalTx = 0;
        var anyAvailable = false;

        foreach (var adapter in adapters)
        {
            if (!adapter.IsAvailable || IsExcludedFromDirectTraffic(adapter, managedAdapterName))
            {
                continue;
            }

            anyAvailable = true;
            totalRx += adapter.BytesReceived;
            totalTx += adapter.BytesSent;
        }

        return new NetworkAdapterSample(
            "Direct",
            "Physical / Direct",
            0,
            anyAvailable,
            totalRx,
            totalTx,
            []);
    }

    internal static bool IsExcludedFromDirectTraffic(
        NetworkAdapterSample adapter,
        string? managedAdapterName)
    {
        if (!string.IsNullOrWhiteSpace(managedAdapterName)
            && string.Equals(adapter.Name, managedAdapterName, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        if (adapter.Name.StartsWith("utun", StringComparison.OrdinalIgnoreCase)
            || adapter.Name.StartsWith("lo", StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        return adapter.Name.Contains("wireguard", StringComparison.OrdinalIgnoreCase)
            || adapter.Description.Contains("wireguard", StringComparison.OrdinalIgnoreCase)
            || adapter.Name.Contains("tailscale", StringComparison.OrdinalIgnoreCase)
            || adapter.Description.Contains("tailscale", StringComparison.OrdinalIgnoreCase);
    }

    private static double BytesPerSecondToMbps(double bytesPerSecond) =>
        Math.Max(0, bytesPerSecond) * 8d / 1_000_000d;

    private static IReadOnlyList<NetworkAdapterSample> CaptureSystemAdapters()
    {
        try
        {
            var results = new List<NetworkAdapterSample>();
            foreach (var nic in NetworkInterface.GetAllNetworkInterfaces())
            {
                if (nic.NetworkInterfaceType == NetworkInterfaceType.Loopback)
                {
                    continue;
                }

                long rx = 0;
                long tx = 0;
                try
                {
                    var stats = nic.GetIPStatistics();
                    rx = stats.BytesReceived;
                    tx = stats.BytesSent;
                }
                catch
                {
                    // Skip unreadable counters safely.
                }

                var ipv4 = new List<string>();
                try
                {
                    foreach (var unicast in nic.GetIPProperties().UnicastAddresses)
                    {
                        if (unicast.Address.AddressFamily == AddressFamily.InterNetwork)
                        {
                            ipv4.Add(unicast.Address.ToString());
                        }
                    }
                }
                catch
                {
                    // Ignore address enumeration failures for transient adapters.
                }

                results.Add(new NetworkAdapterSample(
                    nic.Name,
                    nic.Description,
                    0,
                    nic.OperationalStatus == OperationalStatus.Up,
                    rx,
                    tx,
                    ipv4));
            }

            return results;
        }
        catch
        {
            return [];
        }
    }
}
