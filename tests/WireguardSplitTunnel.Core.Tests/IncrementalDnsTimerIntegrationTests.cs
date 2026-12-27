using FluentAssertions;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class IncrementalDnsTimerIntegrationTests
{
    [Fact]
    public void WindowsMainWindow_WiresIncrementalDnsLearningTimerLifecycle()
    {
        var source = ReadRepositoryFile(
            "src/WireguardSplitTunnel.App/MainWindow.xaml.cs");

        source.Should().Contain(
            "private readonly DispatcherTimer dnsCacheLearningTimer = new() { Interval = TimeSpan.FromSeconds(10) };");
        source.Should().Contain(
            "incrementalDnsRouteReconciler = new IncrementalDnsRouteReconciler(dnsCacheReader);");
        source.Should().Contain(
            "dnsCacheLearningTimer.Tick += OnDnsCacheLearningTimerTick;");
        source.Should().Contain("dnsCacheLearningTimer.Start();");
        source.Should().Contain(
            "if (!await renewSemaphore.WaitAsync(0))");
        source.Should().Contain(
            "await incrementalDnsRouteReconciler.ReconcileAsync(");
        source.Should().Contain(
            "await ApplyRoutesViaCurrentWireGuardAsync(toAdd, [], token);");
        source.Should().Contain(
            "await HealMissingDomainRoutesAsync(toAdd.ToList(), token);");
        source.Should().Contain(
            "if (!result.StateChanged && !incrementalDomainStateSavePending)");

        var closingMethod = ExtractBetween(
            source,
            "private async void OnWindowClosing",
            "private async void OnLoaded");
        closingMethod.Should().Contain("dnsCacheLearningTimer.Stop();");
        closingMethod.Should().Contain("dnsCacheLearningCts.Cancel();");
        closingMethod.Should().Contain(
            "applicationCloseAttemptLifecycle.RunAsync(");
        closingMethod.Should().Contain(
            "applicationCloseOrchestrator = CreateApplicationCloseOrchestrator()");
        closingMethod.Should().Contain("Task.WhenAny(");
        closingMethod.Should().NotContain(
            "DomainRouteOperationSerializer.RunAsync");

        var lockedRenewMethod = ExtractBetween(
            source,
            "private async Task<bool> RenewDomainRoutesLockedAsync",
            "private async Task WaitForDomainRenewIdleAsync");
        lockedRenewMethod.Should().Contain("if (isWindowClosing");
    }

    [Fact]
    public void WindowsMainWindow_SerializesDomainStateInvalidatingMutationsWithRouteRenew()
    {
        var source = ReadRepositoryFile(
            "src/WireguardSplitTunnel.App/MainWindow.xaml.cs");

        var mutationMethods = new[]
        {
            ExtractBetween(
                source,
                "public async Task<PlatformOperationOutcome> ApplyPendingSplitRoutesAsync",
                "public Task<PlatformOperationOutcome> ForceRepairNetworkAsync"),
            ExtractBetween(
                source,
                "private async Task RollbackToAppliedStateAsync",
                "private void TryEnableSelectedTunnel")
        };

        mutationMethods.Should().AllSatisfy(method =>
        {
            method.Should().Contain(
                "await DomainRouteOperationSerializer.RunAsync(renewSemaphore, () =>");
            method.Should().Contain("if (isWindowClosing)");
        });

        var softwareApplyMethod = ExtractBetween(
            source,
            "private async Task ApplySoftwarePoliciesAsync",
            "private RoutingCompatibility EvaluateRoutingCompatibility");
        softwareApplyMethod.Should().Contain("softwareApplyCoordinator.RunAsync(");
        softwareApplyMethod.Should().Contain("CanApplySoftwarePolicies,");
        source.Should().Contain(
            "private readonly SoftwareApplyCoordinator softwareApplyCoordinator;");
        source.Should().Contain(
            "softwareApplyCoordinator = new SoftwareApplyCoordinator(softwareApplySemaphore);");
    }

    private static string ExtractBetween(string source, string startMarker, string endMarker)
    {
        var start = source.IndexOf(startMarker, StringComparison.Ordinal);
        var end = source.IndexOf(endMarker, start, StringComparison.Ordinal);
        start.Should().BeGreaterThanOrEqualTo(0);
        end.Should().BeGreaterThan(start);
        return source[start..end];
    }

    private static string ReadRepositoryFile(string relativePath)
    {
        var root = FindRepositoryRoot();
        return File.ReadAllText(Path.Combine(
            root,
            relativePath.Replace('/', Path.DirectorySeparatorChar)));
    }

    private static string FindRepositoryRoot()
    {
        var directory = AppContext.BaseDirectory;
        while (!string.IsNullOrWhiteSpace(directory))
        {
            if (File.Exists(Path.Combine(directory, "README.md"))
                && Directory.Exists(Path.Combine(directory, "src"))
                && Directory.Exists(Path.Combine(directory, "tests")))
            {
                return directory;
            }

            directory = Directory.GetParent(directory)?.FullName;
        }

        throw new InvalidOperationException("Repository root was not found.");
    }
}
