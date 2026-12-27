using System.Security.Cryptography;
using System.Text;
using FluentAssertions;
using WireguardSplitTunnel.Core.Updates;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class MacSelfUpdatePlannerTests
{
    [Fact]
    public void ValidateInstallTarget_RejectsTranslocationAndVolumesAndAcceptsReleaseFolder()
    {
        MacSelfUpdatePlanner.ValidateInstallTarget(
            "/private/var/folders/xx/T/AppTranslocation/abc/d/WireguardSplitTunnel.app/Contents/MacOS/WireguardSplitTunnel",
            _ => true).IsValid.Should().BeFalse();

        MacSelfUpdatePlanner.ValidateInstallTarget(
            "/Volumes/USB/WireguardSplitTunnel.app/Contents/MacOS/WireguardSplitTunnel",
            _ => true).IsValid.Should().BeFalse();

        var ok = MacSelfUpdatePlanner.ValidateInstallTarget(
            "/Users/demo/Applications/wireguard-split-tunnel-mac-arm64/WireguardSplitTunnel.app/Contents/MacOS/WireguardSplitTunnel",
            _ => true);
        ok.IsValid.Should().BeTrue();
        ok.Target!.IsReleaseFolderLayout.Should().BeTrue();
        ok.Target.ReplaceTargetPath.Should().Be("/Users/demo/Applications/wireguard-split-tunnel-mac-arm64");
    }

    [Fact]
    public void VerifySha256Hex_ValidatesExactDigest()
    {
        var bytes = Encoding.UTF8.GetBytes("wireguard-switch-update-test");
        var expected = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        using var stream = new MemoryStream(bytes);

        MacSelfUpdatePlanner.VerifySha256Hex(stream, expected).Should().BeTrue();
        MacSelfUpdatePlanner.VerifySha256Hex(stream, new string('0', 64)).Should().BeFalse();
    }

    [Fact]
    public void BuildApplyUpdateScript_QuotesPathsAndContainsRollbackToOld()
    {
        var script = MacSelfUpdatePlanner.BuildApplyUpdateScript(
            oldPid: 12345,
            replaceTargetPath: "/Users/demo/Applications/My Folder/wireguard-split-tunnel-mac-arm64",
            stagedSourcePath: "/Users/demo/Applications/My Folder/.wgst-staged-1",
            appBundleToOpen: "/Users/demo/Applications/My Folder/wireguard-split-tunnel-mac-arm64/WireguardSplitTunnel.app",
            journalPath: "/Users/demo/Library/Application Support/WireguardSplitTunnel/mac-update-journal.json",
            targetVersion: new SemanticVersion(0, 5, 0));

        script.Should().Contain("\"/Users/demo/Applications/My Folder/wireguard-split-tunnel-mac-arm64\"");
        script.Should().Contain(".old");
        script.Should().Contain("/bin/mv");
        script.Should().Contain("xattr -dr com.apple.quarantine");
        script.Should().Contain("kill -0 \"$old_pid\"");
    }

    [Fact]
    public void ReconcileStartupUpdateJournal_RemovesJournalAndOldBackupOnVersionMatch()
    {
        var tempDir = Path.Combine(Path.GetTempPath(), $"wgst-journal-test-{Guid.NewGuid():N}");
        var backupDir = Path.Combine(tempDir, "pkg.old");
        Directory.CreateDirectory(backupDir);
        try
        {
            var journalPath = Path.Combine(tempDir, MacSelfUpdatePlanner.JournalFileName);
            File.WriteAllText(
                journalPath,
                $$"""{"TargetVersion":"0.5.0","BackupPath":"{{backupDir.Replace("\\", "\\\\")}}","ReplacedPath":"{{tempDir.Replace("\\", "\\\\")}}/pkg","AppliedAtUtc":"2026-12-27T08:00:00Z"}""");

            var message = MacSelfUpdatePlanner.ReconcileStartupUpdateJournal(tempDir, new SemanticVersion(0, 5, 0));
            message.Should().Be("Updated to v0.5.0.");
            File.Exists(journalPath).Should().BeFalse();
            Directory.Exists(backupDir).Should().BeFalse();
        }
        finally
        {
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }
}
