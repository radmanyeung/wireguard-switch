using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using WireguardSplitTunnel.Core.Platform;

namespace WireguardSplitTunnel.Core.Updates;

public sealed record MacInstallTarget(
    string AppBundlePath,
    string ReplaceTargetPath,
    bool IsReleaseFolderLayout);

public sealed record MacInstallTargetValidation(
    bool IsValid,
    MacInstallTarget? Target,
    string ErrorMessage);

public sealed record MacUpdateJournal(
    string TargetVersion,
    string BackupPath,
    string ReplacedPath,
    DateTimeOffset AppliedAtUtc);

/// <summary>
/// Pure validation and swap-script planning for macOS in-app self-updates.
/// Fails closed back to manual install-mac.sh whenever any safety check fails.
/// </summary>
public static class MacSelfUpdatePlanner
{
    public const string ExpectedBundleIdentifier = "com.wireguardsplittunnel.app";
    public const string ReleaseFolderName = "wireguard-split-tunnel-mac-arm64";
    public const string AppBundleName = "WireguardSplitTunnel.app";
    public const string JournalFileName = "mac-update-journal.json";

    public static MacInstallTargetValidation ValidateInstallTarget(
        string? processPath,
        Func<string, bool>? canWriteDirectory = null)
    {
        if (string.IsNullOrWhiteSpace(processPath))
        {
            return new MacInstallTargetValidation(false, null, "Process path is unavailable.");
        }

        var normalized = processPath.Replace('\\', '/');
        if (normalized.Contains("/AppTranslocation/", StringComparison.OrdinalIgnoreCase))
        {
            return new MacInstallTargetValidation(false, null, "App is running from macOS App Translocation; move it to ~/Applications first.");
        }

        if (normalized.StartsWith("/Volumes/", StringComparison.OrdinalIgnoreCase))
        {
            return new MacInstallTargetValidation(false, null, "App is running from a mounted volume; install it locally first.");
        }

        if (normalized.StartsWith("/System/", StringComparison.OrdinalIgnoreCase))
        {
            return new MacInstallTargetValidation(false, null, "App is inside a read-only system directory.");
        }

        var appBundlePath = FindEnclosingAppBundle(processPath);
        if (appBundlePath is null)
        {
            return new MacInstallTargetValidation(false, null, "App is not running from a WireguardSplitTunnel.app bundle.");
        }

        var parentDir = Path.GetDirectoryName(appBundlePath);
        if (string.IsNullOrWhiteSpace(parentDir))
        {
            return new MacInstallTargetValidation(false, null, "Unable to locate the app bundle parent folder.");
        }

        var isReleaseFolder = string.Equals(
            Path.GetFileName(parentDir),
            ReleaseFolderName,
            StringComparison.Ordinal);
        var replaceTargetPath = isReleaseFolder ? parentDir : appBundlePath;
        var writableParent = Path.GetDirectoryName(replaceTargetPath);
        if (string.IsNullOrWhiteSpace(writableParent))
        {
            return new MacInstallTargetValidation(false, null, "Unable to determine writable install parent directory.");
        }

        var writableCheck = canWriteDirectory ?? CanWriteToDirectory;
        if (!writableCheck(writableParent))
        {
            return new MacInstallTargetValidation(false, null, "Install folder is not writable by the current user.");
        }

        return new MacInstallTargetValidation(
            true,
            new MacInstallTarget(appBundlePath, replaceTargetPath, isReleaseFolder),
            string.Empty);
    }

    public static bool VerifySha256Hex(Stream stream, string expectedSha256Hex)
    {
        ArgumentNullException.ThrowIfNull(stream);
        if (string.IsNullOrWhiteSpace(expectedSha256Hex) || expectedSha256Hex.Length != 64)
        {
            return false;
        }

        byte[] expectedBytes;
        try
        {
            expectedBytes = Convert.FromHexString(expectedSha256Hex.Trim());
        }
        catch (FormatException)
        {
            return false;
        }

        if (stream.CanSeek)
        {
            stream.Position = 0;
        }

        var actualBytes = SHA256.HashData(stream);
        return CryptographicOperations.FixedTimeEquals(actualBytes, expectedBytes);
    }

    public static bool ValidateExtractedBundleStructure(
        string extractRoot,
        SemanticVersion expectedVersion,
        string? bundleIdentifier,
        string? bundleShortVersion,
        out string extractedReleaseFolder,
        out string extractedAppBundle,
        out string errorMessage)
    {
        extractedReleaseFolder = string.Empty;
        extractedAppBundle = string.Empty;
        errorMessage = string.Empty;

        if (string.IsNullOrWhiteSpace(extractRoot) || !Directory.Exists(extractRoot))
        {
            errorMessage = "Extracted update directory does not exist.";
            return false;
        }

        var fullRoot = Path.GetFullPath(extractRoot);
        var entries = Directory.GetFileSystemEntries(fullRoot)
            .Where(path => !string.Equals(Path.GetFileName(path), "__MACOSX", StringComparison.Ordinal))
            .ToArray();
        if (entries.Length != 1)
        {
            errorMessage = "Update archive must contain exactly one top-level release directory.";
            return false;
        }

        var releaseDir = Path.GetFullPath(entries[0]);
        if (!string.Equals(Path.GetFileName(releaseDir), ReleaseFolderName, StringComparison.Ordinal)
            || !Directory.Exists(releaseDir))
        {
            errorMessage = $"Update archive must contain '{ReleaseFolderName}'.";
            return false;
        }

        var appBundle = Path.Combine(releaseDir, AppBundleName);
        if (!Directory.Exists(appBundle))
        {
            errorMessage = $"Update archive is missing '{AppBundleName}'.";
            return false;
        }

        var executablePath = Path.Combine(appBundle, "Contents", "MacOS", "WireguardSplitTunnel");
        if (!File.Exists(executablePath) || new FileInfo(executablePath).Length <= 0)
        {
            errorMessage = "Extracted app bundle is missing a non-empty executable.";
            return false;
        }

        if (HasEscapingSymlink(fullRoot, releaseDir))
        {
            errorMessage = "Extracted update archive contains a symlink escaping its root.";
            return false;
        }

        if (!string.Equals(bundleIdentifier?.Trim(), ExpectedBundleIdentifier, StringComparison.Ordinal))
        {
            errorMessage = $"Unexpected bundle identifier: '{bundleIdentifier}'.";
            return false;
        }

        if (!SemanticVersion.TryParseNormalized(bundleShortVersion?.Trim(), out var actualVersion)
            || actualVersion != expectedVersion)
        {
            errorMessage = $"Bundle version mismatch: expected {expectedVersion}, found '{bundleShortVersion}'.";
            return false;
        }

        extractedReleaseFolder = releaseDir;
        extractedAppBundle = appBundle;
        return true;
    }

    public static string BuildApplyUpdateScript(
        int oldPid,
        string replaceTargetPath,
        string stagedSourcePath,
        string appBundleToOpen,
        string journalPath,
        SemanticVersion targetVersion)
    {
        if (oldPid <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(oldPid));
        }

        var backupPath = replaceTargetPath.TrimEnd('/', '\\') + ".old";
        var qTarget = ShellQuoting.Quote(replaceTargetPath);
        var qBackup = ShellQuoting.Quote(backupPath);
        var qStaged = ShellQuoting.Quote(stagedSourcePath);
        var qOpenApp = ShellQuoting.Quote(appBundleToOpen);
        var qJournal = ShellQuoting.Quote(journalPath);
        var qJournalDir = ShellQuoting.Quote(Path.GetDirectoryName(journalPath) ?? "/tmp");
        var journalJson = JsonSerializer.Serialize(new MacUpdateJournal(
            TargetVersion: targetVersion.ToString(),
            BackupPath: backupPath,
            ReplacedPath: replaceTargetPath,
            AppliedAtUtc: DateTimeOffset.UtcNow));
        var qJournalJson = ShellQuoting.Quote(journalJson);

        var sb = new StringBuilder();
        sb.AppendLine("#!/bin/zsh");
        sb.AppendLine("set -u");
        sb.AppendLine($"old_pid={oldPid}");
        sb.AppendLine("waited=0");
        sb.AppendLine("while kill -0 \"$old_pid\" >/dev/null 2>&1; do");
        sb.AppendLine("  if [ \"$waited\" -ge 60 ]; then");
        sb.AppendLine("    exit 1");
        sb.AppendLine("  fi");
        sb.AppendLine("  /bin/sleep 1");
        sb.AppendLine("  waited=$((waited + 1))");
        sb.AppendLine("done");
        sb.AppendLine($"rm -rf {qBackup}");
        sb.AppendLine($"if [ -e {qTarget} ]; then");
        sb.AppendLine($"  /bin/mv {qTarget} {qBackup} || exit 1");
        sb.AppendLine("fi");
        sb.AppendLine($"if ! /bin/mv {qStaged} {qTarget}; then");
        sb.AppendLine($"  if [ -e {qBackup} ]; then /bin/mv {qBackup} {qTarget}; fi");
        sb.AppendLine($"  /usr/bin/open {qOpenApp} >/dev/null 2>&1 || true");
        sb.AppendLine("  exit 1");
        sb.AppendLine("fi");
        sb.AppendLine($"/usr/bin/xattr -dr com.apple.quarantine {qTarget} >/dev/null 2>&1 || true");
        sb.AppendLine($"/bin/mkdir -p {qJournalDir}");
        sb.AppendLine($"/usr/bin/printf '%s\\n' {qJournalJson} > {qJournal}");
        sb.AppendLine($"if ! /usr/bin/open {qOpenApp}; then");
        sb.AppendLine($"  rm -rf {qTarget}");
        sb.AppendLine($"  if [ -e {qBackup} ]; then /bin/mv {qBackup} {qTarget}; fi");
        sb.AppendLine($"  /usr/bin/open {qOpenApp} >/dev/null 2>&1 || true");
        sb.AppendLine("  exit 1");
        sb.AppendLine("fi");
        return sb.ToString();
    }

    public static string? ReconcileStartupUpdateJournal(
        string dataDirectory,
        SemanticVersion currentVersion)
    {
        var journalPath = Path.Combine(dataDirectory, JournalFileName);
        if (!File.Exists(journalPath))
        {
            return null;
        }

        try
        {
            var json = File.ReadAllText(journalPath);
            var journal = JsonSerializer.Deserialize<MacUpdateJournal>(json);
            if (journal is null)
            {
                TryDeleteFile(journalPath);
                return null;
            }

            if (SemanticVersion.TryParseNormalized(journal.TargetVersion, out var expected)
                && currentVersion == expected)
            {
                if (!string.IsNullOrWhiteSpace(journal.BackupPath)
                    && journal.BackupPath.EndsWith(".old", StringComparison.Ordinal)
                    && Directory.Exists(journal.BackupPath))
                {
                    try
                    {
                        Directory.Delete(journal.BackupPath, recursive: true);
                    }
                    catch
                    {
                        // Best-effort cleanup of .old backup directory.
                    }
                }

                TryDeleteFile(journalPath);
                return $"Updated to v{expected}.";
            }

            TryDeleteFile(journalPath);
            return null;
        }
        catch
        {
            TryDeleteFile(journalPath);
            return null;
        }
    }

    private static string? FindEnclosingAppBundle(string processPath)
    {
        var current = new DirectoryInfo(Path.GetDirectoryName(Path.GetFullPath(processPath)) ?? string.Empty);
        while (current is not null)
        {
            if (string.Equals(current.Name, AppBundleName, StringComparison.Ordinal))
            {
                return current.FullName;
            }

            current = current.Parent;
        }

        return null;
    }

    private static bool CanWriteToDirectory(string directory)
    {
        try
        {
            if (!Directory.Exists(directory))
            {
                return false;
            }

            var probe = Path.Combine(directory, $".wgst-write-test-{Guid.NewGuid():N}");
            File.WriteAllText(probe, string.Empty);
            File.Delete(probe);
            return true;
        }
        catch
        {
            return false;
        }
    }

    private static bool HasEscapingSymlink(string rootDir, string directoryToScan)
    {
        var rootPrefix = Path.TrimEndingDirectorySeparator(Path.GetFullPath(rootDir)) + Path.DirectorySeparatorChar;
        foreach (var entry in Directory.EnumerateFileSystemEntries(directoryToScan, "*", SearchOption.AllDirectories))
        {
            var info = new FileInfo(entry);
            var target = info.LinkTarget;
            if (string.IsNullOrWhiteSpace(target))
            {
                continue;
            }

            var resolved = Path.IsPathRooted(target)
                ? Path.GetFullPath(target)
                : Path.GetFullPath(Path.Combine(Path.GetDirectoryName(entry) ?? rootDir, target));
            if (!resolved.StartsWith(rootPrefix, StringComparison.Ordinal))
            {
                return true;
            }
        }

        return false;
    }

    private static void TryDeleteFile(string path)
    {
        try
        {
            File.Delete(path);
        }
        catch
        {
            // Ignore cleanup failure.
        }
    }
}
