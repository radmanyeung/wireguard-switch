using System.Text.Json;

namespace WireguardSplitTunnel.Core.Updates;

public sealed record MacReleaseCandidate(
    SemanticVersion Version,
    string TagName,
    Uri DownloadUri,
    long AssetSizeBytes,
    string ExpectedSha256Hex);

public sealed record GitHubReleaseParseResult(
    bool Succeeded,
    bool IsUpdateAvailable,
    MacReleaseCandidate? Candidate,
    SemanticVersion? LatestVersion,
    string ErrorMessage);

public static class GitHubReleaseAssetParser
{
    public const string MacAssetName = "wireguard-split-tunnel-mac-arm64.zip";

    public static GitHubReleaseParseResult ParseLatestMacRelease(
        string releaseJson,
        SemanticVersion currentVersion)
    {
        if (string.IsNullOrWhiteSpace(releaseJson))
        {
            return new GitHubReleaseParseResult(false, false, null, null, "Empty release metadata.");
        }

        try
        {
            using var document = JsonDocument.Parse(releaseJson);
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                return new GitHubReleaseParseResult(false, false, null, null, "Release metadata must be a JSON object.");
            }

            if (root.TryGetProperty("draft", out var draft) && draft.ValueKind == JsonValueKind.True)
            {
                return new GitHubReleaseParseResult(false, false, null, null, "Latest release is a draft.");
            }

            if (root.TryGetProperty("prerelease", out var prerelease) && prerelease.ValueKind == JsonValueKind.True)
            {
                return new GitHubReleaseParseResult(false, false, null, null, "Latest release is a prerelease.");
            }

            if (!root.TryGetProperty("tag_name", out var tagEl) || tagEl.ValueKind != JsonValueKind.String)
            {
                return new GitHubReleaseParseResult(false, false, null, null, "Latest release tag is missing.");
            }

            var tagName = tagEl.GetString()?.Trim() ?? string.Empty;
            if (!SemanticVersion.TryParseTag(tagName, out var latestVersion))
            {
                return new GitHubReleaseParseResult(false, false, null, null, $"Invalid release tag format: '{tagName}'.");
            }

            if (latestVersion.CompareTo(currentVersion) <= 0)
            {
                return new GitHubReleaseParseResult(true, false, null, latestVersion, string.Empty);
            }

            if (!root.TryGetProperty("assets", out var assetsEl) || assetsEl.ValueKind != JsonValueKind.Array)
            {
                return new GitHubReleaseParseResult(false, false, null, latestVersion, "Release metadata is missing assets.");
            }

            JsonElement? matchedAsset = null;
            foreach (var asset in assetsEl.EnumerateArray())
            {
                if (asset.ValueKind == JsonValueKind.Object
                    && asset.TryGetProperty("name", out var nameEl)
                    && string.Equals(nameEl.GetString(), MacAssetName, StringComparison.Ordinal))
                {
                    matchedAsset = asset;
                    break;
                }
            }

            if (matchedAsset is null)
            {
                return new GitHubReleaseParseResult(false, false, null, latestVersion, $"Asset '{MacAssetName}' not found.");
            }

            var assetObj = matchedAsset.Value;
            if (!assetObj.TryGetProperty("browser_download_url", out var urlEl)
                || urlEl.ValueKind != JsonValueKind.String
                || !Uri.TryCreate(urlEl.GetString(), UriKind.Absolute, out var downloadUri)
                || !IsAllowedReleaseUri(downloadUri))
            {
                return new GitHubReleaseParseResult(false, false, null, latestVersion, "Release asset download URL is disallowed.");
            }

            if (!assetObj.TryGetProperty("size", out var sizeEl)
                || !sizeEl.TryGetInt64(out var sizeBytes)
                || sizeBytes <= 0
                || sizeBytes > UpdateNetworkLimits.ArchiveBytes)
            {
                return new GitHubReleaseParseResult(false, false, null, latestVersion, "Release asset size is invalid or exceeds limit.");
            }

            if (!assetObj.TryGetProperty("digest", out var digestEl)
                || digestEl.ValueKind != JsonValueKind.String
                || !TryParseSha256Digest(digestEl.GetString(), out var sha256Hex))
            {
                return new GitHubReleaseParseResult(false, false, null, latestVersion, "Release asset SHA-256 digest is missing or invalid.");
            }

            var candidate = new MacReleaseCandidate(latestVersion, tagName, downloadUri, sizeBytes, sha256Hex);
            return new GitHubReleaseParseResult(true, true, candidate, latestVersion, string.Empty);
        }
        catch (JsonException ex)
        {
            return new GitHubReleaseParseResult(false, false, null, null, $"Malformed release JSON: {ex.Message}");
        }
    }

    public static bool IsAllowedReleaseUri(Uri? uri)
    {
        if (uri is null || !string.Equals(uri.Scheme, Uri.UriSchemeHttps, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        return UpdateReleaseContract.RedirectHosts.Any(host =>
            string.Equals(uri.Host, host, StringComparison.OrdinalIgnoreCase));
    }

    public static bool TryParseSha256Digest(string? rawDigest, out string hex)
    {
        hex = string.Empty;
        if (string.IsNullOrWhiteSpace(rawDigest))
        {
            return false;
        }

        const string prefix = "sha256:";
        var trimmed = rawDigest.Trim();
        if (!trimmed.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        var candidate = trimmed[prefix.Length..];
        if (candidate.Length != 64)
        {
            return false;
        }

        foreach (var ch in candidate)
        {
            var isHex = ch is >= '0' and <= '9' or >= 'a' and <= 'f' or >= 'A' and <= 'F';
            if (!isHex)
            {
                return false;
            }
        }

        hex = candidate.ToLowerInvariant();
        return true;
    }
}
