using FluentAssertions;
using WireguardSplitTunnel.Core.Updates;

namespace WireguardSplitTunnel.Core.Tests;

public sealed class GitHubReleaseAssetParserTests
{
    private static readonly string ValidHex = new('a', 64);

    [Fact]
    public void ParseLatestMacRelease_ValidNewerAssetWithDigest_Succeeds()
    {
        var json = $$"""
            {
              "tag_name": "v0.5.0",
              "draft": false,
              "prerelease": false,
              "assets": [
                {
                  "name": "wireguard-split-tunnel-mac-arm64.zip",
                  "size": 43068451,
                  "digest": "sha256:{{ValidHex}}",
                  "browser_download_url": "https://github.com/radmanyeung/wireguard-switch/releases/download/v0.5.0/wireguard-split-tunnel-mac-arm64.zip"
                }
              ]
            }
            """;

        var result = GitHubReleaseAssetParser.ParseLatestMacRelease(json, new SemanticVersion(0, 4, 0));

        result.Succeeded.Should().BeTrue();
        result.IsUpdateAvailable.Should().BeTrue();
        result.Candidate.Should().NotBeNull();
        result.Candidate!.ExpectedSha256Hex.Should().Be(ValidHex);
        result.Candidate.TagName.Should().Be("v0.5.0");
    }

    [Fact]
    public void ParseLatestMacRelease_MissingDigestOrBadHost_FailsClosed()
    {
        var missingDigest = """
            {
              "tag_name": "v0.5.0",
              "draft": false,
              "prerelease": false,
              "assets": [
                {
                  "name": "wireguard-split-tunnel-mac-arm64.zip",
                  "size": 1024,
                  "browser_download_url": "https://github.com/radmanyeung/wireguard-switch/releases/download/v0.5.0/wireguard-split-tunnel-mac-arm64.zip"
                }
              ]
            }
            """;
        GitHubReleaseAssetParser.ParseLatestMacRelease(missingDigest, new SemanticVersion(0, 4, 0))
            .Succeeded.Should().BeFalse();

        var badHost = $$"""
            {
              "tag_name": "v0.5.0",
              "draft": false,
              "prerelease": false,
              "assets": [
                {
                  "name": "wireguard-split-tunnel-mac-arm64.zip",
                  "size": 1024,
                  "digest": "sha256:{{ValidHex}}",
                  "browser_download_url": "https://evil.example/wireguard-split-tunnel-mac-arm64.zip"
                }
              ]
            }
            """;
        GitHubReleaseAssetParser.ParseLatestMacRelease(badHost, new SemanticVersion(0, 4, 0))
            .Succeeded.Should().BeFalse();
    }

    [Fact]
    public void ParseLatestMacRelease_SameOrOlderVersion_ReportsNotAvailable()
    {
        const string json = """{ "tag_name": "v0.4.0", "draft": false, "prerelease": false, "assets": [] }""";
        var result = GitHubReleaseAssetParser.ParseLatestMacRelease(json, new SemanticVersion(0, 4, 0));

        result.Succeeded.Should().BeTrue();
        result.IsUpdateAvailable.Should().BeFalse();
    }
}
