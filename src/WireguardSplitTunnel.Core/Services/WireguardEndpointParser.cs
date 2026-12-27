using System.Net;

namespace WireguardSplitTunnel.Core.Services;

/// <summary>
/// Extracts only the [Peer] Endpoint host from WireGuard config text.
/// Never logs or exposes parsed hosts or private keys in error output.
/// </summary>
public static class WireguardEndpointParser
{
    public static bool TryExtractEndpointHost(string? configText, out string host)
    {
        host = string.Empty;
        if (string.IsNullOrWhiteSpace(configText))
        {
            return false;
        }

        var inPeerSection = false;
        foreach (var rawLine in configText.Replace("\r\n", "\n").Split('\n'))
        {
            var line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith('#') || line.StartsWith(';'))
            {
                continue;
            }

            if (line.StartsWith('[') && line.EndsWith(']'))
            {
                inPeerSection = string.Equals(line, "[Peer]", StringComparison.OrdinalIgnoreCase);
                continue;
            }

            if (!inPeerSection)
            {
                continue;
            }

            var eq = line.IndexOf('=');
            if (eq <= 0)
            {
                continue;
            }

            var key = line[..eq].Trim();
            if (!string.Equals(key, "Endpoint", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            var value = line[(eq + 1)..].Trim();
            var comment = value.IndexOf('#');
            if (comment >= 0)
            {
                value = value[..comment].Trim();
            }

            return TryParseEndpointHostToken(value, out host);
        }

        return false;
    }

    private static bool TryParseEndpointHostToken(string value, out string host)
    {
        host = string.Empty;
        if (string.IsNullOrWhiteSpace(value))
        {
            return false;
        }

        string candidate;
        if (value.StartsWith('['))
        {
            var closeBracket = value.IndexOf(']');
            if (closeBracket <= 1)
            {
                return false;
            }

            candidate = value[1..closeBracket];
            var afterBracket = value[(closeBracket + 1)..];
            if (afterBracket.Length > 0 && !IsValidPortSuffix(afterBracket))
            {
                return false;
            }
        }
        else
        {
            var lastColon = value.LastIndexOf(':');
            if (lastColon <= 0 || lastColon + 1 >= value.Length)
            {
                return false;
            }

            candidate = value[..lastColon].Trim();
            if (!IsValidPortSuffix(value[lastColon..]))
            {
                return false;
            }
        }

        if (candidate.Any(char.IsWhiteSpace) || candidate.IndexOfAny(['"', '\'', ';', '|', '&', '`', '$']) >= 0)
        {
            return false;
        }

        if (IPAddress.TryParse(candidate, out var ip))
        {
            host = ip.ToString();
            return true;
        }

        if (DomainValidator.IsValidDomain(candidate) && !candidate.StartsWith("*.", StringComparison.Ordinal))
        {
            host = candidate.ToLowerInvariant();
            return true;
        }

        return false;
    }

    private static bool IsValidPortSuffix(string suffix)
    {
        if (!suffix.StartsWith(':') || suffix.Length < 2)
        {
            return false;
        }

        return int.TryParse(suffix[1..], out var port) && port is >= 1 and <= 65535;
    }
}
