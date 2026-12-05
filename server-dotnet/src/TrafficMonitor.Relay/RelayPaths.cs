using System.Net;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.WebUtilities;

namespace TrafficMonitor.Relay;

/// <summary>
/// The only dashboard requests the site relays home. Anything else is refused here, and the
/// collector applies the same list again, so the relay can never be used to reach anything
/// else on the home network.
/// </summary>
public static partial class RelayPaths
{
    private static readonly HashSet<string> Windows = new(StringComparer.Ordinal) { "15m", "1h", "24h", "7d" };

    [GeneratedRegex(@"^(stats|traffic|health|ip/[0-9A-Fa-f.:]{2,45})$")]
    private static partial Regex ReadPath();

    /// <summary>
    /// Turns a browser request (the part after <c>api/</c> plus its query) into the path the
    /// dashboard at home serves, or null if it is not on the list. Only the <c>window</c> and
    /// <c>lan</c> query values are carried, and only when they are well formed.
    /// </summary>
    public static string? ForRead(string? rest, IQueryCollection query)
    {
        if (string.IsNullOrEmpty(rest) || !ReadPath().IsMatch(rest)) return null;
        if (rest.StartsWith("ip/", StringComparison.Ordinal) && !IPAddress.TryParse(rest[3..], out _)) return null;
        var parts = new List<string>(2);
        var window = query["window"].ToString();
        if (Windows.Contains(window)) parts.Add("window=" + window);
        var lan = query["lan"].ToString();
        if (lan.Length > 0 && IPAddress.TryParse(lan, out _)) parts.Add("lan=" + lan);
        return "/api/" + rest + (parts.Count > 0 ? "?" + string.Join('&', parts) : "");
    }

    /// <summary>True for a path the collector may push into the offline cache.</summary>
    public static bool IsCacheable(string? path)
    {
        if (string.IsNullOrEmpty(path) || !path.StartsWith("/api/", StringComparison.Ordinal)) return false;
        var q = path.IndexOf('?');
        var rest = q < 0 ? path[5..] : path[5..q];
        var query = q < 0 ? new QueryCollection() : new QueryCollection(QueryHelpers.ParseQuery(path[q..]));
        return ForRead(rest, query) == path;
    }

    /// <summary>A device name change, checked the same way the dashboard at home checks it.</summary>
    public static bool IsValidName(string? ip, string? name) =>
        ip is { Length: > 0 and <= 45 } && IPAddress.TryParse(ip, out _) && (name ?? "").Length <= 60;
}

/// <summary>The collector's shared secret. The site keeps only its SHA-256.</summary>
public static class AgentKey
{
    /// <summary>The header the collector sends the key in.</summary>
    public const string Header = "X-Threatmap-Key";

    /// <summary>Uppercase hex SHA-256 of a key, the form the site's configuration stores.</summary>
    public static string Hash(string key) => Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(key)));

    /// <summary>A new random key (256 bits, URL-safe base64) for the collector's SITE_AGENT_KEY.</summary>
    public static string NewKey() =>
        Convert.ToBase64String(RandomNumberGenerator.GetBytes(32)).TrimEnd('=').Replace('+', '-').Replace('/', '_');

    /// <summary>Constant-time comparison of the key's SHA-256 with the configured hex hash.</summary>
    public static bool Matches(string? key, string? expectedSha256Hex)
    {
        if (string.IsNullOrEmpty(key) || string.IsNullOrWhiteSpace(expectedSha256Hex)) return false;
        byte[] expected;
        try { expected = Convert.FromHexString(expectedSha256Hex.Trim()); }
        catch (FormatException) { return false; }
        if (expected.Length != 32) return false;
        return CryptographicOperations.FixedTimeEquals(SHA256.HashData(Encoding.UTF8.GetBytes(key)), expected);
    }
}
