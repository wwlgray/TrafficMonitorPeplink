using System.Net;
using System.Reflection;
using System.Text.Json;
using Microsoft.AspNetCore.StaticFiles;
using Microsoft.Extensions.FileProviders;

namespace TrafficMonitor.Relay;

/// <summary>
/// The dashboard's web files (shared with the Python collector's app/static), embedded in this
/// assembly. The page is the collector's own index.html, pointed at this site's paths.
/// </summary>
internal sealed class DashboardAssets
{
    private static readonly FileExtensionContentTypeProvider ContentTypes = new();
    private readonly string _indexTemplate;

    public DashboardAssets()
    {
        Files = new ManifestEmbeddedFileProvider(typeof(DashboardAssets).Assembly, "dashboard");
        using var stream = Files.GetFileInfo("index.html").CreateReadStream();
        using var reader = new StreamReader(stream);
        _indexTemplate = reader.ReadToEnd();
    }

    public IFileProvider Files { get; }

    public static string ContentTypeFor(string path) =>
        ContentTypes.TryGetContentType(path, out var type) ? type : "application/octet-stream";

    /// <summary>The page for a dashboard mounted at <paramref name="basePath"/> (e.g. "/network" or "").</summary>
    public string RenderIndex(string basePath, TrafficMonitorOptions options)
    {
        var html = _indexTemplate
            .Replace("href=\"/static/", $"href=\"{basePath}/static/", StringComparison.Ordinal)
            .Replace("src=\"/static/", $"src=\"{basePath}/static/", StringComparison.Ordinal);
        html = ReplaceTitle(html, options.Title);

        // Settings come from a same-origin script rather than an inline one, so sites with a
        // strict Content-Security-Policy work without 'unsafe-inline'.
        var firstScript = html.IndexOf("<script src=", StringComparison.Ordinal);
        if (firstScript >= 0)
            html = html.Insert(firstScript, $"<script src=\"{basePath}/config.js\"></script>\n");

        var main = html.IndexOf("<main>", StringComparison.Ordinal);
        if (main >= 0)
            html = html.Insert(main + "<main>".Length, "\n  <div id=\"offline-banner\" class=\"offline-banner\" hidden></div>");

        if (!string.IsNullOrWhiteSpace(options.BackLinkUrl))
        {
            var link = $"\n  <a class=\"back-link\" href=\"{WebUtility.HtmlEncode(options.BackLinkUrl)}\">{WebUtility.HtmlEncode(options.BackLinkText)}</a>";
            var aside = html.IndexOf("</aside>", StringComparison.Ordinal);
            if (aside >= 0) html = html.Insert(aside, link + "\n");
        }
        return html;
    }

    /// <summary>The script that tells app.js and map.js where everything lives.</summary>
    public static string RenderConfig(string basePath, string? csrfToken, string? csrfHeader) =>
        "window.TM = " + JsonSerializer.Serialize(new
        {
            @base = basePath,
            @static = basePath + "/static",
            sse = true,
            csrf = csrfToken,
            csrfHeader,
        }) + ";\n";

    private static string ReplaceTitle(string html, string title)
    {
        var start = html.IndexOf("<title>", StringComparison.Ordinal);
        var end = html.IndexOf("</title>", StringComparison.Ordinal);
        if (start < 0 || end < start) return html;
        return html[..(start + 7)] + WebUtility.HtmlEncode(title) + html[end..];
    }
}
