using System.Text.Json;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.Http.Features;
using Microsoft.AspNetCore.Mvc;
using Microsoft.AspNetCore.Routing;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.DependencyInjection.Extensions;
using Microsoft.Extensions.Options;

namespace TrafficMonitor.Relay;

/// <summary>Adds the home dashboard to an ASP.NET Core site.</summary>
public static class TrafficMonitorEndpoints
{
    /// <summary>
    /// Registers the relay. Settings come from the <c>TrafficMonitor</c> configuration section,
    /// then <paramref name="configure"/>.
    /// </summary>
    public static IServiceCollection AddTrafficMonitorRelay(this IServiceCollection services, Action<TrafficMonitorOptions>? configure = null)
    {
        var options = services.AddOptions<TrafficMonitorOptions>().BindConfiguration(TrafficMonitorOptions.Section);
        if (configure is not null) options.Configure(configure);
        services.TryAddSingleton(TimeProvider.System);
        services.TryAddSingleton<RelayBroker>();
        services.TryAddSingleton<DashboardAssets>();
        services.AddAntiforgery();
        // The page sends its token in whatever header the site's antiforgery is set up to read.
        services.PostConfigure<AntiforgeryOptions>(o => o.HeaderName ??= "RequestVerificationToken");
        return services;
    }

    /// <summary>
    /// Maps the dashboard at <paramref name="prefix"/> (e.g. "/network", or "" for the site root)
    /// and the collector's endpoints at <c>{prefix}/agent</c>. Returns the viewer endpoints so
    /// you can protect them, e.g. <c>.RequireAuthorization("Admins")</c>. The collector's
    /// endpoints always allow anonymous calls; they check the agent key themselves.
    /// </summary>
    public static IEndpointConventionBuilder MapTrafficMonitor(this IEndpointRouteBuilder endpoints, string prefix = "/network")
    {
        prefix = "/" + prefix.Trim('/');
        if (prefix == "/") prefix = "";
        var root = endpoints.MapGroup(prefix);
        var viewer = root.MapGroup("");
        MapViewer(viewer, prefix);
        MapAgent(root.MapGroup("/agent").AllowAnonymous().DisableAntiforgery());
        return viewer;
    }

    // ------------------------------------------------------------------ viewers

    private static void MapViewer(RouteGroupBuilder viewer, string prefix)
    {
        viewer.MapGet("/", (HttpContext ctx, DashboardAssets assets, IOptionsMonitor<TrafficMonitorOptions> options) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            return Results.Content(assets.RenderIndex(BasePath(ctx, prefix), options.CurrentValue), "text/html; charset=utf-8");
        });

        viewer.MapGet("/config.js", (HttpContext ctx, IAntiforgery antiforgery, IOptions<AntiforgeryOptions> af) =>
        {
            ctx.Response.Headers.CacheControl = "no-store";
            var tokens = antiforgery.GetAndStoreTokens(ctx);
            return Results.Content(DashboardAssets.RenderConfig(BasePath(ctx, prefix), tokens.RequestToken, af.Value.HeaderName),
                "text/javascript; charset=utf-8");
        });

        viewer.MapGet("/static/{**path}", (string path, HttpContext ctx, DashboardAssets assets) =>
        {
            if (path.Contains("..", StringComparison.Ordinal) || path.Equals("index.html", StringComparison.OrdinalIgnoreCase))
                return Results.NotFound();
            var file = assets.Files.GetFileInfo(path);
            if (!file.Exists || file.IsDirectory) return Results.NotFound();
            ctx.Response.Headers.CacheControl = "private, max-age=3600";
            return Results.Stream(file.CreateReadStream(), DashboardAssets.ContentTypeFor(path), lastModified: file.LastModified);
        });

        viewer.MapGet("/api/{**rest}", async (string rest, HttpContext ctx, RelayBroker broker,
            IOptionsMonitor<TrafficMonitorOptions> options, CancellationToken ct) =>
        {
            var path = RelayPaths.ForRead(rest, ctx.Request.Query);
            if (path is null) return Results.NotFound();
            ctx.Response.Headers.CacheControl = "no-store";
            var reply = await broker.CallAsync("GET", path, null, options.CurrentValue.RelayTimeout, ct);
            if (reply is { Status: 200 })
            {
                broker.CachePut(path, reply.Body);
                return Results.Content(reply.Body, "application/json");
            }
            if (reply is not null) return Results.StatusCode(reply.Status);
            if (broker.CacheGet(path) is { } cached)
            {
                ctx.Response.Headers["X-Threatmap-Stale"] = cached.At.ToUnixTimeSeconds().ToString();
                return Results.Content(cached.Json, "application/json");
            }
            return Results.Json(new { offline = true }, statusCode: StatusCodes.Status503ServiceUnavailable);
        });

        viewer.MapPost("/api/name", async (HttpContext ctx, IAntiforgery antiforgery, RelayBroker broker,
            IOptionsMonitor<TrafficMonitorOptions> options, CancellationToken ct) =>
        {
            if (!await antiforgery.IsRequestValidAsync(ctx)) return Results.BadRequest();
            DeviceName? body;
            try { body = await ctx.Request.ReadFromJsonAsync<DeviceName>(ct); }
            catch (JsonException) { return Results.BadRequest(); }
            if (body is null || !RelayPaths.IsValidName(body.Ip, body.Name)) return Results.BadRequest();
            var json = JsonSerializer.Serialize(new { ip = body.Ip, name = (body.Name ?? "").Trim() });
            var reply = await broker.CallAsync("POST", "/api/name", json, options.CurrentValue.RelayTimeout, ct);
            if (reply is null) return Results.Json(new { offline = true }, statusCode: StatusCodes.Status503ServiceUnavailable);
            return Results.Content(reply.Body, "application/json", statusCode: reply.Status);
        }).WithMetadata(new RequestSizeLimitAttribute(4096));

        viewer.MapGet("/events", Events);
    }

    /// <summary>
    /// Live events as server-sent events, in the same {type, ...} shape as the collector's own
    /// WebSocket. An "agent" status event at least every 15 seconds says whether home is connected.
    /// </summary>
    private static async Task Events(HttpContext ctx, RelayBroker broker, IOptionsMonitor<TrafficMonitorOptions> options, CancellationToken ct)
    {
        ctx.Response.ContentType = "text/event-stream";
        ctx.Response.Headers.CacheControl = "no-cache";
        ctx.Response.Headers["X-Accel-Buffering"] = "no";
        ctx.Features.Get<IHttpResponseBodyFeature>()?.DisableBuffering();
        using var stop = CancellationTokenSource.CreateLinkedTokenSource(ct);
        stop.CancelAfter(options.CurrentValue.EventStreamLimit);
        var (reader, handle) = broker.Subscribe();
        using (handle)
        {
            try
            {
                await ctx.Response.StartAsync(stop.Token);
                await ctx.Response.WriteAsync(": connected\n\n", stop.Token);
                await WriteStatusAsync(ctx, broker, stop.Token);
                var lastStatus = DateTime.UtcNow;
                while (!stop.IsCancellationRequested)
                {
                    using var beat = CancellationTokenSource.CreateLinkedTokenSource(stop.Token);
                    beat.CancelAfter(TimeSpan.FromSeconds(15));
                    try
                    {
                        var item = await reader.ReadAsync(beat.Token);
                        await ctx.Response.WriteAsync("data: " + item + "\n\n", stop.Token);
                        await ctx.Response.Body.FlushAsync(stop.Token);
                    }
                    catch (OperationCanceledException) when (!stop.IsCancellationRequested) { }
                    if (DateTime.UtcNow - lastStatus >= TimeSpan.FromSeconds(15))
                    {
                        await WriteStatusAsync(ctx, broker, stop.Token);
                        lastStatus = DateTime.UtcNow;
                    }
                }
            }
            catch (OperationCanceledException) { }
            catch (System.Threading.Channels.ChannelClosedException) { }
        }
    }

    private static async Task WriteStatusAsync(HttpContext ctx, RelayBroker broker, CancellationToken ct)
    {
        var status = JsonSerializer.Serialize(new
        {
            type = "agent",
            online = broker.AgentOnline,
            last = broker.LastAgentSeen?.ToUnixTimeSeconds(),
        });
        await ctx.Response.WriteAsync("data: " + status + "\n\n", ct);
        await ctx.Response.Body.FlushAsync(ct);
    }

    // ------------------------------------------------------------------ the collector

    private static void MapAgent(RouteGroupBuilder agent)
    {
        agent.MapGet("/next", async (HttpContext ctx, RelayBroker broker, IOptionsMonitor<TrafficMonitorOptions> options, CancellationToken ct) =>
        {
            if (!Authorized(ctx, options)) return Results.NotFound();
            var request = await broker.NextAsync(options.CurrentValue.LongPoll, ct);
            return request is null ? Results.NoContent() : Results.Json(request);
        });

        agent.MapPost("/reply/{id}", (string id, AgentReplyBody body, HttpContext ctx, RelayBroker broker, IOptionsMonitor<TrafficMonitorOptions> options) =>
        {
            if (!Authorized(ctx, options)) return Results.NotFound();
            broker.Touch();
            return broker.Complete(id, new AgentReply(body.Status, body.Body ?? ""))
                ? Results.Ok()
                : Results.StatusCode(StatusCodes.Status410Gone);
        }).WithMetadata(new RequestSizeLimitAttribute(4 * 1024 * 1024));

        agent.MapPost("/events", (JsonElement batch, HttpContext ctx, RelayBroker broker, IOptionsMonitor<TrafficMonitorOptions> options) =>
        {
            if (!Authorized(ctx, options)) return Results.NotFound();
            broker.Touch();
            if (batch.ValueKind != JsonValueKind.Array) return Results.BadRequest();
            var count = 0;
            foreach (var item in batch.EnumerateArray())
            {
                if (item.ValueKind != JsonValueKind.Object) continue;
                broker.Publish(item.GetRawText());
                count++;
            }
            return Results.Ok(new { accepted = count, viewers = broker.SubscriberCount });
        }).WithMetadata(new RequestSizeLimitAttribute(2 * 1024 * 1024));

        agent.MapPost("/cache", (CacheBody body, HttpContext ctx, RelayBroker broker, IOptionsMonitor<TrafficMonitorOptions> options) =>
        {
            if (!Authorized(ctx, options)) return Results.NotFound();
            broker.Touch();
            if (!RelayPaths.IsCacheable(body.Path) || string.IsNullOrEmpty(body.Json)) return Results.BadRequest();
            broker.CachePut(body.Path!, body.Json);
            return Results.Ok(new { viewers = broker.SubscriberCount });
        }).WithMetadata(new RequestSizeLimitAttribute(4 * 1024 * 1024));
    }

    private static bool Authorized(HttpContext ctx, IOptionsMonitor<TrafficMonitorOptions> options) =>
        AgentKey.Matches(ctx.Request.Headers[AgentKey.Header].ToString(), options.CurrentValue.AgentKeySha256);

    private static string BasePath(HttpContext ctx, string prefix) => ctx.Request.PathBase.Value + prefix;

    internal sealed record DeviceName(string? Ip, string? Name);
    internal sealed record AgentReplyBody(int Status, string? Body);
    internal sealed record CacheBody(string? Path, string? Json);
}
