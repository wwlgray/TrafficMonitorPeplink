using System.Net;
using System.Net.Http.Json;
using System.Security.Claims;
using System.Text;
using System.Text.Encodings.Web;
using System.Text.Json;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Builder;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Http;
using Microsoft.AspNetCore.TestHost;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Logging;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;
using Microsoft.Extensions.Time.Testing;

namespace TrafficMonitor.Relay.Tests;

public class PathTests
{
    private static QueryCollection Query(params (string Key, string Value)[] items) =>
        new(items.ToDictionary(i => i.Key, i => new StringValues(i.Value)));

    [Theory]
    [InlineData("stats", "/api/stats?window=1h")]
    [InlineData("traffic", "/api/traffic?window=1h")]
    [InlineData("health", "/api/health?window=1h")]
    [InlineData("ip/203.0.113.5", "/api/ip/203.0.113.5?window=1h")]
    [InlineData("ip/2001:db8::1", "/api/ip/2001:db8::1?window=1h")]
    public void Allowed_reads_carry_only_known_query_values(string rest, string expected) =>
        Assert.Equal(expected, RelayPaths.ForRead(rest, Query(("window", "1h"), ("evil", "x"), ("lan", "not-an-ip"))));

    [Theory]
    [InlineData("name")]
    [InlineData("../admin")]
    [InlineData("stats/../../etc")]
    [InlineData("ip/not-an-ip")]
    [InlineData("ip/1.2.3.4/extra")]
    [InlineData("")]
    [InlineData("ws")]
    public void Anything_else_is_refused(string rest) => Assert.Null(RelayPaths.ForRead(rest, Query()));

    [Fact]
    public void Lan_and_window_are_kept_only_when_well_formed()
    {
        Assert.Equal("/api/traffic?window=24h&lan=192.168.50.20",
            RelayPaths.ForRead("traffic", Query(("window", "24h"), ("lan", "192.168.50.20"))));
        Assert.Equal("/api/traffic", RelayPaths.ForRead("traffic", Query(("window", "1y"))));
    }

    [Theory]
    [InlineData("/api/stats?window=1h", true)]
    [InlineData("/api/traffic?window=24h", true)]
    [InlineData("/api/name", false)]
    [InlineData("/api/stats?window=1h&x=1", false)]
    [InlineData("/etc/passwd", false)]
    [InlineData(null, false)]
    public void Only_relayable_reads_are_cacheable(string? path, bool expected) =>
        Assert.Equal(expected, RelayPaths.IsCacheable(path));

    [Theory]
    [InlineData("192.168.50.20", "Desktop", true)]
    [InlineData("192.168.50.20", "", true)]
    [InlineData("not-an-ip", "x", false)]
    [InlineData("192.168.50.20", "a name that is much, much longer than the sixty characters a device name may have", false)]
    public void Device_names_are_checked(string ip, string name, bool expected) =>
        Assert.Equal(expected, RelayPaths.IsValidName(ip, name));

    [Fact]
    public void Agent_key_matches_only_its_hash()
    {
        var key = AgentKey.NewKey();
        Assert.True(key.Length >= 43);
        Assert.True(AgentKey.Matches(key, AgentKey.Hash(key)));
        Assert.True(AgentKey.Matches(key, AgentKey.Hash(key).ToLowerInvariant()));
        Assert.False(AgentKey.Matches(key + "x", AgentKey.Hash(key)));
        Assert.False(AgentKey.Matches(key, null));
        Assert.False(AgentKey.Matches(key, "not hex"));
        Assert.False(AgentKey.Matches("", AgentKey.Hash("")));
    }
}

/// <summary>The whole relay through an in-memory server, with a fake collector at "home".</summary>
public sealed class RelayEndpointTests : IAsyncLifetime
{
    private const string Key = "test-agent-key-0123456789";
    private readonly FakeTimeProvider _clock = new(DateTimeOffset.Parse("2026-12-01T12:00:00Z"));
    private WebApplication _app = null!;
    private HttpClient _viewer = null!;
    private HttpClient _agent = null!;

    public async Task InitializeAsync()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Services.AddSingleton<TimeProvider>(_clock);
        builder.Services.AddTrafficMonitorRelay(o =>
        {
            o.AgentKeySha256 = AgentKey.Hash(Key);
            o.Title = "Test dashboard";
            o.BackLinkUrl = "/home";
            o.BackLinkText = "Back home";
            o.LongPoll = TimeSpan.FromMilliseconds(300);
            o.RelayTimeout = TimeSpan.FromSeconds(3);
        });
        builder.Services.AddAuthentication("Test").AddScheme<AuthenticationSchemeOptions, HeaderAuth>("Test", null);
        builder.Services.AddAuthorization();
        _app = builder.Build();
        _app.UseAuthentication();
        _app.UseAuthorization();
        _app.MapTrafficMonitor("/network").RequireAuthorization();
        await _app.StartAsync();
        _viewer = _app.GetTestClient();
        _viewer.DefaultRequestHeaders.Add("X-Test-User", "admin");
        _agent = _app.GetTestClient();
        _agent.DefaultRequestHeaders.Add(AgentKey.Header, Key);
    }

    public async Task DisposeAsync() => await _app.DisposeAsync();

    private RelayBroker Broker => _app.Services.GetRequiredService<RelayBroker>();

    /// <summary>Answers one relayed request the way the Python collector would.</summary>
    private async Task<JsonElement> AnswerOneAsync(int status, string body)
    {
        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (true)
        {
            Assert.True(DateTime.UtcNow < deadline, "no request reached the collector");
            using var next = await _agent.GetAsync("/network/agent/next");
            if (next.StatusCode == HttpStatusCode.NoContent) continue;
            Assert.Equal(HttpStatusCode.OK, next.StatusCode);
            var request = await next.Content.ReadFromJsonAsync<JsonElement>();
            var id = request.GetProperty("id").GetString();
            using var reply = await _agent.PostAsJsonAsync($"/network/agent/reply/{id}", new { status, body });
            Assert.Equal(HttpStatusCode.OK, reply.StatusCode);
            return request;
        }
    }

    private async Task MarkAgentOnlineAsync()
    {
        using var r = await _agent.PostAsJsonAsync("/network/agent/events", Array.Empty<object>());
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
    }

    [Fact]
    public async Task Agent_endpoints_hide_without_the_key()
    {
        var anonymous = _app.GetTestClient();
        Assert.Equal(HttpStatusCode.NotFound, (await anonymous.GetAsync("/network/agent/next")).StatusCode);
        anonymous.DefaultRequestHeaders.Add(AgentKey.Header, "wrong");
        Assert.Equal(HttpStatusCode.NotFound, (await anonymous.PostAsJsonAsync("/network/agent/events", Array.Empty<object>())).StatusCode);
    }

    [Fact]
    public async Task Agent_endpoints_skip_the_viewer_login_but_viewer_pages_require_it()
    {
        Assert.Equal(HttpStatusCode.NoContent, (await _agent.GetAsync("/network/agent/next")).StatusCode);
        var anonymous = _app.GetTestClient();
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/network/")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/network/api/stats")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await anonymous.GetAsync("/network/static/app.js")).StatusCode);
    }

    [Fact]
    public async Task Page_points_at_this_site_and_loads_settings_from_a_script()
    {
        var html = await _viewer.GetStringAsync("/network/");
        Assert.Contains("<title>Test dashboard</title>", html);
        Assert.Contains("href=\"/network/static/style.css\"", html);
        Assert.Contains("<script src=\"/network/config.js\"></script>\n<script src=\"/network/static/vendor/d3.min.js\">", html);
        Assert.Contains("id=\"offline-banner\"", html);
        Assert.Contains("<a class=\"back-link\" href=\"/home\">Back home</a>", html);
        Assert.DoesNotContain("src=\"/static/", html);

        Assert.Equal(html, await _viewer.GetStringAsync("/network"));

        var config = await _viewer.GetStringAsync("/network/config.js");
        Assert.StartsWith("window.TM = {", config);
        Assert.Contains("\"base\":\"/network\"", config);
        Assert.Contains("\"static\":\"/network/static\"", config);
        Assert.Contains("\"csrfHeader\":\"RequestVerificationToken\"", config);
    }

    [Theory]
    [InlineData("app.js", "text/javascript")]
    [InlineData("style.css", "text/css")]
    [InlineData("vendor/d3.min.js", "text/javascript")]
    [InlineData("flags/us.svg", "image/svg+xml")]
    [InlineData("vendor/countries-110m.json", "application/json")]
    public async Task Embedded_dashboard_files_are_served(string file, string type)
    {
        using var r = await _viewer.GetAsync("/network/static/" + file);
        Assert.Equal(HttpStatusCode.OK, r.StatusCode);
        Assert.Equal(type, r.Content.Headers.ContentType!.MediaType);
        Assert.True((await r.Content.ReadAsByteArrayAsync()).Length > 50);
    }

    [Theory]
    [InlineData("index.html")]
    [InlineData("nope.js")]
    [InlineData("..%2F..%2Fappsettings.json")]
    public async Task Other_files_are_not_served(string file) =>
        Assert.Equal(HttpStatusCode.NotFound, (await _viewer.GetAsync("/network/static/" + file)).StatusCode);

    [Fact]
    public async Task Offline_with_nothing_cached_is_503()
    {
        using var r = await _viewer.GetAsync("/network/api/stats?window=1h");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, r.StatusCode);
        Assert.Contains("\"offline\":true", await r.Content.ReadAsStringAsync());
    }

    [Fact]
    public async Task Reads_are_relayed_home_cached_and_served_stale_when_home_drops()
    {
        await MarkAgentOnlineAsync();
        var viewer = _viewer.GetAsync("/network/api/traffic?window=24h&lan=192.168.50.20&junk=1");
        var request = await AnswerOneAsync(200, "{\"total\":42}");
        Assert.Equal("GET", request.GetProperty("method").GetString());
        Assert.Equal("/api/traffic?window=24h&lan=192.168.50.20", request.GetProperty("path").GetString());
        using (var live = await viewer)
        {
            Assert.Equal(HttpStatusCode.OK, live.StatusCode);
            Assert.Equal("{\"total\":42}", await live.Content.ReadAsStringAsync());
            Assert.False(live.Headers.Contains("X-Threatmap-Stale"));
        }

        _clock.Advance(TimeSpan.FromMinutes(5));
        Assert.False(Broker.AgentOnline);
        using var stale = await _viewer.GetAsync("/network/api/traffic?window=24h&lan=192.168.50.20");
        Assert.Equal(HttpStatusCode.OK, stale.StatusCode);
        Assert.Equal("{\"total\":42}", await stale.Content.ReadAsStringAsync());
        Assert.Equal(_clock.GetUtcNow().AddMinutes(-5).ToUnixTimeSeconds().ToString(), stale.Headers.GetValues("X-Threatmap-Stale").Single());
    }

    [Fact]
    public async Task Disallowed_reads_never_reach_home()
    {
        await MarkAgentOnlineAsync();
        Assert.Equal(HttpStatusCode.NotFound, (await _viewer.GetAsync("/network/api/ws")).StatusCode);
        Assert.Equal(HttpStatusCode.NoContent, (await _agent.GetAsync("/network/agent/next")).StatusCode);
    }

    [Fact]
    public async Task Pushed_snapshots_fill_the_offline_cache()
    {
        using (var bad = await _agent.PostAsJsonAsync("/network/agent/cache", new { path = "/api/name", json = "{}" }))
            Assert.Equal(HttpStatusCode.BadRequest, bad.StatusCode);
        using (var ok = await _agent.PostAsJsonAsync("/network/agent/cache", new { path = "/api/stats?window=1h", json = "{\"n\":1}" }))
            Assert.Equal(HttpStatusCode.OK, ok.StatusCode);
        _clock.Advance(TimeSpan.FromMinutes(2));
        using var r = await _viewer.GetAsync("/network/api/stats?window=1h");
        Assert.Equal("{\"n\":1}", await r.Content.ReadAsStringAsync());
        Assert.True(r.Headers.Contains("X-Threatmap-Stale"));
    }

    [Fact]
    public async Task Naming_a_device_needs_the_antiforgery_token()
    {
        await MarkAgentOnlineAsync();
        using (var noToken = await _viewer.PostAsJsonAsync("/network/api/name", new { ip = "192.168.50.20", name = "Desktop" }))
            Assert.Equal(HttpStatusCode.BadRequest, noToken.StatusCode);

        using var configResponse = await _viewer.GetAsync("/network/config.js");
        var config = await configResponse.Content.ReadAsStringAsync();
        var settings = JsonDocument.Parse(config["window.TM = ".Length..].TrimEnd(';', '\n')).RootElement;
        var token = settings.GetProperty("csrf").GetString()!;
        var header = settings.GetProperty("csrfHeader").GetString()!;
        var cookie = configResponse.Headers.GetValues("Set-Cookie").First().Split(';')[0];

        var post = new HttpRequestMessage(HttpMethod.Post, "/network/api/name")
        {
            Content = JsonContent.Create(new { ip = "192.168.50.20", name = "  Desktop  " }),
        };
        post.Headers.Add(header, token);
        post.Headers.Add("Cookie", cookie);
        var sent = _viewer.SendAsync(post);
        var request = await AnswerOneAsync(200, "{\"ok\":true}");
        Assert.Equal("POST", request.GetProperty("method").GetString());
        Assert.Equal("/api/name", request.GetProperty("path").GetString());
        Assert.Equal("{\"ip\":\"192.168.50.20\",\"name\":\"Desktop\"}", request.GetProperty("body").GetString());
        using var answer = await sent;
        Assert.Equal(HttpStatusCode.OK, answer.StatusCode);
    }

    [Fact]
    public async Task Live_events_fan_out_to_viewers_with_agent_status()
    {
        await MarkAgentOnlineAsync();
        using var stream = await _viewer.GetAsync("/network/events", HttpCompletionOption.ResponseHeadersRead);
        Assert.Equal("text/event-stream", stream.Content.Headers.ContentType!.MediaType);
        using var reader = new StreamReader(await stream.Content.ReadAsStreamAsync());

        Assert.Equal(": connected", await reader.ReadLineAsync());
        await reader.ReadLineAsync();
        var status = await reader.ReadLineAsync();
        Assert.Contains("\"type\":\"agent\"", status);
        Assert.Contains("\"online\":true", status);
        await reader.ReadLineAsync();

        var deadline = DateTime.UtcNow.AddSeconds(5);
        while (Broker.SubscriberCount == 0 && DateTime.UtcNow < deadline) await Task.Delay(20);
        using var push = await _agent.PostAsJsonAsync("/network/agent/events",
            new object[] { new { type = "flow", bytes = 10 }, "not an object", new { type = "fw" } });
        var pushed = await push.Content.ReadFromJsonAsync<JsonElement>();
        Assert.Equal(2, pushed.GetProperty("accepted").GetInt32());
        Assert.Equal(1, pushed.GetProperty("viewers").GetInt32());

        Assert.Equal("data: {\"type\":\"flow\",\"bytes\":10}", await reader.ReadLineAsync());
        await reader.ReadLineAsync();
        Assert.Equal("data: {\"type\":\"fw\"}", await reader.ReadLineAsync());
    }

    [Fact]
    public async Task A_request_home_times_out_instead_of_hanging()
    {
        _app.Services.GetRequiredService<IOptionsMonitor<TrafficMonitorOptions>>().CurrentValue.RelayTimeout = TimeSpan.FromMilliseconds(200);
        await MarkAgentOnlineAsync();
        using var r = await _viewer.GetAsync("/network/api/health");
        Assert.Equal(HttpStatusCode.ServiceUnavailable, r.StatusCode);
        // The abandoned request is skipped, not handed to the collector later.
        Assert.Equal(HttpStatusCode.NoContent, (await _agent.GetAsync("/network/agent/next")).StatusCode);
    }

    /// <summary>Signs a request in when it carries X-Test-User.</summary>
    private sealed class HeaderAuth(IOptionsMonitor<AuthenticationSchemeOptions> options, ILoggerFactory logger, UrlEncoder encoder)
        : AuthenticationHandler<AuthenticationSchemeOptions>(options, logger, encoder)
    {
        protected override Task<AuthenticateResult> HandleAuthenticateAsync()
        {
            if (!Request.Headers.TryGetValue("X-Test-User", out var user)) return Task.FromResult(AuthenticateResult.NoResult());
            var identity = new ClaimsIdentity([new Claim(ClaimTypes.Name, user.ToString())], "Test");
            return Task.FromResult(AuthenticateResult.Success(new AuthenticationTicket(new ClaimsPrincipal(identity), "Test")));
        }
    }
}

/// <summary>Mounting at the site root, for a site that is only the dashboard.</summary>
public sealed class RootMountTests
{
    [Fact]
    public async Task Dashboard_can_live_at_the_root()
    {
        var builder = WebApplication.CreateBuilder();
        builder.WebHost.UseTestServer();
        builder.Logging.ClearProviders();
        builder.Services.AddTrafficMonitorRelay(o => { o.AgentKeySha256 = AgentKey.Hash("k"); o.LongPoll = TimeSpan.FromMilliseconds(200); });
        await using var app = builder.Build();
        app.MapTrafficMonitor("");
        await app.StartAsync();
        var client = app.GetTestClient();
        var html = await client.GetStringAsync("/");
        Assert.Contains("href=\"/static/style.css\"", html);
        Assert.Contains("<script src=\"/config.js\">", html);
        Assert.DoesNotContain("back-link", html);
        Assert.Contains("\"base\":\"\"", await client.GetStringAsync("/config.js"));
        client.DefaultRequestHeaders.Add(AgentKey.Header, "k");
        Assert.Equal(HttpStatusCode.NoContent, (await client.GetAsync("/agent/next")).StatusCode);
    }
}
