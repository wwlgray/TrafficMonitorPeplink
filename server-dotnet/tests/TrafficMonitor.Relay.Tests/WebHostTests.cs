using System.Net;
using System.Text.RegularExpressions;
using Microsoft.AspNetCore.Hosting;
using Microsoft.AspNetCore.Mvc.Testing;
using TrafficMonitor.Web;

namespace TrafficMonitor.Relay.Tests;

/// <summary>The standalone site: one admin login in front of the dashboard.</summary>
public sealed class WebHostTests : IClassFixture<WebHostTests.Site>
{
    private const string Password = "correct horse battery staple";
    private readonly Site _site;

    public WebHostTests(Site site) => _site = site;

    public sealed class Site : WebApplicationFactory<Program>
    {
        public static readonly string Hash = AdminPassword.Hash(Password, iterations: 20_000);

        protected override void ConfigureWebHost(IWebHostBuilder builder)
        {
            builder.UseSetting("TrafficMonitor:Admin:UserName", "admin");
            builder.UseSetting("TrafficMonitor:Admin:PasswordHash", Hash);
            builder.UseSetting("TrafficMonitor:AgentKeySha256", AgentKey.Hash("site-key"));
            builder.UseSetting("TrafficMonitor:LongPoll", "00:00:00.2");
        }
    }

    private HttpClient NewClient() => _site.CreateClient(new WebApplicationFactoryClientOptions { AllowAutoRedirect = false });

    [Fact]
    public void Password_hashes_verify_and_are_salted()
    {
        var hash = AdminPassword.Hash("hunter2-but-longer", iterations: 20_000);
        Assert.StartsWith("pbkdf2-sha256$20000$", hash);
        Assert.True(AdminPassword.Verify("hunter2-but-longer", hash));
        Assert.False(AdminPassword.Verify("hunter2-but-longer!", hash));
        Assert.NotEqual(hash, AdminPassword.Hash("hunter2-but-longer", iterations: 20_000));
        Assert.False(AdminPassword.Verify("x", ""));
        Assert.False(AdminPassword.Verify("x", "md5$1$abc$def"));
    }

    [Fact]
    public async Task Signed_out_visitors_go_to_the_login_page_and_dashboard_calls_get_401()
    {
        var client = NewClient();
        var page = await client.GetAsync("/");
        Assert.Equal(HttpStatusCode.Redirect, page.StatusCode);
        Assert.StartsWith("http://localhost/login", page.Headers.Location!.ToString());
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/api/stats")).StatusCode);
        Assert.Equal(HttpStatusCode.Unauthorized, (await client.GetAsync("/events")).StatusCode);
        var login = await client.GetAsync("/login");
        Assert.Equal(HttpStatusCode.OK, login.StatusCode);
        Assert.Contains("frame-ancestors 'none'", login.Headers.GetValues("Content-Security-Policy").Single());
    }

    [Fact]
    public async Task The_collector_reaches_its_endpoints_without_a_login()
    {
        var client = NewClient();
        Assert.Equal(HttpStatusCode.NotFound, (await client.GetAsync("/agent/next")).StatusCode);
        client.DefaultRequestHeaders.Add(AgentKey.Header, "site-key");
        Assert.Equal(HttpStatusCode.NoContent, (await client.GetAsync("/agent/next")).StatusCode);
    }

    [Fact]
    public async Task Wrong_password_is_refused_and_right_one_opens_the_dashboard()
    {
        var client = NewClient();
        Assert.Contains("don&#39;t match", await (await LoginAsync(client, "admin", "wrong password here")).Content.ReadAsStringAsync());

        var ok = await LoginAsync(client, "Admin", Password, returnUrl: "//evil.example/");
        Assert.Equal(HttpStatusCode.Redirect, ok.StatusCode);
        Assert.Equal("/", ok.Headers.Location!.OriginalString);
        Assert.Contains(ok.Headers.GetValues("Set-Cookie"), c => c.StartsWith("tm.auth=") && c.Contains("httponly"));
        var html = await client.GetStringAsync("/");
        Assert.Contains("<script src=\"/config.js\">", html);
        Assert.Contains("href=\"/logout\">Sign out</a>", html);
    }

    [Fact]
    public async Task Login_form_requires_its_antiforgery_token()
    {
        var client = NewClient();
        var post = await client.PostAsync("/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["userName"] = "admin", ["password"] = Password,
        }));
        Assert.Equal(HttpStatusCode.BadRequest, post.StatusCode);
    }

    private static async Task<HttpResponseMessage> LoginAsync(HttpClient client, string user, string password, string returnUrl = "/")
    {
        var form = await client.GetAsync("/login");
        var html = await form.Content.ReadAsStringAsync();
        var token = Regex.Match(html, "name=\"__RequestVerificationToken\" value=\"([^\"]+)\"").Groups[1].Value;
        return await client.PostAsync("/login", new FormUrlEncodedContent(new Dictionary<string, string>
        {
            ["__RequestVerificationToken"] = token, ["userName"] = user, ["password"] = password, ["returnUrl"] = returnUrl,
        }));
    }
}
