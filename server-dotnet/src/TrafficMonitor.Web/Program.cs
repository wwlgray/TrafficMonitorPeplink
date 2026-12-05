using System.Net;
using System.Security.Claims;
using System.Threading.RateLimiting;
using Microsoft.AspNetCore.Antiforgery;
using Microsoft.AspNetCore.Authentication;
using Microsoft.AspNetCore.Authentication.Cookies;
using Microsoft.AspNetCore.DataProtection;
using Microsoft.AspNetCore.Mvc;
using TrafficMonitor.Relay;
using TrafficMonitor.Web;

// ------------------------------------------------------------------ setup commands
switch (args.FirstOrDefault())
{
    case "hash-password":
        Console.Error.Write("Admin password: ");
        var password = Console.IsInputRedirected ? Console.ReadLine() : ReadHidden();
        if (string.IsNullOrEmpty(password) || password.Length < 12)
        {
            Console.Error.WriteLine("Use at least 12 characters.");
            return 1;
        }
        Console.WriteLine(AdminPassword.Hash(password));
        return 0;
    case "new-agent-key":
        var key = AgentKey.NewKey();
        Console.WriteLine($"SITE_AGENT_KEY (collector .env, keep secret): {key}");
        Console.WriteLine($"TrafficMonitor:AgentKeySha256 (this site):    {AgentKey.Hash(key)}");
        return 0;
}

// ------------------------------------------------------------------ the site
var builder = WebApplication.CreateBuilder(args);
var settings = builder.Configuration.GetSection("TrafficMonitor");

builder.Services.AddTrafficMonitorRelay(o =>
{
    o.BackLinkUrl = "/logout";
    o.BackLinkText = "Sign out";
});

if (settings["DataProtectionPath"] is { Length: > 0 } keyPath)
    builder.Services.AddDataProtection().PersistKeysToFileSystem(new DirectoryInfo(keyPath));

builder.Services.AddAuthentication(CookieAuthenticationDefaults.AuthenticationScheme)
    .AddCookie(o =>
    {
        o.Cookie.Name = "tm.auth";
        o.Cookie.HttpOnly = true;
        o.Cookie.SameSite = SameSiteMode.Lax;
        o.LoginPath = "/login";
        o.ExpireTimeSpan = TimeSpan.FromDays(7);
        o.SlidingExpiration = true;
        o.Events.OnRedirectToLogin = ctx =>
        {
            // The dashboard's own calls get a plain 401 instead of a login page.
            var path = ctx.Request.Path;
            if (path.StartsWithSegments("/api") || path.StartsWithSegments("/events") || path.StartsWithSegments("/config.js"))
                ctx.Response.StatusCode = StatusCodes.Status401Unauthorized;
            else
                ctx.Response.Redirect(ctx.RedirectUri);
            return Task.CompletedTask;
        };
    });
builder.Services.AddAuthorization();
builder.Services.AddRateLimiter(o =>
{
    o.RejectionStatusCode = StatusCodes.Status429TooManyRequests;
    o.AddPolicy("login", ctx => RateLimitPartition.GetFixedWindowLimiter(
        ctx.Connection.RemoteIpAddress?.ToString() ?? "unknown",
        _ => new FixedWindowRateLimiterOptions { PermitLimit = 10, Window = TimeSpan.FromMinutes(5) }));
});

var app = builder.Build();

app.Use(async (ctx, next) =>
{
    var h = ctx.Response.Headers;
    h["X-Content-Type-Options"] = "nosniff";
    h["Referrer-Policy"] = "no-referrer";
    h["Content-Security-Policy"] =
        "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; " +
        "connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";
    await next();
});
app.UseAuthentication();
app.UseAuthorization();
app.UseRateLimiter();
app.UseAntiforgery();

app.MapGet("/login", (HttpContext ctx, IAntiforgery antiforgery, string? returnUrl) =>
    LoginPage(ctx, antiforgery, settings, LocalOnly(returnUrl), error: null)).AllowAnonymous();

app.MapPost("/login", async ([FromForm] string? userName, [FromForm] string? password, [FromForm] string? returnUrl,
    HttpContext ctx, IAntiforgery antiforgery) =>
{
    var ok = AdminPassword.UserNameMatches(userName, settings["Admin:UserName"])
             & AdminPassword.Verify(password, settings["Admin:PasswordHash"]);
    if (!ok) return LoginPage(ctx, antiforgery, settings, LocalOnly(returnUrl), "That user name and password don't match.");
    var identity = new ClaimsIdentity([new Claim(ClaimTypes.Name, settings["Admin:UserName"]!)], CookieAuthenticationDefaults.AuthenticationScheme);
    await ctx.SignInAsync(new ClaimsPrincipal(identity), new AuthenticationProperties { IsPersistent = true });
    return Results.LocalRedirect(LocalOnly(returnUrl));
}).AllowAnonymous().RequireRateLimiting("login");

app.MapGet("/logout", async (HttpContext ctx) =>
{
    await ctx.SignOutAsync();
    return Results.Redirect("/login");
}).AllowAnonymous();

app.MapTrafficMonitor("").RequireAuthorization();

app.Run();
return 0;

// ------------------------------------------------------------------ helpers
static string LocalOnly(string? url) =>
    url is { Length: > 0 } && url[0] == '/' && !url.StartsWith("//") && !url.StartsWith("/\\") ? url : "/";

static IResult LoginPage(HttpContext ctx, IAntiforgery antiforgery, IConfiguration settings, string returnUrl, string? error)
{
    ctx.Response.Headers.CacheControl = "no-store";
    var tokens = antiforgery.GetAndStoreTokens(ctx);
    var title = WebUtility.HtmlEncode(settings["Title"] is { Length: > 0 } t ? t : "Traffic Monitor");
    var configured = !string.IsNullOrWhiteSpace(settings["Admin:PasswordHash"]);
    var notice = configured ? "" :
        "<p class=\"note\">No admin password is set yet. Run <code>TrafficMonitor.Web hash-password</code> and put the result in " +
        "<code>TrafficMonitor:Admin:PasswordHash</code> (see the README).</p>";
    var problem = error is null ? "" : $"<p class=\"err\" role=\"alert\">{WebUtility.HtmlEncode(error)}</p>";
    var html = $$"""
        <!DOCTYPE html>
        <html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
        <title>Sign in · {{title}}</title>
        <style>
          body{margin:0;min-height:100vh;display:grid;place-items:center;background:#060a1a;color:#dfe8ff;font:15px/1.5 system-ui,Segoe UI,Roboto,sans-serif}
          form{width:min(360px,90vw);padding:28px;border:1px solid #1d2a55;border-radius:14px;background:#0b1230}
          h1{margin:0 0 18px;font-size:20px;letter-spacing:.08em;color:#22e3ff}
          label{display:block;margin:12px 0 4px;color:#8ea0cc;font-size:13px}
          input{box-sizing:border-box;width:100%;padding:10px 12px;border-radius:8px;border:1px solid #24336a;background:#060a1a;color:#dfe8ff;font:inherit}
          button{margin-top:18px;width:100%;padding:10px;border:0;border-radius:8px;background:#22e3ff;color:#04101c;font-weight:600;font:inherit;cursor:pointer}
          .err{color:#ff6b81}.note{color:#ffcf6b;font-size:13px}code{font-size:12px}
        </style></head><body>
        <form method="post" action="/login">
          <h1>{{title.ToUpperInvariant()}}</h1>
          {{notice}}{{problem}}
          <input type="hidden" name="{{tokens.FormFieldName}}" value="{{tokens.RequestToken}}">
          <input type="hidden" name="returnUrl" value="{{WebUtility.HtmlEncode(returnUrl)}}">
          <label for="u">User name</label><input id="u" name="userName" autocomplete="username" required autofocus>
          <label for="p">Password</label><input id="p" name="password" type="password" autocomplete="current-password" required>
          <button type="submit">Sign in</button>
        </form></body></html>
        """;
    return Results.Content(html, "text/html; charset=utf-8");
}

static string ReadHidden()
{
    var text = new System.Text.StringBuilder();
    while (true)
    {
        var key = Console.ReadKey(intercept: true);
        if (key.Key == ConsoleKey.Enter) break;
        if (key.Key == ConsoleKey.Backspace) { if (text.Length > 0) text.Length--; }
        else if (!char.IsControl(key.KeyChar)) text.Append(key.KeyChar);
    }
    Console.Error.WriteLine();
    return text.ToString();
}

/// <summary>For the test host.</summary>
public partial class Program;
