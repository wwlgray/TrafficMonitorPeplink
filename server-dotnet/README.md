# TrafficMonitor for ASP.NET Core

See your home dashboard from anywhere, through a website you run, **without opening a single port
at home**. The collector at home connects *out* to the site (so it works behind Starlink and other
CGNAT ISPs), long-polls it for viewers' requests, answers them, and pushes live events. Viewers get
the same dashboard as on your LAN, behind your site's login.

```
 home LAN                                   your website                       anywhere
┌───────────────┐   HTTPS, outbound only   ┌──────────────────────┐   login   ┌─────────┐
│ collector     │ ───────────────────────▶ │ TrafficMonitor.Relay │ ◀──────── │ browser │
│ (Python, LAN) │   long-poll + events     │  /agent/*  (key)     │   SSE     └─────────┘
└───────────────┘                          │  /…        (viewers) │
                                           └──────────────────────┘
```

Two ways to use it:

| | When |
|---|---|
| **`TrafficMonitor.Web`**, a ready-made site | You don't have an ASP.NET Core site, or want the dashboard on its own (sub)domain |
| **`TrafficMonitor.Relay`**, a library | You already run an ASP.NET Core site (with its own login) and want the dashboard on a page of it |

Both need .NET 10 to build (the library also runs on .NET 8). Everything is in memory: no database.

## Option A: the ready-made site

### 1. Make the two secrets

From `server-dotnet/src/TrafficMonitor.Web`:

```bash
dotnet run -- new-agent-key     # prints SITE_AGENT_KEY (for home) and its SHA-256 (for the site)
dotnet run -- hash-password     # asks for the admin password, prints its hash
```

### 2. Configure the site

Any ASP.NET Core configuration source works (`appsettings.Production.json`, environment
variables, your host's settings page). Environment-variable names use `__` for `:`.

| Setting | Value |
|---|---|
| `TrafficMonitor:Admin:UserName` | the login name (default `admin`) |
| `TrafficMonitor:Admin:PasswordHash` | output of `hash-password` |
| `TrafficMonitor:AgentKeySha256` | the hash printed by `new-agent-key` |
| `TrafficMonitor:Title` | optional, page title |
| `TrafficMonitor:DataProtectionPath` | optional folder for sign-in cookie keys, so logins survive restarts |

**Never put the agent key itself on the site, only its hash.** Serve the site over **HTTPS**.

### 3. Run it

**Docker** (from the repository root):

```bash
docker build -f server-dotnet/Dockerfile -t trafficmonitor-web .
docker run -d --name trafficmonitor-web -p 8080:8080 -v trafficmonitor-keys:/keys \
  -e TrafficMonitor__Admin__PasswordHash='pbkdf2-sha256$…' \
  -e TrafficMonitor__AgentKeySha256='…' \
  trafficmonitor-web
```

Put it behind your HTTPS reverse proxy (Caddy, nginx, Traefik…). If the proxy terminates TLS,
add `-e ASPNETCORE_FORWARDEDHEADERS_ENABLED=true`.

**Windows / IIS shared hosting** (SmarterASP.NET, site4now and similar): run
`dotnet publish src/TrafficMonitor.Web -c Release -o publish`, upload the `publish` folder with
Web Deploy or FTP, and set the settings above in `appsettings.Production.json` or the host's panel.
Keep the app pool at **one worker process**: the relay lives in memory.

### 4. Point the collector at it

In the collector's `.env` at home:

```
SITE_URL=https://dashboard.example.com
SITE_AGENT_KEY=<the key from new-agent-key>
```

`docker compose up -d`. Within seconds `GET http://<collector>:8088/api/health` shows
`"site": {"ok": true, ...}` and the dashboard is live at your site after you sign in.

## Option B: add it to your own site

```bash
dotnet add reference path/to/server-dotnet/src/TrafficMonitor.Relay
```

```csharp
using TrafficMonitor.Relay;

builder.Services.AddTrafficMonitorRelay(o =>
{
    o.Title = "Home network";
    o.BackLinkUrl = "/";               // optional link in the dashboard's sidebar
    o.BackLinkText = "← Back to my site";
});

// ... after UseAuthentication/UseAuthorization:
app.MapTrafficMonitor("/network")       // dashboard at /network, collector at /network/agent
   .RequireAuthorization("Admins");     // your policy; the dashboard shows your whole home network
```

Set `TrafficMonitor:AgentKeySha256` in configuration (or `o.AgentKeySha256`), and on the
collector `SITE_URL=https://yoursite/network`.

Notes:
- The collector endpoints under `{prefix}/agent` are always anonymous and check the key
  themselves. Without the right key they answer 404, as if they didn't exist.
- Device renaming is protected by your site's antiforgery setup; the page sends the token in the
  header your `AntiforgeryOptions.HeaderName` names.
- The page loads its settings from `{prefix}/config.js`, so a strict CSP with `script-src 'self'`
  works. It needs `img-src data:` and `style-src 'unsafe-inline'`.
- Run the site as a **single process** (no web garden or scale-out).

## What gets relayed

Only `GET /api/stats`, `/api/traffic`, `/api/health`, `/api/ip/<ip>` (with just `window` and `lan`
query values) and `POST /api/name` ever reach home. The site checks this list and the collector
checks it again. When home is offline, the last answers are shown with an "offline" banner, and the
page catches up when the collector reconnects.

## Tests

```bash
cd server-dotnet
dotnet test
```

## License

AGPL-3.0-or-later, like the rest of the repository. If you run a modified version for others,
keep the dashboard's **Source** link pointing at your code. Please send improvements back as pull
requests.
