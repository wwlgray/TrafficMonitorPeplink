namespace TrafficMonitor.Relay;

/// <summary>Settings for the relay. Bound from the <c>TrafficMonitor</c> configuration section.</summary>
public sealed class TrafficMonitorOptions
{
    /// <summary>The configuration section the options are read from.</summary>
    public const string Section = "TrafficMonitor";

    /// <summary>
    /// SHA-256 (hex) of the collector's <c>SITE_AGENT_KEY</c>. While blank, the collector
    /// endpoints answer 404 as if they did not exist.
    /// </summary>
    public string? AgentKeySha256 { get; set; }

    /// <summary>Browser tab title for the dashboard page.</summary>
    public string Title { get; set; } = "Traffic Monitor";

    /// <summary>Optional link shown under the sidebar, e.g. back to the rest of your site.</summary>
    public string? BackLinkUrl { get; set; }

    /// <summary>Text for <see cref="BackLinkUrl"/>.</summary>
    public string BackLinkText { get; set; } = "← Back";

    /// <summary>How long a viewer's request waits for home to answer.</summary>
    public TimeSpan RelayTimeout { get; set; } = TimeSpan.FromSeconds(10);

    /// <summary>How long the collector's long poll is held open when there is nothing to do.</summary>
    public TimeSpan LongPoll { get; set; } = TimeSpan.FromSeconds(25);

    /// <summary>Longest a live-event stream stays open; the browser reconnects on its own.</summary>
    public TimeSpan EventStreamLimit { get; set; } = TimeSpan.FromMinutes(10);
}
