using System.Collections.Concurrent;
using System.Threading.Channels;

namespace TrafficMonitor.Relay;

/// <summary>A dashboard request waiting for the home collector to pick it up.</summary>
public sealed record AgentRequest(string Id, string Method, string Path, string? Body);

/// <summary>The collector's answer: the HTTP status and JSON body from the dashboard at home.</summary>
public sealed record AgentReply(int Status, string Body);

/// <summary>A dashboard answer kept for when home is offline.</summary>
public sealed record CachedAnswer(string Json, DateTimeOffset At);

/// <summary>
/// The meeting point between the dashboard at home and the browsers looking at it here. The
/// home collector can only reach out (home networks are often behind NAT or CGNAT), so it
/// long-polls <see cref="NextAsync"/> for requests, answers them with <see cref="Complete"/>,
/// and pushes live events with <see cref="Publish"/>. Everything is in memory, so the site
/// must run as a single process (no web garden or scale-out).
/// </summary>
public sealed class RelayBroker(TimeProvider clock)
{
    /// <summary>How long after its last call the collector still counts as connected.</summary>
    public static readonly TimeSpan OnlineWindow = TimeSpan.FromSeconds(45);

    private readonly Channel<AgentRequest> _requests = Channel.CreateBounded<AgentRequest>(
        new BoundedChannelOptions(200) { FullMode = BoundedChannelFullMode.DropOldest });
    private readonly ConcurrentDictionary<string, TaskCompletionSource<AgentReply>> _pending = new();
    private readonly ConcurrentDictionary<string, CachedAnswer> _cache = new(StringComparer.Ordinal);
    private readonly ConcurrentDictionary<Guid, Channel<string>> _subscribers = new();
    private long _lastAgentTicks;

    /// <summary>When the collector last called in, or null if it never has since startup.</summary>
    public DateTimeOffset? LastAgentSeen
    {
        get
        {
            var ticks = Interlocked.Read(ref _lastAgentTicks);
            return ticks == 0 ? null : new DateTimeOffset(ticks, TimeSpan.Zero);
        }
    }

    /// <summary>True while the collector has called in within <see cref="OnlineWindow"/>.</summary>
    public bool AgentOnline => LastAgentSeen is { } seen && clock.GetUtcNow() - seen < OnlineWindow;

    /// <summary>How many browsers are watching the live stream.</summary>
    public int SubscriberCount => _subscribers.Count;

    /// <summary>Marks the collector as seen; called on every authenticated collector call.</summary>
    public void Touch() => Interlocked.Exchange(ref _lastAgentTicks, clock.GetUtcNow().UtcTicks);

    /// <summary>
    /// Sends a request home and waits for the answer. Returns null when the collector is offline
    /// or does not answer within <paramref name="timeout"/>.
    /// </summary>
    public async Task<AgentReply?> CallAsync(string method, string path, string? body, TimeSpan timeout, CancellationToken ct)
    {
        if (!AgentOnline) return null;
        var id = Guid.NewGuid().ToString("N");
        var answer = new TaskCompletionSource<AgentReply>(TaskCreationOptions.RunContinuationsAsynchronously);
        _pending[id] = answer;
        try
        {
            using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
            limit.CancelAfter(timeout);
            await _requests.Writer.WriteAsync(new AgentRequest(id, method, path, body), limit.Token);
            await using var _ = limit.Token.Register(() => answer.TrySetCanceled());
            return await answer.Task;
        }
        catch (OperationCanceledException) when (!ct.IsCancellationRequested)
        {
            return null;
        }
        finally
        {
            _pending.TryRemove(id, out _);
        }
    }

    /// <summary>
    /// The collector's long poll: the next request still worth answering, or null after
    /// <paramref name="wait"/>. Requests whose caller already gave up are skipped.
    /// </summary>
    public async Task<AgentRequest?> NextAsync(TimeSpan wait, CancellationToken ct)
    {
        Touch();
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(ct);
        limit.CancelAfter(wait);
        try
        {
            while (true)
            {
                var request = await _requests.Reader.ReadAsync(limit.Token);
                if (_pending.ContainsKey(request.Id)) return request;
            }
        }
        catch (OperationCanceledException)
        {
            return null;
        }
        finally
        {
            Touch();
        }
    }

    /// <summary>Delivers the collector's answer. False if nobody is waiting for it any more.</summary>
    public bool Complete(string id, AgentReply reply) =>
        _pending.TryRemove(id, out var answer) && answer.TrySetResult(reply);

    /// <summary>Remembers an answer for when home is offline.</summary>
    public void CachePut(string key, string json) => _cache[key] = new CachedAnswer(json, clock.GetUtcNow());

    /// <summary>The last answer for <paramref name="key"/>, if any.</summary>
    public CachedAnswer? CacheGet(string key) => _cache.TryGetValue(key, out var hit) ? hit : null;

    /// <summary>Hands a live event (already JSON) to every open dashboard. Slow viewers lose the oldest events; nothing blocks.</summary>
    public void Publish(string json)
    {
        foreach (var subscriber in _subscribers.Values) subscriber.Writer.TryWrite(json);
    }

    /// <summary>A stream of live events for one viewer. Dispose the handle when the viewer leaves.</summary>
    public (ChannelReader<string> Reader, IDisposable Handle) Subscribe()
    {
        var id = Guid.NewGuid();
        var channel = Channel.CreateBounded<string>(new BoundedChannelOptions(500)
        {
            FullMode = BoundedChannelFullMode.DropOldest,
            SingleReader = true,
        });
        _subscribers[id] = channel;
        return (channel.Reader, new Unsubscribe(() =>
        {
            if (_subscribers.TryRemove(id, out var gone)) gone.Writer.TryComplete();
        }));
    }

    private sealed class Unsubscribe(Action action) : IDisposable
    {
        private int _done;
        public void Dispose() { if (Interlocked.Exchange(ref _done, 1) == 0) action(); }
    }
}
