using System.Security.Cryptography;
using System.Text;

namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// Counters in memory only, as the relay keeps them (docs/RELAY-API.md section 8): keyed by an
/// HMAC of the caller under a random key made when the process starts, so memory never holds
/// an address in the clear, and nothing survives a restart. Per instance and approximate on
/// purpose. Each endpoint has its own budget per caller over ten minutes, and sending has a
/// ceiling for the whole service, so a flood cannot fill the private repository.
/// The caller is the address for now; App Attest's key once F2b builds it.
/// </summary>
public sealed class RateLimiter
{
    public enum Kind { Send, Threads, Reply }

    public const int SendPerCaller = 5, ThreadsPerCaller = 60, ReplyPerCaller = 20, SendPerService = 200;
    public const int WindowSeconds = 600;
    const int MaxKeys = 50_000;

    readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
    readonly TimeProvider _time;
    readonly object _lock = new();
    readonly Dictionary<string, (long Window, int Count)> _counts = new();

    public RateLimiter(TimeProvider time) { _time = time; }

    /// <summary>
    /// True when the caller is within its own budget. The caller's counter counts every
    /// request, refused or not, so a caller past its limit stays refused.
    /// </summary>
    public bool TryAcquire(Kind kind, string? caller)
    {
        var limit = kind switch { Kind.Send => SendPerCaller, Kind.Threads => ThreadsPerCaller, _ => ReplyPerCaller };
        return Count(kind + ":" + Hash(caller ?? "unknown"), limit);
    }

    /// <summary>
    /// True when the whole service may take one more send. Asked only for a send that is
    /// within its caller's budget and has passed App Attest, so one caller's refused requests
    /// cannot use up everyone's ceiling.
    /// </summary>
    public bool TryAcquireServiceSend() => Count("s:send", SendPerService);

    public int SecondsUntilNextWindow => WindowSeconds - (int)(_time.GetUtcNow().ToUnixTimeSeconds() % WindowSeconds);

    bool Count(string key, int limit)
    {
        var window = _time.GetUtcNow().ToUnixTimeSeconds() / WindowSeconds;
        lock (_lock)
        {
            if (_counts.Count > MaxKeys)
                foreach (var stale in _counts.Where(c => c.Value.Window != window && !c.Key.StartsWith("s:", StringComparison.Ordinal)).Select(c => c.Key).ToList()) _counts.Remove(stale);
            var entry = _counts.TryGetValue(key, out var e) && e.Window == window ? e : (Window: window, Count: 0);
            entry.Count++;
            _counts[key] = entry;
            return entry.Count <= limit;
        }
    }

    string Hash(string value) => Convert.ToHexString(HMACSHA256.HashData(_key, Encoding.UTF8.GetBytes(value)));
}
