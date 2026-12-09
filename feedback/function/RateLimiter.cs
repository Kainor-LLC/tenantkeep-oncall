using System.Security.Cryptography;
using System.Text;

namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// Counters in memory only, as the relay keeps them (docs/RELAY-API.md section 8): keyed by an
/// HMAC of the caller under a random key made when the process starts, so memory never holds
/// an address or a key ID in the clear, and nothing survives a restart. Per instance and
/// approximate on purpose. Each endpoint has its own budget over ten minutes per attested App
/// Attest key, and a larger one per address as a backstop: the address may be shared, and it
/// is counted before App Attest has looked at the request. The challenge and attestation
/// endpoints come before a key is attested, so they count by address only. Sending and
/// attesting each have a ceiling for the whole service, so a flood cannot fill the private
/// repository or the table. Recovery by email (loop F5) is counted by attested key and by the
/// address's HMAC as well, so one address cannot be sent a stream of codes or have its code
/// guessed at from many installs.
/// </summary>
public sealed class RateLimiter
{
    public enum Kind { Send, Threads, Reply, Challenge, Attest, RecoverStart, RecoverFinish, Push }

    /// <summary>Per attested key.</summary>
    public const int SendPerKey = 5, ThreadsPerKey = 60, ReplyPerKey = 20, RecoverStartPerKey = 5, RecoverFinishPerKey = 10, PushPerKey = 20;
    /// <summary>Per address: the backstop for the three above, and the only limit for a challenge and an attestation.</summary>
    public const int SendPerAddress = 20, ThreadsPerAddress = 240, ReplyPerAddress = 80, ChallengePerAddress = 20, AttestPerAddress = 10,
        RecoverStartPerAddress = 20, RecoverFinishPerAddress = 40, PushPerAddress = 80;
    /// <summary>
    /// Per email address, by its HMAC: codes asked for, and codes tried. A code also allows
    /// only <see cref="RecoveryHandler.MaxTries"/> tries of its own.
    /// </summary>
    public const int RecoverStartPerEmail = 3, RecoverFinishPerEmail = 10;
    /// <summary>For the whole service, per instance.</summary>
    public const int SendPerService = 200, AttestPerService = 1_000;
    public const int WindowSeconds = 600;
    const int MaxKeys = 50_000;

    readonly byte[] _key = RandomNumberGenerator.GetBytes(32);
    readonly TimeProvider _time;
    readonly object _lock = new();
    readonly Dictionary<string, (long Window, int Count)> _counts = new();

    public RateLimiter(TimeProvider time) { _time = time; }

    /// <summary>
    /// True when the address is within its budget. The counter counts every request, refused
    /// or not, so a caller past its limit stays refused.
    /// </summary>
    public bool TryAcquireAddress(Kind kind, string? address)
    {
        var limit = kind switch
        {
            Kind.Send => SendPerAddress,
            Kind.Threads => ThreadsPerAddress,
            Kind.Reply => ReplyPerAddress,
            Kind.Challenge => ChallengePerAddress,
            Kind.RecoverStart => RecoverStartPerAddress,
            Kind.RecoverFinish => RecoverFinishPerAddress,
            Kind.Push => PushPerAddress,
            _ => AttestPerAddress,
        };
        return Count("a:" + kind + ":" + Hash(address ?? "unknown"), limit);
    }

    /// <summary>
    /// True when the attested key is within its budget. Asked only once App Attest has verified
    /// the key, so nobody can spend another install's budget by naming its key ID.
    /// </summary>
    public bool TryAcquireKey(Kind kind, string key)
    {
        var limit = kind switch
        {
            Kind.Send => SendPerKey,
            Kind.Threads => ThreadsPerKey,
            Kind.Reply => ReplyPerKey,
            Kind.RecoverStart => RecoverStartPerKey,
            Kind.RecoverFinish => RecoverFinishPerKey,
            Kind.Push => PushPerKey,
            _ => throw new ArgumentOutOfRangeException(nameof(kind), "Only calls made with an attested key are counted by key."),
        };
        return Count("k:" + kind + ":" + Hash(key), limit);
    }

    /// <summary>
    /// True when the email address, by its HMAC, is within its recovery budget. Asked once the
    /// call has passed App Attest and its key's budget.
    /// </summary>
    public bool TryAcquireEmail(Kind kind, string emailHmac)
    {
        var limit = kind switch
        {
            Kind.RecoverStart => RecoverStartPerEmail,
            Kind.RecoverFinish => RecoverFinishPerEmail,
            _ => throw new ArgumentOutOfRangeException(nameof(kind), "Only recovery is counted by email address."),
        };
        return Count("e:" + kind + ":" + Hash(emailHmac), limit);
    }

    /// <summary>
    /// True when the whole service may take one more send. Asked only for a send that is
    /// within its key's and its address's budgets and has passed App Attest, so one caller's
    /// refused requests cannot use up everyone's ceiling.
    /// </summary>
    public bool TryAcquireServiceSend() => Count("s:send", SendPerService);

    /// <summary>True when the whole service may take one more attestation; asked once the address is within its budget.</summary>
    public bool TryAcquireServiceAttest() => Count("s:attest", AttestPerService);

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
