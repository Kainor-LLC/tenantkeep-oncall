namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// What the phone sends to prove it is the genuine app: App Attest's key ID and an assertion
/// over the body. GET /feedback/threads has no body, so its Body is empty and the reply tokens
/// travel in a header the assertion does not cover; F2b decides whether the assertion should
/// cover that header too.
/// </summary>
public sealed record AttestInput(string? KeyId, string? Assertion, string Route, byte[] Body);

/// <summary>
/// The answer. <paramref name="CallerKey"/> is what the rate limit counts by once App Attest is
/// built (the attested key); null until then, when the caller's address is counted instead.
/// </summary>
public sealed record AttestVerdict(bool Genuine, string? CallerKey = null);

/// <summary>
/// The seam App Attest plugs into (FEEDBACK-PLAN.md, loop F2b). Every endpoint asks it before
/// doing anything with what was sent.
/// </summary>
public interface IAppAttest
{
    Task<AttestVerdict> VerifyAsync(AttestInput input, CancellationToken cancel);
}

/// <summary>
/// What the service runs until F2b builds App Attest: every request refused. There is no
/// setting that turns this off; only a test hands the handler a stand-in that accepts.
/// </summary>
public sealed class AppAttestNotBuilt : IAppAttest
{
    public Task<AttestVerdict> VerifyAsync(AttestInput input, CancellationToken cancel) => Task.FromResult(new AttestVerdict(false));
}
