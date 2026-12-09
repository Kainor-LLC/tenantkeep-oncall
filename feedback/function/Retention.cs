using Microsoft.Extensions.Logging;

namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// What the service deletes, once a day (FEEDBACK-PLAN.md, decision 2, Connor 2026-12-07):
///
/// - a report's record (the token hash, the email HMAC, the issue number and reference, when
///   its issue went missing (MissingSince), the claims on the answers being posted or lately
///   posted (ReplyClaims: each answer's replyId hash, the try that holds it, when it was
///   claimed and whether it was posted), and the push address and its environment while push
///   is on (PushToken, PushEnvironment, loop F7a), all in its
///   one row) 90 days after its private issue
///   was closed, by GitHub's closed_at. An open issue's record is never deleted, so a
///   reopened issue keeps its record, and its 90 days start again when it is closed again.
///   A record whose issue GitHub cannot be asked about is kept: a failure deletes nothing.
///   When GitHub cannot be reached or is limiting, the records not yet asked about are kept
///   too, until the next run, and the next run starts with them (a cursor, below).
///   A record whose issue GitHub says was deleted (410) is deleted at once, as the issue it
///   maps to is gone, but only once GitHub has also said, in the same run, that the repository
///   answers at its configured name with issues turned on, since a repository with issues
///   turned off answers 410 for every issue. The repository is asked at most once a run, a
///   failed ask included. A record whose issue GitHub answers 404 (which a wrong repository
///   or a lost access also answers) or 301 (which a renamed repository also answers) is kept
///   and logged every run, and the first such answer is stored with it (MissingSince); 180
///   days after that first answer, with every answer since a 404 or 301 or a failure, the
///   record is deleted, so a repository that moved for good does not keep records forever,
///   while a misconfiguration has half a year of warnings before it deletes. Any other answer
///   clears the stored date;
/// - a used challenge a day after it expired, when it can no longer be taken anyway;
/// - an App Attest key no assertion has used for 180 days (the table's Timestamp, written by
///   every counter update), unless one uses it while the run is deciding;
/// - an address's recovery row (loop F5: the email address's HMAC, an HMAC of any code waiting,
///   its expiry and try count, and from F5b the day's codes started and wrong tries) once its
///   code's 10 minutes are up and its UTC day is over, unless it was written since it was read;
/// - a GitHub webhook delivery (loop F7a: GitHub's delivery ID and when it was seen) a week
///   after it was seen, by when GitHub no longer offers to deliver it again.
///
/// The reports are gone through in token hash order, starting after the last record the
/// previous run went through (IRetentionState's cursor) and going round once, so a table larger
/// than one run's share of GitHub's rate limit is reached end to end over successive runs.
///
/// The run writes a record only for its MissingSince, and only over the record as last read
/// (its ETag): when the record was written since, by a reply's claim for one, it reads the
/// record again and sets MissingSince on that, so a claim taken while the run went on is
/// never wiped (F4d, review note R1-1 of F4c).
///
/// The private issue itself is never deleted here; that is Connor's.
/// </summary>
public sealed class Retention(IFeedbackStore reports, IRetentionState state, IAttestStore attest, IGitHub github, TimeProvider time, ILogger<Retention> log)
{
    public static readonly TimeSpan AfterClose = TimeSpan.FromDays(90);
    public static readonly TimeSpan MissingKept = TimeSpan.FromDays(180);
    public static readonly TimeSpan ChallengeKept = TimeSpan.FromDays(1);
    public static readonly TimeSpan KeyUnused = TimeSpan.FromDays(180);
    public static readonly TimeSpan DeliveryKept = TimeSpan.FromDays(7);

    /// <summary>
    /// How many of each were deleted (<paramref name="Gone"/>: reports whose issue was deleted;
    /// <paramref name="Lost"/>: reports whose issue answered 404 or 301 for 180 days), and how
    /// many reports were kept because GitHub could not be asked or did not show the issue.
    /// </summary>
    public sealed record Outcome(int Reports, int Unread, int Challenges, int Keys, int Gone = 0, int Lost = 0, int Codes = 0, int Deliveries = 0);

    /// <summary>
    /// Whether a report's record goes, given its issue as GitHub answered: closed, with a
    /// closed date at least 90 days before now. Open keeps it; an issue GitHub does not show is
    /// decided in the run, by GitHub's status.
    /// </summary>
    internal static bool ReportExpired(GitHubIssue? issue, DateTimeOffset now) =>
        issue is { Closed: true, ClosedAt: { } closedAt } && now - closedAt >= AfterClose;

    public async Task<Outcome> RunAsync(CancellationToken cancel)
    {
        var now = time.GetUtcNow();
        var (deleted, gone, lost, unread) = await ReportsAsync(now, cancel);
        var challenges = await ChallengesAsync(now, cancel);
        var keys = await KeysAsync(now, cancel);
        var codes = await CodesAsync(now, cancel);
        var deliveries = await DeliveriesAsync(now, cancel);
        // Counts only: one line a day that says the run happened and what it did.
        log.LogInformation("Retention reports={Reports} gone={Gone} lost={Lost} unread={Unread} challenges={Challenges} keys={Keys} codes={Codes} deliveries={Deliveries}",
            deleted, gone, lost, unread, challenges, keys, codes, deliveries);
        return new Outcome(deleted, unread, challenges, keys, gone, lost, codes, deliveries);
    }

    async Task<(int Deleted, int Gone, int Lost, int Unread)> ReportsAsync(DateTimeOffset now, CancellationToken cancel)
    {
        IReadOnlyList<FeedbackRecord> records;
        try
        {
            records = await reports.AllAsync(cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            log.LogWarning("Retention could not list the reports: {Failure}.", e.GetType().Name);
            return (0, 0, 0, 0);
        }
        if (records.Count == 0) return (0, 0, 0, 0);

        IGitHubRepository repository;
        try
        {
            repository = await github.OpenAsync(cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            log.LogWarning("Retention kept every report: GitHub could not be opened, {Failure}, GitHub status {Status}.", e.GetType().Name, (e as GitHubException)?.Status);
            return (0, 0, 0, records.Count);
        }

        // In token hash order, starting after the record the last run went through.
        var ordered = records.OrderBy(r => r.RowKey, StringComparer.Ordinal).ToList();
        string? cursor = null;
        try
        {
            cursor = await state.CursorAsync(cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            log.LogWarning("Retention starts at the first report: where the last run stopped could not be read, {Failure}.", e.GetType().Name);
        }
        var start = cursor is null ? 0 : Math.Max(0, ordered.FindIndex(r => string.CompareOrdinal(r.RowKey, cursor) > 0));

        int deleted = 0, gone = 0, lost = 0, unread = 0;
        bool? issuesOn = null;
        var repositoryAsked = false;
        // The last record gone through, which the next run starts after. A record left because
        // GitHub cannot be reached or is limiting is not gone through: the next run starts with it.
        string? last = null;
        try
        {
            for (var k = 0; k < ordered.Count; k++)
            {
                var record = ordered[(start + k) % ordered.Count];
                IssueRead read;
                try
                {
                    read = await repository.ReadIssueAsync(record.IssueNumber, cancel);
                    // Asked once a run, only when an issue reads as deleted, and not again when the ask failed.
                    if (read is { Issue: null, Status: 410 } && !repositoryAsked)
                    {
                        repositoryAsked = true;
                        issuesOn = await repository.IssuesEnabledAsync(cancel);
                    }
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    var status = (e as GitHubException)?.Status;
                    unread++;
                    if (status is 0 or 429)
                    {
                        // GitHub cannot be reached or is limiting: the rest are kept until
                        // tomorrow rather than asked for one by one.
                        var left = ordered.Count - k - 1;
                        log.LogWarning("Retention kept {Reference} and {Left} more: GitHub could not be asked, {Failure}, GitHub status {Status}.",
                            record.Reference, left, e.GetType().Name, status);
                        return (deleted, gone, lost, unread + left);
                    }
                    log.LogWarning("Retention kept {Reference}: GitHub could not be asked, {Failure}, GitHub status {Status}.", record.Reference, e.GetType().Name, status);
                    last = record.RowKey;
                    continue;
                }
                last = record.RowKey;

                var missing = read.Issue is null && read.Status is 404 or 301;
                if (!missing && record.MissingSince is not null)
                {
                    // Any other answer ends a run of 404 and 301.
                    record.MissingSince = null;
                    await MarkAsync(record, cancel);
                }

                var issueGone = false;
                var issueLost = false;
                if (missing)
                {
                    if (record.MissingSince is { } since && now - since >= MissingKept)
                    {
                        issueLost = true;
                    }
                    else
                    {
                        if (record.MissingSince is null)
                        {
                            record.MissingSince = now;
                            await MarkAsync(record, cancel);
                        }
                        unread++;
                        log.LogWarning("Retention kept {Reference}: GitHub does not show its issue, GitHub status {Status}, since {MissingSince}.", record.Reference, read.Status, record.MissingSince);
                        continue;
                    }
                }
                else if (read.Issue is null)
                {
                    if (read.Status != 410 || issuesOn != true)
                    {
                        unread++;
                        log.LogWarning("Retention kept {Reference}: GitHub does not show its issue, GitHub status {Status}, issues turned on {IssuesOn}.", record.Reference, read.Status, issuesOn);
                        continue;
                    }
                    issueGone = true;
                }
                else if (!ReportExpired(read.Issue, now)) continue;
                try
                {
                    await reports.DeleteAsync(record.RowKey, cancel);
                    if (issueGone) gone++; else if (issueLost) lost++; else deleted++;
                }
                catch (Exception e) when (e is not OperationCanceledException)
                {
                    log.LogWarning("Retention could not delete the record for {Reference}: {Failure}.", record.Reference, e.GetType().Name);
                }
            }
            return (deleted, gone, lost, unread);
        }
        finally
        {
            // Stored however the run ends, a cancelled one included, so the next starts after it.
            if (last is not null) await SaveCursorAsync(last);
        }
    }

    /// <summary>
    /// Stores the record's MissingSince over the record as read, by its ETag. When it was
    /// written meanwhile, the record is read again and MissingSince set on that, so the other
    /// write's fields (a reply's claim) are kept; a record deleted meanwhile is left gone. A
    /// failure, or a record written meanwhile three times running, is logged and the run goes
    /// on; the next run tries again.
    /// </summary>
    async Task MarkAsync(FeedbackRecord record, CancellationToken cancel)
    {
        var missingSince = record.MissingSince;
        try
        {
            var current = record;
            for (var attempt = 0; attempt < 3; attempt++)
            {
                current.MissingSince = missingSince;
                if (await reports.ReplaceAsync(current, cancel)) return;
                if (await reports.FindAsync(current.RowKey, cancel) is not { } again) return;
                current = again;
            }
            log.LogWarning("Retention could not store when {Reference}'s issue went missing: the record kept changing.", record.Reference);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            log.LogWarning("Retention could not store when {Reference}'s issue went missing: {Failure}.", record.Reference, e.GetType().Name);
        }
    }

    async Task SaveCursorAsync(string after)
    {
        try
        {
            // Not the run's token: a cancelled run still stores how far it got.
            await state.SaveCursorAsync(after, CancellationToken.None);
        }
        catch (Exception e)
        {
            log.LogWarning("Retention could not store where it stopped: {Failure}.", e.GetType().Name);
        }
    }

    async Task<int> ChallengesAsync(DateTimeOffset now, CancellationToken cancel)
    {
        var deleted = 0;
        try
        {
            foreach (var used in await attest.ChallengesAsync(cancel))
            {
                if (now - used.Expires < ChallengeKept) continue;
                await attest.DeleteChallengeAsync(used.RowKey, cancel);
                deleted++;
            }
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            log.LogWarning("Retention stopped deleting used challenges: {Failure}.", e.GetType().Name);
        }
        return deleted;
    }

    async Task<int> KeysAsync(DateTimeOffset now, CancellationToken cancel)
    {
        var deleted = 0;
        try
        {
            foreach (var key in await attest.KeysAsync(cancel))
            {
                var lastUsed = key.Timestamp ?? key.Created;
                if (now - lastUsed < KeyUnused) continue;
                if (await attest.DeleteKeyAsync(key, cancel)) deleted++;
            }
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            log.LogWarning("Retention stopped deleting unused keys: {Failure}.", e.GetType().Name);
        }
        return deleted;
    }

    async Task<int> CodesAsync(DateTimeOffset now, CancellationToken cancel)
    {
        try
        {
            return await state.DeleteExpiredCodesAsync(now, cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            log.LogWarning("Retention stopped deleting expired recovery codes: {Failure}.", e.GetType().Name);
            return 0;
        }
    }

    async Task<int> DeliveriesAsync(DateTimeOffset now, CancellationToken cancel)
    {
        try
        {
            return await state.DeleteDeliveriesAsync(now - DeliveryKept, cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            log.LogWarning("Retention stopped deleting webhook deliveries: {Failure}.", e.GetType().Name);
            return 0;
        }
    }
}
