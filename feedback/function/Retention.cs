using Microsoft.Extensions.Logging;

namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// What the service deletes, once a day (FEEDBACK-PLAN.md, decision 2, Connor 2026-12-07):
///
/// - a report's record (the token hash, the email HMAC, the issue number and reference, and
///   the push address once F7 adds one, all in its one row) 90 days after its private issue
///   was closed, by GitHub's closed_at. An open issue's record is never deleted, so a
///   reopened issue keeps its record, and its 90 days start again when it is closed again.
///   A record whose issue GitHub cannot be asked about is kept: a failure deletes nothing.
///   When GitHub cannot be reached or is limiting, the records not yet asked about are kept
///   too, until the next run.
///   A record whose issue GitHub says was deleted (410) is deleted at once, as the issue it
///   maps to is gone, but only once GitHub has also said, in the same run, that the repository
///   answers at its configured name with issues turned on, since a repository with issues
///   turned off answers 410 for every issue. A record whose issue GitHub answers 404 (which a
///   wrong repository or a lost access also answers) or 301 (which a renamed repository also
///   answers) is kept and logged every run, so a misconfiguration deletes nothing;
/// - a used challenge a day after it expired, when it can no longer be taken anyway;
/// - an App Attest key no assertion has used for 180 days (the table's Timestamp, written by
///   every counter update), unless one uses it while the run is deciding.
///
/// The private issue itself is never deleted here; that is Connor's.
/// </summary>
public sealed class Retention(IFeedbackStore reports, IAttestStore attest, IGitHub github, TimeProvider time, ILogger<Retention> log)
{
    public static readonly TimeSpan AfterClose = TimeSpan.FromDays(90);
    public static readonly TimeSpan ChallengeKept = TimeSpan.FromDays(1);
    public static readonly TimeSpan KeyUnused = TimeSpan.FromDays(180);

    /// <summary>
    /// How many of each were deleted (<paramref name="Gone"/>: reports whose issue was deleted),
    /// and how many reports were kept because GitHub could not be asked or did not show the issue.
    /// </summary>
    public sealed record Outcome(int Reports, int Unread, int Challenges, int Keys, int Gone = 0);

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
        var (deleted, gone, unread) = await ReportsAsync(now, cancel);
        var challenges = await ChallengesAsync(now, cancel);
        var keys = await KeysAsync(now, cancel);
        // Counts only: one line a day that says the run happened and what it did.
        log.LogInformation("Retention reports={Reports} gone={Gone} unread={Unread} challenges={Challenges} keys={Keys}",
            deleted, gone, unread, challenges, keys);
        return new Outcome(deleted, unread, challenges, keys, gone);
    }

    async Task<(int Deleted, int Gone, int Unread)> ReportsAsync(DateTimeOffset now, CancellationToken cancel)
    {
        IReadOnlyList<FeedbackRecord> records;
        try
        {
            records = await reports.AllAsync(cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            log.LogWarning("Retention could not list the reports: {Failure}.", e.GetType().Name);
            return (0, 0, 0);
        }
        if (records.Count == 0) return (0, 0, 0);

        IGitHubRepository repository;
        try
        {
            repository = await github.OpenAsync(cancel);
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            log.LogWarning("Retention kept every report: GitHub could not be opened, {Failure}, GitHub status {Status}.", e.GetType().Name, (e as GitHubException)?.Status);
            return (0, 0, records.Count);
        }

        int deleted = 0, gone = 0, unread = 0;
        bool? issuesOn = null;
        for (var i = 0; i < records.Count; i++)
        {
            var record = records[i];
            IssueRead read;
            try
            {
                read = await repository.ReadIssueAsync(record.IssueNumber, cancel);
                // Asked once a run, and only when an issue reads as deleted.
                if (read is { Issue: null, Status: 410 }) issuesOn ??= await repository.IssuesEnabledAsync(cancel);
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                var status = (e as GitHubException)?.Status;
                unread++;
                if (status is 0 or 429)
                {
                    // GitHub cannot be reached or is limiting: the rest are kept until
                    // tomorrow rather than asked for one by one.
                    log.LogWarning("Retention kept {Reference} and {Left} more: GitHub could not be asked, {Failure}, GitHub status {Status}.",
                        record.Reference, records.Count - i - 1, e.GetType().Name, status);
                    return (deleted, gone, unread + records.Count - i - 1);
                }
                log.LogWarning("Retention kept {Reference}: GitHub could not be asked, {Failure}, GitHub status {Status}.", record.Reference, e.GetType().Name, status);
                continue;
            }
            var issueGone = false;
            if (read.Issue is null)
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
                if (issueGone) gone++; else deleted++;
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                log.LogWarning("Retention could not delete the record for {Reference}: {Failure}.", record.Reference, e.GetType().Name);
            }
        }
        return (deleted, gone, unread);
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
}
