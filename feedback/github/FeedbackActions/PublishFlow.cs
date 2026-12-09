namespace Kainor.TenantKeep.FeedbackActions;

/// <summary>
/// The publish workflow's two steps on a private issue.
///
/// publish: build the candidate public text, run the check, and comment with the result: each
/// finding masked and the label publish-blocked, or the exact text that would go public.
///
/// confirm: build the candidate again, require it to be byte for byte the text the latest clean
/// result showed, run the check again, then open the public issue, and record its number on the
/// private issue only. The public issue never names the private one.
///
/// Both refuse a security issue, and both take their own label off afterwards so it can be added
/// again. What they write to the log is the issue number and the outcome, never any text.
/// </summary>
public sealed class PublishFlow(IRepository privateRepository, IRepository? publicRepository, IPublishCheck check, TextWriter log)
{
    public const string SecurityRefusal = "This is a security report. Security reports are never published.";

    public async Task PublishAsync(int number)
    {
        try
        {
            await PublishCoreAsync(number);
        }
        finally
        {
            await privateRepository.RemoveLabelAsync(number, Comments.PublishLabel);
        }
    }

    public async Task ConfirmAsync(int number)
    {
        try
        {
            await ConfirmCoreAsync(number);
        }
        finally
        {
            await privateRepository.RemoveLabelAsync(number, Comments.ConfirmLabel);
        }
    }

    async Task PublishCoreAsync(int number)
    {
        var issue = await privateRepository.GetIssueAsync(number) ?? throw new GitHubException(404, "The issue was not found.");
        if (IssueText.IsSecurity(issue))
        {
            await RefuseAsync(number, SecurityRefusal, "security");
            return;
        }
        var comments = await privateRepository.CommentsAsync(number);
        if (Comments.PublishedNumber(comments) is { } already)
        {
            await RefuseAsync(number, "It is already published, as public issue " + already + ".", "already published");
            return;
        }
        var (candidate, replyEmail, problem) = IssueText.Build(issue, comments);
        if (candidate is null)
        {
            await RefuseAsync(number, problem!, "no text");
            return;
        }
        var outcome = check.Run(candidate, replyEmail);
        if (outcome.Error is not null)
        {
            await RefuseAsync(number, "The check could not run: " + outcome.Error, "check failed");
            throw new InvalidOperationException("The check could not run.");
        }
        if (!outcome.Clean)
        {
            await privateRepository.AddCommentAsync(number, Comments.Blocked(outcome.Findings));
            await privateRepository.AddLabelsAsync(number, [Comments.BlockedLabel]);
            log.WriteLine($"Issue {number}: blocked, {outcome.Findings.Count} findings.");
            return;
        }
        await privateRepository.AddCommentAsync(number, Comments.Clean(candidate, outcome.PrivatePatterns));
        await privateRepository.RemoveLabelAsync(number, Comments.BlockedLabel);
        log.WriteLine($"Issue {number}: clean, waiting for {Comments.ConfirmLabel}.");
    }

    async Task ConfirmCoreAsync(int number)
    {
        if (publicRepository is null) throw new InvalidOperationException("No public repository is configured.");
        if (string.Equals(publicRepository.FullName, privateRepository.FullName, StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException("The public repository is the private one.");
        }
        var issue = await privateRepository.GetIssueAsync(number) ?? throw new GitHubException(404, "The issue was not found.");
        if (IssueText.IsSecurity(issue))
        {
            await RefuseAsync(number, SecurityRefusal, "security");
            return;
        }
        var comments = await privateRepository.CommentsAsync(number);
        if (Comments.PublishedNumber(comments) is { } already)
        {
            await RefuseAsync(number, "It is already published, as public issue " + already + ".", "already published");
            return;
        }
        var latest = Comments.LatestResult(comments);
        var shown = latest is null ? null : Comments.ReadClean(latest.Body);
        if (shown is null)
        {
            await RefuseAsync(number, "The latest publish check is not a clean one. Add `" + Comments.PublishLabel + "` first.", "no clean result");
            return;
        }
        var (candidate, replyEmail, problem) = IssueText.Build(issue, comments);
        if (candidate is null)
        {
            await RefuseAsync(number, problem!, "no text");
            return;
        }
        var (hash, text) = shown.Value;
        if (!string.Equals(candidate.Title, text.Title, StringComparison.Ordinal)
            || !string.Equals(candidate.Body, text.Body, StringComparison.Ordinal)
            || !string.Equals(Comments.Hash(candidate), hash, StringComparison.Ordinal))
        {
            await RefuseAsync(number, "The text is not the one the latest clean check showed: it changed since. Add `" + Comments.PublishLabel + "` again.", "text changed");
            return;
        }
        var outcome = check.Run(candidate, replyEmail);
        if (outcome.Error is not null)
        {
            await RefuseAsync(number, "The check could not run: " + outcome.Error, "check failed");
            throw new InvalidOperationException("The check could not run.");
        }
        if (!outcome.Clean)
        {
            await privateRepository.AddCommentAsync(number, Comments.Blocked(outcome.Findings));
            await privateRepository.AddLabelsAsync(number, [Comments.BlockedLabel]);
            log.WriteLine($"Issue {number}: blocked at confirm, {outcome.Findings.Count} findings.");
            return;
        }
        var publicNumber = await publicRepository.CreateIssueAsync(candidate.Title, candidate.Body);
        // From here the public issue exists. If recording it fails, the log names its number and
        // how to record it by hand: a comment by Kainor whose first line is /published and the
        // number, which Comments.PublishedNumber reads, so a second confirm is refused and the
        // status sync finds it once the issue has the label published (SETUP.md, 13).
        log.WriteLine($"Issue {number}: opened public issue {publicNumber}.");
        try
        {
            await privateRepository.AddCommentAsync(number, Comments.Published(publicRepository.FullName, publicNumber));
            await privateRepository.AddLabelsAsync(number, [Comments.PublishedLabel]);
        }
        catch
        {
            log.WriteLine($"Issue {number}: public issue {publicNumber} is open but not recorded here. Comment {Comments.PublishedCommand} {publicNumber} on the issue and add the label {Comments.PublishedLabel}.");
            throw;
        }
        await privateRepository.RemoveLabelAsync(number, Comments.BlockedLabel);
    }

    async Task RefuseAsync(int number, string reason, string logWord)
    {
        await privateRepository.AddCommentAsync(number, Comments.Refused(reason));
        log.WriteLine($"Issue {number}: refused ({logWord}).");
    }
}
