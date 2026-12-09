using System.Security.Cryptography;
using System.Text;

namespace Kainor.TenantKeep.FeedbackActions;

/// <summary>
/// The comments the workflows write on the private issue, and reading them back. Only comments
/// by the workflow's own account (github-actions[bot]) are read back as results or as the
/// workflow's record of a public issue: a person cannot write as that account. The one record a
/// person may write is Kainor's /published comment, for a public issue the workflow opened but
/// could not record (PublishFlow).
/// </summary>
public static class Comments
{
    public const string WorkflowLogin = "github-actions[bot]";

    public const string CleanMarker = "<!-- tenantkeep-feedback:publish-result clean sha256=";
    public const string BlockedMarker = "<!-- tenantkeep-feedback:publish-result blocked -->";
    public const string RefusedMarker = "<!-- tenantkeep-feedback:publish-refused -->";
    public const string PublishedMarker = "<!-- tenantkeep-feedback:published ";
    const string MarkerEnd = " -->";

    /// <summary>Kainor's record of a public issue by hand: a first line of /published, a space and the number.</summary>
    public const string PublishedCommand = "/published";

    public const string PublishLabel = "publish";
    public const string ConfirmLabel = "publish-confirm";
    public const string BlockedLabel = "publish-blocked";
    public const string PublishedLabel = "published";

    /// <summary>SHA-256 of the title, a zero character and the body, in UTF-8, as lower-case hex.</summary>
    public static string Hash(Candidate candidate) =>
        Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(candidate.Title + "\0" + candidate.Body)));

    public static string Clean(Candidate candidate, int privatePatterns) =>
        CleanMarker + Hash(candidate) + MarkerEnd + "\n" +
        "**Publish check: clean.** Nothing has been published. This is exactly what goes public when you add `" + ConfirmLabel + "`, " +
        "checked with the built-in checks and " + privatePatterns + " private patterns. A clean result only means the check found nothing: read it first.\n\n" +
        "**Title**\n\n" + IssueText.Fence(candidate.Title) + "\n\n" +
        "**Text**\n\n" + IssueText.Fence(candidate.Body) + "\n\n" +
        "The public issue will not name this one. To change the text, write a comment that starts with `/public` " +
        "(the title on the next line, then a blank line, then the text) and add `" + PublishLabel + "` again.\n";

    public static string Blocked(IReadOnlyList<CheckFinding> findings)
    {
        var lines = findings.Select(f =>
            $"{f.Field}, line {f.Line}, column {f.Column}: {f.Kind}{(f.Label is null ? "" : " (" + f.Label + ")")}, {f.Masked}");
        return BlockedMarker + "\n" +
            "**Publish check: blocked.** Nothing was published. Each finding is shown masked:\n\n" +
            IssueText.Fence(string.Join('\n', lines)) + "\n\n" +
            "Write the public text in a comment that starts with `/public` (the title on the next line, then a blank line, " +
            "then the text) and add `" + PublishLabel + "` again.\n";
    }

    public static string Refused(string reason) =>
        RefusedMarker + "\n**Not published.** " + reason + "\n";

    public static string Published(string publicRepository, int publicNumber) =>
        PublishedMarker + publicNumber + MarkerEnd + "\n" +
        "**Published** as `" + publicRepository + "#" + publicNumber + "`. The public issue does not name this one. " +
        "Its status comes back here as a `status:` label.\n";

    /// <summary>Whether the comment is the workflow's own.</summary>
    public static bool ByWorkflow(Comment comment) => comment.Login == WorkflowLogin;

    /// <summary>The latest publish result the workflow wrote, clean or blocked, or null.</summary>
    public static Comment? LatestResult(IReadOnlyList<Comment> comments) =>
        comments.Where(c => ByWorkflow(c) && (c.Body.StartsWith(CleanMarker, StringComparison.Ordinal) || c.Body.StartsWith(BlockedMarker, StringComparison.Ordinal)))
            .OrderBy(c => c.Created).ThenBy(c => c.Id).LastOrDefault();

    /// <summary>
    /// The hash in a clean result's marker and the title and text it shows, or null when the
    /// comment is not a clean result in the shape <see cref="Clean"/> writes.
    /// </summary>
    public static (string Hash, Candidate Shown)? ReadClean(string body)
    {
        var lines = IssueText.Normalize(body).Split('\n');
        if (!lines[0].StartsWith(CleanMarker, StringComparison.Ordinal) || !lines[0].EndsWith(MarkerEnd, StringComparison.Ordinal)) return null;
        var hash = lines[0][CleanMarker.Length..^MarkerEnd.Length];
        if (hash.Length != 64 || !hash.All(char.IsAsciiHexDigitLower)) return null;
        var i = Array.IndexOf(lines, "**Title**");
        if (i < 0) return null;
        i++;
        var title = IssueText.ReadFence(lines, ref i);
        if (title is null) return null;
        for (; i < lines.Length && lines[i] != "**Text**"; i++)
        {
            if (lines[i].Length != 0) return null;
        }
        if (i >= lines.Length) return null;
        i++;
        var text = IssueText.ReadFence(lines, ref i);
        if (text is null) return null;
        return (hash, new Candidate(title, text));
    }

    /// <summary>
    /// The public issue's number from the latest record of one, or null: the workflow's published
    /// comment, or a comment by Kainor (IssueText.IsKainor) whose first line is /published, a
    /// space and the number, written when the workflow opened the public issue but could not
    /// record it. The published marker in anyone else's comment is not a record.
    /// </summary>
    public static int? PublishedNumber(IReadOnlyList<Comment> comments)
    {
        foreach (var c in comments.OrderByDescending(c => c.Created).ThenByDescending(c => c.Id))
        {
            var first = IssueText.Normalize(c.Body).Split('\n')[0];
            string? digits = null;
            if (ByWorkflow(c) && first.StartsWith(PublishedMarker, StringComparison.Ordinal) && first.EndsWith(MarkerEnd, StringComparison.Ordinal))
            {
                digits = first[PublishedMarker.Length..^MarkerEnd.Length];
            }
            else if (IssueText.IsKainor(c) && first.TrimEnd().StartsWith(PublishedCommand + " ", StringComparison.Ordinal))
            {
                digits = first.TrimEnd()[(PublishedCommand.Length + 1)..].Trim();
            }
            if (digits is not null
                && int.TryParse(digits, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var number)
                && number > 0)
            {
                return number;
            }
        }
        return null;
    }
}
