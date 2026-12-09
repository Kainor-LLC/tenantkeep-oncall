namespace Kainor.TenantKeep.FeedbackActions;

/// <summary>The exact title and body a public issue would be opened with.</summary>
public sealed record Candidate(string Title, string Body);

/// <summary>What the service wrote into a private issue: the kind, the person's text and the reply email.</summary>
public sealed record PersonsReport(string Kind, string Text, string? ReplyEmail);

/// <summary>
/// Reading the private issue the feedback service opened (feedback/function, FeedbackRequest.IssueBody)
/// and building the candidate public text from it.
///
/// What can go public is a title and a text: by default the issue's title and the person's text,
/// or the latest comment by Kainor (an owner or member of the organization, not posted through an
/// app) that starts with /public. Never the diagnostic report, the reply email, any other comment,
/// or anything from a security issue.
/// </summary>
public static class IssueText
{
    /// <summary>The words the service writes under "### Kind" for a security report.</summary>
    public const string SecurityKindWords = "Security problem";

    public const string SecurityLabel = "security";

    public const string PublicCommand = "/public";

    /// <summary>
    /// The kind, text and reply email from the service's issue body, or null when the body is not
    /// in the service's shape. The person's words are only ever inside a fence longer than any run
    /// of backticks in them, so the headings are read in order and a heading inside the person's
    /// text is never taken for one.
    /// </summary>
    public static PersonsReport? ParseServiceBody(string? body)
    {
        if (body is null) return null;
        var lines = Normalize(body).Split('\n');
        var i = 0;

        if (!SkipTo(lines, ref i, "### Kind")) return null;
        var kind = NextNonBlank(lines, ref i);
        if (kind is null) return null;
        i++;

        if (!SkipTo(lines, ref i, "### Text")) return null;
        var text = ReadFence(lines, ref i);
        if (text is null) return null;

        if (!SkipTo(lines, ref i, "### Reply Email")) return null;
        var emailLine = NextNonBlank(lines, ref i);
        string? email;
        if (emailLine is null) return null;
        if (emailLine == "None given.")
        {
            email = null;
        }
        else
        {
            email = ReadFence(lines, ref i)?.Trim();
            if (email is null) return null;
        }
        return new PersonsReport(kind.Trim(), text, email);
    }

    /// <summary>Whether a comment author is Kainor: an owner or member, not posted through an app (as the service's IsKainorReply).</summary>
    public static bool IsKainor(Comment comment) =>
        !comment.ViaApp && comment.Association is "OWNER" or "MEMBER";

    /// <summary>
    /// A /public comment's title and text: the first line exactly /public, the second line the
    /// title, the third line blank, and every line after it the text, as written. Line endings
    /// are read as line feeds. Null with a problem when the comment is a /public one that is not
    /// in that shape.
    /// </summary>
    public static (Candidate? Candidate, string? Problem) ParsePublicComment(string body)
    {
        var lines = Normalize(body).Split('\n');
        if (lines.Length < 2 || lines[0].TrimEnd() != PublicCommand)
        {
            return (null, "The latest /public comment needs the title on its second line.");
        }
        var title = lines[1].Trim();
        if (title.Length == 0)
        {
            return (null, "The latest /public comment needs the title on its second line.");
        }
        if (lines.Length > 2 && lines[2].Trim().Length != 0)
        {
            return (null, "The latest /public comment needs a blank line after the title.");
        }
        var text = lines.Length > 3 ? string.Join('\n', lines[3..]) : "";
        return (new Candidate(title, text), null);
    }

    /// <summary>Whether a comment is a /public instruction: its first line is /public.</summary>
    public static bool IsPublicCommand(string body)
    {
        var first = Normalize(body).Split('\n')[0].TrimEnd();
        return first == PublicCommand;
    }

    /// <summary>Whether the issue is a security report, by its label or by the kind the service wrote.</summary>
    public static bool IsSecurity(Issue issue)
    {
        if (issue.Labels.Any(l => string.Equals(l, SecurityLabel, StringComparison.OrdinalIgnoreCase))) return true;
        var report = ParseServiceBody(issue.Body);
        return report is not null && string.Equals(report.Kind, SecurityKindWords, StringComparison.OrdinalIgnoreCase);
    }

    /// <summary>
    /// The candidate public text and the reporter's email (for the check only, never published),
    /// or a problem to tell Connor. The person's text goes public inside a fence, as the service
    /// writes it into the private issue, so it cannot become markup there: no @mention notifies
    /// anyone and no #number links. A /public text is Connor's and goes public as he wrote it,
    /// also on an issue not in the service's shape (opened or edited by hand), which then has no
    /// reply email for the check and is known as a security report by its label only.
    /// </summary>
    public static (Candidate? Candidate, string? ReplyEmail, string? Problem) Build(Issue issue, IReadOnlyList<Comment> comments)
    {
        var report = ParseServiceBody(issue.Body);
        var latest = comments.Where(c => IsKainor(c) && IsPublicCommand(c.Body)).OrderBy(c => c.Created).ThenBy(c => c.Id).LastOrDefault();
        if (latest is not null)
        {
            var (candidate, problem) = ParsePublicComment(latest.Body);
            return (candidate, report?.ReplyEmail, problem);
        }
        if (report is null)
        {
            return (null, null, "This issue is not in the shape the feedback service writes, so the person's text could not be found. To publish it, write the public text in a comment that starts with /public (the title on the next line, then a blank line, then the text) and add publish again.");
        }
        return (new Candidate(Normalize(issue.Title).Trim(), Fence(report.Text)), report.ReplyEmail, null);
    }

    /// <summary>A fence longer than any run of backticks in the content, as the service writes one.</summary>
    public static string Fence(string content)
    {
        var longest = 0;
        var run = 0;
        foreach (var c in content)
        {
            run = c == '`' ? run + 1 : 0;
            longest = Math.Max(longest, run);
        }
        var fence = new string('`', Math.Max(3, longest + 1));
        return fence + "text\n" + content + "\n" + fence;
    }

    /// <summary>The content of the fence starting at the next non-blank line, or null; i is left after the closing fence.</summary>
    public static string? ReadFence(string[] lines, ref int i)
    {
        var open = NextNonBlank(lines, ref i);
        if (open is null || !open.EndsWith("text", StringComparison.Ordinal)) return null;
        var ticks = open[..^"text".Length];
        if (ticks.Length < 3 || ticks.Any(c => c != '`')) return null;
        var content = new List<string>();
        for (i++; i < lines.Length; i++)
        {
            if (lines[i] == ticks)
            {
                i++;
                return string.Join('\n', content);
            }
            content.Add(lines[i]);
        }
        return null;
    }

    public static string Normalize(string text) => text.Replace("\r\n", "\n");

    static bool SkipTo(string[] lines, ref int i, string heading)
    {
        for (; i < lines.Length; i++)
        {
            if (lines[i].TrimEnd() == heading)
            {
                i++;
                return true;
            }
        }
        return false;
    }

    static string? NextNonBlank(string[] lines, ref int i)
    {
        for (; i < lines.Length; i++)
        {
            if (lines[i].Trim().Length != 0) return lines[i];
        }
        return null;
    }
}
