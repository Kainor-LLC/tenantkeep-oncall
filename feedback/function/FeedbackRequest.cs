using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace Kainor.TenantKeep.Feedback;

/// <summary>The four kinds a person can send, each with its label in the private repository.</summary>
public enum FeedbackKind { Bug, Feature, Question, Security }

/// <summary>POST /feedback, as parsed and checked.</summary>
public sealed record SendRequest(FeedbackKind Kind, string Text, string? Report, string? Email, string Token);

/// <summary>
/// POST /feedback/threads/{ref}/reply, as parsed and checked. <paramref name="ReplyId"/> is the
/// phone's own random value for this one answer, the same on every try of it, so a try whose
/// answer was lost is not posted twice.
/// </summary>
public sealed record ReplyRequest(string Token, string Text, string ReplyId);

/// <summary>
/// The rules for what a request may carry, and how its parts are written into GitHub. The
/// limits are the plan's: text 5,000 characters as a person counts them (grapheme clusters, as
/// Swift's String.count does), a diagnostic report 200 KB.
/// </summary>
public static partial class FeedbackRequest
{
    /// <summary>The whole body. Above the fields' own limits, to allow for JSON's escapes.</summary>
    public const int BodyLimit = 1024 * 1024;
    public const int TextCharacters = 5_000;
    /// <summary>A second bound on text in UTF-16 units, so a text of 5,000 long clusters still fits in an issue.</summary>
    public const int TextUnits = 20_000;
    public const int ReportBytes = 200 * 1024;
    public const int EmailLength = 254;
    /// <summary>How many reply tokens one GET /feedback/threads may carry.</summary>
    public const int MaxTokens = 50;
    /// <summary>A report is posted in comments of at most this many UTF-16 units; GitHub refuses a body over 65,536.</summary>
    public const int CommentChunk = 60_000;

    public const string ReplyMarker = "<!-- tenantkeep-feedback:reply -->";
    public const string ReportMarker = "<!-- tenantkeep-feedback:report -->";
    public const string OrphanMarker = "<!-- tenantkeep-feedback:orphan -->";

    /// <summary>Posted on an issue whose record could not be stored: nobody can read replies to it.</summary>
    public const string OrphanNotStored = OrphanMarker + "\n**Held by nobody.** The service opened this issue but could not store its record, so no phone holds a reply token for it and replies here reach nobody. The app was told to try again, so the same report may follow as a new issue.\n";

    /// <summary>Posted on an issue whose reply token was stored for another issue first.</summary>
    public const string OrphanTokenTaken = OrphanMarker + "\n**Held by nobody.** Another send with the same reply token was stored first, so replies here reach nobody. This is most likely a duplicate of an issue opened at the same moment.\n";

    /// <summary>
    /// The problem, as an error code, or null with the request. A string JSON can carry but
    /// .NET cannot read (an unpaired surrogate escape) is a bad request, not a failure.
    /// </summary>
    public static (SendRequest? Request, string? Problem) ParseSend(byte[] body)
    {
        try
        {
            return ParseSendChecked(body);
        }
        catch (InvalidOperationException)
        {
            return (null, "bad_request");
        }
    }

    public static (ReplyRequest? Request, string? Problem) ParseReply(byte[] body)
    {
        try
        {
            return ParseReplyChecked(body);
        }
        catch (InvalidOperationException)
        {
            return (null, "bad_request");
        }
    }

    static (SendRequest? Request, string? Problem) ParseSendChecked(byte[] body)
    {
        if (!TryObject(body, out var root)) return (null, "bad_request");
        var kind = Str(root, "kind") switch
        {
            "bug" => FeedbackKind.Bug,
            "feature" => FeedbackKind.Feature,
            "question" => FeedbackKind.Question,
            "security" => FeedbackKind.Security,
            _ => (FeedbackKind?)null,
        };
        if (kind is null) return (null, "bad_request");
        if (CheckText(Str(root, "text")) is { } textProblem) return (null, textProblem);
        if (!ValidToken(Str(root, "token"))) return (null, "bad_request");
        var report = Str(root, "report");
        if (root.TryGetProperty("report", out var r) && r.ValueKind is not (JsonValueKind.String or JsonValueKind.Null)) return (null, "bad_request");
        if (report is { Length: 0 }) report = null;
        if (report is not null && Encoding.UTF8.GetByteCount(report) > ReportBytes) return (null, "report_too_large");
        var email = Str(root, "email")?.Trim();
        if (email is { Length: 0 }) email = null;
        if (email is not null && !ValidEmail(email)) return (null, "bad_email");
        return (new SendRequest(kind.Value, Str(root, "text")!, report, email, Str(root, "token")!), null);
    }

    static (ReplyRequest? Request, string? Problem) ParseReplyChecked(byte[] body)
    {
        if (!TryObject(body, out var root)) return (null, "bad_request");
        if (CheckText(Str(root, "text")) is { } textProblem) return (null, textProblem);
        if (!ValidToken(Str(root, "token"))) return (null, "bad_request");
        if (!ValidToken(Str(root, "replyId"))) return (null, "bad_request");
        return (new ReplyRequest(Str(root, "token")!, Str(root, "text")!, Str(root, "replyId")!), null);
    }

    /// <summary>
    /// POST /feedback/recover/start, <c>{"email"}</c>: the address trimmed, or the problem
    /// (bad_email, bad_request).
    /// </summary>
    public static (string? Email, string? Problem) ParseRecoverStart(byte[] body)
    {
        try
        {
            if (!TryObject(body, out var root)) return (null, "bad_request");
            var email = Str(root, "email")?.Trim();
            if (string.IsNullOrEmpty(email) || !ValidEmail(email)) return (null, "bad_email");
            return (email, null);
        }
        catch (InvalidOperationException)
        {
            return (null, "bad_request");
        }
    }

    /// <summary>
    /// POST /feedback/recover/finish, <c>{"email","code"}</c>: the address trimmed and the code,
    /// six ASCII digits, or the problem (bad_email, bad_request).
    /// </summary>
    public static (string? Email, string? Code, string? Problem) ParseRecoverFinish(byte[] body)
    {
        try
        {
            if (!TryObject(body, out var root)) return (null, null, "bad_request");
            var email = Str(root, "email")?.Trim();
            if (string.IsNullOrEmpty(email) || !ValidEmail(email)) return (null, null, "bad_email");
            var code = Str(root, "code");
            if (code is null || code.Length != RecoveryHandler.CodeDigits || !code.All(char.IsAsciiDigit)) return (null, null, "bad_request");
            return (email, code, null);
        }
        catch (InvalidOperationException)
        {
            return (null, null, "bad_request");
        }
    }

    /// <summary>
    /// POST /feedback/attest: the key ID, the challenge and the attestation object, each a
    /// string; null when one is missing or the body is not a JSON object. Their content is
    /// App Attest's to check.
    /// </summary>
    public static AttestationInput? ParseAttest(byte[] body)
    {
        try
        {
            if (!TryObject(body, out var root)) return null;
            var (keyId, challenge, attestation) = (Str(root, "keyId"), Str(root, "challenge"), Str(root, "attestation"));
            return keyId is { Length: > 0 } && challenge is { Length: > 0 } && attestation is { Length: > 0 } ? new AttestationInput(keyId, challenge, attestation) : null;
        }
        catch (InvalidOperationException)
        {
            return null;
        }
    }

    /// <summary>The tokens in the X-Feedback-Tokens header, comma separated, or null when the header is not acceptable.</summary>
    public static IReadOnlyList<string>? ParseTokens(string? header)
    {
        if (string.IsNullOrWhiteSpace(header)) return null;
        var tokens = header.Split(',', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).Distinct(StringComparer.Ordinal).ToList();
        if (tokens.Count is 0 or > MaxTokens || !tokens.All(ValidToken)) return null;
        return tokens;
    }

    /// <summary>TK- and digits, as the service hands out; GitHub's issue number, or null.</summary>
    public static int? IssueFromReference(string? reference) =>
        reference is not null && ReferencePattern().IsMatch(reference) && int.TryParse(reference.AsSpan(3), NumberStyles.None, CultureInfo.InvariantCulture, out var n) && n > 0 ? n : null;

    public static string Reference(int issue) => "TK-" + issue.ToString(CultureInfo.InvariantCulture);

    /// <summary>
    /// A reply token is the phone's own random value, base64url, at least 256 bits. Only its
    /// SHA-256 is kept.
    /// </summary>
    public static bool ValidToken(string? token) => token is not null && TokenPattern().IsMatch(token);

    public static string TokenHash(string token) => Convert.ToHexStringLower(SHA256.HashData(Encoding.UTF8.GetBytes(token)));

    /// <summary>
    /// HMAC-SHA256 under the service's key of the address trimmed and lowercased, so the same
    /// address typed with other capitals finds the same records in recovery.
    /// </summary>
    public static string EmailHmac(byte[] key, string email) =>
        Convert.ToHexStringLower(HMACSHA256.HashData(key, Encoding.UTF8.GetBytes(email.Trim().ToLowerInvariant())));

    static string? CheckText(string? text)
    {
        if (text is null || string.IsNullOrWhiteSpace(text)) return "bad_request";
        if (text.Length > TextUnits || new StringInfo(text).LengthInTextElements > TextCharacters) return "text_too_long";
        return null;
    }

    static bool ValidEmail(string email)
    {
        if (email.Length > EmailLength) return false;
        if (email.Any(c => char.IsWhiteSpace(c) || char.IsControl(c) || c == '`')) return false;
        var at = email.IndexOf('@');
        if (at <= 0 || at != email.LastIndexOf('@') || at == email.Length - 1) return false;
        var domain = email[(at + 1)..];
        return domain.Contains('.') && !domain.StartsWith('.') && !domain.EndsWith('.');
    }

    static bool TryObject(byte[] body, out JsonElement root)
    {
        root = default;
        try
        {
            using var document = JsonDocument.Parse(body);
            if (document.RootElement.ValueKind != JsonValueKind.Object) return false;
            root = document.RootElement.Clone();
            return true;
        }
        catch (JsonException)
        {
            return false;
        }
    }

    static string? Str(JsonElement root, string name) =>
        root.TryGetProperty(name, out var value) && value.ValueKind == JsonValueKind.String ? value.GetString() : null;

    // Writing into GitHub. Everything a person sent goes inside a fence longer than any run of
    // backticks in it, so it shows as sent and cannot become markup: no @mention notifies
    // anyone, no #number links, no heading or image is added to the issue.

    public static string KindLabel(FeedbackKind kind) => kind switch
    {
        FeedbackKind.Bug => "bug",
        FeedbackKind.Feature => "feature",
        FeedbackKind.Question => "question",
        _ => "security",
    };

    static string KindWords(FeedbackKind kind) => kind switch
    {
        FeedbackKind.Bug => "Bug",
        FeedbackKind.Feature => "Feature request",
        FeedbackKind.Question => "Question",
        _ => "Security problem",
    };

    public const int TitleCharacters = 80;
    /// <summary>A second bound on the first line in UTF-16 units: GitHub refuses a title over 256, and a character can be many units.</summary>
    public const int TitleUnits = 200;

    /// <summary>The kind, then the text's first line, cut to 80 characters and 200 UTF-16 units.</summary>
    public static string Title(SendRequest request)
    {
        var first = request.Text.Trim().Split('\n')[0].Trim();
        if (new StringInfo(first).LengthInTextElements > TitleCharacters || first.Length > TitleUnits)
        {
            var cut = new StringBuilder();
            var elements = StringInfo.GetTextElementEnumerator(first);
            var count = 0;
            while (elements.MoveNext() && count < TitleCharacters - 1 && cut.Length + elements.GetTextElement().Length < TitleUnits)
            {
                cut.Append(elements.GetTextElement());
                count++;
            }
            first = cut + "…";
        }
        return KindWords(request.Kind) + ": " + first;
    }

    public static string IssueBody(SendRequest request)
    {
        var body = new StringBuilder();
        body.Append("Sent from the TenantKeep app. Everything below was written by the person who sent it.\n\n");
        body.Append("### Kind\n\n").Append(KindWords(request.Kind)).Append("\n\n");
        body.Append("### Text\n\n").Append(Fence(request.Text)).Append("\n\n");
        body.Append("### Reply Email\n\n").Append(request.Email is null ? "None given." : Fence(request.Email)).Append("\n\n");
        body.Append("### Diagnostic Report\n\n").Append(request.Report is null ? "Not attached." : "In the comments below.").Append('\n');
        return body.ToString();
    }

    /// <summary>The report in comments of at most <see cref="CommentChunk"/> UTF-16 units, never splitting a surrogate pair.</summary>
    public static IReadOnlyList<string> ReportComments(string report)
    {
        var parts = new List<string>();
        for (var start = 0; start < report.Length;)
        {
            var length = Math.Min(CommentChunk, report.Length - start);
            if (start + length < report.Length && char.IsHighSurrogate(report[start + length - 1])) length--;
            parts.Add(report.Substring(start, length));
            start += length;
        }
        return [.. parts.Select((part, i) => ReportMarker + "\n### Diagnostic Report" + (parts.Count > 1 ? $" ({i + 1} of {parts.Count})" : "") + "\n\n" + Fence(part) + "\n")];
    }

    /// <summary>
    /// The comment for a reply: the marker, then, when the reply came with one, a hidden line
    /// with the SHA-256 of its reply ID (never the ID), by which a second try is recognized.
    /// </summary>
    public static string ReplyBody(string text, string? replyId = null) =>
        ReplyMarker + "\n" + (replyId is null ? "" : ReplyIdLine(replyId) + "\n") + "**Reply from the app**\n\n" + Fence(text) + "\n";

    const string ReplyIdPrefix = "<!-- tenantkeep-feedback:reply-id ";
    const string ReplyIdSuffix = " -->";

    static string ReplyIdLine(string replyId) => ReplyIdPrefix + TokenHash(replyId) + ReplyIdSuffix;

    /// <summary>The reply ID's hash a reply the service posted carries, or null when the body has none.</summary>
    public static string? ReplyIdHash(string body)
    {
        if (!body.StartsWith(ReplyMarker, StringComparison.Ordinal)) return null;
        var lines = body.Replace("\r\n", "\n").Split('\n');
        if (lines.Length < 2 || !lines[1].StartsWith(ReplyIdPrefix, StringComparison.Ordinal) || !lines[1].EndsWith(ReplyIdSuffix, StringComparison.Ordinal)) return null;
        var hash = lines[1][ReplyIdPrefix.Length..^ReplyIdSuffix.Length];
        return hash.Length == 64 && hash.All(char.IsAsciiHexDigitLower) ? hash : null;
    }

    /// <summary>Whether a reply with this reply ID is among the comments the service posted itself.</summary>
    public static bool ReplyPosted(IEnumerable<GitHubComment> comments, long appId, string replyId)
    {
        var hash = TokenHash(replyId);
        return comments.Any(c => c.ViaAppId == appId && ReplyIdHash(c.Body) == hash);
    }

    /// <summary>The text of a reply the service posted, or null when the body is not one.</summary>
    public static string? ReplyText(string body)
    {
        if (!body.StartsWith(ReplyMarker, StringComparison.Ordinal)) return null;
        var lines = body.Replace("\r\n", "\n").Split('\n');
        var open = Array.FindIndex(lines, l => l.StartsWith("```", StringComparison.Ordinal));
        if (open < 0) return null;
        var fence = new string('`', lines[open].TakeWhile(c => c == '`').Count());
        var close = Array.FindLastIndex(lines, l => l == fence);
        return close > open ? string.Join("\n", lines[(open + 1)..close]) : null;
    }

    internal static string Fence(string content)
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

    [GeneratedRegex("^[A-Za-z0-9_-]{43,128}$")]
    private static partial Regex TokenPattern();

    [GeneratedRegex("^TK-[0-9]{1,9}$", RegexOptions.IgnoreCase)]
    private static partial Regex ReferencePattern();
}
