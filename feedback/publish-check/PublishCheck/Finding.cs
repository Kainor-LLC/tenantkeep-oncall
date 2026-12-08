namespace Kainor.TenantKeep.PublishCheck;

/// <summary>
/// One thing found in the candidate public text. It never holds the matched text itself,
/// only where it is and a masked form, so nothing that prints a finding can print the match.
/// </summary>
public sealed record Finding(
    string Kind,
    string? Label,
    string Field,
    int Index,
    int Length,
    int Line,
    int Column,
    string Masked);

/// <summary>The candidate public text and what is known about who sent it.</summary>
public sealed record CheckInput(string Title, string Body, string? ReplyEmail);
