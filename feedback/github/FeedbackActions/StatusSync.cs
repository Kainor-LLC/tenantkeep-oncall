namespace Kainor.TenantKeep.FeedbackActions;

/// <summary>What a private issue's status should be: a status label, none (Received), or unknown (leave it alone).</summary>
public sealed record StatusDecision(bool Known, string? Label)
{
    public static readonly StatusDecision Received = new(true, null);
    public static readonly StatusDecision Unknown = new(false, null);
    public static StatusDecision Of(string label) => new(true, label);
}

/// <summary>
/// From a public issue's state, Project Status and labels to the status label on the private
/// issue, which the feedback service reads for the app (FeedbackHandler.Status): none is
/// Received, then status:planned, status:in-progress, status:done and status:wont-do.
/// </summary>
public static class StatusMap
{
    public const string Planned = "status:planned";
    public const string InProgress = "status:in-progress";
    public const string Done = "status:done";
    public const string WontDo = "status:wont-do";

    public static readonly IReadOnlyList<string> Labels = [Planned, InProgress, Done, WontDo];

    /// <summary>The Project's Status options (SETUP.md): Backlog is Received. An option not listed is unknown.</summary>
    public static StatusDecision FromProjectStatus(string name) =>
        name.Trim().Replace('’', '\'').ToLowerInvariant() switch
        {
            "backlog" => StatusDecision.Received,
            "planned" => StatusDecision.Of(Planned),
            "in progress" => StatusDecision.Of(InProgress),
            "done" => StatusDecision.Of(Done),
            "won't do" => StatusDecision.Of(WontDo),
            _ => StatusDecision.Unknown,
        };

    /// <summary>
    /// A closed issue first, as the service reads one: Won't do when closed as not planned, or
    /// with Won't do as its Project Status or label; Done otherwise. Then the Project's Status,
    /// when the issue is in the Project with one. Then the public issue's own status labels, in
    /// the service's order (done, won't do, in progress, planned). Then Received.
    /// </summary>
    public static StatusDecision Decide(PublicIssueState state)
    {
        bool Has(string label) => state.Labels.Any(l => string.Equals(l, label, StringComparison.OrdinalIgnoreCase));
        var project = state.ProjectStatus is null ? null : FromProjectStatus(state.ProjectStatus);
        if (state.Closed)
        {
            var wontDo = state.StateReason == "not_planned" || project?.Label == WontDo || Has(WontDo);
            return StatusDecision.Of(wontDo ? WontDo : Done);
        }
        if (project is not null) return project;
        foreach (var label in new[] { Done, WontDo, InProgress, Planned })
        {
            if (Has(label)) return StatusDecision.Of(label);
        }
        return StatusDecision.Received;
    }
}

/// <summary>
/// The scheduled status sync. For every private issue labelled published, the public issue's
/// number from the workflow's own record, the public issue's state, and the matching status
/// label set on the private issue, the other status labels taken off. An issue whose public one
/// is gone, or whose Status is not one SETUP.md lists, is left as it is. The log has counts only.
/// </summary>
public sealed class StatusSync(IRepository privateRepository, IRepository publicRepository, int? projectNumber, TextWriter log)
{
    public sealed record Counts(int Checked, int Changed, int Missing, int Unknown, int Failed);

    public async Task<Counts> RunAsync()
    {
        int seen = 0, changed = 0, missing = 0, unknown = 0, failed = 0;
        foreach (var issue in await privateRepository.IssuesWithLabelAsync(Comments.PublishedLabel))
        {
            seen++;
            try
            {
                var publicNumber = Comments.PublishedNumber(await privateRepository.CommentsAsync(issue.Number));
                if (publicNumber is null)
                {
                    missing++;
                    continue;
                }
                var state = await publicRepository.StateAsync(publicNumber.Value, projectNumber);
                if (state is null)
                {
                    missing++;
                    continue;
                }
                var decision = StatusMap.Decide(state);
                if (!decision.Known)
                {
                    unknown++;
                    continue;
                }
                var have = issue.Labels.Where(l => StatusMap.Labels.Contains(l, StringComparer.OrdinalIgnoreCase)).ToList();
                var remove = have.Where(l => !string.Equals(l, decision.Label, StringComparison.OrdinalIgnoreCase)).ToList();
                var add = decision.Label is not null && !have.Contains(decision.Label, StringComparer.OrdinalIgnoreCase);
                if (remove.Count == 0 && !add) continue;
                if (add) await privateRepository.AddLabelsAsync(issue.Number, [decision.Label!]);
                foreach (var label in remove) await privateRepository.RemoveLabelAsync(issue.Number, label);
                changed++;
            }
            catch (GitHubException)
            {
                failed++;
            }
        }
        var counts = new Counts(seen, changed, missing, unknown, failed);
        log.WriteLine($"Status sync checked={counts.Checked} changed={counts.Changed} missing={counts.Missing} unknown={counts.Unknown} failed={counts.Failed}");
        return counts;
    }
}
