namespace Kainor.TenantKeep.FeedbackActions.Tests;

/// <summary>The status mapping, and the sync run over in-memory repositories.</summary>
public sealed class StatusSyncTests
{
    const int Project = 3;
    readonly FakeRepository _private = new("Kainor-LLC/tenantkeep-feedback-private");
    readonly FakeRepository _public = new("Kainor-LLC/tenantkeep-feedback");
    readonly StringWriter _log = new();

    [Theory]
    [InlineData(false, null, null, "", true, null)]
    [InlineData(false, null, "Backlog", "", true, null)]
    [InlineData(false, null, "Planned", "", true, StatusMap.Planned)]
    [InlineData(false, null, "In progress", "", true, StatusMap.InProgress)]
    [InlineData(false, null, "in Progress", "", true, StatusMap.InProgress)]
    [InlineData(false, null, "Done", "", true, StatusMap.Done)]
    [InlineData(false, null, "Won't do", "", true, StatusMap.WontDo)]
    [InlineData(false, null, "Won’t do", "", true, StatusMap.WontDo)]
    [InlineData(false, null, "Triage", "", false, null)]
    [InlineData(false, null, null, "status:planned", true, StatusMap.Planned)]
    [InlineData(false, null, null, "status:planned,status:in-progress", true, StatusMap.InProgress)]
    [InlineData(false, null, null, "Status:Done,status:wont-do", true, StatusMap.Done)]
    [InlineData(false, null, "Planned", "status:done", true, StatusMap.Planned)]
    [InlineData(false, null, "Backlog", "status:done", true, null)]
    [InlineData(true, "completed", null, "", true, StatusMap.Done)]
    [InlineData(true, null, "In progress", "", true, StatusMap.Done)]
    [InlineData(true, "not_planned", null, "", true, StatusMap.WontDo)]
    [InlineData(true, "completed", "Won't do", "", true, StatusMap.WontDo)]
    [InlineData(true, "completed", null, "status:wont-do", true, StatusMap.WontDo)]
    [InlineData(true, null, "Triage", "", true, StatusMap.Done)]
    public void ThePublicIssueDecidesThePrivateLabel(bool closed, string? reason, string? project, string labels, bool known, string? expected)
    {
        var state = new PublicIssueState(closed, reason, labels.Length == 0 ? [] : labels.Split(','), project);

        var decision = StatusMap.Decide(state);

        Assert.Equal(known, decision.Known);
        Assert.Equal(expected, decision.Label);
    }

    void Published(int privateNumber, int publicNumber, params string[] labels)
    {
        _private.Add(privateNumber, "Bug: something", null, [Comments.PublishedLabel, .. labels]);
        _private.AddCommentAsync(privateNumber, Comments.Published(_public.FullName, publicNumber)).Wait();
    }

    FakeRepository.FakeIssue PublicIssue(int number, string? projectStatus = null, bool closed = false, string? reason = null, params string[] labels)
    {
        var issue = _public.Add(number, "Bug: something", "text", labels);
        issue.ProjectNumber = Project;
        issue.ProjectStatus = projectStatus;
        issue.Closed = closed;
        issue.StateReason = reason;
        return issue;
    }

    StatusSync Sync() => new(_private, _public, Project, _log);

    [Fact]
    public async Task TheMatchingLabelIsSetAndTheOtherStatusLabelsTakenOff()
    {
        Published(42, 5, "bug", StatusMap.Planned);
        PublicIssue(5, "In progress");

        var counts = await Sync().RunAsync();

        Assert.Equal(["bug", Comments.PublishedLabel, StatusMap.InProgress], _private.Issues[42].Labels.Order());
        Assert.Equal(new StatusSync.Counts(1, 1, 0, 0, 0), counts);
        Assert.Equal("Status sync checked=1 changed=1 missing=0 unknown=0 failed=0", _log.ToString().Trim());
    }

    [Fact]
    public async Task BacklogTakesEveryStatusLabelOffSoTheAppShowsReceived()
    {
        Published(42, 5, StatusMap.Planned, StatusMap.Done);
        PublicIssue(5, "Backlog");

        await Sync().RunAsync();

        Assert.Equal([Comments.PublishedLabel], _private.Issues[42].Labels);
    }

    [Fact]
    public async Task AnIssueAlreadyRightIsNotTouched()
    {
        Published(42, 5, StatusMap.Done);
        PublicIssue(5, closed: true, reason: "completed");

        var counts = await Sync().RunAsync();

        Assert.Equal(0, counts.Changed);
        Assert.Equal([Comments.PublishedLabel, StatusMap.Done], _private.Issues[42].Labels);
    }

    [Fact]
    public async Task AGonePublicIssueAnUnknownStatusAndAFailureLeaveTheirIssuesAlone()
    {
        Published(41, 99, StatusMap.Planned);
        Published(42, 5, StatusMap.Planned);
        PublicIssue(5, "Triage");
        _private.Add(43, "Bug: no record", null, Comments.PublishedLabel, StatusMap.Planned);

        var counts = await Sync().RunAsync();

        Assert.Equal(new StatusSync.Counts(3, 0, 2, 1, 0), counts);
        Assert.All(new[] { 41, 42, 43 }, n => Assert.Contains(StatusMap.Planned, _private.Issues[n].Labels));
    }

    [Fact]
    public async Task AFailedReadIsCountedAndTheRunGoesOn()
    {
        Published(42, 5, StatusMap.Planned);
        PublicIssue(5, "Done");
        _public.FailStateReads = true;

        var counts = await Sync().RunAsync();

        Assert.Equal(1, counts.Failed);
        Assert.Contains(StatusMap.Planned, _private.Issues[42].Labels);
    }

    [Fact]
    public async Task OnlyTheWorkflowsOwnRecordNamesThePublicIssue()
    {
        _private.Add(42, "Bug: something", null, Comments.PublishedLabel);
        _private.PersonComments(42, Comments.Published(_public.FullName, 5));
        PublicIssue(5, "Done");

        var counts = await Sync().RunAsync();

        Assert.Equal(1, counts.Missing);
        Assert.DoesNotContain(StatusMap.Done, _private.Issues[42].Labels);
    }

    [Fact]
    public async Task AnotherProjectsStatusIsNotRead()
    {
        Published(42, 5);
        var issue = PublicIssue(5, "Done");
        issue.ProjectNumber = 8;

        await Sync().RunAsync();

        Assert.Equal([Comments.PublishedLabel], _private.Issues[42].Labels);
    }
}
