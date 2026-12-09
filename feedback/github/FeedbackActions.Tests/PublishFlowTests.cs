using Kainor.TenantKeep.Feedback;

namespace Kainor.TenantKeep.FeedbackActions.Tests;

/// <summary>
/// The publish workflow's steps against an in-memory repository, with F1's real check and an
/// invented patterns file. The private issues are written by the feedback service's own
/// FeedbackRequest.IssueBody, so the reading is tested against the writer.
/// </summary>
public sealed class PublishFlowTests : IDisposable
{
    const string PrivateName = "Kainor-LLC/tenantkeep-feedback-private";
    const string PublicName = "Kainor-LLC/tenantkeep-feedback";
    const string Text = "The device list stops loading after the second page.\nIt happens every time I scroll quickly.";

    readonly string _folder = Path.Combine(Path.GetTempPath(), "feedback-actions-" + Guid.NewGuid().ToString("N"));
    readonly FakeRepository _private = new(PrivateName);
    readonly FakeRepository _public = new(PublicName);
    readonly StringWriter _log = new();
    readonly string _patterns;

    public PublishFlowTests()
    {
        Directory.CreateDirectory(_folder);
        _patterns = Samples.PatternsFile(_folder);
    }

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    sealed class CountingCheck(IPublishCheck inner) : IPublishCheck
    {
        public int Calls;
        public string? LastReplyEmail;
        public CheckOutcome Run(Candidate candidate, string? replyEmail)
        {
            Calls++;
            LastReplyEmail = replyEmail;
            return inner.Run(candidate, replyEmail);
        }
    }

    CountingCheck Check(string? patterns = null) => new(new PublishCheckRunner(patterns ?? _patterns));

    PublishFlow Flow(IPublishCheck check) => new(_private, _public, check, _log);

    FakeRepository.FakeIssue AddReport(int number, FeedbackKind kind, string text, string? email = null, string? report = null, params string[] labels) =>
        _private.Add(number, Samples.ServiceTitle(kind, text), Samples.ServiceBody(kind, text, email, report), labels);

    static int EventNumber(string fixture, string label) =>
        Program.ReadEvent(Samples.Fixture(fixture), label) ?? throw new InvalidOperationException("The fixture is not a labelled issue event.");

    async Task PublishFromEvent(IPublishCheck check)
    {
        var number = EventNumber("issues-labeled-publish.json", Comments.PublishLabel);
        _private.Issues[number].Labels.Add(Comments.PublishLabel);
        await Flow(check).PublishAsync(number);
    }

    async Task ConfirmFromEvent(IPublishCheck check)
    {
        var number = EventNumber("issues-labeled-publish-confirm.json", Comments.ConfirmLabel);
        _private.Issues[number].Labels.Add(Comments.ConfirmLabel);
        await Flow(check).ConfirmAsync(number);
    }

    string LastWorkflowComment(int number) => _private.WorkflowComments(number)[^1].Body;

    // Security

    [Fact]
    public async Task ASecurityIssueIsRefusedWithACommentAndNeverChecked()
    {
        AddReport(7, FeedbackKind.Security, "The reveal screen shows the key in the app switcher.", labels: ["security"]);
        var number = EventNumber("issues-labeled-security.json", Comments.PublishLabel);
        _private.Issues[number].Labels.Add(Comments.PublishLabel);
        var check = Check();

        await Flow(check).PublishAsync(number);

        Assert.Equal(0, check.Calls);
        var comment = Assert.Single(_private.WorkflowComments(7));
        Assert.StartsWith(Comments.RefusedMarker, comment.Body);
        Assert.Contains(PublishFlow.SecurityRefusal, comment.Body);
        Assert.DoesNotContain("app switcher", comment.Body);
        Assert.DoesNotContain(Comments.PublishLabel, _private.Issues[7].Labels);
        Assert.Empty(_public.Created);
    }

    [Fact]
    public async Task ASecurityReportWhoseLabelWasTakenOffIsStillRefused()
    {
        AddReport(42, FeedbackKind.Security, "The reveal screen shows the key in the app switcher.");
        var check = Check();

        await PublishFromEvent(check);

        Assert.Equal(0, check.Calls);
        Assert.Contains(PublishFlow.SecurityRefusal, LastWorkflowComment(42));
    }

    [Fact]
    public async Task ConfirmRefusesAnIssueLabelledSecurityAfterItsCleanCheck()
    {
        AddReport(42, FeedbackKind.Bug, Text);
        await PublishFromEvent(Check());
        _private.Issues[42].Labels.Add("security");

        await ConfirmFromEvent(Check());

        Assert.Contains(PublishFlow.SecurityRefusal, LastWorkflowComment(42));
        Assert.Empty(_public.Created);
    }

    // What the public text is

    [Fact]
    public async Task TheDefaultIsTheTitleAndThePersonsTextAndNothingElse()
    {
        AddReport(42, FeedbackKind.Bug, Text, email: "zorblatt@fabrikam.example", report: "Report line: tenant quokka-sample");
        _private.PersonComments(42, "Thanks, looking at it. Internal note about quokka-sample.");
        _private.Issues[42].Comments.Add(new Comment(1, FeedbackRequest.ReplyBody("A reply from the app about quokka-sample."), "tenantkeep-feedback[bot]", "NONE", true, DateTimeOffset.UnixEpoch));
        var check = Check();

        await PublishFromEvent(check);

        var shown = Comments.ReadClean(LastWorkflowComment(42));
        Assert.NotNull(shown);
        Assert.Equal(_private.Issues[42].Title, shown.Value.Shown.Title);
        Assert.Equal(IssueText.Fence(Text), shown.Value.Shown.Body);
        var body = LastWorkflowComment(42);
        Assert.DoesNotContain("zorblatt", body);
        Assert.DoesNotContain("quokka-sample", body);
        Assert.Equal("zorblatt@fabrikam.example", check.LastReplyEmail);
    }

    [Fact]
    public async Task TheLatestPublicCommentByKainorReplacesTheText()
    {
        AddReport(42, FeedbackKind.Bug, Text);
        _private.PersonComments(42, "/public\nAn older title\n\nAn older text.");
        _private.PersonComments(42, "/public\r\nDevice list stops after the second page\r\n\r\nScrolling quickly past the second page stops the list.\r\nSeen on build 14.", association: "MEMBER");
        _private.PersonComments(42, "/public\nNot Kainor's\n\nWritten by someone outside the organization.", association: "CONTRIBUTOR", login: "outsider");
        _private.Issues[42].Comments.Add(new Comment(5000, "/public\nThrough an app\n\nPosted by an app.", "some-app[bot]", "MEMBER", true, DateTimeOffset.MaxValue));

        await PublishFromEvent(Check());

        var shown = Comments.ReadClean(LastWorkflowComment(42));
        Assert.NotNull(shown);
        Assert.Equal("Device list stops after the second page", shown.Value.Shown.Title);
        Assert.Equal("Scrolling quickly past the second page stops the list.\nSeen on build 14.", shown.Value.Shown.Body);
    }

    [Fact]
    public async Task APublicCommentWithoutABlankLineAfterTheTitleIsRefused()
    {
        AddReport(42, FeedbackKind.Bug, Text);
        _private.PersonComments(42, "/public\nA title\nText straight after it.");
        var check = Check();

        await PublishFromEvent(check);

        Assert.Equal(0, check.Calls);
        Assert.StartsWith(Comments.RefusedMarker, LastWorkflowComment(42));
        Assert.Contains("blank line", LastWorkflowComment(42));
    }

    [Fact]
    public async Task AnIssueNotInTheServicesShapeIsRefused()
    {
        _private.Add(42, "Bug: typed by hand", "Some text with no sections.");
        var check = Check();

        await PublishFromEvent(check);

        Assert.Equal(0, check.Calls);
        Assert.StartsWith(Comments.RefusedMarker, LastWorkflowComment(42));
        Assert.Contains("To publish it, write the public text in a comment that starts with /public", LastWorkflowComment(42));
    }

    [Fact]
    public async Task AHandMadeIssueIsPublishedFromItsPublicCommentWithNoReplyEmail()
    {
        _private.Add(42, "Bug: typed by hand", "Some text with no sections.");
        _private.PersonComments(42, "/public\nThe list stops loading\n\nThe device list stops after the second page.");
        var check = Check();

        await PublishFromEvent(check);

        Assert.Equal(1, check.Calls);
        Assert.Null(check.LastReplyEmail);
        var shown = Comments.ReadClean(LastWorkflowComment(42))!.Value.Shown;
        Assert.Equal(new Candidate("The list stops loading", "The device list stops after the second page."), shown);

        await ConfirmFromEvent(Check());

        var created = Assert.Single(_public.Created);
        Assert.Equal("The list stops loading", created.Title);
        Assert.Equal("The device list stops after the second page.", created.Body);
    }

    [Fact]
    public async Task AHandMadeIssueLabelledSecurityIsRefusedEvenWithAPublicComment()
    {
        _private.Add(42, "Security: typed by hand", "Some text with no sections.", "security");
        _private.PersonComments(42, "/public\nA title\n\nA text.");
        var check = Check();

        await PublishFromEvent(check);

        Assert.Equal(0, check.Calls);
        Assert.Contains(PublishFlow.SecurityRefusal, LastWorkflowComment(42));
    }

    // The check's result

    [Fact]
    public async Task AFindingBlocksAndIsShownMasked()
    {
        AddReport(42, FeedbackKind.Bug, "It fails for jane.quokka@fabrikam.example every morning.");

        await PublishFromEvent(Check());

        var body = LastWorkflowComment(42);
        Assert.StartsWith(Comments.BlockedMarker, body);
        Assert.DoesNotContain("jane.quokka", body);
        Assert.DoesNotContain("fabrikam", body);
        Assert.Contains("body, line 2, column 14: email", body);
        Assert.Contains("j*****e", body);
        Assert.Contains(Comments.BlockedLabel, _private.Issues[42].Labels);
        Assert.DoesNotContain(Comments.PublishLabel, _private.Issues[42].Labels);
        Assert.Null(Comments.ReadClean(body));
    }

    [Fact]
    public async Task TheReportersEmailIsCheckedAgainstTheText()
    {
        const string text = "Please ask zorblatt before changing the list.";
        AddReport(42, FeedbackKind.Bug, text, email: "zorblatt@fabrikam.example");
        await PublishFromEvent(Check());
        Assert.StartsWith(Comments.BlockedMarker, LastWorkflowComment(42));

        AddReport(43, FeedbackKind.Bug, text);
        _private.Issues[43].Labels.Add(Comments.PublishLabel);
        await Flow(Check()).PublishAsync(43);
        Assert.NotNull(Comments.ReadClean(LastWorkflowComment(43)));
    }

    [Fact]
    public async Task APrivatePatternBlocksAndIsNamedByItsLabel()
    {
        AddReport(42, FeedbackKind.Feature, "Our team at fabrikam-internal wants pinned tenants.");

        await PublishFromEvent(Check());

        var body = LastWorkflowComment(42);
        Assert.StartsWith(Comments.BlockedMarker, body);
        Assert.Contains("(Invented employer)", body);
        Assert.DoesNotContain("fabrikam-internal", body);
    }

    [Fact]
    public async Task ACleanResultShowsTheExactTextAndTakesOffAnEarlierBlock()
    {
        AddReport(42, FeedbackKind.Bug, Text, labels: [Comments.BlockedLabel]);

        await PublishFromEvent(Check());

        var body = LastWorkflowComment(42);
        var shown = Comments.ReadClean(body);
        Assert.NotNull(shown);
        Assert.Equal(Comments.Hash(shown.Value.Shown), shown.Value.Hash);
        Assert.Contains("2 private patterns", body);
        Assert.DoesNotContain(Comments.BlockedLabel, _private.Issues[42].Labels);
        Assert.Empty(_public.Created);
    }

    [Fact]
    public async Task APatternsFileWithNoPatternStopsTheCheckAndNothingIsCalledClean()
    {
        AddReport(42, FeedbackKind.Bug, Text);
        var empty = Samples.PatternsFile(_folder, "# the export failed\n");

        await Assert.ThrowsAsync<InvalidOperationException>(() => PublishFromEvent(Check(empty)));

        var body = LastWorkflowComment(42);
        Assert.StartsWith(Comments.RefusedMarker, body);
        Assert.Contains("could not run", body);
        Assert.Null(Comments.LatestResult(_private.Issues[42].Comments));
        Assert.DoesNotContain(Comments.PublishLabel, _private.Issues[42].Labels);
    }

    // Confirm

    [Fact]
    public async Task ConfirmOpensThePublicIssueWithTheShownTextAndRecordsItsNumberPrivately()
    {
        AddReport(42, FeedbackKind.Bug, Text);
        await PublishFromEvent(Check());
        var shown = Comments.ReadClean(LastWorkflowComment(42))!.Value.Shown;
        var check = Check();

        await ConfirmFromEvent(check);

        Assert.Equal(1, check.Calls);
        var created = Assert.Single(_public.Created);
        Assert.Equal(shown.Title, created.Title);
        Assert.Equal(shown.Body, created.Body);
        Assert.DoesNotContain("42", created.Title + created.Body);
        Assert.DoesNotContain("private", created.Title + created.Body);
        Assert.Empty(_public.Issues[created.Number].Comments);
        Assert.Equal(created.Number, Comments.PublishedNumber(_private.Issues[42].Comments));
        // In a code span, so GitHub makes no link and no cross-reference on the public issue.
        Assert.Contains("`" + PublicName + "#" + created.Number + "`", LastWorkflowComment(42));
        Assert.Contains(Comments.PublishedLabel, _private.Issues[42].Labels);
        Assert.DoesNotContain(Comments.ConfirmLabel, _private.Issues[42].Labels);
        Assert.DoesNotContain(Text, _log.ToString());
    }

    [Fact]
    public async Task ConfirmRefusesWhenANewPublicCommentChangedTheText()
    {
        AddReport(42, FeedbackKind.Bug, Text);
        await PublishFromEvent(Check());
        _private.PersonComments(42, "/public\nA new title\n\nA new text.");
        var check = Check();

        await ConfirmFromEvent(check);

        Assert.Equal(0, check.Calls);
        Assert.Contains("changed since", LastWorkflowComment(42));
        Assert.Empty(_public.Created);
        Assert.Null(Comments.PublishedNumber(_private.Issues[42].Comments));
    }

    [Fact]
    public async Task ConfirmRefusesWhenTheIssueTitleChangedByOneCharacter()
    {
        AddReport(42, FeedbackKind.Bug, Text);
        await PublishFromEvent(Check());
        _private.Issues[42].Title += "x";

        await ConfirmFromEvent(Check());

        Assert.Contains("changed since", LastWorkflowComment(42));
        Assert.Empty(_public.Created);
    }

    [Fact]
    public async Task ConfirmRefusesWhenTheCleanCommentWasEdited()
    {
        AddReport(42, FeedbackKind.Bug, Text);
        _private.PersonComments(42, "/public\nThe title\n\nThe original text.");
        await PublishFromEvent(Check());
        var clean = _private.Issues[42].Comments.FindLastIndex(c => Comments.ByWorkflow(c));
        var edited = _private.Issues[42].Comments[clean];
        _private.Issues[42].Comments[clean] = edited with { Body = edited.Body.Replace("The original text.", "An edited text.") };
        _private.PersonComments(42, "/public\nThe title\n\nAn edited text.");

        await ConfirmFromEvent(Check());

        Assert.Contains("changed since", LastWorkflowComment(42));
        Assert.Empty(_public.Created);
    }

    [Fact]
    public async Task ConfirmRefusesWhenOnlyTheTextShownInTheCleanCommentWasEdited()
    {
        AddReport(42, FeedbackKind.Bug, Text);
        await PublishFromEvent(Check());
        var clean = _private.Issues[42].Comments.FindLastIndex(c => Comments.ByWorkflow(c));
        var edited = _private.Issues[42].Comments[clean];
        _private.Issues[42].Comments[clean] = edited with { Body = edited.Body.Replace("every time", "every single time") };

        await ConfirmFromEvent(Check());

        Assert.Contains("changed since", LastWorkflowComment(42));
        Assert.Empty(_public.Created);
    }

    [Fact]
    public async Task ConfirmRefusesWithoutACleanResultAndAfterABlockedOne()
    {
        AddReport(42, FeedbackKind.Bug, Text);
        await ConfirmFromEvent(Check());
        Assert.Contains("not a clean one", LastWorkflowComment(42));

        await PublishFromEvent(Check());
        _private.PersonComments(42, "/public\nThe title\n\nCall 020 7946 0958 for details.");
        await PublishFromEvent(Check());
        Assert.StartsWith(Comments.BlockedMarker, LastWorkflowComment(42));
        await ConfirmFromEvent(Check());

        Assert.Contains("not a clean one", LastWorkflowComment(42));
        Assert.Empty(_public.Created);
    }

    [Fact]
    public async Task ConfirmChecksAgainAndAFindingThenBlocks()
    {
        AddReport(42, FeedbackKind.Bug, "The list from quokkaworks stops loading.");
        await PublishFromEvent(Check());
        Assert.NotNull(Comments.ReadClean(LastWorkflowComment(42)));
        var stricter = Samples.PatternsFile(_folder, "Invented company\tquokkaworks\n");

        await ConfirmFromEvent(Check(stricter));

        Assert.StartsWith(Comments.BlockedMarker, LastWorkflowComment(42));
        Assert.Contains(Comments.BlockedLabel, _private.Issues[42].Labels);
        Assert.Empty(_public.Created);
    }

    [Fact]
    public async Task ASecondConfirmOrPublishAfterPublishingIsRefused()
    {
        AddReport(42, FeedbackKind.Bug, Text);
        await PublishFromEvent(Check());
        await ConfirmFromEvent(Check());

        await ConfirmFromEvent(Check());
        Assert.Contains("already published", LastWorkflowComment(42));
        await PublishFromEvent(Check());
        Assert.Contains("already published", LastWorkflowComment(42));

        Assert.Single(_public.Created);
    }

    [Fact]
    public async Task ACleanResultWrittenByAPersonIsNotAResult()
    {
        AddReport(42, FeedbackKind.Bug, Text);
        var (candidate, _, _) = IssueText.Build((await _private.GetIssueAsync(42))!, []);
        _private.PersonComments(42, Comments.Clean(candidate!, 2));
        var check = Check();

        await ConfirmFromEvent(check);

        Assert.Equal(0, check.Calls);
        Assert.Contains("not a clean one", LastWorkflowComment(42));
        Assert.Empty(_public.Created);
    }

    [Fact]
    public async Task APublicIssueOpenedButNotRecordedIsRecordedByHandAndNotOpenedAgain()
    {
        AddReport(42, FeedbackKind.Bug, Text);
        await PublishFromEvent(Check());
        _private.FailNextComment = true;

        await Assert.ThrowsAsync<GitHubException>(() => ConfirmFromEvent(Check()));

        var created = Assert.Single(_public.Created);
        Assert.Null(Comments.PublishedNumber(_private.Issues[42].Comments));
        Assert.DoesNotContain(Comments.ConfirmLabel, _private.Issues[42].Labels);
        Assert.Contains("Comment " + Comments.PublishedCommand + " " + created.Number + " on the issue", _log.ToString());

        // What the log says to do: Connor's comment and the label.
        _private.PersonComments(42, Comments.PublishedCommand + " " + created.Number);
        _private.Issues[42].Labels.Add(Comments.PublishedLabel);

        Assert.Equal(created.Number, Comments.PublishedNumber(_private.Issues[42].Comments));
        await ConfirmFromEvent(Check());
        Assert.Contains("already published, as public issue " + created.Number, LastWorkflowComment(42));
        await PublishFromEvent(Check());
        Assert.Contains("already published", LastWorkflowComment(42));
        Assert.Single(_public.Created);

        _public.Issues[created.Number].Closed = true;
        var counts = await new StatusSync(_private, _public, null, _log).RunAsync();
        Assert.Equal(new StatusSync.Counts(1, 1, 0, 0, 0), counts);
        Assert.Contains(StatusMap.Done, _private.Issues[42].Labels);
    }

    [Theory]
    [InlineData("/published 9", "OWNER", false, 9)]
    [InlineData("/published 9\r\nOpened by the workflow, not recorded.", "MEMBER", false, 9)]
    [InlineData("/published 9", "COLLABORATOR", false, null)]
    [InlineData("/published 9", "OWNER", true, null)]
    [InlineData("/published nine", "OWNER", false, null)]
    [InlineData("/published 0", "OWNER", false, null)]
    [InlineData("/published9", "OWNER", false, null)]
    [InlineData("Note: /published 9", "OWNER", false, null)]
    public void OnlyKainorsPublishedCommentIsARecordByHand(string body, string association, bool viaApp, int? expected)
    {
        var comment = new Comment(1, body, "someone", association, viaApp, DateTimeOffset.UnixEpoch);

        Assert.Equal(expected, Comments.PublishedNumber([comment]));
    }

    [Fact]
    public async Task ConfirmRefusesToPublishIntoThePrivateRepository()
    {
        AddReport(42, FeedbackKind.Bug, Text);
        await PublishFromEvent(Check());
        var same = new PublishFlow(_private, new FakeRepository(PrivateName.ToUpperInvariant()), Check(), _log);

        await Assert.ThrowsAsync<InvalidOperationException>(() => same.ConfirmAsync(42));

        Assert.Null(Comments.PublishedNumber(_private.Issues[42].Comments));
    }
}
