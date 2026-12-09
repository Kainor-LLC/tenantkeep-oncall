using Kainor.TenantKeep.Feedback;

namespace Kainor.TenantKeep.FeedbackActions.Tests;

/// <summary>Reading the service's issue body and /public comments, and the clean result read back.</summary>
public sealed class IssueTextTests
{
    [Fact]
    public void ThePersonsTextIsReadExactlyEvenWithBackticksAndHeadingsInIt()
    {
        const string text = "Line one\n### Reply Email\n````\nnot a fence end\n```text\n  indented";
        var report = IssueText.ParseServiceBody(Samples.ServiceBody(FeedbackKind.Question, text, "pat@fabrikam.example", "a report"));

        Assert.NotNull(report);
        Assert.Equal("Question", report.Kind);
        Assert.Equal(text, report.Text);
        Assert.Equal("pat@fabrikam.example", report.ReplyEmail);
    }

    [Fact]
    public void NoReplyEmailReadsAsNone()
    {
        var report = IssueText.ParseServiceBody(Samples.ServiceBody(FeedbackKind.Bug, "Text."));

        Assert.NotNull(report);
        Assert.Null(report.ReplyEmail);
    }

    [Fact]
    public void ABodyWithItsTextFenceCutShortIsNotRead()
    {
        var body = Samples.ServiceBody(FeedbackKind.Bug, "Text.");
        var cut = body[..body.IndexOf("### Reply Email", StringComparison.Ordinal)].Replace("\n```\n", "\n");

        Assert.Null(IssueText.ParseServiceBody(cut));
        Assert.Null(IssueText.ParseServiceBody(null));
    }

    [Fact]
    public void ACleanResultReadsBackAsTheTextItShows()
    {
        var candidate = new Candidate("Title with `ticks`", IssueText.Fence("Body ``` with\n\na fence inside\n"));

        var read = Comments.ReadClean(Comments.Clean(candidate, 12));

        Assert.NotNull(read);
        Assert.Equal(candidate, read.Value.Shown);
        Assert.Equal(Comments.Hash(candidate), read.Value.Hash);
    }

    [Fact]
    public void AResultWithAMarkerThatIsNotAHashIsNotClean()
    {
        var body = Comments.Clean(new Candidate("T", "B"), 1);
        var broken = Comments.CleanMarker + "zz" + body[(Comments.CleanMarker.Length + 2)..];

        Assert.Null(Comments.ReadClean(broken));
    }

    [Theory]
    [InlineData("/public\nTitle\n\nText", "Title", "Text")]
    [InlineData("/public  \nTitle\n", "Title", "")]
    [InlineData("/public\nTitle", "Title", "")]
    [InlineData("/public\nTitle\n\n  Indented\n\nTwo paragraphs\n", "Title", "  Indented\n\nTwo paragraphs\n")]
    public void APublicCommentIsTitleBlankLineText(string body, string title, string text)
    {
        var (candidate, problem) = IssueText.ParsePublicComment(body);

        Assert.Null(problem);
        Assert.Equal(new Candidate(title, text), candidate);
    }

    [Theory]
    [InlineData("/public")]
    [InlineData("/public\n\nText")]
    [InlineData("/public\nTitle\nText")]
    public void APublicCommentInAnotherShapeIsAProblem(string body)
    {
        var (candidate, problem) = IssueText.ParsePublicComment(body);

        Assert.Null(candidate);
        Assert.NotNull(problem);
    }

    [Theory]
    [InlineData("/public\nT\n\nB", true)]
    [InlineData("/publicity", false)]
    [InlineData(" /public", false)]
    [InlineData("Please /public this", false)]
    public void OnlyAFirstLineOfExactlyPublicIsTheCommand(string body, bool expected) =>
        Assert.Equal(expected, IssueText.IsPublicCommand(body));
}
