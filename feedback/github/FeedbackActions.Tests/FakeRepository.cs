using Kainor.TenantKeep.Feedback;

namespace Kainor.TenantKeep.FeedbackActions.Tests;

/// <summary>A repository held in memory: issues, their comments and labels, and the public state the status sync reads.</summary>
public sealed class FakeRepository(string fullName) : IRepository
{
    public sealed class FakeIssue
    {
        public required int Number;
        public required string Title;
        public string? Body;
        public List<string> Labels = [];
        public bool Closed;
        public string? StateReason;
        public string? ProjectStatus;
        public int? ProjectNumber;
        public List<Comment> Comments = [];
    }

    public readonly Dictionary<int, FakeIssue> Issues = [];
    public readonly List<(int Number, string Title, string Body)> Created = [];
    public bool FailStateReads;
    /// <summary>The next comment the workflow posts fails as GitHub's 502 would, once.</summary>
    public bool FailNextComment;
    long _nextComment = 1000;
    DateTimeOffset _clock = new(2026, 12, 9, 12, 0, 0, TimeSpan.Zero);

    public string FullName => fullName;

    public FakeIssue Add(int number, string title, string? body, params string[] labels)
    {
        var issue = new FakeIssue { Number = number, Title = title, Body = body, Labels = [.. labels] };
        Issues[number] = issue;
        return issue;
    }

    /// <summary>A comment as a person writes it: an owner or member, not through an app.</summary>
    public void PersonComments(int number, string body, string association = "OWNER", string login = "kainor-owner") =>
        Issues[number].Comments.Add(new Comment(_nextComment++, body, login, association, false, Tick()));

    DateTimeOffset Tick() => _clock = _clock.AddMinutes(1);

    public IReadOnlyList<Comment> WorkflowComments(int number) =>
        Issues[number].Comments.Where(c => c.Login == Comments.WorkflowLogin).ToList();

    public Task<Issue?> GetIssueAsync(int number) =>
        Task.FromResult(Issues.TryGetValue(number, out var i) ? new Issue(i.Number, i.Title, i.Body, [.. i.Labels], i.Closed) : null);

    public Task<IReadOnlyList<Comment>> CommentsAsync(int number) =>
        Task.FromResult<IReadOnlyList<Comment>>([.. Issues[number].Comments]);

    public Task AddCommentAsync(int number, string body)
    {
        if (FailNextComment)
        {
            FailNextComment = false;
            throw new GitHubException(502, "GitHub answered 502.");
        }
        // As GITHUB_TOKEN posts: the workflow's account, through the github-actions app.
        Issues[number].Comments.Add(new Comment(_nextComment++, body, Comments.WorkflowLogin, "NONE", true, Tick()));
        return Task.CompletedTask;
    }

    public Task AddLabelsAsync(int number, IReadOnlyList<string> labels)
    {
        foreach (var l in labels)
        {
            if (!Issues[number].Labels.Contains(l)) Issues[number].Labels.Add(l);
        }
        return Task.CompletedTask;
    }

    public Task RemoveLabelAsync(int number, string label)
    {
        Issues[number].Labels.RemoveAll(l => string.Equals(l, label, StringComparison.OrdinalIgnoreCase));
        return Task.CompletedTask;
    }

    public Task<int> CreateIssueAsync(string title, string body)
    {
        var number = Issues.Count == 0 ? 1 : Issues.Keys.Max() + 1;
        Add(number, title, body);
        Created.Add((number, title, body));
        return Task.FromResult(number);
    }

    public Task<IReadOnlyList<Issue>> IssuesWithLabelAsync(string label) =>
        Task.FromResult<IReadOnlyList<Issue>>([.. Issues.Values.Where(i => i.Labels.Contains(label)).Select(i => new Issue(i.Number, i.Title, i.Body, [.. i.Labels], i.Closed))]);

    public Task<PublicIssueState?> StateAsync(int number, int? projectNumber)
    {
        if (FailStateReads) throw new GitHubException(502, "GitHub answered 502.");
        if (!Issues.TryGetValue(number, out var i)) return Task.FromResult<PublicIssueState?>(null);
        var status = projectNumber is not null && i.ProjectNumber == projectNumber ? i.ProjectStatus : null;
        return Task.FromResult<PublicIssueState?>(new PublicIssueState(i.Closed, i.StateReason, [.. i.Labels], status));
    }
}

/// <summary>Issue bodies written by the feedback service's own code, and the files the workflows read.</summary>
public static class Samples
{
    public static string ServiceBody(FeedbackKind kind, string text, string? email = null, string? report = null) =>
        FeedbackRequest.IssueBody(new SendRequest(kind, text, report, email, new string('a', 43)));

    public static string ServiceTitle(FeedbackKind kind, string text) =>
        FeedbackRequest.Title(new SendRequest(kind, text, null, null, new string('a', 43)));

    public static string Fixture(string name) =>
        File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Fixtures", name));

    /// <summary>A private patterns file in the scanner's export format, with invented patterns.</summary>
    public static string PatternsFile(string folder, string content = "Invented employer\tfabrikam-internal\nInvented person\tzanzibar[[:space:]]?quokka\n")
    {
        var path = Path.Combine(folder, "patterns-" + Guid.NewGuid().ToString("N") + ".tsv");
        File.WriteAllText(path, content);
        return path;
    }
}
