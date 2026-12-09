using Azure;
using Azure.Data.Tables;
using Kainor.TenantKeep.Feedback;

namespace Kainor.TenantKeep.Feedback.Tests;

/// <summary>The fence, the reply's round trip and the table store.</summary>
public sealed class PartsTests
{
    [Theory]
    [InlineData("plain")]
    [InlineData("has ``` three")]
    [InlineData("````\nfour on a line\n````")]
    [InlineData("ends with a backtick`")]
    public void AReplyComesBackAsItWasSent(string text)
    {
        Assert.Equal(text, FeedbackRequest.ReplyText(FeedbackRequest.ReplyBody(text)));
        Assert.Equal(text, FeedbackRequest.ReplyText(FeedbackRequest.ReplyBody(text, "replyAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj")));
    }

    [Fact]
    public void AReplyCarriesItsReplyIdsHashAndOnlyAsItsSecondLine()
    {
        const string id = "replyAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj";
        Assert.Equal(FeedbackRequest.TokenHash(id), FeedbackRequest.ReplyIdHash(FeedbackRequest.ReplyBody("x", id)));
        Assert.Null(FeedbackRequest.ReplyIdHash(FeedbackRequest.ReplyBody("x")));
        // The hidden line typed into the text is inside the fence, not the second line.
        Assert.Null(FeedbackRequest.ReplyIdHash(FeedbackRequest.ReplyBody("<!-- tenantkeep-feedback:reply-id " + FeedbackRequest.TokenHash(id) + " -->")));
        Assert.Null(FeedbackRequest.ReplyIdHash("```text\n" + FeedbackRequest.ReplyBody("x", id)));
    }

    [Fact]
    public void AFenceIsLongerThanAnyRunOfBackticksInside()
    {
        var fenced = FeedbackRequest.Fence("a ````` b");
        Assert.StartsWith("``````text\n", fenced);
        Assert.EndsWith("\n``````", fenced);
    }

    [Fact]
    public void ABodyWithoutTheMarkerIsNotAReply()
    {
        Assert.Null(FeedbackRequest.ReplyText("```text\nhello\n```"));
    }

    [Fact]
    public void AReportIsNeverSplitInsideASurrogatePair()
    {
        var report = new string('a', FeedbackRequest.CommentChunk - 1) + "\U0001F600" + "tail";
        var parts = FeedbackRequest.ReportComments(report);
        Assert.Equal(2, parts.Count);
        Assert.Contains("\U0001F600tail", parts[1]);
    }

    [Theory]
    [InlineData("TK-142", 142)]
    [InlineData("tk-7", 7)]
    [InlineData("TK-0", null)]
    [InlineData("TK-", null)]
    [InlineData("TK-12a", null)]
    [InlineData("142", null)]
    [InlineData("TK-1234567890", null)]
    public void AReferenceNamesAnIssueNumber(string reference, int? issue)
    {
        Assert.Equal(issue, FeedbackRequest.IssueFromReference(reference));
    }

    sealed class Answer(int status) : Response
    {
        public override int Status => status;
        public override string ReasonPhrase => "";
        public override Stream? ContentStream { get; set; }
        public override string ClientRequestId { get; set; } = "";
        public override void Dispose() { }
        protected override bool ContainsHeader(string name) => false;
        protected override IEnumerable<Azure.Core.HttpHeader> EnumerateHeaders() => [];
        protected override bool TryGetHeader(string name, out string? value) { value = null; return false; }
        protected override bool TryGetHeaderValues(string name, out IEnumerable<string>? values) { values = null; return false; }
    }

    /// A table that keeps what is added and answers 409 for a row that is there, as Azure Tables does.
    sealed class Table : TableClient
    {
        public List<ITableEntity> Held { get; } = [];
        public override Task<Response<Azure.Data.Tables.Models.TableItem>> CreateIfNotExistsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(Response.FromValue<Azure.Data.Tables.Models.TableItem>(null!, new Answer(204)));
        public override Task<Response> AddEntityAsync<T>(T entity, CancellationToken cancellationToken = default)
        {
            if (Held.Any(r => r.PartitionKey == entity.PartitionKey && r.RowKey == entity.RowKey)) throw new RequestFailedException(409, "There already.");
            Held.Add(entity);
            return Task.FromResult<Response>(new Answer(204));
        }
        /// Adds only, all or nothing, within one partition, as Azure Tables does.
        public override Task<Response<IReadOnlyList<Response>>> SubmitTransactionAsync(IEnumerable<TableTransactionAction> transactionActions, CancellationToken cancellationToken = default)
        {
            var actions = transactionActions.ToList();
            if (actions.Any(a => a.ActionType != TableTransactionActionType.Add)) throw new NotSupportedException();
            if (actions.Select(a => a.Entity.PartitionKey).Distinct().Count() != 1) throw new RequestFailedException(400, "One partition only.");
            if (actions.Any(a => Held.Any(r => r.PartitionKey == a.Entity.PartitionKey && r.RowKey == a.Entity.RowKey))) throw new RequestFailedException(409, "There already.");
            Held.AddRange(actions.Select(a => a.Entity));
            return Task.FromResult(Response.FromValue<IReadOnlyList<Response>>([.. actions.Select(_ => (Response)new Answer(204))], new Answer(202)));
        }
        public override Task<NullableResponse<T>> GetEntityIfExistsAsync<T>(string partitionKey, string rowKey, IEnumerable<string>? select = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(Held.OfType<T>().SingleOrDefault(r => r.PartitionKey == partitionKey && r.RowKey == rowKey) is { } found
                ? (NullableResponse<T>)Response.FromValue(found, new Answer(200))
                : new Missing<T>());
    }

    sealed class Missing<T> : NullableResponse<T>
    {
        public override bool HasValue => false;
        public override T? Value => default;
        public override Response GetRawResponse() => new Answer(404);
    }

    [Fact]
    public async Task TheTableStoreKeysTheRowByTheTokenHashAndRefusesASecond()
    {
        var table = new Table();
        var store = new TableFeedbackStore(table);
        var hash = FeedbackRequest.TokenHash("tokenAAAAbbbbCCCCddddEEEEffffGGGGhhhhIIIIjjjj");
        var record = new FeedbackRecord { RowKey = hash, IssueNumber = 142, Reference = "TK-142", Created = DateTimeOffset.UnixEpoch };

        Assert.True(await store.AddAsync(record, default));
        Assert.False(await store.AddAsync(new FeedbackRecord { RowKey = hash, IssueNumber = 143 }, default));
        // The record, and beside it the row that finds it by its issue (loop F7c); no email, so no row for one.
        Assert.Equal(2, table.Held.Count);
        var row = Assert.Single(table.Held.OfType<FeedbackRecord>());
        Assert.Equal(("report", hash), (row.PartitionKey, row.RowKey));
        var lookup = Assert.Single(table.Held.OfType<FeedbackLookup>());
        Assert.Equal(("report", "~issue-0000000142-" + hash, hash), (lookup.PartitionKey, lookup.RowKey, lookup.TokenHash));
        Assert.Equal(142, (await store.FindAsync(hash, default))?.IssueNumber);
        Assert.Null(await store.FindAsync("0", default));
    }
}
