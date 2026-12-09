using Azure;
using Azure.Core;
using Azure.Data.Tables;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// What the service keeps for one report (FEEDBACK-PLAN.md, "The service"): the SHA-256 of the
/// phone's reply token as the row's key, the issue's number and reference, an HMAC of the
/// reply email when one was given, and when it was sent. Never the token, the email, the text,
/// the report, or any tenant, account or device identifier.
/// </summary>
public sealed class FeedbackRecord : ITableEntity
{
    public const string Partition = "report";

    public string PartitionKey { get; set; } = Partition;
    /// <summary>The SHA-256 of the reply token, lowercase hex.</summary>
    public string RowKey { get; set; } = "";
    public DateTimeOffset? Timestamp { get; set; }
    public ETag ETag { get; set; }

    public int IssueNumber { get; set; }
    /// <summary>What the person is shown, TK- and the issue number.</summary>
    public string Reference { get; set; } = "";
    /// <summary>HMAC-SHA256 of the reply email under the service's key, lowercase hex; empty when none was given.</summary>
    public string EmailHmac { get; set; } = "";
    public DateTimeOffset Created { get; set; }
    /// <summary>
    /// When GitHub first answered 404 or 301 for the issue, in the run of such answers still
    /// going; null otherwise. Retention deletes the record 180 days after it (Retention.cs).
    /// </summary>
    public DateTimeOffset? MissingSince { get; set; }
    /// <summary>
    /// The answers being posted on this request, or posted lately, one claim for each answer
    /// (F4d, review note R1-4 of F4c), as JSON (<see cref="ReplyClaimEntry"/>): for each, the
    /// SHA-256 of its replyId, lowercase hex, never the ID; which try holds it; when that try
    /// claimed it; whether it was posted. Never an answer's text. A try of an answer claims it
    /// here before it posts (FeedbackHandler.ReplyAsync), so a second try of the same answer
    /// that arrives while the first is still on its way to GitHub is not posted too, and a
    /// different answer has a claim of its own and never takes over another's. Empty when none.
    /// </summary>
    public string ReplyClaims { get; set; } = "";

    /// <summary>The claims stored in <see cref="ReplyClaims"/>; none when it is empty or cannot be read.</summary>
    public List<ReplyClaimEntry> ReadClaims()
    {
        if (ReplyClaims.Length == 0) return [];
        try
        {
            return JsonSerializer.Deserialize<List<ReplyClaimEntry>>(ReplyClaims) ?? [];
        }
        catch (JsonException)
        {
            return [];
        }
    }

    public void WriteClaims(IReadOnlyCollection<ReplyClaimEntry> claims) =>
        ReplyClaims = claims.Count == 0 ? "" : JsonSerializer.Serialize(claims);
}

/// <summary>
/// One answer's claim on a request's record: the SHA-256 of its replyId, the random value of
/// the try that holds it (so only that try marks or releases it), when that try claimed it,
/// and whether it was posted.
/// </summary>
public sealed record ReplyClaimEntry(
    [property: JsonPropertyName("reply")] string Reply,
    [property: JsonPropertyName("try")] string Try,
    [property: JsonPropertyName("claimed")] DateTimeOffset Claimed,
    [property: JsonPropertyName("posted")] bool Posted);

/// <summary>
/// Where the last Retention run stopped: the token hash of the last record it went through,
/// in its own partition of the same table, so the next run starts after it.
/// </summary>
public sealed class RetentionCursor : ITableEntity
{
    public const string Partition = "retention";
    public const string Row = "cursor";

    public string PartitionKey { get; set; } = Partition;
    public string RowKey { get; set; } = Row;
    public DateTimeOffset? Timestamp { get; set; }
    public ETag ETag { get; set; }

    public string After { get; set; } = "";
}

public interface IFeedbackStore
{
    /// <summary>The record whose reply token has this hash, or null.</summary>
    Task<FeedbackRecord?> FindAsync(string tokenHash, CancellationToken cancel);
    /// <summary>Adds the record. False when a record with the same token hash is already there.</summary>
    Task<bool> AddAsync(FeedbackRecord record, CancellationToken cancel);
    /// <summary>
    /// Writes the record over the one stored, only if nobody has written it since it was read
    /// (its ETag). False when it was written meanwhile or is no longer there.
    /// </summary>
    Task<bool> ReplaceAsync(FeedbackRecord record, CancellationToken cancel);
    /// <summary>Every report's record, for the daily retention run (Retention.cs).</summary>
    Task<IReadOnlyList<FeedbackRecord>> AllAsync(CancellationToken cancel);
    /// <summary>Deletes the record whose reply token has this hash. Nothing happens when it is not there.</summary>
    Task DeleteAsync(string tokenHash, CancellationToken cancel);
}

/// <summary>What only the daily Retention run writes to the same table (Retention.cs).</summary>
public interface IRetentionState
{
    /// <summary>The token hash the last run stopped after, or null when none is stored.</summary>
    Task<string?> CursorAsync(CancellationToken cancel);
    /// <summary>Stores the token hash the next run starts after.</summary>
    Task SaveCursorAsync(string after, CancellationToken cancel);
}

/// <summary>The feedback table in Azure Table Storage, reached by the function's identity.</summary>
public sealed class TableFeedbackStore : IFeedbackStore, IRetentionState
{
    public const string TableName = "feedback";

    readonly TableClient _table;
    int _ready;

    public TableFeedbackStore(FeedbackOptions options, TokenCredential credential)
        : this(new TableServiceClient(new Uri($"https://{options.StorageAccount}.table.core.windows.net"), credential).GetTableClient(TableName)) { }

    /// <summary>The table given, so a test can hand it one in memory.</summary>
    internal TableFeedbackStore(TableClient table) { _table = table; }

    async Task EnsureAsync(CancellationToken cancel)
    {
        if (Volatile.Read(ref _ready) == 1) return;
        await _table.CreateIfNotExistsAsync(cancel);
        Volatile.Write(ref _ready, 1);
    }

    public async Task<FeedbackRecord?> FindAsync(string tokenHash, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        var found = await _table.GetEntityIfExistsAsync<FeedbackRecord>(FeedbackRecord.Partition, tokenHash, cancellationToken: cancel);
        return found.HasValue ? found.Value : null;
    }

    public async Task<bool> AddAsync(FeedbackRecord record, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        try
        {
            await _table.AddEntityAsync(record, cancel);
            return true;
        }
        catch (RequestFailedException e) when (e.Status == 409)
        {
            return false;
        }
    }

    public async Task<bool> ReplaceAsync(FeedbackRecord record, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        try
        {
            await _table.UpdateEntityAsync(record, record.ETag, TableUpdateMode.Replace, cancel);
            return true;
        }
        catch (RequestFailedException e) when (e.Status is 412 or 404)
        {
            return false;
        }
    }

    public async Task<IReadOnlyList<FeedbackRecord>> AllAsync(CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        var all = new List<FeedbackRecord>();
        await foreach (var record in _table.QueryAsync<FeedbackRecord>(r => r.PartitionKey == FeedbackRecord.Partition, cancellationToken: cancel)) all.Add(record);
        return all;
    }

    public async Task DeleteAsync(string tokenHash, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        await _table.DeleteEntityAsync(FeedbackRecord.Partition, tokenHash, ETag.All, cancel);
    }

    public async Task<string?> CursorAsync(CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        await foreach (var cursor in _table.QueryAsync<RetentionCursor>(r => r.PartitionKey == RetentionCursor.Partition && r.RowKey == RetentionCursor.Row, cancellationToken: cancel))
            return cursor.After.Length == 0 ? null : cursor.After;
        return null;
    }

    public async Task SaveCursorAsync(string after, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        await _table.UpsertEntityAsync(new RetentionCursor { After = after }, TableUpdateMode.Replace, cancel);
    }
}
