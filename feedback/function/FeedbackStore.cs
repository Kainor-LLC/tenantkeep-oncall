using Azure;
using Azure.Core;
using Azure.Data.Tables;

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
}

public interface IFeedbackStore
{
    /// <summary>The record whose reply token has this hash, or null.</summary>
    Task<FeedbackRecord?> FindAsync(string tokenHash, CancellationToken cancel);
    /// <summary>Adds the record. False when a record with the same token hash is already there.</summary>
    Task<bool> AddAsync(FeedbackRecord record, CancellationToken cancel);
    /// <summary>Every report's record, for the daily retention run (Retention.cs).</summary>
    Task<IReadOnlyList<FeedbackRecord>> AllAsync(CancellationToken cancel);
    /// <summary>Deletes the record whose reply token has this hash. Nothing happens when it is not there.</summary>
    Task DeleteAsync(string tokenHash, CancellationToken cancel);
}

/// <summary>The feedback table in Azure Table Storage, reached by the function's identity.</summary>
public sealed class TableFeedbackStore : IFeedbackStore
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
}
