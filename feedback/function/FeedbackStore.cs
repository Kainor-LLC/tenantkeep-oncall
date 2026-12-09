using Azure;
using Azure.Core;
using Azure.Data.Tables;
using System.Globalization;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// What the service keeps for one report (FEEDBACK-PLAN.md, "The service"): the SHA-256 of the
/// phone's reply token as the row's key, the issue's number and reference, an HMAC of the
/// reply email when one was given, when it was sent, and the push address while the person has
/// asked for a notification of replies (loop F7a). Never the token, the email, the text, the
/// report, or any tenant, account or device identifier beyond that push address.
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

    /// <summary>
    /// The APNs device token Kainor's replies on this request are pushed to, lowercase hex, as
    /// POST /feedback/push turned it on (loop F7a); empty when push is off. Deleted when the
    /// person turns it off, and when Apple answers BadDeviceToken or Unregistered for it.
    /// </summary>
    public string PushToken { get; set; } = "";
    /// <summary>Which APNs environment <see cref="PushToken"/> belongs to, sandbox or production; empty when push is off.</summary>
    public string PushEnvironment { get; set; } = "";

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

    /// <summary>
    /// The same record under another reply token's hash: every field it holds is kept, the
    /// claims on answers and the push address included. A field added to the record must be
    /// copied here too (a test checks every property). Recovery by email (loop F5) empties the
    /// push address on the copy it moves (RecoveryHandler.RotateAsync says why).
    /// </summary>
    public FeedbackRecord WithTokenHash(string tokenHash) => new()
    {
        RowKey = tokenHash,
        IssueNumber = IssueNumber,
        Reference = Reference,
        EmailHmac = EmailHmac,
        Created = Created,
        MissingSince = MissingSince,
        ReplyClaims = ReplyClaims,
        PushToken = PushToken,
        PushEnvironment = PushEnvironment,
    };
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
/// A row that finds a report's record without reading every record (loop F7c, review notes
/// F7a R1-7 and F5 R1-6): one for its issue number, which the webhook looks up, and one for its
/// email HMAC when it has one, which recovery by email looks up. Each is kept in the report
/// partition, so it is added, moved and deleted in the same transaction as its record and is
/// never there without it, nor the record without it. Its key starts with <see cref="Start"/>,
/// which sorts after every token hash (lowercase hex), so the records are the part of the
/// partition before it. It holds the record's token hash and nothing else.
/// </summary>
public sealed class FeedbackLookup : ITableEntity
{
    /// <summary>The first character of every lookup row's key.</summary>
    public const string Start = "~";

    public string PartitionKey { get; set; } = FeedbackRecord.Partition;
    /// <summary>The issue's or the email HMAC's prefix, then the record's token hash.</summary>
    public string RowKey { get; set; } = "";
    public DateTimeOffset? Timestamp { get; set; }
    public ETag ETag { get; set; }

    /// <summary>The token hash of the record this row finds.</summary>
    public string TokenHash { get; set; } = "";

    /// <summary>The start of the keys of the rows for one issue number.</summary>
    internal static string IssuePrefix(int issue) => Start + "issue-" + issue.ToString("D10", CultureInfo.InvariantCulture) + "-";

    /// <summary>The start of the keys of the rows for one email HMAC.</summary>
    internal static string EmailPrefix(string emailHmac) => Start + "email-" + emailHmac + "-";

    /// <summary>The first key after every key that starts with <paramref name="prefix"/>, which ends with a hyphen.</summary>
    internal static string After(string prefix) => prefix[..^1] + ".";

    /// <summary>The rows that find <paramref name="record"/>: by its issue, and by its email HMAC when it has one.</summary>
    internal static List<FeedbackLookup> For(FeedbackRecord record)
    {
        var rows = new List<FeedbackLookup> { new() { RowKey = IssuePrefix(record.IssueNumber) + record.RowKey, TokenHash = record.RowKey } };
        if (record.EmailHmac.Length > 0) rows.Add(new() { RowKey = EmailPrefix(record.EmailHmac) + record.RowKey, TokenHash = record.RowKey });
        return rows;
    }
}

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

/// <summary>
/// Recovery by email's row for one address (loop F5), keyed by the email address's HMAC in its
/// own partition: the code waiting, as an HMAC under the service's key, never the code, with
/// when it expires and how many tries it has had; and the address's counts for one UTC day
/// (F5b, review note R1-2): codes started and wrong tries. A used or ended code leaves the row
/// in place with no code, so the day's counts hold until the day is over. A new code for the
/// same address is written over it. Deleted by the daily Retention run once both its code has
/// expired and its day is over (KeptUntil).
/// </summary>
public sealed class RecoveryCode : ITableEntity
{
    public const string Partition = "recovery";

    public string PartitionKey { get; set; } = Partition;
    /// <summary>The email address's HMAC, as on the reports' records.</summary>
    public string RowKey { get; set; } = "";
    public DateTimeOffset? Timestamp { get; set; }
    public ETag ETag { get; set; }

    /// <summary>
    /// HMAC-SHA256 of the code under the service's key, lowercase hex (RecoveryHandler.CodeHash).
    /// Empty when no code is waiting: it was used, or ended at its last wrong try.
    /// </summary>
    public string CodeHash { get; set; } = "";
    public DateTimeOffset Expires { get; set; }
    public int Tries { get; set; }

    /// <summary>Midnight UTC starting the day Started and Wrong count for.</summary>
    public DateTimeOffset Day { get; set; }
    /// <summary>Codes started for the address on Day, less any whose mail failed (RecoveryHandler.GiveBackAsync).</summary>
    public int Started { get; set; }
    /// <summary>Wrong tries for the address on Day, over every code.</summary>
    public int Wrong { get; set; }

    /// <summary>
    /// When the row says nothing more: its code has expired and its day is over. A method, not a
    /// property, so the table does not store it.
    /// </summary>
    public DateTimeOffset KeptUntil() => Expires > Day.AddDays(1) ? Expires : Day.AddDays(1);
}

/// <summary>
/// A GitHub webhook delivery that has sent its pushes (loop F7a), keyed by GitHub's delivery
/// ID in its own partition, so a delivery sent again (GitHub's redeliver) sends nothing more.
/// Deleted by the daily Retention run a week after it was seen.
/// </summary>
public sealed class WebhookDelivery : ITableEntity
{
    public const string Partition = "delivery";

    public string PartitionKey { get; set; } = Partition;
    /// <summary>GitHub's X-GitHub-Delivery, a GUID GitHub makes for each delivery.</summary>
    public string RowKey { get; set; } = "";
    public DateTimeOffset? Timestamp { get; set; }
    public ETag ETag { get; set; }

    public DateTimeOffset Seen { get; set; }
}

/// <summary>The webhook deliveries already taken (loop F7a).</summary>
public interface IWebhookDeliveries
{
    /// <summary>
    /// Records the delivery as taken. True the first time; false when it was taken before, so
    /// its pushes are not sent again.
    /// </summary>
    Task<bool> TryClaimAsync(string deliveryId, DateTimeOffset now, CancellationToken cancel);
}

/// <summary>What recovery by email reads and writes in the same table (loop F5).</summary>
public interface IRecoveryStore
{
    /// <summary>
    /// Every report's record that carries this email HMAC, found by its lookup rows
    /// (<see cref="FeedbackLookup"/>), never by reading every record.
    /// </summary>
    Task<IReadOnlyList<FeedbackRecord>> ByEmailAsync(string emailHmac, CancellationToken cancel);
    /// <summary>
    /// Moves a record to a new token hash in one step: the record as read is deleted only if
    /// nobody has written it since (its ETag), and <paramref name="replacement"/> is added in
    /// the same transaction, each with its lookup rows. False, with nothing changed, when it was
    /// written meanwhile or is no longer there.
    /// </summary>
    Task<bool> RotateAsync(FeedbackRecord current, FeedbackRecord replacement, CancellationToken cancel);
    /// <summary>The address's recovery row for this email HMAC, or null.</summary>
    Task<RecoveryCode?> FindCodeAsync(string emailHmac, CancellationToken cancel);
    /// <summary>
    /// Adds the address's row; the caller's copy then carries its ETag. False, with nothing
    /// changed, when one is already there.
    /// </summary>
    Task<bool> AddCodeAsync(RecoveryCode code, CancellationToken cancel);
    /// <summary>
    /// Writes the row only if nobody has written it since it was read; the caller's copy then
    /// carries the new ETag. False otherwise.
    /// </summary>
    Task<bool> ReplaceCodeAsync(RecoveryCode code, CancellationToken cancel);
}

public interface IFeedbackStore
{
    /// <summary>The record whose reply token has this hash, or null.</summary>
    Task<FeedbackRecord?> FindAsync(string tokenHash, CancellationToken cancel);
    /// <summary>
    /// Adds the record, with its lookup rows in the same transaction. False when a record with
    /// the same token hash is already there.
    /// </summary>
    Task<bool> AddAsync(FeedbackRecord record, CancellationToken cancel);
    /// <summary>
    /// Writes the record over the one stored, only if nobody has written it since it was read
    /// (its ETag). False when it was written meanwhile or is no longer there. Its issue number
    /// and email HMAC are never changed this way: its lookup rows are made from them when it is
    /// added or moved, and are not written here.
    /// </summary>
    Task<bool> ReplaceAsync(FeedbackRecord record, CancellationToken cancel);
    /// <summary>
    /// Every report's record for this issue number; normally one (loop F7a, for the webhook).
    /// Found by its lookup rows (<see cref="FeedbackLookup"/>), never by reading every record.
    /// </summary>
    Task<IReadOnlyList<FeedbackRecord>> ByIssueAsync(int issue, CancellationToken cancel);
    /// <summary>Every report's record, for the daily retention run (Retention.cs); not its lookup rows.</summary>
    Task<IReadOnlyList<FeedbackRecord>> AllAsync(CancellationToken cancel);
    /// <summary>
    /// Deletes the record whose reply token has this hash, with its lookup rows in the same
    /// transaction. Nothing happens when it is not there.
    /// </summary>
    Task DeleteAsync(string tokenHash, CancellationToken cancel);
}

/// <summary>What only the daily Retention run writes to the same table (Retention.cs).</summary>
public interface IRetentionState
{
    /// <summary>The token hash the last run stopped after, or null when none is stored.</summary>
    Task<string?> CursorAsync(CancellationToken cancel);
    /// <summary>Stores the token hash the next run starts after.</summary>
    Task SaveCursorAsync(string after, CancellationToken cancel);
    /// <summary>Deletes every recovery row kept until <paramref name="now"/> or before (RecoveryCode.KeptUntil); how many.</summary>
    Task<int> DeleteExpiredCodesAsync(DateTimeOffset now, CancellationToken cancel);
    /// <summary>Deletes every webhook delivery seen at or before <paramref name="before"/>; how many.</summary>
    Task<int> DeleteDeliveriesAsync(DateTimeOffset before, CancellationToken cancel);
}

/// <summary>The feedback table in Azure Table Storage, reached by the function's identity.</summary>
public sealed class TableFeedbackStore : IFeedbackStore, IRetentionState, IRecoveryStore, IWebhookDeliveries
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
            await _table.SubmitTransactionAsync([new TableTransactionAction(TableTransactionActionType.Add, record), .. Adds(record)], cancel);
            return true;
        }
        catch (RequestFailedException e) when (e.Status == 409)
        {
            return false;
        }
    }

    static IEnumerable<TableTransactionAction> Adds(FeedbackRecord record) =>
        FeedbackLookup.For(record).Select(l => new TableTransactionAction(TableTransactionActionType.Add, l));

    // A lookup row is deleted whatever its ETag: only its key matters, and it is never written over.
    static IEnumerable<TableTransactionAction> Deletes(FeedbackRecord record) =>
        FeedbackLookup.For(record).Select(l => new TableTransactionAction(TableTransactionActionType.Delete, l, ETag.All));

    /// <summary>
    /// The records whose lookup rows start with <paramref name="prefix"/>: one query over a
    /// range of keys in the report partition, which the table answers from its index, then one
    /// read of each record it names, by its key. A record is taken only when it still says what
    /// its lookup row says (<paramref name="matches"/>).
    /// </summary>
    async Task<IReadOnlyList<FeedbackRecord>> ByLookupAsync(string prefix, Func<FeedbackRecord, bool> matches, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        var after = FeedbackLookup.After(prefix);
        var hashes = new List<string>();
        await foreach (var row in _table.QueryAsync<FeedbackLookup>(
            // The table compares keys ordinally; CompareTo is what its filter takes for ge and lt.
            r => r.PartitionKey == FeedbackRecord.Partition && r.RowKey.CompareTo(prefix) >= 0 && r.RowKey.CompareTo(after) < 0,
            cancellationToken: cancel))
            hashes.Add(row.TokenHash);
        var found = new List<FeedbackRecord>();
        foreach (var hash in hashes)
            if (await FindAsync(hash, cancel) is { } record && matches(record)) found.Add(record);
        return found;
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

    public Task<IReadOnlyList<FeedbackRecord>> ByIssueAsync(int issue, CancellationToken cancel) =>
        ByLookupAsync(FeedbackLookup.IssuePrefix(issue), r => r.IssueNumber == issue, cancel);

    public async Task<IReadOnlyList<FeedbackRecord>> AllAsync(CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        var all = new List<FeedbackRecord>();
        await foreach (var record in _table.QueryAsync<FeedbackRecord>(
            r => r.PartitionKey == FeedbackRecord.Partition && r.RowKey.CompareTo(FeedbackLookup.Start) < 0, cancellationToken: cancel))
            all.Add(record);
        return all;
    }

    public async Task DeleteAsync(string tokenHash, CancellationToken cancel)
    {
        // The record is read for its issue and email HMAC, which name its lookup rows, and is
        // deleted only as read, so the rows deleted with it are its own.
        for (var attempt = 0; attempt < 3; attempt++)
        {
            if (await FindAsync(tokenHash, cancel) is not { } record) return;
            try
            {
                await _table.SubmitTransactionAsync([new TableTransactionAction(TableTransactionActionType.Delete, record, record.ETag), .. Deletes(record)], cancel);
                return;
            }
            catch (RequestFailedException e) when (e.Status is 412 or 404)
            {
                // Written or deleted meanwhile: read it again.
            }
        }
        throw new InvalidOperationException("The record kept changing while it was being deleted.");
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

    public async Task<int> DeleteExpiredCodesAsync(DateTimeOffset now, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        var expired = new List<RecoveryCode>();
        await foreach (var code in _table.QueryAsync<RecoveryCode>(r => r.PartitionKey == RecoveryCode.Partition, cancellationToken: cancel))
            if (code.KeptUntil() <= now) expired.Add(code);
        var deleted = 0;
        foreach (var code in expired)
        {
            try
            {
                await _table.DeleteEntityAsync(RecoveryCode.Partition, code.RowKey, code.ETag, cancel);
                deleted++;
            }
            catch (RequestFailedException e) when (e.Status is 412 or 404)
            {
                // Written meanwhile (a new code, or a try), or gone already: left as it is.
            }
        }
        return deleted;
    }

    public async Task<int> DeleteDeliveriesAsync(DateTimeOffset before, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        var old = new List<WebhookDelivery>();
        await foreach (var delivery in _table.QueryAsync<WebhookDelivery>(r => r.PartitionKey == WebhookDelivery.Partition, cancellationToken: cancel))
            if (delivery.Seen <= before) old.Add(delivery);
        var deleted = 0;
        foreach (var delivery in old)
        {
            try
            {
                await _table.DeleteEntityAsync(WebhookDelivery.Partition, delivery.RowKey, delivery.ETag, cancel);
                deleted++;
            }
            catch (RequestFailedException e) when (e.Status is 412 or 404)
            {
                // Gone already: left as it is.
            }
        }
        return deleted;
    }

    // The GitHub webhook (IWebhookDeliveries, loop F7a).

    public async Task<bool> TryClaimAsync(string deliveryId, DateTimeOffset now, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        try
        {
            await _table.AddEntityAsync(new WebhookDelivery { RowKey = deliveryId, Seen = now }, cancel);
            return true;
        }
        catch (RequestFailedException e) when (e.Status == 409)
        {
            return false;
        }
    }

    // Recovery by email (IRecoveryStore).

    public Task<IReadOnlyList<FeedbackRecord>> ByEmailAsync(string emailHmac, CancellationToken cancel) =>
        ByLookupAsync(FeedbackLookup.EmailPrefix(emailHmac), r => r.EmailHmac == emailHmac, cancel);

    public async Task<bool> RotateAsync(FeedbackRecord current, FeedbackRecord replacement, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        try
        {
            // The record and its lookup rows go, and the replacement and its own come, together.
            await _table.SubmitTransactionAsync(
            [
                new TableTransactionAction(TableTransactionActionType.Delete, current, current.ETag),
                .. Deletes(current),
                new TableTransactionAction(TableTransactionActionType.Add, replacement),
                .. Adds(replacement),
            ], cancel);
            return true;
        }
        catch (RequestFailedException e) when (e.Status is 412 or 404 or 409)
        {
            return false;
        }
    }

    public async Task<RecoveryCode?> FindCodeAsync(string emailHmac, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        var found = await _table.GetEntityIfExistsAsync<RecoveryCode>(RecoveryCode.Partition, emailHmac, cancellationToken: cancel);
        return found.HasValue ? found.Value : null;
    }

    public async Task<bool> AddCodeAsync(RecoveryCode code, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        try
        {
            var written = await _table.AddEntityAsync(code, cancel);
            code.ETag = written.Headers.ETag ?? default;
            return true;
        }
        catch (RequestFailedException e) when (e.Status == 409)
        {
            return false;
        }
    }

    public async Task<bool> ReplaceCodeAsync(RecoveryCode code, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        try
        {
            var written = await _table.UpdateEntityAsync(code, code.ETag, TableUpdateMode.Replace, cancel);
            // The row as now stored, so a write that follows is made over this one.
            code.ETag = written.Headers.ETag ?? default;
            return true;
        }
        catch (RequestFailedException e) when (e.Status is 412 or 404)
        {
            return false;
        }
    }
}
