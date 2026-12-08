using Azure;
using Azure.Core;
using Azure.Data.Tables;

namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// One App Attest key the service has verified (FEEDBACK-PLAN.md, "The service"): Apple's key
/// ID as the row's key, the key's public half, the last counter an assertion carried, and which
/// of the two apps and which App Attest environment it was attested for. Nothing that names a
/// device, a person or an organization: the key is made by the phone for this app alone and
/// is not tied to anything else. Apple's receipt is not kept.
/// </summary>
public sealed class AttestedKey : ITableEntity
{
    public const string Partition = "attestkey";

    public string PartitionKey { get; set; } = Partition;
    /// <summary>Apple's key ID (the SHA-256 of the public key), lowercase hex.</summary>
    public string RowKey { get; set; } = "";
    public DateTimeOffset? Timestamp { get; set; }
    public ETag ETag { get; set; }

    /// <summary>The public key, the uncompressed P-256 point (65 bytes), base64.</summary>
    public string PublicKey { get; set; } = "";
    /// <summary>The counter of the last assertion taken; 0 after the attestation.</summary>
    public long Counter { get; set; }
    /// <summary>The app ID the key was attested for, team ID and bundle ID.</summary>
    public string AppId { get; set; } = "";
    /// <summary>"production" or "development", from the attestation's AAGUID.</summary>
    public string Environment { get; set; } = "";
    public DateTimeOffset Created { get; set; }
}

/// <summary>A challenge that has been used, kept so it cannot be used twice.</summary>
public sealed class UsedChallenge : ITableEntity
{
    public const string Partition = "challenge";

    public string PartitionKey { get; set; } = Partition;
    /// <summary>The challenge's random part, lowercase hex.</summary>
    public string RowKey { get; set; } = "";
    public DateTimeOffset? Timestamp { get; set; }
    public ETag ETag { get; set; }
    /// <summary>When the challenge expired or will expire; after that the row is not needed.</summary>
    public DateTimeOffset Expires { get; set; }
}

public interface IAttestStore
{
    /// <summary>The key with this ID (lowercase hex), with its ETag, or null.</summary>
    Task<AttestedKey?> FindKeyAsync(string keyId, CancellationToken cancel);
    /// <summary>Adds the key. False when a key with the same ID is already there.</summary>
    Task<bool> AddKeyAsync(AttestedKey key, CancellationToken cancel);
    /// <summary>Writes the key back if nobody has written it since it was read (its ETag). False otherwise.</summary>
    Task<bool> UpdateKeyAsync(AttestedKey key, CancellationToken cancel);
    /// <summary>Records the challenge as used. False when it was used already.</summary>
    Task<bool> UseChallengeAsync(string id, DateTimeOffset expires, CancellationToken cancel);
    /// <summary>Every stored key, with the table's Timestamp (its last write), for the daily retention run.</summary>
    Task<IReadOnlyList<AttestedKey>> KeysAsync(CancellationToken cancel);
    /// <summary>Every used challenge, for the daily retention run.</summary>
    Task<IReadOnlyList<UsedChallenge>> ChallengesAsync(CancellationToken cancel);
    /// <summary>
    /// Deletes the key if nobody has written it since it was read (its ETag), so a key an
    /// assertion used meanwhile stays. False when it was written meanwhile.
    /// </summary>
    Task<bool> DeleteKeyAsync(AttestedKey key, CancellationToken cancel);
    /// <summary>Deletes the used challenge. Nothing happens when it is not there.</summary>
    Task DeleteChallengeAsync(string id, CancellationToken cancel);
}

/// <summary>
/// The keys and used challenges, in the feedback table beside the reports, each kind in its
/// own partition. Reached by the function's identity, which already holds Storage Table Data
/// Contributor on the account.
/// </summary>
public sealed class TableAttestStore : IAttestStore
{
    readonly TableClient _table;
    int _ready;

    public TableAttestStore(FeedbackOptions options, TokenCredential credential)
        : this(new TableServiceClient(new Uri($"https://{options.StorageAccount}.table.core.windows.net"), credential).GetTableClient(TableFeedbackStore.TableName)) { }

    /// <summary>The table given, so a test can hand it one in memory.</summary>
    internal TableAttestStore(TableClient table) { _table = table; }

    async Task EnsureAsync(CancellationToken cancel)
    {
        if (Volatile.Read(ref _ready) == 1) return;
        await _table.CreateIfNotExistsAsync(cancel);
        Volatile.Write(ref _ready, 1);
    }

    public async Task<AttestedKey?> FindKeyAsync(string keyId, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        var found = await _table.GetEntityIfExistsAsync<AttestedKey>(AttestedKey.Partition, keyId, cancellationToken: cancel);
        return found.HasValue ? found.Value : null;
    }

    public async Task<bool> AddKeyAsync(AttestedKey key, CancellationToken cancel) => await AddAsync(key, cancel);

    public async Task<bool> UpdateKeyAsync(AttestedKey key, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        try
        {
            await _table.UpdateEntityAsync(key, key.ETag, TableUpdateMode.Replace, cancel);
            return true;
        }
        catch (RequestFailedException e) when (e.Status is 412 or 404)
        {
            return false;
        }
    }

    public async Task<bool> UseChallengeAsync(string id, DateTimeOffset expires, CancellationToken cancel) =>
        await AddAsync(new UsedChallenge { RowKey = id, Expires = expires }, cancel);

    public async Task<IReadOnlyList<AttestedKey>> KeysAsync(CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        var all = new List<AttestedKey>();
        await foreach (var key in _table.QueryAsync<AttestedKey>(k => k.PartitionKey == AttestedKey.Partition, cancellationToken: cancel)) all.Add(key);
        return all;
    }

    public async Task<IReadOnlyList<UsedChallenge>> ChallengesAsync(CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        var all = new List<UsedChallenge>();
        await foreach (var used in _table.QueryAsync<UsedChallenge>(c => c.PartitionKey == UsedChallenge.Partition, cancellationToken: cancel)) all.Add(used);
        return all;
    }

    public async Task<bool> DeleteKeyAsync(AttestedKey key, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        try
        {
            await _table.DeleteEntityAsync(AttestedKey.Partition, key.RowKey, key.ETag, cancel);
            return true;
        }
        catch (RequestFailedException e) when (e.Status == 412)
        {
            return false;
        }
    }

    public async Task DeleteChallengeAsync(string id, CancellationToken cancel)
    {
        await EnsureAsync(cancel);
        await _table.DeleteEntityAsync(UsedChallenge.Partition, id, ETag.All, cancel);
    }

    async Task<bool> AddAsync<T>(T entity, CancellationToken cancel) where T : class, ITableEntity
    {
        await EnsureAsync(cancel);
        try
        {
            await _table.AddEntityAsync(entity, cancel);
            return true;
        }
        catch (RequestFailedException e) when (e.Status == 409)
        {
            return false;
        }
    }
}
