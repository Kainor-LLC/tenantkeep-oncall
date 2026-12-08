using Azure.Security.KeyVault.Secrets;

namespace Kainor.TenantKeep.Feedback;

/// <summary>The key the reply email's HMAC is made with.</summary>
public interface IEmailKey
{
    Task<byte[]> ReadAsync(CancellationToken cancel);
}

/// <summary>
/// The App's private key, read from Key Vault by the function's managed identity each time the
/// repository is opened, so a key rotated in the vault is used from the next request on.
/// </summary>
public sealed class KeyVaultPrivateKey(SecretClient client, string name) : IPrivateKeySource
{
    public async Task<string> ReadPemAsync(CancellationToken cancel) =>
        (await client.GetSecretAsync(name, cancellationToken: cancel)).Value.Value;
}

/// <summary>
/// The email HMAC's key, 32 bytes or more as base64, read from Key Vault once per process. It
/// must never change: a record's HMAC is how F5's recovery finds it.
/// </summary>
public sealed class KeyVaultEmailKey(SecretClient client, string name) : IEmailKey
{
    readonly SemaphoreSlim _gate = new(1, 1);
    byte[]? _key;

    public async Task<byte[]> ReadAsync(CancellationToken cancel)
    {
        if (Volatile.Read(ref _key) is { } held) return held;
        await _gate.WaitAsync(cancel);
        try
        {
            if (_key is null)
            {
                var key = Convert.FromBase64String((await client.GetSecretAsync(name, cancellationToken: cancel)).Value.Value);
                if (key.Length < 32) throw new InvalidOperationException("The email key in Key Vault is shorter than 32 bytes.");
                Volatile.Write(ref _key, key);
            }
            return _key!;
        }
        finally
        {
            _gate.Release();
        }
    }
}
