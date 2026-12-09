using Azure;
using Azure.Communication.Email;
using Azure.Security.KeyVault.Secrets;

namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// Recovery codes sent through Azure Communication Services Email (loop F5), from a verified
/// sender on a Kainor domain. The resource's connection string is a Key Vault secret, read by
/// the function's managed identity once per process. Engagement tracking is turned off on each
/// message, so the mail carries no tracking pixel or rewritten link. Not run by a test: it is a
/// thin adapter over Azure's client, and the tests use a stand-in for IRecoveryMail.
/// </summary>
public sealed class AcsRecoveryMail(SecretClient vault, string secretName, string sender) : IRecoveryMail
{
    readonly SemaphoreSlim _gate = new(1, 1);
    EmailClient? _client;

    public bool Configured => true;

    public async Task SendCodeAsync(string to, string code, CancellationToken cancel)
    {
        var client = await ClientAsync(cancel);
        var message = new EmailMessage(sender, to, new EmailContent(RecoveryMailText.Subject) { PlainText = RecoveryMailText.Body(code) })
        {
            UserEngagementTrackingDisabled = true,
        };
        // Started: Azure has taken the message. Delivery is Azure's from there.
        await client.SendAsync(WaitUntil.Started, message, cancel);
    }

    async Task<EmailClient> ClientAsync(CancellationToken cancel)
    {
        if (Volatile.Read(ref _client) is { } held) return held;
        await _gate.WaitAsync(cancel);
        try
        {
            if (_client is null)
            {
                var connection = (await vault.GetSecretAsync(secretName, cancellationToken: cancel)).Value.Value;
                Volatile.Write(ref _client, new EmailClient(connection));
            }
            return _client!;
        }
        finally
        {
            _gate.Release();
        }
    }
}
