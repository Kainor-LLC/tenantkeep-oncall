namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// The function's settings, from the app settings New-FeedbackService.ps1 writes. Nothing here
/// is a secret: the GitHub App's private key and the key for the email HMAC are Key Vault
/// secrets, read through the function's managed identity.
/// </summary>
public sealed class FeedbackOptions
{
    /// <summary>The storage account that holds the feedback table, reached by the managed identity.</summary>
    public required string StorageAccount { get; init; }
    /// <summary>The GitHub App's numeric ID, the issuer of the JWT that asks for an installation token.</summary>
    public required string GitHubAppId { get; init; }
    /// <summary>The App's installation on Kainor-LLC, which the installation token is minted for.</summary>
    public required long GitHubInstallationId { get; init; }
    /// <summary>The private repository's owner, for example Kainor-LLC.</summary>
    public required string GitHubOwner { get; init; }
    /// <summary>The private repository's name. Every issue is read and written there and nowhere else.</summary>
    public required string GitHubRepository { get; init; }
    /// <summary>The Key Vault secret that holds the App's private key, PEM, by its full URI.</summary>
    public required string GitHubKeySecretUri { get; init; }
    /// <summary>The Key Vault secret that holds the key for the email HMAC, base64, by its full URI.</summary>
    public required string EmailKeySecretUri { get; init; }

    public static FeedbackOptions FromEnvironment() => new()
    {
        StorageAccount = Required("FEEDBACK_STORAGE_ACCOUNT"),
        GitHubAppId = Required("GITHUB_APP_ID"),
        GitHubInstallationId = long.TryParse(Required("GITHUB_INSTALLATION_ID"), out var installation) && installation > 0
            ? installation
            : throw new InvalidOperationException("The app setting GITHUB_INSTALLATION_ID is not a number."),
        GitHubOwner = Required("GITHUB_OWNER"),
        GitHubRepository = Required("GITHUB_REPOSITORY"),
        GitHubKeySecretUri = Required("GITHUB_KEY_SECRET_URI"),
        EmailKeySecretUri = Required("EMAIL_KEY_SECRET_URI"),
    };

    static string Required(string name) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value
            ? value
            : throw new InvalidOperationException($"The app setting {name} is not set.");
}
