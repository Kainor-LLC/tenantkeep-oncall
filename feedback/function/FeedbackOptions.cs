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
    /// <summary>
    /// Whether App Attest's development environment (keys from an Xcode build) is taken. The
    /// setting APP_ATTEST_ALLOW_DEVELOPMENT, true or false; when it is not set, true only where
    /// AZURE_FUNCTIONS_ENVIRONMENT is Development (the local Functions host), so production
    /// refuses it.
    /// </summary>
    public bool AllowDevelopmentAppAttest { get; init; }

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
        AllowDevelopmentAppAttest = AllowDevelopment(
            Environment.GetEnvironmentVariable("APP_ATTEST_ALLOW_DEVELOPMENT"),
            Environment.GetEnvironmentVariable("AZURE_FUNCTIONS_ENVIRONMENT")),
    };

    /// <summary>
    /// The setting's value when it is true or false; when it is empty, whether the Functions
    /// host says it is Development. Anything else stops the service starting.
    /// </summary>
    internal static bool AllowDevelopment(string? setting, string? functionsEnvironment) =>
        string.IsNullOrWhiteSpace(setting)
            ? string.Equals(functionsEnvironment, "Development", StringComparison.OrdinalIgnoreCase)
            : bool.TryParse(setting.Trim(), out var allow)
                ? allow
                : throw new InvalidOperationException("The app setting APP_ATTEST_ALLOW_DEVELOPMENT is not true or false.");

    static string Required(string name) =>
        Environment.GetEnvironmentVariable(name) is { Length: > 0 } value
            ? value
            : throw new InvalidOperationException($"The app setting {name} is not set.");
}
