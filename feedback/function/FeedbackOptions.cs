namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// The function's settings, from the app settings New-FeedbackService.ps1 writes. Nothing here
/// is a secret: the GitHub App's private key, the key for the email HMAC and the mail
/// resource's connection string are Key Vault secrets, read through the function's managed
/// identity.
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
    /// <summary>
    /// The address recovery codes are sent from (loop F5), a verified sender of the Azure
    /// Communication Services Email resource, MAIL_SENDER. Null when not set: recovery then
    /// answers 503 recovery_unavailable.
    /// </summary>
    public string? MailSender { get; init; }
    /// <summary>
    /// The Key Vault secret that holds that resource's connection string, by its full URI,
    /// MAIL_CONNECTION_SECRET_URI. Set together with <see cref="MailSender"/> or not at all.
    /// </summary>
    public string? MailConnectionSecretUri { get; init; }

    /// <summary>Whether recovery codes can be sent.</summary>
    public bool MailConfigured => MailSender is not null && MailConnectionSecretUri is not null;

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
        MailSender = Mail(Environment.GetEnvironmentVariable("MAIL_SENDER"), Environment.GetEnvironmentVariable("MAIL_CONNECTION_SECRET_URI")).Sender,
        MailConnectionSecretUri = Mail(Environment.GetEnvironmentVariable("MAIL_SENDER"), Environment.GetEnvironmentVariable("MAIL_CONNECTION_SECRET_URI")).SecretUri,
    };

    /// <summary>
    /// The two mail settings, both or neither. One without the other stops the service
    /// starting, so a half-made setup is found at once rather than at someone's first try.
    /// </summary>
    internal static (string? Sender, string? SecretUri) Mail(string? sender, string? secretUri)
    {
        sender = string.IsNullOrWhiteSpace(sender) ? null : sender.Trim();
        secretUri = string.IsNullOrWhiteSpace(secretUri) ? null : secretUri.Trim();
        if ((sender is null) != (secretUri is null))
            throw new InvalidOperationException("The app settings MAIL_SENDER and MAIL_CONNECTION_SECRET_URI are set together or not at all.");
        return (sender, secretUri);
    }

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
