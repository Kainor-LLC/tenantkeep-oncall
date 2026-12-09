namespace Kainor.TenantKeep.Feedback;

/// <summary>
/// The function's settings, from the app settings New-FeedbackService.ps1 writes. Nothing here
/// is a secret: the GitHub App's private key, the key for the email HMAC, the mail
/// resource's connection string, the APNs key and the GitHub webhook's secret are Key Vault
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

    /// <summary>
    /// The Key Vault secret that holds the feedback service's own APNs key, the .p8 file's
    /// PEM, by its full URI, APNS_KEY_SECRET_URI (loop F7a). A key of its own, never the
    /// relay's. Set together with <see cref="ApnsKeyId"/> and <see cref="ApnsTeamId"/> or not
    /// at all; without them POST /feedback/push answers 503 unavailable.
    /// </summary>
    public string? ApnsKeySecretUri { get; init; }
    /// <summary>The APNs key's ten-character key ID, APNS_KEY_ID, the provider token's kid.</summary>
    public string? ApnsKeyId { get; init; }
    /// <summary>Kainor's ten-character team ID, APNS_TEAM_ID, the provider token's iss.</summary>
    public string? ApnsTeamId { get; init; }
    /// <summary>
    /// The Key Vault secret that holds the GitHub webhook's secret, by its full URI,
    /// GITHUB_WEBHOOK_SECRET_URI. Without it POST /github/webhook answers 503 unavailable.
    /// </summary>
    public string? WebhookSecretUri { get; init; }

    /// <summary>Whether replies can be pushed: the APNs key, its ID and the team ID are all set.</summary>
    public bool ApnsConfigured => ApnsKeySecretUri is not null && ApnsKeyId is not null && ApnsTeamId is not null;

    /// <summary>The app pushes go to: the iPhone app. The Mac menu bar app (F6) is not pushed to.</summary>
    public const string ApnsTopic = "com.kainor.tenantkeep.oncall";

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
        ApnsKeySecretUri = ApnsSettings().SecretUri,
        ApnsKeyId = ApnsSettings().KeyId,
        ApnsTeamId = ApnsSettings().TeamId,
        WebhookSecretUri = Optional(Environment.GetEnvironmentVariable("GITHUB_WEBHOOK_SECRET_URI")),
    };

    static (string? SecretUri, string? KeyId, string? TeamId) ApnsSettings() => Apns(
        Environment.GetEnvironmentVariable("APNS_KEY_SECRET_URI"),
        Environment.GetEnvironmentVariable("APNS_KEY_ID"),
        Environment.GetEnvironmentVariable("APNS_TEAM_ID"));

    /// <summary>
    /// The three APNs settings, all or none, the key ID and team ID each ten capital letters
    /// or digits as Apple writes them. Anything else stops the service starting, so a half-made
    /// setup is found at once rather than at the first reply.
    /// </summary>
    internal static (string? SecretUri, string? KeyId, string? TeamId) Apns(string? secretUri, string? keyId, string? teamId)
    {
        secretUri = Optional(secretUri);
        keyId = Optional(keyId);
        teamId = Optional(teamId);
        var given = new[] { secretUri, keyId, teamId }.Count(v => v is not null);
        if (given == 0) return (null, null, null);
        if (given != 3)
            throw new InvalidOperationException("The app settings APNS_KEY_SECRET_URI, APNS_KEY_ID and APNS_TEAM_ID are set together or not at all.");
        static bool AppleId(string value) => value.Length == 10 && value.All(c => char.IsAsciiDigit(c) || char.IsAsciiLetterUpper(c));
        if (!AppleId(keyId!) || !AppleId(teamId!))
            throw new InvalidOperationException("The app settings APNS_KEY_ID and APNS_TEAM_ID are each ten capital letters or digits.");
        return (secretUri, keyId, teamId);
    }

    static string? Optional(string? value) => string.IsNullOrWhiteSpace(value) ? null : value.Trim();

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
