using Azure.Core;
using Azure.Identity;
using Azure.Security.KeyVault.Secrets;
using Kainor.TenantKeep.Feedback;
using Microsoft.Azure.Functions.Worker.Builder;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Logging;

// TenantKeep feedback service, FEEDBACK-PLAN.md loop F2. feedback/README.md says what it keeps.
var builder = FunctionsApplication.CreateBuilder(args);
builder.ConfigureFunctionsWebApplication();

WorkerLogging.Configure(builder.Logging);

var options = FeedbackOptions.FromEnvironment();
TokenCredential identity = new ManagedIdentityCredential(ManagedIdentityId.SystemAssigned);

SecretClient Vault(string secretUri)
{
    var id = new KeyVaultSecretIdentifier(new Uri(secretUri));
    return new SecretClient(id.VaultUri, identity);
}
var githubKey = new KeyVaultSecretIdentifier(new Uri(options.GitHubKeySecretUri));
var emailKey = new KeyVaultSecretIdentifier(new Uri(options.EmailKeySecretUri));

builder.Services.AddSingleton(options);
builder.Services.AddSingleton(TimeProvider.System);
builder.Services.AddSingleton<RateLimiter>();
// One table client for the reports and for what Retention keeps beside them (its cursor).
var feedbackTable = new TableFeedbackStore(options, identity);
builder.Services.AddSingleton<IFeedbackStore>(feedbackTable);
builder.Services.AddSingleton<IRetentionState>(feedbackTable);
builder.Services.AddSingleton<IEmailKey>(new KeyVaultEmailKey(Vault(options.EmailKeySecretUri), emailKey.Name));
builder.Services.AddSingleton<IGitHub>(provider => new GitHubApp(
    options,
    new KeyVaultPrivateKey(Vault(options.GitHubKeySecretUri), githubKey.Name),
    GitHubApp.NewHttpClient(),
    provider.GetRequiredService<TimeProvider>()));
// App Attest (loop F2b): Apple's root is pinned in AppleAppAttestRoot.cs and no setting turns
// the check off. Challenges are signed with a key derived from the email key, so any instance
// can check a challenge another issued. The development environment is refused in production
// (APP_ATTEST_ALLOW_DEVELOPMENT, FeedbackOptions.cs).
builder.Services.AddSingleton<IAttestStore>(new TableAttestStore(options, identity));
builder.Services.AddSingleton<IAppAttest>(provider => new AppAttestService(
    provider.GetRequiredService<IAttestStore>(),
    new DerivedChallengeKey(provider.GetRequiredService<IEmailKey>()),
    provider.GetRequiredService<TimeProvider>(),
    options.AllowDevelopmentAppAttest));
builder.Services.AddSingleton<FeedbackHandler>();
// Recovery by email (loop F5): codes go out through Azure Communication Services Email once
// MAIL_SENDER and MAIL_CONNECTION_SECRET_URI are set; until then recovery answers 503
// recovery_unavailable and no mail client is made.
builder.Services.AddSingleton<IRecoveryStore>(feedbackTable);
if (options.MailConfigured)
{
    var mailSecret = new KeyVaultSecretIdentifier(new Uri(options.MailConnectionSecretUri!));
    builder.Services.AddSingleton<IRecoveryMail>(new AcsRecoveryMail(Vault(options.MailConnectionSecretUri!), mailSecret.Name, options.MailSender!));
}
else
{
    builder.Services.AddSingleton<IRecoveryMail>(new NoRecoveryMail());
}
builder.Services.AddSingleton<RecoveryHandler>();
// Push for replies (loop F7a): straight to APNs with the service's own key, never through the
// relay, once APNS_KEY_SECRET_URI, APNS_KEY_ID and APNS_TEAM_ID are set; until then POST
// /feedback/push answers 503 unavailable. The webhook answers 503 until
// GITHUB_WEBHOOK_SECRET_URI is set.
if (options.ApnsConfigured)
{
    var apnsKey = new KeyVaultSecretIdentifier(new Uri(options.ApnsKeySecretUri!));
    builder.Services.AddSingleton<IApnsSender>(provider => new ApnsSender(
        ApnsSender.NewHttpClient(),
        new KeyVaultPrivateKey(Vault(options.ApnsKeySecretUri!), apnsKey.Name),
        options.ApnsKeyId!,
        options.ApnsTeamId!,
        provider.GetRequiredService<TimeProvider>()));
}
else
{
    builder.Services.AddSingleton<IApnsSender>(new NoApnsSender());
}
if (options.WebhookSecretUri is { } webhookSecretUri)
{
    var webhookSecret = new KeyVaultSecretIdentifier(new Uri(webhookSecretUri));
    builder.Services.AddSingleton<IWebhookSecret>(new KeyVaultWebhookSecret(Vault(webhookSecretUri), webhookSecret.Name));
}
else
{
    builder.Services.AddSingleton<IWebhookSecret>(new NoWebhookSecret());
}
builder.Services.AddSingleton<IWebhookDeliveries>(feedbackTable);
builder.Services.AddSingleton<PushHandler>();
builder.Services.AddSingleton<WebhookHandler>();
// Retention (loop F2c): once a day, what the service keeps is deleted when its time is up.
builder.Services.AddSingleton<Retention>();

builder.Build().Run();

namespace Kainor.TenantKeep.Feedback
{
    /// <summary>What the worker lets through to the host, kept here so a test runs the same filters.</summary>
    static class WorkerLogging
    {
        /// <summary>
        /// Warning and above only, and the code never logs anything a request carried. Except
        /// Retention's one run line a day, and the webhook's line for each delivery's pushes (loop
        /// F7c), which carry counts only. The categories are the types' own names, which is what
        /// ILogger&lt;T&gt; logs under, so renaming either type cannot drop its line (loop FS4c).
        /// </summary>
        internal static void Configure(ILoggingBuilder logging)
        {
            logging.SetMinimumLevel(LogLevel.Warning);
            logging.AddFilter(typeof(Retention).FullName, LogLevel.Information);
            logging.AddFilter(typeof(WebhookHandler).FullName, LogLevel.Information);
        }
    }
}
