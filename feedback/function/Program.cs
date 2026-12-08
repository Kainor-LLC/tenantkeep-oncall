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

// Warning and above only, and the code never logs anything a request carried.
builder.Logging.SetMinimumLevel(LogLevel.Warning);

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
builder.Services.AddSingleton<IFeedbackStore>(new TableFeedbackStore(options, identity));
builder.Services.AddSingleton<IEmailKey>(new KeyVaultEmailKey(Vault(options.EmailKeySecretUri), emailKey.Name));
builder.Services.AddSingleton<IGitHub>(provider => new GitHubApp(
    options,
    new KeyVaultPrivateKey(Vault(options.GitHubKeySecretUri), githubKey.Name),
    GitHubApp.NewHttpClient(),
    provider.GetRequiredService<TimeProvider>()));
// App Attest is loop F2b. Until it is built, every request is refused here, and no setting
// changes that.
builder.Services.AddSingleton<IAppAttest, AppAttestNotBuilt>();
builder.Services.AddSingleton<FeedbackHandler>();

builder.Build().Run();
