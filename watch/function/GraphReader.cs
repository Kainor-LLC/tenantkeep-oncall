using System.Collections.Concurrent;
using System.Net;
using System.Net.Http.Headers;
using System.Text.Json;
using Azure.Core;
using Azure.Identity;

namespace Kainor.TenantKeep.Watch;

/// <summary>
/// A Graph call refused or failed; carries only the status, whether Entra said the app is not
/// in the tenant, and whether it failed at the token, before Microsoft Graph was asked.
/// </summary>
public sealed class GraphException(HttpStatusCode status, bool notInTenant = false, bool atToken = false) : Exception($"Microsoft Graph answered {(int)status}.")
{
    public HttpStatusCode Status { get; } = status;
    /// <summary>
    /// No token for the organization could be had, so Microsoft Graph was never asked and
    /// <see cref="Status"/> is not its answer. The run line says "token" for it, not "503".
    /// </summary>
    public bool IsToken { get; } = atToken;
    /// <summary>
    /// The organization has not approved TenantKeep Watch, removed it, or approved less than
    /// a read needs. Right for a registration, which answers with the approval link.
    /// </summary>
    public bool IsConsent => Status is HttpStatusCode.Unauthorized or HttpStatusCode.Forbidden;
    /// <summary>
    /// Entra itself said the app is not in that tenant, when the token was asked for. The
    /// only signal the nightly cleanup acts on: a 403 from one read (no Entra ID P1 for the
    /// sign-in log, no Defender), a token endpoint that is briefly down, and a 401 from
    /// Microsoft Graph itself are none of them. Before the second review (R2-16,
    /// 2026-11-24) a Graph 401 counted, though only Entra's answer was meant to.
    /// </summary>
    public bool IsNotInTenant { get; } = notInTenant;
}

/// <summary>
/// Reads an organization's tenant as the TenantKeep Watch app. There is no secret: the app's
/// federated credential trusts this function's managed identity, whose token is the
/// assertion. A tenant that has not approved the app, or removed it, fails here.
/// </summary>
public sealed class GraphReader
{
    static readonly string[] GraphScope = ["https://graph.microsoft.com/.default"];
    static readonly string[] ExchangeScope = ["api://AzureADTokenExchange/.default"];
    readonly ConcurrentDictionary<string, TokenCredential> credentials = new();
    readonly Func<string, TokenCredential> credentialFor;
    readonly HttpClient http;

    public GraphReader(WatchOptions options, TokenCredential managedIdentity, HttpClient http)
        : this(t => new ClientAssertionCredential(t, options.WatchClientId, async ct =>
            (await managedIdentity.GetTokenAsync(new TokenRequestContext(ExchangeScope), ct)).Token), http)
    {
    }

    /// <summary>Each organization's credential from <paramref name="credentialFor"/>, so a test can take a whole run through without Entra.</summary>
    internal GraphReader(Func<string, TokenCredential> credentialFor, HttpClient http)
    {
        this.credentialFor = credentialFor;
        this.http = http;
    }

    TokenCredential For(string tenantId) => credentials.GetOrAdd(tenantId, credentialFor);

    /// <summary>The two Microsoft Graph versions a read may name. Every read is v1.0 but the non-interactive sign-ins, which only beta has.</summary>
    internal const string V1 = "v1.0", Beta = "beta";

    public async Task<JsonDocument> GetAsync(string tenantId, string pathAndQuery, CancellationToken ct, string version = V1) =>
        await RequestAsync(http, (await TokenAsync(For(tenantId), ct)).Token, pathAndQuery, ct, version);

    /// <summary>
    /// The page a read's <c>@odata.nextLink</c> names. Only a v1.0 Microsoft Graph address is
    /// asked, so the organization's token is never sent anywhere else; any other link is an
    /// answer not of the shape expected, which the run line calls "body".
    /// </summary>
    public async Task<JsonDocument> GetNextAsync(string tenantId, string nextLink, CancellationToken ct) =>
        await GetAsync(tenantId, NextPath(nextLink), ct);

    const string V1Root = "https://graph.microsoft.com/v1.0/";

    /// <summary>The path and query of a v1.0 next link, from its "/" on. Throws for a link anywhere else.</summary>
    internal static string NextPath(string nextLink) =>
        nextLink.StartsWith(V1Root, StringComparison.Ordinal)
            ? nextLink[(V1Root.Length - 1)..]
            : throw new InvalidOperationException("A next link that is not a Microsoft Graph v1.0 address.");

    /// <summary>The token for one organization. Its own method so a test can run its failures without a network.</summary>
    internal static async Task<AccessToken> TokenAsync(TokenCredential credential, CancellationToken ct)
    {
        try
        {
            return await credential.GetTokenAsync(new TokenRequestContext(GraphScope), ct);
        }
        catch (AuthenticationFailedException e)
        {
            // Only Entra saying the app is not in that tenant is "removed". Every other
            // failure to get a token (the managed identity or the token endpoint briefly
            // unavailable, throttling) is a passing one: reporting those as 401 too had the
            // nightly cleanup delete every organization the failure touched.
            throw IsNotInTenant(e)
                ? new GraphException(HttpStatusCode.Unauthorized, notInTenant: true, atToken: true)
                : new GraphException(HttpStatusCode.ServiceUnavailable, atToken: true);
        }
    }

    /// <summary>The read itself, with a token in hand. Its own method so a test can run it against an answer of its choosing.</summary>
    internal static async Task<JsonDocument> RequestAsync(HttpClient http, string token, string pathAndQuery, CancellationToken ct, string version = V1)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, "https://graph.microsoft.com/" + version + pathAndQuery);
        request.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        using var response = await http.SendAsync(request, ct);
        if (!response.IsSuccessStatusCode) throw new GraphException(response.StatusCode);
        await using var body = await response.Content.ReadAsStreamAsync(ct);
        return await JsonDocument.ParseAsync(body, cancellationToken: ct);
    }

    /// <summary>
    /// Whether a failed token request is Entra's definite answer that TenantKeep Watch is not
    /// in the tenant: no application there (AADSTS700016), no service principal
    /// (AADSTS7000229), the service principal disabled by the organization (AADSTS7000112),
    /// or no such tenant (AADSTS90002). A credential that could not be used at all is never
    /// that.
    /// </summary>
    internal static bool IsNotInTenant(Exception e)
    {
        if (e is CredentialUnavailableException) return false;
        var text = e.ToString();
        return NotInTenantCodes.Any(code => text.Contains(code, StringComparison.Ordinal));
    }

    static readonly string[] NotInTenantCodes = ["AADSTS700016", "AADSTS7000229", "AADSTS7000112", "AADSTS90002"];
}
