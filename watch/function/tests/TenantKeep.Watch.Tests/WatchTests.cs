using System.Globalization;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using Kainor.TenantKeep.Watch;
using TenantKeep.Relay;

namespace TenantKeep.Watch.Tests;

public class WatchTests
{
    [Fact]
    public void RegistrationNeedsOneOfTheFiveRoles()
    {
        Assert.True(new PhoneCaller("t", "o", new HashSet<string> { PhoneCaller.GlobalReader }).CanRegister);
        Assert.True(new PhoneCaller("t", "o", new HashSet<string> { PhoneCaller.SecurityOperator }).CanRegister);
        Assert.False(new PhoneCaller("t", "o", new HashSet<string>()).CanRegister);
        // Intune Administrator: not on the list.
        Assert.False(new PhoneCaller("t", "o", new HashSet<string> { "3a2c62db-5318-420d-8d74-23affee5d9d5" }).CanRegister);
    }

    [Fact]
    public void OnlyGlobalAndSecurityAdministratorsChooseTheWatchedAccounts()
    {
        Assert.True(new PhoneCaller("t", "o", new HashSet<string> { PhoneCaller.SecurityAdministrator }).CanConfigure);
        Assert.True(new PhoneCaller("t", "o", new HashSet<string> { PhoneCaller.GlobalAdministrator }).CanConfigure);
        Assert.False(new PhoneCaller("t", "o", new HashSet<string> { PhoneCaller.SecurityReader, PhoneCaller.GlobalReader }).CanConfigure);
    }

    [Fact]
    public void TheApprovalLinkIsTheTenantsAdminConsentForTheWatchApp()
    {
        var url = TenantSetup.ApprovalUrl("4470dc21-a4b7-4729-a232-56d4c0eedf73", "c6d985d1-20fd-4087-a2a7-089be1ef6b34");
        Assert.StartsWith("https://login.microsoftonline.com/4470dc21-a4b7-4729-a232-56d4c0eedf73/adminconsent?client_id=c6d985d1-20fd-4087-a2a7-089be1ef6b34", url);
        Assert.Contains("redirect_uri=https%3A%2F%2Fkainor.com%2Finstant-alerts%2Fapproved%2F", url);
    }

    [Fact]
    public void ADevicesKeyIsAHashNotItsToken()
    {
        var token = new string('a', 64);
        var key = DeviceRecord.KeyFor(token);
        Assert.Equal(64, key.Length);
        Assert.NotEqual(token, key);
        Assert.Equal(key, DeviceRecord.KeyFor(token));
    }

    [Fact]
    public void TheDerivedTenantPropertiesAreNotStored()
    {
        // Table Storage refuses arrays: BreakGlass must stay out of what is written.
        var property = typeof(TenantRecord).GetProperty(nameof(TenantRecord.BreakGlass))!;
        Assert.NotNull(property.GetCustomAttributes(typeof(System.Runtime.Serialization.IgnoreDataMemberAttribute), false).SingleOrDefault());
        Assert.Equal(["a", "b"], new TenantRecord { BreakGlassIds = "a,b" }.BreakGlass);
    }

    [Fact]
    public void TheAlertSealsForThePhoneAsTheRelayContractSays()
    {
        // The same seal AlertSender makes, opened as the phone opens it.
        using var phone = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        using var watcher = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var info = Encoding.ASCII.GetBytes("TenantKeep relay v1");
        var token = new string('b', 64);
        var plaintext = JsonSerializer.SerializeToUtf8Bytes(new { v = 1, kind = "breakGlassSignIn", body = "Kainor: break-glass sign-in" });
        var sealing = Hpke.SetupAuthSender(Hpke.PublicBytes(phone), watcher, info, 2, null);
        var ct = sealing.Seal(Encoding.ASCII.GetBytes(token), plaintext);
        var opening = Hpke.SetupAuthRecipient(sealing.Enc, phone, Hpke.PublicBytes(watcher), info, 2);
        Assert.Equal(plaintext, opening.Open(Encoding.ASCII.GetBytes(token), ct));
    }

    [Fact]
    public void IncidentAlertsNameTheSeverityAndTheCountNeverTheTitle()
    {
        Assert.Equal("Kainor: new high severity incident", TenantWatch.IncidentBody("Kainor", ["high"]));
        Assert.Equal("Kainor: 3 incidents, 1 high severity", TenantWatch.IncidentBody("Kainor", ["high", "medium", "medium"]));
        Assert.Equal("Kainor: 2 new incidents", TenantWatch.IncidentBody("Kainor", ["medium", "medium"]));
    }

    [Fact]
    public void OnlyItemsNotSeenBeforeCountAndTheCursorMovesToTheNewest()
    {
        using var page = JsonDocument.Parse("""{"value":[{"id":"a","createdDateTime":"2026-11-15T03:00:00Z"},{"id":"b","createdDateTime":"2026-11-15T03:05:00Z"}]}""");
        var cursor = DateTimeOffset.Parse("2026-11-15T02:50:00Z");
        var (fresh, newest, seen) = TenantWatch.Fresh(page, "createdDateTime", cursor, "a");
        Assert.Equal(1, fresh);
        Assert.Equal(DateTimeOffset.Parse("2026-11-15T03:05:00Z"), newest);
        Assert.Equal(["a", "b"], seen.Split(','));
    }

    // The review of 2026-11-23: what counts as an organization having removed Watch.

    [Fact]
    public void OnlyEntrasDefiniteAnswerMeansTheAppIsNotInTheTenant()
    {
        Assert.True(GraphReader.IsNotInTenant(new Azure.Identity.AuthenticationFailedException("AADSTS700016: Application with identifier 'x' was not found in the directory 'y'.")));
        Assert.True(GraphReader.IsNotInTenant(new Azure.Identity.AuthenticationFailedException("AADSTS7000229: The client application is missing service principal in the tenant.")));
        Assert.True(GraphReader.IsNotInTenant(new Azure.Identity.AuthenticationFailedException("AADSTS90002: Tenant 'z' not found.")));
        // A token endpoint or a managed identity that is briefly unavailable is not that.
        Assert.False(GraphReader.IsNotInTenant(new Azure.Identity.AuthenticationFailedException("ManagedIdentityCredential authentication failed: Service request failed. Status: 503")));
        Assert.False(GraphReader.IsNotInTenant(new Azure.Identity.AuthenticationFailedException("AADSTS50196: The server terminated an operation because it encountered a client request loop.")));
        Assert.False(GraphReader.IsNotInTenant(new Azure.Identity.CredentialUnavailableException("AADSTS700016 named in a credential that could not be used at all")));
    }

    [Fact]
    public void ARefusedReadIsNotARemovedOrganization()
    {
        // 403: no Entra ID P1 for the sign-in log, or no Defender. Still an approval question
        // for a registration, never a reason to delete.
        var refused = new GraphException(System.Net.HttpStatusCode.Forbidden);
        Assert.True(refused.IsConsent);
        Assert.False(refused.IsNotInTenant);
        Assert.False(new GraphException(System.Net.HttpStatusCode.ServiceUnavailable).IsNotInTenant);
        // A 401 from Microsoft Graph itself is a problem with the token, not a removal (R2-16).
        Assert.False(new GraphException(System.Net.HttpStatusCode.Unauthorized).IsNotInTenant);
        Assert.True(new GraphException(System.Net.HttpStatusCode.Unauthorized, notInTenant: true).IsNotInTenant);
    }

    [Fact]
    public void AnOrganizationIsDeletedOnlyAfterADayOfEntraSayingItIsGone()
    {
        var start = new DateTimeOffset(2026, 11, 23, 3, 14, 0, TimeSpan.Zero);
        var tenant = new TenantRecord { RowKey = "t", State = "ok" };

        // 03:14, a run fails for a passing reason; 03:15, the cleanup runs. Nothing is deleted.
        TenantWatch.Settle(tenant, ran: true, notInTenant: false, failed: true, start);
        Assert.Equal("error", tenant.State);
        Assert.False(Housekeeping.IsGone(tenant, start.AddMinutes(1)));

        // Entra says the app is not there. Still nothing for a day.
        TenantWatch.Settle(tenant, ran: true, notInTenant: true, failed: true, start);
        Assert.Equal("noConsent", tenant.State);
        Assert.False(Housekeeping.IsGone(tenant, start.AddMinutes(1)));
        Assert.False(Housekeeping.IsGone(tenant, start.AddHours(23)));

        // The time it was first said is kept across runs, so the day is counted from then.
        TenantWatch.Settle(tenant, ran: true, notInTenant: true, failed: true, start.AddHours(12));
        Assert.Equal(start, tenant.NoConsentSince);
        Assert.True(Housekeeping.IsGone(tenant, start.AddHours(24)));

        // One good run in between starts the day again.
        TenantWatch.Settle(tenant, ran: true, notInTenant: false, failed: false, start.AddHours(25));
        Assert.Null(tenant.NoConsentSince);
        Assert.False(Housekeeping.IsGone(tenant, start.AddHours(26)));
    }

    // Second review, R2-11: only TenantKeep's own apps may ask for a registering token.
    [Fact]
    public void OnlyTenantKeepsOwnAppsMayRegisterAPhone()
    {
        Assert.True(PhoneToken.FromTenantKeep("d7c387b7-8e67-4957-bc67-4b71824a60ea"));
        Assert.True(PhoneToken.FromTenantKeep("50C9AA83-4F5C-4203-A3C0-ADAB54A2BA3A"));
        Assert.False(PhoneToken.FromTenantKeep("e5b148e7-9689-40b2-9b09-9d0bef133049"), "the read registration does not hold the scope");
        Assert.False(PhoneToken.FromTenantKeep(Guid.NewGuid().ToString()));
        Assert.False(PhoneToken.FromTenantKeep(null));
    }

    // Second review, R2-6: an organization with no break-glass accounts named is checked
    // every fifth minute, and the minutes between must not clear what the check found.
    [Fact]
    public void AMinuteThatRanNoCheckLeavesTheStateAlone()
    {
        var start = new DateTimeOffset(2026, 11, 24, 3, 0, 0, TimeSpan.Zero);
        var tenant = new TenantRecord { RowKey = "t", State = "ok" };
        TenantWatch.Settle(tenant, ran: true, notInTenant: true, failed: true, start);
        for (var minute = 1; minute < 5; minute++)
            TenantWatch.Settle(tenant, ran: false, notInTenant: false, failed: false, start.AddMinutes(minute));
        Assert.Equal("noConsent", tenant.State);
        Assert.Equal(start, tenant.NoConsentSince);
        Assert.Equal(start, tenant.LastRun);
        Assert.True(Housekeeping.IsGone(tenant, start.AddHours(24)));
    }

    // Second review, R2-6: an organization whose phones have all gone is never asked
    // anything again, so its row went only when deleted here.
    [Fact]
    public void AnOrganizationWithNoPhonesLeftIsDeletedAtNight()
    {
        var now = new DateTimeOffset(2026, 11, 24, 3, 15, 0, TimeSpan.Zero);
        var quiet = new TenantRecord { RowKey = "t", State = "ok", Timestamp = now.AddDays(-3) };
        Assert.True(Housekeeping.ShouldDelete(quiet, gone: false, phonesLeft: 0, now));
        Assert.False(Housekeeping.ShouldDelete(quiet, gone: false, phonesLeft: 1, now), "an organization with a phone stays");
        // A registration saves the row a moment before its phone.
        var justSaved = new TenantRecord { RowKey = "t", State = "new", Timestamp = now.AddMinutes(-1) };
        Assert.False(Housekeeping.ShouldDelete(justSaved, gone: false, phonesLeft: 0, now));
        // Gone for a day goes whatever its phones.
        var gone = new TenantRecord { RowKey = "t", State = "noConsent", NoConsentSince = now.AddDays(-2), Timestamp = now };
        Assert.True(Housekeeping.ShouldDelete(gone, gone: Housekeeping.IsGone(gone, now), phonesLeft: 3, now));
    }

    // Second review, R2-12: a run and a registration that write one row each keep their own fields only.
    [Fact]
    public void ARunWrittenOverARegistrationKeepsTheNewAccountsAndTheirNewBaseline()
    {
        var read = new TenantRecord { RowKey = "t", Label = "Contoso", BreakGlassIds = "a", SignInCursor = DateTimeOffset.UnixEpoch, SeenSignInIds = "s1" };
        var ranFor = read.BreakGlassIds;
        // The run moves the cursors on its copy.
        read.SignInCursor = DateTimeOffset.UnixEpoch.AddHours(1);
        read.SeenSignInIds = "s1,s2";
        read.PolicyCursor = DateTimeOffset.UnixEpoch.AddHours(2);
        read.State = "ok";
        var outcome = TenantWatch.Snapshot(read);

        // Meanwhile an administrator's phone changed the accounts and the name.
        var now = new TenantRecord { RowKey = "t", Label = "Contoso Ltd" };
        Assert.True(DeviceFunctions.Apply(now, "Contoso Ltd", ["b", "a"]));
        TenantWatch.Reapply(outcome, ranFor, to: now);

        Assert.Equal("Contoso Ltd", now.Label);
        Assert.Equal("a,b", now.BreakGlassIds);
        Assert.Null(now.SignInCursor);
        Assert.Equal("", now.SeenSignInIds);
        Assert.Equal(outcome.PolicyCursor, now.PolicyCursor);
        Assert.Equal("ok", now.State);
    }

    [Fact]
    public void ARunWrittenOverACheckInThatChangedNothingKeepsItsCursor()
    {
        var outcome = TenantWatch.Snapshot(new TenantRecord { RowKey = "t", SignInCursor = DateTimeOffset.UnixEpoch.AddHours(3), SeenSignInIds = "x" });
        var now = new TenantRecord { RowKey = "t", BreakGlassIds = "a" };
        Assert.False(DeviceFunctions.Apply(now, "Contoso", ["a"]));
        TenantWatch.Reapply(outcome, "a", to: now);
        Assert.Equal(DateTimeOffset.UnixEpoch.AddHours(3), now.SignInCursor);
        Assert.Equal("x", now.SeenSignInIds);
    }

    // Second review, R2-10: an alert the relay did not take for a passing reason gets one more try.
    [Fact]
    public void APassingRefusalIsTriedOnceMoreAndAppleOrAGoneAppIsNot()
    {
        foreach (var status in new[] { 0, 429, 500, 503, 504 }) Assert.True(AlertSender.WorthAnotherTry(status), status.ToString());
        foreach (var status in new[] { 202, 400, 401, 402, 403, 410, 502 }) Assert.False(AlertSender.WorthAnotherTry(status), status.ToString());
    }

    [Fact]
    public void TheRunsSecondTriesRunOut()
    {
        var budget = new TenantWatch.Budget(2);
        Assert.True(budget.Take());
        Assert.True(budget.Take());
        Assert.False(budget.Take());
        Assert.False(budget.Take());
    }

    // Second review, R2-16: a mistake on Kainor's side makes every organization look gone.
    [Fact]
    public void ANightThatFindsTooManyOrganizationsGoneDeletesNone()
    {
        Assert.False(Housekeeping.TooManyGone(3, 10));
        Assert.True(Housekeeping.TooManyGone(4, 10));
        Assert.False(Housekeeping.TooManyGone(20, 200), "a tenth of a larger service");
        Assert.True(Housekeeping.TooManyGone(21, 200));
        Assert.False(Housekeeping.TooManyGone(0, 0));
    }

    // Second review, R2-13: reordering the accounts is not a change of accounts.
    [Fact]
    public void TheSameBreakGlassAccountsInAnotherOrderAreNotAChange()
    {
        Assert.True(DeviceFunctions.SameAccounts(["b", "a"], ["a", "b"]));
        Assert.True(DeviceFunctions.SameAccounts(["A"], ["a"]));
        Assert.False(DeviceFunctions.SameAccounts(["a"], ["a", "b"]));
        Assert.False(DeviceFunctions.SameAccounts(["a", "c"], ["a", "b"]));
    }

    // Second review, R2-5: no organization may register phones without end.
    [Fact]
    public void AnOrganizationMayRegisterTwentyPhonesAndACheckInIsNeverRefused()
    {
        Assert.Equal(20, DeviceFunctions.MaxPhonesPerOrganization);
        Assert.False(DeviceFunctions.OverPhoneLimit(19, alreadyRegistered: false));
        Assert.True(DeviceFunctions.OverPhoneLimit(20, alreadyRegistered: false));
        Assert.False(DeviceFunctions.OverPhoneLimit(20, alreadyRegistered: true), "the daily check-in of a phone already there");
    }

    // V2.1-PLAN.md, item 6: the app sends an empty list once, after an administrator who may
    // configure removes the organization's last break-glass account and confirms. The
    // registration's own steps: the gate, the lookup of the accounts' object IDs, the row.
    [Fact]
    public async Task AnEmptyListClearsTheOrganizationsListOnlyFromAnAdministratorWhoMayConfigure()
    {
        var admin = new PhoneCaller(Org, "o", new HashSet<string> { PhoneCaller.SecurityAdministrator });
        var reader = new PhoneCaller(Org, "o", new HashSet<string> { PhoneCaller.SecurityReader, PhoneCaller.GlobalReader });
        var asked = 0;
        using var http = new HttpClient(new Answering(_ => { asked++; return Task.FromResult(Reply(200)); }));
        var setup = new TenantSetup(new GraphReader(_ => new Granting(), http));
        TenantRecord Watching() => new() { RowKey = Org, Label = "Contoso", BreakGlassIds = "a,b", SignInCursor = DateTimeOffset.UnixEpoch, SeenSignInIds = "s1" };

        // From one who may configure: the list is cleared, and Graph is not asked anything.
        var cleared = Watching();
        var accounts = DeviceFunctions.AccountsToApply([], admin);
        Assert.NotNull(accounts);
        var ids = await setup.ObjectIdsAsync(Org, accounts!, CancellationToken.None);
        Assert.Empty(ids);
        Assert.Equal(0, asked);
        Assert.True(DeviceFunctions.Apply(cleared, "Contoso", ids));
        Assert.Equal("", cleared.BreakGlassIds);
        Assert.Empty(cleared.BreakGlass);
        Assert.Null(cleared.SignInCursor);

        // From one who may not: nothing changes.
        var kept = Watching();
        var ignored = DeviceFunctions.AccountsToApply([], reader);
        Assert.Null(ignored);
        Assert.False(DeviceFunctions.Apply(kept, "Contoso", ignored));
        Assert.Equal("a,b", kept.BreakGlassIds);
        Assert.Equal(DateTimeOffset.UnixEpoch, kept.SignInCursor);
        Assert.Equal("s1", kept.SeenSignInIds);

        // No list keeps it, from either: what every phone with an empty list sends.
        var unchanged = Watching();
        Assert.Null(DeviceFunctions.AccountsToApply(null, admin));
        Assert.False(DeviceFunctions.Apply(unchanged, "Contoso", DeviceFunctions.AccountsToApply(null, admin)));
        Assert.Equal("a,b", unchanged.BreakGlassIds);
    }

    [Fact]
    public void ARegistrationTellsAnEmptyListFromNone()
    {
        var token = new string('a', 64);
        var clearing = JsonSerializer.Deserialize<DeviceFunctions.RegisterBody>(
            $$"""{"deviceToken":"{{token}}","environment":"production","publicKey":"k","breakGlass":[]}""", JsonSerializerOptions.Web)!;
        Assert.NotNull(clearing.BreakGlass);
        Assert.Empty(clearing.BreakGlass!);
        var keeping = JsonSerializer.Deserialize<DeviceFunctions.RegisterBody>(
            $$"""{"deviceToken":"{{token}}","environment":"production","publicKey":"k"}""", JsonSerializerOptions.Web)!;
        Assert.Null(keeping.BreakGlass);
    }

    [Fact]
    public void AStateOfNoConsentWithNoTimeRecordedIsNotDeleted()
    {
        // A row written before this change has the state and no time. It waits for the next run to start its day.
        var old = new TenantRecord { RowKey = "t", State = "noConsent" };
        Assert.False(Housekeeping.IsGone(old, DateTimeOffset.UtcNow));
    }

    [Fact]
    public void APhonesKeyMustBeOnTheCurveNotOnlyTheRightLength()
    {
        using var real = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var point = real.ExportParameters(false).Q;
        var good = new byte[65];
        good[0] = 0x04;
        point.X!.CopyTo(good, 1);
        point.Y!.CopyTo(good, 33);
        Assert.True(DeviceFunctions.IsPublicKey(Base64Url.Encode(good)));

        // Right length, right first byte, not a point on P-256: once stored, and then every
        // run with an alert for that organization stopped at it.
        var bad = (byte[])good.Clone();
        bad[64] ^= 0x01;
        Assert.False(DeviceFunctions.IsPublicKey(Base64Url.Encode(bad)));
        Assert.False(DeviceFunctions.IsPublicKey(Base64Url.Encode(good[..64])));
        Assert.False(DeviceFunctions.IsPublicKey("not base64url!"));
        Assert.False(DeviceFunctions.IsPublicKey(null));
    }

    [Fact]
    public async Task AsTheAlertServiceTheRequestNamesNoOrganizationAndCarriesNoEntitlement()
    {
        // RELAY-API.md section 15. The relay refuses any other field, so this list is the contract.
        var device = new DeviceRecord { PartitionKey = "c0ffee00-1111-2222-3333-444455556666", RowKey = "key", DeviceToken = new string('b', 64), Environment = "production", PublicKey = "unused" };
        using var message = AlertSender.ServiceRequest("https://relay.example/relay/service", "the-services-token", device, "time-sensitive",
            new { suite = "DHKEM-P256-HKDF-SHA256/HKDF-SHA256/AES-256-GCM", mode = "auth", enc = "e", ct = "c" });

        Assert.Equal(HttpMethod.Post, message.Method);
        Assert.Equal("https://relay.example/relay/service", message.RequestUri!.ToString());
        Assert.Equal("Bearer", message.Headers.Authorization!.Scheme);
        Assert.Equal("the-services-token", message.Headers.Authorization.Parameter);

        var body = await message.Content!.ReadAsStringAsync();
        using var json = JsonDocument.Parse(body);
        Assert.Equal(["deviceToken", "envelope", "environment", "urgency", "v"], json.RootElement.EnumerateObject().Select(p => p.Name).Order());
        Assert.Equal(["ct", "enc", "mode", "suite"], json.RootElement.GetProperty("envelope").EnumerateObject().Select(p => p.Name).Order());
        Assert.Equal("time-sensitive", json.RootElement.GetProperty("urgency").GetString());
        Assert.DoesNotContain("c0ffee00", body);
        Assert.DoesNotContain("the-services-token", body);
    }

    [Fact]
    public void TheServiceRouteSitsBesideTheRelaysOwnAndIsOffUntilItsAudienceIsSet()
    {
        var options = new WatchOptions
        {
            StorageAccount = "s", WatchClientId = "w", SenderKeySecretUri = "u", EntitlementUrl = "e", AlertsApiAudience = "a",
            RelayUrl = "https://relay.example/relay",
        };
        Assert.Equal("https://relay.example/relay/service", options.RelayServiceUrl);
        Assert.Null(options.RelayServiceAudience);
    }

    [Fact]
    public void TheOnlyEndpointsAreTheTwoAPhoneCallsWithItsAdministratorsToken()
    {
        // The service once had four more, behind a function key, for setting an organization
        // up by hand. Whoever held that key could attach a phone to any organization that had
        // approved the service and receive its alerts. Nothing may be reachable by a key.
        var triggers = typeof(DeviceFunctions).Assembly.GetTypes()
            .SelectMany(t => t.GetMethods())
            .SelectMany(m => m.GetParameters())
            .Select(p => p.GetCustomAttributes(typeof(Microsoft.Azure.Functions.Worker.HttpTriggerAttribute), false).FirstOrDefault())
            .OfType<Microsoft.Azure.Functions.Worker.HttpTriggerAttribute>()
            .ToList();

        Assert.Equal(["delete v1/devices", "post v1/devices"], triggers.Select(t => $"{string.Join('+', t.Methods!)} {t.Route}").Order());
        Assert.All(triggers, t => Assert.Equal(Microsoft.Azure.Functions.Worker.AuthorizationLevel.Anonymous, t.AuthLevel));
    }

    [Fact]
    public void ARunSaysWhichAnswersItsUnsentAlertsGot()
    {
        Assert.Equal("none", TenantWatch.NotSent([]));
        Assert.Equal("0x1,403x2,429x1", TenantWatch.NotSent(new() { [429] = 1, [403] = 2, [0] = 1 }));
    }

    /// <summary>
    /// "Registered, and nothing arrived" had no answer in the log: three alerts went, two
    /// did not, and nothing said which phone was which or why Apple refused. The run now
    /// says, in counts, and names the outcome for the phone that registered last.
    /// </summary>
    [Fact]
    public void ARunSaysWhatBecameOfEveryAlertAndOfTheNewestPhones()
    {
        var outcomes = new TenantWatch.Outcomes();
        Assert.Equal("none", outcomes.ToString());

        var now = DateTimeOffset.UtcNow;
        outcomes.Add(202, null, "sandbox", now.AddDays(-1));
        outcomes.Add(502, "BadDeviceToken", "sandbox", now.AddHours(-2));
        outcomes.Add(202, null, "production", now);
        outcomes.Add(202, null, "sandbox", null);
        outcomes.Add(0, null, "somewhere else", now.AddHours(-3));
        Assert.Equal("0 unknown x1, 202 production x1, 202 sandbox x2, 502 BadDeviceToken sandbox x1; newest 202 production", outcomes.ToString());
    }

    /// <summary>
    /// A phone that moved between an Xcode build and a TestFlight build left addresses
    /// registered for the wrong one of Apple's services. Apple refused each on every alert,
    /// and they would have stayed for thirty days.
    /// </summary>
    [Fact]
    public void AnAddressAppleWillNeverDeliverToIsDropped()
    {
        Assert.True(TenantWatch.DeadAddress(410, null));
        Assert.True(TenantWatch.DeadAddress(502, "BadDeviceToken"));
        // Anything that may pass is kept: Apple busy, the relay's own refusals, another reason.
        Assert.False(TenantWatch.DeadAddress(202, null));
        Assert.False(TenantWatch.DeadAddress(502, "TooManyRequests"));
        Assert.False(TenantWatch.DeadAddress(502, null));
        Assert.False(TenantWatch.DeadAddress(503, "apns_unavailable"));
        Assert.False(TenantWatch.DeadAddress(401, "service_token_invalid"));
        Assert.False(TenantWatch.DeadAddress(429, "BadDeviceToken"));
        Assert.False(TenantWatch.DeadAddress(0, null));
    }

    [Fact]
    public void TheReasonForAnUnsentAlertIsOneWordFromTheRelayOrNothing()
    {
        // Apple's own identifier when Apple refused.
        Assert.Equal("BadDeviceToken", AlertSender.Reason("{\"error\":\"apns_rejected\",\"message\":\"Apple refused the notification: BadDeviceToken.\"}"));
        // The relay's code otherwise, and when Apple gave no identifier.
        Assert.Equal("apns_rejected", AlertSender.Reason("{\"error\":\"apns_rejected\",\"message\":\"Apple refused the notification: no reason given.\"}"));
        Assert.Equal("rate_limited", AlertSender.Reason("{\"error\":\"rate_limited\",\"message\":\"Too many requests. Try again shortly.\"}"));
        // Nothing that is not a plain identifier reaches the log.
        Assert.Null(AlertSender.Reason("{\"error\":\"a tenant 11111111-1111-4111-8111-111111111111\",\"message\":\"x\"}"));
        Assert.Null(AlertSender.Reason("{\"error\":[\"apns_rejected\"]}"));
        Assert.Null(AlertSender.Reason("\"apns_rejected\""));
        Assert.Null(AlertSender.Reason("<html>Bad Gateway</html>"));
        Assert.Null(AlertSender.Reason(""));
    }

    /// <summary>
    /// A refused phone sees only "401". The log says which kind of refusal it was, and
    /// nothing else: the token library's messages can quote the token.
    /// </summary>
    [Fact]
    public void ARefusalIsLoggedAsItsKindAndNothingFromTheToken()
    {
        Assert.Equal("Expired", PhoneToken.Reason(
            new Microsoft.IdentityModel.Tokens.SecurityTokenExpiredException("IDX10223: the token and its claims")));
        Assert.Equal("InvalidAudience", PhoneToken.Reason(
            new Microsoft.IdentityModel.Tokens.SecurityTokenInvalidAudienceException("IDX10214: the audience")));
        Assert.Equal("InvalidIssuer", PhoneToken.Reason(
            new Microsoft.IdentityModel.Tokens.SecurityTokenInvalidIssuerException("the issuer")));
        Assert.Equal("Argument", PhoneToken.Reason(new ArgumentException("the token")));
        Assert.Equal("invalid", PhoneToken.Reason(null));
    }

    // V2.1-PLAN.md, item 8: seven runs on 2026-11-23 and 24 said "failures=1" and nothing
    // more, four of them after the HttpClient's 20 seconds. The run line now says which read
    // or step failed and how.

    /// <summary>An HTTP answer of the test's choosing, so no read leaves the machine.</summary>
    sealed class Answering(Func<CancellationToken, Task<HttpResponseMessage>> answer) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct) => answer(ct);
    }

    /// <summary>A Graph that never answers: the read waits until something cancels it.</summary>
    static HttpClient Silent(TimeSpan timeout) => new(new Answering(async ct =>
    {
        await Task.Delay(Timeout.Infinite, ct);
        return new HttpResponseMessage(System.Net.HttpStatusCode.OK);
    })) { Timeout = timeout };

    static HttpClient Answers(System.Net.HttpStatusCode status, string body = """{"value":[]}""") =>
        new(new Answering(_ => Task.FromResult(new HttpResponseMessage(status) { Content = new StringContent(body) })));

    /// <summary>A sign-in log read, through the same request a run makes.</summary>
    static Func<Task> SignInRead(HttpClient http, CancellationToken ct) => async () =>
    {
        using var page = await GraphReader.RequestAsync(http, "a-token", "/auditLogs/signIns?$top=100", ct);
    };

    /// <summary>The lines a run writes, as Application Insights receives them.</summary>
    sealed class Lines : Microsoft.Extensions.Logging.ILogger<TenantWatch>
    {
        public List<string> Written { get; } = [];
        public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
        public bool IsEnabled(Microsoft.Extensions.Logging.LogLevel logLevel) => true;
        public void Log<TState>(Microsoft.Extensions.Logging.LogLevel logLevel, Microsoft.Extensions.Logging.EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
            Written.Add(formatter(state, exception));
    }

    sealed class Refusing(Exception refusal) : Azure.Core.TokenCredential
    {
        /// <summary>How many times a token was asked for.</summary>
        public int Asked { get; private set; }

        public override Azure.Core.AccessToken GetToken(Azure.Core.TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            Asked++;
            throw refusal;
        }

        public override ValueTask<Azure.Core.AccessToken> GetTokenAsync(Azure.Core.TokenRequestContext requestContext, CancellationToken cancellationToken)
        {
            Asked++;
            return ValueTask.FromException<Azure.Core.AccessToken>(refusal);
        }
    }

    [Fact]
    public async Task ARunSaysWhichReadFailedAndHow()
    {
        var failed = new TenantWatch.Failed();
        var live = CancellationToken.None;

        // No answer within the client's limit, as on the four runs that took 20 seconds.
        using (var silent = Silent(TimeSpan.FromMilliseconds(200)))
            Assert.Equal((true, false), await TenantWatch.ReadAsync(TenantWatch.SignIns, SignInRead(silent, live), failed, live));
        // Graph busy, and a body that is not Graph's.
        using (var busy = Answers(System.Net.HttpStatusCode.TooManyRequests))
            Assert.Equal((true, false), await TenantWatch.ReadAsync(TenantWatch.DirectoryAudits, SignInRead(busy, live), failed, live));
        using (var proxy = Answers(System.Net.HttpStatusCode.OK, "<html>Bad Gateway</html>"))
            Assert.Equal((true, false), await TenantWatch.ReadAsync(TenantWatch.Incidents, SignInRead(proxy, live), failed, live));
        // A read that worked counts nothing.
        using (var fine = Answers(System.Net.HttpStatusCode.OK))
            Assert.Equal((false, false), await TenantWatch.ReadAsync(TenantWatch.SignIns, SignInRead(fine, live), failed, live));

        var lines = new Lines();
        TenantWatch.LogRun(lines, organizations: 1, alerts: 0, failures: 1, failed, new TenantWatch.Skipped(), [], new TenantWatch.Outcomes(), new TenantWatch.Found(), new TenantWatch.Found());
        var line = Assert.Single(lines.Written);
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=1 failed=directoryAudits 429 x1, incidents body x1, signIns timeout x1 skipped=none notSent=none outcomes=none found=none held=none", line);

        // Get-WatchRuns.ps1 finds runs by their start and leaves out quiet ones by "alerts=0 failures=0".
        Assert.StartsWith("TenantWatch organizations", line);
        Assert.DoesNotContain("alerts=0 failures=0", line);
        var quiet = new Lines();
        TenantWatch.LogRun(quiet, 1, 0, 0, new TenantWatch.Failed(), new TenantWatch.Skipped(), [], new TenantWatch.Outcomes(), new TenantWatch.Found(), new TenantWatch.Found());
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=0 failed=none skipped=none notSent=none outcomes=none found=none held=none", Assert.Single(quiet.Written));
    }

    [Fact]
    public async Task TheHostEndingARunIsNotATimedOutRead()
    {
        // The same read that never answers, with the client's limit far off and the host
        // shutting the run down: that is not the read's failure, and is not counted.
        var failed = new TenantWatch.Failed();
        using var silent = Silent(TimeSpan.FromMinutes(5));
        using var host = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            TenantWatch.ReadAsync(TenantWatch.SignIns, SignInRead(silent, host.Token), failed, host.Token));
        Assert.Equal("none", failed.ToString());
    }

    [Fact]
    public async Task AReadWithNoTokenSaysTokenNotAnAnswerGraphNeverGave()
    {
        var failed = new TenantWatch.Failed();
        var live = CancellationToken.None;
        var passing = new Refusing(new Azure.Identity.AuthenticationFailedException("ManagedIdentityCredential authentication failed: Service request failed. Status: 503"));
        var gone = new Refusing(new Azure.Identity.AuthenticationFailedException("AADSTS700016: Application with identifier 'x' was not found in the directory 'y'."));

        Assert.Equal((true, false), await TenantWatch.ReadAsync(TenantWatch.SignIns, () => GraphReader.TokenAsync(passing, live), failed, live));
        Assert.Equal((true, true), await TenantWatch.ReadAsync(TenantWatch.SignIns, () => GraphReader.TokenAsync(gone, live), failed, live));
        Assert.Equal("signIns notInTenant x1, signIns token x1", failed.ToString());

        // What the registration and the nightly cleanup act on is as it was.
        var refused = await Assert.ThrowsAsync<GraphException>(() => GraphReader.TokenAsync(gone, live));
        Assert.Equal(System.Net.HttpStatusCode.Unauthorized, refused.Status);
        Assert.True(refused.IsNotInTenant);
        Assert.Equal(System.Net.HttpStatusCode.ServiceUnavailable, (await Assert.ThrowsAsync<GraphException>(() => GraphReader.TokenAsync(passing, live))).Status);
    }

    [Fact]
    public void AFailedStepSaysItsKindInAFixedWordAndNothingFromItsMessage()
    {
        // Messages that name an organization and a phone, as a library's can.
        const string tenant = "11111111-1111-4111-8111-111111111111";
        var phone = new string('b', 64);
        var failed = new TenantWatch.Failed();

        // The tables, as the storage library fails: an answer, or every try failed.
        failed.Add(TenantWatch.Store, TenantWatch.Kind(new Azure.RequestFailedException(503, $"tenant {tenant} unavailable")));
        failed.Add(TenantWatch.Store, TenantWatch.Kind(new AggregateException($"Retry failed after 4 tries for {tenant}.",
            new Azure.RequestFailedException(0, "no answer", new HttpRequestException($"No such host for {tenant}")))));
        failed.Add(TenantWatch.Store, TenantWatch.Kind(new AggregateException(new TaskCanceledException($"exceeded the configured timeout for {tenant}"))));
        // A row someone else added meanwhile, as the table answers the second writer.
        failed.Add(TenantWatch.Store, TenantWatch.Kind(new Azure.RequestFailedException(409, "The specified entity already exists.")));
        // An alert that could not be handed to the relay at all.
        failed.Add(TenantWatch.Send, TenantWatch.Kind(new Azure.Identity.AuthenticationFailedException($"no token for {tenant}")));
        failed.Add(TenantWatch.Send, TenantWatch.Kind(new System.Security.Cryptography.CryptographicException($"the key for {phone}")));
        failed.Add(TenantWatch.Send, TenantWatch.Kind(new JsonException($"entitlement for {tenant}")));

        var line = failed.ToString();
        Assert.Equal("send body x1, send other x1, send token x1, store 409 x1, store 503 x1, store network x1, store timeout x1", line);
        Assert.DoesNotContain("1111", line);
        Assert.DoesNotContain("bbbb", line);
    }

    // Review of item 8, R3-2: the storage library's failures of one shape gave the same word
    // whichever way Kind read them. These are of shapes that do not.

    [Fact]
    public void TheLastTrySaysWhatHappenedAndAFailureWithNoAnswerIsWhatLayUnderIt()
    {
        // Every try failed, each its own way, in the order tried: the last one is the kind.
        Assert.Equal("timeout", TenantWatch.Kind(new AggregateException(
            new Azure.RequestFailedException(503, "busy"), new TaskCanceledException("no answer in time"))));
        Assert.Equal("503", TenantWatch.Kind(new AggregateException(
            new TaskCanceledException("no answer in time"), new Azure.RequestFailedException(503, "busy"))));

        // No status, over a request that got no answer in time: that is a timeout, not "network".
        Assert.Equal("timeout", TenantWatch.Kind(new Azure.RequestFailedException(0, "no answer", new TaskCanceledException("no answer in time"))));
        // No status and nothing under it is "network", as before.
        Assert.Equal("network", TenantWatch.Kind(new Azure.RequestFailedException(0, "no answer")));
    }

    // A whole run, offline (second review of item 8, R2-1). The tests above prove each part on
    // its own, and a run that dropped what its parts reported still passed them. These take
    // organizations with one phone each through the run's own path, from the list of
    // organizations to the line it writes, against tables, credentials and answers of the
    // test's choosing. Nothing leaves the machine.

    const string Org = "aaaaaaaa-1111-4111-8111-aaaaaaaaaaaa", OtherOrg = "bbbbbbbb-2222-4222-8222-bbbbbbbbbbbb";

    /// <summary>What a table answered, with no headers, or only the ETag of a row it wrote.</summary>
    sealed class TableAnswer(int status, string? etag = null) : Azure.Response
    {
        public override int Status => status;
        public override string ReasonPhrase => "";
        public override Stream? ContentStream { get; set; }
        public override string ClientRequestId { get; set; } = "";
        public override void Dispose() { }
        static bool IsETag(string name) => string.Equals(name, "ETag", StringComparison.OrdinalIgnoreCase);
        protected override bool ContainsHeader(string name) => etag is not null && IsETag(name);
        protected override IEnumerable<Azure.Core.HttpHeader> EnumerateHeaders() => etag is null ? [] : [new("ETag", etag)];
        protected override bool TryGetHeader(string name, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out string? value)
        {
            value = etag is not null && IsETag(name) ? etag : null;
            return value is not null;
        }
        protected override bool TryGetHeaderValues(string name, [System.Diagnostics.CodeAnalysis.NotNullWhen(true)] out IEnumerable<string>? values)
        {
            values = etag is not null && IsETag(name) ? [etag] : null;
            return values is not null;
        }
    }

    /// <summary>A query's rows, or its failure, which comes as the storage library's does: while the rows are read.</summary>
    sealed class Rows<T>(List<T> rows, Exception? failure) : Azure.AsyncPageable<T> where T : notnull
    {
        public override async IAsyncEnumerable<Azure.Page<T>> AsPages(string? continuationToken = null, int? pageSizeHint = null)
        {
            await Task.Yield();
            if (failure is not null) throw failure;
            yield return Azure.Page<T>.FromValues(rows, null, new TableAnswer(200));
        }
    }

    /// <summary>
    /// A table in memory that fails where the test says: a query by the partition it reads, a
    /// write or a delete by the row. With <see cref="Stores"/>, it keeps what was written as
    /// Azure Tables does (Q19 review, R2-1): every read hands out a copy of the stored row, every
    /// write stores a copy and gives the row a new ETag, an update with an ETag that is not the
    /// stored row's is answered 412, an add over a row that is there 409, and each tenant row
    /// written is kept in <see cref="Writes"/>. Without it, rows are the test's own objects
    /// and nothing is written to them.
    /// </summary>
    sealed class Table : Azure.Data.Tables.TableClient
    {
        public List<Azure.Data.Tables.ITableEntity> Held { get; } = [];
        public bool Stores { get; init; }
        /// <summary>
        /// Called before each write to a stored tenant row is answered, with how many tenant
        /// writes came before it and the stored row itself, so a test can play a registration
        /// that writes the row meanwhile.
        /// </summary>
        public Action<int, TenantRecord>? BeforeWrite { get; init; }
        /// <summary>Each tenant row written, as written: its label, its accounts and its hold.</summary>
        public List<(string Label, string BreakGlassIds, string NonInteractiveAlerted)> Writes { get; } = [];
        /// <summary>How many writes were answered 412 or 409.</summary>
        public int Refused { get; private set; }
        int etags;

        static T Copy<T>(T row)
        {
            var copy = Activator.CreateInstance(row!.GetType())!;
            foreach (var property in row.GetType().GetProperties().Where(p => p.CanRead && p.CanWrite))
                property.SetValue(copy, property.GetValue(row));
            return (T)copy;
        }

        Task<Azure.Response> Store<T>(T entity, Azure.ETag? ifMatch) where T : Azure.Data.Tables.ITableEntity
        {
            var stored = Held.SingleOrDefault(r => r.PartitionKey == entity.PartitionKey && r.RowKey == entity.RowKey);
            if (stored is TenantRecord row) BeforeWrite?.Invoke(Writes.Count, row);
            // Looked up again, so a BeforeWrite that deleted the row, as the cleanup does, is
            // answered as Azure Tables answers a row that is not there.
            stored = Held.SingleOrDefault(r => r.PartitionKey == entity.PartitionKey && r.RowKey == entity.RowKey);
            var refusal = ifMatch is not { } match ? (stored is null ? 0 : 409)
                : stored is null ? 404
                : match != Azure.ETag.All && match != stored.ETag ? 412
                : 0;
            if (refusal != 0)
            {
                if (refusal != 404) Refused++;
                return Task.FromException<Azure.Response>(new Azure.RequestFailedException(refusal, "Refused by the table."));
            }
            var copy = Copy(entity);
            // A header as the table sends it, quoted, and the row's ETag as the client reads it back.
            var header = "W/\"written-" + ++etags + "\"";
            copy.ETag = new Azure.ETag(header);
            if (stored is not null) Held.Remove(stored);
            Held.Add(copy);
            if (copy is TenantRecord t) Writes.Add((t.Label, t.BreakGlassIds, t.NonInteractiveAlerted));
            return Task.FromResult<Azure.Response>(new TableAnswer(204, header));
        }
        public Func<string, Exception?> QueryFails { get; init; } = _ => null;
        public Func<string, Exception?> WriteFails { get; init; } = _ => null;
        public Func<string, Exception?> DeleteFails { get; init; } = _ => null;

        public override Task<Azure.Response<Azure.Data.Tables.Models.TableItem>> CreateIfNotExistsAsync(CancellationToken cancellationToken = default) =>
            Task.FromResult(Azure.Response.FromValue<Azure.Data.Tables.Models.TableItem>(null!, new TableAnswer(204)));

        public override Azure.AsyncPageable<T> QueryAsync<T>(System.Linq.Expressions.Expression<Func<T, bool>> filter, int? maxPerPage = null, IEnumerable<string>? select = null, CancellationToken cancellationToken = default)
        {
            var rows = Held.OfType<T>().Where(filter.Compile()).Select(r => Stores ? Copy(r) : r).ToList();
            return new Rows<T>(rows, rows.Select(r => QueryFails(r.PartitionKey)).FirstOrDefault(e => e is not null));
        }

        public override Task<Azure.NullableResponse<T>> GetEntityIfExistsAsync<T>(string partitionKey, string rowKey, IEnumerable<string>? select = null, CancellationToken cancellationToken = default) =>
            Task.FromResult(Held.OfType<T>().SingleOrDefault(r => r.PartitionKey == partitionKey && r.RowKey == rowKey) is { } found
                ? (Azure.NullableResponse<T>)Azure.Response.FromValue(Stores ? Copy(found) : found, new TableAnswer(200))
                : new Missing<T>());

        /// <summary>The row keys of every row added, as a registration adds one.</summary>
        public List<string> Added { get; } = [];

        public override Task<Azure.Response> AddEntityAsync<T>(T entity, CancellationToken cancellationToken = default)
        {
            Added.Add(entity.RowKey);
            return Stores && WriteFails(entity.RowKey) is null ? Store(entity, null) : Written(entity.RowKey);
        }

        public override Task<Azure.Response> UpdateEntityAsync<T>(T entity, Azure.ETag ifMatch, Azure.Data.Tables.TableUpdateMode mode = Azure.Data.Tables.TableUpdateMode.Merge, CancellationToken cancellationToken = default) =>
            Stores && WriteFails(entity.RowKey) is null ? Store(entity, ifMatch) : Written(entity.RowKey);

        /// <summary>The partition and row key of every row a delete was asked for and did not fail, in order.</summary>
        public List<(string Partition, string Row)> Deleted { get; } = [];

        public override Task<Azure.Response> DeleteEntityAsync(string partitionKey, string rowKey, Azure.ETag ifMatch = default, CancellationToken cancellationToken = default)
        {
            if (DeleteFails(rowKey) is { } e) return Task.FromException<Azure.Response>(e);
            Deleted.Add((partitionKey, rowKey));
            return Task.FromResult<Azure.Response>(new TableAnswer(204));
        }

        Task<Azure.Response> Written(string rowKey) =>
            WriteFails(rowKey) is { } e ? Task.FromException<Azure.Response>(e) : Task.FromResult<Azure.Response>(new TableAnswer(204));
    }

    /// <summary>A point read that found no row, as the storage library answers one.</summary>
    sealed class Missing<T> : Azure.NullableResponse<T>
    {
        public override bool HasValue => false;
        public override T Value => throw new InvalidOperationException("No row.");
        public override Azure.Response GetRawResponse() => new TableAnswer(404);
    }

    sealed class Granting : Azure.Core.TokenCredential
    {
        public override Azure.Core.AccessToken GetToken(Azure.Core.TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            new("not-a-token", DateTimeOffset.MaxValue);
        public override ValueTask<Azure.Core.AccessToken> GetTokenAsync(Azure.Core.TokenRequestContext requestContext, CancellationToken cancellationToken) =>
            ValueTask.FromResult(GetToken(requestContext, cancellationToken));
    }

    /// <summary>
    /// Microsoft Graph and the relay, answering by the host and path asked for; one path may
    /// never answer. A sign-in log, when given, answers the two sign-in reads by what each
    /// request asks for, and every request is kept in <paramref name="asked"/> with its body.
    /// </summary>
    sealed class Routing(Func<string, HttpResponseMessage> answer, string? neverAnswers, SignInLog? signIns = null, List<(Uri Uri, string Body)>? asked = null) : HttpMessageHandler
    {
        protected override async Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken ct)
        {
            var path = request.RequestUri!.Host + request.RequestUri.AbsolutePath;
            if (asked is not null)
            {
                var body = request.Content is null ? "" : await request.Content.ReadAsStringAsync(ct);
                lock (asked) asked.Add((request.RequestUri, body));
            }
            if (neverAnswers is not null && path.EndsWith(neverAnswers, StringComparison.Ordinal)) await Task.Delay(Timeout.Infinite, ct);
            if (signIns is not null && path.EndsWith("/auditLogs/signIns", StringComparison.Ordinal) && signIns.Answer(request.RequestUri) is { } page)
                return page;
            return answer(path);
        }
    }

    /// <summary>
    /// A stand-in sign-in log, answering as Microsoft Graph does: v1.0 gives interactive
    /// sign-ins only; beta gives the non-interactive ones only when the filter asks for them
    /// by signInEventTypes. Either way only the accounts the filter names. A version may
    /// instead answer with a status of the test's choosing.
    /// </summary>
    sealed class SignInLog
    {
        public List<(string Id, string UserId, bool NonInteractive, DateTimeOffset At)> Entries { get; } = [];
        public int? BetaAnswers { get; set; }
        public int? V1Answers { get; set; }

        public HttpResponseMessage? Answer(Uri uri)
        {
            var beta = uri.AbsolutePath.StartsWith("/beta/", StringComparison.Ordinal);
            if (!beta && !uri.AbsolutePath.StartsWith("/v1.0/", StringComparison.Ordinal)) return null;
            if ((beta ? BetaAnswers : V1Answers) is { } status) return Reply(status, "");
            var filter = Uri.UnescapeDataString(uri.Query);
            var nonInteractive = beta && filter.Contains("signInEventTypes/any(t: t eq 'nonInteractiveUser')", StringComparison.Ordinal);
            var rows = Entries.Where(e => e.NonInteractive == nonInteractive && filter.Contains($"userId eq '{e.UserId}'", StringComparison.Ordinal))
                .Select(e => filter.Contains("$select=id,createdDateTime,userId&", StringComparison.Ordinal)
                    ? $$"""{"id":"{{e.Id}}","createdDateTime":"{{e.At:O}}","userId":"{{e.UserId}}"}"""
                    : $$"""{"id":"{{e.Id}}","createdDateTime":"{{e.At:O}}"}""");
            return Reply(200, "{\"value\":[" + string.Join(',', rows) + "]}");
        }
    }

    static HttpResponseMessage Reply(int status, string body = """{"value":[]}""") =>
        new((System.Net.HttpStatusCode)status) { Content = new StringContent(body) };

    /// <summary>
    /// Whether a path is a read's. "signIns" is the interactive read, on v1.0, and
    /// "nonInteractiveSignIns" the non-interactive one, on beta: the same path otherwise.
    /// </summary>
    static bool Is(string path, string read) => read switch
    {
        TenantWatch.SignIns => path.EndsWith("/v1.0/auditLogs/signIns", StringComparison.Ordinal),
        TenantWatch.NonInteractiveSignIns => path.EndsWith("/beta/auditLogs/signIns", StringComparison.Ordinal),
        _ => path.EndsWith("/" + read, StringComparison.Ordinal),
    };

    /// <summary>The break-glass account every organization in <see cref="RunAsync"/> names.</summary>
    const string Named = "99999999-9999-4999-8999-999999999999";

    /// <summary>A break-glass sign-in the run has not seen, so the run has an alert to send.</summary>
    static HttpResponseMessage OneSignIn() =>
        Reply(200, $$"""{"value":[{"id":"sign-in-1","createdDateTime":"{{DateTimeOffset.UtcNow:O}}"}]}""");

    const string RelayRoute = "relay.invalid/relay/service";

    /// <summary>
    /// One run through <see cref="TenantWatch.RunAsync"/>, over organizations that each have a
    /// break-glass account, one phone, cursors from a minute ago, so nothing is a baseline,
    /// and the state "ok" that the run a minute ago left. Each organization is read with
    /// <paramref name="organizationCredential"/>, or one that always grants a token.
    /// <paramref name="earlierRoute"/> sends alerts the earlier way, before
    /// RELAY_SERVICE_AUDIENCE is set: an entitlement from the entitlement service in the body.
    /// <paramref name="signIns"/> answers the sign-in reads; <paramref name="asked"/> keeps every
    /// request; <paramref name="opened"/> gets each alert the relay was handed, opened as the
    /// phone opens it. <paramref name="seed"/> false runs over the tables as a run before left them.
    /// </summary>
    static async Task RunAsync(Lines lines, string[] organizations, Func<string, HttpResponseMessage> answer, bool slow = false,
        Table? tenants = null, Table? devices = null, Exception? noRelayToken = null, string? neverAnswers = null,
        TimeSpan? clientLimit = null, CancellationToken host = default, string? phoneKey = null,
        Azure.Core.TokenCredential? organizationCredential = null, bool earlierRoute = false,
        SignInLog? signIns = null, List<(Uri Uri, string Body)>? asked = null, List<JsonElement>? opened = null, bool seed = true)
    {
        tenants ??= new Table();
        devices ??= new Table();
        using var phone = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var minuteAgo = DateTimeOffset.UtcNow.AddMinutes(-1);
        foreach (var organization in seed ? organizations : [])
        {
            tenants.Held.Add(new TenantRecord
            {
                RowKey = organization, Label = "Organization", BreakGlassIds = Named, ETag = new Azure.ETag("read"),
                SignInCursor = minuteAgo, NonInteractiveCursor = minuteAgo, PolicyCursor = minuteAgo, IncidentCursor = minuteAgo, State = "ok", LastRun = minuteAgo,
            });
            var address = new string('c', 64);
            devices.Held.Add(new DeviceRecord
            {
                PartitionKey = organization, RowKey = DeviceRecord.KeyFor(address), DeviceToken = address, Environment = "production",
                PublicKey = phoneKey ?? Base64Url.Encode(Hpke.PublicBytes(phone)), LastSeen = minuteAgo,
            });
        }
        var options = new WatchOptions
        {
            StorageAccount = "unused", WatchClientId = "unused", SenderKeySecretUri = "https://vault.invalid/secrets/unused",
            RelayUrl = "https://relay.invalid/relay", EntitlementUrl = "https://entitlement.invalid/", RelayServiceAudience = earlierRoute ? null : "api://relay",
            AlertsApiAudience = "unused",
        };
        var requests = asked ?? (opened is null ? null : []);
        using var http = new HttpClient(new Routing(answer, neverAnswers, signIns, requests)) { Timeout = clientLimit ?? TimeSpan.FromSeconds(20) };
        using var senderKey = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        Azure.Core.TokenCredential relay = noRelayToken is null ? new Granting() : new Refusing(noRelayToken);
        var watch = new TenantWatch(new WatchStore(tenants, devices), new GraphReader(_ => organizationCredential ?? new Granting(), http),
            new AlertSender(options, relay, http, senderKey), lines);
        await watch.RunAsync(slow, host);
        if (opened is null || requests is null) return;
        foreach (var (uri, body) in requests.Where(r => r.Uri.Host + r.Uri.AbsolutePath == RelayRoute))
        {
            using var sent = JsonDocument.Parse(body);
            var envelope = sent.RootElement.GetProperty("envelope");
            var deviceToken = Encoding.ASCII.GetBytes(sent.RootElement.GetProperty("deviceToken").GetString()!);
            var opening = Hpke.SetupAuthRecipient(Base64Url.Decode(envelope.GetProperty("enc").GetString()!), phone, Hpke.PublicBytes(senderKey),
                Encoding.ASCII.GetBytes("TenantKeep relay v1"), 2);
            using var alert = JsonDocument.Parse(opening.Open(deviceToken, Base64Url.Decode(envelope.GetProperty("ct").GetString()!)));
            opened.Add(alert.RootElement.Clone());
        }
    }

    /// <summary>The one line a run wrote.</summary>
    static async Task<string> LineAsync(string[] organizations, Func<string, HttpResponseMessage> answer, bool slow = false,
        Table? tenants = null, Table? devices = null, Exception? noRelayToken = null, string? neverAnswers = null, TimeSpan? clientLimit = null,
        string? phoneKey = null, Azure.Core.TokenCredential? organizationCredential = null, bool earlierRoute = false)
    {
        var lines = new Lines();
        await RunAsync(lines, organizations, answer, slow, tenants, devices, noRelayToken, neverAnswers, clientLimit, phoneKey: phoneKey,
            organizationCredential: organizationCredential, earlierRoute: earlierRoute);
        return Assert.Single(lines.Written);
    }

    [Fact]
    public async Task ARunsOwnLineSaysASignInReadThatGotNoAnswer()
    {
        // As on the four runs that took 20 seconds, with the client's limit made short.
        var line = await LineAsync([Org], _ => Reply(200), neverAnswers: "/v1.0/auditLogs/signIns", clientLimit: TimeSpan.FromMilliseconds(200));
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=1 failed=signIns timeout x1 skipped=none notSent=none outcomes=none found=none held=none", line);
        // Get-WatchRuns.ps1 keeps it: it starts as a run's line does, and is not a quiet run's.
        Assert.StartsWith("TenantWatch organizations", line);
        Assert.DoesNotContain("alerts=0 failures=0", line);
    }

    [Fact]
    public async Task EachReadOfAFifthMinuteRunIsNamedForItself()
    {
        var line = await LineAsync([Org], path =>
            Is(path, "signIns") ? Reply(503)
            : Is(path, "directoryAudits") ? Reply(429)
            : Is(path, "incidents") ? Reply(200, "<html>Bad Gateway</html>")
            : Reply(200), slow: true);
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=1 failed=directoryAudits 429 x1, incidents body x1, signIns 503 x1 skipped=none notSent=none outcomes=none found=none held=none", line);
    }

    // Decided 2026-11-24, after item 8: an incidents read answered 403, by an organization
    // without Microsoft Defender XDR or one that approved less than that read needs, was
    // turned into nothing without a word. The line now says so in its own part, and it is
    // still no failure.

    [Fact]
    public async Task AnIncidentsReadAnswered403IsASkipNotAFailureAndLeavesTheStateAlone()
    {
        var tenants = new Table();
        var before = DateTimeOffset.UtcNow;
        var line = await LineAsync([Org], path => Is(path, "incidents") ? Reply(403, "") : Reply(200), slow: true, tenants: tenants);
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=0 failed=none skipped=incidents 403 x1 notSent=none outcomes=none found=none held=none", line);

        var organization = Assert.Single(tenants.Held.OfType<TenantRecord>());
        Assert.Equal("ok", organization.State);
        Assert.Null(organization.NoConsentSince);
        // This run settled the organization, so "ok" is its answer and not the last run's.
        Assert.True(organization.LastRun >= before);

        // Get-WatchRuns.ps1 leaves a run whose only news is a skip out of its list, by
        // "alerts=0 failures=0", and counts it among the runs that skipped a read.
        Assert.Contains("alerts=0 failures=0", line);
        Assert.Contains(" skipped=", line);
        Assert.DoesNotContain(" skipped=none", line);

        // A quiet run, on a fifth minute or not, still says it is one.
        foreach (var slow in new[] { true, false })
        {
            var quiet = await LineAsync([Org], _ => Reply(200), slow: slow);
            Assert.Equal("TenantWatch organizations=1 alerts=0 failures=0 failed=none skipped=none notSent=none outcomes=none found=none held=none", quiet);
            Assert.Contains("alerts=0 failures=0", quiet);
        }
    }

    [Fact]
    public async Task ASkipIsCountedApartFromAFailureInTheSameRun()
    {
        // Two organizations, each refused the incidents read and each throttled on the
        // directory audit log: two skips and two failures, each in its own part.
        var tenants = new Table();
        var line = await LineAsync([Org, OtherOrg], path =>
            Is(path, "incidents") ? Reply(403, "")
            : Is(path, "directoryAudits") ? Reply(429)
            : Reply(200), slow: true, tenants: tenants);
        Assert.Equal("TenantWatch organizations=2 alerts=0 failures=2 failed=directoryAudits 429 x2 skipped=incidents 403 x2 notSent=none outcomes=none found=none held=none", line);
        // The failure sets the state, and the skip beside it neither hides it nor adds to it.
        Assert.Equal(["error", "error"], tenants.Held.OfType<TenantRecord>().Select(t => t.State));
    }

    [Fact]
    public async Task ASaveThatFailsAfterAGoodReadIsTheStoresAndSaysWhatTheTableAnswered()
    {
        // The first organization's table answers 503. The second's row is written by someone
        // else during each of the three tries to save it, which the table answers 412.
        var tenants = new Table
        {
            WriteFails = row => row == Org ? new Azure.RequestFailedException(503, "busy") : new Azure.RequestFailedException(412, "changed"),
        };
        var line = await LineAsync([Org, OtherOrg], _ => Reply(200), tenants: tenants);
        Assert.Equal("TenantWatch organizations=0 alerts=0 failures=2 failed=store 412 x1, store 503 x1 skipped=none notSent=none outcomes=none found=none held=none", line);
    }

    [Fact]
    public async Task AReadThatFailsPastItsOwnCatchIsNamedForTheReadAndTheNextOrganizationStartsAtTheStore()
    {
        // The first organization's sign-in read throws what a read does not catch, so its run
        // stops there. The second organization's phones cannot be read.
        var devices = new Table { QueryFails = partition => partition == OtherOrg ? new Azure.RequestFailedException(503, "busy") : null };
        var line = await LineAsync([Org, OtherOrg], path => Is(path, "signIns") ? throw new NotSupportedException("unexpected") : Reply(200), devices: devices);
        Assert.Equal("TenantWatch organizations=0 alerts=0 failures=2 failed=signIns other x1, store 503 x1 skipped=none notSent=none outcomes=none found=none held=none", line);
    }

    [Fact]
    public async Task AnAlertThatCouldNotBeHandedToTheRelayIsTheSendStepsFailure()
    {
        Func<string, HttpResponseMessage> answer = path => Is(path, "signIns") ? OneSignIn() : path == RelayRoute ? Reply(202, "") : Reply(200);
        // With a token for the relay, the alert goes.
        Assert.Equal("TenantWatch organizations=1 alerts=1 failures=0 failed=none skipped=none notSent=none outcomes=202 production x1; newest 202 production found=signIns x1 held=none",
            await LineAsync([Org], answer));
        // Without one, it is never sent.
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=1 failed=send token x1 skipped=none notSent=0x1 outcomes=0 production x1; newest 0 production found=signIns x1 held=none",
            await LineAsync([Org], answer, noRelayToken: new Azure.Identity.AuthenticationFailedException("no token")));
        // A relay that does not answer, at the first try or the second, is the relay's 0 and no step's failure.
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=1 failed=none skipped=none notSent=0x1 outcomes=0 production x1; newest 0 production found=signIns x1 held=none",
            await LineAsync([Org], answer, neverAnswers: "/relay/service", clientLimit: TimeSpan.FromMilliseconds(200)));
        // A phone's key that is not a point on the curve: the alert cannot be sealed, so it is never sent.
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=1 failed=send other x1 skipped=none notSent=0x1 outcomes=0 production x1; newest 0 production found=signIns x1 held=none",
            await LineAsync([Org], answer, phoneKey: Base64Url.Encode([4, .. Enumerable.Repeat((byte)1, 64)])));
    }

    // Decided 2026-11-24, after item 8: when dropping an address Apple refused failed, the
    // send's catch also counted the alert as a 0 in notSent= and outcomes=, and that 0 could
    // become newest, for an alert the relay did answer. The alert is now counted once, with
    // the relay's answer, and the failed drop as a failure of its own, the store's.

    /// <summary>A run with one alert to send, which the relay answers with this status and body, in RELAY-API.md section 7.2's words.</summary>
    static Func<string, HttpResponseMessage> AppleRefuses(int status, string body) =>
        path => Is(path, "signIns") ? OneSignIn() : path == RelayRoute ? Reply(status, body) : Reply(200);

    const string BadDeviceToken = """{"error":"apns_rejected","message":"Apple refused the notification: BadDeviceToken."}""";
    const string Unregistered = """{"error":"device_unregistered","message":"Apple no longer recognizes this device token. Pair the phone again."}""";

    [Fact]
    public async Task AFailedDropOfAnAddressAppleRefusedIsTheStoresNotTheSends()
    {
        // The drop works: the alert Apple refused is one failure, one 502 and one outcome.
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=1 failed=none skipped=none notSent=502x1 outcomes=502 BadDeviceToken production x1; newest 502 BadDeviceToken production found=signIns x1 held=none",
            await LineAsync([Org], AppleRefuses(502, BadDeviceToken)));

        // The drop fails: the alert is counted as before, with the relay's answer and no 0,
        // and the drop is a second failure, the store's.
        var devices = new Table { DeleteFails = _ => new Azure.RequestFailedException(500, "busy") };
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=2 failed=store 500 x1 skipped=none notSent=502x1 outcomes=502 BadDeviceToken production x1; newest 502 BadDeviceToken production found=signIns x1 held=none",
            await LineAsync([Org], AppleRefuses(502, BadDeviceToken), devices: devices));
    }

    [Fact]
    public async Task AFailedDropOfAnAddressForAnAppThatIsGoneIsTheStoresAndTheAlertIsCountedOnce()
    {
        // The drop works: Apple's own 410 is no failure and no alert that did not go.
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=0 failed=none skipped=none notSent=none outcomes=410 device_unregistered production x1; newest 410 device_unregistered production found=signIns x1 held=none",
            await LineAsync([Org], AppleRefuses(410, Unregistered)));

        // The drop fails: that is the run's one failure, so failed= never stands beside
        // failures=0, and the alert is still counted once, as the relay answered it.
        var devices = new Table { DeleteFails = _ => new Azure.RequestFailedException(500, "busy") };
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=1 failed=store 500 x1 skipped=none notSent=none outcomes=410 device_unregistered production x1; newest 410 device_unregistered production found=signIns x1 held=none",
            await LineAsync([Org], AppleRefuses(410, Unregistered), devices: devices));
    }

    // Decided by Connor 2026-12-03, V2.1-PLAN item 12: four old rows in Kainor, most likely
    // registered under the bundle ID com.kainor.lapslock, were refused DeviceTokenNotForTopic
    // on every alert and stayed until they aged out. Such an address is now dropped as a
    // BadDeviceToken one is, but only in a run in which Apple took an alert, since a wrong
    // topic at the relay would give every phone the same refusal.

    const string NotForTopic = """{"error":"apns_rejected","message":"Apple refused the notification: DeviceTokenNotForTopic."}""";

    /// <summary>The row key of the one phone <see cref="RunAsync"/> seeds for each organization.</summary>
    static readonly string SeededPhone = DeviceRecord.KeyFor(new string('c', 64));

    /// <summary>A run with one alert for each organization's phone, which the relay answers in turn, in the order given.</summary>
    static Func<string, HttpResponseMessage> RelayAnswersInTurn(params (int Status, string Body)[] answers)
    {
        var next = 0;
        return path =>
        {
            if (Is(path, "signIns")) return OneSignIn();
            if (path != RelayRoute) return Reply(200);
            var (status, body) = answers[next++];
            return Reply(status, body);
        };
    }

    [Fact]
    public void AnAddressForAnotherAppIsToldApartFromADeadOne()
    {
        Assert.True(TenantWatch.AddressForAnotherApp(502, "DeviceTokenNotForTopic"));
        Assert.False(TenantWatch.DeadAddress(502, "DeviceTokenNotForTopic"));
        Assert.False(TenantWatch.AddressForAnotherApp(502, "BadDeviceToken"));
        Assert.False(TenantWatch.AddressForAnotherApp(410, null));
        Assert.False(TenantWatch.AddressForAnotherApp(429, "DeviceTokenNotForTopic"));
        Assert.False(TenantWatch.AddressForAnotherApp(502, null));
    }

    [Fact]
    public async Task AnAddressForAnotherAppIsDroppedOnceAppleTookAnAlertInTheSameRun()
    {
        // Refused before any alert was taken: dropped at the end of the run, once the other
        // phone's 202 has proved the topic. Counted once, as a BadDeviceToken alert is.
        var devices = new Table();
        Assert.Equal("TenantWatch organizations=2 alerts=1 failures=1 failed=none skipped=none notSent=502x1 outcomes=202 production x1, 502 DeviceTokenNotForTopic production x1; newest 202 production found=signIns x2 held=none",
            await LineAsync([Org, OtherOrg], RelayAnswersInTurn((502, NotForTopic), (202, "")), devices: devices));
        Assert.Equal([(Org, SeededPhone)], devices.Deleted);

        // Refused after one was taken: the same.
        devices = new Table();
        Assert.Equal("TenantWatch organizations=2 alerts=1 failures=1 failed=none skipped=none notSent=502x1 outcomes=202 production x1, 502 DeviceTokenNotForTopic production x1; newest 502 DeviceTokenNotForTopic production found=signIns x2 held=none",
            await LineAsync([Org, OtherOrg], RelayAnswersInTurn((202, ""), (502, NotForTopic)), devices: devices));
        Assert.Equal([(OtherOrg, SeededPhone)], devices.Deleted);
    }

    [Fact]
    public async Task ARefusalForAnotherReasonIsNotDroppedEvenWhenAppleTookAnAlertInTheRun()
    {
        // Only DeviceTokenNotForTopic waits for the run's end: any other 502 Apple gives, or
        // one with no reason, keeps its phone, as before (first review, R1-3).
        foreach (var body in new[]
        {
            """{"error":"apns_rejected","message":"Apple refused the notification: TopicDisallowed."}""",
            """{"error":"apns_rejected","message":"Apple refused the notification: PayloadTooLarge."}""",
            "",
        })
        {
            var devices = new Table();
            await LineAsync([Org, OtherOrg], RelayAnswersInTurn((502, body), (202, "")), devices: devices);
            Assert.Empty(devices.Deleted);
        }
    }

    [Fact]
    public async Task OnlyTheRefusedPhoneIsDroppedWhenAnotherPhoneOfTheSameOrganizationTookTheAlert()
    {
        // Kainor's case: rows registered for another app beside a phone in use, in one
        // organization. The refused row goes, the phone that took the alert stays (first review, R1-4).
        var devices = new Table();
        var oldAddress = new string('d', 64);
        using var oldPhone = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        devices.Held.Add(new DeviceRecord
        {
            PartitionKey = Org, RowKey = DeviceRecord.KeyFor(oldAddress), DeviceToken = oldAddress, Environment = "production",
            PublicKey = Base64Url.Encode(Hpke.PublicBytes(oldPhone)), LastSeen = DateTimeOffset.UtcNow.AddDays(-20),
        });
        // The old row was seeded first, so it is sent to first; the phone RunAsync seeds is second.
        Assert.Equal("TenantWatch organizations=1 alerts=1 failures=1 failed=none skipped=none notSent=502x1 outcomes=202 production x1, 502 DeviceTokenNotForTopic production x1; newest 202 production found=signIns x1 held=none",
            await LineAsync([Org], RelayAnswersInTurn((502, NotForTopic), (202, "")), devices: devices));
        Assert.Equal([(Org, DeviceRecord.KeyFor(oldAddress))], devices.Deleted);
        Assert.NotEqual(SeededPhone, DeviceRecord.KeyFor(oldAddress));
    }

    [Fact]
    public async Task ARunInWhichEveryAlertIsNotForTheTopicDropsNothing()
    {
        // What a wrong APNs topic at the relay looks like: every phone refused the same way.
        var devices = new Table();
        Assert.Equal("TenantWatch organizations=2 alerts=0 failures=2 failed=none skipped=none notSent=502x2 outcomes=502 DeviceTokenNotForTopic production x2; newest 502 DeviceTokenNotForTopic production found=signIns x2 held=none",
            await LineAsync([Org, OtherOrg], RelayAnswersInTurn((502, NotForTopic), (502, NotForTopic)), devices: devices));
        Assert.Empty(devices.Deleted);

        // One organization, one phone, refused: nothing proves the topic, so nothing goes.
        devices = new Table();
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=1 failed=none skipped=none notSent=502x1 outcomes=502 DeviceTokenNotForTopic production x1; newest 502 DeviceTokenNotForTopic production found=signIns x1 held=none",
            await LineAsync([Org], AppleRefuses(502, NotForTopic), devices: devices));
        Assert.Empty(devices.Deleted);
    }

    [Fact]
    public async Task AFailedDropOfAnAddressForAnotherAppIsTheStoresAndTheAlertIsCountedOnce()
    {
        var devices = new Table { DeleteFails = _ => new Azure.RequestFailedException(500, "busy") };
        Assert.Equal("TenantWatch organizations=2 alerts=1 failures=2 failed=store 500 x1 skipped=none notSent=502x1 outcomes=202 production x1, 502 DeviceTokenNotForTopic production x1; newest 202 production found=signIns x2 held=none",
            await LineAsync([Org, OtherOrg], RelayAnswersInTurn((502, NotForTopic), (202, "")), devices: devices));
        Assert.Empty(devices.Deleted);
    }

    [Fact]
    public async Task ADeadAddressIsStillDroppedAtOnceWithNoAlertTakenInTheRun()
    {
        // BadDeviceToken and 410 need no alert taken: their refusal says nothing about the topic.
        foreach (var (status, body) in new[] { (502, BadDeviceToken), (410, Unregistered) })
        {
            var devices = new Table();
            await LineAsync([Org, OtherOrg], RelayAnswersInTurn((status, body), (status, body)), devices: devices);
            Assert.Equal([(Org, SeededPhone), (OtherOrg, SeededPhone)], devices.Deleted);
        }
    }

    [Fact]
    public async Task ARunEndsWithoutItsLineWhenTheHostStopsItOrTheListOfOrganizationsCannotBeRead()
    {
        var stopped = new Lines();
        using (var host = new CancellationTokenSource(TimeSpan.FromMilliseconds(200)))
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                RunAsync(stopped, [Org], _ => Reply(200), neverAnswers: "/signIns", clientLimit: TimeSpan.FromMinutes(5), host: host.Token));
        Assert.Empty(stopped.Written);

        var unlisted = new Lines();
        var tenants = new Table { QueryFails = _ => new Azure.RequestFailedException(503, "busy") };
        await Assert.ThrowsAsync<Azure.RequestFailedException>(() => RunAsync(unlisted, [Org], _ => Reply(200), tenants: tenants));
        Assert.Empty(unlisted.Written);
    }

    // The tests and words the reviews of item 8 and its follow-ups noted, decided by Connor on
    // 2026-11-24. Each holds a line of the run that no test held before.

    /// <summary>
    /// Review of item 8, R3-1: Entra's answer that TenantKeep Watch is not in the organization
    /// is carried from the sign-in read to the row's state, which the nightly cleanup acts on,
    /// and the run asks that organization nothing more.
    /// </summary>
    [Fact]
    public async Task AnOrganizationEntraSaysIsNotInTheTenantIsAskedNothingMoreAndLeftAsNoConsent()
    {
        var tenants = new Table();
        var gone = new Refusing(new Azure.Identity.AuthenticationFailedException("AADSTS700016: Application with identifier 'x' was not found in the directory 'y'."));
        var asked = new List<string>();
        var before = DateTimeOffset.UtcNow;
        var line = await LineAsync([Org], path =>
        {
            asked.Add(path);
            return Reply(200);
        }, slow: true, tenants: tenants, organizationCredential: gone);

        // One read listed, on a fifth minute that would otherwise have made three.
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=1 failed=signIns notInTenant x1 skipped=none notSent=none outcomes=none found=none held=none", line);
        // Entra was asked once, for the sign-in read, and Microsoft Graph never.
        Assert.Equal(1, gone.Asked);
        Assert.Empty(asked);

        var organization = Assert.Single(tenants.Held.OfType<TenantRecord>());
        Assert.Equal("noConsent", organization.State);
        Assert.NotNull(organization.NoConsentSince);
        Assert.True(organization.NoConsentSince >= before);
        Assert.True(organization.LastRun >= before);
    }

    /// <summary>
    /// Review of the failed drop, R1-1: the host stopping a run while it drops an address
    /// Apple refused ends the run, as it does anywhere else in it. It is not the store's
    /// failure, and the run writes no line.
    /// </summary>
    [Fact]
    public async Task ARunEndsWithoutItsLineWhenTheHostStopsItWhileItDropsAnAddress()
    {
        foreach (var (status, body) in new[] { (502, BadDeviceToken), (410, Unregistered) })
        {
            var stopped = new Lines();
            var drops = 0;
            using var host = new CancellationTokenSource();
            // The host stops during the drop, and the table's library gives up as it does then.
            var devices = new Table
            {
                DeleteFails = _ =>
                {
                    drops++;
                    host.Cancel();
                    return new OperationCanceledException(host.Token);
                },
            };
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                RunAsync(stopped, [Org], AppleRefuses(status, body), devices: devices, host: host.Token));
            Assert.Equal(1, drops);
            Assert.Empty(stopped.Written);
        }
    }

    /// <summary>
    /// Review of item 8, R3-5, as far as a test reaches: a status after "send" is never the
    /// relay's, whose answers are in notSent=, and never the entitlement service's, which the
    /// earlier route asks first. Key Vault's own answers, the one source of such a status, are
    /// not reached here: the run is given its sender key.
    /// </summary>
    [Fact]
    public async Task OnTheEarlierRouteTheRelaysAnswersAreInNotSentAndARefusingEntitlementServiceIsAZero()
    {
        const string Entitlement = "entitlement.invalid/", EarlierRelay = "relay.invalid/relay";
        var asked = new List<string>();
        // A fresh answer for every request, as a real service gives.
        Func<string, HttpResponseMessage> Route(Func<HttpResponseMessage> entitlement, Func<HttpResponseMessage> relay) => path =>
        {
            asked.Add(path);
            return Is(path, "signIns") ? OneSignIn() : path == Entitlement ? entitlement() : path == EarlierRelay ? relay() : Reply(200);
        };

        // The relay refuses the alert: its answer, and nothing under failed=.
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=1 failed=none skipped=none notSent=403x1 outcomes=403 production x1; newest 403 production found=signIns x1 held=none",
            await LineAsync([Org], Route(() => Reply(200, """{"token":"an-entitlement"}"""), () => Reply(403, "")), earlierRoute: true));
        Assert.Contains(EarlierRelay, asked);

        // The entitlement service refuses, at the first try and the second: a 0, as a relay
        // that does not answer is, and nothing under failed=. The relay is never asked.
        asked.Clear();
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=1 failed=none skipped=none notSent=0x1 outcomes=0 production x1; newest 0 production found=signIns x1 held=none",
            await LineAsync([Org], Route(() => Reply(403, ""), () => Reply(202, "")), earlierRoute: true));
        Assert.Equal(2, asked.Count(p => p == Entitlement));
        Assert.DoesNotContain(EarlierRelay, asked);

        // An entitlement answer not of the shape expected is the one way the entitlement
        // service shows under send, and as "body", never a status.
        asked.Clear();
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=1 failed=send body x1 skipped=none notSent=0x1 outcomes=0 production x1; newest 0 production found=signIns x1 held=none",
            await LineAsync([Org], Route(() => Reply(200, "{}"), () => Reply(202, "")), earlierRoute: true));
        Assert.DoesNotContain(EarlierRelay, asked);
    }

    // V2.1-PLAN.md, item 5, decision D2: a stolen refresh token used on a break-glass account
    // is a non-interactive sign-in, which the v1.0 sign-in log does not return. The watcher
    // reads those too, through beta's signInEventTypes filter, on the same minute.

    static readonly Func<string, HttpResponseMessage> Relaying = path => path == RelayRoute ? Reply(202, "") : Reply(200);

    [Fact]
    public async Task ANonInteractiveSignInByANamedAccountAlertsAndSaysSo()
    {
        var log = new SignInLog();
        log.Entries.Add(("sign-in-other", "88888888-8888-4888-8888-888888888888", true, DateTimeOffset.UtcNow));
        var opened = new List<JsonElement>();

        // Another account's non-interactive sign-in: not asked for, so no alert.
        var lines = new Lines();
        await RunAsync(lines, [Org], Relaying, signIns: log, opened: opened);
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=0 failed=none skipped=none notSent=none outcomes=none found=none held=none", Assert.Single(lines.Written));
        Assert.Empty(opened);

        // The named account's: an alert, which says it was non-interactive.
        log.Entries.Add(("sign-in-named", Named, true, DateTimeOffset.UtcNow));
        lines = new Lines();
        await RunAsync(lines, [Org], Relaying, signIns: log, opened: opened);
        Assert.Equal("TenantWatch organizations=1 alerts=1 failures=0 failed=none skipped=none notSent=none outcomes=202 production x1; newest 202 production found=nonInteractiveSignIns x1 held=none", Assert.Single(lines.Written));
        var alert = Assert.Single(opened);
        Assert.Equal("breakGlassSignIn", alert.GetProperty("kind").GetString());
        Assert.Equal("Non-interactive break-glass sign-in", alert.GetProperty("title").GetString());
        Assert.Equal("Organization: non-interactive break-glass sign-in", alert.GetProperty("body").GetString());
        Assert.Equal("tenantkeep://people", alert.GetProperty("link").GetString());
    }

    [Fact]
    public async Task AnInteractiveSignInSaysItWasInteractive()
    {
        var log = new SignInLog();
        log.Entries.Add(("sign-in-named", Named, false, DateTimeOffset.UtcNow));
        var opened = new List<JsonElement>();
        await RunAsync(new Lines(), [Org], Relaying, signIns: log, opened: opened);
        var alert = Assert.Single(opened);
        Assert.Equal("Break-glass sign-in", alert.GetProperty("title").GetString());
        Assert.Equal("Organization: interactive break-glass sign-in", alert.GetProperty("body").GetString());
        Assert.Equal("Organization: 2 non-interactive break-glass sign-ins", TenantWatch.BreakGlassAlert("Organization", 2, nonInteractive: true).Body);
    }

    // The run line says what each kind of read found, so the day the filter is checked, and
    // the days after publishing, the line alone tells a non-interactive sign-in from an
    // interactive one (first review of D2, R1-1).
    [Fact]
    public async Task TheRunLineCountsEachKindOfSignInOnItsOwn()
    {
        var log = new SignInLog();
        log.Entries.Add(("sign-in-a", Named, false, DateTimeOffset.UtcNow));
        log.Entries.Add(("sign-in-b", Named, true, DateTimeOffset.UtcNow));
        log.Entries.Add(("sign-in-c", Named, true, DateTimeOffset.UtcNow));
        var opened = new List<JsonElement>();
        var lines = new Lines();
        await RunAsync(lines, [Org], Relaying, signIns: log, opened: opened);
        Assert.Equal("TenantWatch organizations=1 alerts=2 failures=0 failed=none skipped=none notSent=none outcomes=202 production x2; newest 202 production found=nonInteractiveSignIns x2, signIns x1 held=none",
            Assert.Single(lines.Written));
        Assert.Equal(["Organization: interactive break-glass sign-in", "Organization: 2 non-interactive break-glass sign-ins"],
            opened.Select(a => a.GetProperty("body").GetString() ?? "").ToArray());
    }

    [Fact]
    public async Task TheNonInteractiveReadIsBetaWithTheEventTypeFilterForTheNamedAccountsOnly()
    {
        var asked = new List<(Uri Uri, string Body)>();
        await RunAsync(new Lines(), [Org], Relaying, signIns: new SignInLog(), asked: asked);
        var reads = asked.Where(r => r.Uri.AbsolutePath.EndsWith("/auditLogs/signIns", StringComparison.Ordinal)).Select(r => r.Uri).ToList();
        Assert.Equal(2, reads.Count);
        var interactive = Assert.Single(reads, u => u.AbsolutePath == "/v1.0/auditLogs/signIns");
        var nonInteractive = Assert.Single(reads, u => u.AbsolutePath == "/beta/auditLogs/signIns");
        Assert.Equal("graph.microsoft.com", nonInteractive.Host);
        var filter = Uri.UnescapeDataString(nonInteractive.Query);
        // userId too, the account's object ID, because the hold is per account (Q19).
        Assert.StartsWith("?$select=id,createdDateTime,userId&$top=100&$filter=(userId eq '" + Named + "') and createdDateTime ge ", filter);
        Assert.StartsWith("?$select=id,createdDateTime&", Uri.UnescapeDataString(interactive.Query));
        Assert.EndsWith(" and signInEventTypes/any(t: t eq 'nonInteractiveUser')", filter);
        Assert.DoesNotContain("signInEventTypes", Uri.UnescapeDataString(interactive.Query));
    }

    [Fact]
    public async Task ANonInteractiveSignInAlreadySeenDoesNotAlertAgain()
    {
        var log = new SignInLog();
        log.Entries.Add(("sign-in-named", Named, true, DateTimeOffset.UtcNow));
        var tenants = new Table();
        var devices = new Table();
        var first = new Lines();
        await RunAsync(first, [Org], Relaying, tenants: tenants, devices: devices, signIns: log);
        Assert.Contains(" alerts=1 ", Assert.Single(first.Written));
        var organization = Assert.Single(tenants.Held.OfType<TenantRecord>());
        Assert.Equal("sign-in-named", organization.SeenNonInteractiveIds);
        Assert.Equal("", organization.SeenSignInIds);

        // The next minute reads the same entry again, inside the fifteen minutes it looks
        // back, and says nothing: not found, so not held either. A new one by the same
        // account inside the hour is found and held (Q19), and a new one alerts once the
        // hour is up: ANonInteractiveRepeatIsHeldForAnHourPerAccount.
        var second = new Lines();
        await RunAsync(second, [Org], Relaying, tenants: tenants, devices: devices, signIns: log, seed: false);
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=0 failed=none skipped=none notSent=none outcomes=none found=none held=none", Assert.Single(second.Written));
        log.Entries.Add(("sign-in-named-2", Named, true, DateTimeOffset.UtcNow));
        var third = new Lines();
        await RunAsync(third, [Org], Relaying, tenants: tenants, devices: devices, signIns: log, seed: false);
        Assert.Contains(" alerts=0 ", Assert.Single(third.Written));
        Assert.EndsWith(" found=nonInteractiveSignIns x1 held=nonInteractiveSignIns x1", third.Written[0]);
    }

    // Q19, decided by Connor on 2026-11-28 ("One per hour"): a refresh token in use signs in
    // again every few minutes, so each break-glass account's non-interactive sign-ins alert
    // once, then at most once an hour while they continue. Interactive ones alert every time.
    // The hold is kept on the organization's row, and every run below is a new TenantWatch
    // over the same tables, as a restarted service is.

    const string SecondNamed = "77777777-7777-4777-8777-777777777777";

    [Fact]
    public async Task ANonInteractiveRepeatIsHeldForAnHourPerAccount()
    {
        var log = new SignInLog();
        var tenants = new Table();
        var devices = new Table();
        var opened = new List<JsonElement>();
        async Task<string> Run(bool seed = false)
        {
            var lines = new Lines();
            // Only the seeding run's phone key is this run's own, so only its alerts can be opened.
            await RunAsync(lines, [Org], Relaying, tenants: tenants, devices: devices, signIns: log, opened: seed ? opened : null, seed: seed);
            return Assert.Single(lines.Written);
        }

        // The first alerts, and starts the account's hour on the row.
        log.Entries.Add(("n-1", Named, true, DateTimeOffset.UtcNow));
        var before = DateTimeOffset.UtcNow;
        Assert.Equal("TenantWatch organizations=1 alerts=1 failures=0 failed=none skipped=none notSent=none outcomes=202 production x1; newest 202 production found=nonInteractiveSignIns x1 held=none", await Run(seed: true));
        var organization = Assert.Single(tenants.Held.OfType<TenantRecord>());
        var hold = organization.NonInteractiveAlerted.Split(':');
        Assert.Equal(Named, hold[0]);
        Assert.InRange(long.Parse(hold[1], CultureInfo.InvariantCulture), before.ToUnixTimeSeconds(), DateTimeOffset.UtcNow.ToUnixTimeSeconds());
        Assert.Equal("Organization: non-interactive break-glass sign-in", Assert.Single(opened).GetProperty("body").GetString());

        // Two more inside the hour, from a restarted service: found, held, no alert.
        log.Entries.Add(("n-2", Named, true, DateTimeOffset.UtcNow));
        log.Entries.Add(("n-3", Named, true, DateTimeOffset.UtcNow));
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=0 failed=none skipped=none notSent=none outcomes=none found=nonInteractiveSignIns x2 held=nonInteractiveSignIns x2", await Run());

        // A second named account is not held by the first one's hour.
        organization.BreakGlassIds = Named + "," + SecondNamed;
        log.Entries.Add(("n-4", SecondNamed, true, DateTimeOffset.UtcNow));
        log.Entries.Add(("n-5", Named, true, DateTimeOffset.UtcNow));
        Assert.Equal("TenantWatch organizations=1 alerts=1 failures=0 failed=none skipped=none notSent=none outcomes=202 production x1; newest 202 production found=nonInteractiveSignIns x2 held=nonInteractiveSignIns x1", await Run());
        Assert.Equal([SecondNamed, Named], organization.NonInteractiveAlerted.Split(',').Select(e => e.Split(':')[0]).Order().ToArray());

        // Interactive sign-ins are not held: each alerts, during the hour too.
        log.Entries.Add(("i-1", Named, false, DateTimeOffset.UtcNow));
        Assert.Contains(" alerts=1 ", await Run());
        log.Entries.Add(("i-2", Named, false, DateTimeOffset.UtcNow));
        Assert.Equal("TenantWatch organizations=1 alerts=1 failures=0 failed=none skipped=none notSent=none outcomes=202 production x1; newest 202 production found=signIns x1 held=none", await Run());

        // Once the first account's hour is up, its next one alerts again and starts a new hour.
        var hourAgo = DateTimeOffset.UtcNow.AddMinutes(-61).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);
        organization.NonInteractiveAlerted = string.Join(',', organization.NonInteractiveAlerted.Split(',')
            .Select(e => e.StartsWith(Named, StringComparison.Ordinal) ? Named + ":" + hourAgo : e));
        log.Entries.Add(("n-6", Named, true, DateTimeOffset.UtcNow));
        Assert.Equal("TenantWatch organizations=1 alerts=1 failures=0 failed=none skipped=none notSent=none outcomes=202 production x1; newest 202 production found=nonInteractiveSignIns x1 held=none", await Run());
        Assert.DoesNotContain(Named + ":" + hourAgo, organization.NonInteractiveAlerted);
    }

    [Fact]
    public void TheHoldCountsEachAccountFromTheReadsStartAndKeepsOnlyNamedAccountsInsideTheHour()
    {
        var now = DateTimeOffset.FromUnixTimeSeconds(1_800_000_000);
        string At(TimeSpan ago) => (now - ago).ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture);

        // Two from an account not held: one alert for both, and its hour starts now.
        Assert.Equal((2, 0, "a:1800000000"), TenantWatch.Hold(["a", "a"], "", ["a"], now));
        // Held 59 minutes ago: held. 60 minutes ago: the hour is up.
        Assert.Equal((0, 1, "a:" + At(TimeSpan.FromMinutes(59))), TenantWatch.Hold(["a"], "a:" + At(TimeSpan.FromMinutes(59)), ["a"], now));
        Assert.Equal((1, 0, "a:1800000000"), TenantWatch.Hold(["a"], "a:" + At(TimeSpan.FromMinutes(60)), ["a"], now));
        // No account given: alerts, holds nothing.
        Assert.Equal((2, 0, ""), TenantWatch.Hold([null, ""], "", ["a"], now));
        // An account no longer named, a damaged entry, a time more than five minutes to come,
        // or an expired one: dropped.
        Assert.Equal((0, 0, "a:" + At(TimeSpan.FromMinutes(1))),
            TenantWatch.Hold([], "gone:" + At(TimeSpan.FromMinutes(1)) + ",a:" + At(TimeSpan.FromMinutes(1)) + ",a,b:x,b:99999999999999999999,c:" + At(TimeSpan.FromMinutes(-6)) + ",d:" + At(TimeSpan.FromHours(2)), ["a", "b", "c", "d"], now));
        // A time up to five minutes to come, written by a host whose clock is ahead of this
        // one's, still holds (Q19 review, R1-4): the skew errs towards holding.
        Assert.Equal((0, 1, "a:" + At(TimeSpan.FromMinutes(-5))), TenantWatch.Hold(["a"], "a:" + At(TimeSpan.FromMinutes(-5)), ["a"], now));
        Assert.Equal((0, 1, "a:" + At(TimeSpan.FromSeconds(-30))), TenantWatch.Hold(["a"], "a:" + At(TimeSpan.FromSeconds(-30)), ["a"], now));
    }

    // Q19 review, R1-1: a registration that changes the named accounts starts both sign-in
    // baselines again and cuts the hold to the accounts still named.
    [Fact]
    public void ARegistrationThatChangesTheAccountsCutsTheHoldToThoseStillNamed()
    {
        var row = new TenantRecord { BreakGlassIds = "a,b", NonInteractiveAlerted = "a:1800000000,B:1800000100" };
        Assert.True(DeviceFunctions.Apply(row, "x", ["b", "c"]));
        Assert.Equal("B:1800000100", row.NonInteractiveAlerted);

        // Cleared to none, the empty list the app sends: nothing of the removed accounts is
        // kept, and an account named again later starts with no hold.
        var cleared = new TenantRecord { BreakGlassIds = "a", NonInteractiveAlerted = "a:1800000000" };
        Assert.True(DeviceFunctions.Apply(cleared, "x", []));
        Assert.Equal("", cleared.NonInteractiveAlerted);
        Assert.True(DeviceFunctions.Apply(cleared, "x", ["a"]));
        Assert.Equal("", cleared.NonInteractiveAlerted);

        // The same accounts, in another order: no change, and the hold stays.
        var same = new TenantRecord { BreakGlassIds = "a,b", NonInteractiveAlerted = "a:1800000000" };
        Assert.False(DeviceFunctions.Apply(same, "x", ["b", "a"]));
        Assert.Equal("a:1800000000", same.NonInteractiveAlerted);
    }

    // Q19 review, R1-2, settled by the main session on 2026-11-28: an account's hour counts
    // only from an alert at least one phone took, a 202 from the relay. R2-2: the hour is
    // written to the row only after that 202, never before the sends. R2-1: these run over a
    // table that stores what was written and hands each run a fresh copy, so only what
    // reached the stored row counts.
    [Fact]
    public async Task AnAccountsHourCountsOnlyFromAnAlertAPhoneTook()
    {
        var log = new SignInLog();
        var tenants = new Table { Stores = true };
        var devices = new Table();
        var relayAsked = 0;
        // The relay refuses the first alert and takes every one after it.
        Func<string, HttpResponseMessage> answer = path => path == RelayRoute ? (++relayAsked == 1 ? Reply(403, "") : Reply(202, "")) : Reply(200);
        async Task<string> Run(bool seed = false)
        {
            var lines = new Lines();
            await RunAsync(lines, [Org], answer, tenants: tenants, devices: devices, signIns: log, seed: seed);
            return Assert.Single(lines.Written);
        }
        string Stored() => Assert.Single(tenants.Held.OfType<TenantRecord>()).NonInteractiveAlerted;

        // Refused: no phone took it, so no write ever carried an hour for the account.
        log.Entries.Add(("n-1", Named, true, DateTimeOffset.UtcNow));
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=1 failed=none skipped=none notSent=403x1 outcomes=403 production x1; newest 403 production found=nonInteractiveSignIns x1 held=none", await Run(seed: true));
        Assert.NotEmpty(tenants.Writes);
        Assert.All(tenants.Writes, w => Assert.Equal("", w.NonInteractiveAlerted));
        Assert.Equal("", Stored());

        // The next one, inside the hour, alerts and the relay takes it. The run's first write,
        // before the sends, carries no hour; the write after the 202 does.
        log.Entries.Add(("n-2", Named, true, DateTimeOffset.UtcNow));
        var before = tenants.Writes.Count;
        Assert.Equal("TenantWatch organizations=1 alerts=1 failures=0 failed=none skipped=none notSent=none outcomes=202 production x1; newest 202 production found=nonInteractiveSignIns x1 held=none", await Run());
        Assert.Equal(before + 2, tenants.Writes.Count);
        Assert.Equal("", tenants.Writes[before].NonInteractiveAlerted);
        Assert.StartsWith(Named + ":", tenants.Writes[before + 1].NonInteractiveAlerted);
        Assert.StartsWith(Named + ":", Stored());

        // Then the one after, read from the stored row, is held.
        log.Entries.Add(("n-3", Named, true, DateTimeOffset.UtcNow));
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=0 failed=none skipped=none notSent=none outcomes=none found=nonInteractiveSignIns x1 held=nonInteractiveSignIns x1", await Run());
        Assert.Equal(2, relayAsked);
        // Each write carried the ETag the one before it was given, so none met a conflict.
        Assert.Equal(0, tenants.Refused);
    }

    // Q19 review, R3-1: a 202 for another alert in the same run does not start the hour. The
    // relay takes the interactive alert, sent first, and refuses the non-interactive one.
    [Fact]
    public async Task A202ForTheInteractiveAlertStartsNoHour()
    {
        var log = new SignInLog();
        var tenants = new Table { Stores = true };
        var devices = new Table();
        var relayAsked = 0;
        Func<string, HttpResponseMessage> answer = path => path == RelayRoute ? (++relayAsked == 2 ? Reply(403, "") : Reply(202, "")) : Reply(200);
        async Task<string> Run(bool seed = false)
        {
            var lines = new Lines();
            await RunAsync(lines, [Org], answer, tenants: tenants, devices: devices, signIns: log, seed: seed);
            return Assert.Single(lines.Written);
        }

        log.Entries.Add(("i-1", Named, false, DateTimeOffset.UtcNow));
        log.Entries.Add(("n-1", Named, true, DateTimeOffset.UtcNow));
        var first = await Run(seed: true);
        Assert.Contains(" alerts=1 failures=1 ", first);
        Assert.Contains(" notSent=403x1 ", first);
        Assert.Equal(2, relayAsked);
        Assert.All(tenants.Writes, w => Assert.Equal("", w.NonInteractiveAlerted));
        Assert.Equal("", Assert.Single(tenants.Held.OfType<TenantRecord>()).NonInteractiveAlerted);

        // The next non-interactive sign-in by the account alerts.
        log.Entries.Add(("n-2", Named, true, DateTimeOffset.UtcNow));
        Assert.Equal("TenantWatch organizations=1 alerts=1 failures=0 failed=none skipped=none notSent=none outcomes=202 production x1; newest 202 production found=nonInteractiveSignIns x1 held=none", await Run());
        Assert.Equal(3, relayAsked);
    }

    // R2-1: the write of the hour after the 202 meets a row a registration wrote since the
    // run's first save. The table answers 412, the row is read again, and the hour goes onto
    // what is there now: the registration's label stays. A registration that changed the
    // accounts started the baselines again, so no hour is written for them. A write the
    // table refuses outright leaves no hour, so the next sign-in alerts.
    [Fact]
    public async Task TheHourAfterA202GoesOntoTheRowAsItIsNow()
    {
        // One organization over tables of its own. The registration writes the stored row once,
        // just before the first run's second write: the run's first save is write 0, so the
        // hour's write is write 1.
        (Func<Task<string>> Run, Table Tenants) Organization(Action<TenantRecord> registration)
        {
            var once = false;
            var tenants = new Table
            {
                Stores = true,
                BeforeWrite = (writes, row) =>
                {
                    if (writes != 1 || once) return;
                    once = true;
                    registration(row);
                },
            };
            var devices = new Table();
            var log = new SignInLog();
            async Task<string> Run()
            {
                log.Entries.Add(("n-" + log.Entries.Count, Named, true, DateTimeOffset.UtcNow));
                var lines = new Lines();
                await RunAsync(lines, [Org], Relaying, tenants: tenants, devices: devices, signIns: log, seed: tenants.Held.Count == 0);
                return Assert.Single(lines.Written);
            }
            return (Run, tenants);
        }

        // A new label, the same accounts: the 412 is met, and the hour goes onto the row as
        // the registration left it.
        var renamed = Organization(row =>
        {
            row.Label = "Renamed";
            row.ETag = new Azure.ETag("registration");
        });
        Assert.Equal("TenantWatch organizations=1 alerts=1 failures=0 failed=none skipped=none notSent=none outcomes=202 production x1; newest 202 production found=nonInteractiveSignIns x1 held=none", await renamed.Run());
        var stored = Assert.Single(renamed.Tenants.Held.OfType<TenantRecord>());
        Assert.Equal("Renamed", stored.Label);
        Assert.StartsWith(Named + ":", stored.NonInteractiveAlerted);
        Assert.Equal(1, renamed.Tenants.Refused);
        // The next run reads the hour from the stored row and holds.
        Assert.EndsWith(" alerts=0 failures=0 failed=none skipped=none notSent=none outcomes=none found=nonInteractiveSignIns x1 held=nonInteractiveSignIns x1", await renamed.Run());

        // New accounts meanwhile: the registration's row keeps no hour from this run.
        var changed = Organization(row =>
        {
            row.BreakGlassIds = Named + "," + SecondNamed;
            row.ETag = new Azure.ETag("registration");
        });
        Assert.Contains(" alerts=1 failures=0 ", await changed.Run());
        stored = Assert.Single(changed.Tenants.Held.OfType<TenantRecord>());
        Assert.Equal(Named + "," + SecondNamed, stored.BreakGlassIds);
        Assert.Equal("", stored.NonInteractiveAlerted);
        Assert.Equal(1, changed.Tenants.Refused);

        // A write the table refuses: counted, no hour on the row, and the next sign-in alerts.
        var refused = Organization(_ => throw new Azure.RequestFailedException(503, "busy"));
        Assert.Equal("TenantWatch organizations=1 alerts=1 failures=1 failed=store 503 x1 skipped=none notSent=none outcomes=202 production x1; newest 202 production found=nonInteractiveSignIns x1 held=none", await refused.Run());
        Assert.Equal("", Assert.Single(refused.Tenants.Held.OfType<TenantRecord>()).NonInteractiveAlerted);
        Assert.Equal("TenantWatch organizations=1 alerts=1 failures=0 failed=none skipped=none notSent=none outcomes=202 production x1; newest 202 production found=nonInteractiveSignIns x1 held=none", await refused.Run());
    }

    [Fact]
    public void ATakeBackRemovesOnlyTheHoldsTheRunStarted()
    {
        // The run started b's hour and left a's, which was already running.
        var started = TenantWatch.Started("a:1800000000", "a:1800000000,b:1800000600");
        Assert.Equal(["b:1800000600"], started);
        Assert.Equal("a:1800000000", TenantWatch.TakeBack("a:1800000000,b:1800000600", started));
        // An entry another run wrote for the same account since is not this run's to take back.
        Assert.Equal("a:1800000000,b:1800000660", TenantWatch.TakeBack("a:1800000000,b:1800000660", started));
        // An hour that ran out and started again in the read is the read's own.
        Assert.Equal(["a:1800003700"], TenantWatch.Started("a:1800000000", "a:1800003700"));
        // Written after a 202: each replaces any entry for its account, any case, and the rest stay.
        Assert.Equal("a:1800000000,b:1800000600", TenantWatch.WithHolds("a:1800000000,B:1700000000", ["b:1800000600"]));
        Assert.Equal("b:1800000600", TenantWatch.WithHolds("", ["b:1800000600"]));
    }

    [Fact]
    public void TheHoldTravelsWithTheRowAsTheNonInteractiveCursorDoes()
    {
        var ran = new TenantRecord { BreakGlassIds = "a", NonInteractiveAlerted = "a:1800000000" };
        var same = new TenantRecord { BreakGlassIds = "a" };
        TenantWatch.Reapply(TenantWatch.Snapshot(ran), ranForBreakGlass: "a", to: same);
        Assert.Equal("a:1800000000", same.NonInteractiveAlerted);
        // A registration that changed the accounts meanwhile keeps what it wrote.
        var changed = new TenantRecord { BreakGlassIds = "b" };
        TenantWatch.Reapply(TenantWatch.Snapshot(ran), ranForBreakGlass: "a", to: changed);
        Assert.Equal("", changed.NonInteractiveAlerted);
    }

    [Fact]
    public async Task AFailedNonInteractiveReadLeavesTheInteractiveReadsAlert()
    {
        foreach (var (status, said) in new[] { (429, "429"), (503, "503") })
        {
            var log = new SignInLog { BetaAnswers = status };
            log.Entries.Add(("sign-in-named", Named, false, DateTimeOffset.UtcNow));
            var tenants = new Table();
            var opened = new List<JsonElement>();
            var lines = new Lines();
            await RunAsync(lines, [Org], Relaying, tenants: tenants, signIns: log, opened: opened);
            Assert.Equal($"TenantWatch organizations=1 alerts=1 failures=1 failed=nonInteractiveSignIns {said} x1 skipped=none notSent=none outcomes=202 production x1; newest 202 production found=signIns x1 held=none",
                Assert.Single(lines.Written));
            Assert.Equal("Organization: interactive break-glass sign-in", Assert.Single(opened).GetProperty("body").GetString());
            // The interactive cursor moved; the non-interactive one stayed, so nothing is lost.
            var organization = Assert.Single(tenants.Held.OfType<TenantRecord>());
            Assert.Equal("sign-in-named", organization.SeenSignInIds);
            Assert.Equal("", organization.SeenNonInteractiveIds);
            Assert.Equal("error", organization.State);
        }

        // A non-interactive read that gets no answer is a timeout, and the interactive alert still goes.
        var hung = new SignInLog();
        hung.Entries.Add(("sign-in-named", Named, false, DateTimeOffset.UtcNow));
        var timedOut = new Lines();
        await RunAsync(timedOut, [Org], Relaying, signIns: hung, neverAnswers: "/beta/auditLogs/signIns", clientLimit: TimeSpan.FromMilliseconds(200));
        Assert.Equal("TenantWatch organizations=1 alerts=1 failures=1 failed=nonInteractiveSignIns timeout x1 skipped=none notSent=none outcomes=202 production x1; newest 202 production found=signIns x1 held=none",
            Assert.Single(timedOut.Written));
    }

    [Fact]
    public void ANewListOfAccountsStartsBothSignInBaselinesAgain()
    {
        var tenant = new TenantRecord
        {
            BreakGlassIds = "a", SignInCursor = DateTimeOffset.UtcNow, SeenSignInIds = "x",
            NonInteractiveCursor = DateTimeOffset.UtcNow, SeenNonInteractiveIds = "y",
        };
        Assert.True(DeviceFunctions.Apply(tenant, "Organization", ["b"]));
        Assert.Null(tenant.NonInteractiveCursor);
        Assert.Equal("", tenant.SeenNonInteractiveIds);

        // A run written over that registration keeps the new baseline; one over a row whose
        // accounts did not change keeps the run's non-interactive cursor.
        var ran = new TenantRecord { NonInteractiveCursor = DateTimeOffset.UnixEpoch, SeenNonInteractiveIds = "z" };
        TenantWatch.Reapply(TenantWatch.Snapshot(ran), ranForBreakGlass: "a", to: tenant);
        Assert.Null(tenant.NonInteractiveCursor);
        TenantWatch.Reapply(TenantWatch.Snapshot(ran), ranForBreakGlass: "b", to: tenant);
        Assert.Equal(DateTimeOffset.UnixEpoch, tenant.NonInteractiveCursor);
        Assert.Equal("z", tenant.SeenNonInteractiveIds);
    }

    // Q18 (a), from the second review: the incidents read took one page of 50, so in a
    // window with more incidents than that the rest were never read. It now follows
    // @odata.nextLink up to its page limit, and a read that stops there says so.

    /// <summary>One page of the incidents read, with one open incident and a next link when given.</summary>
    static HttpResponseMessage IncidentPage(string id, string severity, string? next)
    {
        var page = new Dictionary<string, object>();
        if (next is not null) page["@odata.nextLink"] = next;
        page["value"] = new[]
        {
            new Dictionary<string, string> { ["id"] = id, ["severity"] = severity, ["status"] = "active", ["lastUpdateDateTime"] = DateTimeOffset.UtcNow.ToString("O") },
        };
        return Reply(200, JsonSerializer.Serialize(page));
    }

    [Fact]
    public async Task TheIncidentsReadFollowsItsNextLinkSoAnIncidentOnALaterPageAlerts()
    {
        const string Next = "https://graph.microsoft.com/v1.0/security/incidents?$skip=50";
        var incidentsAsked = 0;
        var tenants = new Table();
        var asked = new List<(Uri Uri, string Body)>();
        var opened = new List<JsonElement>();
        var lines = new Lines();
        await RunAsync(lines, [Org], path =>
            Is(path, "incidents") ? (++incidentsAsked == 1 ? IncidentPage("incident-1", "low", Next) : IncidentPage("incident-2", "high", null))
            : Relaying(path), slow: true, tenants: tenants, asked: asked, opened: opened);

        Assert.Equal("TenantWatch organizations=1 alerts=1 failures=0 failed=none skipped=none notSent=none outcomes=202 production x1; newest 202 production found=none held=none",
            Assert.Single(lines.Written));
        var alert = Assert.Single(opened);
        Assert.Equal("securityIncident", alert.GetProperty("kind").GetString());
        Assert.Equal("Organization: new high severity incident", alert.GetProperty("body").GetString());
        // The second read is the next link itself, with the organization's token, on Microsoft Graph.
        var reads = asked.Where(r => r.Uri.AbsolutePath == "/v1.0/security/incidents").Select(r => r.Uri).ToList();
        Assert.Equal(2, reads.Count);
        Assert.Equal(new Uri(Next), reads[1]);
        // Both pages' incidents are remembered, so the next read's overlap announces neither again.
        Assert.Equal("incident-1:low,incident-2:high", Assert.Single(tenants.Held.OfType<TenantRecord>()).SeenIncidents);
    }

    // V2.1-PLAN.md, item 16: a security incident alert carries the highest severity among
    // the incidents it announces as a field, so the phone can choose by it; other kinds
    // carry no such field.

    /// <summary>The one alert a slow run over these open incidents sends, opened as the phone opens it.</summary>
    static async Task<JsonElement> IncidentAlertAsync(params (string Id, string Severity)[] incidents)
    {
        var opened = new List<JsonElement>();
        await RunAsync(new Lines(), [Org], path => Is(path, "incidents") ? IncidentsPage(incidents) : Relaying(path), slow: true, opened: opened);
        return Assert.Single(opened);
    }

    [Fact]
    public async Task AnIncidentAlertCarriesTheHighestSeverityItAnnounces()
    {
        var high = await IncidentAlertAsync(("incident-1", "high"));
        Assert.Equal("securityIncident", high.GetProperty("kind").GetString());
        Assert.Equal("high", high.GetProperty("severity").GetString());

        var medium = await IncidentAlertAsync(("incident-1", "Medium"));
        Assert.Equal("medium", medium.GetProperty("severity").GetString());
        Assert.Equal("Organization: new medium severity incident", medium.GetProperty("body").GetString());

        // A mix: the highest of those announced. The low one is not announced, as before.
        var mixed = await IncidentAlertAsync(("incident-1", "medium"), ("incident-2", "high"), ("incident-3", "medium"), ("incident-4", "low"));
        Assert.Equal("high", mixed.GetProperty("severity").GetString());
        Assert.Equal("Organization: 3 incidents, 1 high severity", mixed.GetProperty("body").GetString());

        var mediums = await IncidentAlertAsync(("incident-1", "medium"), ("incident-2", "low"), ("incident-3", "medium"));
        Assert.Equal("medium", mediums.GetProperty("severity").GetString());

        Assert.Equal("high", TenantWatch.IncidentSeverity(["medium", "high"]));
        Assert.Equal("medium", TenantWatch.IncidentSeverity(["medium"]));
    }

    [Fact]
    public async Task OnlyAnIncidentAlertCarriesASeverityField()
    {
        var log = new SignInLog();
        log.Entries.Add(("sign-in-named", Named, false, DateTimeOffset.UtcNow));
        log.Entries.Add(("sign-in-named-2", Named, true, DateTimeOffset.UtcNow));
        var opened = new List<JsonElement>();
        await RunAsync(new Lines(), [Org], path =>
            Is(path, "directoryAudits") ? Reply(200, $$"""{"value":[{"id":"audit-1","activityDateTime":"{{DateTimeOffset.UtcNow:O}}"}]}""")
            : Is(path, "incidents") ? IncidentsPage(("incident-1", "high"))
            : Relaying(path), slow: true, signIns: log, opened: opened);

        Assert.Equal(["breakGlassSignIn", "breakGlassSignIn", "conditionalAccessChange", "securityIncident"],
            opened.Select(a => a.GetProperty("kind").GetString() ?? "").ToArray());
        foreach (var alert in opened.Where(a => a.GetProperty("kind").GetString() != "securityIncident"))
        {
            Assert.False(alert.TryGetProperty("severity", out _));
            // The fields every alert had are all still there.
            Assert.Equal(["v", "id", "at", "tenant", "kind", "title", "body", "link"], alert.EnumerateObject().Select(p => p.Name).ToArray());
        }
        Assert.Equal(["v", "id", "at", "tenant", "kind", "title", "body", "link", "severity"],
            opened.Single(a => a.GetProperty("kind").GetString() == "securityIncident").EnumerateObject().Select(p => p.Name).ToArray());
    }

    [Fact]
    public async Task AnIncidentsReadStopsAtItsPageLimitAndTheRunLineSaysSo()
    {
        // Every page has a next one, so only the limit ends the read.
        var incidentsAsked = 0;
        var tenants = new Table();
        var line = await LineAsync([Org], path => Is(path, "incidents")
            ? IncidentPage("incident-" + ++incidentsAsked, "low", "https://graph.microsoft.com/v1.0/security/incidents?$skip=" + incidentsAsked * 50)
            : Reply(200), slow: true, tenants: tenants);

        Assert.Equal(4, TenantWatch.IncidentPages);
        Assert.Equal(TenantWatch.IncidentPages, incidentsAsked);
        // A skip, not a failure: the read answered, and the state is the other reads' to set.
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=0 failed=none skipped=incidents pageLimit x1 notSent=none outcomes=none found=none held=none", line);
        var organization = Assert.Single(tenants.Held.OfType<TenantRecord>());
        Assert.Equal("ok", organization.State);
        Assert.Equal("incident-1:low,incident-2:low,incident-3:low,incident-4:low", organization.SeenIncidents);
        // As many incidents are remembered as the pages can hold.
        Assert.Equal(200, TenantWatch.IncidentPages * TenantWatch.IncidentPageSize);
    }

    [Fact]
    public async Task ANextLinkThatIsNotMicrosoftGraphVersionOneIsNeverAsked()
    {
        var asked = new List<(Uri Uri, string Body)>();
        var tenants = new Table();
        var lines = new Lines();
        await RunAsync(lines, [Org], path => Is(path, "incidents")
            ? IncidentPage("incident-1", "high", "https://elsewhere.invalid/v1.0/security/incidents?$skip=50")
            : Relaying(path), slow: true, tenants: tenants, asked: asked);

        // The read fails as an answer not of the shape expected, and changes nothing.
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=1 failed=incidents body x1 skipped=none notSent=none outcomes=none found=none held=none", Assert.Single(lines.Written));
        Assert.DoesNotContain(asked, r => r.Uri.Host == "elsewhere.invalid");
        Assert.Equal("", Assert.Single(tenants.Held.OfType<TenantRecord>()).SeenIncidents);

        Assert.Equal("/security/incidents?$skip=50", GraphReader.NextPath("https://graph.microsoft.com/v1.0/security/incidents?$skip=50"));
        foreach (var link in new[]
                 {
                     "https://graph.microsoft.com/beta/security/incidents?$skip=50", "http://graph.microsoft.com/v1.0/security/incidents",
                     "https://graph.microsoft.com.invalid/v1.0/security/incidents", "https://graph.microsoft.com/v1.0", "/v1.0/security/incidents",
                 })
            Assert.Throws<InvalidOperationException>(() => GraphReader.NextPath(link));
    }

    // Q18 (b), third review W2: a run whose save was refused 409 or 412 read the row again
    // and, finding none, wrote it back as new. The organization was gone, deleted by the
    // nightly cleanup, and came back with no name and no accounts, and the run still sent
    // its alerts to the phones it had read before the cleanup.

    /// <summary>
    /// A table whose first write of a row finds it deleted meanwhile: the row goes, and the
    /// write is answered <paramref name="status"/>, 412 by default. Azure Tables answers a
    /// conditional update of a row that is not there 404 (Q19b).
    /// </summary>
    static Table DeletedDuringTheFirstWrite(int status = 412)
    {
        Table? table = null;
        var writes = 0;
        table = new Table
        {
            WriteFails = row =>
            {
                if (writes++ > 0) return null;
                table!.Held.RemoveAll(r => r is TenantRecord t && t.RowKey == row);
                return new Azure.RequestFailedException(status, "refused");
            },
        };
        return table;
    }

    [Fact]
    public async Task ARunThatFindsItsOrganizationDeletedMeanwhileWritesNothingBackAndAlertsNoPhone()
    {
        // 412 as the stand-in answered before Q19b; 404 as Azure Tables answers a conditional
        // update of a row that is not there.
        foreach (var status in new[] { 412, 404 })
        {
            var tenants = DeletedDuringTheFirstWrite(status);
            var asked = new List<(Uri Uri, string Body)>();
            var lines = new Lines();
            await RunAsync(lines, [Org], path => Is(path, "signIns") ? OneSignIn() : Relaying(path), tenants: tenants, asked: asked);

            // Not watched, not a failure: the organization is gone, and the run stops for it.
            // Its read was counted before the save found it gone, so found= still says so.
            Assert.Equal("TenantWatch organizations=0 alerts=0 failures=0 failed=none skipped=none notSent=none outcomes=none found=signIns x1 held=none", Assert.Single(lines.Written));
            Assert.Empty(tenants.Added);
            Assert.Empty(tenants.Held.OfType<TenantRecord>());
            Assert.DoesNotContain(asked, r => r.Uri.Host + r.Uri.AbsolutePath == RelayRoute);
        }
    }

    [Fact]
    public async Task OnlyARegistrationAddsAgainARowDeletedWhileItWasWritten()
    {
        foreach (var (addIfGone, status) in new[] { (true, 412), (false, 412), (true, 404), (false, 404) })
        {
            var tenants = DeletedDuringTheFirstWrite(status);
            tenants.Held.Add(new TenantRecord { RowKey = Org, Label = "Organization", ETag = new Azure.ETag("read") });
            var store = new WatchStore(tenants, new Table());
            var applied = 0;
            var written = await store.SaveAsync(tenants.Held.OfType<TenantRecord>().Single(), _ => applied++, addIfGone, CancellationToken.None);

            Assert.Equal(addIfGone, written);
            Assert.Equal(addIfGone ? new[] { Org } : [], tenants.Added);
            Assert.Equal(addIfGone ? 1 : 0, applied);
        }
    }

    // Q19b (c): the cleanup deletes the row after the run's first save and before the hour's
    // write after a 202. Azure Tables answers that conditional update 404. The run stops for
    // the organization there, as at the first save: no failure, nothing written back, and no
    // further alert to its phones. The alert that went is still counted.
    [Fact]
    public async Task AnHoursWriteToARowDeletedAfterThe202StopsTheRunQuietly()
    {
        Table? tenants = null;
        tenants = new Table
        {
            Stores = true,
            // The run's first save is write 0; before the hour's write the cleanup deletes the row.
            BeforeWrite = (writes, row) =>
            {
                if (writes == 1) tenants!.Held.Remove(row);
            },
        };
        var devices = new Table();
        var log = new SignInLog();
        log.Entries.Add(("n-1", Named, true, DateTimeOffset.UtcNow));
        var asked = new List<(Uri Uri, string Body)>();
        var lines = new Lines();
        // A fifth minute with a Conditional Access change too, the alert after the non-interactive one.
        await RunAsync(lines, [Org], path => Is(path, "directoryAudits")
            ? Reply(200, $$"""{"value":[{"id":"audit-1","activityDateTime":"{{DateTimeOffset.UtcNow:O}}"}]}""")
            : Relaying(path), slow: true, tenants: tenants, devices: devices, signIns: log, asked: asked);

        Assert.Equal("TenantWatch organizations=1 alerts=1 failures=0 failed=none skipped=none notSent=none outcomes=202 production x1; newest 202 production found=nonInteractiveSignIns x1 held=none",
            Assert.Single(lines.Written));
        Assert.Empty(tenants.Held.OfType<TenantRecord>());
        Assert.Empty(tenants.Added);
        // The non-interactive alert went; the Conditional Access one after it did not.
        Assert.Single(asked, r => r.Uri.Host + r.Uri.AbsolutePath == RelayRoute);
    }

    /// <summary>A page of the incidents read holding the open incidents given, with no next link.</summary>
    static HttpResponseMessage IncidentsPage(params (string Id, string Severity)[] incidents) =>
        Reply(200, JsonSerializer.Serialize(new Dictionary<string, object>
        {
            ["value"] = incidents.Select(i => new Dictionary<string, string>
            {
                ["id"] = i.Id, ["severity"] = i.Severity, ["status"] = "active", ["lastUpdateDateTime"] = DateTimeOffset.UtcNow.ToString("O"),
            }).ToArray(),
        }));

    // Q19b (a), from Q18's review: the remembered incidents kept an id where it was first
    // added, so one first seen long ago and updated now was trimmed first, while still in the
    // overlap, and the next read announced it again.
    [Fact]
    public async Task AnIncidentSeenAgainIsRememberedLastSoTheTrimDoesNotDropIt()
    {
        var tenants = new Table();
        var devices = new Table();
        var answer = IncidentsPage();
        Func<string, HttpResponseMessage> answering = path => Is(path, "incidents") ? answer : Relaying(path);
        async Task<string> Run(bool seed)
        {
            var lines = new Lines();
            await RunAsync(lines, [Org], answering, slow: true, tenants: tenants, devices: devices, seed: seed);
            return Assert.Single(lines.Written);
        }

        await Run(seed: true);
        var organization = Assert.Single(tenants.Held.OfType<TenantRecord>());
        // 200 remembered, as many as the read keeps; incident-0 the first of them.
        organization.SeenIncidents = string.Join(',', Enumerable.Range(0, 200).Select(i => $"incident-{i}:medium"));

        // incident-0 again, updated now, beside a new one: only the new one alerts.
        answer = IncidentsPage(("incident-0", "medium"), ("incident-new", "high"));
        Assert.Contains(" alerts=1 failures=0 ", await Run(seed: false));
        var remembered = organization.SeenIncidents.Split(',');
        Assert.Equal(200, remembered.Length);
        Assert.Equal(["incident-0:medium", "incident-new:high"], remembered[^2..]);
        // The longest unseen made room for the new one.
        Assert.DoesNotContain("incident-1:medium", remembered);
        Assert.Equal("incident-2:medium", remembered[0]);

        // A second read returning incident-0 again announces nothing.
        answer = IncidentsPage(("incident-0", "medium"));
        Assert.Equal("TenantWatch organizations=1 alerts=0 failures=0 failed=none skipped=none notSent=none outcomes=none found=none held=none", await Run(seed: false));
    }
}
