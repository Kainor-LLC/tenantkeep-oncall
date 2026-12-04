using System.Globalization;
using System.Text.Json;
using Azure;
using Azure.Identity;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;

namespace Kainor.TenantKeep.Watch;

/// <summary>
/// Every minute, one run for every organization with a registered phone (HOSTED-WATCH-PLAN.md,
/// decision 1): break-glass sign-ins every minute, Conditional Access changes and security
/// incidents every five. One run for all organizations is what keeps the cost flat. Each
/// check's first run only sets its cursor, so nothing from before is announced. Logs reach
/// Graph a few minutes late, so each read looks back fifteen minutes and drops what was seen.
///
/// An alert names the kind and the organization, never a person or a policy (decision 5):
/// the phone reads the detail itself, as the administrator, when it is tapped.
/// </summary>
public sealed class TenantWatch(WatchStore store, GraphReader graph, AlertSender sender, ILogger<TenantWatch> log)
{
    static readonly TimeSpan Overlap = TimeSpan.FromMinutes(15);

    [Function("TenantWatch")]
    public Task Run([TimerTrigger("0 */1 * * * *")] TimerInfo timer, CancellationToken ct) =>
        RunAsync(slow: DateTime.UtcNow.Minute % 5 == 0, ct);

    /// <summary>
    /// The run itself. <paramref name="slow"/> is a fifth minute, when the Conditional Access
    /// and incident reads run too: given, so a test can take either kind of run through.
    /// </summary>
    internal async Task RunAsync(bool slow, CancellationToken ct)
    {
        int organizations = 0, alerts = 0, failures = 0;
        var notSent = new Dictionary<int, int>();
        var outcomes = new Outcomes();
        var whatFailed = new Failed();
        var whatSkipped = new Skipped();
        var whatFound = new Found();
        var whatHeld = new Found();
        var secondTries = new Budget(10);
        var notForTopic = new NotForTopicAddresses();
        foreach (var tenant in await store.TenantsAsync(ct))
        {
            // One organization's failure, whatever it is, must not end the run for the
            // organizations after it: a timeout, a storage error, a relay outage or a
            // registered key that cannot be used once stopped everyone later in the list.
            try
            {
                var (watched, sent, failed) = await WatchOneAsync(tenant, slow, notSent, outcomes, whatFailed, whatSkipped, whatFound, whatHeld, secondTries, notForTopic, ct);
                if (watched) organizations++;
                alerts += sent;
                failures += failed;
            }
            catch (Exception e) when (!ct.IsCancellationRequested)
            {
                // Counted where the organization's run stopped: a store step, or a read that
                // failed in a way the read itself does not catch.
                failures++;
                whatFailed.Add(whatFailed.At, Kind(e));
            }
        }
        // Addresses Apple refused as DeviceTokenNotForTopic are dropped only now, and only when
        // Apple took at least one alert in this run: see NotForTopicAddresses. A drop that
        // fails is the store's failure, as for a dead address, and the alert is not counted again.
        if (notForTopic.TopicAccepted)
            foreach (var (tenantId, rowKey) in notForTopic.Addresses)
            {
                try
                {
                    await store.DeleteDeviceAsync(tenantId, rowKey, ct);
                }
                catch (Exception e) when (!ct.IsCancellationRequested)
                {
                    failures++;
                    whatFailed.Add(Store, Kind(e));
                }
            }
        // Counts only: no tenant, account, policy or device. The relay's answers to alerts
        // that did not go are counted by status, because the relay keeps no request log and
        // nothing else says why a phone was not reached. `outcomes` says the same for every
        // alert, with Apple's word for a refusal and which of Apple's services the address is
        // for. `failed` says which read or step failed and how, in fixed words. `skipped` says
        // which reads were skipped on purpose, in the same words, and is no failure. `found`
        // says how many new sign-ins each break-glass read found, so a non-interactive one is
        // told apart from an interactive one. `held` says how many of those found sign-ins
        // raised no alert because their account's hour was not up.
        LogRun(log, organizations, alerts, failures, whatFailed, whatSkipped, notSent, outcomes, whatFound, whatHeld);
    }

    /// <summary>
    /// The run's one line. Get-WatchRuns.ps1 finds it by its start, "TenantWatch
    /// organizations", leaves out a quiet run by "alerts=0 failures=0", and counts a run that
    /// skipped a read by " skipped=" without " skipped=none", so none of these may change.
    /// "found=" and then "held=" come last, so they move none of them.
    /// </summary>
    internal static void LogRun(ILogger log, int organizations, int alerts, int failures, Failed failed, Skipped skipped, Dictionary<int, int> notSent, Outcomes outcomes, Found found, Found held) =>
        log.LogInformation("TenantWatch organizations={Organizations} alerts={Alerts} failures={Failures} failed={Failed} skipped={Skipped} notSent={NotSent} outcomes={Outcomes} found={Found} held={Held}",
            organizations, alerts, failures, failed.ToString(), skipped.ToString(), NotSent(notSent), outcomes.ToString(), found.ToString(), held.ToString());

    // The reads and steps, as the run line names them. Fixed words: nothing on the line comes
    // from an organization, an account, a phone or an exception's message.
    internal const string SignIns = "signIns", NonInteractiveSignIns = "nonInteractiveSignIns", DirectoryAudits = "directoryAudits", Incidents = "incidents", Store = "store", Send = "send";

    /// <summary>
    /// What failed in a run, as the read or step, the kind of failure and how many:
    /// "directoryAudits 429 x1, signIns timeout x2", or "none". Before 2026-11-24 a failed
    /// read was caught without a word, and seven runs said only "failures=1".
    /// </summary>
    internal sealed class Failed
    {
        readonly SortedDictionary<string, int> counts = new(StringComparer.Ordinal);

        /// <summary>
        /// The read or step an organization's run is in, so a failure that stops the
        /// organization's run is counted where it happened.
        /// </summary>
        public string At { get; set; } = Store;

        public void Add(string step, string kind)
        {
            var what = step + " " + kind;
            counts[what] = counts.GetValueOrDefault(what) + 1;
        }

        public override string ToString() =>
            counts.Count == 0 ? "none" : string.Join(", ", counts.Select(c => $"{c.Key} x{c.Value}"));
    }

    /// <summary>
    /// The reads a run skipped on purpose, as the read, the answer and how many, in the words
    /// <see cref="Failed"/> uses: "incidents 403 x2", or "none". A skip is not a failure: it
    /// is not counted in failures=, not listed under failed=, and does not change an
    /// organization's state. There are two: the incidents read answered 403, which until
    /// 2026-11-24 the run line did not mention at all, and since 2026-11-28 "incidents
    /// pageLimit", an incidents read that stopped at its page limit with more to come.
    /// </summary>
    internal sealed class Skipped
    {
        readonly SortedDictionary<string, int> counts = new(StringComparer.Ordinal);

        public void Add(string read, string answer)
        {
            var what = read + " " + answer;
            counts[what] = counts.GetValueOrDefault(what) + 1;
        }

        public override string ToString() =>
            counts.Count == 0 ? "none" : string.Join(", ", counts.Select(c => $"{c.Key} x{c.Value}"));
    }

    /// <summary>
    /// The new break-glass sign-ins a run found, by the read that found them and how many,
    /// in the words <see cref="Failed"/> uses: "nonInteractiveSignIns x3, signIns x1", or
    /// "none". Counted whether or not the alert then reached a phone, so the line says what
    /// each kind of read found even when alerts= is the same. The same counts, under held=,
    /// are the found sign-ins that raised no alert because of <see cref="NonInteractiveHold"/>.
    /// </summary>
    internal sealed class Found
    {
        readonly SortedDictionary<string, int> counts = new(StringComparer.Ordinal);

        public void Add(string read, int count) => counts[read] = counts.GetValueOrDefault(read) + count;

        public override string ToString() =>
            counts.Count == 0 ? "none" : string.Join(", ", counts.Select(c => $"{c.Key} x{c.Value}"));
    }

    /// <summary>
    /// The kind of a failure, as a fixed word. "timeout" is a request that got no answer in
    /// time: the client's 20 seconds, or a storage or token library's own limit. The host's
    /// own cancellation never gets here, because no catch in a run takes it. Then an HTTP
    /// status for an answer that was a refusal or an error; "token" when no token could be
    /// had, so the service was never asked; "notInTenant" for Entra's answer that TenantKeep
    /// Watch is not in the organization; "network" for no connection; "body" for an answer
    /// not of the shape expected; and "other". Nothing from the exception's message, which
    /// can name the organization.
    /// </summary>
    internal static string Kind(Exception e) => e switch
    {
        GraphException { IsNotInTenant: true } => "notInTenant",
        GraphException { IsToken: true } => "token",
        GraphException g => ((int)g.Status).ToString(CultureInfo.InvariantCulture),
        RequestFailedException { Status: > 0 } r => r.Status.ToString(CultureInfo.InvariantCulture),
        RequestFailedException { InnerException: { } inner } => Kind(inner),
        RequestFailedException => "network",
        // The storage library's answer when every try failed: the last try says what happened.
        AggregateException { InnerExceptions.Count: > 0 } a => Kind(a.InnerExceptions[^1]),
        OperationCanceledException or TimeoutException => "timeout",
        AuthenticationFailedException => "token",
        HttpRequestException { StatusCode: { } status } => ((int)status).ToString(CultureInfo.InvariantCulture),
        HttpRequestException or IOException => "network",
        JsonException or KeyNotFoundException or InvalidOperationException => "body",
        _ => "other",
    };

    /// <summary>
    /// The alerts that did not go, as the relay's status and how many: "403x1,429x2", or
    /// "none". Status 0 is a request that got no answer at all.
    /// </summary>
    internal static string NotSent(Dictionary<int, int> byStatus) =>
        byStatus.Count == 0 ? "none" : string.Join(',', byStatus.OrderBy(s => s.Key).Select(s => $"{s.Key}x{s.Value}"));

    /// <summary>
    /// An address Apple will never deliver to, so it is dropped: 410 is an app that is gone,
    /// and BadDeviceToken is an address that does not belong to the service it was
    /// registered for. The second is counted as a failure the once, because a phone
    /// registered it believing it would be reached; left in place it failed on every alert
    /// for thirty days. A phone still in use registers again at its next check-in.
    /// </summary>
    internal static bool DeadAddress(int status, string? reason) =>
        status == 410 || (status == 502 && reason == "BadDeviceToken");

    /// <summary>
    /// An address registered for another app, such as one an earlier build registered under
    /// the bundle ID com.kainor.lapslock: Apple refuses it on every alert, as it does a dead
    /// address. It is not dropped at once, because DeviceTokenNotForTopic is also what every
    /// phone would get if the relay's APNs topic were wrong.
    /// </summary>
    internal static bool AddressForAnotherApp(int status, string? reason) =>
        status == 502 && reason == "DeviceTokenNotForTopic";

    /// <summary>
    /// The addresses a run found registered for another app, each once, and whether Apple
    /// took any alert in the run, for any organization. The relay sends every alert, sandbox
    /// or production, under one APNs topic. A topic that matches no phone would give every
    /// phone this refusal, and one alert Apple took rules that out, so a run in which Apple
    /// took nothing drops none of them, as a night that finds too many organizations gone
    /// deletes none (Housekeeping.TooManyGone). It does not rule out a topic set to another
    /// app's bundle ID that some stored phone still matches: that phone would take its alert
    /// and the current phones in the same run would be dropped, until each checks in again.
    /// </summary>
    internal sealed class NotForTopicAddresses
    {
        public HashSet<(string TenantId, string RowKey)> Addresses { get; } = [];
        public bool TopicAccepted { get; set; }
    }

    /// <summary>
    /// What became of each alert in a run, as counts: the relay's status, its word for an
    /// alert that did not go (Apple's own, when Apple refused), and whether the phone's
    /// address is for Apple's production or sandbox service. "202 production x1, 502
    /// BadDeviceToken sandbox x2; newest 202 production". No organization, account or phone.
    /// `newest` is the same for the phone that registered or checked in last: the one
    /// somebody is usually holding when they ask why nothing arrived.
    /// </summary>
    internal sealed class Outcomes
    {
        readonly SortedDictionary<string, int> counts = new(StringComparer.Ordinal);
        (DateTimeOffset Seen, string What)? newest;

        public void Add(int status, string? reason, string? environment, DateTimeOffset? seen)
        {
            var what = status + (reason is null ? "" : " " + reason) + " " + (environment is "production" or "sandbox" ? environment : "unknown");
            counts[what] = counts.GetValueOrDefault(what) + 1;
            var at = seen ?? DateTimeOffset.MinValue;
            if (newest is not { } held || at >= held.Seen) newest = (at, what);
        }

        public override string ToString() =>
            newest is not { } last ? "none" : string.Join(", ", counts.Select(c => $"{c.Key} x{c.Value}")) + "; newest " + last.What;
    }

    /// <summary>A count that runs out: the run's second tries at alerts the relay did not take.</summary>
    internal sealed class Budget(int count)
    {
        int left = count;
        public bool Take() => left > 0 && left-- > 0;
    }

    /// <summary>
    /// One check's read, on its own: a tenant without Entra ID P1 is refused the sign-in log,
    /// and that must not stop its Conditional Access and incident checks from running. A
    /// failure is counted in <paramref name="failed"/> by the read's name and its kind. The
    /// host's own cancellation is not caught: it ends the run, which then writes no line.
    /// Whether the read failed, and whether Entra said the app is not in the tenant.
    /// </summary>
    internal static async Task<(bool Failed, bool NotInTenant)> ReadAsync(string read, Func<Task> check, Failed failed, CancellationToken ct)
    {
        failed.At = read;
        try
        {
            await check();
            return (false, false);
        }
        catch (GraphException e)
        {
            failed.Add(read, Kind(e));
            return (true, e.IsNotInTenant);
        }
        catch (Exception e) when (e is HttpRequestException or JsonException or KeyNotFoundException or InvalidOperationException
                                  || (e is OperationCanceledException && !ct.IsCancellationRequested))
        {
            // A network error, a timeout, or a body that is not the shape expected. A
            // timeout is the HttpClient's own cancellation, never the host's: that is
            // ct, and this filter lets it through.
            failed.Add(read, Kind(e));
            return (true, false);
        }
    }

    async Task<(bool Watched, int Alerts, int Failures)> WatchOneAsync(TenantRecord tenant, bool slow, Dictionary<int, int> notSent, Outcomes outcomes, Failed whatFailed, Skipped whatSkipped, Found whatFound, Found whatHeld, Budget secondTries, NotForTopicAddresses notForTopic, CancellationToken ct)
    {
        // No more phones than an organization may register, so no organization's alerts can
        // hold the run, or the relay's one ceiling, for long (second review, R2-5).
        whatFailed.At = Store;
        var devices = await store.DevicesAsync(tenant.TenantId, DeviceFunctions.MaxPhonesPerOrganization, ct);
        if (devices.Count == 0) return (false, 0, 0);
        var pending = new List<(string Kind, string Title, string Body, string Link, bool Urgent, string? Severity)>();
        bool failed = false, notInTenant = false, ran = false;
        // The non-interactive alert's place in pending, and the hold entries its read would
        // start: written to the row only once a phone has taken that alert.
        var nonInteractiveAlert = -1;
        string[] holdsStarted = [];

        async Task Check(string read, Func<Task> check)
        {
            ran = true;
            var (readFailed, gone) = await ReadAsync(read, check, whatFailed, ct);
            failed |= readFailed;
            notInTenant |= gone;
        }

        if (tenant.BreakGlass.Length > 0)
        {
            await Check(SignIns, async () =>
            {
                if ((await NewBreakGlassAsync(tenant, nonInteractive: false, ct)).Alert is > 0 and var n)
                {
                    whatFound.Add(SignIns, n);
                    pending.Add(BreakGlassAlert(tenant.Label, n, nonInteractive: false));
                }
            });
            // Its own read, after the interactive one: a failure or a throttle here is
            // counted under its own name and leaves the interactive read's alert in place.
            // Not asked once Entra has said the app is not in the tenant.
            if (!notInTenant)
                await Check(NonInteractiveSignIns, async () =>
                {
                    // found= counts every new one; an account whose hour is not up adds to
                    // held= instead of the alert.
                    var holdsBefore = tenant.NonInteractiveAlerted;
                    var (n, held) = await NewBreakGlassAsync(tenant, nonInteractive: true, ct);
                    if (n + held > 0) whatFound.Add(NonInteractiveSignIns, n + held);
                    if (held > 0) whatHeld.Add(NonInteractiveSignIns, held);
                    if (n > 0)
                    {
                        nonInteractiveAlert = pending.Count;
                        pending.Add(BreakGlassAlert(tenant.Label, n, nonInteractive: true));
                    }
                    // The hours the read started are kept off the row until a phone takes
                    // the alert; what the read dropped (an hour that is up, an account no
                    // longer named) is dropped now.
                    holdsStarted = Started(holdsBefore, tenant.NonInteractiveAlerted);
                    tenant.NonInteractiveAlerted = TakeBack(tenant.NonInteractiveAlerted, holdsStarted);
                });
        }
        if (slow && !notInTenant)
        {
            await Check(DirectoryAudits, async () =>
            {
                if (await NewPolicyChangesAsync(tenant, ct) is > 0 and var p)
                    pending.Add(("conditionalAccessChange", "Conditional Access change",
                        p == 1 ? $"{tenant.Label}: a Conditional Access policy changed" : $"{tenant.Label}: {p} Conditional Access changes",
                        "tenantkeep://conditionalAccess", false, null));
            });
            await Check(Incidents, async () =>
            {
                if (await NewIncidentsAsync(tenant, whatSkipped, ct) is { Count: > 0 } incidents)
                    pending.Add(("securityIncident", "Security incident",
                        IncidentBody(tenant.Label, incidents), "tenantkeep://security", incidents.Contains("high"), IncidentSeverity(incidents)));
            });
        }
        Settle(tenant, ran, notInTenant, failed, DateTimeOffset.UtcNow);
        var ranFor = tenant.BreakGlassIds;
        var outcome = Snapshot(tenant);
        whatFailed.At = Store;
        // A row the nightly cleanup deleted during the run is not written back, and its
        // phones get no alert: the run stops for the organization there, as if it had not
        // been listed. Only a registration adds the row again (third review, W2). Its reads
        // have already been counted, so found=, held=, failed= and skipped= can include an
        // organization that organizations= and failures= leave out (Q19b, 2026-11-28).
        if (!await store.SaveAsync(tenant, now => Reapply(outcome, ranFor, to: now), addIfGone: false, ct)) return (false, 0, 0);

        int alerts = 0, failures = failed ? 1 : 0;
        var nonInteractiveTaken = false;
        for (var a = 0; a < pending.Count; a++)
        {
            foreach (var device in devices)
            {
                var alert = pending[a];
                // Each phone on its own too: one that cannot be sent to does not cost the others their alert.
                try
                {
                    var (status, reason) = await sender.SendAsync(tenant.TenantId, device, alert.Kind, alert.Title, alert.Body, alert.Link, alert.Urgent, ct, secondTries.Take, alert.Severity);
                    outcomes.Add(status, reason, device.Environment, device.LastSeen);
                    if (status == 202)
                    {
                        alerts++;
                        notForTopic.TopicAccepted = true;
                        if (a == nonInteractiveAlert) nonInteractiveTaken = true;
                    }
                    // Anything but Apple's own 410 is an alert that did not go. Counted, so a
                    // relay that refuses every one shows in the run's line instead of passing
                    // as quiet: a 402 for every subscriber once went unnoticed for exactly that reason.
                    else if (status != 410)
                    {
                        failures++;
                        notSent[status] = notSent.GetValueOrDefault(status) + 1;
                    }
                    if (DeadAddress(status, reason))
                    {
                        // The relay answered, and the alert is counted above with its answer. A
                        // drop that fails is a second thing gone wrong, the store's, and is not
                        // the alert's: until 2026-11-24 the catch below counted it again as a 0.
                        try
                        {
                            await store.DeleteDeviceAsync(tenant.TenantId, device.RowKey, ct);
                        }
                        catch (Exception e) when (!ct.IsCancellationRequested)
                        {
                            failures++;
                            whatFailed.Add(Store, Kind(e));
                        }
                    }
                    // Counted above as any 502 is, and dropped at the end of the run, if at all.
                    else if (AddressForAnotherApp(status, reason))
                        notForTopic.Addresses.Add((tenant.TenantId, device.RowKey));
                }
                catch (Exception e) when (!ct.IsCancellationRequested)
                {
                    // SendAsync threw: no token for the relay, no sender key from Key Vault, a
                    // phone's key that cannot seal the alert, or an entitlement answer not of
                    // the shape expected. Counted as a 0, though no relay gave it. An
                    // entitlement service that refuses or does not answer is turned into the
                    // 0 SendAsync returns inside AlertSender, as a relay that does not answer
                    // is, and does not come here. A second try that throws after a first try
                    // the relay answered comes here too, for an alert handed to the relay once.
                    failures++;
                    notSent[0] = notSent.GetValueOrDefault(0) + 1;
                    outcomes.Add(0, null, device.Environment, device.LastSeen);
                    whatFailed.Add(Send, Kind(e));
                }
            }
            // An account's hour counts only from an alert a phone took, a 202 from the relay
            // (decided 2026-11-28, after the Q19 review). So it is written to the row only now,
            // once that alert has been sent to every phone and one took it. A run stopped
            // before this point, a refused write, or an alert no phone took leaves no hour,
            // and the next sign-in alerts: it fails towards a second alert, never a lost one.
            if (a == nonInteractiveAlert && nonInteractiveTaken && holdsStarted.Length > 0)
            {
                // On a row a registration wrote meanwhile, only if the accounts are the ones
                // the run checked, as Reapply does: new accounts started the baselines again.
                void Start(TenantRecord row)
                {
                    if (row.BreakGlassIds == ranFor) row.NonInteractiveAlerted = WithHolds(row.NonInteractiveAlerted, holdsStarted);
                }
                whatFailed.At = Store;
                try
                {
                    Start(tenant);
                    // A row deleted since the run's first save (a 412 or a 404, then no row on
                    // the second read) stops the run for the organization here, as at the
                    // first save: its other alerts go to no phone, and only a registration
                    // adds the row (Q19b, 2026-11-28). What was sent and counted before stays
                    // counted, since it went.
                    if (!await store.SaveAsync(tenant, Start, addIfGone: false, ct)) return (true, alerts, failures);
                }
                catch (Exception e) when (!ct.IsCancellationRequested)
                {
                    failures++;
                    whatFailed.Add(Store, Kind(e));
                }
            }
        }
        return (true, alerts, failures);
    }

    /// <summary>
    /// The state a run leaves. "noConsent" only on Entra's definite answer, with the time it
    /// was first given kept until a run succeeds or fails some other way: the nightly
    /// cleanup deletes after a day of it, never on one run.
    ///
    /// A minute in which no check ran says nothing about the organization and leaves the
    /// state as the last check left it. Before the second review (R2-6, 2026-11-24) it set
    /// "ok" and cleared the clock, so an organization with no break-glass accounts named,
    /// checked every fifth minute, was found gone and cleared again the next minute, and
    /// was never deleted.
    /// </summary>
    internal static void Settle(TenantRecord tenant, bool ran, bool notInTenant, bool failed, DateTimeOffset now)
    {
        if (!ran) return;
        if (notInTenant)
        {
            tenant.State = "noConsent";
            tenant.NoConsentSince ??= now;
        }
        else
        {
            tenant.State = failed ? "error" : "ok";
            tenant.NoConsentSince = null;
        }
        tenant.LastRun = now;
    }

    /// <summary>What a run writes to an organization's row: its cursors and its state, never the configuration.</summary>
    internal static TenantRecord Snapshot(TenantRecord ran) => new()
    {
        RowKey = ran.RowKey,
        SignInCursor = ran.SignInCursor,
        SeenSignInIds = ran.SeenSignInIds,
        NonInteractiveCursor = ran.NonInteractiveCursor,
        SeenNonInteractiveIds = ran.SeenNonInteractiveIds,
        NonInteractiveAlerted = ran.NonInteractiveAlerted,
        PolicyCursor = ran.PolicyCursor,
        SeenPolicyIds = ran.SeenPolicyIds,
        IncidentCursor = ran.IncidentCursor,
        SeenIncidents = ran.SeenIncidents,
        State = ran.State,
        NoConsentSince = ran.NoConsentSince,
        LastRun = ran.LastRun,
    };

    /// <summary>
    /// A run's outcome applied to a row someone else wrote meanwhile. The name and the
    /// break-glass accounts stay as they are now. The sign-in cursors, interactive and
    /// non-interactive, and the non-interactive hold, are the run's only if
    /// the accounts are the ones it checked: a registration that changed them started that
    /// baseline again, and the run's cursor belongs to the accounts before.
    /// </summary>
    internal static void Reapply(TenantRecord outcome, string ranForBreakGlass, TenantRecord to)
    {
        if (to.BreakGlassIds == ranForBreakGlass)
        {
            to.SignInCursor = outcome.SignInCursor;
            to.SeenSignInIds = outcome.SeenSignInIds;
            to.NonInteractiveCursor = outcome.NonInteractiveCursor;
            to.SeenNonInteractiveIds = outcome.SeenNonInteractiveIds;
            to.NonInteractiveAlerted = outcome.NonInteractiveAlerted;
        }
        to.PolicyCursor = outcome.PolicyCursor;
        to.SeenPolicyIds = outcome.SeenPolicyIds;
        to.IncidentCursor = outcome.IncidentCursor;
        to.SeenIncidents = outcome.SeenIncidents;
        to.State = outcome.State;
        to.NoConsentSince = outcome.NoConsentSince;
        to.LastRun = outcome.LastRun;
    }

    internal static string IncidentBody(string label, List<string> severities)
    {
        if (severities.Count == 1) return $"{label}: new {severities[0]} severity incident";
        var high = severities.Count(s => s == "high");
        return high > 0 ? $"{label}: {severities.Count} incidents, {high} high severity" : $"{label}: {severities.Count} new incidents";
    }

    /// <summary>
    /// The severity field of a security incident alert: the highest among the incidents it
    /// announces. Only medium and high are announced, so it is one of those two
    /// (RELAY-API.md, section 5.3; V2.1-PLAN.md, item 16).
    /// </summary>
    internal static string IncidentSeverity(List<string> severities) => severities.Contains("high") ? "high" : "medium";

    /// <summary>
    /// A break-glass alert, saying which kind of sign-in it was. The relay's kind is
    /// breakGlassSignIn for both, the one the phone knows; the title and body say the rest,
    /// and the phone shows them as given (RELAY-API.md, section 5.3).
    /// </summary>
    internal static (string Kind, string Title, string Body, string Link, bool Urgent, string? Severity) BreakGlassAlert(string label, int count, bool nonInteractive)
    {
        var how = nonInteractive ? "non-interactive" : "interactive";
        return ("breakGlassSignIn", nonInteractive ? "Non-interactive break-glass sign-in" : "Break-glass sign-in",
            count == 1 ? $"{label}: {how} break-glass sign-in" : $"{label}: {count} {how} break-glass sign-ins",
            "tenantkeep://people", true, null);
    }

    /// <summary>
    /// The interactive read: v1.0, which returns interactive sign-ins only. The
    /// non-interactive read: beta, the only version with the signInEventTypes filter, so a
    /// refresh token used on a break-glass account is seen too (V2.1-PLAN.md, item 5, D2).
    /// Both need only AuditLog.Read.All and Directory.Read.All, which TenantKeep Watch holds.
    /// The non-interactive read also selects userId, the account's object ID, which the
    /// service already keeps: its hold is per account.
    /// </summary>
    internal static (string Version, string PathAndQuery) BreakGlassRequest(string[] accounts, DateTimeOffset since, bool nonInteractive)
    {
        var users = string.Join(" or ", accounts.Select(id => $"userId eq '{id}'"));
        var filter = $"({users}) and createdDateTime ge {since.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}";
        if (nonInteractive) filter += " and signInEventTypes/any(t: t eq 'nonInteractiveUser')";
        return (nonInteractive ? GraphReader.Beta : GraphReader.V1,
            "/auditLogs/signIns?$select=" + (nonInteractive ? "id,createdDateTime,userId" : "id,createdDateTime") + "&$top=100&$filter=" + Uri.EscapeDataString(filter));
    }

    /// <summary>
    /// Sign-ins of one kind by the named break-glass accounts not seen before, each kind with
    /// its own cursor: how many to alert on, and how many are held. An interactive sign-in
    /// always alerts. A non-interactive one is held when its account alerted for one within
    /// <see cref="NonInteractiveHold"/> (decided by Connor, 2026-11-28).
    /// </summary>
    async Task<(int Alert, int Held)> NewBreakGlassAsync(TenantRecord tenant, bool nonInteractive, CancellationToken ct)
    {
        var cursor = nonInteractive ? tenant.NonInteractiveCursor : tenant.SignInCursor;
        var (since, baseline) = Since(cursor);
        var (version, pathAndQuery) = BreakGlassRequest(tenant.BreakGlass, since, nonInteractive);
        using var page = await graph.GetAsync(tenant.TenantId, pathAndQuery, ct, version);
        var before = nonInteractive ? tenant.SeenNonInteractiveIds : tenant.SeenSignInIds;
        var (fresh, newest, seen) = Fresh(page, "createdDateTime", cursor, before);
        if (!nonInteractive)
        {
            tenant.SignInCursor = newest;
            tenant.SeenSignInIds = seen;
            return (baseline ? 0 : fresh, 0);
        }
        tenant.NonInteractiveCursor = newest;
        tenant.SeenNonInteractiveIds = seen;
        if (baseline) return (0, 0);
        var (alert, held, holds) = Hold(FreshUsers(page, before), tenant.NonInteractiveAlerted, tenant.BreakGlass, DateTimeOffset.UtcNow);
        tenant.NonInteractiveAlerted = holds;
        return (alert, held);
    }

    /// <summary>
    /// The most often one account's non-interactive sign-ins alert while they continue. A
    /// refresh token in use signs in again every few minutes, and an alert for each one would
    /// ring the phones all night for one event.
    /// </summary>
    internal static readonly TimeSpan NonInteractiveHold = TimeSpan.FromHours(1);

    /// <summary>
    /// Which of a read's new non-interactive sign-ins alert and which are held, given each
    /// one's account and the hold kept on the row, <paramref name="holds"/>: the named
    /// accounts that alerted within the hour, as objectId:unix seconds, comma separated. An
    /// account held when the read began has all its new sign-ins held; any other account's
    /// alert, and its hold starts at <paramref name="now"/>. A sign-in with no account given
    /// alerts and holds nothing. A time up to <see cref="HoldClockSkew"/> ahead of
    /// <paramref name="now"/> still holds. What is written back keeps only named accounts
    /// whose hour is not up, so the row holds no more than one entry for each named account.
    /// </summary>
    internal static (int Alert, int Held, string Holds) Hold(IEnumerable<string?> freshUsers, string holds, string[] accounts, DateTimeOffset now)
    {
        var named = accounts.ToHashSet(StringComparer.OrdinalIgnoreCase);
        var since = new Dictionary<string, DateTimeOffset>(StringComparer.OrdinalIgnoreCase);
        foreach (var entry in holds.Split(',', StringSplitOptions.RemoveEmptyEntries))
        {
            var parts = entry.Split(':');
            if (parts.Length == 2 && named.Contains(parts[0])
                && long.TryParse(parts[1], NumberStyles.None, CultureInfo.InvariantCulture, out var seconds) && seconds <= MaxUnixSeconds
                && DateTimeOffset.FromUnixTimeSeconds(seconds) is var at && at - now <= HoldClockSkew && now - at < NonInteractiveHold)
                since[parts[0]] = at;
        }
        var heldAtStart = since.Keys.ToHashSet(StringComparer.OrdinalIgnoreCase);
        int alert = 0, held = 0;
        foreach (var user in freshUsers)
        {
            if (user is { Length: > 0 } && heldAtStart.Contains(user))
            {
                held++;
                continue;
            }
            alert++;
            if (user is { Length: > 0 } && named.Contains(user)) since[user] = now;
        }
        return (alert, held, string.Join(',', since.Select(kv => kv.Key + ":" + kv.Value.ToUnixTimeSeconds().ToString(CultureInfo.InvariantCulture))));
    }

    /// <summary>
    /// How far ahead of this host's clock a hold's time may be and still hold. A restart can
    /// move the timer to a host whose clock is a little behind the one that wrote it; a few
    /// minutes either way errs towards holding, not towards a second alert.
    /// </summary>
    internal static readonly TimeSpan HoldClockSkew = TimeSpan.FromMinutes(5);

    /// <summary>The entries of <paramref name="after"/> that were not in <paramref name="before"/>: the holds a read started.</summary>
    internal static string[] Started(string before, string after)
    {
        var kept = before.Split(',', StringSplitOptions.RemoveEmptyEntries).ToHashSet(StringComparer.Ordinal);
        return after.Split(',', StringSplitOptions.RemoveEmptyEntries).Where(e => !kept.Contains(e)).ToArray();
    }

    /// <summary>
    /// <paramref name="holds"/> without the exact entries a read started, so the row does not
    /// carry them before a phone has taken the alert. Only those entries: any other stays.
    /// </summary>
    internal static string TakeBack(string holds, IEnumerable<string> started)
    {
        var gone = started.ToHashSet(StringComparer.Ordinal);
        return string.Join(',', holds.Split(',', StringSplitOptions.RemoveEmptyEntries).Where(e => !gone.Contains(e)));
    }

    /// <summary>
    /// <paramref name="holds"/> with the hours a read started, for an alert a phone took: each
    /// replaces any entry for its account, so the row keeps one entry for each account.
    /// </summary>
    internal static string WithHolds(string holds, string[] started)
    {
        var accounts = started.Select(e => e.Split(':')[0]).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return string.Join(',', holds.Split(',', StringSplitOptions.RemoveEmptyEntries).Where(e => !accounts.Contains(e.Split(':')[0])).Concat(started));
    }

    /// <summary>
    /// <paramref name="holds"/> cut to the entries for <paramref name="accounts"/>, for a
    /// registration that changed the named accounts: a removed account's object ID and time
    /// go at once, and one named again later starts with no hold.
    /// </summary>
    internal static string HoldsFor(string holds, IEnumerable<string> accounts)
    {
        var named = accounts.ToHashSet(StringComparer.OrdinalIgnoreCase);
        return string.Join(',', holds.Split(',', StringSplitOptions.RemoveEmptyEntries).Where(e => named.Contains(e.Split(':')[0])));
    }

    /// <summary>The last second a <see cref="DateTimeOffset"/> can hold, so a damaged hold cannot throw.</summary>
    const long MaxUnixSeconds = 253402300799;

    /// <summary>The account of each item <see cref="Fresh"/> counts as new, in the same order, or null where none is given.</summary>
    internal static List<string?> FreshUsers(JsonDocument page, string seenIds)
    {
        var seen = seenIds.Split(',', StringSplitOptions.RemoveEmptyEntries).ToHashSet();
        var users = new List<string?>();
        foreach (var item in page.RootElement.GetProperty("value").EnumerateArray())
            if (!seen.Contains(item.GetProperty("id").GetString() ?? ""))
                users.Add(item.TryGetProperty("userId", out var user) && user.ValueKind == JsonValueKind.String ? user.GetString() : null);
        return users;
    }

    /// <summary>Conditional Access policies added, updated or deleted, from the directory audit log.</summary>
    async Task<int> NewPolicyChangesAsync(TenantRecord tenant, CancellationToken ct)
    {
        var (since, baseline) = Since(tenant.PolicyCursor);
        var filter = $"loggedByService eq 'Conditional Access' and activityDateTime ge {since.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}";
        using var page = await graph.GetAsync(tenant.TenantId,
            "/auditLogs/directoryAudits?$select=id,activityDateTime&$top=100&$filter=" + Uri.EscapeDataString(filter), ct);
        var (fresh, newest, seen) = Fresh(page, "activityDateTime", tenant.PolicyCursor, tenant.SeenPolicyIds);
        tenant.PolicyCursor = newest;
        tenant.SeenPolicyIds = seen;
        return baseline ? 0 : fresh;
    }

    /// <summary>
    /// The severities of incidents that are new, or whose severity rose, and are still open.
    /// An organization without Microsoft Defender XDR answers 403 here, as does one that
    /// approved less than this read needs. The read is then skipped rather than failing the
    /// organization: counted in <paramref name="skipped"/>, never as a failure, and the
    /// incident cursor stays where it was.
    ///
    /// The read follows <c>@odata.nextLink</c> for up to <see cref="IncidentPages"/> pages of
    /// <see cref="IncidentPageSize"/>. Until 2026-11-28 it took one page of 50, so in a window
    /// with more incidents than that the rest were never read, and the cursor moved past
    /// them. A read that reaches the limit with a next page still to come is counted under
    /// skipped= as "incidents pageLimit", and the cursor moves to the newest incident read:
    /// Graph offers no $orderby here, so what lies past the limit can be older or newer.
    /// As many incidents are remembered as the pages hold, so the next read's overlap
    /// announces none of them again. A page that fails fails the whole read, which changes
    /// nothing, as a failed first page always did.
    /// </summary>
    async Task<List<string>> NewIncidentsAsync(TenantRecord tenant, Skipped skipped, CancellationToken ct)
    {
        var (since, baseline) = Since(tenant.IncidentCursor);
        var filter = $"lastUpdateDateTime ge {since.UtcDateTime:yyyy-MM-ddTHH:mm:ssZ}";
        var pages = new List<JsonDocument>();
        try
        {
            try
            {
                pages.Add(await graph.GetAsync(tenant.TenantId,
                    $"/security/incidents?$select=id,severity,status,lastUpdateDateTime&$top={IncidentPageSize}&$filter=" + Uri.EscapeDataString(filter), ct));
                while (NextLink(pages[^1]) is { } next)
                {
                    if (pages.Count == IncidentPages)
                    {
                        skipped.Add(Incidents, PageLimit);
                        break;
                    }
                    pages.Add(await graph.GetNextAsync(tenant.TenantId, next, ct));
                }
            }
            catch (GraphException e) when (e.Status == System.Net.HttpStatusCode.Forbidden)
            {
                skipped.Add(Incidents, Kind(e));
                return [];
            }
            var seen = tenant.SeenIncidents.Split(',', StringSplitOptions.RemoveEmptyEntries)
                .Select(x => x.Split(':')).Where(x => x.Length == 2).ToDictionary(x => x[0], x => x[1]);
            var newest = tenant.IncidentCursor ?? DateTimeOffset.UtcNow;
            var announce = new List<string>();
            // This read's ids, in the order read: remembered after every other, so the trim
            // below drops the longest unseen first. A dictionary keeps an id where it was
            // first added, so until Q19b (2026-11-28) an incident first seen long ago and
            // updated now could be trimmed while still in the overlap and announced again.
            var read = new List<string>();
            var inRead = new HashSet<string>(StringComparer.Ordinal);
            foreach (var item in pages.SelectMany(p => p.RootElement.GetProperty("value").EnumerateArray()))
            {
                var id = item.GetProperty("id").GetString() ?? "";
                var severity = (item.TryGetProperty("severity", out var s) ? s.GetString() : null)?.ToLowerInvariant() ?? "unknown";
                var status = (item.TryGetProperty("status", out var st) ? st.GetString() : null)?.ToLowerInvariant() ?? "";
                if (item.TryGetProperty("lastUpdateDateTime", out var at) && at.TryGetDateTimeOffset(out var when) && when > newest) newest = when;
                var open = status is "active" or "inprogress";
                var rose = seen.TryGetValue(id, out var before) && Rank(severity) > Rank(before);
                if (open && (!seen.ContainsKey(id) || rose) && Rank(severity) >= Rank("medium")) announce.Add(severity);
                seen[id] = severity;
                if (inRead.Add(id)) read.Add(id);
            }
            tenant.IncidentCursor = newest;
            var remembered = seen.Keys.Where(id => !inRead.Contains(id)).Concat(read);
            tenant.SeenIncidents = string.Join(',', remembered.TakeLast(IncidentPages * IncidentPageSize).Select(id => id + ":" + seen[id]));
            return baseline ? [] : announce;
        }
        finally
        {
            foreach (var page in pages) page.Dispose();
        }
    }

    /// <summary>The incidents read's page size and the most pages one read takes: 200 incidents, the number remembered before paging.</summary>
    internal const int IncidentPageSize = 50, IncidentPages = 4;

    /// <summary>The skip the incidents read counts when it stops at <see cref="IncidentPages"/> with more to come.</summary>
    internal const string PageLimit = "pageLimit";

    /// <summary>A page's <c>@odata.nextLink</c>, or null on the last page.</summary>
    internal static string? NextLink(JsonDocument page) =>
        page.RootElement.TryGetProperty("@odata.nextLink", out var link) && link.ValueKind == JsonValueKind.String ? link.GetString() : null;

    static int Rank(string severity) => severity switch { "high" => 3, "medium" => 2, "low" => 1, _ => 0 };

    static (DateTimeOffset Since, bool Baseline) Since(DateTimeOffset? cursor) =>
        ((cursor ?? DateTimeOffset.UtcNow) - Overlap, cursor is null);

    /// <summary>How many items are new, the newest time, and the ids to remember.</summary>
    internal static (int Fresh, DateTimeOffset Newest, string Seen) Fresh(JsonDocument page, string timeField, DateTimeOffset? cursor, string seenIds)
    {
        var seen = seenIds.Split(',', StringSplitOptions.RemoveEmptyEntries).ToHashSet();
        var fresh = new List<string>();
        var newest = cursor ?? DateTimeOffset.UtcNow;
        foreach (var item in page.RootElement.GetProperty("value").EnumerateArray())
        {
            var id = item.GetProperty("id").GetString() ?? "";
            if (item.TryGetProperty(timeField, out var at) && at.TryGetDateTimeOffset(out var when) && when > newest) newest = when;
            if (!seen.Contains(id)) fresh.Add(id);
        }
        return (fresh.Count, newest, string.Join(',', seen.Concat(fresh).TakeLast(200)));
    }
}
