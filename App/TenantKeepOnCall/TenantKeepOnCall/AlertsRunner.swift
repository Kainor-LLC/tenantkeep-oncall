import Foundation
import UserNotifications
import BackgroundTasks
import AuthKit
import AuthKitMSAL
import NotificationsKit
import TenantPulseKit
import ConditionalAccessKit
import SignInTriageKit
import ApprovalsKit
import SecurityKit
import ManagedConfigKit
import RelayKit
import LicensingKit
import SubscriptionKit

// The background run. Spec section 3.11.
//
// iOS decides when this runs, typically minutes to tens of minutes apart and never in Low
// Power Mode. Each run: for every enabled tenant, a silent token for that tenant only,
// through an auth adapter that cannot prompt and cannot move the foreground's operating
// tenant; each enabled kind read with the module that owns it and reduced to opaque keys;
// the planner decides what is new; one local notification per tenant per kind. A tenant
// whose silent sign-in Microsoft refuses, because it ended the session or a sign-in is
// really needed, gets one "sign in again" line and is paused until the admin next signs in
// with the app open. A lost connection or a timeout only waits for the next run, and after
// several runs in a row that could not reach Microsoft one line says so (fix 5a). Nothing
// is retried in a loop.

enum AlertsRunner {

    static let taskIdentifier = "com.kainor.tenantkeep.oncall.notifications.refresh"
    /// The earliest iOS may run the next check. It will usually be later.
    static let interval: TimeInterval = 15 * 60

    static var preferencesStore: any NotificationPreferencesStoring = KeychainNotificationPreferencesStore()
    private static let defaultsStore = UserDefaultsLastSeenStore()
    static var lastSeen: any LastSeenStoring = defaultsStore
    /// When each tenant and kind was last read, and where the last run stopped.
    static var checkLog: any AlertCheckLogging = defaultsStore
    /// Microsoft's end of a session, kept by whichever request heard it (fix 5a).
    static var sessionEnds = SessionEndRecord.standard
    /// The plan, asked at the start of every run. Notifications are part of Pro, and since
    /// 2026-12-04 a lapse leaves the switches as the person set them, so the run asks the plan
    /// itself rather than finding them off. A test says.
    static var currentPlan: @MainActor () async -> Plan = { await AlertsRunner.livePlan() }
    /// The app registrations in use, the record every sign-in request reads. A test sets its own.
    static var registrationsInUse: RegistrationsInUse = .standard

    /// The plan as the root works it out (`AppRootModel.apply(subscription:)`): Apple's
    /// entitlements merged with the organization licence, the licence checked against the
    /// organization of the person signed in. A licence for Pro or Enterprise counts only while
    /// someone from the organization it was activated for is signed in; Apple's and an MSP
    /// licence count whoever is signed in (LicensingKit, `EntitlementManager.state`). Who is
    /// signed in is known only once the run has restored a session, so the run asks twice:
    /// `couldAllow` before anything is restored, and `allows(signedInTenantId:)` with the
    /// person it checks as before anything is read (review R1-1).
    struct Plan {
        /// What Apple vouches for on this phone.
        var subscription: SubscriptionEntitlement
        /// The licence's tier for a signed-in organization, nil for nobody.
        var licenceTier: (String?) -> EntitlementTier
        /// The organization the licence was activated for, nil without one.
        var licenceBoundTo: String?

        /// Whether the plan allows notifications for the person signed in to this
        /// organization, or for nobody signed in when nil, by the root's rule.
        func allows(signedInTenantId: String?) -> Bool {
            SubscriptionEntitlement.merge(subscription: subscription, organizationTier: licenceTier(signedInTenantId)).isPro
        }

        /// Whether it allows them for anyone: Apple's, or a licence for the organization it was
        /// activated for. Without this the run restores nobody and posts nothing.
        var couldAllow: Bool { allows(signedInTenantId: licenceBoundTo) }
    }

    /// From what this phone holds: Apple's entitlements as StoreKit has them on the phone, and
    /// the organization licence in its Keychain item (after first unlock, as the background
    /// check needs). Nothing is turned off on its answer: a run it refuses only waits for the
    /// next.
    static func livePlan() async -> Plan {
        let store = SubscriptionStore()
        await store.refreshEntitlement()
        return plan(subscription: store.entitlement, licence: Entitlements.live)
    }

    /// The plan from Apple's answer and a licence, apart from StoreKit and the Keychain so a
    /// test gives it a licence of its own.
    static func plan(subscription: SubscriptionEntitlement, licence: EntitlementManager) -> Plan {
        Plan(subscription: subscription,
             licenceTier: { licence.state(signedInTenantId: $0).tier },
             licenceBoundTo: licence.state(signedInTenantId: nil).boundTenantId)
    }

    // MARK: - scheduling

    /// Called when the app goes to the background and after every run. Asks for nothing
    /// when nothing is switched on.
    static func scheduleIfNeeded() {
        let tenantsWant = (try? preferencesStore.load())?.anythingToCheck ?? false
        guard tenantsWant || DigestAlerts.isOn else {
            BGTaskScheduler.shared.cancel(taskRequestWithIdentifier: taskIdentifier)
            return
        }
        submitNext(Date(timeIntervalSinceNow: interval))
    }

    /// Asks iOS for the next run, no earlier than the date given. A test sets its own.
    static var submitNext: (Date) -> Void = { earliest in
        let request = BGAppRefreshTaskRequest(identifier: taskIdentifier)
        request.earliestBeginDate = earliest
        try? BGTaskScheduler.shared.submit(request)
    }

    // MARK: - the run

    /// The whole run. Returns how many notifications it posted, for the DEBUG path.
    ///
    /// iOS gives a run about thirty seconds (OPTIMIZATION-PLAN.md, step F). So, in order:
    /// break-glass sign-ins for every tenant, four tenants at a time, because that is the
    /// one alert that cannot wait; then the other kinds tenant by tenant, starting after the
    /// tenant the last run finished with, the kinds due for each read together, and no new
    /// tenant started after `AlertSchedule.budget`. Kinds that change about once a day are
    /// read about that often. Nothing waits to retry: a throttled read is next run's.
    @discardableResult
    static func run(auth suppliedAuth: (any AuthManaging)? = nil,
                    restore: () async -> Restored = { await SessionAuth.shared.restoredForCheck() }) async -> Int {
        // Before the first unlock after a restart nothing protected can be read: not the
        // switches, the plan, the sign-in cache or what was seen (loop task 46). The run
        // stops before any of it, says so once in the diagnostics report, and asks for the
        // next run. Not through `scheduleIfNeeded`: it reads the switches, finds none it can
        // read, and would cancel every run until the app was next opened.
        guard FirstUnlock.hasHappened() else {
            await FirstUnlock.recordSkipped()
            submitNext(Date(timeIntervalSinceNow: interval))
            return 0
        }
        defer { scheduleIfNeeded() }
        let deadline = Date().addingTimeInterval(AlertSchedule.budget)
        let managed = ManagedConfigStore.read()
        guard !managed.isDisabled("notifications") else { return 0 }
        // Without a plan for anyone nothing is restored, read or posted, the digest and the
        // notices included. The next run is still asked for, so a renewal that arrives without
        // the app being opened is followed at the next run.
        let entitled = await currentPlan()
        guard entitled.couldAllow else { return 0 }
        func digest(signedInTenantId: String?) async -> Int {
            guard entitled.allows(signedInTenantId: signedInTenantId) else { return 0 }
            return await DigestAlerts.check()
        }
        // The digest needs no organization and no sign-in, so it runs when nothing else does.
        // Only a licence bound to one organization depends on who is signed in, and only then
        // is a session restored to find out.
        guard var prefs = try? preferencesStore.load(), prefs.anythingToCheck else {
            if entitled.allows(signedInTenantId: nil) { return await DigestAlerts.check() }
            if let suppliedAuth { return await digest(signedInTenantId: await suppliedAuth.currentAccount?.tenantId) }
            guard case .restored(let restored) = await restore() else { return 0 }
            return await digest(signedInTenantId: await restored.currentAccount?.tenantId)
        }
        let auth: any AuthManaging
        if let suppliedAuth {
            auth = suppliedAuth
        } else {
            switch await restore() {
            case .restored(let restored):
                auth = restored
            case .nobody(let why):
                // Nobody signed in is not a lapse. The plan allows someone (above), and the
                // notice that a session ended reads nothing and is how that person learns to
                // sign in again, so it is said as before. The digest follows the plan for
                // nobody signed in, as the root's does.
                return await nobodyToCheckAs(why, in: prefs, managed: managed) + (await digest(signedInTenantId: nil))
            }
        }

        // The organization's break-glass accounts apply to its own tenant: the pinned one,
        // or the signed-in account's home tenant when nothing is pinned.
        let homeTenant = await auth.currentAccount?.tenantId.lowercased()
        // The plan for the person this run checks as: a licence for another organization is
        // no plan here, as the root reads it (review R1-1). Nothing read, paused or posted.
        guard entitled.allows(signedInTenantId: homeTenant) else { return 0 }
        let managedTenant = managed.tenantPin ?? homeTenant
        if let managedTenant, var own = prefs.tenant(managedTenant) {
            own.breakGlassUPNs = TenantAlertPreferences.watchedUPNs(
                own: own.breakGlassUPNs, managed: managed.breakGlassUPNs, managedTenant: managedTenant, tenantId: own.tenantId)
            prefs.upsert(own)
        }
        let source = registrationsInUse.source
        let tenants = prefs.tenants.filter { tenant in
            !tenant.activeKinds.isEmpty && (managed.tenantPin == nil || tenant.tenantId == managed.tenantPin)
                && checked(tenant.tenantId, under: source, home: homeTenant)
        }

        // One connection pool for the run, shared by every tenant's Graph client: each
        // still has its own auth for its tenant, and the token goes with each request. A
        // shorter wait per request than the foreground's, and no retries.
        let urlSession = GraphClient.makeSession(timeout: 15)
        defer { urlSession.finishTasksAndInvalidate() }
        func sources(for tenant: TenantAlertPreferences) -> AlertSources {
            let scoped = TenantScopedAuth(base: auth, tenantId: tenant.tenantId)
            return AlertSources(graph: GraphClient(auth: scoped, session: urlSession, retryPolicy: .none),
                                breakGlassUPNs: tenant.breakGlassUPNs, incidentSeverity: tenant.incidentSeverity)
        }

        var posted = 0
        // Whether each tenant answered its probe this run, so a tenant is probed once.
        var signedIn: [String: Bool] = [:]
        // The tenants this run found had not reached Microsoft for several runs in a row,
        // said in one notice at the end of the run (R2-4).
        var unreachedNow: [TenantAlertPreferences] = []

        // Break-glass first, for every tenant, from the same starting point as the rest so
        // the same tenants are not always last.
        let watched = AlertSchedule.rotated(tenants, after: checkLog.lastTenant)
            .filter { $0.activeKinds.contains(.breakGlassSignIn) }
        for group in stride(from: 0, to: watched.count, by: 4).map({ Array(watched[$0 ..< min($0 + 4, watched.count)]) }) {
            if Task.isCancelled || Date() >= deadline { break }
            let results = await withTaskGroup(of: (String, Probe, Set<String>?).self) { tasks in
                for tenant in group {
                    let reader = sources(for: tenant)
                    tasks.addTask {
                        let probe = await Self.probe(tenant, auth: auth)
                        guard probe == .signedIn else { return (tenant.tenantId, probe, nil) }
                        return (tenant.tenantId, probe, await reader.keys(for: .breakGlassSignIn))
                    }
                }
                var collected: [(String, Probe, Set<String>?)] = []
                for await result in tasks { collected.append(result) }
                return collected
            }
            for (tenantId, probe, keys) in results {
                guard let tenant = tenants.first(where: { $0.tenantId == tenantId }) else { continue }
                switch probe {
                case .cancelled:
                    continue
                case .needsSignIn:
                    signedIn[tenantId] = false
                    posted += await pause(tenant)
                case .unreachable:
                    signedIn[tenantId] = false
                    if unreached(tenant) { unreachedNow.append(tenant) }
                case .signedIn:
                    signedIn[tenantId] = true
                    reached(tenant)
                    if let keys {
                        posted += await plan(tenant, [AlertObservation(kind: .breakGlassSignIn, keys: keys)])
                    }
                }
            }
        }

        // Then the digest: public feeds, once per run, before the slower per-tenant reads.
        if !Task.isCancelled, Date() < deadline {
            posted += await DigestAlerts.check()
        }

        // Then everything else, tenant by tenant, from where the last run stopped.
        everyTenant: for tenant in AlertSchedule.rotated(tenants, after: checkLog.lastTenant) {
            if Task.isCancelled || Date() >= deadline { break }
            if signedIn[tenant.tenantId] == nil {
                switch await probe(tenant, auth: auth) {
                case .cancelled:
                    break everyTenant
                case .needsSignIn:
                    signedIn[tenant.tenantId] = false
                    posted += await pause(tenant)
                    continue
                case .unreachable:
                    signedIn[tenant.tenantId] = false
                    if unreached(tenant) { unreachedNow.append(tenant) }
                    continue
                case .signedIn:
                    signedIn[tenant.tenantId] = true
                    reached(tenant)
                }
            }
            guard signedIn[tenant.tenantId] == true else { continue }

            let started = Date()
            let due = AlertSchedule.due(
                tenant.activeKinds.filter { $0 != .breakGlassSignIn },
                lastChecked: { checkLog.lastChecked(tenantId: tenant.tenantId, kind: $0) },
                now: started)
            let observations = await read(due, from: sources(for: tenant))
            // A kind read is a kind checked, whatever it found; a failed read is retried
            // next run, whatever its schedule.
            for observation in observations {
                checkLog.setChecked(started, tenantId: tenant.tenantId, kind: observation.kind)
            }
            posted += await plan(tenant, observations)
            if Task.isCancelled { break }
            checkLog.setFinished(started, tenantId: tenant.tenantId)
            checkLog.setLastTenant(tenant.tenantId)
        }

        // One notice for every organization that has not reached Microsoft for several runs
        // in a row, however many there are.
        posted += await postUnreached(unreachedNow)

        // The watch's glance and complications are as fresh as this run, when the app's
        // screens exist to say which mode it is in; a cold background launch skips it. Within
        // the run's own time, rather than after iOS has suspended the app.
        if !Task.isCancelled, Date() < deadline {
            await WatchConnector.shared.pushIfDue()
        }
        return posted
    }

    enum Probe: Sendable, Equatable { case signedIn, needsSignIn, unreachable, cancelled }

    /// What the run found to check as: someone, or nobody and why.
    enum Restored {
        case restored(any AuthManaging)
        /// Nobody. Why, read as a probe's answer is (`probeOutcome`): Microsoft ended the
        /// session or asks for a sign-in, or it could not be reached at the restore. Nil
        /// when nobody is signed in or the restore was cut short.
        case nobody(Probe?)
    }

    /// Nobody to check as: every organization checked is told why, as a probe's answer
    /// tells it (fix 5a; this fix's first review, R1-4). When Microsoft ended the session,
    /// at this run's restore or kept from an earlier launch, or asks for a sign-in, each
    /// pauses and says so once; paused, it is not checked again. When Microsoft could not
    /// be reached, each counts the run, and says so after several in a row. With nobody
    /// signed in and no end kept, nothing is said.
    private static func nobodyToCheckAs(_ why: Probe?, in prefs: NotificationPreferences, managed: ManagedConfiguration) async -> Int {
        let reason = sessionEnds.pending != nil ? .needsSignIn : why
        let source = registrationsInUse.source
        var posted = 0
        var unreachedNow: [TenantAlertPreferences] = []
        for tenant in prefs.tenants where !tenant.activeKinds.isEmpty
            && (managed.tenantPin == nil || tenant.tenantId == managed.tenantPin)
            && checked(tenant.tenantId, under: source, home: nil) {
            switch reason {
            case .needsSignIn?: posted += await pause(tenant)
            case .unreachable?: if unreached(tenant) { unreachedNow.append(tenant) }
            case .signedIn?, .cancelled?, nil: break
            }
        }
        return posted + (await postUnreached(unreachedNow))
    }

    /// Whether the run checks `tenantId` at all under `source`, for a person whose own
    /// organization is `home`. Under the organization's own app registrations a customer
    /// cannot be reached (A3b), so it is left out of the run: no probe, no count of runs that
    /// could not reach Microsoft, no notice. The sign-in manager would refuse it, and that
    /// refusal is not Microsoft being unreachable. With nobody signed in, the organization's
    /// tenant stands for `home` when it is a tenant ID; when it is a domain nothing can be
    /// told apart, so every organization is kept, as before.
    static func checked(_ tenantId: String, under source: RegistrationSource, home: String?) -> Bool {
        guard !source.reachesCustomers else { return true }
        let own = home ?? source.organization.flatMap { $0.tenantIsId ? $0.tenant : nil }
        guard let own else { return true }
        return source.reaches(tenantId, home: own)
    }

    /// A scope consented at sign-in, asked for silently. If even this fails, asking for
    /// every kind would fail the same way. A run cut short by iOS is not a failed sign-in.
    private static func probe(_ tenant: TenantAlertPreferences, auth: any AuthManaging) async -> Probe {
        let scoped = TenantScopedAuth(base: auth, tenantId: tenant.tenantId)
        do {
            _ = try await scoped.token(scopes: ["DeviceManagementManagedDevices.Read.All"], allowInteractive: false)
            return .signedIn
        } catch {
            if Task.isCancelled { return .cancelled }
            return probeOutcome(for: error)
        }
    }

    /// What a failed probe means. A sign-in is needed only when Microsoft said so: it ended
    /// the session, it asks for a sign-in or a consent, or nobody is signed in, the words
    /// the search across organizations reads as "sign in needed". Anything else, a lost
    /// connection, a timeout, Microsoft not answering, waits for the next run (fix 5a). Until
    /// then every failure paused the organization and asked for a sign-in.
    static func probeOutcome(for error: Error) -> Probe {
        if error is CancellationError { return .cancelled }
        switch error as? AuthError {
        case .sessionEnded?, .interactionRequired?, .consentRequired?, .noAccount?:
            return .needsSignIn
        default:
            return .unreachable
        }
    }

    /// Pauses a tenant until the admin next signs in with the app open, and says so once.
    private static func pause(_ tenant: TenantAlertPreferences) async -> Int {
        markPaused(tenant.tenantId, in: preferencesStore)
        checkLog.setUnreachedRuns(0, tenantId: tenant.tenantId)
        await post(AlertCopy.needsSignIn(tenantId: tenant.tenantId, label: tenant.label))
        return 1
    }

    /// A run that could not reach Microsoft for a tenant. Nothing pauses; after
    /// `AlertSchedule.unreachedRunsBeforeNotice` such runs in a row, true says this run is
    /// the one that says so, in its one notice (`postUnreached`).
    private static func unreached(_ tenant: TenantAlertPreferences) -> Bool {
        let (count, notice) = AlertSchedule.unreached(after: checkLog.unreachedRuns(tenantId: tenant.tenantId))
        checkLog.setUnreachedRuns(count, tenantId: tenant.tenantId)
        return notice
    }

    /// One notice for every tenant a run found had not reached Microsoft for several runs in
    /// a row: it was one for each, so a provider with thirty customers offline for three runs
    /// got thirty at once (fix 5a's second review, R2-4).
    private static func postUnreached(_ tenants: [TenantAlertPreferences]) async -> Int {
        guard let alert = AlertCopy.cannotReach(tenants.map { (tenantId: $0.tenantId, label: $0.label) }) else { return 0 }
        await post(alert)
        return 1
    }

    /// The probe got through: the count of runs that could not starts again.
    private static func reached(_ tenant: TenantAlertPreferences) {
        if checkLog.unreachedRuns(tenantId: tenant.tenantId) != 0 { checkLog.setUnreachedRuns(0, tenantId: tenant.tenantId) }
    }

    /// Marks one tenant paused in the preferences as they are stored now, and changes
    /// nothing else. Not in the run's own copy, which is up to thirty seconds old: saving it
    /// could bring back a clear of the organization's break-glass list that Instant alerts
    /// sent in the meantime (V2.1-PLAN.md, item 6), and it holds the organization's Intune
    /// accounts merged into the person's own.
    static func markPaused(_ tenantId: String, in store: any NotificationPreferencesStoring) {
        guard var stored = try? store.load(), var kept = stored.tenant(tenantId) else { return }
        kept.paused = true
        stored.upsert(kept)
        try? store.save(stored)
    }

    /// The kinds read together, three at a time. A kind whose module was never consented in
    /// this tenant fails here and is skipped quietly; the others still count.
    private static func read(_ kinds: [AlertKind], from sources: AlertSources) async -> [AlertObservation] {
        await withTaskGroup(of: AlertObservation?.self) { group in
            var waiting = kinds[...]
            func start() {
                guard let kind = waiting.popFirst() else { return }
                group.addTask { await sources.keys(for: kind).map { AlertObservation(kind: kind, keys: $0) } }
            }
            for _ in 0 ..< 3 { start() }
            var observations: [AlertObservation] = []
            for await observation in group {
                if let observation { observations.append(observation) }
                start()
            }
            return observations
        }
    }

    /// Decides what is new for one tenant, remembers what was seen, and posts.
    private static func plan(_ tenant: TenantAlertPreferences, _ observations: [AlertObservation]) async -> Int {
        guard !observations.isEmpty else { return 0 }
        let result = AlertPlanner().plan(
            tenantId: tenant.tenantId,
            label: tenant.label,
            observations: observations,
            incidents: tenant.incidentSeverity,
            lastSeen: { lastSeen.keys(tenantId: tenant.tenantId, kind: $0) })
        for (kind, keys) in result.remembered {
            lastSeen.setKeys(keys, tenantId: tenant.tenantId, kind: kind)
        }
        for alert in result.alerts {
            await post(alert)
        }
        return result.alerts.count
    }

    // MARK: - posting

    static func post(_ alert: PlannedAlert) async {
        // An organization's Intune policy can keep its data out of notifications, or stop
        // them. The tap still opens the right place: that is not shown to anyone.
        guard let shown = NotificationDetail.current().shown(title: alert.title, body: alert.body) else { return }
        let content = UNMutableNotificationContent()
        content.title = shown.title
        content.body = shown.body
        content.threadIdentifier = alert.threadIdentifier
        content.userInfo = alert.userInfo
        if let category = alert.categoryIdentifier { content.categoryIdentifier = category }
        // Ordinary kinds: a banner, no sound. Passive was tried first and never shows a
        // banner at all, which reads as "nothing happened". Break-glass: sound, and
        // time-sensitive so it can come through Focus; that level needs its own
        // entitlement, without which iOS delivers it as ordinary (on the checklist).
        content.sound = alert.timeSensitive ? .default : nil
        content.interruptionLevel = alert.timeSensitive ? .timeSensitive : .active
        // The thread id as the request id, so a newer count replaces the older one.
        let request = UNNotificationRequest(identifier: alert.threadIdentifier, content: content, trigger: nil)
        try? await UNUserNotificationCenter.current().add(request)
    }

    /// Asks once, at the moment the admin turns the first switch on. Returns whether
    /// notifications may be shown.
    /// The one action category: Review, on a PIM approval. Registered at launch.
    static func registerCategories() {
        let review = UNNotificationAction(identifier: PlannedAlert.reviewAction, title: "Review", options: [.foreground])
        let category = UNNotificationCategory(identifier: PlannedAlert.reviewCategory, actions: [review], intentIdentifiers: [])
        UNUserNotificationCenter.current().setNotificationCategories([category])
    }

    static func requestAuthorization() async -> Bool {
        let center = UNUserNotificationCenter.current()
        let settings = await center.notificationSettings()
        switch settings.authorizationStatus {
        case .authorized, .provisional, .ephemeral:
            return true
        case .denied:
            return false
        default:
            return (try? await center.requestAuthorization(options: [.alert, .sound, .badge])) ?? false
        }
    }

    /// A sample from demo data, for the Settings button: shows what a notification looks
    /// like without waiting for iOS to run the check.
    static func postPreview(label: String) async {
        await post(AlertCopy.alert(tenantId: "preview", label: label, kind: .serviceIncident, count: 2))
    }

    /// After a foreground sign-in, every paused tenant gets another chance.
    static func unpauseAll() {
        guard var prefs = try? preferencesStore.load(), !prefs.paused.isEmpty else { return }
        for var tenant in prefs.paused {
            tenant.paused = false
            prefs.upsert(tenant)
        }
        try? preferencesStore.save(prefs)
    }

}

/// Each kind, read with the module that owns it and reduced to keys. Nil when the read
/// failed, which the run treats as "not this time".
struct AlertSources {
    let graph: GraphClient
    let breakGlassUPNs: [String]
    /// The organization's choice of security incidents: high only, or high and medium
    /// (V2.1-PLAN.md, item 16).
    var incidentSeverity: IncidentSeverityChoice = .highOnly
    var now: Date = Date()

    func keys(for kind: AlertKind) async -> Set<String>? {
        do {
            switch kind {
            // The keys below are exactly what they were when each kind read the screen's full
            // payload, so a tenant's first run after the lean reads arrived alerts on nothing
            // it had already seen (OPTIMIZATION-PLAN.md, step F).
            case .serviceIncident:
                let issues = try await TenantPulseService(graph: graph).activeIssueStamps()
                return Set(issues.filter(\.isIncident).map { issue in
                    issue.id + "|" + String(Int(issue.lastModifiedDateTime?.timeIntervalSince1970 ?? 0))
                })
            case .messageDeadline:
                let horizon = now.addingTimeInterval(14 * 86_400)
                let messages = try await TenantPulseService(graph: graph).messageDeadlines(from: now, through: horizon)
                return Set(messages.compactMap { message in
                    guard let due = message.actionRequiredByDateTime, due > now, due <= horizon else { return nil }
                    return message.id
                })
            case .expiringCredential:
                let horizon = now.addingTimeInterval(30 * 86_400)
                let items = try await TenantPulseService(graph: graph).expiringItems()
                return Set(items.filter { $0.expiresAt <= horizon && $0.expiresAt > now.addingTimeInterval(-86_400) }.map(\.id))
            case .secureScoreDrop:
                // Yesterday's change needs today's snapshot and yesterday's, not a month.
                guard let summary = try await TenantPulseService(graph: graph).secureScore(snapshots: 2) else { return [] }
                if let change = summary.change(overDays: 1), change < 0 { return [summary.latest.id] }
                return []
            case .conditionalAccessChange:
                let policies = try await ConditionalAccessService(graph: graph).policyStamps()
                return Set(policies.map { $0.id + "|" + String(Int($0.lastChanged?.timeIntervalSince1970 ?? 0)) })
            case .pimApproval:
                return try await ApprovalsService(readingWith: graph).pendingIds()
            case .securityIncident:
                // Graph is asked for the chosen severities alone: high only, as before, or
                // high and medium, so low and informational incidents never fill the pages.
                let floor: SecurityFilter.SeverityFloor = incidentSeverity == .highOnly ? .highOnly : .mediumAndUp
                let incidents = try await SecurityService(graph: graph).incidentStatuses(severity: floor)
                return Set(incidents.filter { $0.isOpen && incidentSeverity.includes(severity: $0.severity.rawValue) }.map(\.id))
            case .breakGlassSignIn:
                // Every account at once rather than one after another; any failure is the
                // kind failing, as before.
                let triage = SignInTriageService(graph: graph)
                return try await withThrowingTaskGroup(of: [String].self) { group in
                    for upn in breakGlassUPNs {
                        group.addTask {
                            let events = try await triage.signIns(SignInQuery(userPrincipalName: upn, last24Hours: true, limit: 20))
                            return events.map { OpaqueKey.make($0.id, upn) }
                        }
                    }
                    var keys = Set<String>()
                    for try await part in group { keys.formUnion(part) }
                    return keys
                }
            }
        } catch {
            return nil
        }
    }
}

/// The auth managers the app built, for the background run and Intune's token source to
/// reuse. When iOS launches the app only to run the check, there is none yet, and the run
/// restores one silently.
@MainActor
final class SessionAuth {
    nonisolated deinit {} // DeinitPathTests
    static let shared = SessionAuth()
    /// Each window's sign-in manager and root, held weakly: every iPad window builds its
    /// own. Until this fix's third review (R3-1) one was kept, the manager of the window
    /// prepared last, and used whether or not that window was signed in.
    private var windows: [WindowManager] = []
    private var restored: MSALAuthManager?

    private struct WindowManager {
        weak var manager: MSALAuthManager?
        weak var root: AppRootModel?
    }

    /// A window has built its sign-in manager.
    func addWindow(_ manager: MSALAuthManager, root: AppRootModel) {
        windows.removeAll { $0.manager == nil || $0.root == nil }
        windows.append(WindowManager(manager: manager, root: root))
    }

    private var windowManagers: [MSALAuthManager] {
        windows.compactMap(\.manager)
    }

    /// Each window's sign-in manager, for the watch's background start to tell a window's
    /// manager from one it restored itself (Q8's review).
    var windowSignInManagers: [AnyObject] { windowManagers }

    /// For an organization's wipe: a window that still exists, the one whose sign-in
    /// manager acts as the person Intune names before any other, and nil only when no window
    /// does (fix 5a's third review, R3-5). The erase is the app's, not the window's.
    func windowToErase(for objectId: String) async -> AppRootModel? {
        var open: [(root: AppRootModel?, signedInAs: AdminAccount?)] = []
        for window in windows {
            open.append((window.root, await window.manager?.currentAccount))
        }
        return Self.windowToErase(among: open, for: objectId)
    }

    /// For an organization's wipe with no window (third review, S4): every sign-in on every
    /// registration and the sign-in cache's Keychain group, through the manager the
    /// background check restored or, with none, a new one. Every manager shares the one
    /// cache, so either empties it. False when no manager could be made.
    func forgetEveryoneWithoutWindow() async -> Bool {
        await Self.forgetEveryone(restored: restored, letGo: { self.restored = nil },
                                  make: { try? MSALAuthManager(config: .vendorDefault, checksPassed: .standard) },
                                  forget: { await $0.forgetEveryone() })
    }

    /// The choice, apart from the sign-in library so a test runs it: the restored manager,
    /// else a new one, let go of before it forgets, and answered by its own `forget`.
    static func forgetEveryone<Manager: AnyObject>(
        restored: Manager?, letGo: @MainActor () -> Void, make: @MainActor () -> Manager?,
        forget: @MainActor (Manager) async -> Bool
    ) async -> Bool {
        guard let manager = restored ?? make() else { return false }
        letGo()
        return await forget(manager)
    }

    /// Which window the wipe erases through, apart from the sign-in library so a test runs
    /// it: the first that still exists and is signed in as `objectId`, else the first that
    /// still exists.
    nonisolated static func windowToErase<Root: AnyObject>(
        among windows: [(root: Root?, signedInAs: AdminAccount?)], for objectId: String
    ) -> Root? {
        let open = windows.filter { $0.root != nil }
        let theirs = open.first { $0.signedInAs?.objectId?.caseInsensitiveCompare(objectId) == .orderedSame }
        return (theirs ?? open.first)?.root
    }

    /// For the background check: the manager, or why nobody could be restored, so the run
    /// can say so (fix 5a; this fix's first review, R1-4).
    nonisolated func restoredForCheck() async -> AlertsRunner.Restored {
        let (manager, problem) = await restoring()
        return await Self.restored(manager, problem)
    }

    /// What the background check makes of `forCheck`'s answer: the manager, or nobody and
    /// why, read as a probe's answer is.
    static func restored(_ manager: (any AuthManaging)?, _ problem: AuthError?) -> AlertsRunner.Restored {
        if let manager { return .restored(manager) }
        return .nobody(problem.map { AlertsRunner.probeOutcome(for: $0) })
    }

    /// The manager itself, for a caller that builds a whole live session on it.
    nonisolated func restoredManager() async -> MSALAuthManager? {
        await restoring().manager
    }

    /// For Intune's token source: the window's sign-in manager that acts as the person
    /// Intune asks for, whichever window that is (R3-1).
    nonisolated func windowSignedIn(as objectId: String) async -> (manager: MSALAuthManager, account: AdminAccount)? {
        let windows = await MainActor.run(body: { self.windowManagers })
        return await Self.signedIn(among: windows, as: objectId)
    }

    nonisolated private func restoring() async -> (manager: MSALAuthManager?, problem: AuthError?) {
        let (windows, earlier) = await MainActor.run(body: { (self.windowManagers, self.restored) })
        return await Self.forCheck(windows: windows, earlier: earlier) {
            guard let manager = try? MSALAuthManager(config: .vendorDefault, checksPassed: .standard,
                                                     customerName: { TenantStores.name(of: $0) }) else { return (nil, nil) }
            guard await manager.restoreSession() != nil else { return (nil, await manager.restoreProblem) }
            await MainActor.run { self.restored = manager }
            return (manager, nil)
        }
    }

    /// Which sign-in manager the background check uses, apart from the sign-in library so
    /// a test runs it (R3-1).
    ///
    /// The first that acts as someone now, a window's before one restored earlier. Once any
    /// manager in the process ends a session, a sign-out in a window or Microsoft's end,
    /// every one acts as nobody until its own window signs in or restores again (fix 5a), so
    /// one window can be signed out while another is signed in again. With nobody acting as
    /// anyone, `restore` restores afresh, which finds a sign-in made since in a window that
    /// has gone, in the caches every manager shares, and says why it found nobody when
    /// Microsoft was asked. When it finds nobody cached at all, a window's manager is used,
    /// as before this fix: every probe then finds nobody signed in and asks for a sign-in.
    ///
    /// None at all while `allowed` is false: under the organization's own app registrations
    /// until the checks passed at a sign-in (A5b R1-3). A window's manager acts as the person
    /// as soon as Microsoft's sign-in returns, while the checks are still running or about to
    /// refuse; the background check and the wrist must not read through it meanwhile.
    /// Nobody is signed in through that configuration as far as they can tell, so the
    /// answer says so (`noAccount`), and the background check posts its usual notice that a
    /// sign-in is needed, as it did before A5b, when it was handed a window's manager acting
    /// as nobody (A5c item 7, from A5b R2-3).
    nonisolated static func forCheck<M: AuthManaging>(
        windows: [M], earlier: M?, allowed: Bool = sessionsAllowed(),
        restore: @Sendable () async -> (M?, AuthError?)
    ) async -> (manager: M?, problem: AuthError?) {
        guard allowed else { return (nil, .noAccount) }
        if let found = await signedIn(among: windows + [earlier].compactMap({ $0 })) { return (found.manager, nil) }
        let (fresh, problem) = await restore()
        if let fresh { return (fresh, nil) }
        if problem == nil, let window = windows.first { return (window, nil) }
        return (nil, problem)
    }

    /// Whether the background check and the wrist may act as anyone now: always with
    /// Kainor's registrations, and under the organization's own only once that configuration
    /// passed the checks at a sign-in, by the record every iPhone sign-in manager reads
    /// (A5b R1-3). The same rule the manager's restore follows.
    nonisolated static func sessionsAllowed(
        under source: RegistrationSource = RegistrationsInUse.standard.source,
        checked: RegistrationChecksPassed = .standard
    ) -> Bool {
        checked.allowsRestore(under: source)
    }

    /// The first of `managers` that acts as someone now, and who: as `objectId`, when one
    /// is named. A manager whose session has ended acts as nobody.
    nonisolated static func signedIn<M: AuthManaging>(
        among managers: [M], as objectId: String? = nil
    ) async -> (manager: M, account: AdminAccount)? {
        for manager in managers {
            guard let account = await manager.currentAccount else { continue }
            if let objectId, account.objectId?.caseInsensitiveCompare(objectId) != .orderedSame { continue }
            return (manager, account)
        }
        return nil
    }
}

extension Notification.Name {
    /// Posted when a notification is tapped, with an `AlertRoute` as the object. The root
    /// switches to the alert's organization if it has to, then the shell opens the module.
    static let openModuleFromAlert = Notification.Name("tenantkeep.openModuleFromAlert")
}

/// A tapped alert: the module to open, an optional tab or person, and the organization it
/// is about. Built from a local alert's `module`, or from a relayed alert's `tenantkeep://`
/// link (RELAY-API.md), whose host names the module.
struct AlertRoute: Equatable {
    let module: AppModule
    var tab: String?
    var upn: String?
    /// Lowercase. Nil when the alert does not say, which opens it where the admin is.
    var tenantId: String?

    /// The last tap not yet handled by the root.
    @MainActor static var pending: AlertRoute?

    init?(_ fields: [String: String]) {
        if let raw = fields["module"], let module = AppModule(rawValue: raw) {
            self.module = module
            tab = fields["tab"]
        } else if let link = fields["link"], let url = URL(string: link), url.scheme?.lowercased() == "tenantkeep",
                  let host = url.host()?.lowercased(),
                  let module = AppModule.allCases.first(where: { $0.rawValue.lowercased() == host }) {
            self.module = module
            upn = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems?.first { $0.name == "upn" }?.value
        } else {
            return nil
        }
        tenantId = fields["tenantId"]?.lowercased()
    }
}

/// Shows alerts while the app is open, and routes a tap to its module.
final class AlertsNotificationDelegate: NSObject, UNUserNotificationCenterDelegate {
    nonisolated deinit {} // DeinitPathTests
    static let shared = AlertsNotificationDelegate()

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        MutedAlerts.presentation(forThread: notification.request.content.threadIdentifier)
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        let info = response.notification.request.content.userInfo
        var fields: [String: String] = [:]
        for key in ["module", "tab", "link", "tenantId"] {
            if let value = info[key] as? String { fields[key] = value }
        }
        // A relayed alert that arrived before the phone was unlocked after a restart: the
        // extension kept the envelope. Now that the phone is unlocked it can be opened,
        // shown with its real content, and routed like any other.
        if fields.isEmpty, let envelope = info["e"] as? [String: Any],
           let enc = envelope["enc"] as? String, let ct = envelope["ct"] as? String,
           let alert = await RelayCoordinator.shared.openDeferred(enc: enc, ct: ct) {
            fields["tenantId"] = alert.tenant
            if let link = alert.link { fields["link"] = link }
        }
        await MainActor.run {
            guard let route = AlertRoute(fields) else { return }
            // Kept as well as posted: a tap that launches the app can arrive before the
            // root view is listening, and the root reads this when it appears.
            AlertRoute.pending = route
            NotificationCenter.default.post(name: .openModuleFromAlert, object: route)
        }
    }
}
