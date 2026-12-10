import Foundation

// Demo eligible access, for Privileged Access's Activate tab, the Apple Watch glance and the
// Mac menu bar app in demo data. Used by App Store review, the store screenshots and anyone
// trying the app without a tenant.
//
// SAFETY RULES, the same as DemoLapsProvider's:
//   1. Obviously fabricated. The groups and ids say "demo", and the screens around it carry
//      the demo banner.
//   2. NO network and no sign-in. This type holds no `AuthManaging`, no `URLSession` and no
//      `PrivilegedAccessService`, so it cannot reach Microsoft even if wired up wrong. An
//      activation here changes an in-memory list and nothing else.
//   3. It goes through the same protocol, the same form and the same outcomes as the live
//      service, so the screen's real branches are what a reviewer sees: a ticket the policy
//      requires, a maximum that is not a standard duration, an authentication context the
//      live flow would sign in for, one row preselected when it is the only one, and access
//      that is already active.
//
// The role template ids are Microsoft's well-known ones, identical in every tenant, so the
// rows are promoted or not exactly as the live list would promote them.

/// A piece of demo access active now, for the watch glance.
public struct DemoActiveAccess: Sendable, Equatable {
    public let name: String
    public let endsAt: Date
}

public actor DemoPrivilegedAccessProvider: PrivilegedAccessProviding {

    /// What every demo activation says beside its outcome, wherever it is shown.
    public static let nothingSentLine = "Demo data: nothing was sent to Microsoft."

    /// True so a caller cannot forget which provider it holds. Never conditional.
    public nonisolated let isDemo = true

    private let latency: Duration
    /// The second sample customer: one eligible role, so the single-row branch shows.
    private let quiet: Bool
    private let now: @Sendable () -> Date
    /// Access id to the moment its activation ends. In memory only.
    private var active: [String: Date]
    /// Eligible access active for the whole demo session: it never runs out, and its end is
    /// shown as `shownSessionEnd(at:)` gives it.
    private let activeForTheSession: Set<String>
    /// Role template ids the demo person holds active for the whole session without PIM:
    /// never listed as eligible, so never offered to activate, and shown as active with the
    /// session's end (`activeAccess()`), so App Review sees why every person action passes
    /// (C11-d item 1, taken on the standing word: "start with a role active").
    private let heldForTheSession: Set<String>
    /// When the demo started: when this provider was made.
    private let sessionStart: Date

    /// How far ahead the end of access active for the whole session is shown, on the watch
    /// glance, the Mac and the iPhone's Privileged Access: the 2 hours 14 minutes the glance
    /// has always shown.
    static let sessionEndShownAfter: TimeInterval = 2 * 3600 + 14 * 60

    /// Role template ids the first sample customer's person holds for the whole demo session,
    /// so every person action passes the role check (decided by Connor 2026-12-09, C11-c):
    /// Privileged Authentication Administrator covers revoking sessions, blocking and
    /// unblocking sign-in, the sign-in method wipe and a Temporary Access Pass; Security
    /// Administrator covers confirming a compromise and dismissing risk.
    static let rolesHeldForTheSession = [
        "7be44c8a-adaf-4e2a-84d6-ab2649e08a13", // Privileged Authentication Administrator
        "194ae4cb-b126-40b2-bd5b-6091b380977d"  // Security Administrator
    ]

    /// The names the held roles are shown by, as Microsoft names them.
    static let heldRoleNames = [
        "7be44c8a-adaf-4e2a-84d6-ab2649e08a13": "Privileged Authentication Administrator",
        "194ae4cb-b126-40b2-bd5b-6091b380977d": "Security Administrator"
    ]

    /// - Parameter sessionRoles: true for the demo as it ships: in the first sample customer
    ///   Intune Administrator is active for the whole demo session and the roles in
    ///   `rolesHeldForTheSession` are held, so App Review is never refused a device or person
    ///   action, while Global Administrator stays eligible so Activate can be tried. False is
    ///   for tests of the refusal the write gate gives: Intune Administrator active for 2 hours
    ///   14 minutes from the start and no role held.
    public init(latency: Duration = .milliseconds(600), quiet: Bool = false, sessionRoles: Bool = true,
                now: @escaping @Sendable () -> Date = { Date() }) {
        self.latency = latency
        self.quiet = quiet
        self.now = now
        self.sessionStart = now()
        // The first sample customer starts with Intune Administrator active, as the watch
        // glance has always shown, so the wrist and Activate tell the same story.
        if quiet {
            self.active = [:]
            self.activeForTheSession = []
            self.heldForTheSession = []
        } else if sessionRoles {
            self.active = [:]
            self.activeForTheSession = [Self.intuneAdministrator.id]
            self.heldForTheSession = Set(Self.rolesHeldForTheSession)
        } else {
            self.active = [Self.intuneAdministrator.id: now().addingTimeInterval(Self.sessionEndShownAfter)]
            self.activeForTheSession = []
            self.heldForTheSession = []
        }
    }

    /// When `id`'s activation ends, if it is active at `moment`.
    private func end(of id: String, at moment: Date) -> Date? {
        if activeForTheSession.contains(id) { return shownSessionEnd(at: moment) }
        guard let until = active[id], until > moment else { return nil }
        return until
    }

    /// The end shown at `moment` for access active for the whole session. Fixed when the demo
    /// starts, `sessionEndShownAfter` after it, so a glance refreshed every few minutes shows
    /// the same end each time; it moved forward at every read until C11-d (C11-c's review,
    /// R1-3). The access never runs out, so once that end has passed the next one, a whole
    /// `sessionEndShownAfter` later, is shown, and an end in the past never is.
    func shownSessionEnd(at moment: Date) -> Date {
        let period = Self.sessionEndShownAfter
        let passed = max(0, moment.timeIntervalSince(sessionStart))
        return sessionStart.addingTimeInterval((floor(passed / period) + 1) * period)
    }

    // MARK: - samples

    static let cloudDeviceAdministrator = EligibleAccess(
        id: "demo-eligible-cloud-device-admin",
        kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
        displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)
    static let intuneAdministrator = EligibleAccess(
        id: "demo-eligible-intune-admin",
        kind: .directoryRole(roleDefinitionId: "3a2c62db-5318-420d-8d74-23affee5d9d5", directoryScopeId: "/"),
        displayName: "Intune Administrator", eligibilityEndsAt: nil)
    static let globalAdministrator = EligibleAccess(
        id: "demo-eligible-global-admin",
        kind: .directoryRole(roleDefinitionId: "62e90394-69f5-4237-9190-012177145e10", directoryScopeId: "/"),
        displayName: "Global Administrator", eligibilityEndsAt: nil)
    static let opsOnCall = EligibleAccess(
        id: "demo-eligible-ops-on-call",
        kind: .group(groupId: "demo-group-ops-on-call", accessId: .member),
        displayName: "Ops On-Call (PIM)", eligibilityEndsAt: nil)
    static let helpdeskAdministrator = EligibleAccess(
        id: "demo-eligible-helpdesk-admin",
        kind: .directoryRole(roleDefinitionId: "729827e3-9c14-49f7-bb1b-9608f156bbb8", directoryScopeId: "/"),
        displayName: "Helpdesk Administrator", eligibilityEndsAt: nil)

    /// What can be activated, in the order the live list would put it.
    public static func samples(quiet: Bool = false) -> [EligibleAccess] {
        if quiet { return [helpdeskAdministrator] }
        return ActivationRequest.combined(
            roles: [cloudDeviceAdministrator, intuneAdministrator, globalAdministrator],
            groups: [opsOnCall])
    }

    /// Each sample's policy, chosen so each exercises a branch of the form.
    public static func samplePolicy(for access: EligibleAccess) -> ActivationPolicy {
        switch access.id {
        case cloudDeviceAdministrator.id:
            return ActivationPolicy(maximumDuration: "PT8H", justificationRequired: true)
        case intuneAdministrator.id:
            return ActivationPolicy(maximumDuration: "PT4H", justificationRequired: true, ticketRequired: true)
        case globalAdministrator.id:
            // The live flow would sign in for this context before sending; demo says so and
            // skips it.
            return ActivationPolicy(maximumDuration: "PT1H", justificationRequired: true, ticketRequired: true,
                                    multiFactorRequired: true, authenticationContextClaim: "c1")
        case opsOnCall.id:
            // Not one of the standard durations, so the picker adds it.
            return ActivationPolicy(maximumDuration: "PT3H")
        case helpdeskAdministrator.id:
            return ActivationPolicy(maximumDuration: "PT2H", justificationRequired: true)
        default:
            return .unknown
        }
    }

    // MARK: - PrivilegedAccessProviding

    public func eligibleAccess() async throws -> [EligibleAccess] {
        try? await Task.sleep(for: latency)
        return Self.samples(quiet: quiet)
    }

    public func policy(for access: EligibleAccess) async -> ActivationPolicy {
        Self.samplePolicy(for: access)
    }

    /// Checks what the live service would be refused for, as PIM refuses it: a bare 400 for
    /// a missing reason or ticket or a duration over the policy, "already active" for access
    /// that is. Otherwise the access is active for the duration asked for.
    public func activate(
        _ access: EligibleAccess,
        justification: String,
        ticketNumber: String?,
        duration: String,
        policy: ActivationPolicy?
    ) async throws -> ActivationOutcome {
        try? await Task.sleep(for: latency)
        guard Self.samples(quiet: quiet).contains(where: { $0.id == access.id }) else {
            throw PrivilegedAccessError.serviceError(status: 400, code: nil)
        }
        let rules = Self.samplePolicy(for: access)
        let refused = PrivilegedAccessError.serviceError(status: 400, code: nil)
        if rules.justificationRequired, justification.trimmingCharacters(in: .whitespaces).isEmpty { throw refused }
        if rules.ticketRequired, (ticketNumber ?? "").trimmingCharacters(in: .whitespaces).isEmpty { throw refused }
        guard let seconds = Self.seconds(duration), seconds > 0 else { throw refused }
        if let maximum = rules.maximumDuration, let limit = Self.seconds(maximum), seconds > limit { throw refused }

        let moment = now()
        if end(of: access.id, at: moment) != nil { throw PrivilegedAccessError.alreadyActive }
        let until = moment.addingTimeInterval(seconds)
        active[access.id] = until
        return .activated(until: until)
    }

    /// Never reached from the screens, since an activated outcome has nothing to check. Says
    /// what is known.
    public func status(ofRequest requestId: String, for access: EligibleAccess) async throws -> ActivationOutcome {
        .activated(until: end(of: access.id, at: now()))
    }

    // MARK: - what is active

    /// The demo access active now, soonest to end first, then by name: what was activated,
    /// what is active for the whole session, and the roles held for it (C11-d item 1), each
    /// of the last two with the session's end.
    public func activeAccess() -> [DemoActiveAccess] {
        let moment = now()
        let names = Dictionary(Self.samples(quiet: quiet).map { ($0.id, $0.label) }, uniquingKeysWith: { first, _ in first })
        let activated = Set(active.keys).union(activeForTheSession)
            .compactMap { id -> DemoActiveAccess? in
                guard let name = names[id], let until = end(of: id, at: moment) else { return nil }
                return DemoActiveAccess(name: name, endsAt: until)
            }
        let held = heldForTheSession.compactMap { id in
            Self.heldRoleNames[id].map { DemoActiveAccess(name: $0, endsAt: shownSessionEnd(at: moment)) }
        }
        return (activated + held).sorted { ($0.endsAt, $0.name) < ($1.endsAt, $1.name) }
    }

    // MARK: - the write gate's role check

    /// The demo's answer to the role check the live write gate makes before a write
    /// (`ActionRunner`): nil when one of `requiredRoleTemplateIds` is active in this demo
    /// customer now, held for the session or activated, or when none is eligible here (the
    /// live gate then lets Microsoft decide); otherwise the eligible demo roles that would
    /// allow it, so the demo device and person screens offer "Activate your role" where the
    /// live app would. Reads the in-memory list only.
    public func roleCheck(_ requiredRoleTemplateIds: [String]) -> [EligibleAccess]? {
        let required = Set(requiredRoleTemplateIds.map { $0.lowercased() })
        if !required.isDisjoint(with: heldForTheSession) { return nil }
        let moment = now()
        let roles = Self.samples(quiet: quiet).filter { access in
            guard case .directoryRole(let roleDefinitionId, _) = access.kind else { return false }
            return required.contains(roleDefinitionId.lowercased())
        }
        if roles.contains(where: { end(of: $0.id, at: moment) != nil }) { return nil }
        return roles.isEmpty ? nil : roles
    }

    /// Seconds in the ISO 8601 durations PIM uses: `PT3H`, `PT30M`, `P1D`.
    static func seconds(_ iso: String) -> TimeInterval? {
        if let minutes = Self.number(iso, "^PT([0-9]{1,4})M$") { return TimeInterval(minutes * 60) }
        if let hours = ActivationPolicy.hours(iso) { return TimeInterval(hours * 3600) }
        return nil
    }

    private static func number(_ text: String, _ pattern: String) -> Int? {
        guard text.range(of: pattern, options: .regularExpression) != nil else { return nil }
        return Int(text.filter(\.isNumber))
    }
}
