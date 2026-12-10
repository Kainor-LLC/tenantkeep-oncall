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

    public init(latency: Duration = .milliseconds(600), quiet: Bool = false,
                now: @escaping @Sendable () -> Date = { Date() }) {
        self.latency = latency
        self.quiet = quiet
        self.now = now
        // The first sample customer starts with one role active, as the watch glance has
        // always shown, so the wrist and Activate tell the same story.
        self.active = quiet ? [:] : [Self.intuneAdministrator.id: now().addingTimeInterval(2 * 3600 + 14 * 60)]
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
        if let until = active[access.id], until > moment { throw PrivilegedAccessError.alreadyActive }
        let until = moment.addingTimeInterval(seconds)
        active[access.id] = until
        return .activated(until: until)
    }

    /// Never reached from the screens, since an activated outcome has nothing to check. Says
    /// what is known.
    public func status(ofRequest requestId: String, for access: EligibleAccess) async throws -> ActivationOutcome {
        .activated(until: active[access.id])
    }

    // MARK: - what is active

    /// The demo access active now, soonest to end first.
    public func activeAccess() -> [DemoActiveAccess] {
        let moment = now()
        let names = Dictionary(Self.samples(quiet: quiet).map { ($0.id, $0.label) }, uniquingKeysWith: { first, _ in first })
        return active
            .filter { $0.value > moment }
            .compactMap { id, until in names[id].map { DemoActiveAccess(name: $0, endsAt: until) } }
            .sorted { $0.endsAt < $1.endsAt }
    }

    // MARK: - the write gate's role check

    /// The demo's answer to the role check the live write gate makes before a write
    /// (`ActionRunner`): nil when one of `requiredRoleTemplateIds` is active in this demo
    /// customer now, or when none is eligible here (the live gate then lets Microsoft
    /// decide); otherwise the eligible demo roles that would allow it, so the demo device
    /// and person screens offer "Activate your role" where the live app would. Reads the
    /// in-memory list only.
    public func roleCheck(_ requiredRoleTemplateIds: [String]) -> [EligibleAccess]? {
        let required = Set(requiredRoleTemplateIds.map { $0.lowercased() })
        let moment = now()
        let roles = Self.samples(quiet: quiet).filter { access in
            guard case .directoryRole(let roleDefinitionId, _) = access.kind else { return false }
            return required.contains(roleDefinitionId.lowercased())
        }
        if roles.contains(where: { (active[$0.id] ?? .distantPast) > moment }) { return nil }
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
