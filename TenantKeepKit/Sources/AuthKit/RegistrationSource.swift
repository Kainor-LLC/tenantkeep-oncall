import Foundation

// Which client ID, and which authority, a sign-in for each `AppRegistration` uses.
//
// With no organization configuration it is Kainor's, exactly as before this file existed:
// `AppRegistration.clientId` at the multi-tenant `common` authority. With an organization's
// own configuration (`OrganizationRegistration`) it is the organization's read app for
// `.read`, its write app for every write registration, its app protection app, when it names
// one, for `.appProtection` (A6b), and the organization's own tenant as the authority.
//
// This is the one place either is decided. `MSALAuthManager` builds each MSAL client from
// `resolve`, client ID and authority both, and asks `RegistrationsInUse` for the source again
// for every request, so a change of configuration reaches every window's manager and the
// background check. Until
// 2.2 the authority came from `AuthConfiguration.authorityTenant`, which both apps left nil;
// that field is gone (A2), so nothing else can name an authority for a client.

/// One registration's client ID and authority, as resolved by `RegistrationSource`.
public struct ResolvedRegistration: Sendable, Equatable, Hashable {
    public let clientId: String
    /// The organization's tenant (ID or domain) when the registration is the organization's
    /// own; nil when it is Kainor's multi-tenant registration.
    public let tenant: String?

    /// Where to sign in: the organization's tenant, or `common` for Kainor's.
    public var authority: URL {
        // Safe: `tenant` comes from a validated `OrganizationRegistration`.
        tenant.map { URL(string: "https://login.microsoftonline.com/" + $0)! } ?? RegistrationSource.kainorAuthority
    }
}

public struct RegistrationSource: Sendable, Equatable {

    /// The organization's own configuration, or nil for Kainor's registrations.
    public let organization: OrganizationRegistration?

    public init(organization: OrganizationRegistration?) {
        self.organization = organization
    }

    /// Kainor's registrations, as every build before 2.2.
    public static let kainor = RegistrationSource(organization: nil)

    /// The authority Kainor's registrations sign in at today: `common`, for account
    /// selection, after which each request is pinned to the account's tenant.
    public static let kainorAuthority = URL(string: "https://login.microsoftonline.com/common")!

    /// The source the configuration asks for now: the managed configuration when the
    /// organization set any of the `signIn.` keys, and the one entered in the app only when
    /// it set none (the plan's section 2, A3). Managed keys that cannot be used (malformed,
    /// a `signIn.tenantId` that is not the `tenant.pin`, or two policies that disagree) give
    /// Kainor's registrations, never the configuration entered in the app: while the
    /// organization manages the setting, what the person entered is not used.
    ///
    /// This is what is wanted, not what requests use: requests use `RegistrationsInUse`,
    /// which takes this only once the app has signed out and emptied every cache.
    public static func choosing(managed: ManagedSignIn, entered: OrganizationRegistration?) -> RegistrationSource {
        switch managed {
        case .absent: return RegistrationSource(organization: entered)
        case .configured(let organization): return RegistrationSource(organization: organization)
        case .refused: return .kainor
        }
    }

    /// The client ID and authority for `registration`. Nil only under an organization's
    /// configuration with no write app, for a write registration: there is nothing to sign
    /// into, and falling back to Kainor's write registration would sign into an app the
    /// organization chose not to use.
    public func resolve(_ registration: AppRegistration) -> ResolvedRegistration? {
        guard let organization else { return ResolvedRegistration(clientId: registration.clientId, tenant: nil) }
        switch registration {
        case .read:
            return ResolvedRegistration(clientId: organization.readClientId, tenant: organization.tenant)
        case .actions, .roleActivation, .deviceActions, .userActions, .accountRecovery, .groupMembership:
            // One write app holds every write the organization turns on, as `.actions` does
            // for Kainor's, so every write registration resolves to it.
            guard let write = organization.writeClientId else { return nil }
            return ResolvedRegistration(clientId: write, tenant: organization.tenant)
        case .alerts:
            // Stays Kainor's under any configuration (the plan's section 1): the hosted
            // watcher is Kainor's app-only identity by design, and Instant alerts say they use
            // Kainor's TenantKeep Alerts registration and need its approval.
            return ResolvedRegistration(clientId: registration.clientId, tenant: nil)
        case .appProtection:
            // The organization's app protection app at its own tenant when it named one
            // (decided by Connor 2026-12-09, A6b), and Kainor's TenantKeep App Protection
            // otherwise, as Info.plist names it. Never the read app: enrolment needs a
            // permission that writes. `AppProtectionEnrolment` tells the SDK the same app.
            guard let protection = organization.appProtectionClientId else {
                return ResolvedRegistration(clientId: registration.clientId, tenant: nil)
            }
            return ResolvedRegistration(clientId: protection, tenant: organization.tenant)
        }
    }

    /// Whether customer organizations can be worked in: only through Kainor's registrations.
    /// An organization's own apps sign in at its own tenant, and are single-tenant as far
    /// as this app can tell, so a customer cannot be reached through them; and sending a
    /// customer through Kainor's registrations instead would need a second sign-in, kept
    /// apart from the organization's, which nothing here keeps apart today (A3b). So while an
    /// organization's own apps are in use there are no customers: the switcher says so, and
    /// no request for a customer is made.
    public var reachesCustomers: Bool { organization == nil }

    /// What a request for a customer is refused with while it cannot be reached, as
    /// `AuthError.underlying`, so a screen can tell it from Microsoft's refusals.
    public static let customersUnavailable = AuthError.underlying("customer organizations are not available under the organization's own app registrations")

    /// Whether a request for `tenant` may go through this source, for a person whose own
    /// organization is `home`. Always with Kainor's registrations; under an organization's
    /// own, only in the person's own organization, and never with nobody signed in to
    /// compare against. Asked before any client is chosen, so a customer's request never
    /// reaches the organization's client ID.
    public func reaches(_ tenant: String, home: String?) -> Bool {
        if reachesCustomers { return true }
        guard let home else { return false }
        return tenant.lowercased() == home.lowercased()
    }

    /// The client ID alone, for `registration`. Nil where `resolve` is.
    public func clientId(for registration: AppRegistration) -> String? {
        resolve(registration)?.clientId
    }

    /// The registration that stands for every registration sharing `registration`'s client
    /// and authority: the first of them in `AppRegistration.allCases`. Itself for every
    /// registration with Kainor's, where each has its own client ID. Under an organization's
    /// configuration every write registration is the one write app, and MSAL keeps one cache
    /// for it, so whoever is signed in there is recorded once, under this one. Nil where
    /// `resolve` is.
    public func sharing(_ registration: AppRegistration) -> AppRegistration? {
        guard let resolved = resolve(registration) else { return nil }
        return AppRegistration.allCases.first { resolve($0) == resolved }
    }

    /// The registrations among `registrations` whose resolved client ID is `appId`. More
    /// than one under an organization's configuration, where every write registration is
    /// the one write app; at most one with Kainor's.
    public func registrations(withClientId appId: String, among registrations: [AppRegistration]) -> [AppRegistration] {
        let wanted = appId.lowercased()
        return registrations.filter { clientId(for: $0)?.lowercased() == wanted }
    }
}

/// The source every sign-in and token request uses: the one place the configuration in use
/// is read (A3, from A2 R1-6). The app and every sign-in manager read it here, never the
/// configuration entered in the app or the managed configuration on their own.
///
/// It changes only through `adopt`, which the app calls once it has signed out, waited for
/// every token request still with Microsoft and emptied every cache
/// (`AppRootModel.useOrganizationRegistration` and `settleRegistrations`). So a managed
/// configuration that Intune changes while someone is signed in does not move their requests
/// to another app's client under them: they keep the app they signed in through until the
/// app has signed them out, as A2's rule asks.
///
/// Kept in the app's UserDefaults, so a launch uses what the last one adopted and can tell
/// that the configuration wanted has changed meanwhile. Kainor's is kept as nothing. None of
/// it is secret: a tenant and two client IDs travel in every authorization request. The
/// notification extension and the watch do not sign in, so they do not read it (A2, item 5).
public final class RegistrationsInUse: @unchecked Sendable {
    private let lock = NSLock()
    private let defaults: UserDefaults?
    /// Read from `defaults` once, then kept in step with every `adopt`.
    private var known: RegistrationSource?
    static let key = "organizationRegistration.inUse"

    /// `defaults` nil keeps it in memory only, starting with Kainor's.
    public init(defaults: UserDefaults?) {
        self.defaults = defaults
    }

    public static let standard = RegistrationsInUse(defaults: .standard)

    /// `appProtectionClientId` is optional, so a record kept before A6b still reads.
    private struct Kept: Codable {
        var tenant: String
        var readClientId: String
        var writeClientId: String?
        var appProtectionClientId: String?
        var origin: String
    }

    /// What every request goes through now.
    public var source: RegistrationSource {
        lock.withLock {
            if let known { return known }
            let read = Self.read(defaults)
            known = read
            return read
        }
    }

    /// Makes `source` the one every request uses from now on. Only once nobody is signed in
    /// and every cache is empty, which is the caller's to make sure.
    public func adopt(_ source: RegistrationSource) {
        lock.withLock {
            known = source
            guard let defaults else { return }
            guard let organization = source.organization else {
                defaults.removeObject(forKey: Self.key)
                return
            }
            let kept = Kept(tenant: organization.tenant, readClientId: organization.readClientId,
                            writeClientId: organization.writeClientId,
                            appProtectionClientId: organization.appProtectionClientId,
                            origin: organization.origin.rawValue)
            if let data = try? JSONEncoder().encode(kept) { defaults.set(data, forKey: Self.key) }
        }
    }

    /// Forgets what was read, so the next `source` reads `defaults` again. For the erase
    /// after an Intune wipe or a disabled account, which removes the kept record with every
    /// other setting once every sign-in and cache is gone: without it, this process would
    /// go on with the configuration the next launch no longer finds (A3 R1-2).
    public func readAgain() {
        lock.withLock { known = nil }
    }

    /// Kainor's when nothing is kept, or what is kept no longer passes validation. A launch
    /// that then finds another configuration wanted empties every cache before using it, so
    /// reading Kainor's here never leaves an account where no sign-out reaches it.
    private static func read(_ defaults: UserDefaults?) -> RegistrationSource {
        guard let data = defaults?.data(forKey: key),
              let kept = try? JSONDecoder().decode(Kept.self, from: data),
              let origin = OrganizationRegistration.Origin(rawValue: kept.origin),
              let organization = try? OrganizationRegistration(tenant: kept.tenant, readClientId: kept.readClientId,
                                                               writeClientId: kept.writeClientId,
                                                               appProtectionClientId: kept.appProtectionClientId,
                                                               origin: origin)
        else { return .kainor }
        return RegistrationSource(organization: organization)
    }
}

/// The token requests the process has handed to the sign-in library and not yet heard back
/// from, silent or interactive, in any sign-in manager (A3, from A2 R1-5 and R3-2).
///
/// The library saves what Microsoft answers into the cache of the client that asked before
/// it calls back, and gives no way to stop a request once it is sent. A request still with
/// Microsoft when the configuration changes would save the old app's tokens after the change
/// emptied every cache, where no sign-out under the new configuration reaches them. So a
/// change waits until none is in flight before it empties the caches, and is refused if one
/// began meanwhile. A request is counted from just before it is handed to the library until
/// the library calls back, whether or not anyone still waits for the answer.
public final class TokenRequestsInFlight: @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0

    public init() {}

    /// One for the process: every sign-in manager counts its requests here.
    public static let process = TokenRequestsInFlight()

    public var isEmpty: Bool { lock.withLock { count == 0 } }

    /// A request is about to be handed to the library.
    public func begin() { lock.withLock { count += 1 } }

    /// The library called back for a request `begin` counted.
    public func end() { lock.withLock { count = max(0, count - 1) } }

    /// Waits until no request is in flight, for at most `limit`. True when none is; false
    /// when one still was at the limit, or the waiting task was cancelled. The library's own
    /// request timeout is minutes long, and a change is not left waiting that long.
    public func waitUntilNone(within limit: Duration = .seconds(20)) async -> Bool {
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: limit)
        while !isEmpty {
            guard clock.now < deadline, !Task.isCancelled else { return false }
            try? await Task.sleep(for: .milliseconds(20))
        }
        return true
    }
}
