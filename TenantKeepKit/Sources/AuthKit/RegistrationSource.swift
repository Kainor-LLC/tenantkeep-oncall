import Foundation

// Which client ID, and which authority, a sign-in for each `AppRegistration` uses.
//
// With no organization configuration it is Kainor's, exactly as before this file existed:
// `AppRegistration.clientId` at the multi-tenant `common` authority. With an organization's
// own configuration (`OrganizationRegistration`) it is the organization's read app for
// `.read`, its write app for every write registration, and the organization's own tenant as
// the authority.
//
// This is the one place either is decided. `MSALAuthManager` builds each MSAL client from
// `resolve`, client ID and authority both, and asks the source again for every request, so
// a change of configuration reaches every window's manager and the background check. Until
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

    /// The source for this launch, from the managed configuration and the one entered in
    /// the app. Managed wins (the plan's section 2). The seam for A3, which adds the
    /// `signIn.` keys and their clash with `tenant.pin`.
    public static func choosing(managed: OrganizationRegistration?, entered: OrganizationRegistration?) -> RegistrationSource {
        RegistrationSource(organization: managed ?? entered)
    }

    /// The source this device signs in through now: the configuration entered in the app
    /// and kept in `entered`, or Kainor's when there is none. Read again each time it is
    /// asked, so a change made in one window is what every other window, the background
    /// check and the watch's background launch use next. Managed configuration joins it in
    /// A3, through `choosing`.
    ///
    /// The notification extension and the watch do not need it, so it stays in the app's
    /// own UserDefaults (A2, item 5): the extension opens relayed alerts with the relay's
    /// key and never signs in, and the watch holds no token and asks the phone, whose app
    /// makes every Graph call, in front or in a background launch, in its own process.
    public static func onThisDevice(entered: any OrganizationRegistrationStoring) -> RegistrationSource {
        choosing(managed: nil, entered: entered.load())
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
            // Stays Kainor's (the plan's section 1): Microsoft's Intune App SDK is configured
            // with TenantKeep App Protection's client ID in Info.plist. Whether the SDK can be
            // pointed at the organization's read app instead is settled in A6.
            return ResolvedRegistration(clientId: registration.clientId, tenant: nil)
        }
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
