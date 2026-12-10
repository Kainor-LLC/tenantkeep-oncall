import Foundation

// Which app registration Microsoft's Intune App SDK enrols through (CUSTOM-APP-PLAN.md, A6).
//
// The SDK (22.2.0) reads its client ID, authority and redirect from Info.plist
// (`IntuneMAMSettings`: `ADALClientId`, `ADALAuthority`, `ADALRedirectUri`), and lets the app
// override each at run time through `IntuneMAMSettings.aadClientIdOverride`,
// `aadAuthorityUriOverride` and `aadRedirectUriOverride`. Its header says an override is kept
// across launches and cleared when the app clears it, when the managed identity is
// unenrolled, or at a reinstall. The SDK never signs in here: it asks the app for its token
// (`getAccessToken`), and the app asks the sign-in manager for one through whatever
// `RegistrationSource.resolve(.appProtection)` names.
//
// So this follows that one decision instead of making a second one. The SDK is told the
// client ID and authority the token comes from, and nothing else: with TenantKeep App
// Protection at Kainor's authority it is told nothing, and Info.plist's values stand,
// exactly as before 2.2. The choice of registration is `RegistrationSource`'s: the
// organization's own app protection app, at its tenant, when its configuration names one
// (`OrganizationRegistration.appProtectionClientId`, decided by Connor 2026-12-09, A6b), and
// TenantKeep App Protection otherwise. Never the organization's read app: the one permission
// enrolment needs, `DeviceManagementManagedApps.ReadWrite` on Microsoft's Mobile Application
// Management service, is not a read, and the read app is held to reads (A5). A change of app
// unenrols first, with no wipe (`startsOver`).
//
// The redirect is never overridden: it is built from the bundle ID
// (`msauth.com.kainor.tenantkeep.oncall://auth`), the same for every registration, and
// Info.plist already holds it.

/// What the SDK is told before an enrolment: the overrides to set, nil to clear one.
public struct AppProtectionEnrolment: Sendable, Equatable {
    /// The client ID the SDK is told, or nil for Info.plist's `ADALClientId` (TenantKeep App
    /// Protection).
    public let clientIdOverride: String?
    /// The authority the SDK is told, or nil for Info.plist's, which is the SDK's default.
    public let authorityOverride: String?

    public init(clientIdOverride: String?, authorityOverride: String?) {
        self.clientIdOverride = Self.value(clientIdOverride)
        self.authorityOverride = Self.value(authorityOverride)
    }

    /// TenantKeep App Protection from Info.plist: no override.
    public static let infoPlist = AppProtectionEnrolment(clientIdOverride: nil, authorityOverride: nil)

    /// What the SDK is told while `source` is in use: the client and authority the app's
    /// token for the SDK comes from, so the two never name different apps.
    public static func `for`(_ source: RegistrationSource) -> AppProtectionEnrolment {
        guard let resolved = source.resolve(.appProtection) else { return .infoPlist }
        return deciding(resolved)
    }

    /// Info.plist's when `resolved` is TenantKeep App Protection at Kainor's authority, the
    /// one Info.plist names; otherwise its client ID and its authority.
    static func deciding(_ resolved: ResolvedRegistration) -> AppProtectionEnrolment {
        if resolved.tenant == nil,
           resolved.clientId.caseInsensitiveCompare(AppRegistration.appProtection.clientId) == .orderedSame {
            return .infoPlist
        }
        return AppProtectionEnrolment(clientIdOverride: resolved.clientId,
                                      authorityOverride: resolved.authority.absoluteString)
    }

    /// Whether the SDK, holding `held` (what its override properties read now), is already
    /// told this. An empty override is the same as none, as the header says, and client IDs
    /// and authorities are compared without regard to case.
    public func isHeld(_ held: AppProtectionEnrolment) -> Bool {
        Self.same(clientIdOverride, held.clientIdOverride) && Self.same(authorityOverride, held.authorityOverride)
    }

    /// Whether an account the SDK already holds must be unenrolled before it is enrolled
    /// again: only when it is held and the SDK is told something other than this. An
    /// enrolment made through one app is not carried to another.
    public func startsOver(accountHeld: Bool, held: AppProtectionEnrolment) -> Bool {
        accountHeld && !isHeld(held)
    }

    private static func value(_ raw: String?) -> String? {
        guard let raw, !raw.trimmingCharacters(in: .whitespaces).isEmpty else { return nil }
        return raw
    }

    private static func same(_ one: String?, _ other: String?) -> Bool {
        switch (value(one), value(other)) {
        case (nil, nil): return true
        case let (one?, other?): return one.caseInsensitiveCompare(other) == .orderedSame
        default: return false
        }
    }
}
