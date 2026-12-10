import Foundation

// An organization's own app registrations, for an organization that will not approve one
// a vendor owns (CUSTOM-APP-PLAN.md, approved by Connor on 2026-12-07).
//
// Two apps: a read app, required, which holds reads only, and a write app, optional, which
// holds the writes the organization turns on, as Kainor's `.actions` holds them all. Both
// live in the organization's own tenant, so a sign-in through them goes to that tenant's
// authority and never to `organizations` or `common`.
//
// A third, optional (decided by Connor 2026-12-09, A6b): an app protection app, which holds
// Microsoft Mobile Application Management's one permission and nothing else, for Intune app
// protection's enrolment. Without one, enrolment goes through Kainor's TenantKeep App
// Protection, as before. The read app is never used for it: enrolment needs a permission that
// writes, which the read app may not hold.
//
// This file is the value and its validation, and where one entered in the app is kept.
// Which client ID each registration then uses is `RegistrationSource`. None of it is
// secret: a client ID and a tenant ID are in every authorization request by design.

public struct OrganizationRegistration: Sendable, Equatable, Hashable {

    /// Where the configuration came from. Managed configuration wins over one entered in
    /// the app and locks the setting (the plan's section 2, `ManagedSignIn`).
    public enum Origin: String, Sendable, Equatable, Hashable {
        /// Intune app configuration, or the Mac's managed preferences.
        case managedConfiguration
        /// Typed or scanned on the sign-in screen.
        case enteredInApp
    }

    /// What is wrong with a field, one case per failure, in the order the fields are checked.
    public enum Problem: Error, Sendable, Equatable {
        /// No tenant given.
        case tenantMissing
        /// The tenant is neither a tenant ID (a GUID) nor a domain name. `common`,
        /// `organizations` and `consumers` land here: none of them is one organization.
        case tenantNotRecognized
        /// No read app given. The read app is required; the write app is not.
        case readClientIdMissing
        /// The read app's client ID is not a GUID.
        case readClientIdNotGUID
        /// The write app's client ID is not a GUID.
        case writeClientIdNotGUID
        /// The write app is the read app. The read sign-in must not be able to write, so
        /// the two are always different registrations.
        case writeClientIdSameAsRead
        /// The app protection app's client ID is not a GUID.
        case appProtectionClientIdNotGUID
        /// The app protection app is the read app or the write app. It holds one permission
        /// that the read app may not hold and the write app does not need, so it is always a
        /// registration of its own.
        case appProtectionClientIdSameAsAnother
    }

    /// The organization's tenant ID (lowercase GUID) or a domain name (lowercase).
    public let tenant: String
    /// The read app's client ID, lowercase.
    public let readClientId: String
    /// The write app's client ID, lowercase. Nil when the organization has no write app,
    /// and then no write switch can sign in.
    public let writeClientId: String?
    /// The app protection app's client ID, lowercase. Nil when the organization has none, and
    /// then Intune app protection enrols through Kainor's TenantKeep App Protection.
    public let appProtectionClientId: String?
    public let origin: Origin

    /// Validates and normalizes each field: trimmed and lowercased. A write or app protection
    /// client ID that is empty or only spaces counts as none given, since both are optional.
    public init(tenant: String, readClientId: String, writeClientId: String?,
                appProtectionClientId: String? = nil, origin: Origin) throws {
        let tenant = Self.normalized(tenant)
        guard !tenant.isEmpty else { throw Problem.tenantMissing }
        guard TenantPin.isCanonicalGUID(tenant) || Self.isDomain(tenant) else { throw Problem.tenantNotRecognized }

        let read = Self.normalized(readClientId)
        guard !read.isEmpty else { throw Problem.readClientIdMissing }
        guard TenantPin.isCanonicalGUID(read) else { throw Problem.readClientIdNotGUID }

        let write = writeClientId.map(Self.normalized).flatMap { $0.isEmpty ? nil : $0 }
        if let write {
            guard TenantPin.isCanonicalGUID(write) else { throw Problem.writeClientIdNotGUID }
            guard write != read else { throw Problem.writeClientIdSameAsRead }
        }

        let protection = appProtectionClientId.map(Self.normalized).flatMap { $0.isEmpty ? nil : $0 }
        if let protection {
            guard TenantPin.isCanonicalGUID(protection) else { throw Problem.appProtectionClientIdNotGUID }
            guard protection != read, protection != write else { throw Problem.appProtectionClientIdSameAsAnother }
        }

        self.tenant = tenant
        self.readClientId = read
        self.writeClientId = write
        self.appProtectionClientId = protection
        self.origin = origin
    }

    /// True when `tenant` is a tenant ID rather than a domain.
    public var tenantIsId: Bool { TenantPin.isCanonicalGUID(tenant) }

    /// Where a sign-in through either of the organization's apps goes: its own tenant.
    /// A single-tenant registration, which is what the organization creates, cannot sign in
    /// anywhere else.
    public var authority: URL {
        // Safe: `tenant` is a validated GUID or domain name, so this is a well-formed URL.
        URL(string: "https://login.microsoftonline.com/" + tenant)!
    }

    // MARK: - pieces

    private static func normalized(_ value: String) -> String {
        value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    }

    /// A domain name as a tenant can be named by: two labels or more, each 1 to 63 letters,
    /// digits or hyphens with no hyphen at either end, a last label of letters (or an
    /// internationalized `xn--` one), and 253 characters at most. Lowercase, as given by
    /// `normalized`. Whether the domain is verified in the tenant is Microsoft's to say at
    /// sign-in; the token's `tid` is checked against the configuration in A5.
    static func isDomain(_ value: String) -> Bool {
        guard value.count <= 253 else { return false }
        let labels = value.split(separator: ".", omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        let label = "^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$"
        for part in labels {
            guard String(part).range(of: label, options: .regularExpression) != nil else { return false }
        }
        let last = String(labels[labels.count - 1])
        return last.range(of: "^[a-z]{2,63}$", options: .regularExpression) != nil
            || last.range(of: "^xn--[a-z0-9-]+$", options: .regularExpression) != nil
    }
}

/// What the organization's management channel says about which app registrations to sign
/// in through: the `signIn.` keys of Intune app configuration on the phone, or the same keys
/// as managed preferences on the Mac (A3).
///
/// Any of the four keys present locks the setting, whether or not they can be used: the
/// configuration entered in the app is then not used and cannot be changed. Keys that cannot
/// be used give Kainor's registrations (`RegistrationSource.choosing`).
public enum ManagedSignIn: Sendable, Equatable {
    /// None of the `signIn.` keys is set.
    case absent
    /// The organization's own registrations, from the managed keys.
    case configured(OrganizationRegistration)
    /// The keys are set but cannot be used, by kind. Nothing custom applies.
    case refused(Refusal)

    public enum Refusal: Sendable, Equatable {
        /// A value is missing or malformed, by the field it is in.
        case invalid(OrganizationRegistration.Problem)
        /// `signIn.tenantId` is not the tenant in `tenant.pin`. With a pin set the tenant
        /// must be given as that same tenant ID: a domain name cannot be compared with it
        /// on the device, so it is a clash too.
        case clashesWithTenantPin
        /// Two of the organization's policies set different `signIn.` values.
        case settingsDisagree
    }

    /// True when the organization manages the setting, so the app's own is not used.
    public var locks: Bool { self != .absent }

    /// The managed values as they arrived, each nil when its key is not set, checked as a
    /// configuration entered in the app is and then against `tenantPin`, the organization's
    /// own pin (a lowercase tenant ID), when it has one. A value of another type than text
    /// arrives as its description, which never passes as a GUID or a domain.
    /// `appProtectionClientId` is `signIn.appProtectionClientId` (A6b).
    public static func reading(tenantId: String?, readClientId: String?, writeClientId: String?,
                               appProtectionClientId: String? = nil, tenantPin: String?) -> ManagedSignIn {
        guard tenantId != nil || readClientId != nil || writeClientId != nil || appProtectionClientId != nil else {
            return .absent
        }
        let organization: OrganizationRegistration
        do {
            organization = try OrganizationRegistration(tenant: tenantId ?? "", readClientId: readClientId ?? "",
                                                        writeClientId: writeClientId,
                                                        appProtectionClientId: appProtectionClientId,
                                                        origin: .managedConfiguration)
        } catch let problem as OrganizationRegistration.Problem {
            return .refused(.invalid(problem))
        } catch {
            return .refused(.invalid(.tenantNotRecognized))
        }
        if let pin = tenantPin?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), organization.tenant != pin {
            return .refused(.clashesWithTenantPin)
        }
        return .configured(organization)
    }
}

/// Where a configuration entered in the app is kept.
///
/// Behind a protocol so the sign-in screen (A4) and tests do not depend on where.
public protocol OrganizationRegistrationStoring: Sendable {
    /// The configuration entered in the app, or nil when there is none or what is kept no
    /// longer passes validation.
    func load() -> OrganizationRegistration?
    /// Keeps `registration` when it was entered in the app. A managed configuration is
    /// never kept: it is read from the management channel each launch, so taking it away
    /// there takes it away from the device. Returns whether anything was kept.
    @discardableResult func save(_ registration: OrganizationRegistration) -> Bool
    /// Forgets the configuration entered in the app.
    func clear()
}

/// The configuration entered in the app, in UserDefaults.
///
/// UserDefaults and not the Keychain, decided in A1: none of it is secret (a tenant ID and
/// two client IDs, all of which travel in every authorization request), and the Keychain
/// holds exactly six items by decision (CLAUDE.md, "Your controls rule"); a seventh for
/// this would be a decision for Connor, not a convenience.
public struct OrganizationRegistrationStore: OrganizationRegistrationStoring, @unchecked Sendable {
    private let defaults: UserDefaults?
    static let key = "organizationRegistration.entered"

    public init(defaults: UserDefaults?) {
        self.defaults = defaults
    }

    public static let standard = OrganizationRegistrationStore(defaults: .standard)
    /// Keeps nothing.
    public static let none = OrganizationRegistrationStore(defaults: nil)

    /// `appProtectionClientId` is optional, so a record kept before A6b still reads.
    private struct Kept: Codable {
        var tenant: String
        var readClientId: String
        var writeClientId: String?
        var appProtectionClientId: String?
    }

    public func load() -> OrganizationRegistration? {
        guard let data = defaults?.data(forKey: Self.key),
              let kept = try? JSONDecoder().decode(Kept.self, from: data) else { return nil }
        return try? OrganizationRegistration(tenant: kept.tenant, readClientId: kept.readClientId,
                                             writeClientId: kept.writeClientId,
                                             appProtectionClientId: kept.appProtectionClientId, origin: .enteredInApp)
    }

    @discardableResult
    public func save(_ registration: OrganizationRegistration) -> Bool {
        guard let defaults, registration.origin == .enteredInApp else { return false }
        let kept = Kept(tenant: registration.tenant, readClientId: registration.readClientId,
                        writeClientId: registration.writeClientId,
                        appProtectionClientId: registration.appProtectionClientId)
        guard let data = try? JSONEncoder().encode(kept) else { return false }
        defaults.set(data, forKey: Self.key)
        return true
    }

    public func clear() {
        defaults?.removeObject(forKey: Self.key)
    }
}
