import Foundation

// The checks an organization's own app registrations must pass before TenantKeep signs in
// through them (CUSTOM-APP-PLAN.md, sections 1 and 3, loop A5).
//
// Two moments:
//
//   * At entry (`RegistrationChecks.atEntry`), before anything is saved and before any
//     sign-in: Kainor's own client IDs, and a clash with the organization's tenant pin.
//     Pure, no request.
//   * After the first sign-in through the read app (`RegistrationChecks.afterSignIn`), with
//     the token's `tid` and the permissions Microsoft granted the read app (2.1 item 9b,
//     `GrantedReadScopes`): the entry checks again, then a write permission on the read app,
//     the tenant, and who owns each app. Up to three Graph reads, all through the read app's
//     own token and `GraphClient`.
//
// The first refusal found is returned; nil means the configuration may be used. Every
// failure to read is a refusal, never a pass: the checks exist to stop a QR code or a link
// steering someone into a registration owned by somebody else, and a check that passes when
// it cannot see would let exactly that through on a bad connection.
//
// Wiring into the sign-in flow and the confirmation screen is A5b. Nothing here stores or
// sends anything but the reads named below, and no refusal's diagnostics kind carries an ID.
//
// Which permission covers the reads. Both are delegated reads the read registration
// already holds (`AppRegistration.read.scopes`), so no permission or scope is added:
//
//   * `GET /servicePrincipals(appId='...')`: Microsoft names `Application.Read.All` the least
//     privileged delegated permission for reading a service principal, and
//     `Directory.Read.All` covers it too (ApprovalProbe already reads `/servicePrincipals`
//     with it). The check asks with whichever of the two Microsoft granted, Application first.
//   * `GET /organization`: `Directory.Read.All` covers it (Microsoft's least privileged is
//     `User.Read`, which the read registration does not hold). Only read when the tenant was
//     given as a domain.

/// One of the organization's two apps, for words and diagnostics. Never its client ID.
public enum OrganizationApp: String, Sendable, Equatable, CaseIterable {
    case read
    case write

    var name: String { self == .read ? "read app" : "write app" }
}

/// Why a check's Graph read gave no answer. Every one of them refuses the configuration.
public enum RegistrationCheckReadFailure: String, Sendable, Equatable, CaseIterable {
    /// Microsoft granted the read app none of the permissions that can make the read, so
    /// nothing was sent.
    case noPermission
    /// Microsoft refused the read: a 401 or 403, or no token for the permission.
    case forbidden
    /// 404: no such service principal in the signed-in organization.
    case notFound
    /// The read was cut off: cancelled, or the session ended while it was out.
    case cutOff
    /// No answer: the network, a timeout, a 5xx or throttling.
    case unreachable
    /// An answer that could not be read, or a refusal nothing above claims.
    case unexpectedAnswer

    /// What a read's failure is, from the error `GraphClient` threw.
    static func from(_ error: Error) -> RegistrationCheckReadFailure {
        guard let graph = error as? GraphError else { return .unexpectedAnswer }
        switch graph {
        case .notAuthorized, .unauthorized, .consentRequired, .signInRenewal: return .forbidden
        case .notFound: return .notFound
        case .cancelled, .sessionEnded: return .cutOff
        case .transport, .serviceUnavailable, .throttled: return .unreachable
        case .badRequest, .decodeFailure, .differentAccount: return .unexpectedAnswer
        }
    }
}

/// Why an organization's configuration is not used, by kind.
public enum RegistrationRefusal: Sendable, Equatable {
    /// A client ID is one of Kainor's own (`AppRegistration`), not the organization's.
    case kainorsOwnRegistration
    /// The tenant is not the organization's tenant pin (A3's rule, for a configuration
    /// entered in the app as for a managed one).
    case clashesWithTenantPin
    /// Microsoft granted the read app permissions that `AppRegistration` classes as writes,
    /// as Microsoft spelled them, each once, in the order granted.
    case writeOnReadApp([String])
    /// The token's `tid` is not the configured tenant, or the token named no tenant.
    case tenantMismatch
    /// The tenant was given as a domain and whether it belongs to the token's tenant could
    /// not be read.
    case tenantUnconfirmed(RegistrationCheckReadFailure)
    /// The app's service principal is owned by an organization other than the token's.
    case notOwned(OrganizationApp)
    /// Who owns the app could not be read.
    case ownerUnreadable(OrganizationApp, RegistrationCheckReadFailure)

    /// For the diagnostics report: what kind of refusal it was, with no client ID, tenant ID,
    /// domain or permission in it.
    public var diagnosticsKind: String {
        switch self {
        case .kainorsOwnRegistration: return "kainorsOwnRegistration"
        case .clashesWithTenantPin: return "clashesWithTenantPin"
        case .writeOnReadApp: return "writeOnReadApp"
        case .tenantMismatch: return "tenantMismatch"
        case .tenantUnconfirmed(let failure): return "tenantUnconfirmed." + failure.rawValue
        case .notOwned(let app): return "notOwned." + app.rawValue
        case .ownerUnreadable(let app, let failure): return "ownerUnreadable." + app.rawValue + "." + failure.rawValue
        }
    }

    /// The sentence the screen says.
    public var line: String {
        switch self {
        case .kainorsOwnRegistration:
            return "That client ID is TenantKeep's own app registration, not your organization's. Enter the client IDs of the apps your organization created."
        case .clashesWithTenantPin:
            return "This app registration names a different tenant than the one your organization pins TenantKeep to, so it isn't used."
        case .writeOnReadApp(let scopes):
            return "Your organization's read app holds permissions that can make changes: " + ReadPermissionCheck.list(scopes)
                + ". Move them to the write app, then sign in again."
        case .tenantMismatch:
            return "You signed in to a different organization than the one this app registration names, so TenantKeep didn't use it."
        case .tenantUnconfirmed(let failure):
            return Self.tenantUnconfirmedLine(failure)
        case .notOwned(let app):
            return "The " + app.name + " isn't owned by your organization, so TenantKeep won't sign in through it. Use an app registration created in your own tenant."
        case .ownerUnreadable(let app, let failure):
            return Self.ownerUnreadableLine(app, failure)
        }
    }

    private static func ownerUnreadableLine(_ app: OrganizationApp, _ failure: RegistrationCheckReadFailure) -> String {
        let check = "TenantKeep's check of who owns the " + app.name
        switch failure {
        case .noPermission:
            return "TenantKeep couldn't check who owns the " + app.name + ", because the read app doesn't hold Application.Read.All or Directory.Read.All. Grant one of them to the read app, then sign in again."
        case .forbidden:
            return "Microsoft refused " + check + ", so it isn't used. The read app needs Application.Read.All or Directory.Read.All, and your account must be able to read app registrations."
        case .notFound:
            return "Microsoft has no record of the " + app.name + " in your organization, so it isn't used. Check its client ID."
        case .cutOff:
            return check + " was cut off, so it isn't used yet. Sign in again."
        case .unreachable:
            return "TenantKeep couldn't reach Microsoft to check who owns the " + app.name + ", so it isn't used yet. Try again when you're connected."
        case .unexpectedAnswer:
            return "Microsoft's answer to " + check + " couldn't be read, so it isn't used."
        }
    }

    private static func tenantUnconfirmedLine(_ failure: RegistrationCheckReadFailure) -> String {
        let subject = "that the domain in this app registration belongs to the organization you signed in to"
        switch failure {
        case .noPermission:
            return "TenantKeep couldn't check " + subject + ", because the read app doesn't hold Directory.Read.All. Grant it, or enter the tenant ID in place of the domain."
        case .forbidden:
            return "Microsoft refused TenantKeep's check " + subject + ", so it isn't used. Enter the tenant ID in place of the domain."
        case .notFound, .unexpectedAnswer:
            return "Microsoft's answer to TenantKeep's check " + subject + " couldn't be read, so it isn't used."
        case .cutOff:
            return "TenantKeep's check " + subject + " was cut off, so it isn't used yet. Sign in again."
        case .unreachable:
            return "TenantKeep couldn't reach Microsoft to check " + subject + ", so it isn't used yet. Try again when you're connected."
        }
    }

    /// The refusal for a managed configuration A3 refused, when it is one of these kinds.
    /// A missing or malformed value, and policies that disagree, are A3's own and nil here.
    public static func from(_ managed: ManagedSignIn.Refusal) -> RegistrationRefusal? {
        if case .clashesWithTenantPin = managed { return .clashesWithTenantPin }
        return nil
    }
}

/// The checks themselves.
public struct RegistrationChecks: Sendable {

    private let graph: GraphClient

    /// - Parameter graph: a client whose sign-in is the organization's read app, signed in
    ///   as the person whose token's `tid` is checked.
    public init(graph: GraphClient) {
        self.graph = graph
    }

    // MARK: - at entry

    /// Before anything is saved or signed into. `tenantPin` is the organization's tenant pin,
    /// when it has one.
    public static func atEntry(_ organization: OrganizationRegistration, tenantPin: String?) -> RegistrationRefusal? {
        let kainors = Set(AppRegistration.allCases.map { $0.clientId.lowercased() })
        let ids = [organization.readClientId] + (organization.writeClientId.map { [$0] } ?? [])
        if ids.contains(where: { kainors.contains($0.lowercased()) }) { return .kainorsOwnRegistration }
        if let pin = tenantPin?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !pin.isEmpty,
           organization.tenant != pin {
            return .clashesWithTenantPin
        }
        return nil
    }

    // MARK: - after sign-in

    /// After the first sign-in through the read app.
    ///
    /// - Parameters:
    ///   - tokenTenant: the `tid` of the read app's token.
    ///   - granted: the permissions Microsoft granted the read app, as `GrantedReadScopes`
    ///     keeps them: any casing, with or without Graph's address, several to an element.
    ///
    /// The write app, when there is one, is checked here too and not when its switch first
    /// signs in: the read app's token reads its service principal as well as it reads its
    /// own, so no write sign-in is needed, and a configuration whose write app another
    /// organization owns is refused before anyone turns a switch on. It costs one more read
    /// at sign-in, once.
    public func afterSignIn(_ organization: OrganizationRegistration, tenantPin: String?,
                            tokenTenant: String?, granted: [String]) async -> RegistrationRefusal? {
        if let refusal = Self.atEntry(organization, tenantPin: tenantPin) { return refusal }

        let writes = Self.writePermissions(in: granted)
        if !writes.isEmpty { return .writeOnReadApp(writes) }

        guard let tid = tokenTenant?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !tid.isEmpty
        else { return .tenantMismatch }

        if organization.tenantIsId {
            if organization.tenant != tid { return .tenantMismatch }
        } else if let refusal = await domainCheck(organization.tenant, tid: tid, granted: granted) {
            return refusal
        }

        if let refusal = await ownerCheck(organization.readClientId, app: .read, tid: tid, granted: granted) {
            return refusal
        }
        if let write = organization.writeClientId,
           let refusal = await ownerCheck(write, app: .write, tid: tid, granted: granted) {
            return refusal
        }
        return nil
    }

    /// The permissions in `granted` that `AppRegistration` classes as writes: held by a
    /// registration that writes and not by the read registration. As Microsoft spelled them,
    /// each once, in the order granted.
    public static func writePermissions(in granted: [String]) -> [String] {
        var found: [String] = []
        var seen: Set<String> = []
        for scope in split(granted) {
            let key = ReadPermissionCheck.normalize(scope)
            guard writes.contains(key), !seen.contains(key) else { continue }
            seen.insert(key)
            found.append(scope)
        }
        return found
    }

    // MARK: - pieces

    /// Every Graph permission a registration other than `.read` holds, less those `.read`
    /// holds too (a write registration may hold a read, `AppRegistration.userActions`).
    static let writes: Set<String> = {
        let reads = Set(AppRegistration.read.scopes.map(ReadPermissionCheck.normalize))
        let others = AppRegistration.allCases.filter { $0 != .read }.flatMap(\.scopes).map(ReadPermissionCheck.normalize)
        return Set(others).subtracting(reads)
    }()

    static let applicationRead = "Application.Read.All"
    static let directoryRead = "Directory.Read.All"

    private static func split(_ granted: [String]) -> [String] {
        granted.flatMap { $0.split(whereSeparator: \.isWhitespace).map(String.init) }
    }

    private static func holds(_ permission: String, in granted: [String]) -> Bool {
        let wanted = ReadPermissionCheck.normalize(permission)
        return split(granted).contains { ReadPermissionCheck.normalize($0) == wanted }
    }

    private struct Principal: Decodable {
        let appOwnerOrganizationId: String?
    }

    private func ownerCheck(_ clientId: String, app: OrganizationApp, tid: String, granted: [String]) async -> RegistrationRefusal? {
        let scope: String
        if Self.holds(Self.applicationRead, in: granted) {
            scope = Self.applicationRead
        } else if Self.holds(Self.directoryRead, in: granted) {
            scope = Self.directoryRead
        } else {
            return .ownerUnreadable(app, .noPermission)
        }
        // `clientId` is a validated lowercase GUID (`OrganizationRegistration`), so it needs
        // no escaping inside the quotes. The template keeps it out of the diagnostics report.
        let request = GraphRequest(
            path: "/servicePrincipals(appId='" + clientId + "')",
            template: "/servicePrincipals(appId={appId})",
            query: [URLQueryItem(name: "$select", value: "appOwnerOrganizationId")],
            scopes: [scope])
        let principal: Principal
        do {
            principal = try await graph.decode(Principal.self, from: request)
        } catch {
            return .ownerUnreadable(app, RegistrationCheckReadFailure.from(error))
        }
        let owner = principal.appOwnerOrganizationId?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        return owner == tid ? nil : .notOwned(app)
    }

    private struct Organizations: Decodable {
        let value: [Organization]
    }

    private struct Organization: Decodable {
        let id: String?
        let verifiedDomains: [Domain]?
    }

    private struct Domain: Decodable {
        let name: String?
    }

    /// A domain cannot be compared with a `tid` on the device. The sign-in already went to
    /// the domain's authority, so Microsoft resolved it there, but that is Microsoft's
    /// resolution of whatever the QR code or link said, not a check. So the signed-in
    /// organization's verified domains are read and the domain must be one of them.
    private func domainCheck(_ domain: String, tid: String, granted: [String]) async -> RegistrationRefusal? {
        guard Self.holds(Self.directoryRead, in: granted) else { return .tenantUnconfirmed(.noPermission) }
        let request = GraphRequest(
            path: "/organization",
            query: [URLQueryItem(name: "$select", value: "id,verifiedDomains")],
            scopes: [Self.directoryRead])
        let organizations: Organizations
        do {
            organizations = try await graph.decode(Organizations.self, from: request)
        } catch {
            return .tenantUnconfirmed(RegistrationCheckReadFailure.from(error))
        }
        let match = organizations.value.contains { organization in
            organization.id?.lowercased() == tid
                && (organization.verifiedDomains ?? []).contains { $0.name?.lowercased() == domain }
        }
        return match ? nil : .tenantMismatch
    }
}
