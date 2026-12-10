import Foundation

// The checks an organization's own app registrations must pass before TenantKeep reads
// anything through them (CUSTOM-APP-PLAN.md, sections 1 and 3, loops A5 and A5b).
//
// Two moments:
//
//   * At entry (`RegistrationChecks.atEntry`), before anything is saved and before any
//     sign-in: Kainor's own client IDs, and a clash with the organization's tenant pin.
//     Pure, no request.
//   * After a sign-in through the read app (`RegistrationChecks.afterSignIn`), before any
//     other Graph read: the entry checks again, then what the read app holds against the
//     allow-list, the tenant, and who owns each app. The permissions and the tenant are taken
//     from the read app's own access token, which the check asks for itself: its `scp` and
//     `tid` claims, and nothing a caller hands in (A5 R1-4). Then up to three Graph reads,
//     all through the read app's own token and `GraphClient`.
//
// The first refusal found is returned. Every failure to read is a refusal, never a pass: the
// checks exist to stop a QR code or a link steering someone into a registration owned by
// somebody else, and a check that passes when it cannot see would let exactly that through
// on a bad connection. The one exception is a write app Microsoft has no service principal
// for yet (404): the read sign-in goes on, and the write switches say the write app is not
// set up yet (A5 R1-2). No token is asked through it until a later sign-in has checked it
// (`RegistrationChecksPassed`).
//
// Nothing here stores or sends anything but the reads named below and the record of a pass
// (`RegistrationChecksPassed`), and no refusal's diagnostics kind carries an ID.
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
//   * `GET /servicePrincipals/{id}/oauth2PermissionGrants`: Microsoft names
//     `Directory.Read.All` the least privileged delegated permission (its page "List a
//     service principal's oauth2PermissionGrants", read 2026-12-09; the signed-in person also
//     needs a directory role that can read it, Directory Readers or Global Reader at least).
//     Only read when the configuration names an app protection app (A6b).
//
// The app protection app (A6b), when there is one, is checked as the read and write apps
// are, for who owns it, and against its own allow-list: the delegated permissions granted to
// it in the organization must be Microsoft Mobile Application Management's one
// (`AppRegistration.appProtection.serviceScopes`) and nothing else, nothing on Microsoft
// Graph. Its grants are read, not its token: nobody has signed in through it yet at this
// point, and the check is to stop a sign-in through it, not to follow one.
//
// GraphClient throws a token request's tenant mismatch (the sign-in library's §3.3 guard) as
// `transport(status: -1)`, the same as a dropped connection (A5 R1-5). It can reach these
// reads, so the checks watch their own token requests (`TenantWatch`) and call it what it
// is, a tenant mismatch, instead of saying Microsoft could not be reached.

/// One of the organization's two apps, for words and diagnostics. Never its client ID.
public enum OrganizationApp: String, Sendable, Equatable, CaseIterable {
    case read
    case write
    /// The app protection app (A6b).
    case appProtection

    var name: String {
        switch self {
        case .read: return "read app"
        case .write: return "write app"
        case .appProtection: return "app protection app"
        }
    }
}

/// Why a check's read gave no answer. Every one of them refuses the configuration, except a
/// write app's `notFound`.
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

    /// What the read app's own token request's failure is, from the error the sign-in threw.
    /// A tenant mismatch is not one of these: it refuses as `RegistrationRefusal.tenantMismatch`.
    static func fromToken(_ error: Error) -> RegistrationCheckReadFailure {
        if error is CancellationError { return .cutOff }
        guard let auth = error as? AuthError else { return .unexpectedAnswer }
        switch auth {
        case .noAccount, .sessionEnded, .userCancelled: return .cutOff
        case .interactionRequired, .consentRequired, .differentAccount: return .forbidden
        case .underlying: return .unreachable
        case .tenantMismatch: return .unexpectedAnswer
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
    /// No token for the read app could be had, or its token named no permissions, so what
    /// the read app holds could not be checked.
    case readTokenUnavailable(RegistrationCheckReadFailure)
    /// Microsoft granted the read app permissions outside the allow-list
    /// (`RegistrationChecks.allowedOnReadApp`), as Microsoft spelled them, each once, in the
    /// order granted. Decided by Connor 2026-12-09, in place of A5's list of writes.
    case notAllowedOnReadApp([String])
    /// The token's `tid` is not the configured tenant, the token named no tenant, or one of
    /// the checks' token requests came back for another tenant.
    case tenantMismatch
    /// The tenant was given as a domain and whether it belongs to the token's tenant could
    /// not be read.
    case tenantUnconfirmed(RegistrationCheckReadFailure)
    /// The app's service principal is owned by an organization other than the token's.
    case notOwned(OrganizationApp)
    /// Who owns the app could not be read.
    case ownerUnreadable(OrganizationApp, RegistrationCheckReadFailure)
    /// The organization granted its app protection app permissions other than Microsoft
    /// Mobile Application Management's one (`RegistrationChecks.allowedOnAppProtectionApp`),
    /// as Microsoft spelled them, each once, in the order the grants listed them (A6b).
    case notAllowedOnAppProtectionApp([String])
    /// What the app protection app was granted could not be read (A6b).
    case appProtectionGrantsUnreadable(RegistrationCheckReadFailure)

    /// For the diagnostics report: what kind of refusal it was, with no client ID, tenant ID,
    /// domain or permission in it.
    public var diagnosticsKind: String {
        switch self {
        case .kainorsOwnRegistration: return "kainorsOwnRegistration"
        case .clashesWithTenantPin: return "clashesWithTenantPin"
        case .readTokenUnavailable(let failure): return "readTokenUnavailable." + failure.rawValue
        case .notAllowedOnReadApp: return "notAllowedOnReadApp"
        case .tenantMismatch: return "tenantMismatch"
        case .tenantUnconfirmed(let failure): return "tenantUnconfirmed." + failure.rawValue
        case .notOwned(let app): return "notOwned." + app.rawValue
        case .ownerUnreadable(let app, let failure): return "ownerUnreadable." + app.rawValue + "." + failure.rawValue
        case .notAllowedOnAppProtectionApp: return "notAllowedOnAppProtectionApp"
        case .appProtectionGrantsUnreadable(let failure): return "appProtectionGrantsUnreadable." + failure.rawValue
        }
    }

    /// How a refusal says what TenantKeep did, naming what it did not use, so no sentence
    /// leaves "it" to be guessed (A5 R1-5).
    private static let notUsed = "so TenantKeep didn't use your organization's app registrations"
    private static let notUsedYet = "so TenantKeep didn't use your organization's app registrations this time"

    /// The sentence the screen says.
    public var line: String {
        switch self {
        case .kainorsOwnRegistration:
            return "That client ID is TenantKeep's own app registration, not your organization's. Enter the client IDs of the apps your organization created."
        case .clashesWithTenantPin:
            return "This app registration names a different tenant than the one your organization pins TenantKeep to, " + Self.notUsed + "."
        case .readTokenUnavailable(let failure):
            return Self.readTokenLine(failure)
        case .notAllowedOnReadApp(let scopes):
            return "Your organization's read app holds permissions TenantKeep doesn't ask it for: " + ReadPermissionCheck.list(scopes)
                + ". Remove them, or move them to the write app, then sign in again."
        case .tenantMismatch:
            return "You signed in to a different organization than the one this app registration names, " + Self.notUsed + "."
        case .tenantUnconfirmed(let failure):
            return Self.tenantUnconfirmedLine(failure)
        case .notOwned(let app):
            return "The " + app.name + " isn't owned by your organization, so TenantKeep won't sign in through it. Use an app registration created in your own tenant."
        case .ownerUnreadable(let app, let failure):
            return Self.ownerUnreadableLine(app, failure)
        case .notAllowedOnAppProtectionApp(let scopes):
            return "Your organization's app protection app holds permissions TenantKeep doesn't ask it for: " + ReadPermissionCheck.list(scopes)
                + ". It may hold only DeviceManagementManagedApps.ReadWrite on Microsoft Mobile Application Management. Remove the others, then sign in again."
        case .appProtectionGrantsUnreadable(let failure):
            return Self.grantsUnreadableLine(failure)
        }
    }

    private static func grantsUnreadableLine(_ failure: RegistrationCheckReadFailure) -> String {
        let check = "TenantKeep's check of what your organization's app protection app holds"
        switch failure {
        case .noPermission:
            return "TenantKeep couldn't check what the app protection app holds, because the read app doesn't hold Directory.Read.All. Grant it to the read app, then sign in again."
        case .forbidden:
            return "Microsoft refused " + check + ", " + notUsed + ". The read app needs Directory.Read.All, and your account must be able to read app registrations."
        case .cutOff:
            return check + " was cut off, " + notUsedYet + ". Sign in again."
        case .unreachable:
            return "TenantKeep couldn't reach Microsoft to check what the app protection app holds, " + notUsedYet + ". Try again when you're connected."
        case .notFound, .unexpectedAnswer:
            return "Microsoft's answer to " + check + " couldn't be read, " + notUsed + "."
        }
    }

    private static func readTokenLine(_ failure: RegistrationCheckReadFailure) -> String {
        switch failure {
        case .noPermission, .forbidden:
            return "Microsoft didn't give TenantKeep a token for your organization's read app, " + notUsed + ". Sign in again."
        case .cutOff:
            return "TenantKeep's check of what your organization's read app holds was cut off, " + notUsedYet + ". Sign in again."
        case .unreachable:
            return "TenantKeep couldn't reach Microsoft to check your organization's read app, " + notUsedYet + ". Try again when you're connected."
        case .notFound, .unexpectedAnswer:
            return "Microsoft's token for your organization's read app couldn't be read, " + notUsed + "."
        }
    }

    private static func ownerUnreadableLine(_ app: OrganizationApp, _ failure: RegistrationCheckReadFailure) -> String {
        let check = "TenantKeep's check of who owns the " + app.name
        switch failure {
        case .noPermission:
            return "TenantKeep couldn't check who owns the " + app.name + ", because the read app doesn't hold Application.Read.All or Directory.Read.All. Grant one of them to the read app, then sign in again."
        case .forbidden:
            return "Microsoft refused " + check + ", " + notUsed + ". The read app needs Application.Read.All or Directory.Read.All, and your account must be able to read app registrations."
        case .notFound:
            return "Microsoft has no record of the " + app.name + " in your organization, " + notUsed + ". Check its client ID."
        case .cutOff:
            return check + " was cut off, " + notUsedYet + ". Sign in again."
        case .unreachable:
            return "TenantKeep couldn't reach Microsoft to check who owns the " + app.name + ", " + notUsedYet + ". Try again when you're connected."
        case .unexpectedAnswer:
            return "Microsoft's answer to " + check + " couldn't be read, " + notUsed + "."
        }
    }

    private static func tenantUnconfirmedLine(_ failure: RegistrationCheckReadFailure) -> String {
        let subject = "that the domain in this app registration belongs to the organization you signed in to"
        switch failure {
        case .noPermission:
            return "TenantKeep couldn't check " + subject + ", because the read app doesn't hold Directory.Read.All. Grant it, or enter the tenant ID in place of the domain."
        case .forbidden:
            return "Microsoft refused TenantKeep's check " + subject + ", " + notUsed + ". Enter the tenant ID in place of the domain."
        case .notFound, .unexpectedAnswer:
            return "Microsoft's answer to TenantKeep's check " + subject + " couldn't be read, " + notUsed + "."
        case .cutOff:
            return "TenantKeep's check " + subject + " was cut off, " + notUsedYet + ". Sign in again."
        case .unreachable:
            return "TenantKeep couldn't reach Microsoft to check " + subject + ", " + notUsedYet + ". Try again when you're connected."
        }
    }

    /// The refusal for a managed configuration A3 refused, when it is one of these kinds.
    /// A missing or malformed value, and policies that disagree, are A3's own and nil here.
    public static func from(_ managed: ManagedSignIn.Refusal) -> RegistrationRefusal? {
        if case .clashesWithTenantPin = managed { return .clashesWithTenantPin }
        return nil
    }
}

/// What the checks after a sign-in found.
public enum RegistrationCheckResult: Sendable, Equatable {
    /// Every check passed. `writeAppNotSetUp`: the configuration names a write app and
    /// Microsoft has no service principal for it in the organization yet (404), so no token
    /// is asked through it until a later sign-in finds it set up and owned by the organization.
    case passed(writeAppNotSetUp: Bool)
    case refused(RegistrationRefusal)

    public var refusal: RegistrationRefusal? {
        if case .refused(let refusal) = self { return refusal }
        return nil
    }

    /// What the write switches say while the write app is not set up yet (A5 R1-2).
    public static let writeAppNotSetUpLine = "Your organization's write app isn't set up in its tenant yet, so changes stay off. Once an Entra administrator has added it, sign out and sign in again."
}

/// The checks themselves.
public struct RegistrationChecks: Sendable {

    private let auth: TenantWatch
    private let graph: GraphClient

    /// - Parameters:
    ///   - auth: the sign-in, for the person just signed in through the organization's read
    ///     app, in their own organization (the app passes `SessionPinnedAuth` over its sign-in
    ///     manager). The checks ask it for the read app's token, and every read's token goes
    ///     through it too.
    ///   - graph: makes the client the reads go through, on the auth it is handed, which is
    ///     `auth` watched for a tenant mismatch. A client made on any other auth would not be
    ///     watched.
    public init(auth: any AuthManaging, graph: (any AuthManaging) -> GraphClient) {
        let watch = TenantWatch(auth)
        self.auth = watch
        self.graph = graph(watch)
    }

    // MARK: - at entry

    /// Before anything is saved or signed into. `tenantPin` is the organization's tenant pin,
    /// when it has one.
    public static func atEntry(_ organization: OrganizationRegistration, tenantPin: String?) -> RegistrationRefusal? {
        let kainors = Set(AppRegistration.allCases.map { $0.clientId.lowercased() })
        let ids = [organization.readClientId] + [organization.writeClientId, organization.appProtectionClientId].compactMap { $0 }
        if ids.contains(where: { kainors.contains($0.lowercased()) }) { return .kainorsOwnRegistration }
        if let pin = tenantPin?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(), !pin.isEmpty,
           organization.tenant != pin {
            return .clashesWithTenantPin
        }
        return nil
    }

    // MARK: - after sign-in

    /// After a sign-in through the read app, before anything else is read.
    ///
    /// What the read app holds and which tenant the token is for come from the read app's
    /// own access token, asked for here, silently, for the sign-in permissions
    /// (`SignInScopes.all`, which only the read registration holds): its `scp` and `tid`
    /// claims. There is no other way in: no list or tenant is taken from a caller, so a list
    /// read some other way (an answer's `scopes`, `GrantedReadScopes`' fallback) cannot
    /// reach the allow-list (A5 R1-4).
    ///
    /// The write app, when there is one, is checked here too and not when its switch first
    /// signs in: the read app's token reads its service principal as well as it reads its
    /// own, so no write sign-in is needed, and a configuration whose write app another
    /// organization owns is refused before anyone turns a switch on. A write app with no
    /// service principal yet passes as not set up.
    public func afterSignIn(_ organization: OrganizationRegistration, tenantPin: String?) async -> RegistrationCheckResult {
        if let refusal = Self.atEntry(organization, tenantPin: tenantPin) { return .refused(refusal) }
        auth.reset()

        let claims: ReadTokenClaims
        do {
            let token = try await auth.token(scopes: SignInScopes.all, allowInteractive: false)
            guard let read = ReadTokenClaims(accessToken: token) else { return .refused(.readTokenUnavailable(.unexpectedAnswer)) }
            claims = read
        } catch AuthError.tenantMismatch {
            return .refused(.tenantMismatch)
        } catch {
            return .refused(.readTokenUnavailable(RegistrationCheckReadFailure.fromToken(error)))
        }
        let granted = claims.scopes

        let outside = Self.notAllowed(in: granted)
        if !outside.isEmpty { return .refused(.notAllowedOnReadApp(outside)) }

        guard let tid = claims.tenant else { return .refused(.tenantMismatch) }

        if organization.tenantIsId {
            if organization.tenant != tid { return .refused(.tenantMismatch) }
        } else if let refusal = await domainCheck(organization.tenant, tid: tid, granted: granted) {
            return .refused(refusal)
        }

        if let refusal = await ownerCheck(organization.readClientId, app: .read, tid: tid, granted: granted) {
            return .refused(refusal)
        }
        var writeAppNotSetUp = false
        if let write = organization.writeClientId {
            switch await ownerCheck(write, app: .write, tid: tid, granted: granted) {
            case nil:
                break
            case .ownerUnreadable(.write, .notFound)?:
                // No service principal for the write app in the organization yet (A5 R1-2).
                writeAppNotSetUp = true
            case let refusal?:
                return .refused(refusal)
            }
        }
        if let protection = organization.appProtectionClientId,
           let refusal = await appProtectionCheck(protection, tid: tid, granted: granted) {
            // Unlike the write app, an app protection app Microsoft has no record of is refused
            // with the rest: nothing would hold its enrolment back until a later sign-in.
            return .refused(refusal)
        }
        return .passed(writeAppNotSetUp: writeAppNotSetUp)
    }

    /// What the organization's app protection app may be granted: Microsoft Mobile
    /// Application Management's one permission, the one TenantKeep App Protection holds
    /// (`AppRegistration.appProtection.serviceScopes`), and nothing else (decided by Connor
    /// 2026-12-09, A6b). Normalized as `ReadPermissionCheck` compares them.
    public static let allowedOnAppProtectionApp: Set<String> = Set(
        AppRegistration.appProtection.serviceScopes.compactMap { $0.split(separator: "/").last.map(String.init) }
            .map(ReadPermissionCheck.normalize))

    /// The permissions in `grants` outside `allowedOnAppProtectionApp`, as Microsoft spelled
    /// them, each once, in order. A grant on any service but Microsoft Mobile Application
    /// Management (`mamResource`, its service principal's object ID in the organization, nil
    /// when it has none) is outside whatever it names.
    static func notAllowedOnAppProtectionApp(_ grants: [(resource: String?, scope: String?)], mamResource: String?) -> [String] {
        var found: [String] = []
        var seen: Set<String> = []
        for grant in grants {
            let onMAM = mamResource != nil && grant.resource?.lowercased() == mamResource?.lowercased()
            for scope in split([grant.scope ?? ""]) {
                let key = ReadPermissionCheck.normalize(scope)
                if onMAM, allowedOnAppProtectionApp.contains(key) { continue }
                // The same name on another service is another permission.
                guard seen.insert((onMAM ? "mam " : "other ") + key).inserted else { continue }
                found.append(scope)
            }
        }
        return found
    }

    /// What the organization's read app may hold (decided by Connor 2026-12-09): the read
    /// registration's permissions, which include the directory reads these checks use
    /// (`Application.Read.All`, `Directory.Read.All`, R1-3), the OpenID scopes a sign-in
    /// asks for or Microsoft adds, and `User.Read`, which the Entra portal gives every new
    /// registration (Connor 2026-12-09, A5c item 1; TenantKeep never asks for it).
    /// Normalized as `ReadPermissionCheck` compares them.
    /// `tools/setup/New-TenantKeepCustomApp.ps1` gives a read app exactly this, held to it by
    /// `tools/setup/tests/fixtures/read-app-allow-list.json`.
    public static let allowedOnReadApp: Set<String> = {
        let openId = ["openid", "profile", "offline_access", "email"]
        let lists = AppRegistration.read.scopes + [applicationRead, directoryRead, userRead] + openId
        return Set(lists.map(ReadPermissionCheck.normalize))
    }()

    /// The permissions in `granted` outside `allowedOnReadApp`: as Microsoft spelled them,
    /// each once, in the order granted. A permission the read app lacks is not named here;
    /// the sign-in's permission check (2.1 item 9b) names those.
    public static func notAllowed(in granted: [String]) -> [String] {
        var found: [String] = []
        var seen: Set<String> = []
        for scope in split(granted) {
            let key = ReadPermissionCheck.normalize(scope)
            guard !allowedOnReadApp.contains(key), !seen.contains(key) else { continue }
            seen.insert(key)
            found.append(scope)
        }
        return found
    }

    // MARK: - pieces

    static let applicationRead = "Application.Read.All"
    static let directoryRead = "Directory.Read.All"
    static let userRead = "User.Read"

    private static func split(_ granted: [String]) -> [String] {
        granted.flatMap { $0.split(whereSeparator: \.isWhitespace).map(String.init) }
    }

    private static func holds(_ permission: String, in granted: [String]) -> Bool {
        let wanted = ReadPermissionCheck.normalize(permission)
        return split(granted).contains { ReadPermissionCheck.normalize($0) == wanted }
    }

    private struct Principal: Decodable {
        let id: String?
        let appOwnerOrganizationId: String?
    }

    private func ownerCheck(_ clientId: String, app: OrganizationApp, tid: String, granted: [String]) async -> RegistrationRefusal? {
        if case .refused(let refusal) = await ownerRead(clientId, app: app, tid: tid, granted: granted, withObjectId: false) {
            return refusal
        }
        return nil
    }

    private enum OwnerRead {
        case refused(RegistrationRefusal)
        /// Owned by the organization. `objectId` is the service principal's object ID when it
        /// was asked for, nil otherwise.
        case owned(objectId: String?)
    }

    /// Who owns `clientId`'s service principal in the organization, and, when `withObjectId`,
    /// its object ID as well, for a read under it (the app protection app's grants, A6b).
    private func ownerRead(_ clientId: String, app: OrganizationApp, tid: String, granted: [String], withObjectId: Bool) async -> OwnerRead {
        let scope: String
        if Self.holds(Self.applicationRead, in: granted) {
            scope = Self.applicationRead
        } else if Self.holds(Self.directoryRead, in: granted) {
            scope = Self.directoryRead
        } else {
            return .refused(.ownerUnreadable(app, .noPermission))
        }
        // `clientId` is a validated lowercase GUID (`OrganizationRegistration`), so it needs
        // no escaping inside the quotes. The template keeps it out of the diagnostics report.
        let request = GraphRequest(
            path: "/servicePrincipals(appId='" + clientId + "')",
            template: "/servicePrincipals(appId={appId})",
            query: [URLQueryItem(name: "$select", value: withObjectId ? "id,appOwnerOrganizationId" : "appOwnerOrganizationId")],
            scopes: [scope])
        let principal: Principal
        do {
            principal = try await graph.decode(Principal.self, from: request)
        } catch {
            if auth.sawTenantMismatch { return .refused(.tenantMismatch) }
            return .refused(.ownerUnreadable(app, RegistrationCheckReadFailure.from(error)))
        }
        let owner = principal.appOwnerOrganizationId?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        guard owner == tid else { return .refused(.notOwned(app)) }
        return .owned(objectId: principal.id)
    }

    private struct Grant: Decodable, Sendable {
        let resourceId: String?
        let scope: String?
    }

    private struct PrincipalId: Decodable {
        let id: String?
    }

    /// The app protection app (A6b): owned by the organization, then what the organization
    /// granted it, against `allowedOnAppProtectionApp`. Every read through the read app, with
    /// the permissions it already holds.
    private func appProtectionCheck(_ clientId: String, tid: String, granted: [String]) async -> RegistrationRefusal? {
        let objectId: String?
        switch await ownerRead(clientId, app: .appProtection, tid: tid, granted: granted, withObjectId: true) {
        case .refused(let refusal): return refusal
        case .owned(let id): objectId = id
        }
        guard Self.holds(Self.directoryRead, in: granted) else { return .appProtectionGrantsUnreadable(.noPermission) }
        // The grants are read under the service principal's object ID, as `ApprovalProbe`
        // reads them. Only a GUID goes into the address; anything else is an answer that
        // could not be read.
        guard let principal = objectId?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased(),
              let parsed = UUID(uuidString: principal), parsed.uuidString.lowercased() == principal else {
            return .appProtectionGrantsUnreadable(.unexpectedAnswer)
        }
        let grantsRequest = GraphRequest(
            path: "/servicePrincipals/" + principal + "/oauth2PermissionGrants",
            template: "/servicePrincipals/{id}/oauth2PermissionGrants",
            query: [URLQueryItem(name: "$select", value: "resourceId,scope")],
            scopes: [Self.directoryRead])
        let grants: GraphCollection<Grant>
        do {
            grants = try await graph.collection(Grant.self, from: grantsRequest)
        } catch {
            if auth.sawTenantMismatch { return .tenantMismatch }
            return .appProtectionGrantsUnreadable(RegistrationCheckReadFailure.from(error))
        }
        // Grants past the last page read are grants not seen: a refusal, never a pass.
        guard !grants.truncated else { return .appProtectionGrantsUnreadable(.unexpectedAnswer) }
        guard grants.items.contains(where: { !Self.split([$0.scope ?? ""]).isEmpty }) else { return nil }

        // Which of the grants are on Microsoft Mobile Application Management: a grant names
        // its service by the service principal's object ID in the organization.
        let mamRequest = GraphRequest(
            path: "/servicePrincipals(appId='" + AppRegistration.appManagementAppId + "')",
            template: "/servicePrincipals(appId={appId})",
            query: [URLQueryItem(name: "$select", value: "id")],
            scopes: [Self.directoryRead])
        let mamResource: String?
        do {
            mamResource = try await graph.decode(PrincipalId.self, from: mamRequest).id
        } catch GraphError.notFound {
            // No such service in the organization: every grant is on something else.
            mamResource = nil
        } catch {
            if auth.sawTenantMismatch { return .tenantMismatch }
            return .appProtectionGrantsUnreadable(RegistrationCheckReadFailure.from(error))
        }
        let outside = Self.notAllowedOnAppProtectionApp(grants.items.map { ($0.resourceId, $0.scope) }, mamResource: mamResource)
        return outside.isEmpty ? nil : .notAllowedOnAppProtectionApp(outside)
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
            if auth.sawTenantMismatch { return .tenantMismatch }
            return .tenantUnconfirmed(RegistrationCheckReadFailure.from(error))
        }
        let match = organizations.value.contains { organization in
            organization.id?.lowercased() == tid
                && (organization.verifiedDomains ?? []).contains { $0.name?.lowercased() == domain }
        }
        return match ? nil : .tenantMismatch
    }
}

/// The two claims the checks read from the read app's access token: `scp`, the delegated
/// permissions Microsoft granted it, and `tid`, the tenant it was issued in. Decoded, not
/// validated (the sign-in library validated the answer it came in), and not kept: only these
/// two are read, and the token goes no further. Nil when the token is not a JWT, its claims
/// cannot be read, or it has no `scp`.
struct ReadTokenClaims: Equatable {
    let scopes: [String]
    /// Lowercased and trimmed; nil when the token names none.
    let tenant: String?

    init?(accessToken token: String) {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count >= 2 else { return nil }
        var payload = parts[1].replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let remainder = payload.count % 4
        if remainder > 0 { payload += String(repeating: "=", count: 4 - remainder) }
        guard let data = Data(base64Encoded: payload),
              let claims = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let scp = claims["scp"] as? String
        else { return nil }
        let list = scp.split(whereSeparator: \.isWhitespace).map(String.init)
        guard !list.isEmpty else { return nil }
        scopes = list
        let tid = (claims["tid"] as? String)?.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        tenant = tid?.isEmpty == false ? tid : nil
    }
}

/// The checks' sign-in, which notes whether any token request came back for another tenant:
/// `GraphClient` throws that as a lost connection, and the checks say it is a tenant
/// mismatch instead (A5 R1-5).
final class TenantWatch: AuthManaging, @unchecked Sendable {
    private let base: any AuthManaging
    private let lock = NSLock()
    private var mismatch = false

    init(_ base: any AuthManaging) { self.base = base }

    var sawTenantMismatch: Bool { lock.withLock { mismatch } }
    /// A run of the checks begins: nothing seen yet.
    func reset() { lock.withLock { mismatch = false } }

    private func watching(_ body: () async throws -> String) async throws -> String {
        do {
            return try await body()
        } catch AuthError.tenantMismatch {
            lock.withLock { mismatch = true }
            throw AuthError.tenantMismatch
        }
    }

    var currentAccount: AdminAccount? { get async { await base.currentAccount } }
    var operatingTenantId: String? { get async { await base.operatingTenantId } }
    func objectId(inTenant tenantId: String) async -> String? { await base.objectId(inTenant: tenantId) }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        try await watching { try await base.token(scopes: scopes, allowInteractive: allowInteractive) }
    }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        try await watching { try await base.token(scopes: scopes, claims: claims, allowInteractive: allowInteractive) }
    }
    func silentToken(scopes: [String], tenantId: String) async throws -> String {
        try await watching { try await base.silentToken(scopes: scopes, tenantId: tenantId) }
    }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws { try await base.signOut(account: account) }
}

/// Which organization configuration passed the checks at the last sign-in, and whether its
/// write app was found set up. Read by every sign-in manager before it restores a session or
/// asks for a token through the write app, so nothing reads or writes through a
/// configuration the checks have not passed: the app's restore, the background check's and
/// the watch's background launch's (A5b, item 3).
///
/// Recorded once a sign-in's checks pass. On the phone it is cleared when Microsoft's
/// sign-in completes under a configuration other than the one recorded, and when a check
/// fails, so a session left by a sign-in under a new configuration whose checks never
/// finished (the app stopped meanwhile), or whose checks were refused, is not restored; a
/// sign-in cancelled in another iPad window takes nothing from one already signed in (A5c
/// item 4). The cost of that: under the configuration that already passed, a sign-in whose
/// checks never finished leaves the earlier pass standing, so the next launch restores it,
/// and the background check, the watch and write-app tokens go on under the earlier pass
/// until a check passes or fails (A5c R1-2, the window A5b R2-1 named). Kept in the app's UserDefaults, as `RegistrationsInUse` keeps the configuration
/// itself: a tenant, two client IDs and a yes or no, none of it secret. An organization's
/// erase removes it with every other setting.
public final class RegistrationChecksPassed: @unchecked Sendable {
    private let lock = NSLock()
    private let defaults: UserDefaults?
    /// Only when `defaults` is nil.
    private var memory: Kept?
    static let key = "organizationRegistration.checked"

    /// `appProtectionClientId` is optional, so a pass kept before A6b still reads, for a
    /// configuration with no app protection app.
    private struct Kept: Codable, Equatable {
        var tenant: String
        var readClientId: String
        var writeClientId: String?
        var appProtectionClientId: String?
        var writeAppSetUp: Bool
    }

    /// `defaults` nil keeps it in memory only.
    public init(defaults: UserDefaults?) {
        self.defaults = defaults
    }

    public static let standard = RegistrationChecksPassed(defaults: .standard)

    /// `organization` passed the checks; `writeAppSetUp` false when its write app has no
    /// service principal yet, or it has no write app.
    public func record(_ organization: OrganizationRegistration, writeAppSetUp: Bool) {
        let kept = Kept(tenant: organization.tenant, readClientId: organization.readClientId,
                        writeClientId: organization.writeClientId,
                        appProtectionClientId: organization.appProtectionClientId, writeAppSetUp: writeAppSetUp)
        lock.withLock {
            guard let defaults else { memory = kept; return }
            if let data = try? JSONEncoder().encode(kept) { defaults.set(data, forKey: Self.key) }
        }
    }

    /// Nothing has passed: a sign-in under another configuration completed, or a check failed.
    public func clear() {
        lock.withLock {
            memory = nil
            defaults?.removeObject(forKey: Self.key)
        }
    }

    private func kept(for organization: OrganizationRegistration) -> Kept? {
        lock.withLock {
            let kept: Kept?
            if let defaults {
                kept = defaults.data(forKey: Self.key).flatMap { try? JSONDecoder().decode(Kept.self, from: $0) }
            } else {
                kept = memory
            }
            guard let kept, kept.tenant == organization.tenant, kept.readClientId == organization.readClientId,
                  kept.writeClientId == organization.writeClientId,
                  kept.appProtectionClientId == organization.appProtectionClientId else { return nil }
            return kept
        }
    }

    /// Whether `organization`, exactly as it is, passed the checks at the last sign-in.
    public func passed(_ organization: OrganizationRegistration) -> Bool {
        kept(for: organization) != nil
    }

    /// Whether `organization` passed with its write app found set up and owned by it.
    public func writeAppChecked(_ organization: OrganizationRegistration) -> Bool {
        guard organization.writeClientId != nil else { return false }
        return kept(for: organization)?.writeAppSetUp == true
    }

    /// Whether a session may be restored under `source`: always with Kainor's registrations,
    /// and under an organization's own only once that configuration passed the checks.
    public func allowsRestore(under source: RegistrationSource) -> Bool {
        guard let organization = source.organization else { return true }
        return passed(organization)
    }

    /// Whether a token may be asked through `registration` under `source`: always, except
    /// through an organization's write app before the checks found it set up and owned by
    /// the organization. The read app's own token is not held back: the checks need it.
    public func allowsTokens(through registration: AppRegistration, under source: RegistrationSource) -> Bool {
        guard let organization = source.organization, let write = organization.writeClientId,
              source.resolve(registration)?.clientId == write else { return true }
        return writeAppChecked(organization)
    }

    /// What a token request through an unchecked write app is refused with.
    public static let writeAppNotChecked = AuthError.underlying("the organization's write app has not passed the checks")

    /// The plain line for `writeAppNotChecked`, the words the write switches say
    /// (`RegistrationCheckResult.writeAppNotSetUpLine`), so a screen that meets the refusal
    /// outside the switches says them too instead of its words for an unknown sign-in error
    /// (A5c item 5, from A5b R1-7). Nil for every other error.
    public static func refusalLine(for error: Error) -> String? {
        guard let error = error as? AuthError, error == writeAppNotChecked else { return nil }
        return RegistrationCheckResult.writeAppNotSetUpLine
    }

    /// `allowsTokens(through:under:)` for a sign-in manager that may be held to no record:
    /// `checked` nil allows every token, as before A5b. The Mac menu bar app's manager is
    /// held to none until its own checks are wired (A7): it never records a pass, so holding
    /// it to the phone's record would refuse its write app for good (A5b R1-1).
    public static func allowsTokens(_ checked: RegistrationChecksPassed?, through registration: AppRegistration,
                                    under source: RegistrationSource) -> Bool {
        checked?.allowsTokens(through: registration, under: source) ?? true
    }
}

extension SessionRestore {
    /// `allowed(by:)`, and under an organization's own app registrations, nobody restored
    /// until that configuration passed the checks: the person signs in again, and the checks
    /// run then. Nothing is removed here; the next sign-in or sign-out removes what is cached.
    /// `checked` nil holds the restore to no record (the Mac until A7, A5b R1-1): exactly
    /// `allowed(by:)`.
    public func allowed(by source: RegistrationSource, checked: RegistrationChecksPassed?) -> SessionRestore {
        let decided = allowed(by: source)
        guard let checked, case .through = decided, !checked.allowsRestore(under: source) else { return decided }
        return .signIn
    }
}
