import Foundation
import AuthKit

// The Graph client for PIM. Both surfaces, and the claims-challenge retry.
//
// The retry is the whole design. Graph refuses self-activation unless MFA was satisfied in
// the current session, and says so with a claims challenge. The flow is: attempt → 401 with
// a challenge → re-authenticate carrying those claims, which triggers whatever MFA the
// tenant requires → attempt once more. Exactly once more: a second challenge means
// re-authentication did not satisfy it, and trying again would loop forever behind a
// biometric prompt the user cannot escape.
//
// EVERY REQUEST HERE IS THE USER'S OWN. `selfActivate` acts on the caller's existing
// eligibility and nothing else. There is no code path in this module that can read, request
// or grant anybody else's access, and there should never be one.

public protocol PrivilegedAccessProviding: Sendable {
    func eligibleAccess() async throws -> [EligibleAccess]
    /// The tenant's activation rules for one piece of eligible access.
    func policy(for access: EligibleAccess) async -> ActivationPolicy
    /// `policy` is the one the caller already read for this access, if it has it, so the
    /// activation does not read it again between the tap and the result.
    func activate(
        _ access: EligibleAccess,
        justification: String,
        ticketNumber: String?,
        duration: String,
        policy: ActivationPolicy?
    ) async throws -> ActivationOutcome
    /// Re-reads a request already created, to see whether it has become active.
    func status(ofRequest requestId: String, for access: EligibleAccess) async throws -> ActivationOutcome
}

public struct PrivilegedAccessService: PrivilegedAccessProviding {

    private let auth: any AuthManaging
    private let connection: SessionConnection
    private let base: String
    /// The surfaces whose trimmed `$expand` Graph refused, for the life of this service.
    private let refusals = ExpandRefusals()
    /// Set by `tellingRefusalsApart()`: what this copy throws keeps a failure on the phone
    /// and a plain 401 apart from Microsoft refusing.
    private var tellsRefusalsApart = false

    public init(
        auth: any AuthManaging,
        base: String = "https://graph.microsoft.com",
        session: URLSession? = nil,
        connection: SessionConnection? = nil
    ) {
        self.auth = auth
        self.base = base
        // The signed-in session's shared connection, in place of `session`: once it has
        // ended, nothing more is sent (loop task 35).
        self.connection = connection ?? SessionConnection(session ?? Self.makeSession())
    }

    /// Ephemeral: no disk cache, no cookie store. Nothing about a privileged operation is
    /// written to the app container by the networking layer.
    static func makeSession() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.urlCache = nil
        cfg.httpCookieAcceptPolicy = .never
        cfg.httpShouldSetCookies = false
        cfg.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        cfg.timeoutIntervalForRequest = 30
        return URLSession(configuration: cfg)
    }

    // MARK: - reading eligibility

    /// Everything the signed-in user could activate, from both PIM surfaces.
    ///
    /// A failure on ONE surface does not fail the whole call. A tenant may use PIM for
    /// Groups and not roles, or the reverse, and one of the two scopes may be unconsented
    /// while the other is fine. Returning what we could read beats returning nothing, 
    /// except when both fail, which is a real error and is thrown, and when one fails and the
    /// other reads empty, where what the failed one holds is not known and its error is thrown.
    public func eligibleAccess() async throws -> [EligibleAccess] {
        try await eligibleAccess(tokenFailuresAsSignIn: tellsRefusalsApart)
    }

    /// This service, except that what it throws tells a failure on the phone apart from
    /// Microsoft refusing. A silent token request of a read that failed other than on
    /// consent, a needed prompt or an ended session throws `transport` when the request
    /// could not reach Microsoft (the URL system's code the sign-in notes, `TokenRequestNote`),
    /// so a screen says to check the connection only then (L8-c's review, R1-5), and
    /// otherwise `signInDidNotFinish` with why (nobody signed in, the sign-in library's own
    /// error), not `notAuthorized`. The watch reads and activates through this, so its lines
    /// say Microsoft refused only when it did (L8-b's review, R1-1, R1-2). The iPhone, the Mac
    /// and the role gate keep the service as it is: they word `notAuthorized` themselves, and
    /// the iPhone's form finds nobody signed in after an end by it. A 401 with no claims
    /// challenge is `serviceError(status: 401, ...)` from every copy since Q1, not only from
    /// this one: it says the token was not accepted, not that a permission is missing, and
    /// every surface words it the same way (L8-c's review, R2-3, R1-4). Shares what this
    /// service learned and its connection.
    public func tellingRefusalsApart() -> PrivilegedAccessService {
        var told = self
        told.tellsRefusalsApart = true
        return told
    }

    /// `tellingRefusalsApart().eligibleAccess()`.
    public func eligibleAccessTellingRefusalsApart() async throws -> [EligibleAccess] {
        try await tellingRefusalsApart().eligibleAccess()
    }

    private func eligibleAccess(tokenFailuresAsSignIn: Bool) async throws -> [EligibleAccess] {
        async let rolesResult = attemptList(.roles, tokenFailuresAsSignIn: tokenFailuresAsSignIn)
        async let groupsResult = attemptList(.groups, tokenFailuresAsSignIn: tokenFailuresAsSignIn)

        let roles = await rolesResult
        let groups = await groupsResult

        switch (roles, groups) {
        case (.failure(let error), .failure(let other)):
            // The two read at once, and only the first to send a refused refresh token hears
            // Microsoft refuse it: MSAL drops the token, and the other then finds none. The
            // ended session is what happened, whichever surface heard it.
            if case .sessionEnded = error { throw error }
            if case .sessionEnded = other { throw other }
            throw error
        default:
            let combined = ActivationRequest.combined(
                roles: (try? roles.get()) ?? [],
                groups: (try? groups.get()) ?? [])
            guard !combined.isEmpty else {
                // One surface cut off and the other empty is not "nothing eligible": what the
                // cut-off one holds is not known (C3).
                if case .failure(.cancelled) = roles { throw PrivilegedAccessError.cancelled }
                if case .failure(.cancelled) = groups { throw PrivilegedAccessError.cancelled }
                // Nor is one surface failed and the other empty (L5). Consent required is the
                // one failure that is an answer: that surface is not approved here, so nothing
                // is eligible through it.
                for result in [roles, groups] {
                    if case .failure(let error) = result {
                        if case .consentRequired = error { continue }
                        throw error
                    }
                }
                throw PrivilegedAccessError.noEligibleAccess
            }
            return combined
        }
    }

    /// One of the two PIM surfaces.
    ///
    /// A discriminator rather than four separate arguments, so the path, the `$expand`, the
    /// scope and the parser cannot drift apart. Reading a group schedule with the role
    /// parser would silently return an empty list, which reads as "no eligible access", 
    /// the exact failure that is hardest to notice.
    private enum Surface {
        case roles
        case groups

        var path: String {
            switch self {
            case .roles:  return PrivilegedAccessGraph.roleEligibilityPath
            case .groups: return PrivilegedAccessGraph.groupEligibilityPath
            }
        }

        /// `$expand` so Graph returns display names, not just ids. Without it every entry
        /// falls back to a generic label. Trimmed to the name, which is all the parser
        /// reads: a whole role definition carries every permission it grants, long for
        /// Global Administrator (OPTIMIZATION-PLAN.md, step G).
        func expand(trimmed: Bool) -> String {
            switch self {
            case .roles:  return trimmed ? "roleDefinition($select=displayName)" : "roleDefinition"
            case .groups: return trimmed ? "group($select=displayName)" : "group"
            }
        }

        var scope: String {
            switch self {
            case .roles:  return PrivilegedAccessGraph.roleReadScope
            case .groups: return PrivilegedAccessGraph.groupReadScope
            }
        }

        func parse(_ json: [String: Any]) -> [EligibleAccess] {
            switch self {
            case .roles:  return ActivationRequest.eligibleRoles(from: json)
            case .groups: return ActivationRequest.eligibleGroups(from: json)
            }
        }
    }

    /// The trimmed read first; a 400 for it is remembered, and the whole objects asked for.
    private func attemptList(_ surface: Surface, tokenFailuresAsSignIn: Bool) async -> Result<[EligibleAccess], PrivilegedAccessError> {
        let trimmed = !refusals.isRefused(surface.path)
        let result = await attemptList(surface, trimmed: trimmed, tokenFailuresAsSignIn: tokenFailuresAsSignIn)
        if trimmed, case .failure(.serviceError(status: 400, _)) = result {
            refusals.refuse(surface.path)
            return await attemptList(surface, trimmed: false, tokenFailuresAsSignIn: tokenFailuresAsSignIn)
        }
        return result
    }

    private func attemptList(_ surface: Surface, trimmed: Bool, tokenFailuresAsSignIn: Bool) async -> Result<[EligibleAccess], PrivilegedAccessError> {
        do {
            // Reading eligibility never needs interaction: it is a plain read, and a consent
            // prompt here would appear before the user has asked to activate anything.
            try ensureOpen()
            // The sign-in notes here the URL system's code of a token request that failed on
            // the network, for the told-apart copy's `transport` (L8-c's review, R1-5).
            let note = TokenRequestNote()
            let token: String
            do {
                token = try await TokenRequestNote.$current.withValue(note) {
                    try await auth.token(scopes: [surface.scope], allowInteractive: false)
                }
            } catch let error as AuthError where tokenFailuresAsSignIn && note.urlErrorCode != nil {
                switch error {
                case .consentRequired, .interactionRequired, .sessionEnded: throw error
                default: return .failure(.transport)
                }
            }
            let request = Request.get(
                url(surface.path, [URLQueryItem(name: "$expand", value: surface.expand(trimmed: trimmed))]),
                token: token)
            let (data, response) = try await send(request)
            let json = try decode(data, response, read: [surface.scope])
            return .success(surface.parse(json))
        } catch let error as PrivilegedAccessError {
            return .failure(error)
        } catch let error as AuthError {
            // interactionRequired matters as much as consentRequired here. A SILENT request
            // for a scope nobody has consented to throws interactionRequired, not
            // consentRequired, so mapping only the latter reported "not authorized" for
            // what is really "permission not granted yet", which points the user at the
            // wrong problem.
            switch error {
            case .consentRequired, .interactionRequired:
                return .failure(.consentRequired)
            // Microsoft refused the refresh: the session ended. Not a missing permission,
            // which is what this said until 2026-11-25 (fix 3).
            case .sessionEnded(let heard):
                return .failure(.sessionEnded(scopes: [surface.scope], heard: heard))
            default:
                return .failure(tokenFailuresAsSignIn ? .signInDidNotFinish(error) : .notAuthorized)
            }
        } catch is CancellationError {
            // Cut off while the token was asked for: a cancellation, not a network failure.
            return .failure(.cancelled)
        } catch {
            return .failure(.transport)
        }
    }

    // MARK: - reading the policy

    /// Reads the activation rules the tenant has set for this access.
    ///
    /// **Never throws.** A policy read that fails leaves the UI exactly as it behaved before
    /// this existed, standard durations, justification asked for anyway. The read is here to
    /// stop offering choices the tenant will refuse; it must not become a new way for
    /// activation to be unavailable, particularly since the policy scopes may not be
    /// consented in a tenant where activation itself is fine.
    public func policy(for access: EligibleAccess) async -> ActivationPolicy {
        let scopeId: String
        let scopeType: String
        let scope: String

        switch access.kind {
        case .directoryRole(_, let directoryScopeId):
            scopeId = directoryScopeId
            scopeType = "DirectoryRole"
            scope = PrivilegedAccessGraph.rolePolicyReadScope
        case .group(let groupId, _):
            scopeId = groupId
            scopeType = "Group"
            scope = PrivilegedAccessGraph.groupPolicyReadScope
        }

        do {
            try ensureOpen()
            let token = try await auth.token(scopes: [scope], allowInteractive: false)
            let url = url(PrivilegedAccessGraph.policyPath, [
                URLQueryItem(name: "$filter", value: "scopeId eq '\(scopeId)' and scopeType eq '\(scopeType)'"),
                URLQueryItem(name: "$expand", value: "rules"),
            ])
            let (data, response) = try await send(.get(url, token: token))
            return ActivationPolicy.from(policiesResponse: try decode(data, response, read: [scope]))
        } catch {
            return .unknown
        }
    }

    // MARK: - activating

    public func activate(
        _ access: EligibleAccess,
        justification: String,
        ticketNumber: String? = nil,
        duration: String = ActivationRequest.defaultDuration,
        policy known: ActivationPolicy? = nil
    ) async throws -> ActivationOutcome {
        // The principal in the tenant being operated in: for a guest in a customer tenant
        // that is the guest object there, not the home account's.
        var principal: String?
        if let tenant = await auth.operatingTenantId {
            principal = await auth.objectId(inTenant: tenant)
        }
        guard let principalId = principal, !principalId.isEmpty else {
            // The oid claim, not the MSAL account identifier. Without it there is no
            // principal to activate for, and guessing would target a nonexistent object.
            // Nobody signed in is said as the token request would say it: the sign-in manager
            // has no object ID when it has no account, and this guard comes before any token
            // is asked for, so the screens then say to sign in (L8-c's review, R1-1). An
            // account can also be signed in with no object ID, rarely; nothing is sent then
            // either, the screens say it was not sent, and diagnostics record a missing
            // identifier (`noObjectId`, Z1). Both were
            // `notAuthorized` until L8-c, worded as Microsoft refusing a request it never saw
            // (L8-b's review, R1-3).
            if await auth.currentAccount == nil {
                throw PrivilegedAccessError.signInDidNotFinish(.noAccount)
            }
            throw PrivilegedAccessError.noObjectId
        }

        let prepared = ActivationRequest.selfActivate(
            access,
            principalId: principalId,
            justification: justification,
            duration: duration,
            ticketNumber: ticketNumber)

        // If the policy already told us an authentication context is required, carry the
        // claim on the FIRST attempt rather than waiting to be refused. Graph reports that
        // refusal as a plain 400, so the reactive path costs a round trip and a failure the
        // user sees momentarily; this avoids both when the policy could be read.
        //
        // The Activate sheet read the policy when the access was chosen and passes it in, so
        // that read is not repeated between the tap and the result. One it could not read
        // (`.unknown`) is read again here, as before. A policy that changed in between is
        // still caught: Graph refuses with a challenge, and the retry below answers it.
        let usable = known.flatMap { $0 == .unknown ? nil : $0 }
        let current: ActivationPolicy
        if let usable {
            current = usable
        } else {
            // Outside the caller's capture: a URL error on this read is not the
            // activation's, and must not ride beside whatever the POST's outcome is
            // (loop task 37, review R2-1).
            current = await URLErrorCodeCapture.$current.withValue(nil) { await policy(for: access) }
        }
        let upfrontClaims = current.authenticationContextClaim.map(Self.claimsRequest(forAcrs:)) ?? nil

        do {
            do {
                return try await post(prepared, claims: upfrontClaims)
            } catch PrivilegedAccessError.claimsChallenge(let challenge) {
                // Once, and only once. A second challenge means re-authentication did not
                // satisfy it, and retrying would loop behind a prompt the user cannot escape.
                return try await post(prepared, claims: challenge.json)
            }
        } catch let error as AuthError {
            // The sign-in for either request did not finish, so that request was not sent.
            // The screen says why rather than "Couldn't reach Microsoft" (fix 3).
            throw PrivilegedAccessError.signInDidNotFinish(error)
        } catch is CancellationError {
            // Cut off while the sign-in was asked for, so the request it was for was not
            // sent (C3). Never sent again from here: an activation is a write (loop task 37).
            throw PrivilegedAccessError.notSent
        }
    }

    /// Re-reads one activation request, so a user waiting on it can find out where it got to.
    ///
    /// **A GET on the path the request was POSTed to**, which is why this costs no new scope
    /// and no new consent prompt, the activation scope already covers it. The response has
    /// the same shape as the creation response, so `outcome(from:)` classifies it identically
    /// and a re-check cannot disagree with the original for any reason but a genuine change.
    ///
    /// Never interactive. This runs from a button somebody taps while waiting, and a sign-in
    /// prompt is not an acceptable answer to "has it finished yet?", the token is seconds
    /// old in the case this exists for.
    public func status(ofRequest requestId: String, for access: EligibleAccess) async throws -> ActivationOutcome {
        try ensureOpen()
        let token: String
        do {
            token = try await auth.token(scopes: [access.activateScope], allowInteractive: false)
        } catch AuthError.sessionEnded(let heard) {
            // Microsoft refused the refresh: the screen says the session ended (fix 3).
            // Every other token failure goes on as it was.
            throw PrivilegedAccessError.sessionEnded(scopes: [access.activateScope], heard: heard)
        } catch is CancellationError {
            throw PrivilegedAccessError.cancelled
        }
        // Percent-encoded against the RFC 3986 unreserved set, so a GUID's hyphens survive
        // intact. The id comes from Graph and is always a GUID, but building a URL path by
        // concatenation is worth doing safely once rather than trusting that forever.
        let encoded = requestId.addingPercentEncoding(withAllowedCharacters: Self.unreserved) ?? requestId
        let (data, response) = try await send(.get(url(access.activationPath + "/" + encoded, []), token: token))
        return ActivationRequest.outcome(from: try decode(data, response, read: [access.activateScope]))
    }

    private func post(_ prepared: ActivationRequest.Prepared, claims: String?) async throws -> ActivationOutcome {
        // Interactive: activation is an explicit user action, and the consent prompt for the
        // activation scope belongs here rather than at app launch. Never after the session
        // ended: no prompt for a session that has gone, and the screen says it was not sent
        // rather than that Microsoft may have received it (C3).
        if connection.hasEnded { throw PrivilegedAccessError.notSent }
        let token = try await auth.token(
            scopes: PrivilegedAccessGraph.activateScopes,
            claims: claims,
            allowInteractive: true)

        let body = try JSONSerialization.data(withJSONObject: prepared.json)
        let (data, response) = try await send(.post(url(prepared.path, []), token: token, body: body), ended: .notSent)
        let json = try decode(data, response)
        return ActivationRequest.outcome(from: json)
    }

    /// RFC 3986 unreserved characters, which need no escaping in a path segment.
    static let unreserved = CharacterSet.alphanumerics.union(CharacterSet(charactersIn: "-._~"))

    /// Builds the claims request for an `acrs` value, matching the shape Graph asks for when
    /// it refuses: `{"access_token":{"acrs":{"essential":true,"value":"c1"}}}`.
    static func claimsRequest(forAcrs value: String) -> String? {
        // Built with JSONSerialization rather than string interpolation, so a policy value
        // containing a quote cannot produce malformed JSON that MSAL then rejects.
        let object: [String: Any] = [
            "access_token": ["acrs": ["essential": true, "value": value]]
        ]
        guard let data = try? JSONSerialization.data(withJSONObject: object) else { return nil }
        return String(data: data, encoding: .utf8)
    }

    // MARK: - HTTP

    private enum Request {
        case get(URL, token: String)
        case post(URL, token: String, body: Data)

        var urlRequest: URLRequest {
            switch self {
            case .get(let url, let token):
                var r = URLRequest(url: url)
                r.httpMethod = "GET"
                r.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
                r.setValue("application/json", forHTTPHeaderField: "Accept")
                return r
            case .post(let url, let token, let body):
                var r = URLRequest(url: url)
                r.httpMethod = "POST"
                r.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
                r.setValue("application/json", forHTTPHeaderField: "Content-Type")
                r.setValue("application/json", forHTTPHeaderField: "Accept")
                r.httpBody = body
                return r
            }
        }
    }

    private func url(_ path: String, _ query: [URLQueryItem]) -> URL {
        var comps = URLComponents(string: base)!
        comps.path = path
        if !query.isEmpty { comps.queryItems = query }
        return comps.url!
    }

    /// The session this service's connection belongs to has ended: nothing is asked of the
    /// sign-in, so no prompt opens for a session that has gone, and nothing is sent.
    private func ensureOpen() throws {
        if connection.hasEnded { throw PrivilegedAccessError.cancelled }
    }

    /// `ended` is what a request the session's end stopped before it was sent fails with:
    /// `cancelled` for a read, which says nothing; `notSent` for the activation, which says
    /// nothing reached Microsoft (C3).
    private func send(_ request: Request, ended: PrivilegedAccessError = .cancelled) async throws -> (Data, HTTPURLResponse) {
        do {
            let (data, response) = try await connection.data(for: request.urlRequest)
            guard let http = response as? HTTPURLResponse else { throw PrivilegedAccessError.transport }
            return (data, http)
        } catch let error as PrivilegedAccessError {
            throw error
        } catch is SessionConnectionEnded {
            // The session ended before this was sent: nothing went (loop task 35).
            throw ended
        } catch is CancellationError {
            throw PrivilegedAccessError.cancelled
        } catch let error as URLError where error.code == .cancelled {
            // Cut off before an answer, as at the Intune App SDK's restart: a cancellation,
            // not a network failure. A write may still have reached Microsoft (loop task 37).
            URLErrorCodeCapture.current?.note(error)
            throw PrivilegedAccessError.cancelled
        } catch {
            URLErrorCodeCapture.current?.note(error)
            throw PrivilegedAccessError.transport
        }
    }

    /// Maps a response onto either JSON or a typed error.
    ///
    /// The claims challenge is checked FIRST, because it arrives as a 401 and would
    /// otherwise be indistinguishable from an ordinary expired token. Getting that order
    /// wrong is the difference between activation working and activation reporting "not
    /// authorized" forever.
    ///
    /// `read` is a read's scopes. A read's challenge is `signInRenewal`, for Sign in again
    /// through the same auth and scopes; the activation passes none and keeps
    /// `claimsChallenge`, which it answers once itself.
    private func decode(_ data: Data, _ response: HTTPURLResponse, read scopes: [String]? = nil) throws -> [String: Any] {
        // Before any branching: a PIM failure is exactly the kind Microsoft support has to
        // trace, and the claims-challenge path below returns early.
        if !(200...299).contains(response.statusCode) {
            GraphResponseTracer.shared.recordFailure(response)
        }
        if let scopes, let renewal = SignInRenewal.from(response, scopes: scopes, auth: auth) {
            throw PrivilegedAccessError.signInRenewal(renewal)
        }
        if response.statusCode == 401 || response.statusCode == 403 {
            let header = response.value(forHTTPHeaderField: "WWW-Authenticate") ?? ""
            if let challenge = ClaimsChallenge.parse(wwwAuthenticate: header) {
                throw PrivilegedAccessError.claimsChallenge(challenge)
            }
        }

        switch response.statusCode {
        case 200...299:
            guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else {
                throw PrivilegedAccessError.decodeFailure
            }
            return json
        case 401:
            // No claims challenge came with it: the token was not accepted, which is not a
            // missing permission (L8-b's review, R2-2). From every copy of the service since
            // Q1, so the iPhone and the Mac word it as the watch does (L8-c's review, R1-4).
            throw PrivilegedAccessError.serviceError(status: 401, code: Self.graphErrorCode(data))
        case 403:
            throw PrivilegedAccessError.notAuthorized
        case 400:
            let haystack = Self.graphErrorHaystack(data)

            // A CLAIMS CHALLENGE ARRIVES HERE, not as a 401. When a PIM policy requires a
            // Conditional Access authentication context, Graph answers 400 with
            // `RoleAssignmentRequestAcrsValidationFailed` and puts the required claim in the
            // message. Checked before anything else in this branch, because to every other
            // reading it is an indistinguishable bad request, which is exactly how it
            // presented before this existed.
            if haystack.contains("acrsvalidationfailed") || haystack.contains("acrs") {
                if let message = Self.graphErrorMessage(data),
                   let challenge = ClaimsChallenge.parse(graphErrorMessage: message) {
                    throw PrivilegedAccessError.claimsChallenge(challenge)
                }
                // The code said authentication context but no claim came with it. Retrying
                // would be guessing at what to ask for.
                throw PrivilegedAccessError.serviceError(status: 400, code: Self.graphErrorCode(data))
            }

            // Graph answers 400 for "role is already active", which is not a failure worth
            // an alarming message. Detected by the error code rather than by matching prose,
            // which is localised.
            if haystack.contains("roleassignmentexists") || haystack.contains("activeassignment") {
                throw PrivilegedAccessError.alreadyActive
            }
            throw PrivilegedAccessError.serviceError(status: 400, code: Self.graphErrorCode(data))
        default:
            throw PrivilegedAccessError.serviceError(
                status: response.statusCode, code: Self.graphErrorCode(data))
        }
    }

    /// Code and message together, lowercased, for MATCHING only. Never shown or recorded:
    /// Graph nests a machine-readable code inside `message` on some endpoints, so both have
    /// to be searched, and the message is prose that must not leave this function.
    static func graphErrorHaystack(_ data: Data) -> String {
        guard let error = errorObject(data) else { return "" }
        let code = (error["code"] as? String ?? "")
        let message = (error["message"] as? String ?? "")
        return (code + " " + message).lowercased()
    }

    /// Graph's error code alone, for the diagnostics report. Just the identifier, the
    /// message beside it is prose and stays out.
    static func graphErrorCode(_ data: Data) -> String? {
        guard let code = errorObject(data)?["code"] as? String, !code.isEmpty else { return nil }
        return code
    }

    /// Graph's error message, used ONLY to extract a claims challenge from it. It is prose
    /// and never recorded or displayed, `graphErrorCode` is what reaches the report.
    static func graphErrorMessage(_ data: Data) -> String? {
        errorObject(data)?["message"] as? String
    }

    private static func errorObject(_ data: Data) -> [String: Any]? {
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any] else { return nil }
        return json["error"] as? [String: Any]
    }
}

/// Which reads' trimmed forms Graph refused. A class, so every copy of the service, which
/// is a struct, shares what was learned.
private final class ExpandRefusals: @unchecked Sendable {
    private let lock = NSLock()
    private var refused: Set<String> = []

    func isRefused(_ key: String) -> Bool { lock.withLock { refused.contains(key) } }
    func refuse(_ key: String) { lock.withLock { _ = refused.insert(key) } }
}

/// The URL system's code for the last request in this module that failed with one, for the
/// diagnostics event a caller records (loop task 37, review R1-1). `PrivilegedAccessError`
/// keeps `.transport` and `.cancelled` without a payload, so the code rides beside the
/// error instead: a caller makes one capture, runs its call inside
/// `URLErrorCodeCapture.$current.withValue(capture)`, and reads `code` afterwards. Only the
/// number is kept, never the error's description or its URL. Nothing is noted outside such
/// a call, and one capture belongs to the one call it was made for. The policy read an
/// activation makes for itself is not noted: its code is not the activation's (review R2-1).
public final class URLErrorCodeCapture: @unchecked Sendable {
    @TaskLocal public static var current: URLErrorCodeCapture?

    private let lock = NSLock()
    private var noted: Int?

    public init() {}

    /// The last code noted, nil when no request in the call failed with a URL error.
    public var code: Int? { lock.withLock { noted } }

    func note(_ error: Error) {
        guard let url = error as? URLError else { return }
        lock.withLock { noted = url.code.rawValue }
    }
}
