import Foundation
import AuthKit
import InventoryKit
import PrivilegedAccessKit
import TenantPulseKit

// The mappers that turn what a request met into a diagnostics outcome and event (C10a).
// They lived in the phone app's target until 2026-12-09, where the Mac menu bar app could
// not reach them; they moved here unchanged, so the phone's events and its report are what
// they were. Typed errors in, typed events out: nothing here sees a body, a token or an
// error's text.
//
// DiagnosticsKit depends on InventoryKit, TenantPulseKit and PrivilegedAccessKit for these
// error types (decided by Connor 2026-12-09). Each of those is AuthKit only, and
// CredentialKit never imports DiagnosticsKit; `scripts/isolation-check.sh` holds both.

// MARK: - support address

extension DiagnosticReportText {
    /// Where reports go. Change this alongside any support address change on the site. The
    /// phone and the Mac menu bar app both use this one.
    public static let supportAddress = "support@kainor.com"
}

// MARK: - sign-in

/// The sign-in's refusals, and the session's, for the diagnostics report.
public enum SignInDiagnostics {

    /// The sign-in's refusals for the diagnostics report.
    ///
    /// `differentAccount` is Microsoft answering for an account other than the one asked for,
    /// which the sign-in refused and removed: the identity guard refusing an answer, as
    /// `tenantMismatch` is for an organization, and every screen says the two side by side.
    /// It was recorded as unknown (loop task 39). Not `userCancelled`: the person finished a
    /// sign-in, and a reader would look for a closed prompt.
    ///
    /// `sessionEnded` is the session check's, and any request's, refused refresh: not
    /// authorized.
    ///
    /// `underlying` stays unknown here. It carries only the sign-in library's text, never the
    /// error it came from. Where the manager kept the URL system's code with the failure,
    /// `outcome(for:urlErrorCode:)` names it; where one is kept, the MSAL code rides on the
    /// event beside it (`lastAuthFailure`, on the sign-in and tenant switch events).
    public static func outcome(for error: AuthError) -> DiagnosticOutcome {
        // The sign-in manager's own refusal of a customer under the organization's own app
        // registrations, before anything is sent (A3b): its own kind, as the root's is (A4).
        if error == RegistrationSource.customersUnavailable { return .customersUnavailable }
        switch error {
        case .noAccount:           return .missingIdentifier
        case .interactionRequired: return .notAuthorized
        case .sessionEnded:        return .notAuthorized
        case .consentRequired:     return .consentRequired
        case .userCancelled:       return .userCancelled
        case .tenantMismatch:      return .tenantMismatch
        case .differentAccount:    return .tenantMismatch
        case .underlying:          return .unknown
        }
    }

    /// `outcome(for:)`, except that a failure of the sign-in library that came with the URL
    /// system's code is a transport error, or a cancellation for the URL system's cancel
    /// (-999), as the device list takes a URL error (`InventoryFill.failure(from:)`). Without
    /// a code, or for any other error, the same as `outcome(for:)` (loop task 44).
    public static func outcome(for error: AuthError, urlErrorCode: Int?) -> DiagnosticOutcome {
        guard case .underlying = error, let urlErrorCode else { return outcome(for: error) }
        return urlErrorCode == URLError.cancelled.rawValue ? .userCancelled : .transportError
    }

    /// The URL system's code the sign-in manager kept with its last failure, for a failure
    /// of the sign-in library the app holds only as text (`.underlying`), and only when that
    /// failure was kept by one of `steps`: the sign-in's own request for a sign-in, the
    /// silent or prompted requests for a switch or a renewal. The kept detail can be an
    /// earlier request's when the failure is the app's own; the step check is what keeps a
    /// sign-in from taking a switch's code, and the reverse. Nil for any other error (loop
    /// task 44).
    public static func urlErrorCode(for error: AuthError, kept detail: AuthFailureDetail?, from steps: Set<AuthStep>) -> Int? {
        guard case .underlying = error, let detail, steps.contains(detail.step) else { return nil }
        return detail.urlErrorCode
    }

    /// For the diagnostics report, a failure a screen's own error type does not name: the
    /// sign-in's refusals by `outcome(for:)`; a cancelled task, the URL system's cancel, or a
    /// read of a session that has ended (`InventoryClosed`, `SessionConnectionEnded`) as a
    /// cancellation, and any other URL system error as a transport error, as the device list
    /// and its fill take them (`InventoryFill.failure(from:)`, loop tasks 32 and 34). Nil for
    /// anything else, which the screen's own mapping names or cannot. Loop task 39: Security,
    /// People, Conditional Access, Tenant Pulse and the sign-in recorded these as unknown.
    public static func outcome(ofSignInOrConnection error: Error) -> DiagnosticOutcome? {
        if let auth = error as? AuthError { return outcome(for: auth) }
        // Refused without a request once the connection has ended, which GraphClient calls
        // cancelled.
        if error is SessionConnectionEnded { return .userCancelled }
        if error is URLError || error is CancellationError || error is InventoryClosed {
            return InventoryFill.failure(from: error) == .cancelled ? .userCancelled : .transportError
        }
        return nil
    }

    /// A sign-in's or a tenant switch's line, with whatever allowlisted detail the sign-in
    /// library left behind: the MSAL code, the AADSTS code, the correlation ID and whether
    /// the broker was in the path, and nothing else, because `AuthFailureDetail` and
    /// `DiagnosticEvent` each refuse anything that is not a number, a bool, or a string of a
    /// fixed shape.
    public static func event(_ operation: DiagnosticOperation, _ outcome: DiagnosticOutcome,
                             detail: AuthFailureDetail?, urlErrorCode: Int? = nil) -> DiagnosticEvent {
        DiagnosticEvent(
            operation: operation,
            outcome: outcome,
            httpStatus: detail?.httpStatus,
            msalErrorCode: detail?.msalErrorCode,
            aadErrorCode: detail?.aadErrorCode,
            oauthError: detail?.oauthError,
            correlationId: detail?.correlationId,
            brokerInvolved: detail?.brokerInvolved,
            urlErrorCode: urlErrorCode
        )
    }

    /// A failed tenant switch's line. The target tenant is deliberately not on it: it
    /// identifies one of an MSP's customers, and the correlation ID lets Microsoft find the
    /// request without it. A failure of the sign-in library with the URL system's code, from
    /// the switch's own requests (a silent probe or the prompt it asked for), is a transport
    /// error with that code (loop task 44).
    public static func tenantSwitchEvent(for error: AuthError, detail: AuthFailureDetail?) -> DiagnosticEvent {
        let code = urlErrorCode(for: error, kept: detail, from: [.tokenSilent, .tokenInteractive])
        return event(.tenantSwitch, outcome(for: error, urlErrorCode: code), detail: detail, urlErrorCode: code)
    }

    /// The line for a sign-in the organization's own app registrations refused (A5b): the
    /// refusal by kind only.
    public static func registrationRefusedEvent(_ refusal: RegistrationRefusal) -> DiagnosticEvent {
        DiagnosticEvent(operation: .signIn, outcome: .registrationRefused, registrationRefusal: refusal)
    }
}

// MARK: - Graph reads

/// Turns a GraphClient call record into a diagnostics event. Typed fields only: the
/// template never carries an identifier, and nothing here sees a body.
public enum GraphDiagnostics {
    /// The client's line for a call. It names the call, so a screen's line that is the
    /// outcome of it lists it underneath and it is not counted again (C2, item 18f). The
    /// request id of a failure's answer rides on it; a success's does not, as before.
    public static func event(for record: GraphCallRecord) -> DiagnosticEvent {
        let outcome = outcome(of: record)
        return DiagnosticEvent(
            operation: .graphRead,
            outcome: outcome,
            httpStatus: record.httpStatus,
            graphRequestId: outcome == .success ? nil : record.requestId,
            endpointTemplate: "/" + record.version.rawValue + record.template,
            durationMs: record.durationMs,
            urlErrorCode: record.urlErrorCode,
            graphCallId: record.callId,
            sentToGraph: record.neverSent ? false : nil)
    }

    /// A module screen's line for one read: the read's outcome, as the screen names it.
    /// When it failed, it carries what the shared client saw for the call it failed on
    /// (`call`, from `GraphCallWatch.call(behindFailureThatDecoded:)`): the HTTP status, the
    /// URL system's code, Graph's request id and whether the call was sent at all, and names
    /// that call, whose own line then points at this one (C2, MASTER-TODO "After 2.1" item
    /// 18f, Connor's "one failure, one outcome"). Without a call, the screen's own code.
    /// Before C2 the screen's line had none of these, so a dropped connection was two kinds
    /// of failure in the summary, a claims challenge two outcomes, and a 200 that would not
    /// decode a failure and a success.
    ///
    /// `others` are further calls the same one failure was, named too and listed under the
    /// line, whose fields the line does not carry: the reads beside the one that heard
    /// Microsoft's end of the session (`GraphCallWatch.callsBehindAnEndedSession()`, L6).
    public static func screenEvent(_ outcome: DiagnosticOutcome, endpointTemplate: String, durationMs: Int,
                                   urlErrorCode: Int? = nil, call: GraphCallRecord? = nil,
                                   others: [GraphCallRecord] = []) -> DiagnosticEvent {
        DiagnosticEvent(
            operation: .graphRead,
            outcome: outcome,
            httpStatus: call?.httpStatus,
            graphRequestId: call?.requestId,
            endpointTemplate: endpointTemplate,
            durationMs: durationMs,
            urlErrorCode: call.map { $0.urlErrorCode } ?? urlErrorCode,
            outcomeOfGraphCall: call?.callId,
            outcomeOfOtherGraphCalls: call == nil ? [] : others.compactMap(\.callId),
            sentToGraph: call?.neverSent == true ? false : nil)
    }

    /// The call a screen's failed read is the outcome of, from the watch around the read.
    public static func call(behind outcome: DiagnosticOutcome, in watch: GraphCallWatch) -> GraphCallRecord? {
        outcome == .success ? nil : watch.call(behindFailureThatDecoded: outcome == .decodeFailure)
    }

    /// Whether a failed call could be the one a screen's read failed on, as `outcome`: its
    /// own line says the same, or it met the 401 a screen records as a claims challenge
    /// (C2's second review, R2-1).
    public static func call(_ record: GraphCallRecord, couldEndAs outcome: DiagnosticOutcome) -> Bool {
        let own = self.outcome(of: record)
        return own == outcome || (outcome == .claimsChallenge && record.refusal == nil && record.httpStatus == 401)
    }

    /// A call the client ended itself is what the module screens record for the error it
    /// threw, whatever status an earlier attempt met (a 429 waited out, then refused at the
    /// end): cut off or refused by an ended connection a cancellation; the sign-in without a
    /// token consent required, as every screen records `.consentRequired`; the sign-in
    /// meeting Microsoft's end, or the token's session ended by Microsoft in the ledger, not
    /// authorized, as every screen records `.sessionEnded`, which both throw (loop task 42b:
    /// the ledger's was consent required). Loop task 42 and its first review: these had no
    /// status and were recorded as transport errors, or as throttled after a 429.
    public static func outcome(of record: GraphCallRecord) -> DiagnosticOutcome {
        switch record.refusal {
        case .cancelled:                                return .userCancelled
        case .consentRequired:                          return .consentRequired
        case .signInSessionEnded, .tokensSessionEnded: return .notAuthorized
        // The sign-in answered for another account, as the sign-in and every screen record
        // it (`SignInDiagnostics.outcome(for:)`), loop task 43. It was cancelled.
        case .differentAccount:                      return .tenantMismatch
        // The sign-in's request for a token failed for its own reason: nothing was sent, and
        // the screens record it as the transport error it is thrown as (C2).
        case .signInFailed:                          return .transportError
        case nil:                                    return outcome(for: record.httpStatus)
        }
    }

    /// A module's `.transport(status:)` for its own record of a read the shared client also
    /// records: an HTTP status by `outcome(for:)` below, so a 409 is `badRequest` in both lines
    /// and a 404 `notFound`, and -1 (nothing arrived) or any other number that is not an
    /// HTTP status a transport error. Loop task 42: the modules recorded every
    /// `.transport(status:)` as a transport error while the client's line said what the
    /// status was.
    public static func outcome(forTransportStatus status: Int) -> DiagnosticOutcome {
        (100...599).contains(status) ? outcome(for: status) : .transportError
    }

    /// A 401 is Microsoft refusing the token sent, recorded as not authorized, as the
    /// modules record it: it was `consentRequired`, which says a permission was missing
    /// (fix 3's last review). A claims challenge is a 401 too, and the module's own record
    /// says which.
    ///
    /// Loop task 39: a 408 and the other 4xx statuses were recorded as unknown. A 408 is the
    /// request not arriving in time, the network's side of a timeout as the URL system's own
    /// -1001 is, so a transport error; the fills ask for it again as one (`refusesTheLink`).
    /// Any other 4xx is the request refused, which is what `badRequest` means. Unknown stays
    /// only for a status outside 2xx, 4xx and 5xx: Graph sends none, and the URL system
    /// follows a redirect itself, so nothing here can say what one meant.
    public static func outcome(for status: Int?) -> DiagnosticOutcome {
        guard let status else { return .transportError }
        switch status {
        case 200...299: return .success
        case 401:       return .notAuthorized
        case 403:       return .notAuthorized
        case 404:       return .notFound
        case 408:       return .transportError
        case 429:       return .throttled
        case 400...499: return .badRequest
        case 500...599: return .serviceUnavailable
        default:        return .unknown
        }
    }
}

// MARK: - device list

/// The device list's reads for the diagnostics report.
public enum DeviceListDiagnostics {

    /// The sign-in's own refusals, which a page meets before any request is sent, by what
    /// they were, as the activation's failures are (`SignInDiagnostics.outcome(for:)`): they
    /// were all recorded as unknown. A failure the inventory lets out as it came, the URL
    /// system's own error or a cancelled task, by what the background fill takes it to mean
    /// (`InventoryFill.failure(from:)`): it was recorded as unknown (loop task 32).
    public static func outcome(for error: Error) -> DiagnosticOutcome {
        if let auth = error as? AuthError { return SignInDiagnostics.outcome(for: auth) }
        guard let e = inventoryFailure(error) else { return .unknown }
        switch e {
        case .notAuthorized:      return .notAuthorized
        case .consentRequired:    return .consentRequired
        case .signInRenewal:      return .claimsChallenge
        case .throttled:          return .throttled
        case .serviceUnavailable: return .serviceUnavailable
        case .transport:          return .transportError
        case .decodeFailure:      return .decodeFailure
        case .cancelled:          return .userCancelled
        }
    }

    /// A read's failure as the inventory means it: its own error, or what the fill takes a
    /// failure the service let out as it came to mean. Nil for the sign-in's refusals.
    public static func inventoryFailure(_ error: Error) -> InventoryError? {
        if error is AuthError { return nil }
        return (error as? InventoryError) ?? InventoryFill.failure(from: error)
    }
}

// MARK: - Tenant Pulse

/// Tenant Pulse's cards for the diagnostics report.
public enum TenantPulseDiagnostics {

    /// A card's failure for the diagnostics report, as the other modules record theirs: the
    /// sign-in's refusals, the URL system's errors and a cancelled task as the app records
    /// them everywhere (`SignInDiagnostics.outcome(ofSignInOrConnection:)`), and the module's
    /// own error by what it says.
    public static func outcome(for error: Error) -> DiagnosticOutcome {
        if let shared = SignInDiagnostics.outcome(ofSignInOrConnection: error) { return shared }
        guard let e = error as? TenantPulseError else { return .unknown }
        switch e {
        case .consentRequired:    return .consentRequired
        // As the app records a refused refresh (`SignInDiagnostics.outcome(for:)`).
        case .sessionEnded:       return .notAuthorized
        case .signInRenewal:      return .claimsChallenge
        case .notAuthorized:      return .notAuthorized
        case .throttled:          return .throttled
        case .serviceUnavailable: return .serviceUnavailable
        case .transport(let status): return GraphDiagnostics.outcome(forTransportStatus: status)
        case .decodeFailure:      return .decodeFailure
        case .cancelled:          return .userCancelled
        // As the sign-in records it (`SignInDiagnostics.outcome(for:)`), loop task 43.
        case .differentAccount:   return .tenantMismatch
        }
    }
}

// MARK: - role activation

/// A failed activation's line. The tenant policy that refused it is not reproducible by
/// support, so the Microsoft error code is the only thing that explains it.
///
/// The role and the justification are NOT on it. Which role somebody tried to activate and
/// why is their business and their audit log's, not a support inbox's. The endpoint is a
/// template, so no group or tenant identifier rides along.
public enum ActivationDiagnostics {

    /// The outcome for a failed activation. `signInCode` is the URL system's code for a
    /// sign-in that did not finish, from `signInCode(for:detail:)`.
    ///
    /// A 4xx is our request being rejected; a 5xx is Microsoft being unavailable. Mapping
    /// both to serviceUnavailable sent a diagnostics reader hunting an outage that was not
    /// happening.
    public static func outcome(for error: PrivilegedAccessError, signInCode: Int?) -> DiagnosticOutcome {
        switch error {
        case .consentRequired: return .consentRequired
        case .signInRenewal: return .claimsChallenge
        case .notAuthorized, .claimsChallenge: return .notAuthorized
        // Fix 3: a refused refresh, and a sign-in that did not finish, by what it was.
        case .sessionEnded: return .notAuthorized
        case .signInDidNotFinish(let why): return SignInDiagnostics.outcome(for: why, urlErrorCode: signInCode)
        case .noEligibleAccess, .alreadyActive: return .notFound
        case .transport: return .transportError
        // Cut off before an answer, recorded as a cancellation, as the device list
        // records one (loop task 37).
        case .cancelled: return .userCancelled
        // Stopped before it was sent, as when the session ended first: still recorded
        // as a cancellation (C3).
        case .notSent: return .userCancelled
        // Signed in with no object ID: nothing to activate for, recorded as the identifier
        // missing, not as a cancellation, which it was until Z1 (L8-c's review, R2-1).
        case .noObjectId: return .missingIdentifier
        case .decodeFailure: return .decodeFailure
        // A plain 401, with no claims challenge: the token was not accepted, recorded as not
        // authorized as `GraphDiagnostics.outcome(for:)` records a 401, on the phone, the Mac
        // and the watch alike (Z1, taken on the standing word 2026-12-10; it was `badRequest`
        // with status 401 until then).
        case .serviceError(401, _): return .notAuthorized
        case .serviceError(let status, _): return status < 500 ? .badRequest : .serviceUnavailable
        }
    }

    /// A sign-in for the activation, or its renewal, that failed in the sign-in library with
    /// the URL system's code: recorded as a transport error with that code, as the sign-in
    /// and a switch are (loop task 44). Nil for any other failure.
    public static func signInCode(for error: PrivilegedAccessError, detail: AuthFailureDetail?) -> Int? {
        if case .signInDidNotFinish(let why) = error {
            return SignInDiagnostics.urlErrorCode(for: why, kept: detail, from: [.tokenSilent, .tokenInteractive])
        }
        return nil
    }

    /// The line for a failed activation of the access whose activation endpoint is
    /// `activationPath`. `urlErrorCode` is the code the request itself met, when it met one;
    /// without it, the sign-in's.
    ///
    /// Graph's status and code, not MSAL's: the auth failure detail's status is nil for a
    /// Graph error, so a 400 was once reported with no status at all and an outcome that
    /// claimed an outage.
    public static func event(for error: PrivilegedAccessError, activationPath: String,
                             detail: AuthFailureDetail?, urlErrorCode: Int? = nil) -> DiagnosticEvent {
        let signInCode = signInCode(for: error, detail: detail)
        var graphStatus: Int?
        var graphCode: String?
        if case .serviceError(let status, let code) = error {
            graphStatus = status
            graphCode = code
        }
        return DiagnosticEvent(
            operation: .roleActivation,
            outcome: outcome(for: error, signInCode: signInCode),
            httpStatus: graphStatus ?? detail?.httpStatus,
            endpointTemplate: activationPath,
            msalErrorCode: detail?.msalErrorCode,
            aadErrorCode: detail?.aadErrorCode,
            oauthError: detail?.oauthError,
            correlationId: detail?.correlationId,
            brokerInvolved: detail?.brokerInvolved,
            graphErrorCode: graphCode,
            urlErrorCode: urlErrorCode ?? signInCode
        )
    }
}

// MARK: - the interactive sign-in's failure, and the Mac menu bar app's reads (C10b)

extension SignInDiagnostics {

    /// What an interactive sign-in that threw `error` records, with `detail` the failure the
    /// sign-in manager kept for it (`lastAuthFailure`): the decision the phone's sign-in
    /// makes in its own catch, in one place, so the Mac menu bar app records a failed
    /// sign-in as the phone does (C10a review, R1-1). In the phone's order: an approval the
    /// error names, or a decline the kept detail names (`SignInFailureLine.wasDeclined`), is
    /// consent required with no URL code; a cancel, an organization that did not match and a
    /// sign-in overtaken by its session's end by what they are; any other failure of the
    /// sign-in by `outcome(for:urlErrorCode:)`, with the URL system's code the manager kept
    /// for the sign-in step; anything that is not the sign-in's own error by
    /// `outcome(ofSignInOrConnection:)`, unknown when that cannot name it, with the error's
    /// own URL code.
    public static func signInFailure(_ error: Error, kept detail: AuthFailureDetail?) -> (outcome: DiagnosticOutcome, urlErrorCode: Int?) {
        guard let auth = error as? AuthError else {
            return (outcome(ofSignInOrConnection: error) ?? .unknown, DiagnosticEvent.urlErrorCode(of: error))
        }
        if ConsentDiagnostics.state(from: auth) != nil { return (.consentRequired, nil) }
        if SignInFailureLine.wasDeclined(auth, kept: detail) { return (.consentRequired, nil) }
        switch auth {
        case .userCancelled:  return (.userCancelled, nil)
        case .tenantMismatch: return (.tenantMismatch, nil)
        case .noAccount:      return (.missingIdentifier, nil)
        default:
            let code = urlErrorCode(for: auth, kept: detail, from: [.signIn])
            return (outcome(for: auth, urlErrorCode: code), code)
        }
    }

    /// The line for an interactive sign-in that threw `error`: `signInFailure(_:kept:)`'s
    /// outcome and code, with the kept detail's allowlisted fields.
    public static func signInFailureEvent(_ error: Error, kept detail: AuthFailureDetail?) -> DiagnosticEvent {
        let failure = signInFailure(error, kept: detail)
        return event(.signIn, failure.outcome, detail: detail, urlErrorCode: failure.urlErrorCode)
    }

    /// What the session check heard, for the Mac menu bar app's report (C10b): Microsoft's
    /// end of the session, a disabled account and a removed one as not authorized, as a
    /// refused refresh is recorded (`outcome(for:)`), and an answer that meant nothing as
    /// unknown. Nil for a session that still stands, which is not recorded.
    public static func outcome(forSessionStanding standing: SessionStanding) -> DiagnosticOutcome? {
        switch standing {
        case .current:                                     return nil
        case .ended, .endedInCustomer, .disabled, .removed: return .notAuthorized
        case .unknown:                                     return .unknown
        }
    }
}

extension ActivationDiagnostics {

    /// The read of what can be activated, for the Mac menu bar app's report (C10b): nothing
    /// eligible is an answer, so a success; the module's own error as an activation's is
    /// recorded (`outcome(for:signInCode:)`); the sign-in's refusals and the connection's
    /// errors as the app records them everywhere; anything else unknown.
    public static func eligibleReadOutcome(for error: Error) -> DiagnosticOutcome {
        if let privileged = error as? PrivilegedAccessError {
            return privileged == .noEligibleAccess ? .success : outcome(for: privileged, signInCode: nil)
        }
        return SignInDiagnostics.outcome(ofSignInOrConnection: error) ?? .unknown
    }

    /// The line for an activation that threw `error`, as the phone's activation records it:
    /// the module's own error as it is; a cancelled task as cut off; anything else as a
    /// transport error. `capturedCode` is the URL system's code the activation's own
    /// requests met (`URLErrorCodeCapture`); for an error that is not the module's, the
    /// error's own code when none was captured.
    public static func event(forThrown error: Error, activationPath: String, detail: AuthFailureDetail?,
                             capturedCode: Int?) -> DiagnosticEvent {
        switch error {
        case let privileged as PrivilegedAccessError:
            return event(for: privileged, activationPath: activationPath, detail: detail, urlErrorCode: capturedCode)
        case is CancellationError:
            return event(for: .cancelled, activationPath: activationPath, detail: detail, urlErrorCode: capturedCode)
        default:
            return event(for: .transport, activationPath: activationPath, detail: detail,
                         urlErrorCode: capturedCode ?? DiagnosticEvent.urlErrorCode(of: error))
        }
    }
}
