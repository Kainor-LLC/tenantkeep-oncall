import Foundation
import AuthKit
import PrivilegedAccessKit

// The one path for a write. Role gate, then the call, then the log, and every outcome
// handed back as something the screen can act on. The confirmation tier is enforced by
// the screen, which has the sheet, the keyboard and the app lock; the runner's part is to
// refuse anything that is not a POST, to send exactly once, and to write the log line
// whatever happened.
//
// Never retries. A 429 on a write is a failure with a retry-after, not a loop. A claims
// challenge is handed back as `.challenged`; the screen asks the person, and only their tap
// calls `resume`, which sends once more with the claims satisfied and then stops.

public actor ActionRunner {

    private let graph: GraphClient
    private let gate: any RoleGateChecking
    private let log: any ShiftLogging
    private let tenantId: @Sendable () async -> String
    private let now: @Sendable () -> Date
    /// Set when the role check could not get a token for its scope, which is what a tenant
    /// that never opted in to PIM looks like. Every write then goes to Graph without the
    /// check, as it already did when the check failed, minus a silent token attempt each
    /// time. Cleared by `roleCheckMayWork()` once the opt-in is granted.
    private var roleCheckUnavailable = false

    public init(
        graph: GraphClient,
        gate: any RoleGateChecking,
        log: any ShiftLogging,
        tenantId: @escaping @Sendable () async -> String,
        now: @escaping @Sendable () -> Date = { Date() }
    ) {
        self.graph = graph
        self.gate = gate
        self.log = log
        self.tenantId = tenantId
        self.now = now
    }

    /// Gate, send once, log.
    ///
    /// `checkingRoles: false` is for one change made of several writes, such as removing
    /// every sign-in method a person has: the caller runs `checkRoles` once for the whole
    /// change, then sends each write with this, and stops at the first refusal. Each write
    /// is still sent once and logged.
    public func run(_ action: WriteAction, checkingRoles: Bool = true) async -> ActionOutcome {
        guard action.request.method.isWrite else {
            return await record(action, .failed(.refused(reason: "A read is not a write action.")), requestId: nil)
        }
        if checkingRoles, let outcome = await preflight(action) {
            return await record(action, outcome, requestId: nil)
        }
        return await send(action, request: action.request)
    }

    /// The PIM opt-in was granted: the role check is tried again on the next write.
    public func roleCheckMayWork() {
        roleCheckUnavailable = false
    }

    /// After `.challenged`, and only on the person's tap: one more send with the claims,
    /// interactive so the tenant's MFA or authentication context can be satisfied.
    ///
    /// `confirmedAt` is the moment the person confirmed the write. It is sent only while
    /// `ResumeWindow` is open from then: asked before the sign-in, so no prompt opens for a
    /// confirmation that has run out, and again once the sign-in is done, just before the
    /// request leaves, so a slow sign-in cannot carry it past. Otherwise nothing is sent,
    /// the shift log says so, and the outcome is `confirmationExpired`.
    public func resume(_ action: WriteAction, satisfying challenge: ClaimsChallenge, confirmedAt: Date) async -> ActionOutcome {
        guard ResumeWindow.isOpen(confirmedAt: confirmedAt, now: now()) else {
            return await record(action, .failed(.confirmationExpired), requestId: nil)
        }
        var request = action.request
        request.claims = challenge.json
        request.allowInteractive = true
        let outcome = await send(action, request: request, confirmedAt: confirmedAt)
        // A second challenge means re-authentication did not satisfy it, and asking again
        // would loop behind a prompt the person cannot escape.
        if case .challenged = outcome {
            return await record(action, .failed(.refused(reason: "Your organization asked for another sign-in step and it did not clear. Try again from the portal.")), requestId: nil)
        }
        return outcome
    }

    /// Whether a write confirmed at `confirmedAt` may still be resumed, on this runner's
    /// clock, for a change that reads before its first resumed send (the sign-in method wipe).
    public func resumeWindowIsOpen(confirmedAt: Date) -> Bool {
        ResumeWindow.isOpen(confirmedAt: confirmedAt, now: now())
    }

    // MARK: - for the one write that does not pass through here

    /// The role gate on its own, for the Temporary Access Pass, which is issued on the
    /// credential path because its response is a credential this target must never hold.
    /// Same rule as `run`: eligible but not active comes back as `.needsActivation`; nil
    /// means go ahead.
    public func checkRoles(_ action: WriteAction) async -> ActionOutcome? {
        await preflight(action)
    }

    /// A shift-log line for a write made elsewhere, carrying no value from its response.
    public func log(_ action: WriteAction, outcome: ActionOutcome, requestId: String?) async {
        _ = await record(action, outcome, requestId: requestId)
    }

    // MARK: - gate

    private func preflight(_ action: WriteAction) async -> ActionOutcome? {
        guard !action.requiredRoleTemplateIds.isEmpty, !roleCheckUnavailable else { return nil }
        let required = Set(action.requiredRoleTemplateIds.map { $0.lowercased() })
        let active: Set<String>
        do {
            active = try await gate.activeRoleTemplateIds()
        } catch let error as GraphError where error.sessionEndHeard != nil {
            // Microsoft's end of the session says nothing about the PIM opt-in: the check is
            // tried again on the next write, once signed in again (item 18c). The write itself
            // goes on and meets the end in its own send, as before.
            return nil
        } catch let error as GraphError where error.isConsentAsBefore {
            // Consent required after Microsoft's end was heard is the end, not the opt-in:
            // once the sign-in has dropped the person, the gate's fallback scope (or any token
            // asked for) finds nobody signed in, which reads as consent required (review R1-1).
            // The check is tried again on the next write.
            if graph.sessionEndHeardInProcess != nil { return nil }
            roleCheckUnavailable = true
            return nil
        } catch {
            return nil
        }
        if !active.isDisjoint(with: required) { return nil }
        let eligible = await gate.eligibleAccess().filter { access in
            if case .directoryRole(let roleDefinitionId, _) = access.kind {
                return required.contains(roleDefinitionId.lowercased())
            }
            return false
        }
        // Nothing active and nothing eligible: a group may still carry the role, so let
        // Graph decide rather than refusing on a guess.
        return eligible.isEmpty ? nil : .needsActivation(eligible: eligible)
    }

    // MARK: - send

    private func send(_ action: WriteAction, request: GraphRequest, confirmedAt: Date? = nil) async -> ActionOutcome {
        // `readOnly` gives a POST a read's retries in the Graph client. A write carrying it
        // could be sent twice, so it is never sent at all.
        guard !request.readOnly else {
            return await record(action, .failed(.refused(reason: "A write cannot be marked as a read.")), requestId: nil)
        }
        let response: GraphResponse
        let expired = ExpiredFlag()
        do {
            if let confirmedAt {
                response = try await graph.sendUnvalidated(request, sendingOnlyIf: { [now] in
                    if ResumeWindow.isOpen(confirmedAt: confirmedAt, now: now()) { return true }
                    expired.set()
                    return false
                })
            } else {
                response = try await graph.sendUnvalidated(request)
            }
        } catch let error as GraphError {
            if expired.isSet {
                return await record(action, .failed(.confirmationExpired), requestId: nil)
            }
            return await record(action, .failed(Self.failure(for: error, resumed: confirmedAt != nil)), requestId: nil)
        } catch {
            // The write's token was refused because the organization's write app has not
            // passed the checks, or because its app registrations name no write app (A5e):
            // nothing was sent, so it is refused with the plain line, never a transport
            // failure that may have arrived (A5c item 5).
            if let line = WriteAppRefusal.line(for: error) {
                return await record(action, .failed(.refused(reason: line)), requestId: nil)
            }
            return await record(action, .failed(.transport(status: -1)), requestId: nil)
        }
        let outcome = await classify(response)
        return await record(action, outcome, requestId: response.requestId)
    }

    private func classify(_ response: GraphResponse) async -> ActionOutcome {
        switch response.status {
        case 200...299:
            return .requested(requestId: response.requestId)
        case 401:
            if let header = Self.header("WWW-Authenticate", in: response.headers),
               let challenge = ClaimsChallenge.parse(wwwAuthenticate: header) {
                return .challenged(challenge)
            }
            return .failed(.consentRequired)
        case 403:
            // Whether the read of what could be activated was answered goes with it, so a
            // read cut off or failed is not said as nothing eligible (L5).
            let read = await gate.readEligibleAccess()
            return .notAuthorized(eligible: read.eligible, eligibleRead: read.read)
        case 400:
            if let message = Self.errorMessage(response.data),
               let challenge = ClaimsChallenge.parse(graphErrorMessage: message) {
                return .challenged(challenge)
            }
            return .failed(.badRequest(code: Self.errorCode(response.data)))
        case 404:
            return .failed(.notFound)
        case 429:
            let retryAfter = Self.header("Retry-After", in: response.headers).flatMap { TimeInterval($0.trimmingCharacters(in: .whitespaces)) }
            return .failed(.throttled(retryAfter: retryAfter))
        case 500...599:
            return .failed(.serviceUnavailable(status: response.status))
        default:
            return .failed(.transport(status: response.status))
        }
    }

    private func record(_ action: WriteAction, _ outcome: ActionOutcome, requestId: String?) async -> ActionOutcome {
        let tenant = await tenantId()
        await log.append(ShiftLogEntry(
            at: now(),
            tenantId: tenant,
            actionId: action.id,
            actionTitle: action.title,
            targetLabel: action.target.label,
            targetId: action.target.id,
            outcome: Self.word(for: outcome),
            requestId: requestId))
        return outcome
    }

    static func word(for outcome: ActionOutcome) -> String {
        switch outcome {
        case .requested:        return "requested"
        case .needsActivation:  return "needsActivation"
        case .notAuthorized:    return "notAuthorized"
        case .challenged:       return "challenged"
        case .failed(let f):
            switch f {
            case .consentRequired:    return "failed: consent required"
            case .notFound:           return "failed: not found"
            case .badRequest(let c):  return "failed: bad request" + (c.map { " " + $0 } ?? "")
            case .throttled:          return "failed: throttled"
            // Not "failed": a 5xx can come back after Microsoft acted, and a request cut
            // off may have arrived (second review, R2-21, UI-5).
            case .serviceUnavailable: return "not known: service unavailable"
            case .transport:          return f.mayHaveHappened ? "not known: no answer" : "failed: transport"
            case .cancelled:          return "cancelled"
            // Not sent again after Microsoft asked for a sign-in step (Z2). Not "requested",
            // so a checklist never counts it as done.
            case .signInStepCancelled: return "cancelled: sign-in step not finished"
            case .refused:            return "refused"
            case .incomplete:         return "incomplete"
            case .confirmationExpired: return "not sent: confirmation expired"
            // Stopped at its token: nothing reached Microsoft (loop task 42c). It was
            // "failed: consent required".
            case .sessionEnded:       return "not sent: session ended"
            // Refused at its token by the identity guard: nothing reached Microsoft (loop
            // task 43b). It was "cancelled".
            case .differentAccount:   return "not sent: different account"
            }
        }
    }

    /// What `error` fails a write as. Only `resume` sends with `resumed`: a resumed write cut
    /// off before it was sent again, its sign-in step closed, already reached Microsoft once,
    /// which answered with that step, so it is `signInStepCancelled`, not `cancelled`'s
    /// "Nothing was sent" (Z2, from Z1's review, R1-7).
    static func failure(for error: GraphError, resumed: Bool) -> ActionFailure {
        let failure = failure(for: error)
        return resumed && failure == .cancelled ? .signInStepCancelled : failure
    }

    static func failure(for error: GraphError) -> ActionFailure {
        switch error {
        case .consentRequired:                return .consentRequired
        // Microsoft's end of the session, met at the write's token, so nothing was sent. It
        // fails as its own case, which the screen words as a read's end and the shift log
        // records as not sent (loop task 42c); until then it was consent required (M4). Either
        // way it is not sent again and not resumed: `send` returns it, and only a challenge
        // can be resumed.
        case .sessionEnded(let heard):        return .sessionEnded(heard)
        // A write's 401 is read by `classify`, from `sendUnvalidated`, and never arrives as
        // this. Were one to, it would fail as it did before the case existed, and is not sent
        // again.
        case .signInRenewal:                  return .consentRequired
        // A read's 401 with no challenge, as every 401 failed before it had a case of its own.
        case .unauthorized:                   return .consentRequired
        case .notAuthorized:                  return .transport(status: 403)
        case .notFound:                       return .notFound
        case .badRequest(let code):           return .badRequest(code: code)
        case .throttled(let retryAfter):      return .throttled(retryAfter: retryAfter)
        case .serviceUnavailable(let status): return .serviceUnavailable(status: status)
        case .transport(let status):          return .transport(status: status)
        case .decodeFailure:                  return .transport(status: -1)
        case .cancelled:                      return .cancelled
        // The write's sign-in answered for another account and was refused, so nothing was
        // sent. It fails as its own case, which the screen words as a read's refusal and the
        // shift log records as not sent (loop task 43b); until then it was cancelled. Either
        // way it is not sent again and not resumed: `send` returns it, and only a challenge
        // can be resumed.
        case .differentAccount:               return .differentAccount
        }
    }

    static func header(_ name: String, in headers: [String: String]) -> String? {
        headers.first { $0.key.caseInsensitiveCompare(name) == .orderedSame }?.value
    }

    static func errorCode(_ data: Data) -> String? {
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let error = json["error"] as? [String: Any],
              let code = error["code"] as? String, !code.isEmpty else { return nil }
        return code
    }

    static func errorMessage(_ data: Data) -> String? {
        guard let json = try? JSONSerialization.jsonObject(with: data) as? [String: Any],
              let error = json["error"] as? [String: Any] else { return nil }
        return error["message"] as? String
    }
}

/// Set by the check made after a resumed write's sign-in, so the log can tell a
/// confirmation that ran out from a sign-in the person cancelled.
private final class ExpiredFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var value = false
    func set() { lock.withLock { value = true } }
    var isSet: Bool { lock.withLock { value } }
}

extension GraphError {
    /// What the write gate read as consent required before a claims challenge on a read had
    /// an error of its own (2026-11-25): consent required itself, a 401 carrying a
    /// challenge, and a read's 401 without one (`unauthorized`, fix 3), and Microsoft's end
    /// of the session, which was consent required until M4 (`sessionEnded`). A 403 carrying
    /// one was `notAuthorized` then and is not this now. The gate reads each the same way as
    /// before, so no write behaves differently.
    var isConsentAsBefore: Bool {
        self == .consentRequired || self == .unauthorized || signInRenewal?.status == 401 || sessionEndHeard != nil
    }
}

/// The plain line for a write's token refused at the organization's write app, before
/// anything was sent: the app has not passed the checks (`RegistrationChecksPassed`'s line,
/// the words the write switches say), or the organization's app registrations name no write
/// app at all (`AuthError.noWriteApp`, A5e). Every screen that words such a refusal reads it
/// here and adds its own ending, so neither is said as a connection failure or as
/// Microsoft's error. Until A5e only the first had a line, and the second read as either.
public enum WriteAppRefusal {
    /// The organization's app registrations for TenantKeep name no write app.
    public static let noWriteAppLine = "Your organization's app registrations for TenantKeep have no write app, so changes stay off. Your organization can add one."

    /// The line for `error` when it is one of the two refusals, nil for anything else.
    public static func line(for error: Error) -> String? {
        if let line = RegistrationChecksPassed.refusalLine(for: error) { return line }
        guard isNoWriteApp(error) else { return nil }
        return noWriteAppLine
    }

    /// Whether `error` is `AuthError.noWriteApp`.
    public static func isNoWriteApp(_ error: Error) -> Bool {
        (error as? AuthError) == AuthError.noWriteApp
    }
}
