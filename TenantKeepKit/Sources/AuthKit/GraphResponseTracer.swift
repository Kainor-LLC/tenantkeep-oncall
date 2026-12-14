import Foundation

// Graph's `request-id`, captured so a support case can name it.
//
// When Microsoft Graph fails, `request-id` is the first thing Microsoft
// support asks for, it is how they find the request in their own logs. Without it a support
// case starts with "something failed sometime", and the diagnostics report was carrying a
// `graphRequestId` field that nothing ever populated.
//
// Why a side channel rather than an error payload: adding the id to every case of every error
// enum would change `InventoryError` and `CredentialError`, both `Equatable` and both
// compared by value throughout the tests, for a field that is pure diagnostics and never
// affects a decision. The app already uses exactly this pattern for MSAL failures
// (`lastAuthFailure`), so a last-failure box is the established shape here rather than a new
// idea.
//
// WHY IT LIVES IN AuthKit. `isolation-check.sh` caps CredentialKit at Foundation + AuthKit,
// so a credential provider cannot import DiagnosticsKit to report anything. AuthKit is the
// only module every Graph caller, CredentialKit, InventoryKit, PrivilegedAccessKit, is
// permitted to see. The name says Graph rather than auth so nobody mistakes it for part of
// the sign-in flow.

/// The last Graph response worth telling Microsoft about.
public struct GraphResponseTrace: Sendable, Equatable {
    /// Value of the `request-id` header.
    public let requestId: String
    public let httpStatus: Int
    public let observedAt: Date

    public init(requestId: String, httpStatus: Int, observedAt: Date = Date()) {
        self.requestId = requestId
        self.httpStatus = httpStatus
        self.observedAt = observedAt
    }
}

/// Holds the `request-id` of the most recent FAILED Graph response.
///
/// Only failures are recorded. A successful request's id is of no interest to support, and
/// recording every one would mean the id attached to a failure could easily belong to a
/// later success.
///
/// **Lock rather than actor, deliberately.** The write happens inside the synchronous
/// `validate(_:)` helpers that every Graph call already funnels through. An actor would
/// force those to become async or to fire off a detached task, and a detached task can
/// land out of order, which is precisely the failure mode that would attach the wrong id
/// to a report.
public final class GraphResponseTracer: @unchecked Sendable {

    public static let shared = GraphResponseTracer()

    /// How stale a trace may be and still be attributed to an event.
    ///
    /// A last-seen box cannot prove the id belongs to the event being recorded, so the
    /// window is short and the status must agree. The alternative, attaching whatever was
    /// last seen, would put a misleading id in front of Microsoft support, which is worse
    /// than putting none.
    public static let attributionWindow: TimeInterval = 30

    private let lock = NSLock()
    private var trace: GraphResponseTrace?

    public init() {}

    /// Records a failing response. Ignores anything without a usable `request-id`.
    public func recordFailure(requestId: String?, httpStatus: Int) {
        guard let requestId = requestId?.trimmingCharacters(in: .whitespacesAndNewlines),
              !requestId.isEmpty
        else { return }
        lock.lock()
        trace = GraphResponseTrace(requestId: requestId, httpStatus: httpStatus)
        lock.unlock()
    }

    /// Reads a failing HTTP response and records its `request-id`.
    ///
    /// One call at each `validate` site, so the header name is written once. Graph sends
    /// `request-id`; `client-request-id` echoes what the CALLER sent and is therefore
    /// useless for finding anything in Microsoft's logs.
    public func recordFailure(_ response: HTTPURLResponse) {
        recordFailure(
            requestId: response.value(forHTTPHeaderField: "request-id"),
            httpStatus: response.statusCode)
    }

    /// The recent request id, when it can honestly be attributed to this event.
    ///
    /// - Parameter httpStatus: the event's own status. When both the event and the trace
    ///   have one and they disagree, nil is returned, they are different requests.
    public func attributableRequestId(
        httpStatus: Int?,
        now: Date = Date(),
        window: TimeInterval = GraphResponseTracer.attributionWindow
    ) -> String? {
        lock.lock()
        let trace = self.trace
        lock.unlock()

        guard let trace else { return nil }
        guard now.timeIntervalSince(trace.observedAt) <= window else { return nil }
        if let httpStatus, httpStatus != trace.httpStatus { return nil }
        return trace.requestId
    }

    public func clear() {
        lock.lock()
        trace = nil
        lock.unlock()
    }
}

/// Where the sign-in leaves the URL system's code of a token request that failed, for the
/// one Graph call that asked for the token (MASTER-TODO "After 2.1" item 20).
///
/// A silent renewal that dropped during a module read reached the app as
/// `AuthError.underlying` with text only, so the call's record had no code, and the code went
/// to the sign-in manager's last failure alone, which a module's read never reads. `GraphClient`
/// binds one of these around each token request; the sign-in manager, which keeps the
/// allowlisted detail of every failure it meets, notes the code in whichever is bound. A
/// task-local, so a code is never given to a call other than the one whose token request met
/// it, however many reads ask for tokens at once. A number only crosses to the Graph call.
///
/// The sign-in manager notes the failure's whole allowlisted detail too (`detail`), for a
/// caller that records the token request itself: the Mac menu bar app's session line reads
/// it, so it never carries the codes of an earlier request the manager kept for its last
/// failure (C10c, C10b's review R2-1). Nil when no request made in the bound task failed, as
/// when the token request threw before asking Microsoft anything. Forgotten when the sign-in
/// manager begins an attempt of its own in the bound task (`forget`): a prompt, a claims
/// renewal, a sign-in or a switch, as it forgets its last failure then.
public final class TokenRequestNote: @unchecked Sendable {
    @TaskLocal public static var current: TokenRequestNote?

    private let lock = NSLock()
    private var code: Int?
    private var noted: AuthFailureDetail?

    public init() {}

    /// The URL system's code of the token request's failure, or nil when it had none.
    public func noteFailure(urlErrorCode: Int?) {
        lock.lock()
        code = urlErrorCode
        lock.unlock()
    }

    /// The allowlisted detail of the token request's failure, and with it its URL system code.
    public func noteFailure(_ detail: AuthFailureDetail) {
        lock.lock()
        noted = detail
        code = detail.urlErrorCode
        lock.unlock()
    }

    /// An attempt of the sign-in manager's own begins within the bound task (a prompt, a
    /// claims renewal, a sign-in, a switch): what an earlier request of the same task noted is
    /// forgotten, so a prompt that fails before asking Microsoft anything (no
    /// window to present it on) is not read with the silent request's code that came before
    /// it (I1b, R1-1; the rule `KeptAuthFailure.begin` keeps for the manager's last failure,
    /// C2's first review, R1-1).
    public func forget() {
        lock.lock()
        noted = nil
        code = nil
        lock.unlock()
    }

    public var urlErrorCode: Int? {
        lock.lock()
        defer { lock.unlock() }
        return code
    }

    /// The detail noted by `noteFailure(_:)`, or nil when none was.
    public var detail: AuthFailureDetail? {
        lock.lock()
        defer { lock.unlock() }
        return noted
    }
}
