import Foundation
import AuthKit

// Diagnostics for support: enough to debug a customer's failure, structurally incapable
// of capturing a credential.
//
// THE DESIGN PRINCIPLE
//
// Redaction-by-discipline fails eventually. Somebody adds a `details: String` field,
// somebody else passes an error's `localizedDescription` into it, and six months later
// a response body ends up in a support email.
//
// So this module takes the opposite approach: **the diagnostic types cannot represent a
// credential in the first place.** Every field is a typed enum, an Int, a Date, or a
// string drawn from a fixed allowlist. There is no free-text field anywhere in
// `DiagnosticEvent`, and nothing here ever accepts a response body, a header dump, or an
// arbitrary `Error.localizedDescription`.
//
// If a future change needs free text, it needs a new type, and that change should be
// obvious in review, which is the point.
//
// ISOLATION: CredentialKit does NOT import this module. Diagnostics are recorded by the
// APP layer from typed errors, never from inside the credential path.
// `scripts/isolation-check.sh` fails the build if that ever changes. Beyond Foundation it
// depends on AuthKit, and on InventoryKit, TenantPulseKit and PrivilegedAccessKit for the
// error types its outcome mappers read (OutcomeMappers.swift, C10a); each is AuthKit only.

/// What kind of operation failed. Fixed set, no free text.
public enum DiagnosticOperation: String, Sendable, Codable, CaseIterable {
    case signIn
    case tokenSilent
    case tokenInteractive
    case deviceListFirstPage
    case deviceListNextPage
    case credentialMetadata
    case credentialReveal
    case credentialRotate
    case biometricGate
    /// Switching to a customer organization (MSP tiers). Added because that path
    /// cannot be tested by the vendor, the first person to hit a failure is a customer, so
    /// the report has to carry enough to answer them.
    case tenantSwitch
    /// Just-in-time PIM activation. Added because the tenant policy that refuses one is
    /// not reproducible by the vendor, so the Microsoft error code is the only explanation
    /// a customer can hand over.
    case roleActivation
    /// A read through the shared GraphClient (the read-only modules). The endpoint
    /// template says which; the operation stays generic so adding a module does not mean
    /// adding a case here.
    case graphRead
}

/// Why it failed. Mirrors the error taxonomies without carrying their payloads.
public enum DiagnosticOutcome: String, Sendable, Codable, CaseIterable {
    case success
    case consentRequired
    /// A read refused with a claims challenge: the sign-in needed renewing. Its own outcome
    /// since 2026-11-25; before, it was recorded as `consentRequired`.
    case claimsChallenge
    case notAuthorized
    case notFound
    case throttled
    case serviceUnavailable
    case transportError
    case decodeFailure
    case missingIdentifier
    case unsupportedOnPlatform
    case tenantMismatch
    case userCancelled
    case biometricUnavailable
    case biometricFailed
    case unknown
    /// The request itself was rejected, a 4xx that is not an auth problem. Distinct from
    /// `serviceUnavailable` because they lead somewhere completely different: one is our
    /// request being wrong, the other is Microsoft being down. Conflating them sent a
    /// diagnostics reader looking for an outage that was not happening.
    case badRequest
    /// Background work that did not start because the phone had not been unlocked since it
    /// restarted, so nothing protected could be read (loop task 46). Its own outcome because
    /// none of the others says it: a report reader would otherwise look for a sign-in or a
    /// connection problem that never happened.
    case notUnlockedSinceRestart
    /// A switch to a customer organization refused because the organization's own app
    /// registrations are in use, which reach no customer (A3b, recorded since A4). Its own
    /// outcome because nothing was sent to Microsoft: a reader would otherwise look for a
    /// refusal from Microsoft that never happened. The customer is not recorded.
    case customersUnavailable
    /// A sign-in through the organization's own app registrations that the checks refused
    /// (A5b): the person was signed out again before anything was read. Which check refused
    /// is the event's `registrationRefusal`, by kind, with no ID, domain or permission.
    case registrationRefused
}

/// One recorded event. Note what ISN'T here: no device name, no UPN, no serial, no URL,
/// no response body, no free-form message.
public struct DiagnosticEvent: Sendable, Codable, Identifiable {
    public let id: UUID
    public let timestamp: Date
    public let operation: DiagnosticOperation
    public let outcome: DiagnosticOutcome
    /// HTTP status when the failure came from a network call.
    public let httpStatus: Int?
    /// Microsoft Graph's `request-id` header. This is the single most useful field for a
    /// Microsoft support case, and it identifies a REQUEST, not a person or a secret.
    ///
    /// `private(set)` only so `withGraphRequestId` can fill it in at record time, the
    /// recording call sites do not hold the HTTP response. Still sanitised on the way in.
    public private(set) var graphRequestId: String?
    /// Endpoint TEMPLATE, not the real URL, "/directory/deviceLocalCredentials/{id}".
    /// Identifiers are never interpolated in, so a device ID can't leak through here.
    public let endpointTemplate: String?
    /// Platform of the device involved, when relevant. A category, not an identity.
    public let devicePlatform: String?
    /// Milliseconds the operation took, for diagnosing "Graph is slow" reports.
    public let durationMs: Int?

    // Auth failure detail, added after the broker bug proved it necessary. Each
    // is allowlisted here again, independently of whoever produced it: this type does not
    // trust its callers to have sanitised. A description string is deliberately NOT among
    // them, an MSAL description can carry a redirect URL, and a redirect URL can carry an
    // authorization code.

    /// `NSError.code` from the MSAL domain. A number.
    public let msalErrorCode: Int?
    /// Entra error code, `AADSTS` followed by digits, and nothing else. The field Microsoft
    /// support asks for first.
    public let aadErrorCode: String?
    /// RFC 6749 error string such as `invalid_grant`. Lowercase words only.
    public let oauthError: String?
    /// Entra correlation ID. A GUID identifying a request, not a person.
    public let correlationId: String?
    /// Whether the Authenticator broker ANSWERED the request. Not whether it was opened, 
    /// there is no signal for that, and the label says `broker-responded` accordingly.
    public let brokerInvolved: Bool?

    /// Microsoft Graph's own error code, `InvalidRequest`, `RoleAssignmentExists` and so
    /// on. Allowlisted to an identifier shape, so a code passes and the human-readable
    /// message that accompanies it cannot.
    ///
    /// Added after a Graph 400 produced a report that said only "service
    /// unavailable". The status and the code are the whole difference between a report that
    /// answers the question and one that wastes a device cycle guessing.
    public let graphErrorCode: String?

    /// The URL system's own error code when the request failed before any HTTP answer:
    /// -1009 offline, -1005 a dropped connection, -1001 a timeout, -999 a request cut off.
    /// A number in the range `NSURLErrorDomain` uses and nothing else (`urlErrorCodeRange`).
    ///
    /// Added because every one of those was recorded as `transportError` with no detail, so
    /// a report could not say which of them happened. Optional, so an event encoded before
    /// it decodes as one without it.
    public let urlErrorCode: Int?

    /// The codes kept. Every code Apple defines in `NSURLErrorDomain` lies between -1
    /// (unknown) and -3007 (the last of the download decoding codes); the range stops at
    /// -3999 so a code Apple adds in that span is kept. Anything outside it is dropped,
    /// whoever passed it in.
    public static let urlErrorCodeRange: ClosedRange<Int> = -3999...(-1)

    // One failure, one outcome (C2, MASTER-TODO "After 2.1" item 18f, decided by Connor on
    // 2026-12-07). A screen's line for a read is the read's outcome and carries what the
    // shared Graph client saw for the call it failed on; the client's own line for that call
    // points at the screen's (`DiagnosticsRecorder`) instead of counting as a second failure,
    // or as a success when the answer would not decode. Numbers and a flag only.

    /// On the shared Graph client's line for a call: the client's number for that call.
    public let graphCallId: Int?
    /// On a screen's line for a read: the number of the client's call this line is the
    /// outcome of. That call's own line is listed under this one and is not counted.
    public let outcomeOfGraphCall: Int?
    /// On a screen's line for a read whose one failure was more than one call: the numbers
    /// of the other calls it is the outcome of, listed under it as `outcomeOfGraphCall`'s is
    /// and counted nowhere. The line carries `outcomeOfGraphCall`'s status, code and request
    /// id, never these. Nil when there are none, and never set without `outcomeOfGraphCall`.
    /// A session Microsoft ended, heard by one of a card's reads while the read beside it
    /// found nobody signed in (L6).
    public let outcomeOfOtherGraphCalls: [Int]?
    /// False when the call was never sent to Graph: the sign-in refused its token, or its
    /// request for one failed. Nil otherwise. Said as `sent=no`.
    public let sentToGraph: Bool?

    /// On a `registrationRefused` line: which check refused the organization's own app
    /// registrations, by kind (`RegistrationRefusal.diagnosticsKind`), such as `notOwned.write`
    /// or `ownerUnreadable.read.unreachable`. Words joined by dots and nothing else
    /// (`registrationRefusalShape`), so no client ID, tenant ID, domain or permission can ride
    /// in it. Optional, so an event encoded before it decodes as one without it.
    public let registrationRefusal: String?

    /// What `registrationRefusal` may look like: up to three words of letters, joined by dots.
    static let registrationRefusalShape = "^[A-Za-z]{3,40}(\\.[A-Za-z]{3,40}){0,2}$"

    /// True when the read or activation was made on demo data: nothing was sent to Microsoft
    /// and no tenant was involved (C10c, from C10b's review R1-5). Nil otherwise, so a live
    /// event and one encoded before this field read the same. Said as `demo=yes`, and part of
    /// what makes two failures the same kind, so demo and live never group or fold together.
    ///
    /// `private(set)` only so `markedDemo(_:)` can set it on an event a mapper built.
    public private(set) var demo: Bool?

    public init(
        operation: DiagnosticOperation,
        outcome: DiagnosticOutcome,
        httpStatus: Int? = nil,
        graphRequestId: String? = nil,
        endpointTemplate: String? = nil,
        devicePlatform: String? = nil,
        durationMs: Int? = nil,
        msalErrorCode: Int? = nil,
        aadErrorCode: String? = nil,
        oauthError: String? = nil,
        correlationId: String? = nil,
        brokerInvolved: Bool? = nil,
        graphErrorCode: String? = nil,
        urlErrorCode: Int? = nil,
        graphCallId: Int? = nil,
        outcomeOfGraphCall: Int? = nil,
        outcomeOfOtherGraphCalls: [Int] = [],
        sentToGraph: Bool? = nil,
        registrationRefusal: RegistrationRefusal? = nil,
        demo: Bool = false
    ) {
        self.id = UUID()
        self.timestamp = Date()
        self.operation = operation
        self.outcome = outcome
        self.httpStatus = httpStatus
        // A Graph request-id is a GUID; anything else shaped differently is rejected
        // rather than trusted, so a stray value can't ride along in this field.
        self.graphRequestId = Self.sanitizedRequestId(graphRequestId)
        self.endpointTemplate = endpointTemplate
        self.devicePlatform = devicePlatform
        self.durationMs = durationMs
        self.msalErrorCode = msalErrorCode
        self.aadErrorCode = Self.sanitizedShape(aadErrorCode, "^AADSTS[0-9]{4,8}$")
        self.oauthError = Self.sanitizedShape(oauthError, "^[a-z_]{3,40}$")
        self.correlationId = Self.sanitizedRequestId(correlationId)
        self.brokerInvolved = brokerInvolved
        // An identifier, never a sentence: letters, digits and underscores only. Graph puts
        // a prose message next to the code and that message must not ride along.
        self.graphErrorCode = Self.sanitizedShape(graphErrorCode, "^[A-Za-z][A-Za-z0-9_]{2,60}$")
        // A URL system code, never any other number: kept only inside the range.
        self.urlErrorCode = urlErrorCode.flatMap { Self.urlErrorCodeRange.contains($0) ? $0 : nil }
        self.graphCallId = graphCallId
        self.outcomeOfGraphCall = outcomeOfGraphCall
        let others = outcomeOfOtherGraphCalls.filter { $0 != outcomeOfGraphCall }
        self.outcomeOfOtherGraphCalls = outcomeOfGraphCall == nil || others.isEmpty ? nil : others
        // Only ever said when it was not sent.
        self.sentToGraph = sentToGraph == false ? false : nil
        self.registrationRefusal = Self.sanitizedShape(registrationRefusal?.diagnosticsKind, Self.registrationRefusalShape)
        self.demo = demo ? true : nil
    }

    /// A copy marked as made on demo data when `isDemo` is true, with `id` and `timestamp`
    /// preserved; otherwise the event unchanged. For an event a mapper built
    /// (`SignInDiagnostics`, `ActivationDiagnostics`, `GraphDiagnostics`).
    public func markedDemo(_ isDemo: Bool = true) -> DiagnosticEvent {
        guard isDemo else { return self }
        var copy = self
        copy.demo = true
        return copy
    }

    /// The URL system's code for an error that is a `URLError`, or an `NSError` in
    /// `NSURLErrorDomain`, or one that carries either as its underlying error. Nil for any
    /// other error, and for a code outside `urlErrorCodeRange`. Only the number is read: the
    /// error's description and its failing URL are never touched.
    public static func urlErrorCode(of error: Error) -> Int? {
        let code: Int?
        if let url = error as? URLError {
            code = url.code.rawValue
        } else {
            let ns = error as NSError
            if ns.domain == NSURLErrorDomain {
                code = ns.code
            } else if let underlying = ns.userInfo[NSUnderlyingErrorKey] as? NSError,
                      underlying.domain == NSURLErrorDomain {
                code = underlying.code
            } else {
                code = nil
            }
        }
        return code.flatMap { urlErrorCodeRange.contains($0) ? $0 : nil }
    }

    /// Every client call this line is the outcome of: `outcomeOfGraphCall`, then
    /// `outcomeOfOtherGraphCalls`.
    var namedGraphCalls: [Int] {
        (outcomeOfGraphCall.map { [$0] } ?? []) + (outcomeOfOtherGraphCalls ?? [])
    }

    /// A copy carrying a Graph request id, with `id` and `timestamp` preserved.
    ///
    /// Sanitised again here rather than trusted: this type does not rely on its callers
    /// having checked, and the tracer reads a value straight off an HTTP header.
    func withGraphRequestId(_ requestId: String) -> DiagnosticEvent {
        var copy = self
        copy.graphRequestId = Self.sanitizedRequestId(requestId)
        return copy
    }

    /// Keeps a value only if it matches the given shape exactly. Anything else becomes nil.
    static func sanitizedShape(_ raw: String?, _ pattern: String) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return trimmed.range(of: pattern, options: .regularExpression) != nil ? trimmed : nil
    }

    /// Accepts only GUID-shaped strings. Anything else becomes nil.
    static func sanitizedRequestId(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let trimmed = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let pattern = "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
        guard trimmed.range(of: pattern, options: .regularExpression) != nil else { return nil }
        return trimmed
    }

    /// One line for the exported report.
    public var reportLine: String {
        line(saying: outcome.rawValue)
    }

    /// The line for a client's call whose outcome is the line marked `marker` (`F1`, `S2`):
    /// the same fields, with `call-for=<marker>` where the outcome would be, so it reads as
    /// that line's call and not as an outcome of its own.
    public func callLine(outcomeOn marker: String) -> String {
        line(saying: "call-for=" + marker)
    }

    /// The line for a run of `count` events identical to this one, the newest
    /// (`DiagnosticReportText.FoldKey`): the first and last times and the count where the
    /// time would be, then this event's fields, so its duration and request identifiers are
    /// the newest's. "2026-12-09T08:10:00Z to 2026-12-09T14:55:00Z, 212 times  tokenSilent ...".
    func foldedLine(count: Int, first: Date) -> String {
        let formatter = ISO8601DateFormatter()
        let span = formatter.string(from: first) + " to " + formatter.string(from: timestamp) + ", \(count) times"
        return line(saying: outcome.rawValue, time: span)
    }

    private func line(saying outcomeToken: String, time: String? = nil) -> String {
        let time = time ?? ISO8601DateFormatter().string(from: timestamp)
        var parts = ["\(time)", operation.rawValue, outcomeToken]
        if let httpStatus { parts.append("http=\(httpStatus)") }
        if let urlErrorCode { parts.append("urlError=\(urlErrorCode)") }
        if sentToGraph == false { parts.append("sent=no") }
        if let endpointTemplate { parts.append("endpoint=\(endpointTemplate)") }
        if let devicePlatform { parts.append("platform=\(devicePlatform)") }
        if let durationMs { parts.append("ms=\(durationMs)") }
        if let graphRequestId { parts.append("graph-request-id=\(graphRequestId)") }
        if let msalErrorCode { parts.append("msal=\(msalErrorCode)") }
        if let aadErrorCode { parts.append("aad=\(aadErrorCode)") }
        if let oauthError { parts.append("oauth=\(oauthError)") }
        if let brokerInvolved { parts.append("broker-responded=\(brokerInvolved ? "yes" : "no")") }
        if let correlationId { parts.append("correlation-id=\(correlationId)") }
        if let graphErrorCode { parts.append("graph-error=\(graphErrorCode)") }
        if let registrationRefusal { parts.append("refused=\(registrationRefusal)") }
        if demo == true { parts.append("demo=yes") }
        return parts.joined(separator: "  ")
    }
}

/// Environment facts that help triage, gathered once.
public struct DiagnosticEnvironment: Sendable, Codable {
    public let appVersion: String
    public let buildNumber: String
    public let osVersion: String
    public let deviceModel: String
    /// The signed-in TENANT id, included only when the user opts in on export. It
    /// identifies the customer organization, so it is their choice to share, and it is
    /// what lets Microsoft support correlate an audit log.
    public let tenantId: String?
    /// Whose app registrations the app signs in through, by kind only (A3). Nil leaves the
    /// line out.
    public let registrations: DiagnosticRegistrations?

    public init(appVersion: String, buildNumber: String, osVersion: String, deviceModel: String, tenantId: String?,
                registrations: DiagnosticRegistrations? = nil) {
        self.appVersion = appVersion
        self.buildNumber = buildNumber
        self.osVersion = osVersion
        self.deviceModel = deviceModel
        self.tenantId = tenantId
        self.registrations = registrations
    }
}

/// Whose app registrations are in use, for the report: Kainor's, or the organization's from
/// managed configuration or saved in the app; why the organization's managed `signIn.` keys
/// are not used, when they are not; and whether a change waits for a sign-out (A3). Kinds
/// only: no tenant or client ID has anywhere to go, so none can reach the report.
public struct DiagnosticRegistrations: Sendable, Codable, Equatable {

    public enum InUse: String, Sendable, Codable, Equatable {
        case kainors
        case organizationsManaged
        case organizationsSaved
    }

    /// Why the managed keys are not used, by kind.
    public enum Refused: String, Sendable, Codable, Equatable {
        case tenantMissing
        case tenantNotRecognized
        case readAppMissing
        case readAppNotGUID
        case writeAppNotGUID
        case writeAppSameAsRead
        case appProtectionAppNotGUID
        case appProtectionAppSameAsAnother
        case clashWithTenantPin
        case policiesDisagree
    }

    public let inUse: InUse
    public let managedRefused: Refused?
    /// The configuration wanted is not the one in use yet: the app signs out and empties
    /// every cache before it changes.
    public let changeWaiting: Bool

    public init(inUse: InUse, managedRefused: Refused?, changeWaiting: Bool) {
        self.inUse = inUse
        self.managedRefused = managedRefused
        self.changeWaiting = changeWaiting
    }

    /// From the source every request uses, what the management channel says, and the source
    /// wanted now.
    public init(inUse: RegistrationSource, managed: ManagedSignIn, wanted: RegistrationSource) {
        switch inUse.organization?.origin {
        case nil: self.inUse = .kainors
        case .managedConfiguration: self.inUse = .organizationsManaged
        case .enteredInApp: self.inUse = .organizationsSaved
        }
        if case .refused(let refusal) = managed {
            switch refusal {
            case .invalid(.tenantMissing): managedRefused = .tenantMissing
            case .invalid(.tenantNotRecognized): managedRefused = .tenantNotRecognized
            case .invalid(.readClientIdMissing): managedRefused = .readAppMissing
            case .invalid(.readClientIdNotGUID): managedRefused = .readAppNotGUID
            case .invalid(.writeClientIdNotGUID): managedRefused = .writeAppNotGUID
            case .invalid(.writeClientIdSameAsRead): managedRefused = .writeAppSameAsRead
            case .invalid(.appProtectionClientIdNotGUID): managedRefused = .appProtectionAppNotGUID
            case .invalid(.appProtectionClientIdSameAsAnother): managedRefused = .appProtectionAppSameAsAnother
            case .clashesWithTenantPin: managedRefused = .clashWithTenantPin
            case .settingsDisagree: managedRefused = .policiesDisagree
            }
        } else {
            managedRefused = nil
        }
        changeWaiting = inUse != wanted
    }

    /// The report's lines, in fixed words.
    public var reportLines: [String] {
        var lines: [String]
        switch inUse {
        case .kainors: lines = ["App registrations: Kainor's"]
        case .organizationsManaged: lines = ["App registrations: the organization's (managed)"]
        case .organizationsSaved: lines = ["App registrations: the organization's (saved)"]
        }
        if let managedRefused {
            let why: String
            switch managedRefused {
            case .tenantMissing: why = "tenant missing"
            case .tenantNotRecognized: why = "tenant not recognized"
            case .readAppMissing: why = "read app missing"
            case .readAppNotGUID: why = "read app not a GUID"
            case .writeAppNotGUID: why = "write app not a GUID"
            case .writeAppSameAsRead: why = "write app is the read app"
            case .appProtectionAppNotGUID: why = "app protection app not a GUID"
            case .appProtectionAppSameAsAnother: why = "app protection app is the read or write app"
            case .clashWithTenantPin: why = "clash with tenant pin"
            case .policiesDisagree: why = "policies disagree"
            }
            lines.append("App registrations from managed configuration refused: " + why)
        }
        if changeWaiting { lines.append("App registrations: a change waits for sign-out") }
        return lines
    }
}

/// In-memory ring buffer of recent events.
///
/// Not persisted, on purpose. Writing diagnostics to disk would create a file that
/// outlives the app session and could be swept up by a backup or a file-sharing
/// mistake. The cost is that a crash loses the log and the user has to reproduce the
/// problem before exporting, an acceptable trade for a tool that handles administrator
/// credentials.
///
/// Failures and successes are kept in rings of their own. Every Graph call is recorded,
/// so one busy screen (a person's groups, a Tenant Pulse load beside the watch's glance)
/// made hundreds of successes, and in a single ring they pushed out the failure somebody
/// was trying to report.
///
/// A full ring folds repeats before it lets anything go (C10c, decided by Connor
/// 2026-12-09, from C10b's review R1-4): when an event arrives at a full ring, the oldest
/// two neighbours in it that are identical (`DiagnosticReportText.FoldKey`) become one
/// entry, the newer of the two with the count of both and the older's first time, and only
/// a ring with no such pair drops its oldest entry. So a long run of one failure keeps its
/// count and first time and does not push an older, different failure out. Until a ring is
/// full it keeps each event as its own entry, as before.
public actor DiagnosticsRecorder {
    public static let shared = DiagnosticsRecorder()

    /// Each entry with the order it was recorded in, which merging the two rings goes by. An
    /// entry is one event, or, once its ring has been full, a run of identical ones folded
    /// into the newest (`foldOrDropOldest`).
    private var failures: [(order: Int, entry: DiagnosticReportText.Entry)] = []
    private var successes: [(order: Int, entry: DiagnosticReportText.Entry)] = []
    private var recorded = 0
    /// The client's lines for calls whose outcome is a screen's line, by that line's id,
    /// listed under it and counted nowhere (C2, item 18f).
    private var callsOf: [UUID: [DiagnosticEvent]] = [:]
    /// A screen's line, by the call number it named, until the client's line for that call
    /// arrives: the two are recorded from different tasks, in either order.
    private var claimedBy: [Int: UUID] = [:]
    private let failureCapacity: Int
    private let successCapacity: Int

    public init(failureCapacity: Int = 150, successCapacity: Int = 50) {
        self.failureCapacity = max(10, failureCapacity)
        self.successCapacity = max(10, successCapacity)
    }

    /// The same size for both rings.
    public init(capacity: Int) {
        self.init(failureCapacity: capacity, successCapacity: capacity)
    }

    public func record(_ event: DiagnosticEvent) {
        let event = Self.withGraphRequestId(event)
        // The client's line for a call a screen's line already named goes under that line.
        if let call = event.graphCallId, let owner = claimedBy.removeValue(forKey: call) {
            callsOf[owner, default: []].append(event)
            return
        }
        // A screen's line for a call whose own line is already here takes it out of the
        // rings and lists it under itself; otherwise it waits for it.
        for call in event.namedGraphCalls {
            if let index = failures.firstIndex(where: { $0.entry.event.graphCallId == call }) {
                callsOf[event.id, default: []].append(failures.remove(at: index).entry.event)
            } else if let index = successes.firstIndex(where: { $0.entry.event.graphCallId == call }) {
                callsOf[event.id, default: []].append(successes.remove(at: index).entry.event)
            } else {
                claimedBy[call] = event.id
            }
        }
        recorded += 1
        let entry = DiagnosticReportText.Entry(event: event, count: 1, first: event.timestamp)
        if event.outcome == .success {
            successes.append((recorded, entry))
            while successes.count > successCapacity { foldOrDropOldest(&successes) }
        } else {
            failures.append((recorded, entry))
            while failures.count > failureCapacity { foldOrDropOldest(&failures) }
        }
    }

    /// Makes a ring one entry shorter: the oldest two neighbours that are identical
    /// (`DiagnosticReportText.FoldKey`) become one, the newer with both counts and the
    /// older's first time; with no such pair, the oldest entry goes.
    private func foldOrDropOldest(_ ring: inout [(order: Int, entry: DiagnosticReportText.Entry)]) {
        var previous = ring.first.flatMap { DiagnosticReportText.FoldKey($0.entry.event) }
        for index in ring.indices.dropFirst() {
            let key = DiagnosticReportText.FoldKey(ring[index].entry.event)
            if let key, key == previous {
                let older = ring[index - 1].entry
                let newer = ring[index].entry
                ring[index].entry = DiagnosticReportText.Entry(event: newer.event, count: older.count + newer.count,
                                                               first: older.first)
                forget([older.event])
                ring.remove(at: index - 1)
                return
            }
            previous = key
        }
        forget([ring[0].entry.event])
        ring.removeFirst()
    }

    /// Lines leaving a ring take their calls, and their claims on calls not yet heard, with
    /// them.
    private func forget(_ events: [DiagnosticEvent]) {
        for event in events {
            callsOf[event.id] = nil
            for call in event.namedGraphCalls where claimedBy[call] == event.id { claimedBy[call] = nil }
        }
    }

    /// The client's lines listed under the line with `id`: the calls it is the outcome of.
    public func calls(under id: UUID) -> [DiagnosticEvent] {
        callsOf[id] ?? []
    }

    /// Attaches Graph's `request-id` to a failure that did not carry one.
    ///
    /// **Filled here rather than at every call site**, because there are a dozen of them and
    /// none of them holds the HTTP response by the time it records anything, the typed
    /// errors deliberately do not carry a diagnostics payload. `GraphResponseTracer` explains
    /// the side channel.
    ///
    /// Attribution is conservative on purpose. A last-seen box cannot PROVE the id belongs to
    /// this event, so the trace must be recent and its status must agree; anything less
    /// certain is dropped. Putting a misleading request id in front of Microsoft support is
    /// worse than putting none, because they will go and look it up.
    ///
    /// Not for a line that names a client's call, as the client's own or as a screen's that
    /// carries it: the call's own request id, or its lack of one, is the call's (C2). Nor for
    /// a demo line, which sent nothing to Graph: a live call's id would be someone else's.
    static func withGraphRequestId(_ event: DiagnosticEvent) -> DiagnosticEvent {
        guard event.graphRequestId == nil, event.outcome != .success,
              event.graphCallId == nil, event.outcomeOfGraphCall == nil, event.demo == nil,
              let requestId = GraphResponseTracer.shared
                  .attributableRequestId(httpStatus: event.httpStatus)
        else { return event }
        return event.withGraphRequestId(requestId)
    }

    /// Convenience for the common call site.
    public func record(
        _ operation: DiagnosticOperation,
        _ outcome: DiagnosticOutcome,
        httpStatus: Int? = nil,
        graphRequestId: String? = nil,
        endpointTemplate: String? = nil,
        devicePlatform: String? = nil,
        durationMs: Int? = nil,
        urlErrorCode: Int? = nil,
        demo: Bool = false
    ) {
        record(DiagnosticEvent(
            operation: operation,
            outcome: outcome,
            httpStatus: httpStatus,
            graphRequestId: graphRequestId,
            endpointTemplate: endpointTemplate,
            devicePlatform: devicePlatform,
            durationMs: durationMs,
            urlErrorCode: urlErrorCode,
            demo: demo
        ))
    }

    /// Both rings, oldest first. Each ring is already in order, so this merges them. One event
    /// for each entry: a run a full ring folded is its newest event.
    public func recentEvents() -> [DiagnosticEvent] {
        var merged: [DiagnosticEvent] = []
        merged.reserveCapacity(failures.count + successes.count)
        var f = 0
        var s = 0
        while f < failures.count || s < successes.count {
            if s == successes.count || (f < failures.count && failures[f].order < successes[s].order) {
                merged.append(failures[f].entry.event)
                f += 1
            } else {
                merged.append(successes[s].entry.event)
                s += 1
            }
        }
        return merged
    }

    public func clear() {
        failures.removeAll()
        successes.removeAll()
        callsOf.removeAll()
        claimedBy.removeAll()
    }

    /// Builds the text a user shares with support. Every line is assembled from typed
    /// fields, so there is no path by which arbitrary text enters the report.
    ///
    /// `foldingRepeats` (C10c, decided by Connor 2026-12-09): identical events in a row in the
    /// failures, or in the successes, are listed as one entry with the count and the first and
    /// last time (`DiagnosticReportText.folded(newestFirst:)`), and the entry counts as one
    /// entry where the email trims. The summary and the heading count each event, those a
    /// full ring folded included, and the heading says how many lines the list shows them in
    /// when that is fewer (C10d). On for every caller, so the phone and the Mac read the same; `false` lists
    /// each entry the rings hold on its own line, a run a full ring folded still as one.
    public func buildReport(environment: DiagnosticEnvironment, includeTenantId: Bool,
                            foldingRepeats: Bool = true) -> String {
        var lines: [String] = []
        lines.append("TenantKeep On-Call diagnostic report")
        lines.append("Generated: \(ISO8601DateFormatter().string(from: Date()))")
        lines.append("")
        lines.append("App: \(environment.appVersion) (\(environment.buildNumber))")
        lines.append("OS: \(environment.osVersion)")
        lines.append("Device: \(environment.deviceModel)")
        if includeTenantId, let tenantId = environment.tenantId {
            lines.append("Tenant: \(tenantId)")
        } else {
            lines.append("Tenant: not included")
        }
        lines.append(contentsOf: environment.registrations?.reportLines ?? [])
        lines.append("")
        lines.append(DiagnosticReportText.safetySentence)
        lines.append("")
        // The failure summary comes before any event line. A mail app that clips the body
        // keeps the top, and the failures are what support needs.
        let newestFailuresFirst = failures.reversed().map(\.entry)
        let newestSuccessesFirst = successes.reversed().map(\.entry)
        lines.append(contentsOf: DiagnosticReportText.failureSummary(newestFirst: newestFailuresFirst))
        lines.append("")
        // What the lists show: one line for each entry, after the report's own fold.
        let failureList = foldingRepeats ? DiagnosticReportText.folded(newestFirst: newestFailuresFirst) : newestFailuresFirst
        let successList = foldingRepeats ? DiagnosticReportText.folded(newestFirst: newestSuccessesFirst) : newestSuccessesFirst
        lines.append("\(DiagnosticReportText.heading) Recent events: \(Self.held(failureList, "failures", failureCapacity)), \(Self.held(successList, "successes", successCapacity)) \(DiagnosticReportText.heading)")
        if failures.isEmpty && successes.isEmpty {
            lines.append(DiagnosticReportText.noneRecorded)
        }
        if !failureList.isEmpty {
            lines.append(DiagnosticReportText.failuresHeading)
            lines.append(contentsOf: eventLines(failureList, prefix: "F"))
        }
        if !successList.isEmpty {
            lines.append(DiagnosticReportText.successesHeading)
            lines.append(contentsOf: eventLines(successList, prefix: "S"))
        }
        return lines.joined(separator: "\n")
    }

    /// The heading's words for one list, counting what the list below it shows (C10d, C10c-b's
    /// review R3-4): the events, and the lines they are listed in when that is fewer, as when
    /// repeats are folded. "3 failures of max 150" when each event is a line of its own, and
    /// "213 failures in 2 lines of max 150" when 213 are listed in two lines. The max is the
    /// ring's size, which also bounds the lines: a ring keeps at most that many entries, and
    /// the list never has more lines than the ring has entries.
    private static func held(_ listed: [DiagnosticReportText.Entry], _ word: String, _ capacity: Int) -> String {
        DiagnosticReportText.held(events: listed.reduce(0) { $0 + $1.count }, lines: listed.count, word, capacity)
    }

    /// One list's lines, newest first, each marked `[F1]` or `[S1]` with the client's call
    /// lines under it; a folded run is one entry with one marker.
    private func eventLines(_ entries: [DiagnosticReportText.Entry], prefix: String) -> [String] {
        var lines: [String] = []
        for (index, entry) in entries.enumerated() {
            let marker = prefix + "\(index + 1)"
            let text = entry.count > 1 ? entry.event.foldedLine(count: entry.count, first: entry.first) : entry.event.reportLine
            lines.append("[" + marker + "] " + text)
            lines.append(contentsOf: callLines(under: entry.event, marker: marker))
        }
        return lines
    }

    /// The client's lines for the calls `event` is the outcome of, each marked `[>F1]` (or
    /// the event's own marker) and saying `call-for=F1` where an outcome would be.
    private func callLines(under event: DiagnosticEvent, marker: String) -> [String] {
        calls(under: event.id).map { DiagnosticReportText.callMarkerStart + marker + "] " + $0.callLine(outcomeOn: marker) }
    }
}

// MARK: - report text

/// The shape of the report's text, and the two things done to it on the way to an email.
///
/// MARKERS. Every summary and event line starts with a bracketed marker: `[G1]` for a
/// failure group, `[F1]` for a failure, `[S1]` for a success, and headings sit between
/// `==`. A mail app that drops the line breaks runs the lines together, and the markers
/// still show where each entry starts and whether it is a failure or a success. Square
/// brackets and `==` never occur in a typed field (endpoint templates use braces, codes are
/// letters, digits and underscores), so a marker cannot be mistaken for part of a value.
/// The number also says how far down the list an entry was.
///
/// Every line here is built from typed fields and fixed words, like the rest of the report.
public enum DiagnosticReportText {

    /// Wraps a heading on both sides.
    public static let heading = "=="
    public static let failuresHeading = "== Failures, newest first =="
    public static let successesHeading = "== Successes, newest first =="
    public static let noneRecorded = "(none recorded this session)"
    /// How a client's call line listed under the line it is the outcome of starts: `[>F1]`.
    /// Not `[F` or `[S`, so nothing counts it as an event of its own.
    public static let callMarkerStart = "[>"

    /// How many failure groups the summary names before it says how many more there are.
    public static let summaryGroupLimit = 5

    /// The iPhone's control for the whole report, which a trimmed email body names unless it
    /// is given another (`trimmedForEmail(_:eventLimit:fullReportAction:)`).
    public static let phoneFullReportAction = "Share full report"

    /// The line the emailed body starts with, for the sender to answer.
    public static let emailQuestion = "What were you doing? Write it here:"

    /// The sentence under the report's header that says what the report cannot contain.
    public static let safetySentence = "This report contains no passwords, recovery keys, usernames, device names, or response data. It lists operation outcomes and Microsoft Graph request identifiers only."

    /// What identifies a kind of failure. The outcome is part of it as well as the fields
    /// support reads, because two failures with the same status can be different problems
    /// (a claims challenge and a refusal are both a 401).
    struct FailureKey: Hashable {
        let operation: DiagnosticOperation
        let outcome: DiagnosticOutcome
        let httpStatus: Int?
        let urlErrorCode: Int?
        let endpointTemplate: String?
        let graphErrorCode: String?
        let aadErrorCode: String?
        let msalErrorCode: Int?
        let oauthError: String?
        let sentToGraph: Bool?
        let registrationRefusal: String?
        let demo: Bool?

        init(_ event: DiagnosticEvent) {
            operation = event.operation
            outcome = event.outcome
            httpStatus = event.httpStatus
            urlErrorCode = event.urlErrorCode
            endpointTemplate = event.endpointTemplate
            graphErrorCode = event.graphErrorCode
            aadErrorCode = event.aadErrorCode
            msalErrorCode = event.msalErrorCode
            oauthError = event.oauthError
            sentToGraph = event.sentToGraph
            registrationRefusal = event.registrationRefusal
            demo = event.demo
        }

        var description: String {
            var parts = [operation.rawValue, outcome.rawValue]
            if let httpStatus { parts.append("http=\(httpStatus)") }
            if let urlErrorCode { parts.append("urlError=\(urlErrorCode)") }
            if sentToGraph == false { parts.append("sent=no") }
            if let endpointTemplate { parts.append("endpoint=\(endpointTemplate)") }
            if let graphErrorCode { parts.append("graph-error=\(graphErrorCode)") }
            if let aadErrorCode { parts.append("aad=\(aadErrorCode)") }
            if let msalErrorCode { parts.append("msal=\(msalErrorCode)") }
            if let oauthError { parts.append("oauth=\(oauthError)") }
            if let registrationRefusal { parts.append("refused=\(registrationRefusal)") }
            if demo == true { parts.append("demo=yes") }
            return parts.joined(separator: "  ")
        }
    }

    // MARK: folding repeats (C10c, decided by Connor 2026-12-09)

    /// What makes two events identical, for folding: the same kind (operation, endpoint
    /// template, device platform, demo or not), the same outcome, and the same codes (HTTP
    /// status, URL system code, Graph's code, the Entra, MSAL and OAuth codes, whether it was
    /// sent, whether the broker answered, the registration refusal). Only the time, the
    /// duration, Graph's request id and the correlation ID may differ, and the entry shows the
    /// newest's.
    ///
    /// An event that names a client's call, as the call's own line or as the outcome of one,
    /// is never folded: the call lines listed under it belong to it alone (C2).
    struct FoldKey: Hashable {
        let failure: FailureKey
        let devicePlatform: String?
        let brokerInvolved: Bool?

        /// Nil for an event that is never folded.
        init?(_ event: DiagnosticEvent) {
            guard event.graphCallId == nil, event.namedGraphCalls.isEmpty else { return nil }
            failure = FailureKey(event)
            devicePlatform = event.devicePlatform
            brokerInvolved = event.brokerInvolved
        }
    }

    /// One entry in an event list: an event, or a run of `count` identical ones of which
    /// `event` is the newest and `first` the oldest one's time.
    struct Entry {
        let event: DiagnosticEvent
        let count: Int
        let first: Date
    }

    /// `newestFirst` with each run of identical events in a row (`FoldKey`) made one entry.
    /// "In a row" means next to each other in this list: the report lists failures and
    /// successes apart, so a success between two identical failures does not part them, and
    /// any different failure does. Older, different events stay as they are. An entry a full
    /// ring already folded brings its count and first time into the run.
    static func folded(newestFirst given: [Entry]) -> [Entry] {
        var entries: [Entry] = []
        var runKey: FoldKey?
        for entry in given {
            let key = FoldKey(entry.event)
            if let key, key == runKey, let last = entries.last {
                entries[entries.count - 1] = Entry(event: last.event, count: last.count + entry.count, first: entry.first)
            } else {
                entries.append(entry)
            }
            runKey = key
        }
        return entries
    }

    /// The failure summary: a heading with the count, then one line for each kind of
    /// failure with its count and the time of its newest occurrence, most frequent first.
    /// `newestFirst` is the failures with the most recent first; an entry a full ring folded
    /// counts as its count.
    static func failureSummary(newestFirst entries: [Entry]) -> [String] {
        guard !entries.isEmpty else {
            return ["\(heading) Failure summary: no failures recorded this session \(heading)"]
        }
        // Grouped in the order of each kind's newest occurrence, so a tie in count puts the
        // more recent kind first.
        var order: [FailureKey] = []
        var counts: [FailureKey: Int] = [:]
        var newest: [FailureKey: Date] = [:]
        for entry in entries {
            let key = FailureKey(entry.event)
            if counts[key] == nil {
                order.append(key)
                newest[key] = entry.event.timestamp
            }
            counts[key, default: 0] += entry.count
        }
        let total = entries.reduce(0) { $0 + $1.count }
        let ranked = order.enumerated()
            .sorted { lhs, rhs in
                let l = counts[lhs.element] ?? 0
                let r = counts[rhs.element] ?? 0
                return l != r ? l > r : lhs.offset < rhs.offset
            }
            .map(\.element)

        let failureWord = total == 1 ? "failure" : "failures"
        let groupWord = ranked.count == 1 ? "kind" : "kinds"
        var lines = ["\(heading) Failure summary: \(total) \(failureWord) of \(ranked.count) \(groupWord), most frequent first \(heading)"]
        let formatter = ISO8601DateFormatter()
        for (index, key) in ranked.prefix(summaryGroupLimit).enumerated() {
            let count = counts[key] ?? 0
            let time = newest[key].map { formatter.string(from: $0) } ?? "unknown"
            lines.append("[G\(index + 1)] \(count)x  \(key.description)  newest=\(time)")
        }
        let rest = ranked.dropFirst(summaryGroupLimit)
        if !rest.isEmpty {
            let restCount = rest.reduce(0) { $0 + (counts[$1] ?? 0) }
            let restWord = restCount == 1 ? "failure" : "failures"
            lines.append("[G+] and \(rest.count) more \(rest.count == 1 ? "kind" : "kinds") (\(restCount) \(restWord))")
        }
        return lines
    }

    /// A `mailto:` link with the subject and body percent-encoded. `URLComponents` leaves
    /// `?` and `+` raw in a query value, and RFC 6068 does not allow either raw in a mailto
    /// body: a raw `?` (the question the email starts with, or an endpoint template with a
    /// query) can end the body early in a mail app that splits on it, and some apps read a
    /// raw `+` as a space. So everything but RFC 3986's unreserved characters is encoded.
    public static func mailtoURL(address: String, subject: String, body: String) -> URL? {
        var allowed = CharacterSet()
        allowed.insert(charactersIn: "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-._~")
        guard let encodedSubject = subject.addingPercentEncoding(withAllowedCharacters: allowed),
              let encodedBody = body.addingPercentEncoding(withAllowedCharacters: allowed) else {
            return nil
        }
        var comps = URLComponents()
        comps.scheme = "mailto"
        comps.path = address
        comps.percentEncodedQuery = "subject=" + encodedSubject + "&body=" + encodedBody
        return comps.url
    }

    /// The body for the email path: the question for the sender, a blank line, then the
    /// report trimmed to fit a mailto link, with the failure summary moved above the safety
    /// sentence and its group lines without their newest times. The shared report, the
    /// preview and the file keep the report's own order and the times.
    ///
    /// `fullReportAction` is the name of the control that gives the whole report, which the
    /// trimmed line tells the reader to use: the iPhone's Share full report button by default,
    /// the Mac's Copy Diagnostic Report menu item (C10c, C10b's review R2-2).
    public static func emailBody(fromFullReport full: String, eventLimit: Int,
                                 fullReportAction: String = phoneFullReportAction) -> String {
        emailQuestion + "\n\n" + summaryWithoutNewestTimes(summaryBeforeSafetySentence(
            trimmedForEmail(full, eventLimit: eventLimit, fullReportAction: fullReportAction)))
    }

    /// Drops `  newest=<time>` from each summary group line. A mail app that clips the body
    /// keeps its start, and the 29 characters each time takes would push the last kind's
    /// codes past the cut; the event lines below still carry every time. Only lines that
    /// start with a group marker change.
    static func summaryWithoutNewestTimes(_ report: String) -> String {
        report.split(separator: "\n", omittingEmptySubsequences: false)
            .map { line -> String in
                guard line.hasPrefix("[G"),
                      let newest = line.range(of: "  newest=", options: .backwards) else {
                    return String(line)
                }
                return String(line[..<newest.lowerBound])
            }
            .joined(separator: "\n")
    }

    /// Swaps the safety sentence and the failure summary, so the summary follows the header
    /// lines straight away. A mail app that clips the body keeps its start, and the 180 or so
    /// characters of the sentence would otherwise push the last failure kinds past the cut.
    /// The sentence is kept word for word, below the summary and above the events. A report
    /// without either part is returned unchanged.
    static func summaryBeforeSafetySentence(_ report: String) -> String {
        let lines = report.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        guard let sentence = lines.firstIndex(of: safetySentence),
              let summaryStart = lines.firstIndex(where: { $0.hasPrefix("\(heading) Failure summary") }),
              summaryStart > sentence else {
            return report
        }
        var summaryEnd = summaryStart
        while summaryEnd + 1 < lines.count, lines[summaryEnd + 1].hasPrefix("[G") {
            summaryEnd += 1
        }
        var out = Array(lines[..<sentence])
        out.append(contentsOf: lines[summaryStart...summaryEnd])
        out.append(contentsOf: lines[(sentence + 1)..<summaryStart])
        out.append(safetySentence)
        out.append(contentsOf: lines[(summaryEnd + 1)...])
        return out.joined(separator: "\n")
    }

    /// One list's words in the "Recent events" heading: "3 failures of max 150" when each
    /// event is a line of its own, "213 failures in 2 lines of max 150" when the events are
    /// listed in fewer lines (`DiagnosticsRecorder.buildReport`, and the trimmed email's
    /// heading, `trimmedForEmail`).
    static func held(events: Int, lines: Int, _ word: String, _ capacity: Int) -> String {
        let lineWord = lines == 1 ? "line" : "lines"
        return events == lines
            ? "\(events) \(word) of max \(capacity)"
            : "\(events) \(word) in \(lines) \(lineWord) of max \(capacity)"
    }

    /// The "Recent events" heading of a trimmed email body, counting what the body carries:
    /// the events kept and the lines they are in, each list under its ring's size as the full
    /// report's heading gives it (C10d R1-4). The trimmed line below it says how many there
    /// were in all. The heading as it was when its sizes cannot be read.
    static func trimmedHeading(_ full: String, failures: (events: Int, lines: Int),
                               successes: (events: Int, lines: Int)) -> String {
        let capacities = full.components(separatedBy: " of max ").dropFirst().compactMap { rest in
            Int(rest.prefix { $0.isNumber })
        }
        guard capacities.count == 2 else { return full }
        return "\(heading) Recent events: "
            + held(events: failures.events, lines: failures.lines, "failures", capacities[0]) + ", "
            + held(events: successes.events, lines: successes.lines, "successes", capacities[1]) + " \(heading)"
    }

    /// The number of events an event line stands for: the count of a folded run
    /// (`DiagnosticEvent.foldedLine`, "[F1] <first> to <last>, 212 times  ..."), otherwise one.
    static func foldedCount(of line: String) -> Int {
        guard let close = line.firstIndex(of: "]") else { return 1 }
        let afterMarker = line[line.index(after: close)...].dropFirst()
        guard let time = afterMarker.components(separatedBy: "  ").first,
              time.contains(" to "), time.hasSuffix(" times"),
              let comma = time.range(of: ", ", options: .backwards),
              let count = Int(time[comma.upperBound...].dropLast(" times".count)) else { return 1 }
        return count
    }

    /// Trims a report to `eventLimit` entries (a folded run is one), failures before
    /// successes and each newest first, and says plainly what it left out, counted in events
    /// as the heading counts them, so nobody reading it assumes they have the whole picture.
    /// The "Recent events" heading counts the events and lines the trimmed body carries
    /// (`trimmedHeading`); the trimmed line says how many the full report holds.
    /// The header, the summary and anything after the events (the app adds the last sign-in
    /// failure and configuration clashes there) are kept whole.
    /// `fullReportAction` is named in that line, as in `emailBody`.
    public static func trimmedForEmail(_ full: String, eventLimit: Int,
                                       fullReportAction: String = phoneFullReportAction) -> String {
        let lines = full.split(separator: "\n", omittingEmptySubsequences: false).map(String.init)
        guard let eventsHeaderIndex = lines.firstIndex(where: { $0.hasPrefix("\(heading) Recent events") }) else {
            return full
        }
        // Each entry is an event line with the client's call lines listed under it, which go
        // where it goes and are not counted as events (C2).
        var failureLines: [[String]] = []
        var successLines: [[String]] = []
        var lastWasFailure = true
        var tailStart = lines.count
        for index in (eventsHeaderIndex + 1)..<lines.count {
            let line = lines[index]
            if line.hasPrefix("[F") {
                failureLines.append([line])
                lastWasFailure = true
            } else if line.hasPrefix("[S") {
                successLines.append([line])
                lastWasFailure = false
            } else if line.hasPrefix(callMarkerStart), lastWasFailure, !failureLines.isEmpty {
                failureLines[failureLines.count - 1].append(line)
            } else if line.hasPrefix(callMarkerStart), !lastWasFailure, !successLines.isEmpty {
                successLines[successLines.count - 1].append(line)
            } else if line == failuresHeading || line == successesHeading || line == noneRecorded {
                continue
            } else {
                tailStart = index
                break
            }
        }
        let total = failureLines.count + successLines.count
        let limit = max(0, eventLimit)
        guard total > limit else { return full }

        let keptFailures = failureLines.prefix(limit)
        let keptSuccesses = successLines.prefix(limit - keptFailures.count)

        // Counted in events, as the heading counts them: a folded entry is its count (C10c R1-2).
        func events(_ entries: some Sequence<[String]>) -> Int {
            entries.reduce(0) { $0 + foldedCount(of: $1[0]) }
        }
        var out = Array(lines[..<eventsHeaderIndex])
        // The heading counts what this body carries, not the full report's list (C10d R1-4).
        out.append(trimmedHeading(lines[eventsHeaderIndex],
                                  failures: (events(keptFailures), keptFailures.count),
                                  successes: (events(keptSuccesses), keptSuccesses.count)))
        out.append("[!] Trimmed for email: showing \(events(keptFailures)) of \(events(failureLines)) failures and \(events(keptSuccesses)) of \(events(successLines)) successes, newest first. Use \(fullReportAction) for the complete list.")
        if !keptFailures.isEmpty {
            out.append(failuresHeading)
            out.append(contentsOf: keptFailures.joined())
        }
        if !keptSuccesses.isEmpty {
            out.append(successesHeading)
            out.append(contentsOf: keptSuccesses.joined())
        }
        out.append(contentsOf: lines[tailStart...])
        return out.joined(separator: "\n")
    }
}

// MARK: - endpoint templates

/// Endpoint identifiers as TEMPLATES. Call sites reference these constants rather than
/// building a string from a real URL, so a device or tenant id can never be recorded.
public enum DiagnosticEndpoint {
    public static let managedDevicesList = "/v1.0/deviceManagement/managedDevices"
    public static let deviceLocalCredentials = "/v1.0/directory/deviceLocalCredentials/{entraDeviceId}"
    public static let macLocalAdminDetail = "/beta/deviceManagement/managedDevices/{id}/retrieveDeviceLocalAdminAccountDetail"
    public static let macLocalAdminPassword = "/beta/deviceManagement/managedDevices/{id}/retrieveMacOSManagedDeviceLocalAdminAccountDetail"
    public static let macFileVaultKey = "/beta/deviceManagement/managedDevices/{id}/getFileVaultKey"
    public static let macRotate = "/beta/deviceManagement/managedDevices/{id}/rotateLocalAdminPassword"
}
