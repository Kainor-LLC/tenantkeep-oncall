import XCTest
@testable import AuthKit
import InventoryKit
import PrivilegedAccessKit
import TenantPulseKit
@testable import DiagnosticsKit

// C10a, "no change in behaviour": the phone's mappers as they were in the app target at
// e54b831 (TenantKeepOnCallApp.swift's AppRootModel statics, recordSignInFailure,
// recordTenantSwitchFailure, the registration refusal, recordActivationFailure and
// GraphDiagnostics; DeviceListModel's and TenantPulseModel's outcome(for:)), copied here
// with only their names changed and their comments dropped, and compared with
// DiagnosticsKit's over the same inputs: every outcome equal and every event's fields
// equal, id and time aside. The app's copies are removed; these stay as the reference, so a
// later change to a package mapper that changes what the phone records fails here and has
// to say so.

private enum Legacy {

    // MARK: AppRootModel

    static func outcome(for error: AuthError) -> DiagnosticOutcome {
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

    static func outcome(for error: AuthError, urlErrorCode: Int?) -> DiagnosticOutcome {
        guard case .underlying = error, let urlErrorCode else { return outcome(for: error) }
        return urlErrorCode == URLError.cancelled.rawValue ? .userCancelled : .transportError
    }

    static func urlErrorCode(for error: AuthError, kept detail: AuthFailureDetail?, from steps: Set<AuthStep>) -> Int? {
        guard case .underlying = error, let detail, steps.contains(detail.step) else { return nil }
        return detail.urlErrorCode
    }

    static func outcome(ofSignInOrConnection error: Error) -> DiagnosticOutcome? {
        if let auth = error as? AuthError { return outcome(for: auth) }
        if error is SessionConnectionEnded { return .userCancelled }
        if error is URLError || error is CancellationError || error is InventoryClosed {
            return InventoryFill.failure(from: error) == .cancelled ? .userCancelled : .transportError
        }
        return nil
    }

    static func signInFailure(_ outcome: DiagnosticOutcome, urlErrorCode: Int? = nil, detail: AuthFailureDetail?) -> DiagnosticEvent {
        DiagnosticEvent(
            operation: .signIn,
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

    static func tenantSwitchFailure(_ error: AuthError, detail: AuthFailureDetail?) -> DiagnosticEvent {
        let code = Self.urlErrorCode(for: error, kept: detail, from: [.tokenSilent, .tokenInteractive])
        return DiagnosticEvent(
            operation: .tenantSwitch,
            outcome: Self.outcome(for: error, urlErrorCode: code),
            httpStatus: detail?.httpStatus,
            msalErrorCode: detail?.msalErrorCode,
            aadErrorCode: detail?.aadErrorCode,
            oauthError: detail?.oauthError,
            correlationId: detail?.correlationId,
            brokerInvolved: detail?.brokerInvolved,
            urlErrorCode: code
        )
    }

    static func registrationRefused(_ refusal: RegistrationRefusal) -> DiagnosticEvent {
        DiagnosticEvent(
            operation: .signIn, outcome: .registrationRefused, registrationRefusal: refusal)
    }

    static func activationFailure(_ error: PrivilegedAccessError, activationPath: String, detail: AuthFailureDetail?,
                                  urlErrorCode: Int? = nil) -> DiagnosticEvent {
        let signInCode: Int? = if case .signInDidNotFinish(let why) = error {
            Self.urlErrorCode(for: why, kept: detail, from: [.tokenSilent, .tokenInteractive])
        } else {
            nil
        }
        let outcome: DiagnosticOutcome = {
            switch error {
            case .consentRequired: return .consentRequired
            case .signInRenewal: return .claimsChallenge
            case .notAuthorized, .claimsChallenge: return .notAuthorized
            case .sessionEnded: return .notAuthorized
            case .signInDidNotFinish(let why): return Self.outcome(for: why, urlErrorCode: signInCode)
            case .noEligibleAccess, .alreadyActive: return .notFound
            case .transport: return .transportError
            case .cancelled: return .userCancelled
            case .notSent: return .userCancelled
            // Changed on purpose in Z1 (taken on the standing word 2026-12-10): a signed-in
            // account with no object ID is a missing identifier, not a cancellation (L8-c's
            // review, R2-1), and a plain 401 is not authorized, not `badRequest`.
            case .noObjectId: return .missingIdentifier
            case .decodeFailure: return .decodeFailure
            case .serviceError(401, _): return .notAuthorized
            case .serviceError(let status, _): return status < 500 ? .badRequest : .serviceUnavailable
            }
        }()
        var graphStatus: Int?
        var graphCode: String?
        if case .serviceError(let status, let code) = error {
            graphStatus = status
            graphCode = code
        }
        return DiagnosticEvent(
            operation: .roleActivation,
            outcome: outcome,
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

    // MARK: DeviceListModel

    static func deviceListOutcome(for error: Error) -> DiagnosticOutcome {
        if let auth = error as? AuthError { return Legacy.outcome(for: auth) }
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

    static func inventoryFailure(_ error: Error) -> InventoryError? {
        if error is AuthError { return nil }
        return (error as? InventoryError) ?? InventoryFill.failure(from: error)
    }

    // MARK: TenantPulseModel

    static func tenantPulseOutcome(for error: Error) -> DiagnosticOutcome {
        if let shared = Legacy.outcome(ofSignInOrConnection: error) { return shared }
        guard let e = error as? TenantPulseError else { return .unknown }
        switch e {
        case .consentRequired:    return .consentRequired
        case .sessionEnded:       return .notAuthorized
        case .signInRenewal:      return .claimsChallenge
        case .notAuthorized:      return .notAuthorized
        case .throttled:          return .throttled
        case .serviceUnavailable: return .serviceUnavailable
        case .transport(let status): return LegacyGraph.outcome(forTransportStatus: status)
        case .decodeFailure:      return .decodeFailure
        case .cancelled:          return .userCancelled
        case .differentAccount:   return .tenantMismatch
        }
    }
}

// MARK: GraphDiagnostics

private enum LegacyGraph {
    static func event(for record: GraphCallRecord) -> DiagnosticEvent {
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

    static func screenEvent(_ outcome: DiagnosticOutcome, endpointTemplate: String, durationMs: Int,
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

    static func call(behind outcome: DiagnosticOutcome, in watch: GraphCallWatch) -> GraphCallRecord? {
        outcome == .success ? nil : watch.call(behindFailureThatDecoded: outcome == .decodeFailure)
    }

    static func call(_ record: GraphCallRecord, couldEndAs outcome: DiagnosticOutcome) -> Bool {
        let own = self.outcome(of: record)
        return own == outcome || (outcome == .claimsChallenge && record.refusal == nil && record.httpStatus == 401)
    }

    static func outcome(of record: GraphCallRecord) -> DiagnosticOutcome {
        switch record.refusal {
        case .cancelled:                                return .userCancelled
        case .consentRequired:                          return .consentRequired
        case .signInSessionEnded, .tokensSessionEnded: return .notAuthorized
        case .differentAccount:                      return .tenantMismatch
        case .signInFailed:                          return .transportError
        case nil:                                    return outcome(for: record.httpStatus)
        }
    }

    static func outcome(forTransportStatus status: Int) -> DiagnosticOutcome {
        (100...599).contains(status) ? outcome(for: status) : .transportError
    }

    static func outcome(for status: Int?) -> DiagnosticOutcome {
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

// MARK: - the inputs

private enum Inputs {
    static let codes: [Int?] = [nil, -999, -1001, -1005, -1009, -1200, 0, 5]
    static let steps: [AuthStep] = [.signIn, .tokenSilent, .tokenInteractive]
    static let stepSets: [Set<AuthStep>] = [[.signIn], [.tokenSilent, .tokenInteractive], [], [.signIn, .tokenSilent, .tokenInteractive]]

    static var authErrors: [AuthError] {
        [.noAccount, .interactionRequired, .sessionEnded(.home), .sessionEnded(.customer(nil)),
         .sessionEnded(.customer("Fabrikam")), .consentRequired, .userCancelled, .tenantMismatch,
         .differentAccount, .underlying(""), .underlying("MSAL said something"),
         RegistrationSource.customersUnavailable]
    }

    static var details: [AuthFailureDetail?] {
        var all: [AuthFailureDetail?] = [nil]
        for step in steps {
            for code in [nil, -999, -1009] as [Int?] {
                all.append(MapperFixtures.detail(step, urlErrorCode: code))
                all.append(AuthFailureDetail(step: step, urlErrorCode: code))
            }
        }
        return all
    }

    static func errors() throws -> [Error] {
        let renewal = try MapperFixtures.renewal()
        let others: [Error] = [
            SessionConnectionEnded(), URLError(.cancelled), URLError(.notConnectedToInternet), URLError(.timedOut),
            URLError(.networkConnectionLost), URLError(.badServerResponse), CancellationError(), InventoryClosed(),
            NSError(domain: NSURLErrorDomain, code: -1009), NSError(domain: NSURLErrorDomain, code: -999),
            NSError(domain: "other", code: 1),
            NSError(domain: "other", code: 2, userInfo: [NSUnderlyingErrorKey: NSError(domain: NSURLErrorDomain, code: -1005)]),
            InventoryError.notAuthorized, InventoryError.consentRequired, InventoryError.signInRenewal(renewal),
            InventoryError.throttled(retryAfter: nil), InventoryError.throttled(retryAfter: 5),
            InventoryError.serviceUnavailable(status: 503), InventoryError.transport(status: -1),
            InventoryError.transport(status: 409), InventoryError.decodeFailure, InventoryError.cancelled,
            TenantPulseError.consentRequired, TenantPulseError.sessionEnded(.home), TenantPulseError.sessionEnded(.customer("x")),
            TenantPulseError.signInRenewal(renewal), TenantPulseError.notAuthorized,
            TenantPulseError.throttled(retryAfter: 1), TenantPulseError.serviceUnavailable(status: 500),
            TenantPulseError.decodeFailure, TenantPulseError.cancelled, TenantPulseError.differentAccount,
            PrivilegedAccessError.transport,
        ]
        let transports: [Error] = [-1, 0, 99, 100, 302, 404, 408, 409, 429, 503, 599, 600].map { TenantPulseError.transport(status: $0) }
        return authErrors.map { $0 as Error } + others + transports
    }

    static func privilegedErrors() throws -> [PrivilegedAccessError] {
        var all: [PrivilegedAccessError] = [
            .claimsChallenge(try MapperFixtures.challenge()), .signInRenewal(try MapperFixtures.renewal()),
            .sessionEnded(scopes: ["RoleManagement.ReadWrite.Directory"], heard: .home),
            .consentRequired, .noEligibleAccess, .alreadyActive, .notAuthorized, .transport, .cancelled,
            .notSent, .noObjectId, .decodeFailure, .serviceError(status: 400, code: "RoleAssignmentExists"),
            .serviceError(status: 401, code: nil), .serviceError(status: 401, code: "InvalidAuthenticationToken"),
            .serviceError(status: 403, code: nil), .serviceError(status: 499, code: "x"),
            .serviceError(status: 500, code: nil), .serviceError(status: 503, code: "ServiceUnavailable"),
        ]
        all += authErrors.map { .signInDidNotFinish($0) }
        return all
    }

    static var statuses: [Int?] { [nil] + Array(-2...700).map { Optional($0) } }

    static var records: [GraphCallRecord] {
        let refusals: [GraphCallRefusal?] = [nil, .cancelled, .consentRequired, .tokensSessionEnded,
                                             .signInSessionEnded, .differentAccount, .signInFailed]
        let someStatuses: [Int?] = [nil, 200, 204, 301, 400, 401, 403, 404, 408, 409, 429, 500, 503, 600]
        var all: [GraphCallRecord] = []
        for refusal in refusals {
            for status in someStatuses {
                for ended in [false, true] {
                    all.append(GraphCallRecord(template: "/users", version: .v1_0, method: .get, httpStatus: status,
                                               durationMs: 12, retries: 1, urlErrorCode: status == nil ? -1009 : nil,
                                               refusal: refusal, requestId: MapperFixtures.requestId, callId: all.count,
                                               endedBeforeSending: ended))
                }
            }
        }
        all.append(GraphCallRecord(template: "/x", version: .beta, method: .post, httpStatus: 200, durationMs: 0, retries: 0))
        all.append(GraphCallRecord(template: "/x", version: .beta, method: .get, httpStatus: 500, durationMs: 0, retries: 0,
                                   requestId: "not a guid"))
        return all
    }
}

/// An event's fields, everything but its id and time, as the report reads them.
private func fields(_ event: DiagnosticEvent, file: StaticString = #filePath, line: UInt = #line) -> NSDictionary {
    let encoder = JSONEncoder()
    encoder.outputFormatting = .sortedKeys
    guard let data = try? encoder.encode(event),
          var object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any] else {
        XCTFail("the event did not encode", file: file, line: line)
        return [:]
    }
    object["id"] = nil
    object["timestamp"] = nil
    return object as NSDictionary
}

final class DiagnosticMappersParityTests: XCTestCase {

    func testSignInOutcomesAreWhatTheAppsWere() {
        for error in Inputs.authErrors {
            XCTAssertEqual(SignInDiagnostics.outcome(for: error), Legacy.outcome(for: error), "\(error)")
            for code in Inputs.codes {
                XCTAssertEqual(SignInDiagnostics.outcome(for: error, urlErrorCode: code),
                               Legacy.outcome(for: error, urlErrorCode: code), "\(error) \(String(describing: code))")
            }
            for detail in Inputs.details {
                for steps in Inputs.stepSets {
                    XCTAssertEqual(SignInDiagnostics.urlErrorCode(for: error, kept: detail, from: steps),
                                   Legacy.urlErrorCode(for: error, kept: detail, from: steps))
                }
            }
        }
    }

    func testSignInOrConnectionAndModuleOutcomesAreWhatTheAppsWere() throws {
        for error in try Inputs.errors() {
            XCTAssertEqual(SignInDiagnostics.outcome(ofSignInOrConnection: error), Legacy.outcome(ofSignInOrConnection: error), "\(error)")
            XCTAssertEqual(DeviceListDiagnostics.outcome(for: error), Legacy.deviceListOutcome(for: error), "\(error)")
            XCTAssertEqual(DeviceListDiagnostics.inventoryFailure(error), Legacy.inventoryFailure(error), "\(error)")
            XCTAssertEqual(TenantPulseDiagnostics.outcome(for: error), Legacy.tenantPulseOutcome(for: error), "\(error)")
        }
    }

    func testSignInSwitchAndRefusalEventsAreWhatTheAppsWere() {
        for detail in Inputs.details {
            for outcome in DiagnosticOutcome.allCases {
                for code in Inputs.codes {
                    XCTAssertEqual(fields(SignInDiagnostics.event(.signIn, outcome, detail: detail, urlErrorCode: code)),
                                   fields(Legacy.signInFailure(outcome, urlErrorCode: code, detail: detail)))
                }
                XCTAssertEqual(fields(SignInDiagnostics.event(.signIn, outcome, detail: detail)),
                               fields(Legacy.signInFailure(outcome, detail: detail)))
            }
            for error in Inputs.authErrors {
                XCTAssertEqual(fields(SignInDiagnostics.tenantSwitchEvent(for: error, detail: detail)),
                               fields(Legacy.tenantSwitchFailure(error, detail: detail)), "\(error)")
            }
        }
        let refusals: [RegistrationRefusal] = [.kainorsOwnRegistration, .clashesWithTenantPin,
                                               .notAllowedOnReadApp(["User.ReadWrite.All"])]
        for refusal in refusals {
            XCTAssertEqual(fields(SignInDiagnostics.registrationRefusedEvent(refusal)), fields(Legacy.registrationRefused(refusal)))
        }
    }

    func testActivationEventsAreWhatTheAppsWere() throws {
        let paths = ["/roleManagement/directory/roleAssignmentScheduleRequests",
                     "/identityGovernance/privilegedAccess/group/assignmentScheduleRequests"]
        for error in try Inputs.privilegedErrors() {
            for detail in Inputs.details {
                for code in Inputs.codes {
                    for path in paths {
                        XCTAssertEqual(fields(ActivationDiagnostics.event(for: error, activationPath: path, detail: detail, urlErrorCode: code)),
                                       fields(Legacy.activationFailure(error, activationPath: path, detail: detail, urlErrorCode: code)),
                                       "\(error) \(String(describing: code))")
                    }
                }
            }
        }
    }

    func testGraphOutcomesAndEventsAreWhatTheAppsWere() {
        for status in Inputs.statuses {
            XCTAssertEqual(GraphDiagnostics.outcome(for: status), LegacyGraph.outcome(for: status))
            if let status {
                XCTAssertEqual(GraphDiagnostics.outcome(forTransportStatus: status), LegacyGraph.outcome(forTransportStatus: status))
            }
        }
        let records = Inputs.records
        for record in records {
            XCTAssertEqual(GraphDiagnostics.outcome(of: record), LegacyGraph.outcome(of: record))
            XCTAssertEqual(fields(GraphDiagnostics.event(for: record)), fields(LegacyGraph.event(for: record)))
            for outcome in DiagnosticOutcome.allCases {
                XCTAssertEqual(GraphDiagnostics.call(record, couldEndAs: outcome), LegacyGraph.call(record, couldEndAs: outcome))
                for code in [nil, -1009] as [Int?] {
                    XCTAssertEqual(fields(GraphDiagnostics.screenEvent(outcome, endpointTemplate: "/v1.0/a", durationMs: 5,
                                                                       urlErrorCode: code, call: record, others: [records[0], record])),
                                   fields(LegacyGraph.screenEvent(outcome, endpointTemplate: "/v1.0/a", durationMs: 5,
                                                                  urlErrorCode: code, call: record, others: [records[0], record])))
                }
            }
            let watch = GraphCallWatch()
            watch.add(record)
            for outcome in DiagnosticOutcome.allCases {
                XCTAssertEqual(GraphDiagnostics.call(behind: outcome, in: watch), LegacyGraph.call(behind: outcome, in: watch))
            }
        }
        for outcome in DiagnosticOutcome.allCases {
            for code in [nil, -1009] as [Int?] {
                XCTAssertEqual(fields(GraphDiagnostics.screenEvent(outcome, endpointTemplate: "/v1.0/a", durationMs: 5, urlErrorCode: code)),
                               fields(LegacyGraph.screenEvent(outcome, endpointTemplate: "/v1.0/a", durationMs: 5, urlErrorCode: code)))
            }
        }
    }
}
