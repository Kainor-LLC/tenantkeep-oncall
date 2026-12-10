import XCTest
@testable import AuthKit
import InventoryKit
import PrivilegedAccessKit
import TenantPulseKit
@testable import DiagnosticsKit

// C10a: the mappers the phone records its outcomes with, moved from the app target into
// DiagnosticsKit so the Mac menu bar app can use them. Each is checked here by value, every
// case of every error it reads. `DiagnosticMappersParityTests` checks they say what the
// app's copies said.

private struct NoAuth: AuthManaging {
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

enum MapperFixtures {
    static let correlation = "0b1c2d3e-4f50-6172-8394-a5b6c7d8e9f0"
    static let requestId = "11111111-2222-3333-4444-555555555555"

    static func renewal() throws -> SignInRenewal {
        let claims = #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#
        return SignInRenewal(challenge: try XCTUnwrap(ClaimsChallenge(json: claims)), scopes: ["Scope.Read.All"], auth: NoAuth())
    }

    static func challenge() throws -> ClaimsChallenge {
        try XCTUnwrap(ClaimsChallenge(json: #"{"access_token":{"acrs":{"essential":true,"value":"c1"}}}"#))
    }

    static func detail(_ step: AuthStep, urlErrorCode: Int? = nil) -> AuthFailureDetail {
        AuthFailureDetail(step: step, msalErrorCode: -50002, aadErrorCode: "AADSTS50076", oauthError: "invalid_grant",
                          correlationId: correlation, httpStatus: 400, brokerInvolved: true, urlErrorCode: urlErrorCode)
    }

    static func record(status: Int?, refusal: GraphCallRefusal? = nil, urlErrorCode: Int? = nil,
                       callId: Int? = 7, endedBeforeSending: Bool = false) -> GraphCallRecord {
        GraphCallRecord(template: "/deviceManagement/managedDevices", version: .beta, method: .get,
                        httpStatus: status, durationMs: 42, retries: 0, urlErrorCode: urlErrorCode,
                        refusal: refusal, requestId: requestId, callId: callId, endedBeforeSending: endedBeforeSending)
    }
}

final class SignInDiagnosticsTests: XCTestCase {

    func testEveryAuthErrorByValue() {
        let expected: [(AuthError, DiagnosticOutcome)] = [
            (.noAccount, .missingIdentifier),
            (.interactionRequired, .notAuthorized),
            (.sessionEnded(.home), .notAuthorized),
            (.sessionEnded(.customer("Contoso")), .notAuthorized),
            (.consentRequired, .consentRequired),
            (.userCancelled, .userCancelled),
            (.tenantMismatch, .tenantMismatch),
            (.differentAccount, .tenantMismatch),
            (.underlying("anything"), .unknown),
            (RegistrationSource.customersUnavailable, .customersUnavailable),
        ]
        for (error, outcome) in expected {
            XCTAssertEqual(SignInDiagnostics.outcome(for: error), outcome, "\(error)")
        }
    }

    func testAURLCodeMakesOnlyAnUnderlyingFailureATransportErrorOrACancellation() {
        XCTAssertEqual(SignInDiagnostics.outcome(for: .underlying("x"), urlErrorCode: -1009), .transportError)
        XCTAssertEqual(SignInDiagnostics.outcome(for: .underlying("x"), urlErrorCode: -999), .userCancelled)
        XCTAssertEqual(SignInDiagnostics.outcome(for: .underlying("x"), urlErrorCode: nil), .unknown)
        XCTAssertEqual(SignInDiagnostics.outcome(for: .consentRequired, urlErrorCode: -1009), .consentRequired)
        XCTAssertEqual(SignInDiagnostics.outcome(for: RegistrationSource.customersUnavailable, urlErrorCode: -1009),
                       .transportError, "customersUnavailable is underlying, so a code makes it a transport error, as before")
    }

    func testTheKeptCodeIsTakenOnlyFromTheNamedSteps() {
        let kept = MapperFixtures.detail(.signIn, urlErrorCode: -1005)
        XCTAssertEqual(SignInDiagnostics.urlErrorCode(for: .underlying("x"), kept: kept, from: [.signIn]), -1005)
        XCTAssertNil(SignInDiagnostics.urlErrorCode(for: .underlying("x"), kept: kept, from: [.tokenSilent, .tokenInteractive]))
        XCTAssertNil(SignInDiagnostics.urlErrorCode(for: .userCancelled, kept: kept, from: [.signIn]))
        XCTAssertNil(SignInDiagnostics.urlErrorCode(for: .underlying("x"), kept: nil, from: [.signIn]))
    }

    func testSignInOrConnectionByValue() {
        let expected: [(Error, DiagnosticOutcome?)] = [
            (AuthError.differentAccount, .tenantMismatch),
            (SessionConnectionEnded(), .userCancelled),
            (URLError(.cancelled), .userCancelled),
            (URLError(.notConnectedToInternet), .transportError),
            (URLError(.timedOut), .transportError),
            (CancellationError(), .userCancelled),
            (InventoryClosed(), .userCancelled),
            (NSError(domain: "other", code: 1), nil),
            (InventoryError.decodeFailure, nil),
            (TenantPulseError.throttled(retryAfter: nil), nil),
        ]
        for (error, outcome) in expected {
            XCTAssertEqual(SignInDiagnostics.outcome(ofSignInOrConnection: error), outcome, "\(error)")
        }
    }

    func testTheSignInEventCarriesTheKeptDetailAndNothingElse() {
        let event = SignInDiagnostics.event(.signIn, .transportError, detail: MapperFixtures.detail(.signIn, urlErrorCode: -1009), urlErrorCode: -1009)
        XCTAssertEqual(event.operation, .signIn)
        XCTAssertEqual(event.outcome, .transportError)
        XCTAssertEqual(event.httpStatus, 400)
        XCTAssertEqual(event.msalErrorCode, -50002)
        XCTAssertEqual(event.aadErrorCode, "AADSTS50076")
        XCTAssertEqual(event.oauthError, "invalid_grant")
        XCTAssertEqual(event.correlationId, MapperFixtures.correlation)
        XCTAssertEqual(event.brokerInvolved, true)
        XCTAssertEqual(event.urlErrorCode, -1009)
        XCTAssertNil(event.endpointTemplate)
        XCTAssertNil(event.graphErrorCode)

        let bare = SignInDiagnostics.event(.signIn, .userCancelled, detail: nil)
        XCTAssertNil(bare.httpStatus)
        XCTAssertNil(bare.msalErrorCode)
        XCTAssertNil(bare.correlationId)
        XCTAssertNil(bare.urlErrorCode)
    }

    func testATenantSwitchTakesTheCodeOfItsOwnRequestsOnly() {
        let silent = SignInDiagnostics.tenantSwitchEvent(for: .underlying("x"), detail: MapperFixtures.detail(.tokenSilent, urlErrorCode: -1001))
        XCTAssertEqual(silent.operation, .tenantSwitch)
        XCTAssertEqual(silent.outcome, .transportError)
        XCTAssertEqual(silent.urlErrorCode, -1001)
        XCTAssertEqual(silent.aadErrorCode, "AADSTS50076")

        let signIns = SignInDiagnostics.tenantSwitchEvent(for: .underlying("x"), detail: MapperFixtures.detail(.signIn, urlErrorCode: -1001))
        XCTAssertEqual(signIns.outcome, .unknown, "a sign-in's kept code is not the switch's")
        XCTAssertNil(signIns.urlErrorCode)

        let mismatch = SignInDiagnostics.tenantSwitchEvent(for: .tenantMismatch, detail: nil)
        XCTAssertEqual(mismatch.outcome, .tenantMismatch)
    }

    func testARegistrationRefusalIsRecordedByKind() {
        let event = SignInDiagnostics.registrationRefusedEvent(.clashesWithTenantPin)
        XCTAssertEqual(event.operation, .signIn)
        XCTAssertEqual(event.outcome, .registrationRefused)
        XCTAssertEqual(event.registrationRefusal, RegistrationRefusal.clashesWithTenantPin.diagnosticsKind)
    }

    func testTheSupportAddress() {
        XCTAssertEqual(DiagnosticReportText.supportAddress, "support@kainor.com")
    }
}

final class GraphDiagnosticsMapperTests: XCTestCase {

    func testStatusesByValue() {
        let expected: [(Int?, DiagnosticOutcome)] = [
            (nil, .transportError), (200, .success), (204, .success), (299, .success),
            (301, .unknown), (400, .badRequest), (401, .notAuthorized), (403, .notAuthorized),
            (404, .notFound), (408, .transportError), (409, .badRequest), (429, .throttled),
            (499, .badRequest), (500, .serviceUnavailable), (503, .serviceUnavailable),
            (599, .serviceUnavailable), (600, .unknown), (100, .unknown),
        ]
        for (status, outcome) in expected {
            XCTAssertEqual(GraphDiagnostics.outcome(for: status), outcome, "\(String(describing: status))")
        }
    }

    func testTransportStatusesByValue() {
        XCTAssertEqual(GraphDiagnostics.outcome(forTransportStatus: -1), .transportError)
        XCTAssertEqual(GraphDiagnostics.outcome(forTransportStatus: 99), .transportError)
        XCTAssertEqual(GraphDiagnostics.outcome(forTransportStatus: 100), .unknown)
        XCTAssertEqual(GraphDiagnostics.outcome(forTransportStatus: 409), .badRequest)
        XCTAssertEqual(GraphDiagnostics.outcome(forTransportStatus: 404), .notFound)
        XCTAssertEqual(GraphDiagnostics.outcome(forTransportStatus: 599), .serviceUnavailable)
        XCTAssertEqual(GraphDiagnostics.outcome(forTransportStatus: 600), .transportError)
    }

    func testRefusalsByValueWhateverTheStatus() {
        let expected: [(GraphCallRefusal, DiagnosticOutcome)] = [
            (.cancelled, .userCancelled), (.consentRequired, .consentRequired),
            (.signInSessionEnded, .notAuthorized), (.tokensSessionEnded, .notAuthorized),
            (.differentAccount, .tenantMismatch), (.signInFailed, .transportError),
        ]
        for (refusal, outcome) in expected {
            XCTAssertEqual(GraphDiagnostics.outcome(of: MapperFixtures.record(status: 429, refusal: refusal)), outcome, "\(refusal)")
        }
        XCTAssertEqual(GraphDiagnostics.outcome(of: MapperFixtures.record(status: 404)), .notFound)
    }

    func testTheClientsLineForAFailureAndASuccess() {
        let failed = GraphDiagnostics.event(for: MapperFixtures.record(status: 503))
        XCTAssertEqual(failed.operation, .graphRead)
        XCTAssertEqual(failed.outcome, .serviceUnavailable)
        XCTAssertEqual(failed.httpStatus, 503)
        XCTAssertEqual(failed.graphRequestId, MapperFixtures.requestId)
        XCTAssertEqual(failed.endpointTemplate, "/beta/deviceManagement/managedDevices")
        XCTAssertEqual(failed.durationMs, 42)
        XCTAssertEqual(failed.graphCallId, 7)
        XCTAssertNil(failed.sentToGraph)

        let ok = GraphDiagnostics.event(for: MapperFixtures.record(status: 200))
        XCTAssertEqual(ok.outcome, .success)
        XCTAssertNil(ok.graphRequestId, "a success's request id is not carried")

        let refused = GraphDiagnostics.event(for: MapperFixtures.record(status: nil, refusal: .consentRequired))
        XCTAssertEqual(refused.sentToGraph, false)
        XCTAssertEqual(refused.outcome, .consentRequired)
    }

    func testTheScreensLineWithAndWithoutACall() {
        let alone = GraphDiagnostics.screenEvent(.transportError, endpointTemplate: "/v1.0/x", durationMs: 9, urlErrorCode: -1009)
        XCTAssertEqual(alone.outcome, .transportError)
        XCTAssertEqual(alone.urlErrorCode, -1009)
        XCTAssertNil(alone.outcomeOfGraphCall)
        XCTAssertNil(alone.outcomeOfOtherGraphCalls)
        XCTAssertNil(alone.httpStatus)

        let call = MapperFixtures.record(status: nil, refusal: .signInSessionEnded, callId: 3, endedBeforeSending: true)
        let other = MapperFixtures.record(status: nil, refusal: .consentRequired, callId: 4)
        let named = GraphDiagnostics.screenEvent(.notAuthorized, endpointTemplate: "/v1.0/x", durationMs: 9,
                                                 urlErrorCode: -1009, call: call, others: [other])
        XCTAssertEqual(named.outcomeOfGraphCall, 3)
        XCTAssertEqual(named.outcomeOfOtherGraphCalls, [4])
        XCTAssertNil(named.urlErrorCode, "the call's code, which is none, not the screen's")
        XCTAssertEqual(named.graphRequestId, MapperFixtures.requestId)
        XCTAssertEqual(named.sentToGraph, false)
    }

    func testCouldEndAs() {
        let challenge401 = MapperFixtures.record(status: 401)
        XCTAssertTrue(GraphDiagnostics.call(challenge401, couldEndAs: .notAuthorized))
        XCTAssertTrue(GraphDiagnostics.call(challenge401, couldEndAs: .claimsChallenge))
        XCTAssertFalse(GraphDiagnostics.call(MapperFixtures.record(status: 403), couldEndAs: .claimsChallenge))
        XCTAssertFalse(GraphDiagnostics.call(MapperFixtures.record(status: 401, refusal: .consentRequired), couldEndAs: .claimsChallenge))
    }

    func testTheCallBehindAFailedRead() {
        let watch = GraphCallWatch()
        watch.add(MapperFixtures.record(status: 500, callId: 1))
        XCTAssertNil(GraphDiagnostics.call(behind: .success, in: watch))
        XCTAssertEqual(GraphDiagnostics.call(behind: .serviceUnavailable, in: watch)?.callId, 1)
        XCTAssertNil(GraphDiagnostics.call(behind: .decodeFailure, in: watch), "a decode failure ended on an answer")
    }
}

final class ModuleOutcomeMapperTests: XCTestCase {

    func testDeviceListByValue() throws {
        let expected: [(Error, DiagnosticOutcome)] = [
            (AuthError.noAccount, .missingIdentifier),
            (AuthError.differentAccount, .tenantMismatch),
            (InventoryError.notAuthorized, .notAuthorized),
            (InventoryError.consentRequired, .consentRequired),
            (InventoryError.signInRenewal(try MapperFixtures.renewal()), .claimsChallenge),
            (InventoryError.throttled(retryAfter: 3), .throttled),
            (InventoryError.serviceUnavailable(status: 503), .serviceUnavailable),
            (InventoryError.transport(status: 409), .transportError),
            (InventoryError.decodeFailure, .decodeFailure),
            (InventoryError.cancelled, .userCancelled),
            (URLError(.cancelled), .userCancelled),
            (URLError(.networkConnectionLost), .transportError),
            (CancellationError(), .userCancelled),
            (InventoryClosed(), .userCancelled),
        ]
        for (error, outcome) in expected {
            XCTAssertEqual(DeviceListDiagnostics.outcome(for: error), outcome, "\(error)")
        }
        XCTAssertNil(DeviceListDiagnostics.inventoryFailure(AuthError.noAccount))
        XCTAssertEqual(DeviceListDiagnostics.inventoryFailure(InventoryError.decodeFailure), .decodeFailure)
    }

    func testTenantPulseByValue() throws {
        let expected: [(Error, DiagnosticOutcome)] = [
            (AuthError.interactionRequired, .notAuthorized),
            (URLError(.timedOut), .transportError),
            (SessionConnectionEnded(), .userCancelled),
            (TenantPulseError.consentRequired, .consentRequired),
            (TenantPulseError.sessionEnded(.home), .notAuthorized),
            (TenantPulseError.signInRenewal(try MapperFixtures.renewal()), .claimsChallenge),
            (TenantPulseError.notAuthorized, .notAuthorized),
            (TenantPulseError.throttled(retryAfter: nil), .throttled),
            (TenantPulseError.serviceUnavailable(status: 502), .serviceUnavailable),
            (TenantPulseError.transport(status: -1), .transportError),
            (TenantPulseError.transport(status: 409), .badRequest),
            (TenantPulseError.transport(status: 404), .notFound),
            (TenantPulseError.decodeFailure, .decodeFailure),
            (TenantPulseError.cancelled, .userCancelled),
            (TenantPulseError.differentAccount, .tenantMismatch),
            (NSError(domain: "other", code: 1), .unknown),
        ]
        for (error, outcome) in expected {
            XCTAssertEqual(TenantPulseDiagnostics.outcome(for: error), outcome, "\(error)")
        }
    }

    func testActivationOutcomesByValue() throws {
        let expected: [(PrivilegedAccessError, DiagnosticOutcome)] = [
            (.claimsChallenge(try MapperFixtures.challenge()), .notAuthorized),
            (.signInRenewal(try MapperFixtures.renewal()), .claimsChallenge),
            (.sessionEnded(scopes: ["s"], heard: .home), .notAuthorized),
            (.signInDidNotFinish(.userCancelled), .userCancelled),
            (.signInDidNotFinish(.underlying("x")), .unknown),
            (.consentRequired, .consentRequired),
            (.noEligibleAccess, .notFound),
            (.alreadyActive, .notFound),
            (.notAuthorized, .notAuthorized),
            (.transport, .transportError),
            (.cancelled, .userCancelled),
            (.notSent, .userCancelled),
            // Z1: signed in with no object ID is the identifier missing, not a cancellation
            // (L8-c's review, R2-1).
            (.noObjectId, .missingIdentifier),
            (.decodeFailure, .decodeFailure),
            (.serviceError(status: 400, code: "RoleAssignmentRequestPolicyValidationFailed"), .badRequest),
            // Z1: a plain 401 is not authorized, as every other 401 is recorded, not badRequest.
            (.serviceError(status: 401, code: nil), .notAuthorized),
            (.serviceError(status: 401, code: "InvalidAuthenticationToken"), .notAuthorized),
            (.serviceError(status: 499, code: nil), .badRequest),
            (.serviceError(status: 500, code: nil), .serviceUnavailable),
        ]
        for (error, outcome) in expected {
            XCTAssertEqual(ActivationDiagnostics.outcome(for: error, signInCode: nil), outcome, "\(error)")
        }
        XCTAssertEqual(ActivationDiagnostics.outcome(for: .signInDidNotFinish(.underlying("x")), signInCode: -1009), .transportError)
    }

    func testTheActivationLine() {
        let path = "/roleManagement/directory/roleAssignmentScheduleRequests"
        let graph = ActivationDiagnostics.event(for: .serviceError(status: 400, code: "RoleAssignmentExists"),
                                                activationPath: path, detail: MapperFixtures.detail(.tokenSilent))
        XCTAssertEqual(graph.operation, .roleActivation)
        XCTAssertEqual(graph.outcome, .badRequest)
        XCTAssertEqual(graph.httpStatus, 400, "Graph's status")
        XCTAssertEqual(graph.graphErrorCode, "RoleAssignmentExists")
        XCTAssertEqual(graph.endpointTemplate, path)
        XCTAssertEqual(graph.msalErrorCode, -50002)
        XCTAssertNil(graph.urlErrorCode)

        // Z1: a plain 401 keeps Graph's status and code, recorded as not authorized.
        let plain401 = ActivationDiagnostics.event(for: .serviceError(status: 401, code: "InvalidAuthenticationToken"),
                                                   activationPath: path, detail: nil)
        XCTAssertEqual(plain401.outcome, .notAuthorized)
        XCTAssertEqual(plain401.httpStatus, 401)
        XCTAssertEqual(plain401.graphErrorCode, "InvalidAuthenticationToken")
        let noObjectId = ActivationDiagnostics.event(forThrown: PrivilegedAccessError.noObjectId, activationPath: path,
                                                     detail: nil, capturedCode: nil)
        XCTAssertEqual(noObjectId.outcome, .missingIdentifier)
        XCTAssertNil(noObjectId.httpStatus, "nothing was sent")

        let noGraphStatus = ActivationDiagnostics.event(for: .notAuthorized, activationPath: path, detail: MapperFixtures.detail(.tokenSilent))
        XCTAssertEqual(noGraphStatus.httpStatus, 400, "the sign-in's status when Graph gave none")

        let signIn = ActivationDiagnostics.event(for: .signInDidNotFinish(.underlying("x")), activationPath: path,
                                                 detail: MapperFixtures.detail(.tokenInteractive, urlErrorCode: -1005))
        XCTAssertEqual(signIn.outcome, .transportError)
        XCTAssertEqual(signIn.urlErrorCode, -1005)

        let own = ActivationDiagnostics.event(for: .signInDidNotFinish(.underlying("x")), activationPath: path,
                                              detail: MapperFixtures.detail(.tokenInteractive, urlErrorCode: -1005), urlErrorCode: -1001)
        XCTAssertEqual(own.urlErrorCode, -1001, "the request's own code before the sign-in's")
        XCTAssertEqual(own.outcome, .transportError)

        let signInsStep = ActivationDiagnostics.event(for: .signInDidNotFinish(.underlying("x")), activationPath: path,
                                                      detail: MapperFixtures.detail(.signIn, urlErrorCode: -1005))
        XCTAssertEqual(signInsStep.outcome, .unknown, "a code kept by the first sign-in is not the activation's")
        XCTAssertNil(signInsStep.urlErrorCode)
    }
}
