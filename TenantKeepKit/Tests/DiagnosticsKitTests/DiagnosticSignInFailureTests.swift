import XCTest
@testable import AuthKit
import InventoryKit
import PrivilegedAccessKit
@testable import DiagnosticsKit

// C10b. The interactive sign-in's failure, decided in one package function the Mac menu bar
// app calls (C10a review, R1-1), compared with the phone's catch as it is in
// TenantKeepOnCallApp.swift at 789f6d2 (`AppRootModel.signIn()`, the two catch blocks and
// `recordSignInFailure`), copied below with only the recording replaced by a return. The
// phone still runs its own copy, because that file is another lane's; this keeps the two
// the same until the phone calls the package's. The activation's thrown-error line is
// compared with the phone's `activate` catch (the same file) the same way.

private enum PhoneAsAt789f6d2 {

    static func signInFailure(_ error: Error, kept detail: AuthFailureDetail?) -> DiagnosticEvent {
        func record(_ outcome: DiagnosticOutcome, urlErrorCode: Int? = nil) -> DiagnosticEvent {
            SignInDiagnostics.event(.signIn, outcome, detail: detail, urlErrorCode: urlErrorCode)
        }
        if let error = error as? AuthError {
            if ConsentDiagnostics.state(from: error) != nil {
                return record(.consentRequired)
            } else if SignInFailureLine.wasDeclined(error, kept: detail) {
                return record(.consentRequired)
            } else if case .userCancelled = error {
                return record(.userCancelled)
            } else if case .tenantMismatch = error {
                return record(.tenantMismatch)
            } else if case .noAccount = error {
                return record(.missingIdentifier)
            } else {
                let code = SignInDiagnostics.urlErrorCode(for: error, kept: detail, from: [.signIn])
                return record(SignInDiagnostics.outcome(for: error, urlErrorCode: code), urlErrorCode: code)
            }
        }
        return record(SignInDiagnostics.outcome(ofSignInOrConnection: error) ?? .unknown,
                      urlErrorCode: DiagnosticEvent.urlErrorCode(of: error))
    }

    static func activationFailure(_ error: Error, path: String, detail: AuthFailureDetail?, captured: Int?) -> DiagnosticEvent {
        if let error = error as? PrivilegedAccessError {
            return ActivationDiagnostics.event(for: error, activationPath: path, detail: detail, urlErrorCode: captured)
        } else if error is CancellationError {
            return ActivationDiagnostics.event(for: .cancelled, activationPath: path, detail: detail, urlErrorCode: captured)
        }
        return ActivationDiagnostics.event(for: .transport, activationPath: path, detail: detail,
                                           urlErrorCode: captured ?? DiagnosticEvent.urlErrorCode(of: error))
    }
}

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

final class DiagnosticSignInFailureTests: XCTestCase {

    private var authErrors: [AuthError] {
        [.noAccount, .interactionRequired, .sessionEnded(.home), .sessionEnded(.customer(nil)), .consentRequired,
         .userCancelled, .tenantMismatch, .differentAccount, .underlying(""), .underlying("MSAL error -50002"),
         .underlying("AADSTS65001 consent"), .underlying("AADSTS65004 declined"), .underlying("access_denied"),
         .underlying("Authorization_RequestDenied"), RegistrationSource.customersUnavailable]
    }

    private var errors: [Error] {
        authErrors.map { $0 as Error } + [
            URLError(.notConnectedToInternet), URLError(.cancelled), URLError(.timedOut), CancellationError(),
            SessionConnectionEnded(), InventoryClosed(), NSError(domain: NSURLErrorDomain, code: -1005),
            NSError(domain: "other", code: 1),
            NSError(domain: "other", code: 2, userInfo: [NSUnderlyingErrorKey: NSError(domain: NSURLErrorDomain, code: -1001)]),
        ]
    }

    private var details: [AuthFailureDetail?] {
        var all: [AuthFailureDetail?] = [nil]
        for step in [AuthStep.signIn, .tokenSilent, .tokenInteractive] {
            for code in [nil, -999, -1009] as [Int?] {
                all.append(MapperFixtures.detail(step, urlErrorCode: code))
                all.append(AuthFailureDetail(step: step, urlErrorCode: code))
                all.append(AuthFailureDetail(step: step, aadErrorCode: "AADSTS65004", oauthError: "access_denied", urlErrorCode: code))
                all.append(AuthFailureDetail(step: step, oauthError: "access_denied", urlErrorCode: code))
                all.append(AuthFailureDetail(step: step, aadErrorCode: "AADSTS65001", urlErrorCode: code))
            }
        }
        return all
    }

    func testTheSignInFailureIsThePhonesOverEveryInput() {
        var compared = 0
        for error in errors {
            for detail in details {
                let package = SignInDiagnostics.signInFailureEvent(error, kept: detail)
                let phone = PhoneAsAt789f6d2.signInFailure(error, kept: detail)
                XCTAssertEqual(fields(package), fields(phone), "\(error) with \(String(describing: detail))")
                let pair = SignInDiagnostics.signInFailure(error, kept: detail)
                XCTAssertEqual(pair.outcome, package.outcome)
                XCTAssertEqual(pair.urlErrorCode, package.urlErrorCode)
                compared += 1
            }
        }
        XCTAssertGreaterThan(compared, 1000)
    }

    func testTheSignInFailureByValue() {
        let declined = AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS65004", oauthError: "access_denied")
        let dropped = AuthFailureDetail(step: .signIn, urlErrorCode: -1005)
        let switchs = AuthFailureDetail(step: .tokenSilent, urlErrorCode: -1005)
        let expected: [(Error, AuthFailureDetail?, DiagnosticOutcome, Int?)] = [
            (AuthError.consentRequired, nil, .consentRequired, nil),
            (AuthError.underlying("AADSTS65001"), dropped, .consentRequired, nil),
            // A cancel that the kept detail says was a decline on the approval page.
            (AuthError.userCancelled, declined, .consentRequired, nil),
            (AuthError.userCancelled, nil, .userCancelled, nil),
            (AuthError.tenantMismatch, nil, .tenantMismatch, nil),
            (AuthError.differentAccount, nil, .tenantMismatch, nil),
            (AuthError.noAccount, nil, .missingIdentifier, nil),
            (AuthError.interactionRequired, nil, .notAuthorized, nil),
            (AuthError.sessionEnded(.home), nil, .notAuthorized, nil),
            (AuthError.underlying("MSAL error -50000"), nil, .unknown, nil),
            (AuthError.underlying("MSAL error -50000"), dropped, .transportError, -1005),
            // A code kept by a token request, not this sign-in, is not the sign-in's.
            (AuthError.underlying("MSAL error -50000"), switchs, .unknown, nil),
            (URLError(.notConnectedToInternet), nil, .transportError, -1009),
            (URLError(.cancelled), nil, .userCancelled, -999),
            (CancellationError(), nil, .userCancelled, nil),
            (NSError(domain: "other", code: 1), nil, .unknown, nil),
        ]
        for (error, detail, outcome, code) in expected {
            let event = SignInDiagnostics.signInFailureEvent(error, kept: detail)
            XCTAssertEqual(event.operation, .signIn, "\(error)")
            XCTAssertEqual(event.outcome, outcome, "\(error) with \(String(describing: detail))")
            XCTAssertEqual(event.urlErrorCode, code, "\(error) with \(String(describing: detail))")
        }
        // The kept detail's allowlisted fields ride on the line.
        let carried = SignInDiagnostics.signInFailureEvent(AuthError.underlying("x"), kept: MapperFixtures.detail(.signIn))
        XCTAssertEqual(carried.aadErrorCode, "AADSTS50076")
        XCTAssertEqual(carried.msalErrorCode, -50002)
        XCTAssertEqual(carried.correlationId, MapperFixtures.correlation)
        XCTAssertEqual(carried.httpStatus, 400)
        XCTAssertEqual(carried.brokerInvolved, true)
    }

    func testTheSessionStandingByValue() {
        let expected: [(SessionStanding, DiagnosticOutcome?)] = [
            (.current, nil), (.ended, .notAuthorized), (.endedInCustomer, .notAuthorized),
            (.disabled, .notAuthorized), (.removed, .notAuthorized), (.unknown, .unknown),
        ]
        for (standing, outcome) in expected {
            XCTAssertEqual(SignInDiagnostics.outcome(forSessionStanding: standing), outcome, "\(standing)")
        }
    }

    func testTheEligibleReadByValue() throws {
        let expected: [(Error, DiagnosticOutcome)] = [
            (PrivilegedAccessError.noEligibleAccess, .success),
            (PrivilegedAccessError.consentRequired, .consentRequired),
            (PrivilegedAccessError.signInRenewal(try MapperFixtures.renewal()), .claimsChallenge),
            (PrivilegedAccessError.notAuthorized, .notAuthorized),
            (PrivilegedAccessError.sessionEnded(scopes: ["x"], heard: .home), .notAuthorized),
            (PrivilegedAccessError.transport, .transportError),
            (PrivilegedAccessError.cancelled, .userCancelled),
            (PrivilegedAccessError.decodeFailure, .decodeFailure),
            (PrivilegedAccessError.serviceError(status: 400, code: nil), .badRequest),
            (PrivilegedAccessError.serviceError(status: 503, code: nil), .serviceUnavailable),
            (AuthError.noAccount, .missingIdentifier),
            (URLError(.timedOut), .transportError),
            (SessionConnectionEnded(), .userCancelled),
            (NSError(domain: "other", code: 1), .unknown),
        ]
        for (error, outcome) in expected {
            XCTAssertEqual(ActivationDiagnostics.eligibleReadOutcome(for: error), outcome, "\(error)")
        }
    }

    func testTheActivationsThrownErrorIsThePhones() throws {
        let thrown: [Error] = [
            PrivilegedAccessError.transport, PrivilegedAccessError.cancelled, PrivilegedAccessError.notSent,
            PrivilegedAccessError.serviceError(status: 400, code: "RoleAssignmentExists"),
            PrivilegedAccessError.claimsChallenge(try MapperFixtures.challenge()),
            PrivilegedAccessError.signInDidNotFinish(.underlying("x")), PrivilegedAccessError.signInDidNotFinish(.userCancelled),
            CancellationError(), URLError(.networkConnectionLost), NSError(domain: "other", code: 1),
        ]
        for error in thrown {
            for detail in [nil, MapperFixtures.detail(.tokenInteractive, urlErrorCode: -1009)] as [AuthFailureDetail?] {
                for captured in [nil, -1001] as [Int?] {
                    let package = ActivationDiagnostics.event(forThrown: error, activationPath: PrivilegedAccessGraph.roleActivationPath,
                                                              detail: detail, capturedCode: captured)
                    let phone = PhoneAsAt789f6d2.activationFailure(error, path: PrivilegedAccessGraph.roleActivationPath,
                                                                    detail: detail, captured: captured)
                    XCTAssertEqual(fields(package), fields(phone), "\(error) \(String(describing: detail)) \(String(describing: captured))")
                }
            }
        }
        let dropped = ActivationDiagnostics.event(forThrown: URLError(.networkConnectionLost),
                                                  activationPath: PrivilegedAccessGraph.roleActivationPath, detail: nil, capturedCode: nil)
        XCTAssertEqual(dropped.outcome, .transportError)
        XCTAssertEqual(dropped.urlErrorCode, -1005)
        XCTAssertEqual(dropped.operation, .roleActivation)
        XCTAssertEqual(dropped.endpointTemplate, PrivilegedAccessGraph.roleActivationPath)
        let cut = ActivationDiagnostics.event(forThrown: CancellationError(),
                                              activationPath: PrivilegedAccessGraph.roleActivationPath, detail: nil, capturedCode: -999)
        XCTAssertEqual(cut.outcome, .userCancelled)
        XCTAssertEqual(cut.urlErrorCode, -999)
    }
}
