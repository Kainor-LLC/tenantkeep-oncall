import XCTest
@testable import AuthKit

// A5d item 1: a read through the organization's write app whose caller is written for the
// refusal (`GraphRequest.carriesWriteAppRefusal`, set by an approval's stage lookup) gets
// `RegistrationChecksPassed.writeAppNotChecked` as it is when its token is refused there, so
// the caller can say the write switches' plain line. Every other read keeps the transport
// failure A5c gave it, so no reader's catch meets an error it was not written for. Nothing is
// sent either way, and the call is recorded as a sign-in that failed.

/// Every token request is refused with `refusal`.
private final class RefusingAuth: AuthManaging, @unchecked Sendable {
    let refusal: AuthError
    init(_ refusal: AuthError) { self.refusal = refusal }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { throw refusal }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

private final class CountsReadSends: URLProtocol {
    nonisolated(unsafe) static var count = 0
    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        Self.count += 1
        client?.urlProtocol(self, didFailWithError: URLError(.notConnectedToInternet))
    }
    override func stopLoading() {}
}

private final class ReadRecords: @unchecked Sendable {
    private let lock = NSLock()
    private var items: [GraphCallRecord] = []
    func add(_ record: GraphCallRecord) { lock.withLock { items.append(record) } }
    var all: [GraphCallRecord] { lock.withLock { items } }
}

final class WriteAppNotCheckedReadTests: XCTestCase {
    private let records = ReadRecords()

    override func setUp() {
        super.setUp()
        CountsReadSends.count = 0
    }

    private func graph(_ refusal: AuthError) -> GraphClient {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [CountsReadSends.self]
        return GraphClient(auth: RefusingAuth(refusal), session: URLSession(configuration: cfg), retryPolicy: .none,
                           observer: { [records] in records.add($0) },
                           tracer: GraphResponseTracer(), sleep: { _ in })
    }

    private func stages(carryingRefusal: Bool) -> GraphRequest {
        var read = GraphRequest(path: "/identityGovernance/privilegedAccess/group/assignmentApprovals/ap-1/stages",
                                template: "/identityGovernance/privilegedAccess/group/assignmentApprovals/{id}/stages",
                                scopes: ["PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup"])
        read.carriesWriteAppRefusal = carryingRefusal
        return read
    }

    private struct Item: Decodable, Sendable { let id: String }

    func testAReadThatCarriesTheRefusalGetsItAsItIs() async {
        let graph = graph(RegistrationChecksPassed.writeAppNotChecked)
        do {
            _ = try await graph.collection(Item.self, from: stages(carryingRefusal: true), maxPages: 1)
            XCTFail("expected a refusal")
        } catch let error as AuthError {
            XCTAssertEqual(error, RegistrationChecksPassed.writeAppNotChecked)
            XCTAssertEqual(RegistrationChecksPassed.refusalLine(for: error), RegistrationCheckResult.writeAppNotSetUpLine)
        } catch {
            XCTFail("expected the sign-in's refusal, got \(error)")
        }
        XCTAssertEqual(CountsReadSends.count, 0, "nothing sent")
        XCTAssertEqual(records.all.count, 1)
        XCTAssertEqual(records.all.last?.refusal, .signInFailed)
        XCTAssertEqual(records.all.last?.endedBeforeSending, true)
        XCTAssertNil(records.all.last?.httpStatus)
    }

    /// The same through `send`.
    func testASentReadThatCarriesTheRefusalGetsItAsItIs() async {
        do {
            _ = try await graph(RegistrationChecksPassed.writeAppNotChecked).send(stages(carryingRefusal: true))
            XCTFail("expected a refusal")
        } catch let error as AuthError {
            XCTAssertEqual(error, RegistrationChecksPassed.writeAppNotChecked)
        } catch {
            XCTFail("expected the sign-in's refusal, got \(error)")
        }
        XCTAssertEqual(CountsReadSends.count, 0)
    }

    /// A read that does not carry it keeps the transport failure, as A5c left it.
    func testAReadThatDoesNotCarryTheRefusalKeepsTheTransportFailure() async {
        do {
            _ = try await graph(RegistrationChecksPassed.writeAppNotChecked).collection(Item.self, from: stages(carryingRefusal: false), maxPages: 1)
            XCTFail("expected a refusal")
        } catch let error as GraphError {
            XCTAssertEqual(error, .transport(status: -1))
        } catch {
            XCTFail("expected a GraphError, got \(error)")
        }
        XCTAssertEqual(records.all.last?.refusal, .signInFailed)
        XCTAssertEqual(CountsReadSends.count, 0)
    }

    /// Any other sign-in failure on a read that carries the refusal is as it was.
    func testAnotherSignInFailureOnAReadThatCarriesTheRefusalIsUnchanged() async {
        do {
            _ = try await graph(.underlying("library")).send(stages(carryingRefusal: true))
            XCTFail("expected a failure")
        } catch let error as GraphError {
            XCTAssertEqual(error, .transport(status: -1))
        } catch {
            XCTFail("expected a GraphError, got \(error)")
        }
    }

    func testTheFlagIsOffByDefault() {
        XCTAssertFalse(GraphRequest(path: "/me", scopes: ["User.Read"]).carriesWriteAppRefusal)
    }
}
