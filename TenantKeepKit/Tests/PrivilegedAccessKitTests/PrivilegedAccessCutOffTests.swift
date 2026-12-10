import XCTest
import AuthKit
@testable import PrivilegedAccessKit

// Loop task 37: a PIM request cut off before Microsoft answered (`URLError.cancelled`, as at
// the Intune App SDK's restart, or a cancelled task) is `PrivilegedAccessError.cancelled`,
// not `.transport`. A dropped connection stays `.transport`. An activation cut off is never
// sent again. Runs the real service over a real URLSession, failed by `CutOffProtocol`.

/// Fails every request whose path contains a key with that key's URL error, and answers the
/// rest with an empty 500. Counts what was sent.
final class CutOffProtocol: URLProtocol {
    nonisolated(unsafe) static var failures: [String: URLError.Code] = [:]
    nonisolated(unsafe) static var requests: [(path: String, method: String)] = []
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        let path = request.url?.path ?? ""
        let code: URLError.Code? = Self.lock.withLock {
            Self.requests.append((path, request.httpMethod ?? ""))
            return Self.failures.first { path.lowercased().contains($0.key.lowercased()) }?.value
        }
        if let code {
            client?.urlProtocol(self, didFailWithError: URLError(code))
            return
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: 500, httpVersion: "HTTP/1.1", headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    static func reset() { lock.withLock { failures = [:]; requests = [] } }

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [CutOffProtocol.self]
        return URLSession(configuration: cfg)
    }
}

/// Never answers, so the calling task can be cancelled while the request is out.
final class HangingProtocol: URLProtocol {
    nonisolated(unsafe) static var started = 0
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() { Self.lock.withLock { Self.started += 1 } }
    override func stopLoading() {}

    static var count: Int { lock.withLock { started } }
    static func reset() { lock.withLock { started = 0 } }

    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [HangingProtocol.self]
        return URLSession(configuration: cfg)
    }
}

final class PrivilegedAccessCutOffTests: XCTestCase {

    private var auth: RecordingAuth!
    private var service: PrivilegedAccessService!

    private let role = EligibleAccess(
        id: "s1", kind: .directoryRole(roleDefinitionId: "7698a772-787b-4ac8-901f-60d6b08affd2", directoryScopeId: "/"),
        displayName: "Cloud Device Administrator", eligibilityEndsAt: nil)

    private var posts: Int { CutOffProtocol.lock.withLock { CutOffProtocol.requests.filter { $0.method == "POST" }.count } }

    override func setUp() {
        super.setUp()
        CutOffProtocol.reset()
        HangingProtocol.reset()
        auth = RecordingAuth()
        service = PrivilegedAccessService(auth: auth, session: CutOffProtocol.session())
    }

    override func tearDown() { CutOffProtocol.reset(); HangingProtocol.reset(); super.tearDown() }

    private func activationError() async -> Error? {
        do {
            _ = try await service.activate(role, justification: "INC-1", ticketNumber: nil, duration: "PT1H",
                                           policy: ActivationPolicy(maximumDuration: "PT8H", justificationRequired: true))
            return nil
        } catch {
            return error
        }
    }

    // MARK: - the activation

    func testAnActivationCutOffIsCancelledAndIsSentOnce() async {
        CutOffProtocol.failures = [PrivilegedAccessGraph.roleActivationPath: .cancelled]
        let error = await activationError()
        XCTAssertEqual(error as? PrivilegedAccessError, .cancelled)
        XCTAssertEqual(posts, 1, "a write cut off is never sent again")
    }

    func testADroppedConnectionIsStillTransportAndIsSentOnce() async {
        for code in [URLError.Code.networkConnectionLost, .notConnectedToInternet, .timedOut] {
            CutOffProtocol.reset()
            CutOffProtocol.failures = [PrivilegedAccessGraph.roleActivationPath: code]
            let error = await activationError()
            XCTAssertEqual(error as? PrivilegedAccessError, .transport, "\(code)")
            XCTAssertEqual(posts, 1, "\(code)")
        }
    }

    /// Review R1-1: the URL system's code rides beside the error to a caller that captures
    /// it, for the diagnostics event. -999 for a cut-off, -1005 for a dropped connection.
    func testACaptureHoldsTheURLSystemsCodeForACutOffAndADroppedActivation() async {
        for (code, error) in [(URLError.Code.cancelled, PrivilegedAccessError.cancelled), (.networkConnectionLost, .transport)] {
            CutOffProtocol.reset()
            CutOffProtocol.failures = [PrivilegedAccessGraph.roleActivationPath: code]
            let capture = URLErrorCodeCapture()
            let thrown = await URLErrorCodeCapture.$current.withValue(capture) { await activationError() }
            XCTAssertEqual(thrown as? PrivilegedAccessError, error, "\(code)")
            XCTAssertEqual(capture.code, code.rawValue, "\(code)")
            XCTAssertEqual(posts, 1, "\(code)")
        }
    }

    /// Review R2-1: the policy read an activation makes for itself (the form had none) is
    /// not the activation. Its dropped connection leaves no code beside a POST Microsoft
    /// answered, and the POST's own cut-off or drop is still the code captured.
    func testAPolicyReadsURLErrorIsNotCapturedForTheActivation() async {
        let cases: [(URLError.Code?, PrivilegedAccessError, Int?)] = [
            (nil, .serviceError(status: 500, code: nil), nil),
            (.cancelled, .cancelled, -999),
            (.networkConnectionLost, .transport, -1005),
        ]
        for (postCode, error, captured) in cases {
            CutOffProtocol.reset()
            var failures: [String: URLError.Code] = [PrivilegedAccessGraph.policyPath: .networkConnectionLost]
            if let postCode { failures[PrivilegedAccessGraph.roleActivationPath] = postCode }
            CutOffProtocol.failures = failures
            let capture = URLErrorCodeCapture()
            let service = self.service!
            let role = self.role
            let thrown: Error? = await URLErrorCodeCapture.$current.withValue(capture) {
                do {
                    _ = try await service.activate(role, justification: "INC-1", ticketNumber: nil,
                                                   duration: "PT1H", policy: nil)
                    return nil
                } catch { return error }
            }
            XCTAssertEqual(thrown as? PrivilegedAccessError, error, "\(String(describing: postCode))")
            XCTAssertEqual(capture.code, captured, "\(String(describing: postCode))")
            let gets = CutOffProtocol.lock.withLock {
                CutOffProtocol.requests.filter { $0.method == "GET" && $0.path.contains(PrivilegedAccessGraph.policyPath) }.count
            }
            XCTAssertEqual(gets, 1, "the policy was read, and dropped")
            XCTAssertEqual(posts, 1, "\(String(describing: postCode))")
        }
    }

    /// A capture made for one call notes nothing from a call outside it, and a call that
    /// met no URL error leaves it empty.
    func testACaptureNotesNothingOutsideItsCallOrForAnAnswer() async {
        let capture = URLErrorCodeCapture()
        CutOffProtocol.failures = [PrivilegedAccessGraph.roleActivationPath: .networkConnectionLost]
        _ = await activationError()
        XCTAssertNil(capture.code, "outside the call")
        CutOffProtocol.reset()
        _ = await URLErrorCodeCapture.$current.withValue(capture) { await activationError() }
        XCTAssertNil(capture.code, "an empty 500 is not a URL error")
    }

    func testAnActivationWhoseTaskIsCancelledWhileItIsOutIsCancelled() async throws {
        let service = PrivilegedAccessService(auth: auth, session: HangingProtocol.session())
        let role = self.role
        let task = Task {
            try await service.activate(role, justification: "INC-1", ticketNumber: nil, duration: "PT1H",
                                       policy: ActivationPolicy(maximumDuration: "PT8H", justificationRequired: true))
        }
        let deadline = Date().addingTimeInterval(5)
        while HangingProtocol.count == 0, Date() < deadline { await Task.yield() }
        XCTAssertEqual(HangingProtocol.count, 1, "the activation is out")
        task.cancel()
        do {
            _ = try await task.value
            XCTFail("a cancelled activation returns no outcome")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .cancelled, "\(error)")
        }
        XCTAssertEqual(HangingProtocol.count, 1, "not sent again")
    }

    // MARK: - the reads

    func testAReadOfWhatCanBeActivatedCutOffIsCancelled() async {
        CutOffProtocol.failures = ["filterByCurrentUser": .cancelled]
        do {
            _ = try await service.eligibleAccess()
            XCTFail("both surfaces were cut off")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .cancelled)
        }
    }

    func testAReadOfWhatCanBeActivatedWithTheConnectionDroppedIsTransport() async {
        CutOffProtocol.failures = ["filterByCurrentUser": .networkConnectionLost]
        do {
            _ = try await service.eligibleAccess()
            XCTFail("both surfaces failed")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .transport)
        }
    }

    func testAStatusReadCutOffIsCancelledAndADroppedOneTransport() async {
        CutOffProtocol.failures = [PrivilegedAccessGraph.roleActivationPath: .cancelled]
        do {
            _ = try await service.status(ofRequest: "r1", for: role)
            XCTFail("cut off")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .cancelled)
        }
        CutOffProtocol.failures = [PrivilegedAccessGraph.roleActivationPath: .networkConnectionLost]
        do {
            _ = try await service.status(ofRequest: "r1", for: role)
            XCTFail("dropped")
        } catch {
            XCTAssertEqual(error as? PrivilegedAccessError, .transport)
        }
    }

    // MARK: - the Mac menu bar app

    @MainActor
    func testTheMacSaysACutOffActivationOrADroppedOneMayHaveArrived() async {
        CutOffProtocol.failures = [PrivilegedAccessGraph.roleActivationPath: .cancelled]
        let cutOff = await MenuBarActivation.activate(role, justification: "INC-1", duration: "PT1H", through: service,
                                                      signIn: {}, check: { .go })
        XCTAssertEqual(cutOff, MenuBarActivation.cutOffLine)
        // The iPhone's words since L1, word for word.
        XCTAssertEqual(cutOff, "The request was cut off before Microsoft answered, so TenantKeep can't tell whether it was activated. Microsoft may have received it. Check My roles in Privileged Identity Management, in the Microsoft Entra admin center, before you try again.")
        XCTAssertTrue(cutOff.contains("can't tell whether it was activated"))
        XCTAssertFalse(cutOff.contains("Nothing was activated"))
        XCTAssertEqual(posts, 1, "not sent again")

        CutOffProtocol.reset()
        CutOffProtocol.failures = [PrivilegedAccessGraph.roleActivationPath: .networkConnectionLost]
        let dropped = await MenuBarActivation.activate(role, justification: "INC-1", duration: "PT1H", through: service,
                                                       signIn: {}, check: { .go })
        // Sent, then the connection dropped before Microsoft answered: it may have arrived, so
        // not "Nothing was activated", as the iPhone says it (Z1; that was said until then).
        XCTAssertEqual(dropped, ActivationLines.activationConnectionFailed)
        XCTAssertFalse(dropped.contains("Nothing was activated"))
        XCTAssertFalse(dropped.contains("ticket number"))
        XCTAssertEqual(posts, 1, "not sent again")
    }

    func testTheMacRolesReadSaysNothingForACutOffReadOverAListAlreadyRead() async {
        CutOffProtocol.failures = ["filterByCurrentUser": .cancelled]
        do {
            _ = try await service.eligibleAccess()
            XCTFail("cut off")
        } catch {
            // Through the Roles view's own state, the one path a cut-off read takes (L1:
            // `eligibleReadLine` no longer has a case for it).
            var listed = MenuBarRoles()
            listed.answered([role])
            listed.failed(error) { nil }
            XCTAssertNil(listed.line)
            XCTAssertEqual(listed.eligible.map(\.id), [role.id], "what was read stays")
            // With nothing listed yet, it says the read was interrupted (C3).
            var empty = MenuBarRoles()
            empty.failed(error) { nil }
            XCTAssertEqual(empty.line, MenuBarActivation.interruptedReadLine)
        }
        CutOffProtocol.failures = ["filterByCurrentUser": .networkConnectionLost]
        do {
            _ = try await service.eligibleAccess()
            XCTFail("dropped")
        } catch {
            XCTAssertEqual(MenuBarActivation.eligibleReadLine(for: error), "Couldn't reach Microsoft to read eligible roles. Check your connection.")
        }
    }
}
