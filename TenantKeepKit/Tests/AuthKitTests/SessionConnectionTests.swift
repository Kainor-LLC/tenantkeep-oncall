import XCTest
@testable import AuthKit

// The session's one connection (loop task 35). What is tested is what stops the app when it
// is wrong: a request created on a URLSession after it was invalidated. Every test here uses
// a real URLSession, really invalidated, with requests answered by a stub protocol.

/// Answers every request after `delay`, with 200 and an empty body, and counts those for
/// the running test's URL: a request a test before it started on its way out can still
/// arrive here after that test.
private final class ConnectionStub: URLProtocol, @unchecked Sendable {
    static let lock = NSLock()
    nonisolated(unsafe) static var started = 0
    nonisolated(unsafe) static var delay: TimeInterval = 0
    nonisolated(unsafe) static var counted: URL?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    private var stopped = false

    override func startLoading() {
        let delay = Self.lock.withLock { () -> TimeInterval in
            if request.url == Self.counted { Self.started += 1 }
            return Self.delay
        }
        DispatchQueue.global().asyncAfter(deadline: .now() + delay) { [self] in
            guard !Self.lock.withLock({ stopped }) else { return }
            let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!
            client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
            client?.urlProtocol(self, didLoad: Data("{}".utf8))
            client?.urlProtocolDidFinishLoading(self)
        }
    }

    override func stopLoading() { Self.lock.withLock { stopped = true } }

    static func reset(delay: TimeInterval = 0, counting url: URL? = nil) {
        lock.withLock { started = 0; Self.delay = delay; if let url { counted = url } }
    }
    static var count: Int { lock.withLock { started } }

    static func connection() -> SessionConnection {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [ConnectionStub.self]
        return SessionConnection(URLSession(configuration: cfg))
    }
}

final class SessionConnectionTests: XCTestCase {

    /// A URL of this test's own, so only its requests are counted.
    private let url = URL(string: "https://graph.microsoft.com/v1.0/organization?test=" + UUID().uuidString)!
    private var request: URLRequest { URLRequest(url: url) }

    override func setUp() {
        super.setUp()
        ConnectionStub.reset(counting: url)
    }

    func test_anOpenConnectionSends() async throws {
        let connection = ConnectionStub.connection()
        let (data, response) = try await connection.data(for: request)
        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        XCTAssertEqual(String(decoding: data, as: UTF8.self), "{}")
        XCTAssertEqual(ConnectionStub.count, 1)
        connection.end()
    }

    /// After the end, a request creates nothing on the invalidated URLSession and fails as
    /// the connection's end.
    func test_anEndedConnectionCreatesNoRequest() async {
        let connection = ConnectionStub.connection()
        connection.end()
        XCTAssertTrue(connection.hasEnded)
        do {
            _ = try await connection.data(for: request)
            XCTFail("an ended connection sends nothing")
        } catch {
            XCTAssertTrue(error is SessionConnectionEnded, "\(error)")
        }
        XCTAssertEqual(ConnectionStub.count, 0)
        connection.end()
    }

    /// A request out when the session ends is cancelled with it, as invalidateAndCancel did.
    func test_aRequestOutAtTheEndIsCutOff() async throws {
        ConnectionStub.reset(delay: 2, counting: url)
        let connection = ConnectionStub.connection()
        let out = Task { try await connection.data(for: request) }
        while ConnectionStub.count < 1 { try await Task.sleep(for: .milliseconds(5)) }
        connection.end()
        do {
            _ = try await out.value
            XCTFail("the request out should be cut off")
        } catch {
            XCTAssertEqual((error as? URLError)?.code, .cancelled, "\(error)")
        }
    }

    /// The calling task's cancellation reaches the request, as it does with
    /// `URLSession.data(for:)`.
    func test_cancellingTheCallerCancelsTheRequest() async throws {
        ConnectionStub.reset(delay: 2, counting: url)
        let connection = ConnectionStub.connection()
        let out = Task { try await connection.data(for: request) }
        while ConnectionStub.count < 1 { try await Task.sleep(for: .milliseconds(5)) }
        out.cancel()
        do {
            _ = try await out.value
            XCTFail("the request should be cancelled")
        } catch {
            XCTAssertEqual((error as? URLError)?.code, .cancelled, "\(error)")
        }
        connection.end()
    }

    /// Ending with the requests out left to finish, as the watch's background session does
    /// when the screens take over: the one out finishes, a new one is refused.
    func test_endingWithoutCancellingLetsTheRequestOutFinish() async throws {
        ConnectionStub.reset(delay: 0.3, counting: url)
        let connection = ConnectionStub.connection()
        let out = Task { try await connection.data(for: request) }
        while ConnectionStub.count < 1 { try await Task.sleep(for: .milliseconds(5)) }
        connection.end(cancellingInFlight: false)
        let (_, response) = try await out.value
        XCTAssertEqual((response as? HTTPURLResponse)?.statusCode, 200)
        do {
            _ = try await connection.data(for: request)
            XCTFail("a new request after the end is refused")
        } catch {
            XCTAssertTrue(error is SessionConnectionEnded, "\(error)")
        }
        XCTAssertEqual(ConnectionStub.count, 1)
    }

    /// The end races requests being started on other threads (loop task 33's review, R2-3).
    /// Each request either went out before the end and was cut off or answered, or was
    /// refused without being created. One created on the invalidated URLSession would stop
    /// the test process.
    func test_anEndRacingRequestsNeverCreatesOneOnTheInvalidatedSession() async {
        for _ in 0..<20 {
            let connection = ConnectionStub.connection()
            let outcomes = await withTaskGroup(of: String.self) { group in
                for index in 0..<40 {
                    group.addTask {
                        if index == 20 { connection.end(); return "end" }
                        do {
                            _ = try await connection.data(for: self.request)
                            return "answered"
                        } catch is SessionConnectionEnded {
                            return "refused"
                        } catch let error as URLError where error.code == .cancelled {
                            return "cutOff"
                        } catch {
                            return "other: \(error)"
                        }
                    }
                }
                var all: [String] = []
                for await outcome in group { all.append(outcome) }
                return all
            }
            XCTAssertEqual(outcomes.filter { $0 == "end" }.count, 1)
            XCTAssertEqual(outcomes.filter { $0.hasPrefix("other") }, [])
            XCTAssertTrue(connection.hasEnded)
        }
    }
}
