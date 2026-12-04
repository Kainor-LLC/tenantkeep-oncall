import XCTest
import AuthKit
@testable import CredentialKit

// FileVaultKeyService (2.1 item 9a, loop 1): the parser, the switch, the request, the scope
// and the demo. The live service runs against a stand-in for Graph that the module's internal
// initializer hands it, so every test here runs the code that ships.
//
// No key-shaped literal appears in this file: test keys are built at run time.

private func read(_ value: SensitiveValue) -> String {
    var out = ""
    value.withValue { out = $0 }
    return out
}

/// Six groups of four, as the probe saw, built at run time.
private let sampleKey = ["AAAA", "BBBB", "CCCC", "DDDD", "EEEE", "FFFF"].joined(separator: "-")

private func json(_ object: Any) -> Data {
    try! JSONSerialization.data(withJSONObject: object, options: [.fragmentsAllowed])
}

final class FileVaultKeyParsingTests: XCTestCase {

    func test_theShapeTheProbeSaw() throws {
        let body = json([
            "@odata.context": "https://graph.microsoft.com/beta/$metadata#Edm.String",
            "value": sampleKey,
        ])
        let key = try FileVaultKeyService.key(from: body)
        XCTAssertEqual(read(key), sampleKey)
        XCTAssertEqual(read(key).count, 29)
        key.wipe()
        XCTAssertTrue(key.isWiped)
    }

    func test_aBareStringIsReadToo() throws {
        let key = try FileVaultKeyService.key(from: json(sampleKey))
        XCTAssertEqual(read(key), sampleKey)
    }

    func test_noKeyIsAnEmptyCredentialSet() {
        let bodies: [(String, Data)] = [
            ("missing", json(["@odata.context": "x"])),
            ("null", json(["value": NSNull()])),
            ("empty", json(["value": ""])),
            ("bare empty", json("")),
            ("bare null", Data("null".utf8)),
            ("no body", Data()),
            ("whitespace", Data(" \n".utf8)),
        ]
        for (name, body) in bodies {
            XCTAssertThrowsError(try FileVaultKeyService.key(from: body), name) { error in
                XCTAssertEqual(error as? CredentialError, .emptyCredentialSet, name)
            }
        }
    }

    func test_aValueOfOnlyWhitespaceIsNoKey() {
        let bodies: [(String, Data)] = [
            ("spaces", json(["value": "   "])),
            ("tab and newline", json(["value": "\t\n"])),
            ("bare spaces", json("  ")),
        ]
        for (name, body) in bodies {
            XCTAssertThrowsError(try FileVaultKeyService.key(from: body), name) { error in
                XCTAssertEqual(error as? CredentialError, .emptyCredentialSet, name)
            }
        }
    }

    func test_anythingElseIsADecodeFailure_carryingNothingFromTheBody() {
        let bodies: [(String, Data)] = [
            ("not JSON", Data(("<html>" + sampleKey).utf8)),
            ("a number", json(["value": 42])),
            ("an object", json(["value": ["key": sampleKey]])),
            ("an array", json([sampleKey])),
        ]
        for (name, body) in bodies {
            XCTAssertThrowsError(try FileVaultKeyService.key(from: body), name) { error in
                XCTAssertEqual(error as? CredentialError, .decodeFailure, name)
                XCTAssertFalse(String(describing: error).contains("AAAA"), name)
            }
        }
    }
}

/// Microsoft Graph, stood in for: answers every request with `status` and `body`, and keeps
/// each request sent.
private final class FileVaultGraph: URLProtocol {
    nonisolated(unsafe) static var sent: [URLRequest] = []
    nonisolated(unsafe) static var status = 200
    nonisolated(unsafe) static var body = Data()
    static let lock = NSLock()

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let (status, body) = Self.lock.withLock { () -> (Int, Data) in
            Self.sent.append(request)
            return (Self.status, Self.body)
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: nil, headerFields: [:])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: body)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    static func answer(_ status: Int, _ body: Data) { lock.withLock { self.status = status; self.body = body } }
    static func reset() { lock.withLock { sent = []; status = 200; body = Data() } }
    static var requests: [URLRequest] { lock.withLock { sent } }
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [FileVaultGraph.self]
        return URLSession(configuration: cfg)
    }
}

/// Keeps each token request: its scopes and whether it may prompt.
private actor RecordingAuth: AuthManaging {
    private(set) var asked: [(scopes: [String], interactive: Bool)] = []
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "admin@example.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        asked.append((scopes, allowInteractive))
        return "fake-token"
    }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

final class FileVaultKeyServiceTests: XCTestCase {

    private let mac = DeviceCredentialTarget(platform: .macOS, entraDeviceId: nil, managedDeviceId: "m-123", deviceName: "MBP-01")

    override func setUp() { super.setUp(); FileVaultGraph.reset() }
    override func tearDown() { FileVaultGraph.reset(); super.tearDown() }

    private func service(_ auth: RecordingAuth, on: Bool) -> FileVaultKeyService {
        FileVaultKeyService(auth: auth, revealEnabled: { on }, session: FileVaultGraph.session())
    }

    func test_switchOff_refusesBeforeAnyTokenOrRequest() async {
        let auth = RecordingAuth()
        FileVaultGraph.answer(200, json(["value": sampleKey]))
        do {
            _ = try await service(auth, on: false).reveal(for: mac)
            XCTFail("expected unsupportedOnPlatform")
        } catch {
            guard case .unsupportedOnPlatform(let platform, let reason)? = error as? CredentialError else {
                return XCTFail("expected unsupportedOnPlatform, got \(error)")
            }
            XCTAssertEqual(platform, .macOS)
            XCTAssertEqual(reason, FileVaultKeyService.revealOffReason)
        }
        let asked = await auth.asked
        XCTAssertTrue(asked.isEmpty, "No token, so no consent prompt, while the switch is off.")
        XCTAssertTrue(FileVaultGraph.requests.isEmpty, "No request while the switch is off.")
    }

    func test_theOffSwitchIsDefault() async {
        let auth = RecordingAuth()
        let s = FileVaultKeyService(auth: auth)
        do {
            _ = try await s.reveal(for: mac)
            XCTFail("expected unsupportedOnPlatform")
        } catch {
            guard case .unsupportedOnPlatform? = error as? CredentialError else {
                return XCTFail("expected unsupportedOnPlatform, got \(error)")
            }
        }
        let asked = await auth.asked
        XCTAssertTrue(asked.isEmpty)
    }

    func test_switchOn_getsTheBetaFunctionForTheDevice_andReturnsTheKey() async throws {
        let auth = RecordingAuth()
        FileVaultGraph.answer(200, json(["@odata.context": "x", "value": sampleKey]))
        let key = try await service(auth, on: true).reveal(for: mac)
        XCTAssertEqual(read(key), sampleKey)

        let requests = FileVaultGraph.requests
        XCTAssertEqual(requests.count, 1)
        let request = try XCTUnwrap(requests.first)
        XCTAssertEqual(request.httpMethod, "GET")
        XCTAssertEqual(request.url?.absoluteString,
                       "https://graph.microsoft.com/beta/deviceManagement/managedDevices/m-123/getFileVaultKey")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Authorization"), "Bearer fake-token")

        let asked = await auth.asked
        XCTAssertEqual(asked.count, 1)
        XCTAssertEqual(asked.first?.scopes, [LapsCredentialScopes.macOSReveal])
        XCTAssertEqual(asked.first?.interactive, true, "A first reveal may still need to prompt for consent.")
    }

    func test_errorsAreMappedAsTheOtherReadsMapThem() async {
        let cases: [(Int, Data, CredentialError)] = [
            (403, Data("{}".utf8), .notAuthorized),
            (401, Data("{}".utf8), .notAuthorized),
            (404, Data("{}".utf8), .notLapsEnabled),
            (500, Data("{}".utf8), .serviceUnavailable(status: 500)),
            (200, json(["value": NSNull()]), .emptyCredentialSet),
            (200, Data(), .emptyCredentialSet),
        ]
        for (status, body, expected) in cases {
            FileVaultGraph.reset()
            FileVaultGraph.answer(status, body)
            do {
                _ = try await service(RecordingAuth(), on: true).reveal(for: mac)
                XCTFail("expected \(expected) for \(status)")
            } catch {
                XCTAssertEqual(error as? CredentialError, expected, "status \(status)")
            }
            XCTAssertEqual(FileVaultGraph.requests.count, 1, "sent once, never again by itself")
        }
    }

    func test_aMissingManagedDeviceIdSendsNothing() async {
        let auth = RecordingAuth()
        let target = DeviceCredentialTarget(platform: .macOS, entraDeviceId: "e1", managedDeviceId: nil)
        do {
            _ = try await service(auth, on: true).reveal(for: target)
            XCTFail("expected missingIdentifier")
        } catch {
            guard case .missingIdentifier? = error as? CredentialError else {
                return XCTFail("expected missingIdentifier, got \(error)")
            }
        }
        let asked = await auth.asked
        XCTAssertTrue(asked.isEmpty)
        XCTAssertTrue(FileVaultGraph.requests.isEmpty)
    }

    func test_aWindowsDeviceSendsNothing() async {
        let auth = RecordingAuth()
        let target = DeviceCredentialTarget(platform: .windows, entraDeviceId: "e1", managedDeviceId: "m1")
        do {
            _ = try await service(auth, on: true).reveal(for: target)
            XCTFail("expected unsupportedOnPlatform")
        } catch {
            guard case .unsupportedOnPlatform(let platform, _)? = error as? CredentialError else {
                return XCTFail("expected unsupportedOnPlatform, got \(error)")
            }
            XCTAssertEqual(platform, .windows)
        }
        XCTAssertTrue(FileVaultGraph.requests.isEmpty)
    }
}

final class FileVaultKeyScopeTests: XCTestCase {

    func test_theScopeIsTheMacRevealsAndRoutesToDeviceActions() throws {
        XCTAssertEqual(LapsCredentialScopes.fileVaultKey, LapsCredentialScopes.macOSReveal)
        XCTAssertEqual(LapsCredentialScopes.fileVaultKey, "DeviceManagementManagedDevices.PrivilegedOperations.All")
        let s = FileVaultKeyService(auth: RecordingAuth())
        XCTAssertEqual(s.revealScopes, [LapsCredentialScopes.macOSReveal])
        XCTAssertEqual(try ScopeRouter.registration(for: s.revealScopes), .deviceActions)
        XCTAssertFalse(LapsCredentialScopes.signInBaseline.contains(LapsCredentialScopes.fileVaultKey),
                       "Asked for at the switch, never at sign-in.")
    }
}

final class DemoFileVaultKeyTests: XCTestCase {

    private func target(_ id: String) -> DeviceCredentialTarget {
        DeviceCredentialTarget(platform: .macOS, entraDeviceId: nil, managedDeviceId: id)
    }

    func test_offByDefault() async {
        do {
            _ = try await DemoFileVaultKeyService(latency: .milliseconds(1)).reveal(for: target("m1"))
            XCTFail("expected unsupportedOnPlatform")
        } catch {
            guard case .unsupportedOnPlatform? = error as? CredentialError else {
                return XCTFail("expected unsupportedOnPlatform, got \(error)")
            }
        }
    }

    func test_theDemoKeyHasTheRealShape_startsWithDEMO_andIsStablePerDevice() async throws {
        let demo = DemoFileVaultKeyService(latency: .milliseconds(1), revealEnabled: true)
        let first = read(try await demo.reveal(for: target("m1")))
        let again = read(try await demo.reveal(for: target("m1")))
        let other = read(try await demo.reveal(for: target("m2")))

        XCTAssertTrue(first.hasPrefix("DEMO-"), "Demo keys must be obviously fake.")
        XCTAssertEqual(first.count, 29)
        let groups = first.split(separator: "-", omittingEmptySubsequences: false)
        XCTAssertEqual(groups.count, 6)
        XCTAssertTrue(groups.allSatisfy { $0.count == 4 })
        XCTAssertEqual(first, again, "The same Mac shows the same key.")
        XCTAssertEqual(first, DemoFileVaultKeyService.demoKey(for: "m1"))
        XCTAssertNotEqual(first, other)
    }

    /// The switch is read at each reveal, as the live service reads it: a service built
    /// while it was off reveals once it is turned on, and stops once it is turned off.
    func test_theSwitchIsReadAtEachReveal() async throws {
        let switchOn = LockedFlag()
        let demo = DemoFileVaultKeyService(latency: .milliseconds(1), revealEnabled: { switchOn.value })

        do {
            _ = try await demo.reveal(for: target("m1"))
            XCTFail("expected unsupportedOnPlatform while the switch is off")
        } catch {
            guard case .unsupportedOnPlatform? = error as? CredentialError else {
                return XCTFail("expected unsupportedOnPlatform, got \(error)")
            }
        }

        switchOn.value = true
        let revealed = read(try await demo.reveal(for: target("m1")))
        XCTAssertEqual(revealed, DemoFileVaultKeyService.demoKey(for: "m1"))

        switchOn.value = false
        do {
            _ = try await demo.reveal(for: target("m1"))
            XCTFail("expected unsupportedOnPlatform once the switch is off again")
        } catch {
            guard case .unsupportedOnPlatform? = error as? CredentialError else {
                return XCTFail("expected unsupportedOnPlatform, got \(error)")
            }
        }
    }
}

/// A switch a `@Sendable` closure can read while the test turns it.
private final class LockedFlag: @unchecked Sendable {
    private let lock = NSLock()
    private var stored = false
    var value: Bool {
        get { lock.lock(); defer { lock.unlock() }; return stored }
        set { lock.lock(); stored = newValue; lock.unlock() }
    }
}
