import XCTest
@testable import FeedbackKit

// Loop F7e, the parts that live in FeedbackKit and need no app: what the seventh Keychain item
// keeps beside the hash of the push address (the date, never the address), the threads read's
// `push`, and a call that waited behind an organization's erase sending and writing nothing.
// The behaviour through `FeedbackPush` and `FeedbackInbox` is run by the app's tests
// (TenantKeepOnCallTests/FeedbackPushAddressRefreshTests.swift).

@MainActor
final class FeedbackPushAddressTests: XCTestCase {

    private let base = URL(string: "https://feedback.example.invalid")!
    private let taken = Date(timeIntervalSince1970: 1_800_000_000)

    private func request(push: Bool = true) -> FeedbackKeychainRecord.Request {
        .init(reference: "TK-1", token: "token-1", sent: Date(timeIntervalSince1970: 1_700_000_000), push: push)
    }

    // MARK: - the date beside the hash (item 2)

    func testTheDateIsKeptBesideTheHashAndReadBack() throws {
        var record = FeedbackKeychainRecord(requests: [request()])
        record.markPushSent("tk-1", hash: "hash-a", at: taken)
        XCTAssertEqual(record.requests[0].pushSent, "hash-a")
        XCTAssertEqual(record.requests[0].pushSentAt, taken)

        let data = try JSONEncoder().encode(record)
        let read = try JSONDecoder().decode(FeedbackKeychainRecord.self, from: data)
        XCTAssertEqual(read, record)
        let object = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let kept = try XCTUnwrap((object["requests"] as? [[String: Any]])?.first)
        XCTAssertEqual(Set(kept.keys), ["reference", "token", "sent", "push", "pushSent", "pushSentAt"], "the date and the hash, never an address")
    }

    func testAnF7dHashWithNoDateReadsWithNone() throws {
        let earlier = #"{"requests":[{"reference":"TK-1","token":"token-1","sent":0,"push":true,"pushSent":"hash-a"}],"attestKeyAttested":false}"#
        let record = try JSONDecoder().decode(FeedbackKeychainRecord.self, from: Data(earlier.utf8))
        XCTAssertEqual(record.requests[0].pushSent, "hash-a")
        XCTAssertNil(record.requests[0].pushSentAt)
    }

    func testTheDateGoesWhereverTheHashGoes() {
        var record = FeedbackKeychainRecord(requests: [request()])
        record.markPushSent("TK-1", hash: "hash-a", at: taken)
        record.setPush("TK-1", on: false)
        XCTAssertNil(record.requests[0].pushSent)
        XCTAssertNil(record.requests[0].pushSentAt, "turned off")

        record.setPush("TK-1", on: true)
        record.markPushSent("TK-1", hash: "hash-a", at: taken)
        _ = record.owePushOffs(tries: 3)
        XCTAssertNil(record.requests[0].pushSentAt, "the organization turned feedback off")

        record.setPush("TK-1", on: true)
        record.markPushSent("TK-1", hash: "hash-a", at: taken)
        record.merge(recovered: [FeedbackRecoveredRequest(reference: "TK-1", token: "token-new", sent: taken)])
        XCTAssertNil(record.requests[0].pushSentAt, "found by email")

        record.setPush("TK-1", on: true)
        record.markPushSent("TK-1", hash: "hash-a", at: taken)
        record.add(request())
        XCTAssertEqual(record.requests[0].pushSentAt, taken, "the same request added again keeps it")
    }

    func testOnlyARequestWithTheSwitchOnIsMarked() {
        var record = FeedbackKeychainRecord(requests: [request(push: false)])
        record.markPushSent("TK-1", hash: "hash-a", at: taken)
        XCTAssertNil(record.requests[0].pushSent)
        XCTAssertNil(record.requests[0].pushSentAt)
    }

    // MARK: - the service holds no address (item 1)

    func testForgettingTheAddressKeepsTheSwitchOn() {
        var record = FeedbackKeychainRecord(requests: [request()])
        record.markPushSent("TK-1", hash: "hash-a", at: taken)
        XCTAssertTrue(record.forgetPushSent("tk-1"))
        XCTAssertTrue(record.requests[0].push, "the switch stays as the person left it")
        XCTAssertNil(record.requests[0].pushSent)
        XCTAssertNil(record.requests[0].pushSentAt)
        XCTAssertFalse(record.forgetPushSent("TK-1"), "nothing left to forget")
    }

    func testTheThreadsReadSaysWhetherTheServiceHoldsAnAddress() throws {
        let answer = #"{"threads":[{"reference":"TK-1","status":"received","push":false,"replies":[]},{"reference":"TK-2","status":"planned","push":true,"replies":[]},{"reference":"TK-3","status":"received","replies":[]}]}"#
        let threads = try XCTUnwrap(FeedbackThread.parse(Data(answer.utf8)))
        XCTAssertEqual(threads.map(\.push), [false, true, nil], "a service from before F7e does not say")
    }

    // MARK: - a call that waited behind an erase (item 6, W1 R2-2)

    /// A threads read asks for its turn while the erase holds the gate. The erase removes the
    /// item and says so; the read then gets its turn and sends nothing and writes nothing, so
    /// the item is not written back with a new App Attest key ID. A call asked after the erase
    /// goes as usual.
    func testACallThatWaitedBehindAnEraseSendsAndWritesNothing() async throws {
        let store = InMemoryFeedbackStore(FeedbackKeychainRecord(requests: [request()], attestKeyId: "kept-key", attestKeyAttested: true))
        let transport = CountingService()
        let gate = FeedbackCallGate()
        let sender = FeedbackSender(base: base, transport: transport, attest: NewKeyAttest(), store: store,
                                    failures: FeedbackFailureLog(), gate: gate)
        // The erase's turn.
        await gate.enter()
        let read = Task { await sender.threads(tokens: ["token-1"]) }
        let push = Task { await sender.push(tokenAtSend: { "token-1" }, address: nil, environment: "sandbox") }
        for _ in 0..<20 { await Task.yield() }

        try store.save(FeedbackKeychainRecord())
        gate.itemErased()
        gate.leave()

        let result = await read.value
        let pushed = await push.value
        XCTAssertEqual(result.failure, .keychain)
        XCTAssertNil(pushed, "nothing sent")
        XCTAssertEqual(transport.calls, 0, "no challenge, attestation or read went")
        XCTAssertEqual(try store.load(), FeedbackKeychainRecord(), "nothing written back, no key ID")

        let later = await sender.threads(tokens: ["token-1"])
        XCTAssertNil(later.failure)
        XCTAssertGreaterThan(transport.calls, 0, "a call asked after the erase goes")
    }

    /// The same for every other call that takes a turn (review finding R2-1 of F7e): a send,
    /// an answer, and both halves of finding requests by email, each in line behind the erase,
    /// send nothing and write nothing. A send is the one that matters most: it would attest a
    /// new key, file the request and write a reference, its reply token and the key ID back.
    func testASendAnAnswerAndARecoveryThatWaitedBehindAnEraseSendAndWriteNothing() async throws {
        let draft = FeedbackDraft(kind: .bug, text: "The list is empty", report: nil, email: "")
        let calls: [(String, @MainActor (FeedbackSender) async -> Bool)] = [
            ("send", { await $0.send(draft) == .failed(.keychain) }),
            ("reply", { await $0.reply(reference: "TK-1", token: "token-1", text: "Still empty") == .failed(.keychain) }),
            ("recoverStart", { await $0.recoverStart(email: "someone@example.invalid") == .failed(.keychain) }),
            ("recoverFinish", { await $0.recoverFinish(email: "someone@example.invalid", code: "123456") == .failed(.keychain) }),
        ]
        for (name, call) in calls {
            let store = InMemoryFeedbackStore(FeedbackKeychainRecord(requests: [request()], attestKeyId: "kept-key", attestKeyAttested: true))
            let transport = CountingService()
            let gate = FeedbackCallGate()
            let sender = FeedbackSender(base: base, transport: transport, attest: NewKeyAttest(), store: store,
                                        failures: FeedbackFailureLog(), gate: gate)
            // The erase's turn.
            await gate.enter()
            let waiting = Task { await call(sender) }
            for _ in 0..<20 { await Task.yield() }

            try store.save(FeedbackKeychainRecord())
            gate.itemErased()
            gate.leave()

            let refused = await waiting.value
            XCTAssertTrue(refused, name + " is refused as the item it would read is gone")
            XCTAssertEqual(transport.calls, 0, name + ": no challenge, attestation or call went")
            XCTAssertEqual(try store.load(), FeedbackKeychainRecord(), name + ": nothing written back, no key ID")
        }
    }
}

/// The feedback service, answering everything as an empty threads read or a taken push.
private final class CountingService: FeedbackTransport, @unchecked Sendable {
    private let lock = NSLock()
    private var made = 0
    var calls: Int { lock.lock(); defer { lock.unlock() }; return made }

    func perform(_ request: URLRequest) async throws -> (Data, Int) {
        lock.lock(); made += 1; lock.unlock()
        switch request.url?.path {
        case "/feedback/attest/challenge": return (try JSONSerialization.data(withJSONObject: ["challenge": "c"]), 200)
        case "/feedback/attest": return (Data("{}".utf8), 201)
        default: return (try JSONSerialization.data(withJSONObject: ["threads": []]), 200)
        }
    }
}

/// App Attest that makes a new key whenever asked.
private struct NewKeyAttest: FeedbackAttesting {
    var isSupported: Bool { true }
    func generateKey() async throws -> String { "new-key" }
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data { Data("attestation".utf8) }
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data { Data("assertion".utf8) }
}
