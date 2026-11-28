import XCTest
import Foundation
@testable import AuthKit

/// A session the organization's tenant pin refuses as soon as it has begun: fix 7 for a
/// sign-in, Q3 for a restore at launch and for the customers waiting to move. These run
/// `SessionStarts` with a real `SessionEndRecord` and `ReadRouteStore` on one store, and a
/// sign-out that does what the sign-in manager's does to them: the record is told the
/// person signed out, and the list is forgotten when the sign-out is told to forget it. The
/// manager's MSAL lines around it are not run here: MSAL cannot be driven from a test.
final class SessionStartsTests: XCTestCase {

    private let home = "11111111-1111-4111-8111-111111111111"
    private let other = "44444444-4444-4444-8444-444444444444"
    private let contoso = "22222222-2222-4222-8222-222222222222"
    private let jane = "aaaaaaaa-0000-4000-8000-000000000001.11111111-1111-4111-8111-111111111111"
    private let sam = "aaaaaaaa-0000-4000-8000-000000000002.11111111-1111-4111-8111-111111111111"

    private struct Fixture {
        let starts: SessionStarts
        let record: SessionEndRecord
        let routes: ReadRouteStore
        let defaults: UserDefaults
        let name: String
        var stored: NSDictionary { (defaults.persistentDomain(forName: name) ?? [:]) as NSDictionary }
    }

    private func fixture() -> Fixture {
        let name = "SessionStartsTests." + UUID().uuidString
        let defaults = UserDefaults(suiteName: name)!
        addTeardownBlock { defaults.removePersistentDomain(forName: name) }
        let record = SessionEndRecord(defaults: defaults)
        let routes = ReadRouteStore(defaults: defaults)
        return Fixture(starts: SessionStarts(record: record, routes: routes), record: record, routes: routes,
                       defaults: defaults, name: name)
    }

    /// Microsoft ended a session and Jane then signed in with credentials: the session going
    /// on began after the end. Her list of waiting customers is kept.
    private func afterAnEndAndASignIn(_ f: Fixture) throws {
        f.record.keep(.ended)
        f.record.actedOn(try XCTUnwrap(f.record.claim()))
        f.record.signedIn(askedFor: f.record.promptAtSignIn)
        f.routes.begin(home: home, person: jane, waiting: [contoso])
    }

    /// What the manager's sign-out does to the two, counting what it was told.
    private final class StandInSignOut {
        private(set) var told: [Bool] = []
        func run(_ f: Fixture, forgetting: Bool) {
            told.append(forgetting)
            f.record.signedOut()
            if forgetting { f.routes.clear() }
        }
    }

    // MARK: - a refused restore (Q3)

    /// The ordinary case: the person who began the list is restored at launch, and the pin
    /// refuses them. Everything is as it was before the restore: the list, and the record,
    /// so the first sign-in through each other registration still asks for credentials.
    /// Before Q3 the restore was signed out as the person's own sign-out, which forgot the
    /// list and ended what the sign-in after the end began.
    func testARestoreThePinRefusesLeavesTheListAndTheRecordAsTheyWere() async throws {
        let f = fixture()
        try afterAnEndAndASignIn(f)
        let before = f.stored
        let signOut = StandInSignOut()

        f.starts.restored(person: jane, tenant: home)
        await f.starts.refuse(person: jane, began: .restore) { signOut.run(f, forgetting: $0) }

        XCTAssertEqual(signOut.told, [false], "signed out, keeping the list to put back")
        XCTAssertEqual(f.stored, before)
        XCTAssertEqual(f.routes.waiting(home: home), [contoso])
        XCTAssertEqual(f.record.prompt(registrationHoldsThePerson: false), .credentials)
    }

    /// A list that recorded nobody, adopted by the person restored, records nobody again.
    func testAListOfNobodysAdoptedAtARefusedRestoreRecordsNobodyAgain() async {
        let f = fixture()
        f.defaults.set(home, forKey: "readRoute.home")
        f.defaults.set([contoso], forKey: "readRoute.waiting")
        let before = f.stored
        let signOut = StandInSignOut()

        f.starts.restored(person: jane, tenant: home)
        XCTAssertNotNil(f.defaults.string(forKey: "readRoute.person"), "the restore adopted it")
        await f.starts.refuse(person: jane, began: .restore) { signOut.run(f, forgetting: $0) }

        XCTAssertEqual(f.stored, before)
    }

    // MARK: - a refused sign-in (fix 7, and Q3 for the list)

    /// After an end, a sign-in the pin refuses, by the person who began the list and by
    /// someone else: the next sign-in still asks with the login prompt, and the list is as it
    /// was. Before Q3 the refused sign-in's sign-out forgot the list.
    func testASignInThePinRefusesLeavesTheListAndTheRecordAsTheyWere() async throws {
        for who in [jane, sam] {
            let f = fixture()
            f.record.keep(.ended)
            f.record.actedOn(try XCTUnwrap(f.record.claim()))
            f.routes.begin(home: home, person: jane, waiting: [contoso])
            let before = f.stored
            let signOut = StandInSignOut()

            let prompt = f.record.promptAtSignIn
            XCTAssertEqual(prompt, .credentials)
            f.starts.signedIn(person: who, tenant: home, askedFor: prompt)
            await f.starts.refuse(person: who, began: .signIn) { signOut.run(f, forgetting: $0) }

            XCTAssertEqual(signOut.told, [false], who)
            XCTAssertEqual(f.stored, before, who)
            XCTAssertEqual(f.record.promptAtSignIn, .credentials, "the next sign-in asks with the login prompt")
            XCTAssertEqual(f.routes.waiting(home: home), [contoso], who)
        }
    }

    /// A sign-in by another organization's account drops the list at its start; refused, the
    /// list comes back.
    func testAListDroppedByARefusedSignInComesBack() async {
        let f = fixture()
        f.routes.begin(home: home, person: jane, waiting: [contoso])
        let before = f.stored

        f.starts.signedIn(person: "x." + other, tenant: other, askedFor: .usual)
        XCTAssertNil(f.defaults.string(forKey: "readRoute.home"), "the start dropped it")
        await f.starts.refuse(person: "x." + other, began: .signIn) { forgetting in
            f.record.signedOut()
            if forgetting { f.routes.clear() }
        }

        XCTAssertEqual(f.stored, before)
    }

    /// Microsoft's sign-out throwing changes nothing: both are put back and the error
    /// still reaches the caller.
    func testWhenTheSignOutThrowsBothArePutBack() async throws {
        struct Failed: Error {}
        let f = fixture()
        try afterAnEndAndASignIn(f)
        let before = f.stored

        f.starts.restored(person: jane, tenant: home)
        do {
            try await f.starts.refuse(person: jane, began: .restore) { forgetting in
                f.record.signedOut()
                if forgetting { f.routes.clear() }
                throw Failed()
            }
            XCTFail("the error reaches the caller")
        } catch is Failed {}

        XCTAssertEqual(f.stored, before)
    }

    // MARK: - anything else is a plain sign-out

    /// A refusal for anyone or anything but the session the last start began is the plain
    /// sign-out, as before: the list is forgotten and the record ends what the sign-in after
    /// the end began. Another person, the other kind of start, a start that did not finish,
    /// and a second refusal of the same start.
    func testAStartThatDoesNotMatchIsAPlainSignOut() async throws {
        let cases: [(String, (SessionStarts) async -> Void)] = [
            ("another person", { starts in
                starts.restored(person: self.jane, tenant: self.home) }),
            ("a restore, refused as a sign-in", { starts in
                starts.restored(person: self.sam, tenant: self.home) }),
            ("a sign-in, refused as a restore", { starts in
                starts.signedIn(person: self.sam, tenant: self.home, askedFor: .usual) }),
            ("a restore that did not finish", { starts in
                starts.restored(person: self.sam, tenant: self.home)
                starts.forget() }),
            ("refused twice", { starts in
                starts.restored(person: self.sam, tenant: self.home)
                await starts.refuse(person: self.sam, began: .restore) { _ in } }),
        ]
        for (name, began) in cases {
            let f = fixture()
            try afterAnEndAndASignIn(f)
            await began(f.starts)
            let signOut = StandInSignOut()

            let how: ReadRouteStore.SessionStart = name == "a restore, refused as a sign-in" ? .signIn : .restore
            await f.starts.refuse(person: sam, began: how) { signOut.run(f, forgetting: $0) }

            XCTAssertEqual(signOut.told, [true], name)
            XCTAssertNil(f.defaults.string(forKey: "readRoute.home"), "the list is forgotten: " + name)
            XCTAssertEqual(f.record.prompt(registrationHoldsThePerson: false), .usual, name)
        }
    }
}
