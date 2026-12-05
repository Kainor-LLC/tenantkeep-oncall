import Foundation

// Removing people from the sign-in library's caches, one per registration, and what a
// request that was still out when a session ended may leave behind. Fix 4 of the
// session-ended fixes (CAE-PLAN.md, section 6): sign-out, Microsoft ending the session and
// an erase each remove the sign-in from every registration: the read one, the original
// one, each write registration, Instant alerts and App Protection.
//
// No MSAL here, so every rule, and the order each ending runs in, is run by a test. The
// sign-in manager hands in who each registration's cache holds, how to remove someone from
// it, and the steps of its own (Microsoft's sign-out, emptying the Keychain group, stopping
// acting as the person), and calls these with nothing else around them.

public enum AccountSweep {

    /// Why people are being removed, which says who.
    public enum Reason: Sendable, Equatable {
        /// A sign-out: everyone, from every registration, as sign-out has always done. Not
        /// only the person signing out: 1.0 could leave an administrator cached beside a
        /// technician, and a removal that failed before is taken now. Decided by Connor,
        /// 2026-11-25.
        case signOut
        /// Microsoft ended the person's session (the session check's ended). Them, and
        /// nobody else. What they set up stays; it is not in these caches.
        case sessionEnded(String)
        /// An organization's order to remove its data, or a disabled or deleted account.
        /// Everyone.
        case erase
        /// A session has begun for this person: everyone else.
        case othersThan(String)
        /// A launch found nobody it could restore from what is cached (`SessionRestore`):
        /// everyone.
        case unclearCache
    }

    /// The original registration first, the read registration last, every other one in
    /// between. A sweep that stops part way, or a removal that fails, leaves the read
    /// registration holding the person rather than only the original one, which holds
    /// every write.
    public static let order: [AppRegistration] =
        [.actions] + AppRegistration.allCases.filter { $0 != .actions && $0 != .read } + [.read]

    /// Whether `reason` removes `person`.
    public static func removes(_ person: String, for reason: Reason) -> Bool {
        switch reason {
        case .sessionEnded(let who): return person == who
        case .othersThan(let who): return person != who
        case .signOut, .erase, .unclearCache: return true
        }
    }

    /// Removes whoever `reason` names from every registration's cache but `skipping`, in
    /// `order`. `people` is who a registration's cache holds, by the sign-in library's
    /// account identifier (an empty string for an account it gives none); `remove` takes
    /// one of them out of one cache.
    ///
    /// The erase also removes every setting, and with them the record that this install
    /// has moved (`ReadRouteStore.hasMoved`), so nothing would then stop a launch from
    /// restoring through the original registration. For the erase alone the read
    /// registration is emptied only once the original holds nobody.
    ///
    /// Returns the registrations still holding someone `reason` removes: empty when every
    /// removal took.
    @discardableResult
    public static func run(
        _ reason: Reason,
        skipping: AppRegistration? = nil,
        people: (AppRegistration) -> [String],
        remove: (String, AppRegistration) -> Void
    ) -> Set<AppRegistration> {
        for registration in order where registration != skipping {
            if registration == .read, reason == .erase,
               people(.actions).contains(where: { removes($0, for: reason) }) { continue }
            for person in people(registration) where removes(person, for: reason) {
                remove(person, registration)
            }
        }
        return Set(order.filter { registration in
            registration != skipping && people(registration).contains { removes($0, for: reason) }
        })
    }

    // MARK: - the endings, each in its order

    /// Sign-out. Every registration but `primary` first, the original before the rest, with
    /// no request to Microsoft. Then `atMicrosoft`, Microsoft's own sign-out through
    /// `primary`, the registration the session lives on, which needs the person still
    /// cached there. Then, whatever that did and even when it threw, every registration
    /// again, `primary` included; then `end`, which stops the manager acting as anyone.
    ///
    /// `isolation` keeps the steps on the caller's actor, where the caches are.
    public static func signOut(
        primary: AppRegistration,
        people: (AppRegistration) -> [String],
        remove: (String, AppRegistration) -> Void,
        atMicrosoft: () async throws -> Void,
        end: () -> Void,
        isolation: isolated (any Actor)? = #isolation
    ) async throws {
        defer { end() }
        defer { run(.signOut, people: people, remove: remove) }
        run(.signOut, skipping: primary, people: people, remove: remove)
        try await atMicrosoft()
    }

    /// Microsoft ended the session of `person`, the person signed in when it did: their
    /// sign-in is removed from every registration, then `end` stops the manager acting as
    /// them. Nobody else's sign-in is touched, and nothing outside these caches.
    public static func sessionEnded(
        person: String?,
        people: (AppRegistration) -> [String],
        remove: (String, AppRegistration) -> Void,
        end: () -> Void
    ) {
        if let person { run(.sessionEnded(person), people: people, remove: remove) }
        end()
    }

    /// The erase. Everyone from every registration, the read one held back while the
    /// original holds anyone. Then `emptyGroup`, which deletes whatever the sign-in library
    /// left in the Keychain group it has to itself, its record of who was signed in among
    /// it, and answers whether that took. Then `end`.
    ///
    /// Returns whether the erase is complete: the group was emptied and no registration
    /// lists anyone after it. An erase that leaves anyone restorable, or anything of them
    /// in the group, does not say it is complete.
    public static func erase(
        people: (AppRegistration) -> [String],
        remove: (String, AppRegistration) -> Void,
        emptyGroup: () -> Bool,
        end: () -> Void
    ) -> Bool {
        run(.erase, people: people, remove: remove)
        let emptied = emptyGroup()
        let nobodyLeft = order.allSatisfy { people($0).isEmpty }
        end()
        return emptied && nobodyLeft
    }
}

/// What becomes of the sign-in library's answer to a request that was out while the
/// session it was made for ended: a silent request on a slow connection that sign-out
/// stopped waiting for, or a Microsoft sign-in left open on the Mac while the person signed
/// out from the menu. The library saves what comes back to its cache before it answers, so
/// left alone the person would be cached again on that registration after the session
/// ended.
public enum LateAnswer: Sendable, Equatable {
    /// The session the request was made in is the one going on: the answer is used.
    case use
    /// Late, and the same person has signed in through that registration in the session
    /// going on, so the cache there is that session's. Left alone; not used.
    case keep
    /// Late: what it saved is removed again, and it is not used.
    case remove
    /// Late, while a sign-in is open on the same registration, which may be saving the
    /// session that follows to the same place. Decided when that sign-in finishes; not used.
    case held
}

/// One sign-in manager's count of the sessions it has ended, the sign-ins open now, and who
/// the session going on has signed in through each registration: what `LateAnswer` is
/// decided from. Kept apart from the sign-in library so a test runs it.
public struct SessionLedger: Sendable {

    /// A request on its way out: the session it was asked in, through which registration,
    /// and whether it shows a sign-in.
    public struct Ask: Sendable, Equatable {
        public let session: Int
        public let registration: AppRegistration?
        public let interactive: Bool
        /// When the sign-in it shows opened. Nil for a request that shows none.
        public let opened: Date?
        /// The ledger's count of removals when it went out: a removal after it, of the
        /// person it answers for, from its registration, means the answer is removed again.
        public let removalsBefore: Int
    }

    /// Someone to take out of one registration's cache.
    public struct Removal: Sendable, Equatable, Hashable {
        public let person: String
        public let registration: AppRegistration

        public init(person: String, registration: AppRegistration) {
            self.person = person
            self.registration = registration
        }
    }

    /// How many sessions have ended.
    public private(set) var ended = 0
    /// Sign-ins open now, by registration.
    private var open: [AppRegistration: Int] = [:]

    /// When each sign-in open now opened, through any registration.
    private var openedAt: [Date] = []

    /// When the newest sign-in open now opened, through any registration. Nil when none is.
    public var newestOpenSignIn: Date? { openedAt.max() }
    /// Who the session going on has signed in through each registration, from a sign-in of
    /// its own. A silent answer does not count: after an ending the caches are empty, so a
    /// silent answer in the session that follows can only stand on a sign-in it made, or on
    /// a late answer that is about to be removed.
    private var signedInThrough: [AppRegistration: Set<String>] = [:]
    /// Late answers waiting for the sign-in open on their registration to finish.
    private var held: [AppRegistration: [String]] = [:]
    /// How many removals the library has made, and, for each registration, the count at
    /// each person's latest removal from it.
    private var removalCount = 0
    private var lastRemoved: [AppRegistration: [String: Int]] = [:]

    public init() {}

    /// A session has ended: sign-out, Microsoft's end, an erase. Nobody has signed in
    /// through anything in the session that follows yet.
    public mutating func endSession() {
        ended += 1
        signedInThrough = [:]
    }

    /// A request is about to go out, at `now`.
    public mutating func ask(through registration: AppRegistration?, interactive: Bool, at now: Date = Date()) -> Ask {
        guard interactive, let registration else {
            return Ask(session: ended, registration: registration, interactive: interactive, opened: nil,
                       removalsBefore: removalCount)
        }
        open[registration, default: 0] += 1
        openedAt.append(now)
        return Ask(session: ended, registration: registration, interactive: interactive, opened: now,
                   removalsBefore: removalCount)
    }

    /// The answer to `ask` came back for `person`, and the library has saved it. Says what
    /// becomes of it, and who is to be removed now: this answer when it goes and, once a
    /// sign-in has finished, the late answers it held back.
    public mutating func answered(_ ask: Ask, by person: String) -> (LateAnswer, [Removal]) {
        close(ask)
        let answer: LateAnswer
        var removals: [Removal] = []
        if ask.session == ended, !ask.interactive, let registration = ask.registration,
           let removed = lastRemoved[registration]?[person], removed > ask.removalsBefore {
            // A silent answer for someone removed from its registration while it was out,
            // in the session going on: a sign-in by someone else swept them as it waited
            // for this, which was asked for them to hand over (Q12, its first review, R1-1).
            // What the library saved is removed again, and it is not used.
            answer = .remove
            removals.append(Removal(person: person, registration: registration))
        } else if ask.session == ended {
            answer = .use
            if ask.interactive, let registration = ask.registration {
                signedInThrough[registration, default: []].insert(person)
            }
        } else if let registration = ask.registration {
            if (open[registration] ?? 0) > 0 {
                answer = .held
                held[registration, default: []].append(person)
            } else if keeps(person, registration) {
                answer = .keep
            } else {
                answer = .remove
                removals.append(Removal(person: person, registration: registration))
            }
        } else {
            answer = .remove
        }
        return (answer, removals + release(ask))
    }

    /// The request in `ask` came back with no answer: it failed or was cancelled, and
    /// nothing was saved for it. A sign-in that has finished settles what it held back.
    public mutating func unanswered(_ ask: Ask) -> [Removal] {
        close(ask)
        return release(ask)
    }

    /// The library has removed `person` from `registration`: the session going on holds
    /// no sign-in of theirs there any more.
    public mutating func removed(_ person: String, from registration: AppRegistration) {
        signedInThrough[registration]?.remove(person)
        removalCount += 1
        lastRemoved[registration, default: [:]][person] = removalCount
    }

    private mutating func close(_ ask: Ask) {
        guard ask.interactive, let registration = ask.registration else { return }
        open[registration] = max(0, (open[registration] ?? 0) - 1)
        if let opened = ask.opened, let index = openedAt.firstIndex(of: opened) { openedAt.remove(at: index) }
    }

    private mutating func release(_ ask: Ask) -> [Removal] {
        guard ask.interactive, let registration = ask.registration, (open[registration] ?? 0) == 0,
              let waiting = held.removeValue(forKey: registration) else { return [] }
        return waiting.filter { !keeps($0, registration) }.map { Removal(person: $0, registration: registration) }
    }

    private func keeps(_ person: String, _ registration: AppRegistration) -> Bool {
        signedInThrough[registration]?.contains(person) == true
    }
}
