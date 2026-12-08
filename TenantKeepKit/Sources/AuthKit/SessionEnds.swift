import Foundation

// A session Microsoft has ended, acted on wherever Microsoft says so. Fix 5a of the
// session-ended fixes (CAE-PLAN.md, section 6, decided by Connor on 2026-11-24, 25 and 26).
//
// Only the first request to send a refresh token Entra refuses hears why: MSAL deletes that
// refresh token, and every later request gets MSAL's own "No token matching arguments found
// in the cache", which means nothing (`SessionStanding`). So whichever request hears it
// first, the session check or any other silent request, in front or from a background
// launch, waited for or cancelled in flight, reads the answer by the session check's rules
// (`SilentRequest`) and keeps it here. The sign-in manager that heard it ends the session
// there and then, as the session check does. The next time the app is in front it acts on
// what is kept, once: the sign-in screen says why and, for a disabled or deleted account,
// everything is erased, as for an Intune wipe. Nothing is erased from a background launch
// itself.
//
// No MSAL here, so every rule and the order of every step is run by a test. The sign-in
// manager hands in the request itself, the organization it asked, and its own three steps:
// whether an answer may be used, ending the session, and removing one person (fix 9). It
// also tells `SilentRequest` when a sign-in answers and when it has come back, so an end
// heard while someone else's sign-in is open waits for it (Q4).

/// What an interactive sign-in asks Microsoft for (fix 5b of the session-ended fixes,
/// CAE-PLAN.md, section 6).
///
/// Step 0's first run, on a phone with Microsoft Authenticator: after a revoke, two sign-ins
/// went to Authenticator and came back within seconds with the access token it already held,
/// and a refresh token Entra refused, for about 39 minutes, until that token ran out. So the
/// sign-in after Microsoft ended a session asks for credentials, through every registration
/// the person signs in to first after it.
public enum SignInPrompt: Sendable, Equatable {
    /// What each sign-in has always asked: the sign-in screen's chooses an account, and any
    /// other names none.
    case usual
    /// The person's credentials (`prompt=login`), so nothing Microsoft or Authenticator
    /// held from before the end is handed back. Whether Authenticator honours it is to be
    /// seen on a phone (verify).
    case credentials
}

/// What is kept when Microsoft ends a session, wherever it was first heard.
///
/// Kept in the app's own settings (`UserDefaults`), not the Keychain: it is not a seventh
/// Keychain item, and it holds nothing that needs one. Two values and nothing else: which
/// answer came back (ended, ended as heard in a customer organization, disabled or removed)
/// and whether the app has acted on it. No account, no organization, no name and no time:
/// heard in a customer says only that, not which one. It survives a relaunch, and an erase
/// leaves it (`outlastsAnErase`): an erase that follows a disabled account must not forget
/// that Microsoft ended the session, which the sign-in after it reads.
///
/// The sign-in after it reads it (fix 5b, `promptAtSignIn` and `prompt(registrationHoldsThePerson:)`).
/// While an answer is kept, the sign-in from the sign-in screen asks for credentials. Once
/// one has succeeded the answer is removed, and the second value alone says that the
/// session going on began after Microsoft's end: the first sign-in through each other
/// registration then asks for credentials too, until the person signs out. The same two
/// values, so nothing more is kept.
///
/// One for the process (`standard`), shared by every sign-in manager and every window. Three
/// things are held in memory and never kept: that a window has taken the answer to act on,
/// so two windows do not both act; which answer was taken, until someone signs in again, so
/// a window that did not take it can still say why; and which session of the process it
/// ended, so each window can tell Microsoft's end of its session from a sign-out.
///
/// An end that waits for a sign-in someone may have open (`hold`, Q4) is kept at once, in
/// the same two values, so a process that ends while it waits leaves it for the next launch
/// as any other end. This process does not see it until it is carried out: every read here
/// finds what was kept before it, so a return from Authenticator acts on nothing and the open
/// sign-in asks as it would have. Once someone else's sign-in becomes the session, what was
/// kept before it is put back (`withdrawHeld`).
public final class SessionEndRecord: @unchecked Sendable {
    private let defaults: UserDefaults?

    static let answerKey = "sessionEnd.answer"
    static let actedOnKey = "sessionEnd.actedOn"

    private let lock = NSLock()
    /// In this process only: the answer waiting has been taken to act on.
    private var taken = false
    /// In this process only: the session, by the process ledger's count, that the answer
    /// last heard here ended.
    private var heardFor: Int?
    /// In this process only: the answer last taken to act on, until someone is signed in
    /// again (`sessionBegan`).
    private var takenHere: SessionStanding?
    /// In this process only: an end kept while it waits for an open sign-in, what was kept
    /// before it, and the session it ends by the ledger's count (Q4).
    private var held: Held?

    private struct Held {
        var before: BeforeSignIn
        let session: Int
        let ledger: SharedSessionLedger
        var changed: Bool
    }

    public init(defaults: UserDefaults?) {
        self.defaults = defaults
    }

    public static let standard = SessionEndRecord(defaults: .standard)

    /// The answer kept, acted on or not, until a sign-in that asked for credentials has
    /// followed it (fix 5b).
    public var last: SessionStanding? {
        lock.withLock { stored }
    }

    // MARK: - the sign-in after it (fix 5b)

    /// What the sign-in from the sign-in screen asks for: credentials while an answer is
    /// kept, acted on or not, that no sign-in has followed; otherwise the usual prompt. A
    /// relaunch and an erase leave the answer, so either way the next sign-in still asks.
    public var promptAtSignIn: SignInPrompt {
        lock.withLock { stored != nil ? .credentials : .usual }
    }

    /// What a sign-in through a registration asks for, for the person already signed in.
    /// Credentials when that registration holds no sign-in of theirs and Microsoft's end is
    /// kept, or the session going on began after it (`signedIn(askedFor:)`): the first sign-in
    /// through each registration after the end, so none of them is handed the session that
    /// ended. A registration that holds their sign-in has had its sign-in since: every end
    /// removes the person from every registration (`AccountSweep.sessionEnded`).
    public func prompt(registrationHoldsThePerson: Bool) -> SignInPrompt {
        lock.withLock {
            guard !registrationHoldsThePerson else { return .usual }
            return stored != nil || beganAfterAnEnd ? .credentials : .usual
        }
    }

    /// The sign-in from the sign-in screen succeeded, having asked for `prompt`
    /// (`promptAtSignIn` when it began). One that asked for credentials has followed the
    /// answer kept, which is done with and removed: the next sign-in there asks as usual.
    /// What stays says that the session going on began after Microsoft's end, for the first
    /// sign-in through each other registration. A sign-in that asked as usual changes
    /// nothing, so an answer kept while it was open still asks next time.
    ///
    /// Returns what was kept before it, so a sign-in the organization refuses can put it
    /// back (`signInRefused`, fix 7).
    @discardableResult
    public func signedIn(askedFor prompt: SignInPrompt) -> BeforeSignIn {
        lock.withLock {
            let before = values
            guard prompt == .credentials, defaults != nil, stored != nil else { return before }
            set(BeforeSignIn(answer: nil, actedOn: true))
            return before
        }
    }

    /// The record's two values as the sign-in from the sign-in screen found them, before it
    /// changed them (`signedIn(askedFor:)`), or as a restore at launch found them
    /// (`restored()`). Nothing about the person.
    public struct BeforeSignIn: Sendable, Equatable {
        fileprivate let answer: String?
        fileprivate let actedOn: Bool?
    }

    /// A session was restored at launch. A restore changes nothing here: this returns what
    /// is kept as it found it, so a restore the organization refuses can put it back after
    /// its sign-out (`signInRefused`, Q3).
    public func restored() -> BeforeSignIn {
        lock.withLock { values }
    }

    /// The sign-in that left `before` succeeded, or the session restored at launch that left
    /// it (`restored()`), and was refused by the organization (the managed configuration's
    /// tenant pin), and is signed straight back out by `signOut`. A refused sign-in has not
    /// followed Microsoft's end, and its sign-out is not the person's: once `signOut` has
    /// run, or thrown, the record holds what it held before that sign-in or restore, so the
    /// next sign-in asks as it would have asked for this one (fix 7, and Q3 for a restore).
    /// An answer kept since the sign-in stays as it is.
    public func signInRefused(_ before: BeforeSignIn?, signOut: () async throws -> Void) async rethrows {
        defer { putBack(before) }
        try await signOut()
    }

    private func putBack(_ before: BeforeSignIn?) {
        lock.withLock {
            guard let before, defaults != nil, stored == nil else { return }
            set(before)
        }
    }

    /// The person signed out. The session that began after Microsoft's end is over, and
    /// nothing more asks for credentials because of it. An answer no sign-in has followed
    /// stays: a sign-out is not a sign-in, and the next one still asks.
    public func signedOut() {
        lock.withLock {
            guard defaults != nil, stored == nil else { return }
            set(BeforeSignIn(answer: values.answer, actedOn: nil))
        }
    }

    /// No answer kept, and the second value set: what `signedIn(askedFor:)` leaves.
    private var beganAfterAnEnd: Bool {
        stored == nil && values.actedOn == true
    }

    /// The answer kept and not yet marked acted on: what a launch, in front or not, finds
    /// waiting. It stays waiting while a window acts on it, until `actedOn`.
    public var pending: SessionStanding? {
        lock.withLock { waiting }
    }

    /// Keeps an answer that ends the session, to be acted on. An erase waiting to be acted
    /// on is never lowered to an ended session, nor replaced; an ended one waiting becomes
    /// an erase when the stronger answer comes, and can be taken to act on again. An ended
    /// one waiting is not replaced by another ended one, at home or heard in a customer
    /// (`endedInCustomer`), so the first is what the sign-in screen says. Anything
    /// that does not end the session is not kept. `session` is the process ledger's count
    /// for the session the answer ended, when it was heard in this process. Returns
    /// whether what is kept changed.
    @discardableResult
    public func keep(_ standing: SessionStanding, endingSession session: Int? = nil) -> Bool {
        guard standing.endsTheSession, let name = Self.name(of: standing), let defaults else { return false }
        return lock.withLock {
            // An end held here is kept with this one: nobody else's sign-in became the session.
            let shown = carryOutHeld()
            if let session { heardFor = session }
            if let waiting, waiting.erases || !standing.erases { return shown }
            defaults.set(name, forKey: Self.answerKey)
            defaults.set(false, forKey: Self.actedOnKey)
            taken = false
            return true
        }
    }

    /// Keeps an end that waits for a sign-in open in the process, which may be someone
    /// else's (`SharedSessionLedger.hold`, Q4). Written as `keep` writes it, so a process that
    /// ends while it waits leaves it for the next launch: waiting to be acted on, and asking
    /// for credentials at the next sign-in. Unseen in this process until it is carried out
    /// (`keep`, or a session ending in `ledger`, which carries it out with that session) or
    /// withdrawn (`withdrawHeld`). `session` is the ledger's count for the session it ends.
    func hold(_ standing: SessionStanding, endingSession session: Int, in ledger: SharedSessionLedger) {
        guard standing.endsTheSession, let name = Self.name(of: standing), let defaults else { return }
        lock.withLock {
            let earlier = heldNow()
            let before = earlier?.before ?? values
            var changed = earlier?.changed ?? false
            let waitingNow = Self.waiting(answer: defaults.string(forKey: Self.answerKey),
                                          actedOn: defaults.object(forKey: Self.actedOnKey) as? Bool)
            if !(waitingNow.map { $0.erases || !standing.erases } ?? false) {
                defaults.set(name, forKey: Self.answerKey)
                defaults.set(false, forKey: Self.actedOnKey)
                changed = true
            }
            held = Held(before: before, session: session, ledger: ledger, changed: changed)
        }
    }

    /// Someone else's sign-in became the session while an end was held for a person no
    /// window showed (Q4): what was kept before the hold is put back, so nothing says
    /// Microsoft ended anything, asks for credentials or erases. An end already carried out,
    /// or held for a session that has ended since, stays kept.
    func withdrawHeld() {
        lock.withLock {
            guard let now = heldNow() else { return }
            held = nil
            set(now.before)
        }
    }

    /// The end held, while it still waits: no session has ended in its ledger since it was
    /// held. Once one has, it is carried out with that session, as an end heard then would
    /// have been kept. Called with the lock held.
    private func heldNow() -> Held? {
        guard let now = held else { return nil }
        if now.ledger.ended == now.session { return now }
        carryOutHeld()
        return nil
    }

    /// The end held is seen from now on, as any end kept. True when what is seen changed.
    /// Called with the lock held.
    @discardableResult
    private func carryOutHeld() -> Bool {
        guard let now = held else { return false }
        held = nil
        heardFor = now.session
        if now.changed { taken = false }
        return now.changed
    }

    /// The answer to act on, once in this process: two windows, or a window and a check,
    /// cannot both take it. Nil when none is waiting or it is taken already. Nothing is
    /// marked here: what is kept still says it is waiting, so a process that ends before
    /// the action has finished leaves it for the next launch (this fix's first review,
    /// R1-2). `actedOn` marks it once the action has run.
    public func claim() -> SessionStanding? {
        lock.withLock {
            guard let waiting, !taken else { return nil }
            taken = true
            takenHere = waiting
            return waiting
        }
    }

    /// The answer a window or the check took to act on in this process, acted on or still
    /// being acted on, while nobody has signed in since: why nobody is signed in now. A
    /// window that is signed out, restoring or newly opened when another has taken it says
    /// why from this, and erases nothing (this fix's third review, R3-2). Never kept: a
    /// relaunch reads what is kept instead. Not `last`, which says nothing about whether
    /// anyone has signed in since.
    public var takenInProcess: SessionStanding? {
        lock.withLock { takenHere }
    }

    /// Someone is signed in again in this process: an answer taken before is no longer why
    /// nobody is.
    public func sessionBegan() {
        lock.withLock { takenHere = nil }
    }

    /// The answer taken has been acted on: marked, so no later launch acts on it again.
    /// A stronger answer kept while it was acted on is not marked, and stays waiting.
    public func actedOn(_ standing: SessionStanding) {
        lock.withLock {
            guard defaults != nil, stored == standing else { return }
            set(BeforeSignIn(answer: values.answer, actedOn: true))
        }
    }

    /// The answer Microsoft gave for `session`, the process ledger's count, if one was heard
    /// in this process: acted on or not. A window whose session has ended reads it to tell
    /// Microsoft's end from a sign-out or an erase elsewhere (this fix's first review, R1-5).
    ///
    /// What is kept is read before the session is compared: reading it carries out an end
    /// held for a session that has ended since (Q4), and that is what names its session.
    /// Compared first, the first read after such an end gave nil (loop task 42c).
    public func answer(endingSession session: Int) -> SessionStanding? {
        lock.withLock {
            let kept = stored
            return heardFor == session ? kept : nil
        }
    }

    /// Where Microsoft's end was heard, when the last session to end in `ledger` was ended
    /// by Microsoft and nobody has signed in or restored since: what a screen still showing
    /// that session says for a read that finds nobody signed in, though its own reads heard
    /// nothing (W1). A screen opened after the end, and a search beside a read that heard it,
    /// are such reads. Worded as the sign-in screen words it (Q24): an end heard in a
    /// customer names none (`SessionStanding.endedInCustomerSentence`), and every other is
    /// the home sentence. Nil when no end was heard in this process, when the last session
    /// ended by a sign-out or an erase, and once a new session has begun.
    public func endHeard(since ledger: SharedSessionLedger) -> SessionEndHeard? {
        let ended = ledger.ended
        guard ended > 0, ledger.person == nil,
              let standing = answer(endingSession: ended - 1), standing.endsTheSession else { return nil }
        return standing == .endedInCustomer ? .customer(nil) : .home
    }

    /// Whether a setting is this record's: the one thing an erase leaves.
    public static func outlastsAnErase(_ key: String) -> Bool {
        key == answerKey || key == actedOnKey
    }

    /// A refused silent request, any request, read by the session check's rules and kept
    /// when it ends the session.
    ///
    /// Read only in the session going on: an answer to a request from a session that has
    /// ended since, by a sign-out or an earlier end, is that session's, and is not kept.
    /// The person's own organization (`home`) is read by `SessionStanding.from(refusal:keys:)`.
    /// A customer organization's, about a guest account there, by
    /// `SessionStanding.from(customerRefusal:keys:)`: ended whenever the sign-in library has
    /// deleted the one refresh token every organization shares, whatever code came with it,
    /// and never disabled or removed, so it never erases (Connor, 2026-11-26).
    ///
    /// Returns what the answer means for the person's own session.
    @discardableResult
    public func hear(_ refusal: Error?, keys: SessionStanding.AnswerKeys, askedIn tenant: String?, home: String?,
                     ask: SessionLedger.Ask, ledger: SharedSessionLedger) -> SessionStanding {
        let standing = Self.reading(refusal, keys: keys, askedIn: tenant, home: home, ask: ask, ledger: ledger)
        if standing.endsTheSession { keep(standing, endingSession: ask.session) }
        return standing
    }

    /// What `hear` reads, kept nowhere: for an answer about someone whose session is not
    /// the one going on (`SilentRequest`, fix 9).
    static func reading(_ refusal: Error?, keys: SessionStanding.AnswerKeys, askedIn tenant: String?, home: String?,
                        ask: SessionLedger.Ask, ledger: SharedSessionLedger) -> SessionStanding {
        guard ledger.isCurrent(ask), let tenant, let home else { return .unknown }
        return tenant.lowercased() == home.lowercased()
            ? SessionStanding.from(refusal: refusal, keys: keys)
            : SessionStanding.from(customerRefusal: refusal, keys: keys)
    }

    /// The two values as this process sees them: while an end is held, what was kept
    /// before it (Q4).
    private var values: BeforeSignIn {
        if let now = heldNow() { return now.before }
        return BeforeSignIn(answer: defaults?.string(forKey: Self.answerKey),
                            actedOn: defaults?.object(forKey: Self.actedOnKey) as? Bool)
    }

    /// Sets the two values as this process sees them: while an end is held, what is put
    /// back if it is withdrawn, and the end stays kept as it is (Q4). Called with the lock
    /// held.
    private func set(_ new: BeforeSignIn) {
        if heldNow() != nil {
            held?.before = new
            return
        }
        guard let defaults else { return }
        if let answer = new.answer {
            defaults.set(answer, forKey: Self.answerKey)
        } else {
            defaults.removeObject(forKey: Self.answerKey)
        }
        if let actedOn = new.actedOn {
            defaults.set(actedOn, forKey: Self.actedOnKey)
        } else {
            defaults.removeObject(forKey: Self.actedOnKey)
        }
    }

    private var stored: SessionStanding? {
        Self.standing(named: values.answer)
    }

    private var waiting: SessionStanding? {
        let seen = values
        return Self.waiting(answer: seen.answer, actedOn: seen.actedOn)
    }

    private static func waiting(answer: String?, actedOn: Bool?) -> SessionStanding? {
        guard let stored = standing(named: answer), actedOn != true else { return nil }
        return stored
    }

    private static func name(of standing: SessionStanding) -> String? {
        switch standing {
        case .ended:    return "ended"
        case .endedInCustomer: return "endedInCustomer"
        case .disabled: return "disabled"
        case .removed:  return "removed"
        case .current, .unknown: return nil
        }
    }

    private static func standing(named name: String?) -> SessionStanding? {
        switch name {
        case "ended":    return .ended
        case "endedInCustomer": return .endedInCustomer
        case "disabled": return .disabled
        case "removed":  return .removed
        default:         return nil
        }
    }
}

/// One `SessionLedger` for every sign-in manager in the process: the app's, one for each
/// iPad window, and the one the background check or the watch's background launch restores.
/// They share the sign-in library's caches, so an answer that comes back after any of them
/// ended the session is late for all of them, and a session that ended in one has ended in
/// every one (fix 4's last review, R4-5). Each ending is announced, so a window still
/// showing that session can stop.
public final class SharedSessionLedger: @unchecked Sendable {
    /// The process's one ledger. A test makes its own.
    public static let process = SharedSessionLedger()

    /// Posted, with the ledger as its object, each time a session ends: a sign-out, the
    /// session Microsoft ended, an erase.
    public static let endedNotification = Notification.Name("tenantkeep.sessionEnded")

    private let lock = NSLock()
    private var ledger = SessionLedger()
    private var signInFinished: Date?
    private var sessionFor: String?
    /// Who each manager acts as in the session going on, by the manager's own mark
    /// (`SignedInPerson`): emptied when the session ends (Q4).
    private var holding: [UUID: String] = [:]
    /// Ends heard while a sign-in is open and nobody acts as the person they are about,
    /// waiting for that sign-in to finish (Q4).
    private var heldEnds: [HeldEnd] = []

    public init() {}

    /// How many sessions have ended in the process.
    public var ended: Int { lock.withLock { ledger.ended } }

    /// Whose session is going on in the process, by the sign-in library's account
    /// identifier: the person a manager last signed in or restored since the last ending,
    /// in any window. Nil once a session ends (a sign-out, Microsoft's end, an erase), until
    /// someone signs in or restores again. Held in memory only: a relaunch starts with
    /// nobody, and the restore says who (fix 9).
    public var person: String? { lock.withLock { sessionFor } }

    /// Whether any manager in the process acts as anyone in the session going on: a window
    /// live, a sign-in that has answered, the background check's restore while it runs. False
    /// once every manager has let go of its person (`letGo`), even while `person` still names
    /// whose session it was: a restore that failed without Microsoft ending the session lets
    /// go and leaves `person` as it is, with nobody signed in (A2, R2-1).
    public var anyoneActs: Bool { lock.withLock { !holding.isEmpty } }

    /// A manager, `holder`, acts as `person` from now on (`SignedInPerson.set`): the session
    /// going on is theirs. Returns the count of the session it is theirs in, read with it. A
    /// manager that lets go of its person without ending a session (a restore cut short)
    /// leaves whose session it is as it is (`letGo`): another window may still be showing
    /// that person's session.
    public func began(for person: String, holder: UUID) -> Int {
        lock.withLock {
            sessionFor = person
            holding[holder] = person
            return ledger.ended
        }
    }

    /// The manager `holder` acts as nobody now, without ending a session (a restore cut
    /// short). Whose session it is stays as it was; only this manager no longer shows it (Q4).
    public func letGo(_ holder: UUID) {
        lock.withLock { _ = holding.removeValue(forKey: holder) }
    }

    /// An end Microsoft gave for `person`, in the session `session` by the ledger's count,
    /// waiting for the sign-in open when it was heard (Q4).
    public struct HeldEnd: Sendable, Equatable {
        public let person: String
        public let standing: SessionStanding
        public let session: Int
    }

    /// Whether an end for `person` waits instead of ending the session now: a sign-in is
    /// open in the process, which may be someone else's, and no manager acts as `person` in
    /// the session going on, so no window shows their session. A restore for A cut short,
    /// B's sign-in open, A's late refusal: held, and B's sign-in decides (`endsDue`). True
    /// when it is held (Q4).
    func hold(_ standing: SessionStanding, for person: String, session: Int) -> Bool {
        lock.withLock {
            guard standing.endsTheSession, session == ledger.ended, ledger.newestOpenSignIn != nil,
                  !holding.values.contains(person) else { return false }
            heldEnds.append(HeldEnd(person: person, standing: standing, session: session))
            return true
        }
    }

    /// The held ends to carry out now, taken from the ledger, and whether those held were
    /// dropped instead. `answeredBy` is the person a sign-in answered for, before its answer
    /// is settled. When a held end is for them, every end is carried out first, so their
    /// answer is late as it always was; when none is, and the sign-in was asked in the
    /// session going on, their sign-in becomes the session and every end is dropped (the
    /// people they were about are removed already), and the record withdraws them. Nil once
    /// a sign-in has come back, answered or not, and been settled: every end is carried out
    /// when no sign-in is open any more. An end held for a session that has ended since is
    /// neither: the record kept it with that session (Q4).
    func endsDue(answeredBy person: String?, asked ask: SessionLedger.Ask?) -> (due: [HeldEnd], dropped: Bool) {
        lock.withLock {
            heldEnds.removeAll { $0.session != ledger.ended }
            guard !heldEnds.isEmpty else { return ([], false) }
            if let person, let ask {
                guard ask.interactive, ask.session == ledger.ended else { return ([], false) }
                let theirs = heldEnds.contains { $0.person == person }
                let due = theirs ? heldEnds : []
                heldEnds = []
                return (due, !theirs)
            }
            guard ledger.newestOpenSignIn == nil else { return ([], false) }
            defer { heldEnds = [] }
            return (heldEnds, false)
        }
    }

    /// Whether an answer for `person` is about the session going on: it is theirs, or no
    /// manager has said whose it is. A refusal for anyone else ends nothing but their own
    /// sign-in (`SilentRequest`, fix 9).
    public func isFor(_ person: String?) -> Bool {
        lock.withLock { sessionFor == nil || sessionFor == person }
    }

    /// When the newest sign-in open in the process opened, through any registration:
    /// Microsoft's screen, Authenticator or the sign-in sheet. Nil when none is open. Until
    /// it answers, MSAL still holds the refresh token it is to replace, so a forced refresh
    /// sent now sends that one: what the session check is held off by, for a time
    /// (fix 5b; `SessionCheck.isDue`).
    public var newestOpenSignIn: Date? { lock.withLock { ledger.newestOpenSignIn } }

    /// When a sign-in last finished in the process and its answer was used: a check of the
    /// session as good as the session check's own (`SessionCheck.isDue`). Nil until one has.
    public var lastSignIn: Date? { lock.withLock { signInFinished } }

    /// `at` is when the request goes out: for a sign-in, when it opened.
    public func ask(through registration: AppRegistration?, interactive: Bool, at now: Date = Date()) -> SessionLedger.Ask {
        lock.withLock { ledger.ask(through: registration, interactive: interactive, at: now) }
    }

    /// `at` is when the answer came: for a sign-in whose answer is used, the time the next
    /// check counts from.
    public func answered(_ ask: SessionLedger.Ask, by person: String, at now: Date = Date()) -> (LateAnswer, [SessionLedger.Removal]) {
        lock.withLock {
            let settled = ledger.answered(ask, by: person)
            if ask.interactive, settled.0 == .use { signInFinished = now }
            return settled
        }
    }

    public func unanswered(_ ask: SessionLedger.Ask) -> [SessionLedger.Removal] {
        lock.withLock { ledger.unanswered(ask) }
    }

    public func removed(_ person: String, from registration: AppRegistration) {
        lock.withLock { ledger.removed(person, from: registration) }
    }

    public func endSession() {
        lock.withLock {
            ledger.endSession()
            sessionFor = nil
            holding = [:]
            // An end held for the session that ended is that session's: the record has it
            // kept already, and carries it out with this end (`SessionEndRecord.hold`, Q4).
            heldEnds = []
        }
        NotificationCenter.default.post(name: Self.endedNotification, object: self)
    }

    /// Whether `ask` was made in the session going on: no session has ended since.
    public func isCurrent(_ ask: SessionLedger.Ask) -> Bool {
        lock.withLock { ask.session == ledger.ended }
    }
}

/// The person one sign-in manager acts as, for as long as the session it signed in or
/// restored is the one going on in the process. Once any manager in the process ends a
/// session (a sign-out in another iPad window, Microsoft's end heard by the background
/// check), this one acts as nobody too, and every request it is asked for finds nobody
/// signed in (fix 4's last review, R4-5).
public struct SignedInPerson: Sendable {
    private var person: AdminAccount?
    private var session = 0
    /// This manager's mark in the ledger, for who acts as whom (Q4).
    private let holder = UUID()

    public init() {}

    /// Who the manager acts as now.
    public func current(in ledger: SharedSessionLedger) -> AdminAccount? {
        session == ledger.ended ? person : nil
    }

    /// Who the manager acts as now, with the ledger's count for the session it signed in or
    /// restored, read together: what a window goes live on, so it never shows a session its
    /// manager no longer has (fix 5a's last review, R4-2). Nil when it acts as nobody.
    public func currentSession(in ledger: SharedSessionLedger) -> (account: AdminAccount, session: Int)? {
        let now = ledger.ended
        guard session == now, let person else { return nil }
        return (person, now)
    }

    /// The manager acts as `account` from now on, in the session going on, and the ledger
    /// records the session as theirs. Nil lets go of the person and leaves the ledger's
    /// record of whose session it is as it is: letting go is not the session ending (fix 9).
    /// The ledger then knows this manager shows nobody's session (Q4).
    public mutating func set(_ account: AdminAccount?, in ledger: SharedSessionLedger) {
        person = account
        if let account {
            session = ledger.began(for: account.id, holder: holder)
        } else {
            ledger.letGo(holder)
            session = ledger.ended
        }
    }
}

/// One silent token request to the sign-in library, from asking to reading the answer,
/// wherever the answer comes back: to a caller still waiting, or after the caller was
/// cancelled (this fix's first review, R1-1). The sign-in manager hands in the request
/// itself and three steps of its own; the reading and its order are here.
///
/// Every answer is read, waited for or not, because only the first request to send a
/// refresh token Entra refuses hears why. A token is settled against the session it was
/// asked in (`LateAnswer`, by the manager's `use`). A refusal is read by the session check's
/// rules where it was asked (`SessionEndRecord.hear`); an answer that ends the person's
/// session is kept, and the session is ended there and then (`endSession`), as the session
/// check ends it. Nothing is erased here, in front or in a background launch.
public struct SilentRequest: Sendable {
    public let ledger: SharedSessionLedger
    public let record: SessionEndRecord
    public let keys: SessionStanding.AnswerKeys

    public init(ledger: SharedSessionLedger, record: SessionEndRecord, keys: SessionStanding.AnswerKeys) {
        self.ledger = ledger
        self.record = record
        self.keys = keys
    }

    /// Where one request was asked: the ledger's ask, the organization asked, the person's
    /// own organization when it was asked, and the person it was asked for, by the sign-in
    /// library's account identifier.
    public struct Asked: Sendable {
        public let ask: SessionLedger.Ask
        public let tenant: String?
        public let home: String?
        /// Whose session a refusal ends: the person the request named, not whoever the
        /// manager acts as when the answer comes (fix 5a's last review, R4-1).
        public let person: String?

        public init(ask: SessionLedger.Ask, tenant: String?, home: String?, person: String?) {
            self.ask = ask
            self.tenant = tenant
            self.home = home
            self.person = person
        }
    }

    /// A refused request, as its caller gets it: the library's own error, and what it
    /// meant for the person's own session, read where it was asked.
    public struct Refused: Error {
        public let error: Error?
        public let standing: SessionStanding
    }

    /// Sends one request and reads its answer on `owner`, the sign-in manager.
    ///
    /// - `request` asks the library, and calls back once with what it answered: a token,
    ///   or an error.
    /// - `use` says whether a token may be used, with whatever removals that calls for done.
    /// - `endSession` ends the session of the person named, `asked.person`: Microsoft has
    ///   ended it. That person, whoever the manager acts as by the time the answer comes: a
    ///   restore cut short lets go of its person without ending a session, and its check's
    ///   late refusal must still remove them from every registration, or the next launch
    ///   restores them on the cached token (fix 5a's last review, R4-1).
    /// - `removePerson` removes the person named from every registration and does nothing
    ///   else: for a refusal that would end the session of someone whose session is not the
    ///   one going on (fix 9). A restore for A cut short, then B signs in, then A's refusal
    ///   lands: A goes, and B's session, windows and next sign-in are untouched. Nothing is
    ///   kept, so nothing says Microsoft ended it, asks for credentials or erases. It also
    ///   removes the person when B has not signed in yet but B's sign-in is open and no
    ///   window shows A's session: the end then waits for that sign-in (`signInAnswering`,
    ///   `signInClosed`, Q4).
    ///
    /// Waited for, the caller gets the token, `AuthError.noAccount` for a token not to be
    /// used, or `Refused`. Cancelled first, the caller gets `CancellationError` at once and
    /// whatever was waiting on it stops; the answer is still read on `owner` when it comes,
    /// exactly as it would have been, and only nobody gets it (fix 1's second review, R2-2).
    public func send<Owner: Actor, Value>(
        _ asked: Asked,
        on owner: isolated Owner,
        request: (@escaping @Sendable (Value?, Error?) -> Void) -> Void,
        use: @escaping @Sendable (isolated Owner, Value, SessionLedger.Ask) -> Bool,
        endSession: @escaping @Sendable (isolated Owner, _ person: String?) -> Void,
        removePerson: @escaping @Sendable (isolated Owner, _ person: String) -> Void
    ) async throws -> Value {
        let once = SilentResume<Answer<Value>>()
        let answer = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Answer<Value>, Error>) in
                guard once.begin(cont) else { return }
                request { value, error in
                    let answer = Answer(value: value, error: error)
                    // Nobody waiting: the caller was cancelled while the library asked, as
                    // the session check is when the app goes to the background. Read on the
                    // owner all the same: a refusal here is the only one anyone will hear.
                    if !once.finish(.success(answer)) {
                        Task {
                            _ = await self.read(answer, asked, on: owner, use: use, endSession: endSession,
                                                removePerson: removePerson)
                        }
                    }
                }
            }
        } onCancel: {
            once.cancel()
        }
        return try read(answer, asked, on: owner, use: use, endSession: endSession, removePerson: removePerson).get()
    }

    /// What one answer is, read on the owner, waited for or not.
    func read<Owner: Actor, Value>(
        _ answer: Answer<Value>,
        _ asked: Asked,
        on owner: isolated Owner,
        use: (isolated Owner, Value, SessionLedger.Ask) -> Bool,
        endSession: (isolated Owner, String?) -> Void,
        removePerson: (isolated Owner, String) -> Void
    ) -> Result<Value, Error> {
        switch answer {
        case .token(let value):
            return use(owner, value, asked.ask) ? .success(value) : .failure(AuthError.noAccount)
        case .refused(let error) where !ledger.isFor(asked.person):
            // Someone else's session is going on: the refusal is about the person asked for,
            // who is removed, and about nothing else. The caller learns nothing about the
            // session going on from it (fix 9).
            let standing = SessionEndRecord.reading(error, keys: keys, askedIn: asked.tenant, home: asked.home,
                                                    ask: asked.ask, ledger: ledger)
            if standing.endsTheSession, let person = asked.person { removePerson(owner, person) }
            return .failure(Refused(error: error, standing: .unknown))
        case .refused(let error):
            let standing = SessionEndRecord.reading(error, keys: keys, askedIn: asked.tenant, home: asked.home,
                                                    ask: asked.ask, ledger: ledger)
            // Kept first, unseen here, so a sign-in that drops the end once the ledger holds
            // it always finds it to withdraw; an end that is not held is kept below as any
            // other, which carries this out (Q4).
            if asked.person != nil { record.hold(standing, endingSession: asked.ask.session, in: ledger) }
            if let person = asked.person, ledger.hold(standing, for: person, session: asked.ask.session) {
                // Nobody shows the person's session and a sign-in is open, which may be
                // someone else's: they are removed now, and the end waits for that sign-in
                // (`signInAnswering`, `signInClosed`). Kept for the next launch, and unseen
                // here until then, so nothing is announced or acted on yet (Q4).
                removePerson(owner, person)
                return .failure(Refused(error: error, standing: .unknown))
            }
            if standing.endsTheSession {
                record.keep(standing, endingSession: asked.ask.session)
                endSession(owner, asked.person)
            }
            return .failure(Refused(error: error, standing: standing))
        }
    }

    /// A sign-in asked as `ask` answered for `person`, and its answer is about to be
    /// settled. When an end is held for that person, it is carried out first, as though it
    /// had not waited: kept, and the session ended, so the answer is late and removed again,
    /// as it always was. When the answer is someone else's, in the session going on, their
    /// sign-in becomes the session: whatever was held is dropped, and the people it was
    /// about are removed already, and what the record kept for them is withdrawn. A restore
    /// for A cut short, B's sign-in open, A's late refusal, then B's answer: B is signed in,
    /// and nothing says Microsoft ended anything, asks for credentials or erases (Q4).
    public func signInAnswering<Owner: Actor>(
        _ ask: SessionLedger.Ask, by person: String, on owner: isolated Owner,
        endSession: (isolated Owner, String?) -> Void
    ) {
        let decided = ledger.endsDue(answeredBy: person, asked: ask)
        if decided.dropped { record.withdrawHeld() }
        carryOut(decided.due, on: owner, endSession: endSession)
    }

    /// A sign-in came back, answered or not, and the ledger has settled or closed it. When
    /// no sign-in is open any more, an end still held is carried out: the sign-in was
    /// cancelled, failed or came too late, so nobody else's session began, and the end is
    /// what it would have been without the wait (Q4).
    public func signInClosed<Owner: Actor>(on owner: isolated Owner, endSession: (isolated Owner, String?) -> Void) {
        carryOut(ledger.endsDue(answeredBy: nil, asked: nil).due, on: owner, endSession: endSession)
    }

    private func carryOut<Owner: Actor>(_ ends: [SharedSessionLedger.HeldEnd], on owner: isolated Owner,
                                        endSession: (isolated Owner, String?) -> Void) {
        guard let first = ends.first else { return }
        for end in ends { record.keep(end.standing, endingSession: end.session) }
        endSession(owner, first.person)
    }

    enum Answer<Value> {
        case token(Value)
        case refused(Error?)

        init(value: Value?, error: Error?) {
            if let value { self = .token(value) } else { self = .refused(error) }
        }
    }
}

/// What a token request that may show a sign-in does when its silent attempt failed
/// (this fix's first review, R1-7).
public enum PromptAfterSilent: Equatable {
    case prompt
    case fail(AuthError)

    /// Never a prompt for a session Microsoft ended, which has been ended where it was
    /// heard, nor for one that ended while this request was out: another request's refusal,
    /// a sign-out. Nobody is signed in to ask a prompt for. A request made after the end
    /// finds nobody signed in, and so does this one. Otherwise as before: an interaction or
    /// consent required asks, when a prompt may be shown.
    public static func after(_ error: AuthError, allowInteractive: Bool, sessionStands: Bool) -> PromptAfterSilent {
        switch error {
        case .sessionEnded:
            return .fail(error)
        case .interactionRequired, .consentRequired:
            guard allowInteractive else { return .fail(.interactionRequired) }
            guard sessionStands else { return .fail(.noAccount) }
            return .prompt
        default:
            return .fail(error)
        }
    }
}

/// Resumes a request that answers through a callback exactly once, whichever comes first:
/// the answer or the caller's cancellation. Moved here from the sign-in manager so a test
/// runs it (fix 5a).
///
/// A caller cancelled in flight gets `CancellationError` at once, and whatever was waiting
/// on it stops. The answer still comes later: `finish` then says nobody was waiting, and the
/// caller of `finish` still has the answer to read (`SilentRequest`).
public final class SilentResume<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Value, Error>?
    private var cancelled = false

    public init() {}

    /// Holds the continuation, unless the caller was cancelled before anything was asked:
    /// then it is resumed with the cancellation here, and false says not to ask at all.
    public func begin(_ continuation: CheckedContinuation<Value, Error>) -> Bool {
        lock.lock()
        if cancelled {
            lock.unlock()
            continuation.resume(throwing: CancellationError())
            return false
        }
        self.continuation = continuation
        lock.unlock()
        return true
    }

    /// False when nobody was waiting any more: the caller was cancelled first. The answer,
    /// a success or a failure, is then the caller of `finish`'s to deal with.
    @discardableResult
    public func finish(_ result: Result<Value, Error>) -> Bool {
        lock.lock()
        let pending = continuation
        continuation = nil
        lock.unlock()
        pending?.resume(with: result)
        return pending != nil
    }

    public func cancel() {
        lock.lock()
        cancelled = true
        let pending = continuation
        continuation = nil
        lock.unlock()
        pending?.resume(throwing: CancellationError())
    }
}
