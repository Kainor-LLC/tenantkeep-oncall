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
// whether an answer may be used, ending the session, and removing one person (fix 9).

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
/// answer came back (ended, disabled or removed) and whether the app has acted on it. No
/// account, no organization, no name and no time. It survives a relaunch, and an erase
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
            let before = BeforeSignIn(answer: defaults?.string(forKey: Self.answerKey),
                                      actedOn: defaults?.object(forKey: Self.actedOnKey) as? Bool)
            guard prompt == .credentials, let defaults, stored != nil else { return before }
            defaults.removeObject(forKey: Self.answerKey)
            defaults.set(true, forKey: Self.actedOnKey)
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
        lock.withLock {
            BeforeSignIn(answer: defaults?.string(forKey: Self.answerKey),
                         actedOn: defaults?.object(forKey: Self.actedOnKey) as? Bool)
        }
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
            guard let before, let defaults, stored == nil else { return }
            if let answer = before.answer {
                defaults.set(answer, forKey: Self.answerKey)
            } else {
                defaults.removeObject(forKey: Self.answerKey)
            }
            if let actedOn = before.actedOn {
                defaults.set(actedOn, forKey: Self.actedOnKey)
            } else {
                defaults.removeObject(forKey: Self.actedOnKey)
            }
        }
    }

    /// The person signed out. The session that began after Microsoft's end is over, and
    /// nothing more asks for credentials because of it. An answer no sign-in has followed
    /// stays: a sign-out is not a sign-in, and the next one still asks.
    public func signedOut() {
        lock.withLock {
            guard let defaults, stored == nil else { return }
            defaults.removeObject(forKey: Self.actedOnKey)
        }
    }

    /// No answer kept, and the second value set: what `signedIn(askedFor:)` leaves.
    private var beganAfterAnEnd: Bool {
        stored == nil && defaults?.bool(forKey: Self.actedOnKey) == true
    }

    /// The answer kept and not yet marked acted on: what a launch, in front or not, finds
    /// waiting. It stays waiting while a window acts on it, until `actedOn`.
    public var pending: SessionStanding? {
        lock.withLock { waiting }
    }

    /// Keeps an answer that ends the session, to be acted on. An erase waiting to be acted
    /// on is never lowered to an ended session, nor replaced; an ended one waiting becomes
    /// an erase when the stronger answer comes, and can be taken to act on again. Anything
    /// that does not end the session is not kept. `session` is the process ledger's count
    /// for the session the answer ended, when it was heard in this process. Returns
    /// whether what is kept changed.
    @discardableResult
    public func keep(_ standing: SessionStanding, endingSession session: Int? = nil) -> Bool {
        guard standing.endsTheSession, let name = Self.name(of: standing), let defaults else { return false }
        return lock.withLock {
            if let session { heardFor = session }
            if let waiting, waiting.erases || waiting == standing { return false }
            defaults.set(name, forKey: Self.answerKey)
            defaults.set(false, forKey: Self.actedOnKey)
            taken = false
            return true
        }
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
            guard let defaults, stored == standing else { return }
            defaults.set(true, forKey: Self.actedOnKey)
        }
    }

    /// The answer Microsoft gave for `session`, the process ledger's count, if one was heard
    /// in this process: acted on or not. A window whose session has ended reads it to tell
    /// Microsoft's end from a sign-out or an erase elsewhere (this fix's first review, R1-5).
    public func answer(endingSession session: Int) -> SessionStanding? {
        lock.withLock { heardFor == session ? stored : nil }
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

    private var stored: SessionStanding? {
        Self.standing(named: defaults?.string(forKey: Self.answerKey))
    }

    private var waiting: SessionStanding? {
        guard let stored, defaults?.bool(forKey: Self.actedOnKey) != true else { return nil }
        return stored
    }

    private static func name(of standing: SessionStanding) -> String? {
        switch standing {
        case .ended:    return "ended"
        case .disabled: return "disabled"
        case .removed:  return "removed"
        case .current, .unknown: return nil
        }
    }

    private static func standing(named name: String?) -> SessionStanding? {
        switch name {
        case "ended":    return .ended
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

    public init() {}

    /// How many sessions have ended in the process.
    public var ended: Int { lock.withLock { ledger.ended } }

    /// Whose session is going on in the process, by the sign-in library's account
    /// identifier: the person a manager last signed in or restored since the last ending,
    /// in any window. Nil once a session ends (a sign-out, Microsoft's end, an erase), until
    /// someone signs in or restores again. Held in memory only: a relaunch starts with
    /// nobody, and the restore says who (fix 9).
    public var person: String? { lock.withLock { sessionFor } }

    /// A manager acts as `person` from now on (`SignedInPerson.set`): the session going on
    /// is theirs. Returns the count of the session it is theirs in, read with it. A manager
    /// that lets go of its person without ending a session (a restore cut short) says
    /// nothing here: another window may still be showing that person's session.
    public func began(for person: String) -> Int {
        lock.withLock {
            sessionFor = person
            return ledger.ended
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
    /// record as it is: letting go is not the session ending (fix 9).
    public mutating func set(_ account: AdminAccount?, in ledger: SharedSessionLedger) {
        person = account
        if let account {
            session = ledger.began(for: account.id)
        } else {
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
    ///   kept, so nothing says Microsoft ended it, asks for credentials or erases.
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
            let standing = record.hear(error, keys: keys, askedIn: asked.tenant, home: asked.home,
                                       ask: asked.ask, ledger: ledger)
            if standing.endsTheSession { endSession(owner, asked.person) }
            return .failure(Refused(error: error, standing: standing))
        }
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
            return .fail(.sessionEnded)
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
