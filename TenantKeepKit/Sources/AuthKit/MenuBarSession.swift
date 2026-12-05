import Foundation

// The Mac menu bar app checks its own session. Fix 6 of the session-ended fixes (CAE-PLAN.md,
// section 6, added by Connor on 2026-11-25).
//
// The phone asks Microsoft whether its session still stands when it comes to the front and
// every ten minutes while it stays there (`SessionCheck`). The menu bar app is always
// running, so a timer would be 144 sign-ins a day in the organization's log for every Mac
// (CAE-PLAN.md, section 1). Instead it asks when its menu opens, no more than once every
// two minutes, and once more immediately before a role activation, the one write it can
// start. No timer.
//
// The question and the reading of the answer are the phone's: `MSALAuthManager.checkSession()`
// sends the forced refresh, and `SessionStanding` reads what comes back (fixes 1, 4 and 5).
// What is done with an answer that ends the session is here, apart from the Mac app, so a
// test runs it. The Mac app hands in its own steps: the check, ending its session, its
// erase, and showing a sentence.
//
// - Ended: the session ends as on the phone. The sign-in manager has already removed the
//   person from every registration where the answer was heard (`SilentRequest`); the Mac
//   ends it again, which removes nothing more, and goes back to signed out. What the person
//   set up stays. The sentence says why, and the next sign-in asks for credentials
//   (`SessionEndRecord.promptAtSignIn`, fix 5b).
// - Disabled or removed: everything the Mac holds for the person is erased, then the
//   sentence says why.
// - Anything else, including no answer within the time limit: nothing changes, and an
//   activation waiting on the check goes ahead.
//
// Once in the process: the menu's check, the check before an activation, and a request
// whose refusal ended the session elsewhere can all hear one end, and it is acted on once
// (`SessionEndRecord.claim`).

/// When the menu bar app asks, and how long anything waits for the answer.
public enum MenuBarCheck {
    /// The menu opening this soon after a check, or after a sign-in finished, does not ask
    /// again: the phone's gap for coming back to the front.
    public static let gap: TimeInterval = SessionCheck.foregroundGap

    /// How long an activation waits for the check before it goes ahead without an answer.
    ///
    /// The check is one request to Microsoft's token endpoint, answered in about a second.
    /// Ten seconds covers a slow connection, and is what the phone gives Intune's last token
    /// request at a sign-out. Waiting longer would hold the person on "Activating…" for a
    /// connection that is not answering, when an answer that does come later is still read
    /// and acted on (`SilentRequest`), and the activation's own token request then finds
    /// nobody signed in and sends nothing.
    public static let limit: Duration = .seconds(10)

    /// How long the launch's restore may take before the Mac starts signed out. The restore
    /// sends two requests, the check and one silent token, so twice the check's limit.
    /// Before this, nothing bounded it but the sign-in library's own 300-second request
    /// timeout, with no Sign in offered meanwhile (fix 4's last review, R4-2).
    public static let restoreLimit: Duration = .seconds(20)

    /// Runs `operation` and cancels it once `limit` has passed, then waits for it to return,
    /// which a cancelled silent request does at once (`SilentResume`). `cutShort` says the
    /// limit was reached first. An answer the request gets later is still read where it was
    /// asked, so nothing Microsoft says is lost.
    public static func cancelling<T: Sendable>(
        after limit: Duration,
        _ operation: @escaping @Sendable () async -> T
    ) async -> (value: T, cutShort: Bool) {
        let work = Task { await operation() }
        let timer = Task {
            try? await Task.sleep(for: limit)
            if Task.isCancelled { return false }
            work.cancel()
            return true
        }
        let value = await work.value
        timer.cancel()
        return (value, await timer.value)
    }
}

/// The menu bar app's session check, and what it does with the answer.
@MainActor
public final class MenuBarSession {
    /// The Mac app's own steps.
    public struct Steps {
        /// The forced refresh: `MSALAuthManager.checkSession()`.
        public var check: @Sendable () async -> SessionStanding
        /// Microsoft ended the session: end it as the phone does, keeping what the person
        /// set up, and go back to signed out.
        public var endSession: @MainActor () async -> Void
        /// The account is disabled or gone: erase everything held for the person.
        public var erase: @MainActor () async -> Void
        /// Show why.
        public var say: @MainActor (String) -> Void

        public init(check: @escaping @Sendable () async -> SessionStanding,
                    endSession: @escaping @MainActor () async -> Void,
                    erase: @escaping @MainActor () async -> Void,
                    say: @escaping @MainActor (String) -> Void) {
            self.check = check
            self.endSession = endSession
            self.erase = erase
            self.say = say
        }
    }

    public let record: SessionEndRecord
    public let ledger: SharedSessionLedger
    private let steps: Steps
    private let limit: Duration
    private let now: @MainActor () -> Date

    /// When Microsoft was last asked, or a session began, which counts as asking.
    public private(set) var lastCheck: Date?
    /// The check out now. A second caller waits for it rather than asking again.
    private var running: Task<SessionStanding, Never>?

    public init(record: SessionEndRecord, ledger: SharedSessionLedger, limit: Duration = MenuBarCheck.limit,
                now: @escaping @MainActor () -> Date = { Date() }, steps: Steps) {
        self.record = record
        self.ledger = ledger
        self.limit = limit
        self.now = now
        self.steps = steps
    }

    /// Someone is signed in, by a sign-in or a restore. Either asked Microsoft just now, so
    /// the next check is two minutes away, as on the phone. An end taken earlier is no
    /// longer why nobody is signed in.
    public func sessionBegan() {
        lastCheck = now()
        record.sessionBegan()
    }

    /// The menu opened, signed in. Asks unless it asked in the last two minutes, a sign-in
    /// finished in that time, or a sign-in is open (`SessionCheck.isDue`, the phone's rule).
    /// Returns what Microsoft said, nil when it was not asked.
    @discardableResult
    public func menuOpened() async -> SessionStanding? {
        guard SessionCheck.isDue(lastCheck: lastCheck, lastSignIn: ledger.lastSignIn,
                                 newestOpenSignIn: ledger.newestOpenSignIn,
                                 gap: MenuBarCheck.gap, now: now()) else { return nil }
        return await checkAndAct()
    }

    /// Whether a write may go, from the check immediately before it.
    public enum WriteCheck: Sendable, Equatable {
        /// The session stands, or the answer means nothing, or none came within the limit.
        case go
        /// Microsoft ended the session, or the account is disabled or gone. Acted on already.
        case sessionEnded
        /// A sign-in is open, so the check could not be asked. Nothing is sent.
        case signInOpen
    }

    /// Immediately before a write: asks whatever the last check said, and acts on the
    /// answer. The write goes unless the answer ends the session. An answer that means
    /// nothing, or none within the time limit, lets it go.
    ///
    /// Not while a sign-in is open: the forced refresh would send the refresh token that
    /// sign-in is replacing, and end the session being renewed (`SessionCheck.isDue`). The
    /// write is not sent unchecked then: the person finishes the sign-in and asks again.
    public func beforeWrite() async -> WriteCheck {
        if let opened = ledger.newestOpenSignIn, now().timeIntervalSince(opened) < SessionCheck.signInHold {
            return .signInOpen
        }
        return await checkAndAct().endsTheSession ? .sessionEnded : .go
    }

    /// One check at a time: the menu's and the activation's share one, and its answer is
    /// acted on once.
    private func checkAndAct() async -> SessionStanding {
        if let running { return await running.value }
        lastCheck = now()
        let check = steps.check
        let limit = limit
        let task = Task { () -> SessionStanding in
            let standing = await MenuBarCheck.cancelling(after: limit, check).value
            await self.act(on: standing)
            return standing
        }
        running = task
        let standing = await task.value
        running = nil
        return standing
    }

    /// What the Mac does with an answer that ends the session: the erase for a disabled or
    /// removed account, otherwise the session ended, then the sentence. Once in the
    /// process; an answer taken already ends the Mac's session and says why, and erases
    /// nothing again. Marked acted on only once the steps have returned, so a Mac that quits
    /// part way acts at its next launch.
    public func act(on heard: SessionStanding) async {
        guard heard.endsTheSession else { return }
        guard let standing = record.claim() else {
            await steps.endSession()
            if let sentence = (record.takenInProcess ?? heard).sentence { steps.say(sentence) }
            return
        }
        if standing.erases {
            await steps.erase()
        } else {
            await steps.endSession()
        }
        if let sentence = standing.sentence { steps.say(sentence) }
        record.actedOn(standing)
    }

    /// The launch's restore came back with nobody. `heard` is what its check said
    /// (`MSALAuthManager.lastSessionStanding`): an end is acted on with its sentence, not
    /// only by starting signed out. Then an end some request heard and nobody acted on,
    /// in an earlier launch or since. True when one was acted on.
    @discardableResult
    public func restored(heard: SessionStanding?) async -> Bool {
        if let heard, heard.endsTheSession {
            await act(on: heard)
            return true
        }
        return await actOnRecordedEnd()
    }

    /// An end kept by a request and not acted on yet: acted on now. True when there was one.
    @discardableResult
    public func actOnRecordedEnd() async -> Bool {
        guard let pending = record.pending else { return false }
        await act(on: pending)
        return true
    }

    /// A session ended somewhere in the process while the Mac showed `session`, by the
    /// ledger's count, and the sign-in manager acts as nobody now. Microsoft's end of it is
    /// acted on, wherever it was heard (a read, the status line's token request, a check cut
    /// short whose answer came late). True when it was Microsoft's; false for a sign-out or
    /// an erase, which the Mac ends with nothing said.
    @discardableResult
    public func sessionEnded(showing session: Int) async -> Bool {
        guard let microsofts = record.answer(endingSession: session) else { return false }
        await act(on: microsofts)
        return true
    }
}
