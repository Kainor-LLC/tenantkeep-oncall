import Foundation
import Observation

// My Requests (release 2.1, loop F4): the requests kept in the seventh Keychain item, their
// status and replies from the feedback service, the badge, and answers.
//
// When it asks: each time Help or Send Feedback opens, at least a minute after the last ask,
// whether its read went through or failed, a 429 included (loop Z1; from F7e until then a
// failed read held nothing off); and otherwise once a day (`refresh(.daily)`, which
// `AppRootModel.askForFeedbackReplies` calls after the launch restore and on each return to the
// front), or a quarter of an hour after a daily ask that failed. The minute, the day and the
// quarter of an hour are kept in memory, so they hold only while the app keeps running: a
// relaunch asks again whenever it is next asked to. Never while the organization
// has turned feedback off, while the build has no service address, or while the device cannot
// use App Attest (the same `FeedbackRoute` as Send Feedback), and nothing is sent when no
// request is kept.
//
// What is kept: the requests and which of Kainor's replies were opened, in the Keychain item.
// Replies, answers and status are in memory only, read again each time, and dropped at every
// session end (loop F3d item 8) and at a switch to another organization (loop F7e).
//
// A read also tells Notify me of replies when the service holds no push address for a request
// whose address this phone holds as sent (loop F7e): Apple refused it and the service deleted
// it. The item then forgets the address as sent, so the next launch sends it again.

@MainActor
@Observable
public final class FeedbackInbox {
    nonisolated deinit {} // DeinitPathTests

    /// The demo's: one sample request with one reply, in memory, never a call.
    public static let demo = FeedbackInbox.sample(now: Date())

    public enum Asking: Equatable {
        /// Help or Send Feedback opened.
        case opened
        /// While the app is in front, at most once a day.
        case daily
        /// A recovery found requests: their threads, whenever the last ask was.
        case recovered
        /// A notification of Kainor's reply opened its thread: never held by the gap on opening,
        /// since the reply it announced is what the person came to read (W2 R1-2).
        case notified
    }

    /// The kept requests, newest first.
    public private(set) var requests: [FeedbackKeychainRecord.Request] = []
    /// The last thread read for each request, by `FeedbackReference.key`.
    public private(set) var threads: [String: FeedbackThread] = [:]
    /// Requests the service no longer has on record, by key.
    public private(set) var notOnRecord: Set<String> = []
    public private(set) var reading = false
    /// Why the last read stopped, or nil when it went through.
    public private(set) var readFailure: FeedbackFailure?
    /// The Keychain item could not be read when the list was last loaded.
    public private(set) var keychainUnreadable = false
    /// Answers sent since the thread was last read, by key, shown after its replies.
    public private(set) var sentAnswers: [String: [FeedbackReply]] = [:]
    /// What the service said when an answer was refused, by key.
    public private(set) var answerBlocks: [String: FeedbackAnswerBlock] = [:]
    /// Why the last answer did not go, by key.
    public private(set) var answerFailures: [String: FeedbackFailure] = [:]
    public private(set) var answering: Set<String> = []
    /// Requests the person asked to remove that the Keychain item would not let go, by key.
    public private(set) var removalFailures: Set<String> = []

    public let isDemo: Bool
    /// Notify me of replies (loop F7b), on the same Keychain item. Nil in the demo, which
    /// never sends.
    @ObservationIgnored public let push: FeedbackPush?

    @ObservationIgnored private let store: any FeedbackRecordStoring
    @ObservationIgnored private let route: @MainActor () -> FeedbackRoute
    @ObservationIgnored private let makeSender: @MainActor (URL) -> FeedbackSender
    @ObservationIgnored private let gate: FeedbackCallGate
    @ObservationIgnored private let now: () -> Date
    @ObservationIgnored private var sender: (base: URL, sender: FeedbackSender)?
    @ObservationIgnored private var lastAsked: Date?
    /// Whether the last read came back with a failure, so the next daily ask need not wait a day.
    @ObservationIgnored private var lastAskFailed = false
    /// The read that is out, which a second ask waits for.
    @ObservationIgnored private var inFlight: Task<Void, Never>?
    /// The least time between two asks on opening (`openedGap`); none for the tests' inboxes.
    @ObservationIgnored private let openedGapInUse: TimeInterval
    /// Counts the session ends heard, so a read or an answer that comes back after one does
    /// not put what it carried back in memory.
    @ObservationIgnored private var sessionEnds = 0
    @ObservationIgnored private var observer: FeedbackObserverToken?

    public static let day: TimeInterval = 24 * 60 * 60
    /// After a daily ask whose read failed (offline at that moment, say), the next daily one
    /// is made this long after it rather than a day (loop F3d item 7, from F4's review R1-5).
    public static let retryAfterFailure: TimeInterval = 15 * 60
    /// The least time between two asks on opening Help or Send Feedback in the app, which a
    /// list redrawn by scrolling can ask for many times a minute (loop F3d item 7, from F4's
    /// review R1-7), after a read that failed as after one that went through (loop Z1). The
    /// service takes 60 reads a key in ten minutes.
    public static let openedGap: TimeInterval = 60

    /// `ledger` is the process's sessions, whose every end drops the replies held in memory
    /// (loop F3d item 8); nil hears none. On the iPhone it is AuthKit's `SharedSessionLedger`,
    /// which FeedbackKit cannot import (`FeedbackSessionEnds`). `openedGap` is the least time
    /// between two asks on opening.
    public init(store: any FeedbackRecordStoring, route: @escaping @MainActor () -> FeedbackRoute,
         makeSender: @escaping @MainActor (URL) -> FeedbackSender, gate: FeedbackCallGate? = nil,
         now: @escaping () -> Date = Date.init, isDemo: Bool = false, push: FeedbackPush? = nil,
         ledger: (any FeedbackSessionEnds)? = nil, openedGap: TimeInterval = 0) {
        self.push = push
        self.store = store
        self.route = route
        self.makeSender = makeSender
        self.gate = gate ?? .shared
        self.now = now
        self.isDemo = isDemo
        self.openedGapInUse = openedGap
        if let ledger {
            observer = FeedbackObserverToken(NotificationCenter.default.addObserver(
                forName: type(of: ledger).endedNotification, object: ledger, queue: .main
            ) { [weak self] _ in
                MainActor.assumeIsolated { self?.sessionEnded() }
            })
        }
    }

    /// A session ended (a sign-out, an organization's erase, Microsoft's end): the replies,
    /// answers, statuses and refusals held in memory go, as the kept Send Feedback draft does,
    /// and the next ask is made whenever it is next due. The list of requests is the Keychain
    /// item's, which belongs to the install and stays (loop F3d item 8, from F4's review R1-8).
    public func sessionEnded() {
        dropHeld()
    }

    /// A switch to another organization (loop F7e): what is held in memory goes as at a
    /// session end, and a read or an answer out keeps nothing, though no session ended.
    public func organizationChanged() {
        dropHeld()
    }

    private func dropHeld() {
        sessionEnds += 1
        threads = [:]
        notOnRecord = []
        sentAnswers = [:]
        answerBlocks = [:]
        answerFailures = [:]
        readFailure = nil
        lastAsked = nil
        lastAskFailed = false
    }

    // MARK: - the list

    /// Reads the kept requests again, newest first.
    public func reload() {
        do {
            requests = try store.load().requests.sorted { $0.sent > $1.sent }
            keychainUnreadable = false
            // A recovery turns the switch off on the requests it found, so it is read again too.
            push?.reload()
        } catch {
            keychainUnreadable = true
        }
    }

    /// Reads the list, then asks the service for every kept request's thread when it may:
    /// `.opened` once `openedGap` has passed, `.daily` once a day, `.recovered` and `.notified`
    /// whenever the last ask was. Returns whether a call was made.
    ///
    /// The read runs in a task of its own, not the caller's: Help and Send Feedback ask from a
    /// view's `.task`, which SwiftUI cancels when the view goes, and a read cut off that way
    /// would show and record a failure on a working connection (review finding R1-1). An ask
    /// that arrives while a read is out waits for that read and makes no call of its own.
    @discardableResult
    public func refresh(_ asking: Asking) async -> Bool {
        reload()
        guard !isDemo else { return false }
        if let inFlight {
            await inFlight.value
            return false
        }
        if let lastAsked, now().timeIntervalSince(lastAsked) < wait(before: asking) { return false }
        guard case .inApp(let base) = route() else { return false }
        let tokens = requests.map(\.token)
        guard !tokens.isEmpty else { return false }
        reading = true
        lastAsked = now()
        let sender = sender(for: base)
        let session = sessionEnds
        let read = Task { [weak self] in
            let result = await sender.threads(tokens: tokens)
            guard let self else { return }
            self.inFlight = nil
            self.reading = false
            // Asked in a session that has ended since: nothing it read is kept.
            guard self.sessionEnds == session else { return }
            self.lastAskFailed = result.failure != nil
            self.apply(result)
            await self.keepCountsAsMarks()
            await self.forgetDroppedAddresses(result.threads)
        }
        inFlight = read
        await read.value
        return true
    }

    /// How long after the last ask `asking` waits: a day for the daily one, or a quarter of an
    /// hour when the last read failed; `openedGap` on opening, whether the last read went
    /// through or failed, so a Help row drawn again while reads fail (a 429 included) does not
    /// ask at every redraw (loop Z1, from F7e's review, R1-3; from F7e until then a failed read
    /// held nothing off); nothing after a recovery or a reply's notification.
    private func wait(before asking: Asking) -> TimeInterval {
        switch asking {
        case .daily: lastAskFailed ? Self.retryAfterFailure : Self.day
        case .opened: openedGapInUse
        case .recovered, .notified: 0
        }
    }

    private func apply(_ read: FeedbackThreadsRead) {
        for thread in read.threads {
            let key = FeedbackReference.key(thread.reference)
            threads[key] = thread
            notOnRecord.remove(key)
            sentAnswers[key] = nil
            // A later read that returns the thread lifts a refusal kept from an answer: the
            // service has it after all (not on record), its issue is there again (gone), or
            // it is no longer locked (closed). While the read says unavailable or locked,
            // `answerBlock` still closes the box from the thread (review note R2-1 of F4,
            // R1-2 of F4b).
            answerBlocks[key] = nil
        }
        let returned = Set(read.threads.map { FeedbackReference.key($0.reference) })
        for request in requests where read.answered.contains(request.token) {
            let key = FeedbackReference.key(request.reference)
            if !returned.contains(key) {
                notOnRecord.insert(key)
                threads[key] = nil
            }
        }
        readFailure = read.failure
    }

    /// Forgets, in the Keychain item, the address held as sent for each request the read says
    /// the service holds no push address for, while its switch is on (loop F7e): Apple refused
    /// the address (BadDeviceToken, 410) and the service deleted it, so the next launch sends
    /// it again rather than taking it as held. A thread that does not say (a service from
    /// before F7e) changes nothing, and nothing waits at the gate unless something is to be
    /// forgotten. A turn-on the service took after the read was answered may have its hash
    /// forgotten too; the next launch then sends its address once more, which costs a call.
    private func forgetDroppedAddresses(_ threads: [FeedbackThread]) async {
        let dropped = threads.filter { $0.push == false }.map(\.reference)
        func held(_ record: FeedbackKeychainRecord) -> [String] {
            dropped.filter { reference in
                record.requests.contains { FeedbackReference.same($0.reference, reference) && $0.push && $0.pushSent != nil }
            }
        }
        guard !dropped.isEmpty, let before = try? store.load(), !held(before).isEmpty else { return }
        await gate.enter()
        defer { gate.leave() }
        guard var record = try? store.load() else { return }
        let forget = held(record)
        guard !forget.isEmpty else { return }
        for reference in forget { record.forgetPushSent(reference) }
        try? store.save(record)
    }

    private func sender(for base: URL) -> FeedbackSender {
        if let sender, sender.base == base { return sender.sender }
        let made = makeSender(base)
        sender = (base, made)
        return made
    }

    public func request(_ reference: String) -> FeedbackKeychainRecord.Request? {
        requests.first { FeedbackReference.same($0.reference, reference) }
    }

    public func thread(_ reference: String) -> FeedbackThread? {
        threads[FeedbackReference.key(reference)]
    }

    /// The replies shown, in order: the thread as last read, then answers sent since.
    public func replies(_ reference: String) -> [FeedbackReply] {
        let key = FeedbackReference.key(reference)
        return (threads[key]?.replies ?? []) + (sentAnswers[key] ?? [])
    }

    public func statusWords(_ reference: String) -> String {
        let key = FeedbackReference.key(reference)
        if let thread = threads[key] { return thread.status.words }
        if notOnRecord.contains(key) { return "No Longer on Record" }
        return "Not Checked Yet"
    }

    /// The line under My Requests, or nil.
    public var listLine: String? {
        if keychainUnreadable { return "This phone couldn't read where it keeps your requests." }
        return readFailure?.readLine
    }

    // MARK: - the badge

    /// Kainor's replies on `reference` the person has not opened: those after the newest one
    /// opened, by time, not by count (review note R1-6 of F4). A count kept by F4's build is
    /// read as the mark it stands for until it is kept as one.
    public func unseen(_ reference: String) -> Int {
        guard let thread = thread(reference), let request = request(reference) else { return 0 }
        return thread.unseen(after: Self.mark(request, on: thread))
    }

    private static func mark(_ request: FeedbackKeychainRecord.Request, on thread: FeedbackThread) -> FeedbackSeenMark? {
        request.seen ?? request.legacySeenCount.flatMap(thread.mark(seenCount:))
    }

    /// Every request's, for the Help row.
    public var unseenTotal: Int { requests.reduce(0) { $0 + unseen($1.reference) } }

    /// The thread was opened: every reply of Kainor's read so far is seen, kept in the
    /// Keychain item with the request. The badge clears even when the item will not take it.
    /// Nothing is written once an organization's erase has removed the item while this waited
    /// for the gate, which would write it back (Z1, from F7e's review, R1-5).
    public func markSeen(_ reference: String) async {
        guard let thread = thread(reference), unseen(reference) > 0 else { return }
        let asked = gate.erasures
        let mark = thread.newestMark
        for index in requests.indices where FeedbackReference.same(requests[index].reference, reference) {
            requests[index].seen = mark
            requests[index].legacySeenCount = nil
        }
        let inTurn = await gate.turn(since: asked)
        defer { gate.leave() }
        guard inTurn, var record = try? store.load() else { return }
        record.markSeen(reference, through: mark)
        // Read back once kept, so a list loaded while this waited for the gate is not left behind.
        if (try? store.save(record)) != nil { reload() }
    }

    /// Whether what an earlier build kept for `request` is still to be kept as today's mark: a
    /// count from F4's build, or a mark from F4b's or F4c's without the identities of the
    /// replies whose time could not be read (F4d).
    private static func keptByAnEarlierBuild(_ request: FeedbackKeychainRecord.Request) -> Bool {
        request.legacySeenCount != nil || (request.seen != nil && request.seen?.undatedSeen == nil)
    }

    /// Keeps what an earlier build left (a count from F4's, a mark without identities from
    /// F4b's or F4c's) as the mark it stands for, once its thread is read, so a reply deleted
    /// and another posted before the thread is next opened still shows. Not from a thread the
    /// service answers as unavailable: it carries no replies to read the mark from, so it is
    /// left as it is until a read returns the replies (F4d, review note R1-1).
    private func keepCountsAsMarks() async {
        let marks = requests.compactMap { request -> (String, FeedbackSeenMark?)? in
            guard Self.keptByAnEarlierBuild(request), let thread = thread(request.reference),
                  thread.status != .unavailable else { return nil }
            return (request.reference, Self.mark(request, on: thread).map(thread.keeping))
        }
        guard !marks.isEmpty else { return }
        await gate.enter()
        defer { gate.leave() }
        guard var record = try? store.load() else { return }
        var changed = false
        for (reference, mark) in marks {
            // Only what is still as an earlier build kept it: a thread opened meanwhile has its own mark.
            guard record.requests.contains(where: { FeedbackReference.same($0.reference, reference) && Self.keptByAnEarlierBuild($0) }) else { continue }
            record.markSeen(reference, through: mark)
            changed = true
        }
        if changed, (try? store.save(record)) != nil { reload() }
    }

    // MARK: - answers

    /// Why the answer box is closed, or nil when it is open.
    public func answerBlock(_ reference: String) -> FeedbackAnswerBlock? {
        if isDemo { return .demo }
        let key = FeedbackReference.key(reference)
        if let block = answerBlocks[key] { return block }
        if notOnRecord.contains(key) { return .notOnRecord }
        if threads[key]?.locked == true { return .closed }
        if threads[key]?.status == .unavailable { return .gone }
        if case .emailOnly(let reason) = route() { return .route(reason) }
        return nil
    }

    public func canAnswer(_ reference: String) -> Bool {
        answerBlock(reference) == nil && !answering.contains(FeedbackReference.key(reference)) && request(reference) != nil
    }

    /// The line under the answer box, or nil.
    public func answerLine(_ reference: String) -> String? {
        if let block = answerBlock(reference) { return block.line }
        return answerFailures[FeedbackReference.key(reference)]?.answerLine
    }

    /// Whether to offer removing the request from My Requests: any request this device holds,
    /// whatever the service says of it (FS6), but not while its Notify me of replies is being
    /// changed, nor in the demo.
    public func offersRemoval(_ reference: String) -> Bool {
        !isDemo && request(reference) != nil && push?.isChanging(reference) != true
    }

    /// The confirmation's message for removing `reference`: what removing it means for this
    /// request, as the service last answered.
    public func removalMessage(_ reference: String) -> String {
        notOnRecord.contains(FeedbackReference.key(reference)) ? Self.removalMessageNotOnRecord : Self.removalMessageOnRecord
    }

    public static let removalMessageOnRecord = "Kainor's replies to it will no longer reach this device. The request itself stays with Kainor."
    public static let removalMessageNotOnRecord = "The feedback service no longer has it, so no reply can reach it."

    /// Requests still open, newest first: every one whose last read status is not Done or
    /// Won't Do, including one not read yet (FS6).
    public var openRequests: [FeedbackKeychainRecord.Request] {
        requests.filter { !isClosed($0.reference) }
    }

    /// Requests Kainor closed as Done or Won't Do, newest first, shown apart under Closed (FS6).
    public var closedRequests: [FeedbackKeychainRecord.Request] {
        requests.filter { isClosed($0.reference) }
    }

    public func isClosed(_ reference: String) -> Bool {
        switch thread(reference)?.status {
        case .done?, .wontDo?: true
        default: false
        }
    }

    /// Sends the person's answer. Returns true when it went, so the box can be emptied.
    @discardableResult
    public func answer(_ reference: String, text: String) async -> Bool {
        let key = FeedbackReference.key(reference)
        guard canAnswer(reference), FeedbackAnswerText.canSend(text), let request = request(reference),
              case .inApp(let base) = route() else { return false }
        answering.insert(key)
        answerFailures[key] = nil
        let session = sessionEnds
        let outcome = await sender(for: base).reply(reference: request.reference, token: request.token, text: text)
        answering.remove(key)
        // Answered after the session ended: what it says is not kept in memory.
        guard sessionEnds == session else {
            if case .sent = outcome { return true }
            return false
        }
        switch outcome {
        case .sent:
            sentAnswers[key, default: []].append(FeedbackReply(from: .you, text: text, at: now()))
            return true
        case .closed: answerBlocks[key] = .closed
        case .gone: answerBlocks[key] = .gone
        case .notOnRecord:
            answerBlocks[key] = .notOnRecord
            notOnRecord.insert(key)
        case .failed(let failure): answerFailures[key] = failure
        }
        return false
    }

    /// Forgets a request, from the list and the item, whether or not the service still has it
    /// (FS6): this device only, nothing is deleted at the service. When its Notify me of
    /// replies is on, or an address is held as sent, or an off is owed, the item keeps that
    /// off owed (its reference and reply token only, `FeedbackKeychainRecord.offsOwed`) and
    /// `push` sends it now; one not taken is tried at later launches, so the service does not
    /// go on pushing replies this device can no longer match. Nothing while the request's
    /// switch is being changed. Once an organization's erase has removed the item while this
    /// waited for the gate, nothing is written, which would write the item back (Z2, from
    /// Z1's review, R1-1): the erase removed the request with everything else, and the list is
    /// read again.
    public func remove(_ reference: String) async {
        let key = FeedbackReference.key(reference)
        // Not while its switch is being changed: said in the list and on its page (R1-4), and
        // offered again once the change is over.
        guard push?.isChanging(reference) != true else {
            removalFailures.insert(key)
            return
        }
        removalFailures.remove(key)
        let asked = gate.erasures
        let inTurn = await gate.turn(since: asked)
        defer { gate.leave() }
        guard inTurn else {
            reload()
            return
        }
        guard var record = try? store.load() else {
            keychainUnreadable = true
            removalFailures.insert(key)
            return
        }
        let owed = record.remove(reference, offTries: FeedbackPush.offTries)
        do { try store.save(record) } catch {
            removalFailures.insert(key)
            return
        }
        if let push {
            push.reload()
            if !owed.isEmpty { push.sendRemovedOffs() }
        }
        requests.removeAll { FeedbackReference.same($0.reference, reference) }
        threads[key] = nil
        notOnRecord.remove(key)
        sentAnswers[key] = nil
        answerBlocks[key] = nil
        answerFailures[key] = nil
    }

    /// The line under the remove button when the request could not be removed, or nil.
    public func removalLine(_ reference: String) -> String? {
        removalFailures.contains(FeedbackReference.key(reference))
            ? "This phone couldn't remove it from My Requests. Try again." : nil
    }

    /// The same, under the list, for removals asked by a swipe (FS6 R1-4): the requests still
    /// listed that could not be removed, by reference, or nil.
    public var removalListLine: String? {
        let failed = requests.filter { removalFailures.contains(FeedbackReference.key($0.reference)) }.map(\.reference)
        guard !failed.isEmpty else { return nil }
        return "This phone couldn't remove " + failed.joined(separator: ", ") + " from My Requests. Try again."
    }

    /// A request just sent: listed at once, and Received, which the service's answer said.
    public func noteSent(_ reference: String) {
        reload()
        let key = FeedbackReference.key(reference)
        guard request(reference) != nil, threads[key] == nil else { return }
        threads[key] = FeedbackThread(reference: reference, status: .received, replies: [])
        notOnRecord.remove(key)
    }

    // MARK: - Find my requests (loop F5)

    /// Whether My Requests offers finding requests by email: only where Send Feedback sends
    /// from the app, and never in the demo.
    public var offersRecovery: Bool {
        guard !isDemo, case .inApp = route() else { return false }
        return true
    }

    /// Asks the service to mail a code to `email`.
    public func startRecovery(email: String) async -> FeedbackRecoveryStart {
        guard !isDemo, case .inApp(let base) = route() else { return .failed(.notAvailable) }
        return await sender(for: base).recoverStart(email: email)
    }

    /// Sends the code. On the right one, the requests found are in the Keychain item with
    /// their new tokens; the list is read again and their threads asked for.
    public func finishRecovery(email: String, code: String) async -> FeedbackRecoveryFinish {
        guard !isDemo, case .inApp(let base) = route() else { return .failed(.notAvailable) }
        let outcome = await sender(for: base).recoverFinish(email: email, code: code)
        if case .recovered(let found) = outcome {
            reload()
            if found > 0 {
                // A read already out took the old tokens before the finish: let it end, then
                // read with the new ones, as `refresh` alone would make no call of its own
                // while one is out (review finding R1-5).
                if let inFlight { await inFlight.value }
                await refresh(.recovered)
            }
        }
        return outcome
    }

    // MARK: - VoiceOver

    /// What VoiceOver reads for a row of My Requests: the reference, the kind, when it was
    /// sent, the status and the unread replies, so nothing is told by colour or a badge alone.
    public func rowLabel(_ request: FeedbackKeychainRecord.Request) -> String {
        var parts = [request.reference]
        if let kind = Self.kindLabel(request) { parts.append(kind) }
        parts.append("sent " + request.sent.formatted(date: .abbreviated, time: .omitted))
        parts.append("status " + statusWords(request.reference))
        let unseen = unseen(request.reference)
        if unseen > 0 { parts.append(unseen == 1 ? "1 unread reply" : "\(unseen) unread replies") }
        return parts.joined(separator: ", ")
    }

    public static func kindLabel(_ request: FeedbackKeychainRecord.Request) -> String? {
        request.kind.flatMap(FeedbackKind.init(rawValue:))?.label
    }

    // MARK: - the demo

    public static let sampleReference = "TK-101"
    public static let sampleReply = "Thanks for this. It's planned for a coming release, and we'll say here when it's out."

    /// One sample request with one reply from Kainor, unopened, in an in-memory store. Its
    /// route never sends from the app, so nothing here can make a call.
    public static func sample(now: Date) -> FeedbackInbox {
        let request = FeedbackKeychainRecord.Request(reference: sampleReference, token: "demo", sent: now.addingTimeInterval(-3 * day),
                                                     kind: FeedbackKind.feature.rawValue)
        let inbox = FeedbackInbox(store: InMemoryFeedbackStore(FeedbackKeychainRecord(requests: [request])),
                                  route: { .emailOnly(.notInThisBuild) },
                                  makeSender: { _ in preconditionFailure("The demo never sends.") },
                                  isDemo: true)
        inbox.reload()
        inbox.threads[FeedbackReference.key(sampleReference)] = FeedbackThread(
            reference: sampleReference, status: .planned,
            replies: [FeedbackReply(from: .kainor, text: sampleReply, at: now.addingTimeInterval(-day))])
        return inbox
    }
}

/// The record in memory, for the demo: nothing reaches the Keychain.
public final class InMemoryFeedbackStore: FeedbackRecordStoring, @unchecked Sendable {
    private let lock = NSLock()
    private var value: FeedbackKeychainRecord

    public init(_ value: FeedbackKeychainRecord = FeedbackKeychainRecord()) { self.value = value }

    public func load() throws -> FeedbackKeychainRecord {
        lock.lock(); defer { lock.unlock() }
        return value
    }

    public func save(_ record: FeedbackKeychainRecord) throws {
        lock.lock(); defer { lock.unlock() }
        value = record
    }
}

/// What announces each session end in the process: an object that posts `endedNotification`,
/// with itself as the notification's object, every time a session ends. On the iPhone, AuthKit's
/// `SharedSessionLedger`, which the app makes conform. FeedbackKit imports no AuthKit: it talks
/// to Kainor's feedback service, not Microsoft Graph, so it is kept unable to reach a token or
/// the signed-in account (loop F6a).
public protocol FeedbackSessionEnds: AnyObject {
    static var endedNotification: Notification.Name { get }
}

/// A notification observer that is removed when its owner goes.
final class FeedbackObserverToken {
    private let token: any NSObjectProtocol
    init(_ token: any NSObjectProtocol) { self.token = token }
    deinit { NotificationCenter.default.removeObserver(token) }
}
