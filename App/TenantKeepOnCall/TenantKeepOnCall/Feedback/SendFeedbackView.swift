import SwiftUI
import Observation
import AuthKit
import DiagnosticsKit
import ManagedConfigKit

// Settings, Help, Send Feedback, and the same screen from Diagnostics (release 2.1, loop F3).
// A bug, a feature request, a question or a security problem, sent to Kainor's feedback
// service from the app, with email as the fallback: when the organization has turned it off
// (`feedback.disabled`), when this build has no service address, when the device cannot use
// App Attest, and after a send fails. The reply email is never filled in from the signed-in
// account: the screen is not given one.

@MainActor
@Observable
final class SendFeedbackModel {
    nonisolated deinit {} // DeinitPathTests

    enum State: Equatable {
        case editing
        case sending
        case sent(reference: String, kept: Bool)
        case failed(FeedbackFailure)
    }

    var kind: FeedbackKind = .bug {
        didSet { if kind != oldValue { attachReport = kind.attachesReportByDefault } }
    }
    var text = ""
    var attachReport = FeedbackKind.bug.attachesReportByDefault
    /// Empty until the person types one.
    var email = ""
    /// The diagnostic report, built when the screen opens. What the preview shows is what is sent.
    private(set) var report: String?
    private(set) var state: State = .editing

    /// Where a request goes, read each time it is asked, so a `feedback.disabled` that arrives
    /// while the screen is open applies at once (review note R1-6 of F3). The build and the
    /// device are decided when the model is made; the organization's choice is read live,
    /// from `ManagedConfigStore`, which is observable, so the screen redraws when it changes.
    var route: FeedbackRoute {
        organizationTurnedOff() ? .emailOnly(.organizationTurnedOff) : buildRoute
    }

    /// The route this build and device allow, without the organization's choice.
    @ObservationIgnored private let buildRoute: FeedbackRoute
    @ObservationIgnored private let organizationTurnedOff: @MainActor () -> Bool
    @ObservationIgnored private let sender: FeedbackSender?
    @ObservationIgnored private let shelf: UnansweredFeedback?
    /// My Requests, read again once a request is sent, so it is listed at once (loop F4).
    @ObservationIgnored private let inbox: FeedbackInbox?
    /// The window whose screen shows this model now (`feedbackWindow`). The shelf takes it as
    /// the model's window when it keeps the model, at its send, and a screen in another window
    /// showing the kept model later does not change that (loop F7e, review note R1-1). Nil
    /// until a screen shows it.
    @ObservationIgnored var window: ObjectIdentifier?

    /// The reply token of this model's send that got no answer naming its reference, or nil.
    var unansweredToken: String? { sender?.unansweredToken }

    /// A model whose route does not change: for the tests and the previews.
    convenience init(route: FeedbackRoute, sender: FeedbackSender?, inbox: FeedbackInbox? = nil) {
        self.init(buildRoute: route, organizationTurnedOff: { false }, sender: sender, shelf: nil, inbox: inbox)
    }

    private init(buildRoute: FeedbackRoute, organizationTurnedOff: @escaping @MainActor () -> Bool,
                 sender: FeedbackSender?, shelf: UnansweredFeedback?, inbox: FeedbackInbox?) {
        self.buildRoute = buildRoute
        self.organizationTurnedOff = organizationTurnedOff
        self.sender = sender
        self.shelf = shelf
        self.inbox = inbox
    }

    /// The model the app uses: the organization's setting, this build's service address and
    /// the device's App Attest. `config` is for the tests and fixes the organization's
    /// setting; nil reads it live. When the shelf holds a model, that one is returned as it
    /// was made, and `config` is not used.
    static func live(config: ManagedConfiguration? = nil) -> SendFeedbackModel {
        let attest = DeviceAppAttest()
        let buildRoute = FeedbackRoute.decide(feedbackDisabled: false,
                                              serviceAddress: FeedbackRoute.bundledAddress,
                                              attestSupported: attest.isSupported)
        let turnedOff: @MainActor () -> Bool
        if let config { turnedOff = { config.feedbackDisabled } } else { turnedOff = organizationSetting }
        return opened(buildRoute: buildRoute, organizationTurnedOff: turnedOff, shelf: .shared, inbox: .shared) { base in
            FeedbackSender(base: base, attest: attest, store: KeychainFeedbackStore())
        }
    }

    /// The organization's `feedback.disabled`, as it stands now.
    static let organizationSetting: @MainActor () -> Bool = { ManagedConfigStore.shared.config.feedbackDisabled }

    /// The screen's model when it opens: the one whose send got no answer naming its
    /// reference, when there is one, so its draft and its token come back with it and trying
    /// again cannot file the request twice (review note R1-5 of F3). Otherwise a new one.
    static func opened(buildRoute: FeedbackRoute, organizationTurnedOff: @escaping @MainActor () -> Bool,
                       shelf: UnansweredFeedback, inbox: FeedbackInbox? = nil, makeSender: (URL) -> FeedbackSender) -> SendFeedbackModel {
        if let kept = shelf.model { return kept }
        var sender: FeedbackSender?
        if case .inApp(let base) = buildRoute { sender = makeSender(base) }
        return SendFeedbackModel(buildRoute: buildRoute, organizationTurnedOff: organizationTurnedOff, sender: sender, shelf: shelf, inbox: inbox)
    }

    /// The model the screen shows once it appears: the kept one, when there is one and
    /// nothing has been put into this one yet. A screen's model is made when its view is
    /// made, and a link makes its view when the screen it sits on is drawn, which can be
    /// before another way in kept a send (review note R1-2 of F3c). A model with a draft, or
    /// one that is sending, stays as it is. So does one showing the Sent page of a reference
    /// this phone could not keep, since that page is the only place it is shown; one showing
    /// the Sent page of a reference kept in My Requests gives way to the kept draft (loop F3d,
    /// review note R2-3 of F3c).
    func reopened() -> SendFeedbackModel {
        guard let kept = shelf?.model, kept !== self else { return self }
        switch state {
        case .editing where text.isEmpty && email.isEmpty, .sent(_, kept: true): return kept
        default: return self
        }
    }

    /// The model a screen in `window` shows once it appears (`reopened()`), told which window
    /// that is.
    func shown(in window: ObjectIdentifier?) -> SendFeedbackModel {
        let model = reopened()
        model.window = window
        return model
    }

    func setReport(_ report: String?) { self.report = report }

    var draft: FeedbackDraft {
        FeedbackDraft(kind: kind, text: text, report: attachReport ? report : nil, email: email)
    }

    /// Whether Send is offered: the route sends from the app and nothing has been sent yet.
    var sendOffered: Bool {
        guard case .inApp = route, sender != nil else { return false }
        if case .sent = state { return false }
        return true
    }

    /// Why email is offered instead, in one line, or nil while sending from the app is open.
    var emailReason: FeedbackEmailReason? {
        if case .emailOnly(let reason) = route { return reason }
        if case .failed(let failure) = state { return .sendFailed(failure) }
        return nil
    }

    var canSend: Bool { sendOffered && state != .sending && draft.canSend }

    /// Another request kept unanswered beside this one, from another iPad window, while this
    /// one is kept and not sending: the screen offers to open it (loop F3e). Nil otherwise.
    var otherUnsent: SendFeedbackModel? {
        guard state != .sending else { return nil }
        return shelf?.other(than: self)
    }

    static let otherUnsentLine = "Another request you tried to send wasn't confirmed either. It's kept with its own reply token, so trying it again won't file it twice."

    func send() async {
        guard canSend, let sender else { return }
        state = .sending
        // Kept from the start, so leaving the screen while it sends brings this model back.
        // Another model kept already keeps its place, and its token (R1-4 of F3c); this one
        // waits behind it with its own (loop F3d).
        shelf?.keep(self)
        let outcome = await sender.send(draft)
        if !sender.hasUnansweredSend { shelf?.release(self) }
        switch outcome {
        case .sent(let reference, let kept):
            state = .sent(reference: reference, kept: kept)
            inbox?.noteSent(reference)
        case .failed(let failure): state = .failed(failure)
        }
    }

    /// Whether the reply email field is shown: only the send from the app carries it. An email
    /// is answered at the address it is sent from.
    var showsReplyEmail: Bool {
        if case .inApp = route { return true }
        return false
    }

    /// The preview Preview opens: the send from the app while it is on offer, the email when
    /// email is the only way. After a failed send both are on offer, and the email has its
    /// own preview beside Email instead.
    var previewChannel: FeedbackChannel { sendOffered ? .app : .email }

    /// What the preview lists for `channel`, field by field, in the order they are sent.
    func previewFields(_ channel: FeedbackChannel, appVersion: String) -> [(title: String, value: String)] {
        let draft = draft
        switch channel {
        case .app:
            return [("Kind", draft.kind.label),
                    ("Text", draft.text),
                    ("Reply Email", draft.sentEmail ?? "None"),
                    ("Diagnostic Report", draft.sentReport ?? "Not attached")]
        case .email:
            return [("To", DiagnosticsExport.supportAddress),
                    ("Subject", FeedbackEmail.subject(kind: draft.kind, appVersion: appVersion)),
                    ("Kind", draft.kind.label),
                    ("Text", draft.text),
                    ("Diagnostic Report", FeedbackEmail.report(draft) ?? "Not attached")]
        }
    }

    static func previewTitle(_ channel: FeedbackChannel) -> String {
        switch channel {
        case .app: "This Is Exactly What Is Sent"
        case .email: "This Is What the Email Holds"
        }
    }

    static func alsoSent(_ channel: FeedbackChannel) -> String {
        switch channel {
        case .app: alsoSentFromTheApp
        case .email: alsoSentByEmail
        }
    }

    static let alsoSentFromTheApp = "Sent with it: a random reply token made on this phone for this request, so a reply can find it, and Apple's App Attest proof that this is the genuine app. Nothing else: not your account, your organization or this device's name."

    static let alsoSentByEmail = "Your mail app opens with this filled in, and you can change it there before sending. It goes from your own email address, so Kainor answers that address. No reply token and no App Attest proof go with an email."

    static let doNotInclude = "Don't include passwords, keys, or the names of people, devices or organizations."
}

/// The Send Feedback models whose sends have not been answered with a reference, kept in
/// memory so the screen opened again is the same draft with the same reply token. The draft
/// is never written anywhere; the token is also kept in the seventh Keychain item, with only
/// what tells a retry of the same request (`FeedbackKeychainRecord.pendingSends`, loop F3d).
/// The screen opens the first one kept; a second, from another iPad window, waits behind it
/// with its own token, and opens once the first is answered (loop F3d). Until then each kept
/// one's screen offers the other (`other(than:)`, loop F3e).
///
/// Kept only for the session it was sent in: once a session ends in the process (a sign-out,
/// an organization's erase, Microsoft ending the session, in any window or in a launch with
/// none), the models are let go, with the person's text, email, report and token, the
/// tokens kept in the Keychain item are removed, and the screen opens empty (review note
/// R1-1 of F3c). Every sign-in manager ends its sessions in the process's one ledger, so this
/// reads the ledger's count instead of being told by each of those paths. Leaving the demo
/// ends no session in the ledger, so the app tells the shelf itself (`demoLeft()`).
@MainActor
final class UnansweredFeedback {
    nonisolated deinit {} // DeinitPathTests
    static let shared = UnansweredFeedback(ledger: .process, store: KeychainFeedbackStore())

    /// Makes the app's shelf, so it hears every session end in this launch, a background one
    /// included, and removes a failed send's token kept for a relaunch even in a launch where
    /// Send Feedback is never opened. Called at every launch, before any session can end in
    /// it: from `didFinishLaunching` (W2 item 5).
    static func startListening() {
        _ = shared
        listening = true
    }

    /// Whether `startListening()` has run in this process.
    private(set) static var listening = false

    private let ledger: SharedSessionLedger
    /// Where the tokens are kept across a relaunch, or nil (the tests' shelves that have none).
    private let store: (any FeedbackRecordStoring)?
    private let gate: FeedbackCallGate
    /// Each kept model with the session and the window it was kept in: the window its screen
    /// was in at its send, fixed then, so a screen in another window that shows it later does
    /// not take it over (loop F7e, review note R1-1). Once that window's root model is gone,
    /// `scene` names the scene session it was in instead and `window` is nil, so an identity
    /// used again by another root model does not name it (Z3, from Z2's review, R1-3).
    private var kept: [(model: SendFeedbackModel, session: Int, window: ObjectIdentifier?, scene: String?)] = []
    private var observer: ObserverToken?

    init(ledger: SharedSessionLedger, store: (any FeedbackRecordStoring)? = nil, gate: FeedbackCallGate? = nil) {
        self.ledger = ledger
        self.store = store
        self.gate = gate ?? .shared
        // Let go as soon as a session ends, not only when the screen next opens.
        observer = ObserverToken(NotificationCenter.default.addObserver(
            forName: SharedSessionLedger.endedNotification, object: ledger, queue: .main
        ) { [weak self] _ in
            MainActor.assumeIsolated {
                self?.letGoIfEnded()
                self?.forgetKeptTokens()
            }
        })
        // A session that ended in this process before the shelf was made.
        if ledger.ended > 0 { forgetKeptTokens() }
    }

    /// The model kept first, while the session it was kept in is still going on.
    var model: SendFeedbackModel? {
        letGoIfEnded()
        return kept.first?.model
    }

    /// Keeps `model`, behind any kept already. Kept already, it stays where it is.
    func keep(_ model: SendFeedbackModel) {
        letGoIfEnded()
        // A gone root's drafts go under its scene first, so a new root given its identity that
        // keeps one before its view records its scene is not filed under the gone root's scene
        // (Z3, review note R1-2).
        dropGoneWindows()
        guard !kept.contains(where: { $0.model === model }) else { return }
        kept.append((model, ledger.ended, model.window, nil))
    }

    /// Lets go of `model`, if it is kept.
    func release(_ model: SendFeedbackModel) {
        kept.removeAll { $0.model === model }
    }

    /// Another model kept beside `model`, the next after it in the order they were kept, or
    /// nil when `model` is not kept or is the only one: so a second window's draft can be
    /// reached while the first stays unanswered (review note R1-5 of F3d-b).
    func other(than model: SendFeedbackModel) -> SendFeedbackModel? {
        letGoIfEnded()
        guard kept.count > 1, let index = kept.firstIndex(where: { $0.model === model }) else { return nil }
        return kept[(index + 1) % kept.count].model
    }

    /// The demo was left in `window`. It ends no session in the ledger, so the app says so
    /// here, from `AppRootModel.endSession()` as the demo signs out: every model kept in that
    /// window is let go, and the tokens kept in the Keychain item are removed, as at a session
    /// end. A send made in the demo goes to Kainor's service as any other does, so its token is
    /// kept too until then.
    func demoLeft(in window: ObjectIdentifier? = nil) {
        letGoOfEverything(in: window)
    }

    /// Lets go of every model kept in `window` and removes the tokens kept in the Keychain
    /// item, as at a session end: leaving the demo, and a switch to another organization,
    /// which ends no session either (W2 item 9). Scoped by window (loop F7e, W2b R1-4): a model
    /// kept in another iPad window stays, and so does its token. A model kept with no window
    /// named, and every model when `window` is nil, is let go. The window is its scene (Z2):
    /// a model kept by an earlier root model of the same scene session, before the scene was
    /// reconnected with a new one, is that window's too.
    func letGoOfEverything(in window: ObjectIdentifier? = nil) {
        dropGoneWindows()
        let named = window.map { (windows: sameScene(as: $0), scenes: scenes(holding: $0)) }
        kept.removeAll { entry in
            guard let named else { return true }
            if let scene = entry.scene { return named.scenes.contains(scene) }
            guard let window = entry.window else { return true }
            return named.windows.contains(window)
        }
        forgetKeptTokens(but: { [weak self] in self?.keptTokens ?? [] })
    }

    /// A window recorded in a scene: its root model, held weakly, when the app names it, so the
    /// shelf can tell when it is gone (Z3). A window recorded by its identity alone (the tests'
    /// that name none) is taken to stay.
    private struct RecordedWindow {
        weak var owner: AnyObject?
        let tracked: Bool
        init(owner: AnyObject?) {
            self.owner = owner
            tracked = owner != nil
        }
        var isGone: Bool { tracked && owner == nil }
    }

    /// Each scene, by its session's `persistentIdentifier`, with every window its Send
    /// Feedback screens have named to the shelf in it (`AppRootModel.feedbackWindow`): a scene
    /// reconnected with a new root model keeps the earlier one's too, so its drafts follow the
    /// scene session, not the root model (Z2, from Z1's review, R1-2). Recorded when the
    /// window's view reaches its scene (`AppRootView`), so a scene discarded later can be told
    /// apart from the others (Z1). A window whose root model is gone is dropped from its scene,
    /// its drafts kept under the scene's name instead (`dropGoneWindows()`), so another root
    /// model given the same identity later cannot let go of this scene's drafts (Z3, from Z2's
    /// review, R1-3). A scene stays recorded with no window left, for those drafts.
    private var windows: [String: [ObjectIdentifier: RecordedWindow]] = [:]

    private struct WeakShelf { weak var shelf: UnansweredFeedback? }

    /// Every shelf a window has recorded its scene into (`window(_:inScene:owner:)`), held
    /// weakly: the shelves the app delegate tells of a discarded scene, whether or not the root
    /// model that recorded it is still in memory (Z3, review note R1-1). A shelf no window
    /// recorded into has no scene to let go of.
    private static var recording: [WeakShelf] = []

    /// Tells every shelf a window recorded its scene into that iOS discarded `sessions`.
    static func scenesDiscardedOnEveryShelf(_ sessions: [String]) {
        recording.removeAll { $0.shelf == nil }
        for shelf in recording.compactMap(\.shelf) { shelf.scenesDiscarded(sessions) }
    }

    /// The window `window` is shown in the scene whose session is `session`. An identity seen
    /// in another scene before is this one's now (a root model's memory used again by a new
    /// one), so it is no longer counted as that scene's. `owner` is the window's root model,
    /// held weakly so the shelf drops the window when it is gone (Z3).
    func window(_ window: ObjectIdentifier, inScene session: String, owner: AnyObject? = nil) {
        Self.recording.removeAll { $0.shelf == nil || $0.shelf === self }
        Self.recording.append(WeakShelf(shelf: self))
        dropGoneWindows()
        for other in windows.keys where other != session { windows[other]?[window] = nil }
        windows[session, default: [:]][window] = RecordedWindow(owner: owner)
    }

    /// Drops every window whose root model is gone from its scene, and puts the drafts kept in
    /// it under that scene's name, so they still go with the scene (Z2) and an identity used
    /// again names none of them (Z3).
    private func dropGoneWindows() {
        for (session, scene) in windows {
            for (identity, recorded) in scene where recorded.isGone {
                windows[session]?[identity] = nil
                for index in kept.indices where kept[index].scene == nil && kept[index].window == identity {
                    kept[index].window = nil
                    kept[index].scene = session
                }
            }
        }
    }

    /// `window` with every other window recorded in the same scene session, or `window` alone
    /// when none was recorded.
    private func sameScene(as window: ObjectIdentifier) -> Set<ObjectIdentifier> {
        windows.values.filter { $0[window] != nil }.reduce([window]) { $0.union($1.keys) }
    }

    /// The scene sessions `window` is recorded in: one, or none.
    private func scenes(holding window: ObjectIdentifier) -> Set<String> {
        Set(windows.filter { $0.value[window] != nil }.keys)
    }

    /// iOS discarded the scenes whose sessions are `sessions` (an iPad window closed for good,
    /// from the app delegate's `application(_:didDiscardSceneSessions:)`): every model kept in
    /// each of their windows is let go, with the person's text, email, report and token, and
    /// the tokens kept in the Keychain item for them removed, as at leaving the demo. Another
    /// window's draft and token stay, and so does one kept with no window named. A session the
    /// shelf never heard of lets go of nothing: never everything, as `letGoOfEverything()` with
    /// no window does (Z1, from F7e's review, R2-3; until then such a draft was let go only by a
    /// session end).
    func scenesDiscarded(_ sessions: [String]) {
        dropGoneWindows()
        var gone: Set<ObjectIdentifier> = []
        var goneScenes: Set<String> = []
        for session in sessions {
            guard let scene = windows.removeValue(forKey: session) else { continue }
            gone.formUnion(scene.keys)
            goneScenes.insert(session)
        }
        // The same identity still recorded for a scene that stays is that scene's: its drafts stay.
        for staying in windows.values { gone.subtract(staying.keys) }
        guard !goneScenes.isEmpty else { return }
        kept.removeAll { entry in
            if let scene = entry.scene { return goneScenes.contains(scene) }
            return entry.window.map(gone.contains) ?? false
        }
        forgetKeptTokens(but: { [weak self] in self?.keptTokens ?? [] })
    }

    /// The reply tokens of the models kept now, in this session.
    private var keptTokens: Set<String> {
        letGoIfEnded()
        return Set(kept.compactMap { $0.model.unansweredToken })
    }

    private func letGoIfEnded() {
        let ended = ledger.ended
        kept.removeAll { $0.session != ended }
    }

    /// Removes the tokens kept in the Keychain item for a relaunch. At once, so a process that
    /// ends straight after the session (an erase, say) leaves none for the next launch: a
    /// session end's notification is delivered before `endSession()` returns, so this write is
    /// done by then (review note R1-2 of F3d-b). And again after any call to the service that
    /// is out, which holds the item as it read it and can write a token back when it ends.
    /// `staying` gives the tokens of models still kept in another window, which stay (F7e). It
    /// is asked again in the gate's turn, so a send kept in another window that was waiting at
    /// the gate, with no token in the item yet, keeps the token it writes (review note R1-4).
    private func forgetKeptTokens(but staying: @escaping @MainActor () -> Set<String> = { [] }) {
        guard let store else { return }
        Self.removePendingSends(from: store, but: staying())
        let gate = gate
        Task { @MainActor in
            await gate.enter()
            defer { gate.leave() }
            Self.removePendingSends(from: store, but: staying())
        }
    }

    private static func removePendingSends(from store: any FeedbackRecordStoring, but staying: Set<String>) {
        guard var record = try? store.load(), record.pendingSends.contains(where: { !staying.contains($0.token) }) else { return }
        record.pendingSends.removeAll { !staying.contains($0.token) }
        try? store.save(record)
    }
}

/// The diagnostic report attached to feedback: the same report as Diagnostics, without the
/// tenant ID, with the last sign-in failure, the configuration clashes and failed sends.
enum FeedbackReport {
    static func build(lastAuthFailure: (() async -> AuthFailureDetail?)?) async -> String {
        var text = await DiagnosticsRecorder.shared.buildReport(environment: DiagnosticsExport.environment(tenantId: nil),
                                                                includeTenantId: false)
        if let detail = await lastAuthFailure?() {
            text += "\n\nLast sign-in or token failure\n  \(detail.reportFragment)"
        }
        let clashes = ManagedConfigStore.read().reportLines
        if !clashes.isEmpty { text += "\n\n" + clashes.joined(separator: "\n") }
        let failures = await FeedbackFailureLog.shared.reportLines()
        if !failures.isEmpty { text += "\n\n" + failures.joined(separator: "\n") }
        return fitted(text)
    }

    /// Within the service's 200 KB: the report trimmed as for email when it is over.
    static func fitted(_ text: String) -> String {
        guard text.utf8.count > FeedbackLimits.reportBytes else { return text }
        let trimmed = DiagnosticsExport.trimmedForEmail(text, limit: 100)
        guard trimmed.utf8.count > FeedbackLimits.reportBytes else { return trimmed }
        return String(decoding: Data(trimmed.utf8).prefix(FeedbackLimits.reportBytes - 4), as: UTF8.self)
    }
}

struct SendFeedbackView: View {
    var lastAuthFailure: (() async -> AuthFailureDetail?)? = nil

    @State private var model: SendFeedbackModel
    @State private var previewing: FeedbackChannel?
    @State private var showingReport = false
    @State private var mailError: String?
    @Environment(\.openURL) private var openURL
    @Environment(\.feedbackWindow) private var feedbackWindow
    /// My Requests: the demo's sample in demo, the kept requests otherwise.
    private let inbox: FeedbackInbox

    init(lastAuthFailure: (() async -> AuthFailureDetail?)? = nil, model: SendFeedbackModel? = nil, isDemo: Bool = false) {
        self.lastAuthFailure = lastAuthFailure
        _model = State(initialValue: model ?? SendFeedbackModel.live())
        inbox = isDemo ? FeedbackInbox.demo : FeedbackInbox.shared
    }

    var body: some View {
        Form {
            if case .sent(let reference, let kept) = model.state {
                sentSection(reference: reference, kept: kept)
            } else {
                requestSection
                messageSection
                reportSection
                if model.showsReplyEmail { emailSection }
                sendSection
                if let other = model.otherUnsent { otherUnsentSection(other) }
            }
            MyRequestsSection(inbox: inbox)
        }
        .navigationTitle("Send Feedback")
        .onAppear {
            // The window this screen is in, which a send from here is kept in, so leaving the
            // demo or a switch of organization in another window does not let go of it (F7e).
            model = model.shown(in: feedbackWindow)
        }
        .task {
            // Opening Send Feedback asks for replies and status (loop F4).
            await inbox.refresh(.opened)
        }
        .task {
            if model.report == nil { model.setReport(await FeedbackReport.build(lastAuthFailure: lastAuthFailure)) }
        }
        .sheet(item: $previewing) { channel in preview(channel) }
        .sheet(isPresented: $showingReport) { reportPreview }
    }

    private var requestSection: some View {
        Section {
            Picker("Kind", selection: $model.kind) {
                ForEach(FeedbackKind.allCases) { kind in
                    Text(kind.label).tag(kind)
                }
            }
            .accessibilityHint("Choose whether this is a bug, a feature request, a question or a security problem.")
        } header: {
            Text("Request")
        }
    }

    private var messageSection: some View {
        Section {
            Text(SendFeedbackModel.doNotInclude)
                .font(.footnote)
                .foregroundStyle(.secondary)
            TextEditor(text: $model.text)
                .frame(minHeight: 160)
                .accessibilityLabel("Message")
                .accessibilityHint(SendFeedbackModel.doNotInclude)
        } header: {
            Text("Message")
        } footer: {
            Text(model.draft.textIsTooLong
                 ? "Over the limit of \(FeedbackLimits.textCharacters.formatted()) characters."
                 : "\(model.text.count.formatted()) of \(FeedbackLimits.textCharacters.formatted()) characters")
        }
    }

    private var reportSection: some View {
        Section {
            Toggle("Attach diagnostic report", isOn: $model.attachReport)
            Button {
                showingReport = true
            } label: {
                Label("Review the report", systemImage: "doc.text.magnifyingglass")
            }
            .disabled(model.report == nil)
            .accessibilityHint("Shows the diagnostic report exactly as it would be attached.")
        } header: {
            Text("Diagnostic Report")
        } footer: {
            Text(SettingsDiagnosticsPage.whatItCollects)
        }
    }

    private var emailSection: some View {
        Section {
            TextField("Email (optional)", text: $model.email)
                .keyboardType(.emailAddress)
                .textInputAutocapitalization(.never)
                .autocorrectionDisabled()
                .accessibilityLabel("Reply email, optional")
        } header: {
            Text("Reply Email")
        } footer: {
            Text(model.draft.emailIsAcceptable
                 ? (model.emailReason == nil
                    ? "Optional. Kainor uses it only to answer this request."
                    : "Optional. Kainor uses it only to answer this request. It goes only with a send from the app: an email is answered at the address it comes from.")
                 : "That isn't an email address.")
        }
    }

    private var sendSection: some View {
        Section {
            Button {
                previewing = model.previewChannel
            } label: {
                Label("Preview", systemImage: "eye")
            }
            .disabled(model.draft.textIsEmpty)
            .accessibilityHint(model.previewChannel == .app ? "Shows exactly what is sent." : "Shows what the email holds.")

            if model.sendOffered {
                Button {
                    Task { await model.send() }
                } label: {
                    if model.state == .sending {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("Sending…")
                        }
                    } else {
                        Label(model.emailReason == nil ? "Send" : "Try again", systemImage: "paperplane")
                    }
                }
                .disabled(!model.canSend)
            }

            if let reason = model.emailReason {
                Text(reason.line)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Button {
                    emailInstead()
                } label: {
                    Label("Email instead", systemImage: "envelope")
                }
                .disabled(model.draft.textIsEmpty)
                if model.previewChannel == .app {
                    Button {
                        previewing = .email
                    } label: {
                        Label("Preview the email", systemImage: "eye")
                    }
                    .disabled(model.draft.textIsEmpty)
                    .accessibilityHint("Shows what the email holds.")
                }
                if let mailError {
                    Text(mailError)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    /// Another window's request kept unanswered beside this one, so it can be reached while
    /// this one stays unanswered (loop F3e). This one stays kept as it is.
    private func otherUnsentSection(_ other: SendFeedbackModel) -> some View {
        Section {
            Text(SendFeedbackModel.otherUnsentLine)
                .font(.footnote)
                .foregroundStyle(.secondary)
            Button {
                model = other
            } label: {
                Label("Open the other request", systemImage: "tray.full")
            }
            .accessibilityHint("Shows the other request. This one stays kept, with its own reply token.")
        } header: {
            Text("Another Request Waiting")
        }
    }

    private func sentSection(reference: String, kept: Bool) -> some View {
        Section {
            LabeledContent("Reference", value: reference)
                .textSelection(.enabled)
                .accessibilityLabel("Reference, \(reference)")
            if !kept {
                Text("This phone couldn't keep the reference, so note it down.")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("Sent")
        } footer: {
            Text("Kainor has your request. Quote the reference if you write about it.")
        }
    }

    private func preview(_ channel: FeedbackChannel) -> some View {
        NavigationStack {
            List {
                ForEach(model.previewFields(channel, appVersion: SettingsView.versionString), id: \.title) { field in
                    Section {
                        Text(field.value)
                            .font(field.title == "Diagnostic Report" ? .system(.caption, design: .monospaced) : .body)
                            .textSelection(.enabled)
                    } header: {
                        Text(field.title)
                    }
                }
                Section {
                    Text(SendFeedbackModel.alsoSent(channel))
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
            .navigationTitle(SendFeedbackModel.previewTitle(channel))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { previewing = nil }
                }
            }
        }
    }

    private var reportPreview: some View {
        NavigationStack {
            ScrollView {
                Text(model.report ?? "")
                    .font(.system(.caption, design: .monospaced))
                    .textSelection(.enabled)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(16)
            }
            .navigationTitle("Diagnostic Report")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .confirmationAction) {
                    Button("Done") { showingReport = false }
                }
            }
        }
    }

    /// The support email path Diagnostics uses, with the person's text and, when attached,
    /// the report trimmed for a mailto link.
    private func emailInstead() {
        mailError = nil
        guard let url = DiagnosticsExport.mailtoURL(
            subject: FeedbackEmail.subject(kind: model.kind, appVersion: SettingsView.versionString),
            body: FeedbackEmail.body(model.draft)
        ) else {
            mailError = "Couldn't build the email. Send it to \(DiagnosticsExport.supportAddress) instead."
            return
        }
        openURL(url) { accepted in
            if !accepted {
                mailError = "No mail app is set up on this device. Send it to \(DiagnosticsExport.supportAddress) instead."
            }
        }
    }
}

extension EnvironmentValues {
    /// The window a Send Feedback screen is in, by its root model (`AppRootModel.feedbackWindow`),
    /// so the shelf lets go of one window's kept screens without another's (loop F7e, W2b R1-4).
    /// Nil outside a window's root, as in previews.
    @Entry var feedbackWindow: ObjectIdentifier? = nil
}
