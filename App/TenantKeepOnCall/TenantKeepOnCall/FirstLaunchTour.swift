import SwiftUI
import AuthKit

// The first-launch tour (Q25): four short pages the first time the app opens, before the
// sign-in screen, and again from Settings, Help. Asked for and scoped by Connor on
// 2026-11-28: "Short: 3-4 pages", and shown whether or not the app is managed, so no
// managed configuration key turns it off.
//
// Seen once per install, recorded in plain UserDefaults: whether somebody has read the
// tour is not sensitive and is not a seventh Keychain item. Skip, Sign in and Try the demo
// all record it (Sign in then starts the sign-in, as the sign-in screen's button does), and
// so does a session beginning, restored or signed in, because somebody who has signed in has
// opened the app before. An Intune selective wipe erases the app's settings
// (`AppProtection.eraseFilesAndSettings`), this one with them, so a wiped app shows the tour
// again, at once in a window already on the sign-in screen, and after a replay from Settings
// that the wipe found open; `docs/APP-PROTECTION.md` says so. Never over a reason,
// though: when the sign-in screen has something to say (`signInError`, as after Microsoft
// ended the session or an erase for a disabled account), it shows with it, and the tour waits
// for a later signed-out moment with nothing to say, or the next launch (the main session's
// call on the first review's R1-2 and R1-3).
//
// The record is the install's, not a window's, so on iPad the tour shows in one window at a
// time (`TourWindows`): a window opened while another shows it goes to the sign-in screen,
// and finishing or skipping in the one window records it for all of them (L4). Recorded in
// any window, by a sign-in there too, it closes in the window showing it; given up without
// being recorded, because that window closed or has a reason to give, it moves to another
// window on the sign-in screen with nothing to say (M3).
//
// Every sentence on the pages is true of this build and matches docs/how-it-works. Change
// one there and here together.

/// One page of the tour.
struct TourPage: Identifiable, Equatable {
    struct Point: Equatable {
        let symbol: String
        let text: String
    }

    let id: Int
    let symbol: String
    let title: String
    let points: [Point]
    var note: String? = nil

    static let all: [TourPage] = [
        TourPage(
            id: 0, symbol: "iphone.gen3",
            // A non-breaking hyphen in the name, so it wraps as one word.
            title: "What TenantKeep On\u{2011}Call Does",
            points: [
                Point(symbol: "key.horizontal",
                      text: "LAPSlock finds a device and reveals its Windows LAPS password or BitLocker recovery key, from Microsoft Entra ID and Intune."),
                Point(symbol: "person.2",
                      text: "People shows a person's sign-ins and account state, so you can see why they cannot sign in. Part of Pro."),
                Point(symbol: "person.badge.key",
                      text: "Privileged Access activates a role or group you are eligible for in PIM, once you turn it on in Settings."),
                Point(symbol: "waveform.path.ecg",
                      text: "Tenant Pulse shows service health, expiring secrets and certificates, Message Center, and Secure Score."),
            ]),
        TourPage(
            id: 1, symbol: "arrow.left.arrow.right",
            title: "How It Works",
            points: [
                Point(symbol: "person.crop.circle",
                      text: "You sign in as yourself, with your organization's normal Microsoft sign-in. TenantKeep has no account or password of its own."),
                Point(symbol: "arrow.left.arrow.right",
                      text: "Requests to your tenant go from this phone straight to Microsoft Graph. Passwords, keys and device data never pass through a Kainor server."),
                Point(symbol: "checkmark.shield",
                      text: "The app acts as you, so your Conditional Access policies, your PIM roles and your audit log apply to every request."),
            ]),
        TourPage(
            id: 2, symbol: "lock.shield",
            title: "Permissions Only When Needed",
            points: [
                Point(symbol: "eye",
                      text: "The first sign-in is read-only. It asks to read your devices, through an app that cannot change anything."),
                Point(symbol: "key",
                      text: "Reading a password or a recovery key is asked for the first time you reveal one."),
                Point(symbol: "hand.raised",
                      text: "Anything that changes your tenant is off until you turn it on in Settings, and goes through a separate app your organization approves."),
            ],
            note: "An administrator may need to approve TenantKeep once for your organization."),
        TourPage(
            id: 3, symbol: "person.crop.circle.badge.checkmark",
            title: "Sign In or Try the Demo",
            points: [
                Point(symbol: "building.2",
                      text: "Sign in with your Microsoft work account to use TenantKeep in your organization."),
                Point(symbol: "theatermasks",
                      text: "Or try the demo first. It shows sample data and signs in to nothing."),
            ]),
    ]
}

/// Whether the tour is shown, and the record that it was seen.
@MainActor
@Observable
final class FirstLaunchTour {
    /// The one setting. Erased with the rest by a selective wipe.
    nonisolated static let seenKey = "tour.firstLaunchSeen"

    /// What the signed-out root shows.
    enum SignedOutScreen: Equatable {
        case restoring
        case tour
        case signIn
    }

    /// The signed-out root's choice. The restore comes first, so a signed-in admin's launch
    /// is never covered by the tour; then the sign-in screen when it has a reason to give;
    /// then the tour until it is seen; then the sign-in screen.
    nonisolated static func signedOutScreen(restoring: Bool, tourShowing: Bool, hasReason: Bool) -> SignedOutScreen {
        if restoring { return .restoring }
        if hasReason { return .signIn }
        return tourShowing ? .tour : .signIn
    }

    @ObservationIgnored private let defaults: UserDefaults
    @ObservationIgnored private let windows: TourWindows
    /// The window this tour is for, once its view is in place.
    @ObservationIgnored private weak var root: AppRootModel?

    /// Shown before the sign-in screen. False until `attach(to:)`.
    private(set) var isShowing = false

    /// How many times a wipe has erased the settings since this window opened, so a replay
    /// from Settings can tell that one happened while it was open.
    @ObservationIgnored private(set) var erasures = 0

    /// `windows` nil is the app's one `TourWindows`; a test gives its own.
    init(defaults: UserDefaults = .standard, windows: TourWindows? = nil) {
        self.defaults = defaults
        self.windows = windows ?? .shared
    }

    /// The window closed. If its tour was showing and not recorded, another window may show
    /// it (M3). On the main actor once this is gone, when `TourWindows` no longer sees it.
    deinit {
        let windows = self.windows
        Task { @MainActor in windows.holderMayHaveClosed() }
    }

    /// The window's root, from its view's first task. The tour shows from here when it has
    /// not been seen and no other window is showing it. Not at init: SwiftUI builds a copy of
    /// this at every init of the root view and keeps only the first, and a copy it threw away
    /// must never be the window the tour is held for.
    func attach(to root: AppRootModel) {
        guard self.root !== root else { return }
        self.root = root
        windows.add(self)
        if !hasBeenSeen { show() }
    }

    var hasBeenSeen: Bool { defaults.bool(forKey: Self.seenKey) }

    /// Skip, on any page.
    func skip() { recordSeen() }

    /// Sign in, on the last page: recorded seen, then the same sign-in the sign-in screen's
    /// button starts (`AppRootModel.signIn()`), so Microsoft's page opens at once rather than
    /// after a second Sign in button. The tour closes first, so the sign-in screen is under
    /// Microsoft's page, says Signing in while it is open, and shows what a cancel or an
    /// error leaves, as it would for a sign-in started there. Seen on a phone, 2026-12-01:
    /// two sign-in buttons in a row read as a mistake. The task is handed back so a test can
    /// wait for it; the tour's button does not.
    @discardableResult
    func signIn(_ root: AppRootModel) -> Task<Void, Never> {
        recordSeen()
        return Task { await root.signIn() }
    }

    /// Try the demo, on the last page: the same demo mode as the sign-in screen's button.
    func tryDemo(_ root: AppRootModel) {
        recordSeen()
        root.enterDemoMode()
    }

    /// The last page's ending before the sign-in screen: Sign in, Try the demo, and the
    /// organization approval for administrators. The approval is the sign-in screen's link,
    /// `AppRootModel.readApprovalURL`, so the tour and the sign-in screen open the same URL,
    /// built in one place: the read-only app with every permission On-Call asks it for, and
    /// none under the organization's own app registrations (A5b R1-2). Opening it records
    /// nothing, so the tour is still there when the person comes back from Safari.
    func ending(for root: AppRootModel) -> TourView.Ending {
        .firstLaunch(signIn: { self.signIn(root) }, tryDemo: { self.tryDemo(root) }, approvalURL: root.readApprovalURL)
    }

    /// Skip or Done on the tour shown again from Settings (`TourReplay`), begun when
    /// `erasures` was `erasuresAtBegin`. After a wipe since then the record is gone and
    /// nothing records it again, so the tour shows on the signed-out screen afterwards.
    func replayEnded(erasuresAtBegin: Int) {
        guard erasures == erasuresAtBegin else { return }
        recordSeen()
    }

    /// A session began, restored or signed in: this install has been opened before.
    func sessionBegan() { recordSeen() }

    /// Back on the signed-out screen. After a selective wipe the setting is gone, and the
    /// tour shows again, unless the sign-in screen has a reason to give, which shows
    /// instead.
    func signedOut(withReason: Bool = false) {
        if withReason {
            hide()
        } else if !hasBeenSeen {
            show()
        }
    }

    /// The sign-in screen has a reason to give, heard while already signed out, as at the
    /// launch restore: the tour gives way to it, not recorded seen, so it shows at a later
    /// signed-out moment with nothing to say, or the next launch.
    func reasonShown() { hide() }

    /// A wipe erased the settings (`TourWindows.settingsErased`). A window already signed
    /// out is back on the signed-out screen with no change of mode to say so, so it shows
    /// the tour at once unless the sign-in screen has a reason to give. A window with a
    /// session shows it when that session ends, as the wipe ends every one.
    func settingsErased() {
        erasures += 1
        guard let root, case .signedOut = root.mode else { return }
        signedOut(withReason: root.signInError != nil)
    }

    /// Shown here only while no other window shows it.
    private func show() { isShowing = windows.claim(self) }

    /// Given way, not recorded: another window may show it.
    private func hide() {
        isShowing = false
        windows.release(self)
    }

    /// Recorded for the install: the window showing it, this one or another, closes it.
    private func recordSeen() {
        defaults.set(true, forKey: Self.seenKey)
        isShowing = false
        windows.recordedSeen()
    }

    /// Another window gave the tour up without recording it (`TourWindows`). Shown here if
    /// this window is on the sign-in screen with nothing to say. True when it shows.
    fileprivate func offered() -> Bool {
        guard !hasBeenSeen, let root, case .signedOut = root.mode, root.signInError == nil else { return false }
        show()
        return isShowing
    }

    /// Recorded in another window while this one showed it.
    fileprivate func closedByRecord() { isShowing = false }

    #if DEBUG
    /// `-TenantKeepTourPage N`: opens the tour on page N, for screenshots, which cannot swipe.
    static var requestedPage: Int {
        let args = CommandLine.arguments
        guard let i = args.firstIndex(of: "-TenantKeepTourPage"), i + 1 < args.count,
              let page = Int(args[i + 1]), TourPage.all.indices.contains(page) else { return 0 }
        return page
    }
    #endif
}

/// The tour shown again from Settings, Help, over Settings. Held as view state by the
/// Settings that presents it, not by the root's `FirstLaunchTour`, so a replay ends with that
/// Settings however it goes away (the session ending, a new one beginning, a tapped alert
/// that switches organization or sample customer and rebuilds the shell): a new Settings
/// starts with none (the second review's R2-1).
struct TourReplay: Equatable {
    private(set) var isShowing = false
    /// The tour's `erasures` when this replay began.
    private var erasuresAtBegin = 0

    /// Settings, Help, Show the tour (`SettingsHelpSection`).
    @MainActor
    mutating func begin(over tour: FirstLaunchTour?) {
        isShowing = true
        erasuresAtBegin = tour?.erasures ?? 0
    }

    /// Skip, Done, or the cover dismissed: the replay is over and the tour is recorded seen,
    /// unless a wipe erased the record while it was open.
    @MainActor
    mutating func end(recordingIn tour: FirstLaunchTour?) {
        isShowing = false
        tour?.replayEnded(erasuresAtBegin: erasuresAtBegin)
    }
}

/// Every window's tour, so the tour shows in one window at a time: whether it was seen is
/// recorded once for the install. Held weakly. When the window showing it records it, the
/// others have nothing to show; when it gives it up unrecorded, by closing or with a reason
/// to give, the first other window on the sign-in screen with nothing to say shows it (M3).
@MainActor
final class TourWindows {
    nonisolated deinit {} // DeinitPathTests
    static let shared = TourWindows()

    private struct Window { weak var tour: FirstLaunchTour? }
    private var windows: [Window] = []
    private weak var showing: FirstLaunchTour?
    /// Whether a claim is held, so a holder gone without releasing it can be told from no
    /// holder at all: `showing` is nil either way.
    private var held = false

    init() {}

    func add(_ tour: FirstLaunchTour) {
        windows.removeAll { $0.tour == nil || $0.tour === tour }
        windows.append(Window(tour: tour))
    }

    /// Whether `tour` may show: true unless another window's tour is showing.
    func claim(_ tour: FirstLaunchTour) -> Bool {
        if let showing, showing !== tour { return false }
        showing = tour
        held = true
        return true
    }

    /// `tour` gave it up without recording it: another window may show it.
    func release(_ tour: FirstLaunchTour) {
        guard showing === tour else { return }
        showing = nil
        held = false
        offer(except: tour)
    }

    /// Recorded seen, in any window: the one showing it closes it.
    func recordedSeen() {
        let holder = showing
        showing = nil
        held = false
        holder?.closedByRecord()
    }

    /// A window's tour went away. If it held the claim, the claim is gone with it, unrecorded.
    func holderMayHaveClosed() {
        guard held, showing == nil else { return }
        held = false
        offer(except: nil)
    }

    private func offer(except giver: FirstLaunchTour?) {
        windows.removeAll { $0.tour == nil }
        for tour in windows.compactMap(\.tour) where tour !== giver {
            if tour.offered() { return }
        }
    }

    /// A wipe erased the settings, and with them the record that the tour was seen. Told
    /// by the erase (`OrganizationErase.over`), with a window or without one.
    func settingsErased() {
        windows.removeAll { $0.tour == nil }
        for tour in windows.compactMap(\.tour) { tour.settingsErased() }
    }
}

/// The pages, swipeable, with page dots and Skip on every page.
struct TourView: View {
    enum Ending {
        /// Before the sign-in screen: Sign in, which starts the sign-in, or Try the demo, and
        /// on the last page the organization approval for administrators, when there is a link.
        case firstLaunch(signIn: () -> Void, tryDemo: () -> Void, approvalURL: URL?)
        /// From Settings: Done.
        case replay(done: () -> Void)
    }

    let ending: Ending
    let onSkip: () -> Void

    @State private var page: Int
    @State private var hinge: HingePosture = .unknown
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @Environment(\.horizontalSizeClass) private var sizeClass

    private let pages = TourPage.all

    init(ending: Ending, onSkip: @escaping () -> Void, startingPage: Int = 0) {
        self.ending = ending
        self.onSkip = onSkip
        _page = State(initialValue: startingPage)
    }

    /// On a device open across its fold, in a regular width: the tour keeps to the right
    /// half, so no sentence or button straddles the hinge (`HingeMonitor`).
    private var hingeOpen: Bool {
        (hinge.isOpen || HingeMonitor.forcedOpen) && sizeClass == .regular
    }

    private var isLastPage: Bool { page == pages.count - 1 }

    /// The organization approval shown on the last page: before the sign-in screen only.
    private var approvalURL: URL? {
        if case .firstLaunch(_, _, let url) = ending { return url }
        return nil
    }

    var body: some View {
        Group {
            if hingeOpen {
                HStack(spacing: 0) {
                    brandPanel
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                    column
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                }
            } else {
                // A readable measure on iPad and in a wide window, not stretched edge to edge.
                column
                    .frame(maxWidth: 600)
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
            }
        }
        .background(Color(.systemBackground).ignoresSafeArea())
        .background { HingeMonitor(posture: $hinge) }
    }

    /// The left half in the open posture: the name, nothing to read across the fold.
    private var brandPanel: some View {
        VStack(spacing: 16) {
            Image(systemName: "key.horizontal")
                .font(.system(size: 64, weight: .regular))
                .foregroundStyle(Brand.accent)
                .accessibilityHidden(true)
            Text("TenantKeep On\u{2011}Call")
                .font(.title.bold())
        }
        .padding(32)
    }

    private var column: some View {
        VStack(spacing: 0) {
            HStack {
                Spacer()
                Button("Skip", action: onSkip)
                    .font(.body.weight(.medium))
                    .accessibilityLabel("Skip the tour")
                    .accessibilityHint("Goes past the remaining pages.")
            }
            .padding(.horizontal, 24)
            .padding(.top, 12)

            TabView(selection: $page) {
                ForEach(pages) { item in
                    TourPageView(page: item, number: item.id + 1, of: pages.count,
                                 approvalURL: item.id == pages.count - 1 ? approvalURL : nil)
                        .tag(item.id)
                }
            }
            .tabViewStyle(.page(indexDisplayMode: .never))

            TourPageIndicator(page: $page, count: pages.count)
                .padding(.top, 8)

            buttons
                .padding(.horizontal, 24)
                .padding(.top, 12)
                .padding(.bottom, 24)
        }
    }

    @ViewBuilder
    private var buttons: some View {
        if isLastPage {
            switch ending {
            case .firstLaunch(let signIn, let tryDemo, _):
                VStack(spacing: 12) {
                    Button(action: signIn) {
                        Label("Sign in", systemImage: "person.crop.circle.badge.checkmark")
                            .fontWeight(.semibold)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                    }
                    .buttonStyle(.borderedProminent)
                    .accessibilityHint("Opens the Microsoft sign-in.")
                    Button(action: tryDemo) {
                        Text("Try the demo")
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 6)
                    }
                    .accessibilityHint("Opens the app with sample data.")
                }
            case .replay(let done):
                Button(action: done) {
                    Text("Done")
                        .fontWeight(.semibold)
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 10)
                }
                .buttonStyle(.borderedProminent)
                .accessibilityHint("Closes the tour.")
            }
        } else {
            Button(action: next) {
                Text("Next")
                    .fontWeight(.semibold)
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 10)
            }
            .buttonStyle(.borderedProminent)
            .accessibilityLabel("Next page")
        }
    }

    private func next() {
        let target = min(page + 1, pages.count - 1)
        if reduceMotion {
            page = target
        } else {
            withAnimation(.easeInOut(duration: 0.3)) { page = target }
        }
    }
}

/// Which page of the tour this is. The system's dots were white on light in light appearance,
/// so the current page is told by shape as well: a bar among dots.
struct TourPageIndicator: View {
    @Binding var page: Int
    let count: Int

    var body: some View {
        HStack(spacing: 8) {
            ForEach(0..<count, id: \.self) { index in
                Capsule()
                    .fill(index == page ? Brand.accent : Color.secondary)
                    .frame(width: index == page ? 24 : 8, height: 8)
            }
        }
        .accessibilityElement()
        .accessibilityLabel("Page")
        .accessibilityValue("\(page + 1) of \(count)")
        .accessibilityAdjustableAction { direction in
            switch direction {
            case .increment: page = min(page + 1, count - 1)
            case .decrement: page = max(page - 1, 0)
            @unknown default: break
            }
        }
    }
}

/// One page: its symbol, title and points. Scrolls, so the largest text sizes fit. The last
/// page before the sign-in screen also has the organization approval, in the page rather than
/// under the buttons, so at the largest text sizes it scrolls with the page instead of
/// squeezing it; at the default size it fits without scrolling on an iPhone.
private struct TourPageView: View {
    let page: TourPage
    let number: Int
    let of: Int
    var approvalURL: URL? = nil

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 24) {
                Image(systemName: page.symbol)
                    .font(.system(size: 44, weight: .regular))
                    .foregroundStyle(Brand.accent)
                    .accessibilityHidden(true)
                    .padding(.top, 16)

                Text(page.title)
                    .font(.largeTitle.bold())
                    .accessibilityAddTraits(.isHeader)
                    .accessibilityLabel("\(page.title). Page \(number) of \(of)")

                VStack(alignment: .leading, spacing: 18) {
                    ForEach(page.points, id: \.text) { point in
                        HStack(alignment: .top, spacing: 14) {
                            Image(systemName: point.symbol)
                                .font(.title3)
                                .frame(width: 28)
                                .foregroundStyle(Brand.accent)
                                .accessibilityHidden(true)
                            Text(point.text)
                                .font(.body)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .accessibilityElement(children: .combine)
                    }
                }

                if let note = page.note {
                    Text(note)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .padding(16)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
                }

                if let approvalURL {
                    VStack(alignment: .leading, spacing: 8) {
                        Text(OrganizationApprovalButton.explanation)
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .fixedSize(horizontal: false, vertical: true)
                        OrganizationApprovalButton(url: approvalURL)
                            .font(.subheadline.weight(.semibold))
                    }
                    .padding(16)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.secondary.opacity(0.08), in: RoundedRectangle(cornerRadius: 12))
                }
            }
            .padding(.horizontal, 24)
            .padding(.bottom, 24)
        }
    }
}

#Preview("Tour") {
    TourView(ending: .firstLaunch(signIn: {}, tryDemo: {}, approvalURL: AdminConsentLink.url(registration: .read, source: .kainor)),
             onSkip: {}, startingPage: TourPage.all.count - 1)
}

#Preview("Tour from Settings") {
    TourView(ending: .replay(done: {}), onSkip: {})
}
