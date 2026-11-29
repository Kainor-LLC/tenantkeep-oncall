import SwiftUI

// The first-launch tour (Q25): four short pages the first time the app opens, before the
// sign-in screen, and again from Settings, About. Asked for and scoped by Connor on
// 2026-11-28: "Short: 3-4 pages", and shown whether or not the app is managed, so no
// managed configuration key turns it off.
//
// Seen once per install, recorded in plain UserDefaults: whether somebody has read the
// tour is not sensitive and is not a seventh Keychain item. Skip, Sign in and Try the demo
// all record it, and so does a session beginning, restored or signed in, because somebody
// who has signed in has opened the app before. An Intune selective wipe erases the app's
// settings (`AppProtection.eraseFilesAndSettings`), this one with them, so a wiped app shows
// the tour again; `docs/APP-PROTECTION.md` says so. Never over a reason, though: when the
// sign-in screen has something to say (`signInError`, as after Microsoft ended the session or
// an erase for a disabled account), it shows with it, and the tour waits for a later
// signed-out moment with nothing to say, or the next launch (the main session's call on the
// first review's R1-2 and R1-3).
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
                      text: "Tenant Pulse shows service health, Message Center, expiring secrets and certificates, and Secure Score."),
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

    /// Shown before the sign-in screen.
    private(set) var isShowing: Bool

    init(defaults: UserDefaults = .standard) {
        self.defaults = defaults
        self.isShowing = !defaults.bool(forKey: Self.seenKey)
    }

    var hasBeenSeen: Bool { defaults.bool(forKey: Self.seenKey) }

    /// Skip, on any page.
    func skip() { recordSeen() }

    /// Sign in, on the last page: to the sign-in screen, which says what is asked for and
    /// offers the approval link, rather than straight into Microsoft's prompt.
    func signIn() { recordSeen() }

    /// Try the demo, on the last page: the same demo mode as the sign-in screen's button.
    func tryDemo(_ root: AppRootModel) {
        recordSeen()
        root.enterDemoMode()
    }

    /// Skip or Done on the tour shown again from Settings (`TourReplay`).
    func replayEnded() { recordSeen() }

    /// A session began, restored or signed in: this install has been opened before.
    func sessionBegan() { recordSeen() }

    /// Back on the signed-out screen. After a selective wipe the setting is gone, and the
    /// tour shows again, unless the sign-in screen has a reason to give, which shows
    /// instead.
    func signedOut(withReason: Bool = false) {
        if withReason {
            isShowing = false
        } else if !hasBeenSeen {
            isShowing = true
        }
    }

    /// The sign-in screen has a reason to give, heard while already signed out, as at the
    /// launch restore: the tour gives way to it, not recorded seen, so it shows at a later
    /// signed-out moment with nothing to say, or the next launch.
    func reasonShown() { isShowing = false }

    private func recordSeen() {
        defaults.set(true, forKey: Self.seenKey)
        isShowing = false
    }

    #if DEBUG
    /// `-LAPSlockTourPage N`: opens the tour on page N, for screenshots, which cannot swipe.
    static var requestedPage: Int {
        let args = CommandLine.arguments
        guard let i = args.firstIndex(of: "-LAPSlockTourPage"), i + 1 < args.count,
              let page = Int(args[i + 1]), TourPage.all.indices.contains(page) else { return 0 }
        return page
    }
    #endif
}

/// The tour shown again from Settings, About, over Settings. Held as view state by the
/// Settings that presents it, not by the root's `FirstLaunchTour`, so a replay ends with that
/// Settings however it goes away (the session ending, a new one beginning, a tapped alert
/// that switches organization or sample customer and rebuilds the shell): a new Settings
/// starts with none (the second review's R2-1).
struct TourReplay: Equatable {
    private(set) var isShowing = false

    /// Settings, About, Show the tour again.
    mutating func begin() { isShowing = true }

    /// Skip, Done, or the cover dismissed: the replay is over and the tour stays seen.
    @MainActor
    mutating func end(recordingIn tour: FirstLaunchTour?) {
        isShowing = false
        tour?.replayEnded()
    }
}

/// The pages, swipeable, with page dots and Skip on every page.
struct TourView: View {
    enum Ending {
        /// Before the sign-in screen: Sign in, or Try the demo.
        case firstLaunch(signIn: () -> Void, tryDemo: () -> Void)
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
                    TourPageView(page: item, number: item.id + 1, of: pages.count)
                        .tag(item.id)
                }
            }
            .tabViewStyle(.page(indexDisplayMode: .always))
            // The dots on a plain background, so they can be seen in light appearance.
            .indexViewStyle(.page(backgroundDisplayMode: .always))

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
            case .firstLaunch(let signIn, let tryDemo):
                VStack(spacing: 12) {
                    Button(action: signIn) {
                        Label("Sign in", systemImage: "person.crop.circle.badge.checkmark")
                            .fontWeight(.semibold)
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 10)
                    }
                    .buttonStyle(.borderedProminent)
                    .accessibilityHint("Goes to the sign-in screen.")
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

/// One page: its symbol, title and points. Scrolls, so the largest text sizes fit.
private struct TourPageView: View {
    let page: TourPage
    let number: Int
    let of: Int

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
            }
            .padding(.horizontal, 24)
            // Room above the page dots.
            .padding(.bottom, 56)
        }
    }
}

#Preview("Tour") {
    TourView(ending: .firstLaunch(signIn: {}, tryDemo: {}), onSkip: {})
}

#Preview("Tour from Settings") {
    TourView(ending: .replay(done: {}), onSkip: {})
}
