import SwiftUI
import UIKit
import Security
import AuthKit
import AuthKitMSAL
import CredentialKit
import DiagnosticsKit
import InventoryKit
import LicensingKit
import PrivilegedAccessKit
import SubscriptionKit
import ConditionalAccessKit
import SecurityKit
import ThreatDigestKit
import ActionGateKit
import DeviceActionsKit
import NotificationsKit
import ManagedConfigKit
import UserActionsKit
import GroupWritesKit
import ApprovalsKit
import PlatformSecurity
import UserNotifications
import TenantPulseKit
import SignInTriageKit
import SavedSearchKit
import WatchBridgeKit
import OSLog

// App root. Owns the one decision the rest of the app depends on: which data source
// is in play, a live tenant, or demo mode.
//
// Demo mode exists for three reasons (§ App Store Review Guideline 2.1):
//   1. App Store reviewers cannot sign into a customer's Entra tenant.
//   2. UI can be developed and demonstrated without touching a real tenant.
//   3. Sales conversations can show the product without borrowing someone's devices.
// It is never silent: DemoBanner is pinned to every screen while it's on.
//
// The demo types are reachable from exactly one place: the `.demo` branch of
// AppRootView.content. The `.live` branch cannot construct one, because every service
// it needs comes off a LiveSession and none of those accessors is optional. There is
// no optional left to coalesce a demo double into, which is the point.

@main
struct TenantKeepOnCallApp: App {
    // Present only to receive broker redirects. See AppDelegate below.
    @UIApplicationDelegateAdaptor(AppDelegate.self) private var appDelegate

    var body: some Scene {
        WindowGroup {
            // `AppRootView` holds the handler that actually runs for an opened URL, so a
            // registration link reaches the window it was opened in. See the note on
            // AppDelegate.
            AppRootView()
                .tint(Brand.accent)
        }
        // The notification check. iOS decides when; see AlertsRunner.
        .backgroundTask(.appRefresh(AlertsRunner.taskIdentifier)) {
            await AlertsRunner.run()
        }
    }
}

/// Catches the redirect Microsoft Authenticator sends back after a broker sign-in.
///
/// Read this before deleting either handler.
///
/// This app is scene-based (UIApplicationSceneManifest is in the Info.plist), and SwiftUI
/// installs its own scene delegate. When a scene delegate exists, iOS routes incoming URLs
/// to `scene(_:openURLContexts:)` and never calls `application(_:open:options:)`. So on
/// this app as currently configured, the delegate method below does not fire, and the
/// `.onOpenURL` in `AppRootView` is what handles the redirect. Both go through
/// `RegistrationLinkRouter`, which hands MSAL every URL that is not the app's own
/// registration link scheme, exactly as before that scheme existed (A4).
///
/// The symptom when nothing handles it: MSAL invokes the broker, the user authenticates in
/// Authenticator, control returns, and MSAL reports
/// "application did not receive response from broker" (MSALErrorDomain -50000), which the
/// app surfaces as a generic sign-in failure. Invisible in the simulator, which has no
/// broker installed and keeps the whole flow in-process.
///
/// The delegate is kept because it is the correct path if this app ever stops being
/// scene-based or gains a custom scene delegate, and because a duplicate delivery is
/// harmless: MSAL returns false for a URL it has already consumed.
///
/// On `sourceApplication: nil` in the `.onOpenURL` path: SwiftUI does not expose it. MSAL
/// validates broker responses with a nonce instead (the logs show V2-broker-nonce), which
/// is what makes nil acceptable here rather than merely tolerated.
final class AppDelegate: NSObject, UIApplicationDelegate {
    nonisolated deinit {} // DeinitPathTests
    func application(
        _ application: UIApplication,
        willFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        // Intune app protection. Microsoft's SDK reads its policy delegate before this returns.
        // The wipe first, so one in a launch with no window is answered too: through a window
        // that still exists, the one signed in as the person Intune names first, and with
        // none, without one (third review, S4). Until then it was set only when a window
        // built its sign-in manager, and a wipe with no window erased nothing.
        AppProtection.shared.wipe = { objectId in await OrganizationWipe.handle(objectId) }
        AppProtection.shared.start()
        return true
    }

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]? = nil
    ) -> Bool {
        // Alerts while the app is open, and a tap routed to its module; a notification of
        // Kainor's reply to a request opens its thread (loop F7b) and goes no further.
        UNUserNotificationCenter.current().delegate = AppNotificationDelegate.shared
        // Send Feedback's shelf, made at every launch, a background one included, before any
        // session can end in it, so it hears every session end and removes a failed send's
        // token kept for a relaunch (loop F3d), even in a launch where Send Feedback is never
        // opened (W2 item 5: here, where the app's launch is, rather than in FeedbackPush).
        UnansweredFeedback.startListening()
        // Here rather than from a screen: a request from the watch can launch the app in the
        // background, and no screen is built then.
        WatchConnector.shared.start()
        // Apple asks for push registration at every launch; a token can change.
        RelayCoordinator.shared.registerIfOn()
        // An organization that turned feedback off: each switch on is sent one off, and any
        // owed from an earlier launch tried again, now and at each new policy (loop F7d).
        FeedbackPush.shared.watchOrganization()
        // And for Notify me of replies, while any request has it on (loop F7b).
        FeedbackPush.shared.registerIfOn()
        // And the organization's switch for them, whenever a new policy arrives (Q10).
        RelayCoordinator.shared.watchOrganizationSettings()
        return true
    }

    /// Relayed alerts: APNs answered with this phone's token, which pairing needs. Notify me
    /// of replies sends the same address for each request that has it on (loop F7b).
    func application(_ application: UIApplication, didRegisterForRemoteNotificationsWithDeviceToken deviceToken: Data) {
        Task { @MainActor in
            RelayCoordinator.shared.registered(token: deviceToken)
            FeedbackPush.shared.registered(token: deviceToken)
        }
    }

    func application(_ application: UIApplication, didFailToRegisterForRemoteNotificationsWithError error: Error) {
        let reason = error.localizedDescription
        Task { @MainActor in
            RelayCoordinator.shared.registrationFailed(reason)
            FeedbackPush.shared.registrationFailed(reason)
        }
    }

    /// iOS discarded scenes: an iPad window closed for good, now or while the app was not
    /// running. A Send Feedback draft kept in one of those windows is let go, with its token
    /// (Z1, from F7e's review, R2-3), on each window's own shelf, the one its view records its
    /// scene into (`AppRootModel.scenesDiscarded`, Z3). Whether SwiftUI's own delegate passes
    /// this on to this one is not seen on a device (verify).
    func application(_ application: UIApplication, didDiscardSceneSessions sceneSessions: Set<UISceneSession>) {
        let sessions = sceneSessions.map(\.persistentIdentifier)
        Task { @MainActor in AppRootModel.scenesDiscarded(sessions) }
    }

    func application(
        _ app: UIApplication,
        open url: URL,
        options: [UIApplication.OpenURLOptionsKey: Any] = [:]
    ) -> Bool {
        RegistrationLinkRouter.open(
            url,
            signInLibrary: { MSALRedirect.handle($0, sourceApplication: options[.sourceApplication] as? String) },
            // Not reached while the app is scene-based: a link, at a cold launch or later,
            // arrives at the window's `.onOpenURL`, which shows it. Here no window is known,
            // so a link is answered by doing nothing, and never handed to MSAL.
            registrationLink: { _ in }
        )
    }
}

/// One meter for the whole app, per mode.
///
/// LIVE uses the Keychain store, so the count survives a delete-and-reinstall. That is
/// the entire reason for choosing the Keychain over UserDefaults, and it is the one
/// assumption in the design that has to be verified on real hardware rather than trusted.
///
/// DEMO uses an in-memory store. A reviewer or a prospect exploring fake data must not
/// burn the five reveals they will want for evaluating against their own tenant. It is
/// still metered rather than unlimited, deliberately: App Store review then exercises the
/// countdown and the blocked state, so a reviewer meeting the wall has already seen the
/// count going down and understands what happened. A reviewer surprised by a block they
/// were never warned about is a rejection risk.
@MainActor
enum RevealMeters {
    static let live = RevealMeter(store: KeychainRevealLedgerStore())
    static let demo = RevealMeter(store: InMemoryRevealLedgerStore())
}

/// One entitlement manager for the live path, mirroring `RevealMeters`.
///
/// There is deliberately no `demo` counterpart. Demo mode is for evaluating the app without
/// signing in, and an install in that state must have no code path that can contact Kainor
/// (entitlement contract section 7.1). Passing nil to Settings in demo is what enforces it.
/// The MSP customer list. Live path only, demo mode has no tenants to switch between, and
/// giving it a store would create a code path where an unsigned-in install holds a list of
/// organizations.
enum TenantStores {
    nonisolated static let live = KeychainTenantStore()

    /// The label the person gave a customer on this device, by tenant ID: what a screen
    /// names when Microsoft ended the session while working there (`SessionEndHeard`, L5).
    /// Read from the list, never sent anywhere. Nil when the list holds no such customer or
    /// cannot be read (locked, in a background launch).
    nonisolated static func name(of tenantId: String) -> String? {
        TenantList.label(of: tenantId, in: (try? live.load()) ?? [])
    }
}

/// Favourites and recents. Live path only, demo mode has no tenant to key them by, and
/// giving it one would mean an unsigned-in install held a list of device identifiers.
enum DeviceShortcutStores {
    static let live = DeviceShortcutStore()
}

enum Entitlements {
    static let live = EntitlementManager(
        store: KeychainEntitlementStore(),
        client: EntitlementClient()
    )
}

/// The steps of an Intune selective wipe, in the order they run, each saying whether what
/// it clears is gone. `run` answers complete only when every step did, and a step that
/// fails never stops the ones after it (third review, S5: before it, the alert key, the
/// reveal meter and the licence record were cleared without asking whether they had gone).
/// `AppRootModel.eraseForOrganization` gives the app's own stores; a test gives stand-ins.
@MainActor
struct OrganizationErase {
    /// Instant alerts turned off, with the alert key's Keychain item.
    var alertKey: @MainActor () async -> Bool
    /// Every sign-in on every registration, and the sign-in cache's Keychain group.
    var signIns: @MainActor () async -> Bool
    var revealMeter: @MainActor () -> Bool
    var entitlement: @MainActor () -> Bool
    /// The customer organizations.
    var tenants: @MainActor () -> Bool
    /// The notification choices with the break-glass accounts.
    var preferences: @MainActor () -> Bool
    /// The seventh Keychain item, `com.kainor.tenantkeep.oncall.feedback`: the reply tokens
    /// of requests sent from the managed app, and the App Attest key ID (F3b). No default, so
    /// an erase cannot be built without saying what this step does. The last step: it may
    /// wait for a call to the feedback service, and nothing else waits behind it (W2 item 7).
    var feedback: @MainActor () async -> Bool
    /// The shift log and saved searches as held in memory, so nothing writes itself back.
    var heldInMemory: @MainActor () async -> Void
    var filesAndSettings: @MainActor () -> Bool

    func run() async -> Bool {
        var complete = true
        if !(await alertKey()) { complete = false }
        if !(await signIns()) { complete = false }
        if !revealMeter() { complete = false }
        if !entitlement() { complete = false }
        if !tenants() { complete = false }
        if !preferences() { complete = false }
        await heldInMemory()
        if !filesAndSettings() { complete = false }
        if !(await feedback()) { complete = false }
        return complete
    }

    /// How long the feedback step waits for a call to the feedback service already out
    /// before it removes the item anyway (W2 item 7, decided by Connor 2026-12-09). Each call
    /// may take 30 seconds, so without a limit a wipe could wait a minute or more.
    static let feedbackWaitLimit: Duration = .seconds(5)

    /// The erase over the app's own stores, with `signIns` for the sign-in step: a window's
    /// manager, or with no window `SessionAuth`'s. One list for both, so a store added to a
    /// wipe is added to both (third review, S4).
    static func appsOwn(signIns: @escaping @MainActor () async -> Bool) -> OrganizationErase {
        over(alerts: RelayCoordinator.shared, signIns: signIns, meter: RevealMeters.live, licence: Entitlements.live,
             tenants: TenantStores.live, preferences: AlertsRunner.preferencesStore, shiftLog: FileShiftLog.shared,
             searches: SavedSearchLibrary.shared, filesAndSettings: { AppProtection.eraseFilesAndSettings() },
             tours: .shared, feedback: KeychainFeedbackStore(), inbox: .shared, feedbackGate: .shared)
    }

    /// The erase over the stores given, the app's own or a test's. `tours` is told once the
    /// settings are gone, so a window already signed out shows the tour at once (L4).
    /// `feedback` is the seventh Keychain item, removed (F3b) once `feedbackGate` lets this step
    /// in, and `inbox` the list on screen, read again from it.
    static func over(
        alerts: RelayCoordinator, signIns: @escaping @MainActor () async -> Bool, meter: RevealMeter,
        licence: EntitlementManager, tenants: any TenantStoring, preferences: any NotificationPreferencesStoring,
        shiftLog: FileShiftLog, searches: SavedSearchLibrary, filesAndSettings: @escaping @MainActor () -> Bool,
        tours: TourWindows, feedback: KeychainFeedbackStore, inbox: FeedbackInbox, feedbackGate: FeedbackCallGate,
        feedbackWait: Duration = feedbackWaitLimit, eraseOwed: FeedbackEraseOwed = .standard
    ) -> OrganizationErase {
        OrganizationErase(
            // Instant alerts first: unregistering needs the sign-in that goes next.
            alertKey: { await alerts.turnOff() },
            // Every sign-in on every registration, with no Microsoft page. Not complete while
            // any registration still lists someone or the sign-in cache's Keychain group could
            // not be emptied, nor with no sign-in system to empty it.
            signIns: signIns,
            // The rest of the Keychain: the reveal count, the licence record, the customer
            // organizations, the notification choices with the break-glass accounts, and,
            // last of all, the feedback item with its reply tokens.
            revealMeter: { meter.resetLedger() },
            entitlement: { licence.remove() },
            tenants: { (try? tenants.clear()) != nil },
            preferences: { (try? preferences.clear()) != nil },
            // The feedback item, after everything else (W2 item 7, decided by Connor
            // 2026-12-09). It waits its turn behind any call to the feedback service in
            // flight: a send, a Notify me change or an attestation loaded the record before
            // its call and saves it after the answer, so deleting first would let that save
            // write the item back, reply tokens and key ID included. At most five seconds:
            // then it is removed anyway and the erase is recorded as owed, so a late write is
            // removed once that call is done, or at the next launch with no session if the
            // process ends first (`FeedbackAtLaunch`). Then the list held in memory is read
            // again from the item, now empty, so no request's reference or token stays on
            // screen. The gate is told the item was erased, so a call that asked for its turn
            // before the erase and gets it after sends nothing and writes nothing (loop F7e,
            // W1 R2-2): it read nothing yet, and would write the item back with a new App
            // Attest key ID. A call already out when the wait ends writes it back, and the
            // removal after it takes that away.
            //
            // Nothing is sent to the feedback service (W1 R1-4, decided by Connor 2026-12-09):
            // a wipe must not wait on or fail for a network call. A request with Notify me of
            // replies on keeps its push address there, so a reply can still be announced on
            // this phone, with no content, until the service's retention removes it. The list
            // of what a wipe removes in `docs/APP-PROTECTION.md`, and the privacy page, are to
            // say so (loop F8b).
            feedback: {
                if await feedbackGate.enter(within: feedbackWait) {
                    defer { feedbackGate.leave() }
                    let gone = feedback.erase()
                    feedbackGate.itemErased()
                    inbox.reload()
                    return gone
                }
                eraseOwed.owe()
                let gone = feedback.erase()
                feedbackGate.itemErased()
                inbox.reload()
                // Once the calls that were out are done: anything they wrote back goes too.
                Task { @MainActor in
                    await feedbackGate.enter()
                    defer { feedbackGate.leave() }
                    if feedback.erase() { eraseOwed.settle() }
                    inbox.reload()
                }
                return gone
            },
            // What is held in memory over a file, so nothing writes itself back.
            heldInMemory: {
                await shiftLog.clearAll()
                searches.clear()
            },
            // Then the files and settings themselves, and every window's tour told that the
            // record of it went with them.
            filesAndSettings: {
                let complete = filesAndSettings()
                tours.settingsErased()
                return complete
            })
    }
}

extension KeychainFeedbackStore {
    /// Removes the item, for an organization's erase (F3b), and says whether it is gone: true
    /// when it was deleted or was not there.
    func erase() -> Bool {
        let status = SecItemDelete(baseQuery as CFDictionary)
        return status == errSecSuccess || status == errSecItemNotFound
    }
}

/// Whether an organization's erase still owes the removal of the feedback item: set when the
/// erase stopped waiting for a call to the feedback service that was out, which could write
/// the item back once answered (W2 item 7). One date in the app's settings, when it became
/// owed, written after the erase removed them, and nothing else: no reference, token or
/// account.
///
/// Given up `givenUpAfter` (7 days) after that date (loop F7e), so a launch much later cannot
/// erase requests sent since, and given up at once at a sign-in that goes live
/// (`FeedbackAtLaunch.signedIn()`), so a later launch with nobody signed in cannot erase that
/// session's requests. A value an earlier build wrote (W2's, a plain true) is not a date and
/// is not owed.
struct FeedbackEraseOwed {
    static let key = "feedback.eraseOwed"
    static let standard = FeedbackEraseOwed(defaults: .standard)
    /// How long after it became owed the removal is still carried out.
    static let givenUpAfter: TimeInterval = 7 * 24 * 60 * 60

    let defaults: UserDefaults
    var now: @Sendable () -> Date = { Date() }

    var isOwed: Bool {
        guard let since = defaults.object(forKey: Self.key) as? Date else { return false }
        let age = now().timeIntervalSince(since)
        return age >= 0 && age < Self.givenUpAfter
    }
    func owe() { defaults.set(now(), forKey: Self.key) }
    func settle() { defaults.removeObject(forKey: Self.key) }
}

/// The feedback item as the launch's look uses it: read, written and removed. The app's is the
/// seventh Keychain item; a test's can fail a read.
protocol FeedbackItemStore: FeedbackRecordStoring {
    /// Removes the item; true when it is gone or was not there.
    func erase() -> Bool
}

extension KeychainFeedbackStore: FeedbackItemStore {}

/// What the first launch restore in a process does to the feedback item when nobody is kept
/// signed in (W2 item 7, F3e R1-2). An erase still owed is carried out: the whole item goes,
/// so a write that came back after an organization's erase stopped waiting does not outlive
/// it. Otherwise only the tokens of sends with no answer (`pendingSends`) go: they belong to
/// a session, and every session ends with them removed, so any left are from a process that
/// ended before that removal was written. The requests and their reply tokens stay, as they
/// do at a sign-out.
///
/// The launch restore never waits for it (W2 review, R1-1): a launch-time call to the
/// feedback service (an owed push off, a changed push address) holds the call gate for as
/// long as the service takes to answer, and the sign-in screen must not wait on that. The
/// work runs in a task of its own, in line at the gate, and only when there is any. In line
/// first, it comes before any call a sign-in that follows can make, and every write of the
/// item a session makes goes through the gate (loop F7e, W2b R2-1), so the work removes
/// nothing that session wrote. Whether an erase is owed is read when the work is decided, so
/// a sign-in that gives the owed erase up while the work waits in line (`signedIn()`) does
/// not turn it into a removal of the send tokens alone.
///
/// "Nobody kept" is the sign-in library's cache read and found holding nobody: a cache that
/// could not be read counts as someone kept, so an erase owed is not carried out over a
/// person who is still signed in (loop F7e). A read of the item that fails is tried once more,
/// in the work's turn at the gate, before stale send tokens are left for a later launch (loop
/// F7e, W2b R2-2).
@MainActor
final class FeedbackAtLaunch {
    nonisolated deinit {} // DeinitPathTests
    static let shared = FeedbackAtLaunch(item: KeychainFeedbackStore(), owed: .standard, gate: .shared, inbox: { .shared })

    private let item: any FeedbackItemStore
    private let owed: FeedbackEraseOwed
    private let gate: FeedbackCallGate
    private let inbox: @MainActor () -> FeedbackInbox?
    /// Whether this process has looked already: once, at the first launch restore.
    private(set) var looked = false

    init(item: any FeedbackItemStore, owed: FeedbackEraseOwed, gate: FeedbackCallGate,
         inbox: @escaping @MainActor () -> FeedbackInbox?) {
        self.item = item
        self.owed = owed
        self.gate = gate
        self.inbox = inbox
    }

    /// The work started by `settle`, when there was any, for tests to wait on.
    private(set) var work: Task<Void, Never>?

    /// Called by the first launch restore in the process, with whether the sign-in library
    /// keeps anyone. Does nothing at any later call, or when someone is kept. Returns at
    /// once: the work, when there is any, waits its turn at the gate in a task of its own.
    func settle(keepsAnyone: Bool) {
        guard !looked else { return }
        looked = true
        guard !keepsAnyone else { return }
        let erase = owed.isOwed
        // A send's token left behind, or an item that could not be read, which is read again
        // in the work's turn.
        let record = try? item.load()
        guard erase || record == nil || record?.pendingSends.isEmpty == false else { return }
        work = Task { @MainActor [self] in
            await gate.enter()
            defer { gate.leave() }
            if erase {
                if item.erase() { owed.settle() }
                inbox()?.reload()
            } else if var record = try? item.load(), !record.pendingSends.isEmpty {
                record.pendingSends = []
                try? item.save(record)
            }
        }
    }

    /// A sign-in or a restore went live (loop F7e, W2b R1-2, review note R1-2): an erase still
    /// owed is given up, so a trailing removal that failed cannot erase this session's
    /// requests at a later launch. Work this
    /// launch already decided is still carried out, in its turn at the gate, ahead of anything
    /// the session writes.
    func signedIn() {
        owed.settle()
    }
}

/// Intune's selective wipe, whichever launch it arrives in (third review, S4).
///
/// Through a window that still exists, that window's erase, which also ends every window's
/// session. With none, as in a launch for the alerts check, a notification or the watch, the
/// same stores are erased without one: the sign-ins through the manager the check restored,
/// or a new one, since every manager shares the sign-in cache. Before this, a wipe with no
/// window answered false and left the Keychain as it was, and nothing recorded that a wipe
/// had been asked for. Nothing records it now either: the erase is done in the launch that
/// was asked.
@MainActor
enum OrganizationWipe {
    /// What Microsoft's SDK is answered with: complete only as `OrganizationErase.run` says.
    static func handle(_ objectId: String) async -> Bool {
        await run(for: objectId,
                  window: { await SessionAuth.shared.windowToErase(for: $0) },
                  erase: { await $0.eraseForOrganization() },
                  withoutWindow: { .appsOwn(signIns: { await SessionAuth.shared.forgetEveryoneWithoutWindow() }) })
    }

    /// The choice, apart from the app's windows and stores so a test runs it.
    static func run<Window: AnyObject>(
        for objectId: String,
        window: @MainActor (String) async -> Window?,
        erase: @MainActor (Window) async -> Bool,
        withoutWindow: @MainActor () -> OrganizationErase
    ) async -> Bool {
        if let window = await window(objectId) { return await erase(window) }
        return await withoutWindow().run()
    }
}

/// Runs each piece of work after the one queued before it has finished, on the main actor.
/// A tenant switch's tail uses it (Q1b): each tail reads the manager's tenant when its turn
/// comes, so the last one queued, which follows the last switch to commit, decides.
@MainActor
final class OneAtATime {
    nonisolated deinit {} // DeinitPathTests
    private var last: Task<Void, Never>?

    /// Returns what `work` returned, once it has run.
    func run<Value: Sendable>(_ work: @escaping @MainActor () async -> Value) async -> Value {
        let previous = last
        let task = Task { @MainActor in
            await previous?.value
            return await work()
        }
        last = Task { @MainActor in _ = await task.value }
        return await task.value
    }
}

/// A notification observer that is removed when its owner goes, as a window's root model
/// does when an iPad window closes.
final class ObserverToken {
    private let token: any NSObjectProtocol
    init(_ token: any NSObjectProtocol) { self.token = token }
    deinit { NotificationCenter.default.removeObserver(token) }
}

/// The sign-outs still finishing in the process, in any window (L3). Sign-out ends the
/// session's connection at once and then waits for Instant alerts (up to 8 seconds) and the
/// Intune App SDK (up to 10) before the sign-in goes. A sign-in waits until every one has
/// finished, before Microsoft's sign-in opens and again once it has answered, and the
/// sign-in screen says "Signing out…" meanwhile, so no sign-in goes live inside a sign-out's
/// tail and is ended by it. One for the process; a test makes its own.
@MainActor
@Observable
final class SignOutsUnderWay {
    nonisolated deinit {} // DeinitPathTests
    static let process = SignOutsUnderWay()

    private(set) var count = 0
    @ObservationIgnored private var waiters: [CheckedContinuation<Void, Never>] = []

    /// Whether a sign-out is finishing anywhere in the process.
    var isFinishing: Bool { count > 0 }

    func began() { count += 1 }

    func finished() {
        count = max(0, count - 1)
        guard count == 0 else { return }
        let waiting = waiters
        waiters = []
        for waiter in waiting { waiter.resume() }
    }

    /// Returns once no sign-out is finishing, at once when none is.
    func waitForAll() async {
        while count > 0 {
            await withCheckedContinuation { waiters.append($0) }
        }
    }
}

/// The sign-ins open and the launch restores under way in the process, in any window
/// (CUSTOM-APP-PLAN.md, A2). Each one reads whose app registrations to go through when it
/// asks Microsoft, so a change of configuration is refused while any is under way: one that
/// answered after the change would leave its session in the cache of a client the new
/// configuration no longer builds, where no sign-out reaches it. One for the process; a
/// test makes its own and gives it to each window's root.
@MainActor
final class SignInsUnderWay {
    nonisolated deinit {} // DeinitPathTests
    static let process = SignInsUnderWay()

    private(set) var count = 0

    /// Whether a sign-in or a restore is under way anywhere in the process.
    var isUnderWay: Bool { count > 0 }

    func began() { count += 1 }
    func finished() { count = max(0, count - 1) }
}

@MainActor
@Observable
final class AppRootModel {
    nonisolated deinit {} // DeinitPathTests
    enum Mode: Equatable {
        case signedOut
        case demo
        case live(AdminAccount)
    }

    /// Everything the live path needs, bundled so it can only exist as a set.
    ///
    /// The existence of a LiveSession is the proof that authentication succeeded, so
    /// every accessor here returns a non-optional live service. That is deliberate:
    /// the previous shape returned optionals, and the call site, a non-@ViewBuilder
    /// closure returning a concrete DeviceDetailView, which cannot branch, had no way
    /// to handle nil except to coalesce in a demo provider while still reporting
    /// isDemo: false. A revealed value with no banner and no way to tell it was fake
    /// is the one bug this app cannot ship. Hoisting the check up to a place that can
    /// branch removes the possibility rather than documenting it.
    struct LiveSession {
        let auth: any AppSignIn
        let inventory: DeviceInventoryService
        /// Display-name lookups, in memory for the session. Only consulted when the
        /// Settings toggle is on; constructing it costs nothing and requests nothing.
        let names: UserNameResolver
        /// The one Graph client for the read-only modules. Its observer feeds the
        /// diagnostics report with the path template, version, status and duration, and
        /// nothing else.
        let graph: GraphClient
        let conditionalAccess: ConditionalAccessService
        let tenantPulse: TenantPulseService
        let signInTriage: SignInTriageService
        let security: SecurityService
        let emailHunting: EmailHuntingService
        /// Public feeds. Built without the auth manager on purpose: the Kit cannot take
        /// one, and this is where that shows. The one digest for the life of the app, not
        /// of this session: nothing about a tenant goes with it.
        let threatDigest: ThreatDigestService
        /// The shift log and the one path for a write. The runner's role gate reads the
        /// person's own active roles with the PIM scopes already consented to.
        let shiftLog: FileShiftLog
        let actionRunner: ActionRunner
        let deviceActions: DeviceActionsService
        let userActions: UserActionsService
        let groupWrites: GroupWritesService
        let approvals: ApprovalsService
        /// On the credential path: the pass is a credential.
        let temporaryAccessPass: TemporaryAccessPassService

        /// The tenant this session was built for, captured once. A tenant switch builds a
        /// new session, so everything this one records, the shift log above all, names this
        /// tenant and never whichever tenant the manager has moved to when a response lands.
        let tenantId: String
        /// The person signed in, whose own organization is `home.tenantId`: Instant alerts
        /// act there whichever organization the session is for (V2.1-PLAN.md, item 5, D1).
        let home: AdminAccount
        /// What every service here asks for tokens: bound to `tenantId`, so work still in
        /// flight after a switch is never served the next tenant's tokens.
        let pinnedAuth: SessionPinnedAuth
        /// One PIM service for the session, shared by the Activate sheet, the role gate and
        /// the watch, rather than a new one, and a new connection, for every call.
        let privileged: PrivilegedAccessService
        /// The one connection pool for everything here that talks to Graph: the read
        /// modules, inventory, names and PIM. Ephemeral, with no cache and no cookies, and
        /// the token goes with each request, so sharing it shares connections and nothing
        /// else. When the session ends, on a switch or sign-out, it is ended (`end()`):
        /// nothing more is started on it, and the old tenant's requests still in flight are
        /// cancelled. Every reader here sends through it, so none can start a request on the
        /// invalidated URLSession, which would stop the app (loop task 35).
        let connection: SessionConnection
        /// The credential providers, one each for the session rather than one per device
        /// opened, so the second device onward reuses a warm connection. Each keeps the
        /// session CredentialKit builds for it: credential traffic never shares a pool with
        /// anything outside CredentialKit.
        private let windowsLaps: WindowsLapsProvider
        private let macLaps: MacOSLapsProvider
        private let bitLockerKeys: BitLockerService
        private let fileVaultKeys: FileVaultKeyService

        /// What the session's one connection is made from. The app never changes it; the
        /// root's tests put a stand-in for Microsoft Graph here, so a request cut off or
        /// dropped reaches the root's own recording by value (loop task 37, review R1-1).
        /// Settable in Debug builds only, which the tests run: a Release build, the one that
        /// ships, has no seam here, only the one session (C3).
        #if DEBUG
        nonisolated(unsafe) static var makeConnectionSession: () -> URLSession = { GraphClient.makeSession() }
        #else
        static func makeConnectionSession() -> URLSession { GraphClient.makeSession() }
        #endif

        /// - sessionEnds: where Microsoft's end of a session is kept, which the session's
        ///   Graph client reads when the ledger says a read's session has ended: the root's
        ///   own, the one its sign-in manager keeps ends in, so both read one record (loop
        ///   task 42c, from 42b's review). The app's one by default, for the watch's launch.
        /// - ledger: the sessions that record counts, which the client asks whether a read's
        ///   session still stands: the root's, so the client counts sessions as the record it
        ///   reads does. The process's one, the app's and its sign-in manager's, by default.
        init(auth: any AppSignIn, tenantId: String, home: AdminAccount,
             sessionEnds: SessionEndRecord = .standard, ledger: SharedSessionLedger = .process) {
            self.auth = auth
            self.home = home
            let sessionTenant = tenantId.lowercased()
            self.tenantId = sessionTenant
            let pinned = SessionPinnedAuth(base: auth, tenantId: sessionTenant)
            self.pinnedAuth = pinned
            let connection = SessionConnection(Self.makeConnectionSession())
            self.connection = connection
            self.inventory = DeviceInventoryService(auth: pinned, connection: connection)
            self.names = UserNameResolver(auth: pinned, connection: connection)
            let graph = GraphClient(auth: pinned, connection: connection, observer: { record in
                Task { await DiagnosticsRecorder.shared.record(GraphDiagnostics.event(for: record)) }
            }, ledger: ledger, sessionEnds: sessionEnds)
            self.graph = graph
            self.conditionalAccess = ConditionalAccessService(graph: graph)
            self.tenantPulse = TenantPulseService(graph: graph)
            self.signInTriage = SignInTriageService(graph: graph)
            self.security = SecurityService(graph: graph)
            self.emailHunting = EmailHuntingService(graph: graph)
            self.threatDigest = ThreatDigestService.shared
            let shiftLog = FileShiftLog.shared
            self.shiftLog = shiftLog
            let tenant: @Sendable () async -> String = { sessionTenant }
            let privileged = PrivilegedAccessService(auth: pinned, connection: connection)
            self.privileged = privileged
            let runner = ActionRunner(
                graph: graph,
                gate: GraphRoleGate(graph: graph, privileged: privileged),
                log: shiftLog,
                tenantId: tenant)
            self.actionRunner = runner
            self.deviceActions = DeviceActionsService(graph: graph, runner: runner, log: shiftLog, tenantId: tenant)
            self.userActions = UserActionsService(graph: graph, runner: runner, log: shiftLog, tenantId: tenant)
            self.groupWrites = GroupWritesService(graph: graph, runner: runner, log: shiftLog, tenantId: tenant)
            self.approvals = ApprovalsService(graph: graph, runner: runner, log: shiftLog, tenantId: tenant)
            self.temporaryAccessPass = TemporaryAccessPassService(auth: pinned)
            self.windowsLaps = WindowsLapsProvider(auth: pinned)
            self.macLaps = MacOSLapsProvider(auth: pinned, revealEnabled: { AppSettings.macOSRevealIsOn() })
            self.bitLockerKeys = BitLockerService(auth: pinned)
            // The Mac password reveal's switch: one switch for both Mac secrets.
            self.fileVaultKeys = FileVaultKeyService(auth: pinned, revealEnabled: { AppSettings.macOSRevealIsOn() })
        }

        /// The session has ended: every reader on its connection stops. The inventory is
        /// closed first, so its fill ends as a stop rather than as a cut-off it asks again
        /// (loop task 33), then the connection ends, which refuses every request from then on
        /// and cancels those still out. Safe to call more than once.
        func end() {
            inventory.close()
            connection.end()
        }

        /// The session's credential provider for one platform.
        func provider(for platform: DevicePlatform) -> any LocalAdminCredentialProviding {
            switch platform {
            case .windows:
                return windowsLaps
            case .macOS:
                return macLaps
            case .other:
                // MacOSLapsProvider is not used for iOS devices; the platform seam reports
                // .other as unsupported before any request is made.
                return macLaps
            }
        }

        /// The session's BitLocker service.
        func bitLocker() -> any BitLockerKeyProviding {
            bitLockerKeys
        }

        /// The session's FileVault key service, for a Mac only. Nil for every other platform,
        /// so nothing else is offered one.
        func fileVault(for platform: DevicePlatform) -> (any FileVaultKeyProviding)? {
            platform == .macOS ? fileVaultKeys : nil
        }
    }

    var mode: Mode = .signedOut
    var isSigningIn = false
    /// True while the launch restore is running, so the sign-in screen does not flash up for
    /// a moment before the device list replaces it.
    /// True from launch until the silent restore has answered, so the first frame of a
    /// signed-in admin's launch is "Restoring your session…" and not the sign-in screen.
    /// Cleared by the restore whatever it finds, including no sign-in system at all, and by
    /// demo mode.
    private(set) var isRestoringSession = true
    /// True from the moment sign-out ends the session's connection until the app has gone
    /// to the sign-in screen. In between, Instant alerts (up to 8 seconds) and the Intune App
    /// SDK (up to 10) are told the account is leaving, and the module shell, whose reads the
    /// ended connection refuses, would sit on "Loading devices…" meanwhile. The live shell
    /// says it is signing out instead (`LiveShellHost`). Cleared by `endSession`.
    private(set) var isSigningOut = false
    /// A sign-out is finishing somewhere in the process, in this window or another: the
    /// sign-in screen says "Signing out…" instead of offering Sign in, and `signIn()` waits
    /// for it (L3).
    var signOutFinishing: Bool { signOuts.isFinishing }
    var consentState: ConsentState?
    var signInError: String?

    /// The authenticated manager. Exposed (read-only) so provider construction can
    /// share the same session rather than creating a second one.
    private(set) var auth: (any AppSignIn)?

    /// For an install that signed in before TenantKeep's sign-in was split into a
    /// read-only app and separate apps for actions: what has not moved to the read-only
    /// one yet, for the organization being worked in. The person's own organization, and
    /// with it everything, or afterwards this one customer. Everything it could do before
    /// still works; the screens say what is waiting and offer `finishReadUpgrade()`.
    private(set) var updateWaiting: ReadUpdate?
    /// The customers that have not moved yet, for the organization list.
    private(set) var customersWaitingToMove: Set<String> = []
    /// The organization being worked in still reads through the earlier sign-in.
    var readsThroughOriginalRegistration: Bool { updateWaiting != nil }

    /// What the read registration's granted permissions said about On-Call's share of it, in
    /// the person's own organization, as the last sign-in, restore or session check through
    /// it heard (`AppSignIn.grantedReadScopes`, V2.1-ITEM9-PLANS.md, part 9b). Held in memory
    /// only, and unknown again when the session ends.
    private(set) var readPermissions: ReadPermissionCheck = .unknown
    /// The person closed the banner that says what is missing. In memory only, so it is back
    /// at the next launch, or the next session, if anything is still missing.
    private(set) var readApprovalDismissed = false

    /// The areas the person's own organization has not approved for the read registration,
    /// for the banner above the module list. Nil when nothing is known to be missing, and
    /// always nil out of a live session, in a customer organization, while reads still go
    /// through the original registration, or once the banner was dismissed.
    var missingReadAreas: [ReadPermissionArea]? {
        guard case .live = mode, !readApprovalDismissed, !readsThroughOriginalRegistration,
              !isOperatingAwayFromHome,
              case .missing(let areas) = readPermissions, !areas.isEmpty else { return nil }
        return areas
    }

    /// The banner's close button: hidden until the next launch or session.
    func dismissReadApproval() {
        readApprovalDismissed = true
    }

    /// Reads what the read registration holds, kept by the sign-in manager for the session
    /// going on, and checks it, while `account` is still the one this window shows. A list
    /// the manager does not have, as when the session lives on the original registration,
    /// is unknown, which shows nothing. No request is made here.
    private func refreshReadPermissions(for account: AdminAccount, from auth: any AppSignIn) async {
        let granted = await auth.grantedReadScopes
        guard isSignedIn(as: account) else { return }
        readPermissions = granted.map { ReadPermissionCheck.check(granted: $0) } ?? .unknown
    }

    /// Read again whenever it can have changed: a restore, a switch, a finished update.
    /// Written only when the manager acts as someone after the reads, in the same session it
    /// acted in before them, by the ledger's count that a window goes live on: a sign-out, or
    /// another sign-in, landing during the read has already cleared these, and the answer is
    /// about a session that has gone (Q23e implementer's note). A read that starts after
    /// another window signed out finds nobody before and after, and writes nothing either
    /// (L1 review, R1-1).
    private func refreshUpdateWaiting(from auth: any AppSignIn) async {
        let before = await auth.currentSession
        let waiting = await auth.pendingReadUpdate
        let customers = await auth.customersWaitingToMove
        let after = await auth.currentSession
        guard let after, before?.account.id == after.account.id, before?.session == after.session else { return }
        updateWaiting = waiting
        customersWaitingToMove = customers
    }

    /// The emptying of the device cache of the last session that ended, which runs on the
    /// inventory's actor after the session is replaced: a test waits for it.
    @ObservationIgnored private(set) var inventoryTeardown: Task<Void, Never>?

    /// Live services, created after sign-in so they share the authenticated session.
    /// Nil whenever the app is not signed in.
    private(set) var liveSession: LiveSession? {
        didSet {
            // The old tenant's connections end with its session: whatever it still had in
            // flight is cancelled rather than landing after a switch or a sign-out.
            if let old = oldValue, old.connection !== liveSession?.connection {
                // Every reader of the old session stops before its URLSession is
                // invalidated, so none starts a request on it (loop tasks 33 and 35).
                old.end()
                // And its device cache goes with it (DeviceInventoryProviding, spec section 7).
                let inventory = old.inventory
                let earlier = inventoryTeardown
                inventoryTeardown = Task {
                    await earlier?.value
                    await inventory.reset()
                }
            }
            // Instant alerts register as the person's own organization, whichever one the
            // session is for (V2.1-PLAN.md, item 5, D1); none without a session.
            relay.setup = liveSession.map { session in
                InstantAlertsSetup.ownOrganization(
                    signIn: session.auth,
                    home: session.home,
                    sessionTenantId: session.tenantId,
                    // Read when the screen asks, as the tenant banner is: a customer added
                    // and switched into is saved only after its session is built (R1-1).
                    customerName: { [weak self] tenant in
                        self?.savedTenants.first(where: { $0.tenantId.lowercased() == tenant })?.label
                    },
                    watching: { [weak self] tenant, own in
                        // The person's, and the organization's own from Intune, as the
                        // background check watches them.
                        let managed = ManagedConfigStore.read()
                        return TenantAlertPreferences.watchedUPNs(
                            own: own,
                            managed: managed.breakGlassUPNs,
                            managedTenant: managed.tenantPin ?? self?.signedInTenantId?.lowercased(),
                            tenantId: tenant)
                    })
            }
        }
    }

    /// What the live module shell is keyed by: the organization worked in, as before, and
    /// the session's connection, which is what the `liveSession` didSet calls a different
    /// session. A new session in the same organization is a new shell, so every module's
    /// model is built again on it, as a switch builds them, and none keeps the ended one's
    /// services (loop task 41). The old connection is held by the old shell's models until
    /// that shell is gone, so the new one cannot share its identifier. Nil out of a live
    /// session.
    struct LiveShellIdentity: Hashable {
        let tenant: String
        let connection: ObjectIdentifier
    }

    var liveShellIdentity: LiveShellIdentity? {
        guard case .live = mode, let session = liveSession else { return nil }
        return LiveShellIdentity(tenant: operatingTenantId ?? signedInTenantId ?? "",
                                 connection: ObjectIdentifier(session.connection))
    }

    /// Tenant of the signed-in account, offered as an opt-in field in diagnostics.
    var signedInTenantId: String? {
        if case .live(let account) = mode { return account.tenantId }
        return nil
    }

    /// Domain of the signed-in account, for labelling the Activate button.
    ///
    /// The UPN's domain, not the tenant GUID: an administrator recognises "contoso.com"
    /// instantly and a GUID not at all, and the whole point of showing it is to stop
    /// somebody activating against an organization they did not mean to.
    /// The signed-in account's sign-in address, for Settings.
    var signedInUsername: String? {
        if case .live(let account) = mode { return account.username }
        return nil
    }

    var signedInDomain: String? {
        if case .live(let account) = mode {
            let domain = account.username.split(separator: "@").last.map(String.init)
            return domain?.isEmpty == false ? domain : nil
        }
        return nil
    }

    /// The link that approves one registration for the organization being worked in. None
    /// under the organization's own app registrations, as for every approval link a screen
    /// is given (`readApprovalURL`, A5c item 2).
    func consentURL(for registration: AppRegistration) -> URL? {
        let source = registrations
        guard source.organization == nil else { return nil }
        return AdminConsentLink.url(registration: registration, tenant: operatingTenantId ?? signedInTenantId,
                                    source: source)
    }

    /// The link that approves reading BitLocker keys, the two permissions alone, for the
    /// organization being worked in, through the registration its reads go through now.
    /// Read from the sign-in manager when the link is shown: a customer can move to the
    /// read-only app while a device screen is open. None under the organization's own app
    /// registrations: the device screen says where its administrator grants consent instead
    /// (A5c item 2).
    func bitLockerApprovalURL() async -> URL? {
        guard let auth else { return nil }
        let source = registrations
        guard source.organization == nil else { return nil }
        let route = await auth.registrationRoute
        return DeviceDetailModel.bitLockerApprovalLink(route: route, tenant: operatingTenantId ?? signedInTenantId,
                                                       source: source)
    }

    /// The same for reading Windows LAPS passwords, the two Windows LAPS permissions alone,
    /// for a password reveal refused where an administrator may have to approve (I1b).
    func passwordApprovalURL() async -> URL? {
        guard let auth else { return nil }
        let source = registrations
        guard source.organization == nil else { return nil }
        let route = await auth.registrationRoute
        return DeviceDetailModel.passwordApprovalLink(route: route, tenant: operatingTenantId ?? signedInTenantId,
                                                      source: source)
    }

    /// Contract section 7.7: `storeKit || tier != free`. StoreKit is not wired yet, so the
    /// second operand is a literal false. When it lands, it goes here and nowhere else.
    private(set) var isPro = false

    /// True when the MSP tenant switcher is available. **Stored rather than computed**, and
    /// that is not a style choice: it now depends on the Apple subscription, which changes
    /// asynchronously when a renewal or refund lands, and a computed property would give
    /// SwiftUI nothing to observe.
    private(set) var canSwitchTenants = false

    /// Apple's side of the entitlement. Owned here, at the root, so one listener serves the
    /// whole app.
    let subscriptions = SubscriptionStore()

    /// Set once the subscription listener is running; `prepare()` can run more than once.
    @ObservationIgnored private var subscriptionsStarted = false

    /// Recomputes both capabilities from the organization licence AND the Apple subscription.
    ///
    /// Merged per capability rather than by picking a winning tier, see
    /// `SubscriptionEntitlement.merge`. An Enterprise organization licence is paid but cannot
    /// switch tenants, while an MSP subscription can, so somebody holding both must end up
    /// with unmetered reveals *and* switching. Any single-tier answer drops one of them.
    func recomputeEntitlement() {
        apply(subscription: subscriptions.entitlement)
    }

    /// **Takes the subscription as an argument rather than reading it, and that is the whole
    /// point of this method existing separately.**
    ///
    /// When the store was an `ObservableObject`, `@Published` emitted in `willSet`, BEFORE
    /// the stored property was updated. So a sink that reacted by reading
    /// `subscriptions.entitlement` read the PREVIOUS value, and buying MSP left
    /// `canSwitchTenants` false until the next launch recomputed it from scratch. Without
    /// this, the tenant switcher only appeared after force-quitting the app.
    ///
    /// The store's `onEntitlementChange` hands over the new value. Use that; never re-read
    /// the source.
    private func apply(subscription: SubscriptionEntitlement) {
        let merged = SubscriptionEntitlement.merge(
            subscription: subscription,
            organizationTier: Entitlements.live.state(signedInTenantId: signedInTenantId).tier)
        isPro = merged.isPro
        // A pinned tenant means one organization, whatever the subscription allows.
        canSwitchTenants = merged.allowsTenantSwitching && ManagedConfigStore.read().tenantPin == nil
        // Notifications are Pro, Instant alerts included. A lapse changes none of the
        // switches (decided by Connor 2026-12-04): the plan is an input instead. Instant
        // alerts are told every time, and quiet every kind while the plan is confirmed lapsed;
        // the background check asks the plan itself at every run (`AlertsRunner.currentPlan`).
        // Confirmed only once the App Store has answered: before that "none" means not yet
        // asked (R2-8).
        relay.planChanged(allows: merged.isPro, answered: planIsConfirmed)
    }

    /// Whether the plan worked out here is the plan in force: someone is signed in and the
    /// App Store has answered in this launch.
    private var planIsConfirmed: Bool {
        if case .live = mode { return subscriptions.hasAnswered }
        return false
    }

    /// Customer organizations, most recently used first. Instant alerts are told each time it
    /// is read or changed, so an organization not on it is taken as removed only once it has
    /// been read (loop 3 review, R1-1). Only a list read from its Keychain item, or changed
    /// after such a read, is ever set here: a read that fails (locked, in a background
    /// launch) leaves it as it was, so it never tells Instant alerts every customer was
    /// removed (loop 25 review, R1-1).
    private(set) var savedTenants: [TenantReference] = [] {
        didSet { relay.customersLoaded(savedTenants.map(\.tenantId)) }
    }

    /// The customer list's Keychain item, or a test's stand-in.
    private var tenantStore: any TenantStoring {
        #if DEBUG
        tenantStoreStandIn ?? TenantStores.live
        #else
        TenantStores.live
        #endif
    }

    /// The organizations Notifications offers a switch for: the admin's own, then every
    /// customer organization an MSP has saved. The admin's own alone under the organization's
    /// own app registrations, which reach no customer, so no switch is offered for a check
    /// that cannot run (A3b R1-1). A customer's saved choices stay in the item, unchanged.
    var notificationTenants: [NotificationTenant] {
        if ManagedConfigStore.read().isDisabled("notifications") { return [] }
        var list: [NotificationTenant] = []
        if let home = signedInTenantId {
            list.append(NotificationTenant(id: home.lowercased(), label: signedInDomain ?? "Your organization"))
        }
        guard registrations.reachesCustomers else { return list }
        for tenant in savedTenants where !list.contains(where: { $0.id == tenant.tenantId }) {
            list.append(NotificationTenant(id: tenant.tenantId, label: tenant.label))
        }
        return list
    }
    /// The tenant being operated in, which differs from the account's own only for an MSP.
    private(set) var operatingTenantId: String?

    /// True only for the msp tier. Enterprise and Pro are single-organization by design, so
    /// the switcher does not appear for them at all rather than appearing and refusing.

    /// Label for the tenant banner. Prefers a name a human recognises, falling back to the
    /// GUID only when nothing better exists.
    var operatingTenantLabel: String? {
        guard let operating = operatingTenantId?.lowercased() else { return signedInDomain }
        if operating == signedInTenantId?.lowercased() { return signedInDomain }
        if let saved = savedTenants.first(where: { $0.tenantId == operating }) { return saved.label }
        return operating
    }

    var isOperatingAwayFromHome: Bool {
        guard let operating = operatingTenantId?.lowercased(), let home = signedInTenantId?.lowercased() else { return false }
        return operating != home
    }

    /// Reads the saved customers again. One that cannot be read keeps the list as it was.
    func refreshTenants() async {
        if let loaded = try? tenantStore.load() {
            savedTenants = TenantList.sorted(loaded)
        }
        operatingTenantId = await liveSession?.auth.operatingTenantId
    }

    /// Saves `tenant`. Nothing changes when the list cannot be read.
    func rememberTenant(_ tenant: TenantReference) {
        guard let loaded = try? tenantStore.load() else { return }
        let updated = TenantList.upsert(tenant, into: loaded)
        try? tenantStore.save(updated)
        savedTenants = TenantList.sorted(updated)
    }

    func forgetTenant(_ tenantId: String) {
        // The list is changed only when it could be read: a read that failed is not a list
        // with nothing on it (loop 25 review, R1-1).
        if let loaded = try? tenantStore.load() {
            let updated = TenantList.removing(tenantId, from: loaded)
            try? tenantStore.save(updated)
            savedTenants = TenantList.sorted(updated)
        }
        WriteRoutes.forget(tenantId)
        // Written at once, after the didSet above has already written it: every Instant
        // alert from it quieted while it is still pinned, its entry cleared otherwise
        // (loop 1 review, R2-1; loop 18 review, R1-2, 2026-12-04).
        relay.forgetQuietKinds(for: tenantId)
        // Its place on the list of customers still on the earlier sign-in goes with it.
        if let auth {
            Task {
                await auth.forgetReadRoute(for: tenantId)
                customersWaitingToMove = await auth.customersWaitingToMove
            }
        }
    }

    func resolveTenant(_ input: String) async -> Result<String, TenantDirectoryError> {
        do {
            return .success(try await TenantDirectory.resolve(input))
        } catch let error as TenantDirectoryError {
            return .failure(error)
        } catch {
            return .failure(.network)
        }
    }

    /// Switches organization, or returns home when nil.
    ///
    /// Tenant-scoped state is discarded on success for the same reason it is on sign-out
    /// (§7): a device list or a revealed credential from one organization must not survive
    /// into another. `setActiveTenant` validates before committing, so on failure nothing
    /// has changed and nothing needs clearing. A switch replaced by a later request
    /// answers `.replaced`, and the later request's own outcome is what shows (Q1b).
    func switchTenant(to tenantId: String?) async -> SwitchAnswer {
        guard let session = liveSession else { return .failed(.noAccount) }
        // No customers under the organization's own app registrations (A3b): refused here,
        // before the sign-in manager is asked, which refuses it as well. The picker, a tapped
        // alert and a saved search all come through here, and say so in the same words.
        if let tenantId, !registrations.reaches(tenantId, home: session.home.tenantId) {
            // Recorded by kind, with no tenant, as the sign-in manager's own refusal is
            // through `recordTenantSwitchFailure` (A4, from A3b R1-4).
            await DiagnosticsRecorder.shared.record(.tenantSwitch, .customersUnavailable)
            return .failed(RegistrationSource.customersUnavailable)
        }
        do {
            try await session.auth.setActiveTenant(tenantId)
        } catch {
            let answer = SwitchAnswer(error: error)
            if case .failed(let failure) = answer { await recordTenantSwitchFailure(failure) }
            return answer
        }

        return await tail(of: session, asked: tenantId ?? session.home.tenantId, rebuildingWhereItIs: true)
    }

    /// The app's side of a committed switch or stay, the part that builds the session.
    ///
    /// One at a time, each after the request it follows has committed (Q1b). A switch, a
    /// stay or a return home that commits while this one awaits below queues its own behind
    /// this, and reads the manager's tenant afresh, so the last to run leaves the app's
    /// session in the tenant the manager is in, whatever order the three callers (the
    /// picker, a tapped alert, a saved search) asked in. A stay passes
    /// `rebuildingWhereItIs: false`: when the session is already where the manager is, it
    /// is kept as it is, and when another tail built it elsewhere meanwhile, it is built
    /// again where the manager is (Q23a review, R1-1).
    private func tail(of session: LiveSession, asked: String, rebuildingWhereItIs: Bool) async -> SwitchAnswer {
        await switchTails.run { [self] in
            // A new session rather than a reset of each service: every module's cache goes
            // with the old one, including caches a later module adds and nobody remembers
            // to reset. The module shell is keyed by the operating tenant and the session
            // (`liveShellIdentity`), so every screen model is rebuilt from the new session as
            // well.
            let tenant = await session.auth.operatingTenantId ?? session.tenantId
            if !rebuildingWhereItIs, let now = liveSession, now.auth === session.auth,
               now.home.id == session.home.id, now.tenantId.lowercased() == tenant.lowercased() {
                // Read again where the manager is: a switch's tail stopped by this stay may
                // have read them in the organization the manager has since left (Q23a
                // review, R2-1), and the Finish updating banner would name the wrong one.
                await refreshUpdateWaiting(from: session.auth)
                // Checked again after that read, as the full path below checks: a switch, a
                // sign-out or another person's sign-in landing during it answers `.replaced`,
                // so nothing is opened under a session that has gone (Q23b review, R1-3).
                let stillThere = await session.auth.operatingTenantId ?? session.tenantId
                guard stillThere.lowercased() == tenant.lowercased(),
                      let after = liveSession, after.auth === session.auth, after.home.id == session.home.id,
                      after.tenantId.lowercased() == tenant.lowercased() else { return .replaced }
                return SwitchAnswer.afterTail(asked: asked, builtIn: tenant)
            }
            // Per organization: a customer that has not moved to the read-only app keeps
            // the earlier sign-in, and one that has moved does not.
            await refreshUpdateWaiting(from: session.auth)
            await auth?.setCombinedWrites(
                WriteRoutes.startingRoute(for: tenant, beforeTheSplit: readsThroughOriginalRegistration), inTenant: tenant)
            // A later switch or a return home committed during the awaits above: the manager
            // is no longer where this tail read it. That request's own tail is queued behind
            // this one and builds the session where it went, so nothing is built here, and
            // an alert or a search asked for with this switch is not opened in a tenant the
            // manager has left (Q1b review, R1-1).
            let stillThere = await session.auth.operatingTenantId ?? session.tenantId
            guard stillThere.lowercased() == tenant.lowercased() else { return .replaced }
            // Signed out, or somebody else signed in, while this waited: no session to build,
            // and what replaced the switch is what shows.
            guard let now = liveSession, now.auth === session.auth, now.home.id == session.home.id else { return .replaced }
            // These two change together, with no suspension between them. The shell is keyed
            // on the operating tenant and the session, and builds every module's model from
            // the session it finds at that moment: an await here lets it build the new
            // tenant's shell on the old tenant's session, and keep it. A test holds the two
            // lines together.
            noteSessionAssigned(by: "switch tail", tenant: tenant)
            // A kept Send Feedback draft does not follow the person into another organization
            // (F3d item 2): a switch ends no session in the ledger, so it is let go here.
            // Nor do the replies held in memory, read while signed in elsewhere (F7e).
            if now.tenantId.lowercased() != tenant.lowercased() {
                dropKeptFeedback()
                feedbackInbox.organizationChanged()
            }
            liveSession = LiveSession(auth: session.auth, tenantId: tenant, home: session.home, sessionEnds: sessionEnds, ledger: ledger)
            operatingTenantId = tenant
            Task { await settleAllWriteRoutes() }
            // A later switch committed before this tail's turn came: the session is where
            // that one went, so an alert or a search asked for here is not opened in it.
            return SwitchAnswer.afterTail(asked: asked, builtIn: tenant)
        }
    }

    /// The app's side of each committed switch, run one at a time.
    @ObservationIgnored private let switchTails = OneAtATime()

    /// A request to stay in the organization the app is in, for a tapped alert or a saved
    /// search about it. It asks for no switch, and still counts as the latest request, as
    /// the manager counts a switch to the tenant it is in: a switch elsewhere that the
    /// picker still has out commits nothing under the screen this opens (Q1b review, R1-3).
    /// It runs the same tail as a switch, behind any tail still running, so the app's session
    /// ends where the manager is: kept as it is when it is already there, and built there
    /// again when a switch's tail built it elsewhere while this waited (Q23a review, R1-1).
    /// `.replaced` when the session changed hands meanwhile, or the manager is elsewhere.
    func stayInCurrentTenant() async -> SwitchAnswer {
        guard let session = liveSession else { return .failed(.noAccount) }
        let here = session.tenantId.lowercased()
        let home = session.home.tenantId.lowercased()
        do {
            try await session.auth.setActiveTenant(here == home ? nil : here)
        } catch {
            let answer = SwitchAnswer(error: error)
            if case .failed(let failure) = answer { await recordTenantSwitchFailure(failure) }
            return answer
        }
        return await tail(of: session, asked: here, rebuildingWhereItIs: false)
    }

    /// The ONE calendar-shaped trigger for the scheduled refresh, contract section 7.3.
    /// Called from launch and from nothing a user does. The manager's 24-hour floor turns
    /// "every launch" into "at most daily", and an install that has never activated a
    /// license returns before touching the network at all.
    func refreshEntitlementIfDue() async {
        await Entitlements.live.refreshIfDue()
        recomputeEntitlement()
    }

    func prepare() {
        // Apple subscriptions, started ONCE at launch rather than from a purchase screen.
        // Renewals, cancellations, refunds and Ask-to-Buy approvals arrive through
        // Transaction.updates while no paywall is open, and a listener owned by a screen
        // would miss every one of them.
        // Guarded: `prepare()` runs from a .task that can fire more than once, and a second
        // subscription would recompute twice for every change.
        if !subscriptionsStarted {
            subscriptionsStarted = true
            subscriptions.onEntitlementChange = { [weak self] entitlement in self?.apply(subscription: entitlement) }
            subscriptions.start()
            apply(subscription: subscriptions.entitlement)
        }

        guard auth == nil else { return }
        do {
            // Held to the record this window's sign-ins write (A5b).
            let made = try MSALAuthManager(config: .vendorDefault, sessionEnds: sessionEnds,
                                           checksPassed: registrationChecksPassed,
                                           customerName: { TenantStores.name(of: $0) })
            auth = made
            SessionAuth.shared.addWindow(made, root: self)
            connectAppProtection()
            observeSessionEnds()
            observeManagedSignIn()
        } catch {
            signInError = "TenantKeep couldn't start its sign-in system. Reinstalling the app usually fixes this."
        }
    }

    /// Puts a previously signed-in admin straight back into the app.
    ///
    /// Silent only, see `MSALAuthManager.restoreSession`. Nothing here overrides Entra: a
    /// revoked or expired refresh token, or a Conditional Access policy demanding
    /// reauthentication, simply produces nil and the sign-in screen.
    ///
    /// One at a time. `mode` stays signed out while a restore waits on Microsoft, so the
    /// guard below alone would let a second call build a second session for the same
    /// organization over the first, and end the first one's connection under the screens
    /// just built on it. Whether that is what happened on the phone in loop task 41 is not
    /// known: this guards against one possible cause, a launch task that runs again during
    /// the restore. A call while a restore is under way waits for it and starts nothing,
    /// unless that restore found nobody only because its own task was cancelled (a re-run
    /// `.task` cancels the first): then the waiter restores, as the first would have. Not
    /// when Microsoft or the organization's pin refused (loop task 41 review, R1-2).
    func restoreSession() async {
        if restoreUnderWay {
            await withCheckedContinuation { restoreWaiters.append($0) }
            guard restoreCutShort, !Task.isCancelled else { return }
            #if DEBUG
            Self.sessionLog.notice("restore again: the one waited for was cut short")
            #endif
            await restoreSession()
            return
        }
        restoreUnderWay = true
        restoreCutShort = false
        defer { releaseRestoreWaiters() }
        defer { isRestoringSession = false }
        guard case .signedOut = mode, let auth else { return }
        // An iPad window opened while a sign-out is finishing in another (L3 review, R2-2):
        // its launch restore waits for it, so the window says "Signing out…" (the signed-out
        // screen says so while one is finishing) and then finds nobody, rather than restoring
        // the session being signed out, showing the app, and dropping to the sign-in screen
        // a moment later. Only the window's first restore: a later one is a new session that
        // a sign-out's tail leaves as it is (L3).
        if !launchRestoreBegan {
            launchRestoreBegan = true
            await signOuts.waitForAll()
            guard case .signedOut = mode else { return }
        }
        // The organization's managed configuration changed while the app was not running,
        // or a change was refused before: the source wanted is put in use first, after every
        // cache is emptied, so nobody is restored through the app the organization left
        // (A3). Refused, it restores through the source in use, which the caches are for.
        _ = await settleRegistrations(duringOwnRestore: true)
        guard case .signedOut = mode else { return }
        // The first launch restore in the process, with nobody kept signed in: the feedback
        // item an organization's erase still owes, or a send's token a session end left
        // behind (W2 item 7, F3e R1-2). Started here, not waited for: a feedback call out
        // must not hold back the sign-in screen (R1-1).
        if !feedbackAtLaunch.looked {
            // Nobody kept only when the sign-in library's cache was read and held nobody: one
            // that could not be read is taken as holding someone (F7e).
            feedbackAtLaunch.settle(keepsAnyone: await auth.keptPeople != [])
            guard case .signedOut = mode else { return }
        }
        isRestoringSession = true
        // Under way for the whole process, so no window changes the configuration while
        // this restore reads it (A2, R1-2).
        signIns.began()
        defer { signIns.finished() }

        guard let account = await auth.restoreSession() else {
            // Microsoft said at the restore that the session has ended, or that the account
            // is disabled or gone: the same as the check in use would have (CAE-PLAN.md).
            if let standing = await auth.lastSessionStanding, standing.endsTheSession {
                await act(on: standing, for: nil)
            } else if Task.isCancelled {
                // Nobody found because this task was cancelled while it asked, not because
                // anyone refused: a call waiting on this one restores in its place.
                restoreCutShort = true
            }
            // Or said so while the app was not in front: to the background check, the
            // watch's background launch, or a request cancelled in flight, which ended the
            // session there and kept the answer. Acted on now, once (fix 5a).
            await actOnRecordedEnd(for: nil)
            return
        }
        // The same, for a launch that still found the person to restore: the session ends
        // before any screen loads, and an erase follows for a disabled or deleted account.
        if await actOnRecordedEnd(for: account) { return }
        // The restore asked Microsoft just now.
        lastSessionCheck = Date()
        if let refusal = await refuseIfOutsidePin(account, auth: auth, justSignedIn: false) {
            signInError = refusal
            return
        }
        // The sign-in manager restores a session under the organization's own app
        // registrations only once they passed the checks at a sign-in (A5b); what those found
        // of the write app still holds.
        writeAppNotSetUp = false
        if let organization = registrations.organization, organization.writeClientId != nil,
           registrationChecksPassed.passed(organization) {
            writeAppNotSetUp = !registrationChecksPassed.writeAppChecked(organization)
        }
        let tenant = await auth.operatingTenantId ?? account.tenantId
        operatingTenantId = tenant
        await refreshUpdateWaiting(from: auth)
        await auth.setCombinedWrites(
            WriteRoutes.startingRoute(for: tenant, beforeTheSplit: readsThroughOriginalRegistration), inTenant: tenant)
        noteSessionAssigned(by: "restore", tenant: tenant)
        liveSession = LiveSession(auth: auth, tenantId: tenant, home: account, sessionEnds: sessionEnds, ledger: ledger)
        // Only on the session the manager restored, while it still acts as the person: a
        // session that ended meanwhile, here or in another window, is not shown (R4-2).
        guard goLive(account, now: await auth.currentSession) else {
            endSession(forgetting: false)
            await actOnRecordedEnd(for: nil)
            return
        }
        // A session went live, so a feedback item an erase still owes is given up, as at a
        // sign-in: a later launch with nobody kept cannot remove this session's requests (F7e,
        // review note R1-2). A cache that could not be read at the launch look reaches here.
        feedbackAtLaunch.signedIn()
        // Live: a call waiting on this restore has nothing to do, and need not wait for the
        // rest below, which reaches the network (loop task 41 review, R1-4).
        releaseRestoreWaiters()
        // The restore asked Microsoft through the session check, which read what the read
        // registration holds.
        await refreshReadPermissions(for: account, from: auth)
        AlertsRunner.unpauseAll()
        recomputeEntitlement()
        Task { await settleAllWriteRoutes() }
        Task { await settleAppProtection(for: account) }
        cameToFront()
        await relay.sessionStarted(for: account.id)
        await refreshTenants()
    }

    /// Whether the launch restore is running, the calls waiting for it, and whether it found
    /// nobody only because its task was cancelled.
    @ObservationIgnored private var restoreUnderWay = false
    @ObservationIgnored private var restoreWaiters: [CheckedContinuation<Void, Never>] = []
    @ObservationIgnored private var restoreCutShort = false
    /// Whether this window's launch restore has begun: the first restore waits for a sign-out
    /// finishing in another window, and no later one does (L3 review, R2-2).
    @ObservationIgnored private var launchRestoreBegan = false

    /// The restore under way is over, or has gone live: the calls waiting on it go on.
    private func releaseRestoreWaiters() {
        restoreUnderWay = false
        let waiting = restoreWaiters
        restoreWaiters = []
        for waiter in waiting { waiter.resume() }
    }

    #if DEBUG
    /// Debug builds only, for a console capture of an update launch (loop task 41): when the
    /// launch task starts, and which of the three places assigned a session. No identifier,
    /// account or tenant is written, only whether the organization changed.
    static let sessionLog = Logger(subsystem: "com.kainor.tenantkeep.oncall", category: "session")
    private static var launchTasksStarted = 0

    static func noteLaunchTask() {
        launchTasksStarted += 1
        sessionLog.notice("launch task started, number \(launchTasksStarted, privacy: .public)")
    }
    #endif

    /// Debug builds only: a line naming which place is about to assign `liveSession`, and
    /// whether the organization is the one the session before it was for.
    private func noteSessionAssigned(by site: String, tenant: String) {
        #if DEBUG
        let change: String
        if let before = liveSession {
            change = before.tenantId.lowercased() == tenant.lowercased() ? "same tenant" : "tenant changed"
        } else {
            change = "no session before"
        }
        Self.sessionLog.notice("liveSession assigned by \(site, privacy: .public): \(change, privacy: .public)")
        #endif
    }

    /// The organization pinned the app to its own tenant: an account from any other is
    /// signed straight back out, with the reason, before any screen loads its data. One
    /// that has just signed in is refused as a sign-in, and one restored at launch as a
    /// restore, which leaves what Microsoft's end keeps and the customers waiting to move as
    /// they were before it (fix 7, and Q3).
    private func refuseIfOutsidePin(_ account: AdminAccount, auth: any AppSignIn,
                                    justSignedIn: Bool) async -> String? {
        guard let pin = ManagedConfigStore.read().tenantPin, account.tenantId.lowercased() != pin else { return nil }
        if justSignedIn {
            try? await auth.refuseSignIn(account: account)
        } else {
            try? await auth.refuseRestore(account: account)
        }
        return "Your organization has set TenantKeep to work only with its own Microsoft tenant. Sign in with your work account there."
    }

    func signIn() async {
        // A sign-out still finishing, here or in another window, is waited for: it ends the
        // session it began on when it has finished, and a sign-in that finished first could be
        // what it ended (L3). The sign-in screen says "Signing out…" meanwhile.
        await signOuts.waitForAll()
        // Microsoft's end of a session, kept by a request while the app was not in front
        // and not yet acted on: acted on first, since the person tapping Sign in is the app
        // in front, so the sign-in screen says why and a disabled or deleted account is
        // erased before anyone signs in (this fix's first review, R1-6). The next tap signs
        // in.
        if await actOnRecordedEnd(for: nil) { return }
        // A change of the organization's managed configuration not yet in use is put in use
        // first, so the sign-in goes through the app the organization chose (A3). Refused,
        // the sign-in goes through the source in use.
        if registrations != wantedRegistrations { await settleRegistrations() }
        guard let auth else { return }
        isSigningIn = true
        signInError = nil
        consentState = nil
        defer { isSigningIn = false }
        // Open for the whole process, so no window changes the configuration while this
        // sign-in reads it (A2, R1-2).
        signIns.began()
        defer { signIns.finished() }
        // The session in the process when the sign-in began, to say why if it ends while
        // Microsoft's sign-in is open (R2-4).
        let began = ledger.ended

        do {
            // With one token for whoever turned Instant alerts on here, asked before their
            // sign-in is removed: only theirs removes this phone from the alert service for
            // their organization, should this be someone else (Q12).
            let signedIn = try await auth.signIn(handingOver: [InstantAlertsScope.register],
                                                 from: relay.registrant)
            // A sign-out that began while Microsoft's sign-in was open, here or in another
            // window, is waited for too, before anything goes live (L3, R1-1). A sign-in does
            // not end a session in the ledger, so that sign-out cannot tell this sign-in from
            // the session it began on, and its end removes every account. Once it has
            // finished, the manager acts as nobody, the window does not go live, and the
            // sign-in screen says the sign-in was overtaken (`goLive`, below).
            //
            // Not closed after this wait, on purpose (L3 review, R2-1): a Sign out tapped in
            // another iPad window just after this point finds this sign-in's session as the
            // process's, so the new sign-in goes live here and that sign-out then ends it, as
            // it would end a session that began a moment before the tap. Waiting again before
            // going live would only move the same moment later.
            await signOuts.waitForAll()
            // Microsoft's sign-in completed. Under a configuration other than the one the
            // record names, nothing has passed for it yet, so the record is cleared now: no
            // sign-in manager restores the session this sign-in began, or asks for a token
            // through its write app, until its checks pass. Under the same configuration the
            // pass stands until a check fails, so a sign-in cancelled or still open in another
            // iPad window takes nothing from a window already signed in (A5c item 4, A5b R1-6
            // and R2-1).
            clearChecksPassedUnlessFor(registrations)
            let account = signedIn.account
            if let refusal = await refuseIfOutsidePin(account, auth: auth, justSignedIn: true) {
                signInError = refusal
                // No session starts, so the hand-over a session start makes is made here, as
                // for a sign-in the registration checks refuse: whoever turned Instant alerts
                // on here has them turned off with their own token (A5d item 2).
                if let earlierToken = signedIn.earlierToken { await relay.turnOff(with: earlierToken) }
                return
            }
            // Under the organization's own app registrations, the checks, before anything
            // reads Graph: no session, module, approval lookup or Instant alerts until they
            // pass. Refused, the person is signed out and the sign-in screen says why (A5b).
            guard await passRegistrationChecks(for: account, auth: auth, earlierToken: signedIn.earlierToken) else { return }
            let tenant = await auth.operatingTenantId ?? account.tenantId
            operatingTenantId = tenant
            await auth.setCombinedWrites(WriteRoutes.startingRoute(for: tenant, beforeTheSplit: false), inTenant: tenant)
            updateWaiting = nil
            customersWaitingToMove = []
            noteSessionAssigned(by: "sign-in", tenant: tenant)
            liveSession = LiveSession(auth: auth, tenantId: tenant, home: account, sessionEnds: sessionEnds, ledger: ledger)
            // Only while the manager still acts as the person who signed in: another window
            // can sign out, or Microsoft end the session, before this one goes live (R4-2).
            guard goLive(account, now: await auth.currentSession) else {
                endSession(forgetting: false)
                await signInOvertaken(since: began)
                return
            }
            // A new session: a feedback item an erase still owes is no longer removed at a
            // later launch, which would take this session's requests with it (F7e).
            feedbackAtLaunch.signedIn()
            await refreshReadPermissions(for: account, from: auth)
            AlertsRunner.unpauseAll()
            recomputeEntitlement()
            Task { await settleAllWriteRoutes() }
            Task { await settleAppProtection(for: account) }
            // Signed in just now, so the first check is ten minutes away.
            lastSessionCheck = Date()
            cameToFront()
            await relay.sessionStarted(for: account.id, earlierToken: signedIn.earlierToken)
        } catch let error as AuthError {
            // What is recorded for each, consent, a decline, a cancel, another organization,
            // an overtaken sign-in, and any other failure by what it was with the URL system's
            // code kept for the sign-in, is decided in one place, `SignInDiagnostics
            // .signInFailure` in DiagnosticsKit, which the Mac menu bar app records through as
            // well (C10c item 2). Here, what the screen says.
            // Consent problems get a recovery path, not just an error (§8).
            if let state = ConsentDiagnostics.state(from: error) {
                consentState = state
                await recordSignInFailure(of: error)
            } else if await wasDeclined(error, by: auth) {
                // An administrator declined on Microsoft's approval page. Said, with the
                // approval link, rather than returned from as a cancel.
                consentState = .declined
                await recordSignInFailure(of: error)
            } else if case .userCancelled = error {
                await recordSignInFailure(of: error)
                return                      // user chose not to continue; not an error
            } else if case .tenantMismatch = error {
                signInError = SignInFailureLine.differentOrganization
                await recordSignInFailure(of: error)
            } else if case .noAccount = error {
                // The sign-in finished after the session it was for had ended: another
                // window signed out, or Microsoft ended the session, while it was open, and
                // what it saved was removed again (`LateAnswer`). Not a lost connection.
                await signInOvertaken(since: began)
                await recordSignInFailure(of: error)
            } else {
                signInError = SignInFailureLine.didNotComplete
                await recordSignInFailure(of: error)
            }
        } catch {
            signInError = SignInFailureLine.didNotComplete
            await recordSignInFailure(of: error)
        }
    }

    /// Whether a failed sign-in ended on Microsoft's approval page declined, read from the
    /// allowlisted detail the sign-in manager kept for this sign-in. The rule is
    /// `SignInFailureLine.wasDeclined(_:kept:)`, shared with the Mac menu bar app so the two
    /// cannot drift (C9).
    private func wasDeclined(_ error: AuthError, by auth: any AppSignIn) async -> Bool {
        SignInFailureLine.wasDeclined(error, kept: await auth.lastAuthFailure)
    }

    /// Records a failed tenant switch, with the MSAL detail behind it.
    ///
    /// This is the compensation for a feature that cannot be tested here. An MSP who cannot
    /// reach a customer tenant has an on-screen explanation from `SwitchFailure`, and if that
    /// is not enough, the support report now carries the AADSTS code, the correlation ID and
    /// whether the broker answered, which is what Microsoft support needs to say why.
    ///
    /// The TARGET TENANT IS DELIBERATELY NOT RECORDED. It identifies one of the MSP's
    /// customers, and a support report is a thing people email. The correlation ID lets
    /// Microsoft find the request, tenant included, without putting a customer's directory
    /// ID in our inbox.
    ///
    /// A failure of the sign-in library with the URL system's code, from the switch's own
    /// requests (a silent probe or the prompt it asked for), is a transport error with that
    /// code (loop task 44).
    private func recordTenantSwitchFailure(_ error: AuthError) async {
        let detail = await auth?.lastAuthFailure
        await DiagnosticsRecorder.shared.record(SignInDiagnostics.tenantSwitchEvent(for: error, detail: detail))
    }

    /// The sign-in's refusals for the diagnostics report: `SignInDiagnostics.outcome(for:)`
    /// in DiagnosticsKit, where the Mac menu bar app can use it too (C10a).
    static func outcome(for error: AuthError) -> DiagnosticOutcome {
        SignInDiagnostics.outcome(for: error)
    }

    /// `SignInDiagnostics.outcome(for:urlErrorCode:)` (C10a).
    static func outcome(for error: AuthError, urlErrorCode: Int?) -> DiagnosticOutcome {
        SignInDiagnostics.outcome(for: error, urlErrorCode: urlErrorCode)
    }

    /// `SignInDiagnostics.urlErrorCode(for:kept:from:)` (C10a).
    static func urlErrorCode(for error: AuthError, kept detail: AuthFailureDetail?, from steps: Set<AuthStep>) -> Int? {
        SignInDiagnostics.urlErrorCode(for: error, kept: detail, from: steps)
    }

    /// `SignInDiagnostics.outcome(ofSignInOrConnection:)` (C10a).
    static func outcome(ofSignInOrConnection error: Error) -> DiagnosticOutcome? {
        SignInDiagnostics.outcome(ofSignInOrConnection: error)
    }

    /// Records a sign-in failure with whatever allowlisted detail MSAL left behind.
    ///
    /// This is the change the broker bug asked for: the user still sees a plain
    /// sentence, but the support report now carries the MSAL code, the AADSTS code, the
    /// correlation ID and whether the broker was in the path, and nothing else, because
    /// `AuthFailureDetail` and `DiagnosticEvent` each refuse anything that is not a number,
    /// a bool, or a string of a fixed shape.
    ///
    /// What `error` is recorded as, with the URL system's code, is
    /// `SignInDiagnostics.signInFailure(_:kept:)`'s (C10c item 2): by what it was, as every
    /// refusal of the sign-in is (loop task 39), and a failure of the sign-in library that came
    /// with the URL system's code, kept by the manager for this sign-in, as a transport error
    /// with that code (loop task 44).
    private func recordSignInFailure(of error: Error) async {
        let detail = await auth?.lastAuthFailure
        await DiagnosticsRecorder.shared.record(SignInDiagnostics.signInFailureEvent(error, kept: detail))
    }

    func signOut() async {
        if case .live(let account) = mode, let auth {
            // The session this sign-out is for, by the process ledger's count, and this
            // window's showing of it (L3). The tail below acts only on that session: one
            // that began after it, in this window or another, is left as it is.
            let session = ledger.ended
            let showing = sessionsShown
            signOutsBegunHere += 1
            let thisSignOut = signOutsBegunHere
            signOuts.began()
            defer { signOuts.finished() }
            // The session's readers stop as sign-out begins, not once the account has gone:
            // a read landing in between found nobody signed in and said a permission was
            // missing (loop task 33's review, R2-2). Instant alerts and app protection, below,
            // use the sign-in, not this connection, and what sign-out erases is unchanged.
            // The shell goes with the connection, in the same turn: while the two below are
            // awaited its screens could only show a read that will not come (C7).
            isSigningOut = true
            liveSession?.end()
            // Before the sign-in goes: unregistering from Instant alerts needs it. Only from
            // a live session: leaving the demo after a sign-in that could not be restored
            // deleted the real alert key and told no one (second review, R2-17).
            await relay.turnOffForSignOut()
            // Before the tokens go: Microsoft's SDK needs one to tell Intune the account left.
            // Only while no later session has begun (L3 review, R2-3): a session that ended
            // meanwhile and was restored again, which happens only when the account's removal
            // failed and left it cached, is that person signed in again, and is not this
            // sign-out's to take out of Intune. Ended with nobody since, Intune is still told.
            if let objectId = account.objectId, !(await laterSession(than: session, in: auth)) {
                await signingOutOfAppProtection(objectId)
            }
            // The manager's sign-out removes every account from every registration. Only
            // while the session it is for is still the process's: one that ended meanwhile
            // (Microsoft's end, a sign-out or an erase in another window) removed the person
            // it ended for, and whoever has signed in since is not this sign-out's to remove.
            // So an account that removal left behind (one cached by 1.0, or a removal that
            // failed) is not swept by this sign-out then; the next sign-out sweeps it (R1-2).
            // A session with the same count is the one being signed out, in whichever window
            // shows it (a window opened meanwhile restores that same session): a sign-in waits
            // for this sign-out before going live, so no sign-in joins it (R1-1).
            if ledger.ended == session {
                try? await auth.signOut(account: account)
            }
            // This window began showing another session meanwhile: it stays (L3). Still
            // signing out only if a later sign-out has begun here on that session (R1-5).
            guard sessionsShown == showing else {
                if signOutsBegunHere == thisSignOut { isSigningOut = false }
                return
            }
            endSession()
            return
        }
        endSession()
    }

    /// Whether `auth` acts as someone in a session that began after `session`, by the
    /// process ledger's count.
    private func laterSession(than session: Int, in auth: any AppSignIn) async -> Bool {
        guard let now = await auth.currentSession else { return false }
        return now.session != session
    }

    /// Tells Microsoft's SDK the account left, at sign-out.
    ///
    /// The SDK is told whether this sign-out is part of a change of app registrations this
    /// window is making, read from this window alone: a sign-out in another window while one
    /// changes is an ordinary one, and keeps nothing (A6c item 3, A6b R1-6).
    private func signingOutOfAppProtection(_ objectId: String) async {
        let changeOfRegistrations = isChangingRegistrations
        #if DEBUG
        if let appProtectionMarkedSigningOutStandIn {
            await appProtectionMarkedSigningOutStandIn(objectId, changeOfRegistrations)
            return
        }
        if let appProtectionSigningOutStandIn {
            await appProtectionSigningOutStandIn(objectId)
            return
        }
        #endif
        await AppProtection.shared.signingOut(objectId: objectId, changeOfRegistrations: changeOfRegistrations)
    }

    // MARK: - the organization's own app registrations (CUSTOM-APP-PLAN.md, A2 and A3)

    /// Where the configuration entered in the app is kept: the app's own UserDefaults. Read
    /// only for what is wanted (`wantedRegistrations`); no request reads it. A test gives its own.
    @ObservationIgnored var registrationStore: any OrganizationRegistrationStoring = OrganizationRegistrationStore.standard
    /// The source every request uses, which the sign-in managers read too (A3, item 4). A
    /// test gives its own.
    @ObservationIgnored var registrationsInUse: RegistrationsInUse = .standard
    /// What the organization's managed configuration says (the `signIn.` keys). A test
    /// stands in for it.
    @ObservationIgnored var managedSignIn: () -> ManagedSignIn = { ManagedConfigStore.managedSignIn() }
    /// The token requests the process has with Microsoft, which a change waits for (A3,
    /// item 5). A test gives its own.
    @ObservationIgnored var tokenRequests: TokenRequestsInFlight = .process
    /// How long a change waits for them before it is refused. A test makes it short.
    @ObservationIgnored var tokenRequestsLimit: Duration = .seconds(20)

    /// Whose app registrations this device signs in through now: the organization's own, or
    /// Kainor's. The one the sign-in manager reads for every request (`RegistrationsInUse`),
    /// named by every approval link and approval lookup here.
    var registrations: RegistrationSource {
        #if DEBUG
        if let registrationsReadStandIn { return registrationsReadStandIn() }
        #endif
        return registrationsInUse.source
    }

    #if DEBUG
    /// Each read of `registrations`, for a test that changes the answer from one read to the
    /// next, to show a screen decides on one read (A5d item 6). Nil everywhere else.
    @ObservationIgnored var registrationsReadStandIn: (() -> RegistrationSource)?
    #endif

    /// Whose app registrations the configuration asks for: the managed configuration while
    /// any `signIn.` key is set, otherwise the configuration entered in the app, otherwise
    /// Kainor's. It becomes `registrations` once the app has signed out and emptied every
    /// cache (`settleRegistrations`).
    var wantedRegistrations: RegistrationSource {
        .choosing(managed: managedSignIn(), entered: registrationStore.load())
    }

    /// The app channel's `signIn.` keys kept through an unenrolment (`AppChannelKeep`):
    /// whether they alone set the registrations now, and the end of their keeping, which a
    /// change made in the app runs (A6c item 1). The app's own defaults; a test gives its own.
    @ObservationIgnored var keptSignIn = KeptSignInKeys.standard

    /// True while the organization's managed configuration sets any `signIn.` key that a
    /// policy delivers now: the configuration entered in the app is not used and cannot be
    /// changed (A4 shows it). Keys only kept through an unenrolment do not lock it (A6c item
    /// 1), so wrong ones that came only in a managed apps policy can be replaced here.
    var registrationLocked: Bool { managedSignIn().locks && !keptSignIn.onlyKept() }

    /// Puts `registration`, entered in the app, in place of the configuration kept on this
    /// device, or clears it with nil, so the next sign-in goes through it.
    ///
    /// Signs out first, as the sign-out button does, waits for every token request still
    /// with Microsoft, and then empties every registration's cache and the sign-in cache's
    /// Keychain group, as an organization's erase does (`forgetEveryone`), whether or not
    /// anyone is shown as signed in (`changeRegistrations`). Nothing changes, and nobody is
    /// signed out, when `registration` is what is kept already and in use.
    ///
    /// Refused, with nothing changed, while the organization's managed configuration sets
    /// the `signIn.` keys (A3) through a policy that delivers them now
    /// (`registrationLocked`), and for a managed configuration, which is read from the
    /// management channel and never kept. Otherwise refused as `changeRegistrations` says.
    /// Made while keys only kept through an unenrolment set the registrations, it ends their
    /// keeping (A6c item 1).
    /// Returns whether the configuration kept is now `registration`.
    @discardableResult
    func useOrganizationRegistration(_ registration: OrganizationRegistration?) async -> Bool {
        await changeOrganizationRegistration(registration) == .changed
    }

    /// `useOrganizationRegistration`, answering why when it is refused and whether this
    /// window was signed out before it was, for the confirmation screen and Settings' way
    /// back (A4, from A2 R2-3 and R3-1).
    func changeOrganizationRegistration(_ registration: OrganizationRegistration?) async -> RegistrationChangeAnswer {
        // Demo data never reaches the store (A4): nothing to sign out, and nothing kept.
        if case .demo = mode { return .refused(.demo, signedOut: false) }
        guard registration?.origin != .managedConfiguration, !registrationLocked else {
            return .refused(.managed, signedOut: false)
        }
        // Read before the change's own sign-out, which keeps whatever app channel keys are
        // held then: after it, keys a policy delivered during the change look only kept too
        // (A6c R1-1).
        let onlyKeptBefore = keptSignIn.onlyKept()
        let managedBefore = managedSignIn()
        // With keys only kept setting the registrations, what is wanted is theirs until the
        // change ends their keeping, so nothing is taken as made already.
        if registrationStore.load() == registration, registrations == wantedRegistrations, !onlyKeptBefore {
            clearRegistrationRefusal()
            return .changed
        }
        let answer = await changeRegistrations(duringOwnRestore: false) {
            // The keeping ends only for the very keys that were only kept before the change
            // began. Managed keys that arrived during the change lock the setting, kept by
            // the change's own sign-out or not: nothing is kept.
            let endsKeeping = onlyKeptBefore && self.keptSignIn.onlyKept() && self.managedSignIn() == managedBefore
            guard !self.managedSignIn().locks || endsKeeping else { return .managed }
            if let registration {
                guard self.registrationStore.save(registration) else { return .notSaved }
            } else {
                self.registrationStore.clear()
            }
            // Keys only kept through an unenrolment set the registrations until now: their
            // keeping ends, so the change made here is the one used (A6c item 1).
            if endsKeeping { self.keptSignIn.end() }
            self.registrationsInUse.adopt(self.wantedRegistrations)
            return nil
        }.answer
        // Refused after this window's person was signed out for it: the screen that asked
        // (Settings in the live shell) went with the sign-out, so the sign-in screen says
        // why, until the next sign-in or a later change that is made clears it (A4 R2-1, R3-1).
        if case .refused(_, signedOut: true) = answer, let sentence = answer.sentence { showRegistrationRefusal(sentence) }
        if answer == .changed { clearRegistrationRefusal() }
        return answer
    }

    /// The refusal of a change of app registrations the sign-in screen is saying, if any:
    /// a later change that is made takes it away, and nothing else (A4 R3-1).
    @ObservationIgnored private var registrationRefusalShown: String?

    private func showRegistrationRefusal(_ sentence: String) {
        signInError = sentence
        registrationRefusalShown = sentence
    }

    /// A change of app registrations was made, or none is needed any more: the sign-in
    /// screen stops saying an earlier one was not, and keeps any other reason it gives.
    private func clearRegistrationRefusal() {
        if let shown = registrationRefusalShown, signInError == shown { signInError = nil }
        registrationRefusalShown = nil
    }

    /// Brings the source in use to the one wanted, when they differ: when the organization's
    /// managed configuration has set, changed or removed the `signIn.` keys since the source
    /// in use was adopted (A3, item 2). Removing them returns to what the app had saved.
    /// Signs out first, by the same rule as a change entered in the app
    /// (`changeRegistrations`); until it can, every request keeps the source in use, so a
    /// session never moves to another app's client under it.
    ///
    /// Run by the launch restore before it restores, by a sign-in before it asks Microsoft,
    /// and whenever the app's defaults change while it runs, which is how a new managed
    /// configuration arrives. True when the source in use is now the one wanted.
    @discardableResult
    func settleRegistrations() async -> Bool {
        await settleRegistrations(duringOwnRestore: false)
    }

    private func settleRegistrations(duringOwnRestore: Bool) async -> Bool {
        guard registrations != wantedRegistrations else { return true }
        guard !settlingRegistrations else { return false }
        settlingRegistrations = true
        defer { settlingRegistrations = false }
        // At the launch restore nobody is shown as signed in yet, but the sign-in kept from
        // the last launch is a person signed in all the same: whether one is kept is read
        // before the change empties the caches, and again after (A4 R1-1).
        let keptBefore = duringOwnRestore ? await auth?.keepsAnyone ?? false : false
        let (answer, signedOut) = await changeRegistrations(duringOwnRestore: duringOwnRestore) {
            self.registrationsInUse.adopt(self.wantedRegistrations)
            return nil
        }
        let keptSignInEnded = keptBefore ? !(await auth?.keepsAnyone ?? true) : false
        // Made after an earlier change was refused once the person was signed out for it:
        // the sign-in screen no longer says that one was not made, and still says why they
        // were signed out (A4 R3-1).
        if answer == .changed, let shown = registrationRefusalShown, signInError == shown {
            signInError = RegistrationChangeAnswer.managedChangeSignedOut(refused: nil)
        }
        if answer == .changed { registrationRefusalShown = nil }
        // A change the organization's configuration asked for that signed this window's
        // person out, or ended the sign-in the launch restore would have restored, says so on
        // the sign-in screen, once: the next sign-in clears it (A4, from A3 R1-3). Refused
        // after that, it says that too, and why.
        if signedOut || keptSignInEnded {
            switch answer {
            case .changed:
                signInError = RegistrationChangeAnswer.managedChangeSignedOut(refused: nil)
            case .refused(let refusal, _):
                showRegistrationRefusal(RegistrationChangeAnswer.managedChangeSignedOut(refused: refusal))
            }
        }
        return answer == .changed
    }

    @ObservationIgnored private var settlingRegistrations = false
    @ObservationIgnored private var managedSignInObserver: ObserverToken?

    /// Settles the source when the organization's managed configuration changes while the
    /// app runs: iOS writes it into the app's defaults, and so does the app for Intune's app
    /// channel (`ManagedConfigStore`). The observer goes with the window.
    func observeManagedSignIn() {
        guard managedSignInObserver == nil else { return }
        managedSignInObserver = ObserverToken(NotificationCenter.default.addObserver(
            forName: UserDefaults.didChangeNotification, object: nil, queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in
                guard let self, !self.isRestoringSession, self.registrations != self.wantedRegistrations else { return }
                await self.settleRegistrations()
            }
        })
    }

    /// The change itself, shared by a change entered in the app and one the managed
    /// configuration asks for: signs out first, waits for every token request still with
    /// Microsoft, empties every cache, and then runs `commit`, which keeps and adopts the new
    /// configuration, with no suspension after the last check.
    ///
    /// MSAL keeps its cache per client ID, and every sign-out, sweep and restore afterwards
    /// resolves each registration through the new configuration only: an account left in
    /// the old one's clients (a restore that failed without Microsoft ending the session, a
    /// removal that failed) could not be signed out from then on, and would come back if the
    /// configuration were changed back (A2 R1-1). A token request still with Microsoft would
    /// save the old app's tokens after the caches are emptied (A2 R1-5): MSAL gives no way to
    /// stop one, so the change waits for each to come back, and is refused if one is still
    /// out after the wait or began during the emptying.
    ///
    /// Refused, with nothing changed, while this window's launch restore has not answered
    /// (unless this is that restore, `duringOwnRestore`), or while a sign-in is open or a
    /// restore is under way in any window. Refused after the sign-out, with the configuration
    /// unchanged, when anyone is still signed in in the process (another window's session,
    /// the background check's restore), when a sign-in or a sign-out began meanwhile, when a
    /// token request is still out, or when the caches could not all be emptied.
    ///
    /// `commit` answers nil when it kept and adopted the configuration, or why it did not.
    /// The answer says why a change was refused, and `signedOut` whether this window's person
    /// was signed out for it, made or refused (A4, from A2 R2-3 and R3-1): the screens say
    /// both. Each change keeps its own, so two that overlap in one window cannot answer with
    /// each other's (A4 R1-4).
    private func changeRegistrations(duringOwnRestore: Bool, commit: () -> RegistrationChangeRefusal?)
        async -> (answer: RegistrationChangeAnswer, signedOut: Bool) {
        changesUnderWay += 1
        defer { changesUnderWay -= 1 }
        // Before signing anyone out: a sign-in open or a restore under way in any window
        // refuses the change, so nobody is signed out for a change that is then refused.
        await signOuts.waitForAll()
        guard let auth else { return (.refused(.unavailable, signedOut: false), false) }
        guard !signIns.isUnderWay else { return (.refused(.underWay, signedOut: false), false) }
        var signedOut = false
        if case .live = mode {
            signedOut = true
            await signOut()
        }
        return (await emptyAndCommit(auth: auth, duringOwnRestore: duringOwnRestore,
                                     signedOut: signedOut, commit: commit), signedOut)
    }

    /// The rest of `changeRegistrations`, once this window's person, if any, is signed out.
    private func emptyAndCommit(auth: any AppSignIn, duringOwnRestore: Bool, signedOut: Bool,
                                commit: () -> RegistrationChangeRefusal?) async -> RegistrationChangeAnswer {
        // Checked after each wait, with no suspension between the last check and the commit,
        // so nothing that reads the configuration begins in between (R1-2).
        if let why = whyNotNobodyAndNothingUnderWay(duringOwnRestore: duringOwnRestore) {
            return .refused(why, signedOut: signedOut)
        }
        guard await tokenRequests.waitUntilNone(within: tokenRequestsLimit) else {
            return .refused(.requestsStillOut, signedOut: signedOut)
        }
        if let why = whyNotNobodyAndNothingUnderWay(duringOwnRestore: duringOwnRestore) {
            return .refused(why, signedOut: signedOut)
        }
        guard await auth.forgetEveryone() else { return .refused(.cachesNotEmptied, signedOut: signedOut) }
        guard tokenRequests.isEmpty else { return .refused(.requestsStillOut, signedOut: signedOut) }
        if let why = whyNotNobodyAndNothingUnderWay(duringOwnRestore: duringOwnRestore) {
            return .refused(why, signedOut: signedOut)
        }
        // Adopted with nobody signed in under it. Under the organization's own app
        // registrations, until a sign-in through them passes its checks, the
        // background check finds nobody (`SessionAuth.forCheck` answers `noAccount`) and
        // posts its usual notice that a sign-in is needed, once for each organization it
        // watches, which it then pauses until the next sign-in with the app open. That is
        // left as it is, on purpose (A5d item 5): nobody is signed in, the notice is true,
        // and holding it until a sign-in was attempted would keep a check quiet that cannot
        // run.
        if let why = commit() { return .refused(why, signedOut: signedOut) }
        registrationChanges += 1
        return .changed
    }

    /// True from the start of a change of app registrations to its end, in this window: the
    /// sign-in screen shows progress meanwhile, since a change can wait up to
    /// `tokenRequestsLimit` for Microsoft (A4, from A3 R2-3). True until the last of two
    /// overlapping changes ends, not the first (A4 R1-4).
    var isChangingRegistrations: Bool { changesUnderWay > 0 }
    private var changesUnderWay = 0
    /// Counts the changes this window committed, so a screen that shows whose registrations
    /// are in use is drawn again after one (`registrationsShown`).
    private(set) var registrationChanges = 0
    /// `registrations`, read so that a screen showing it is drawn again after a change here.
    var registrationsShown: RegistrationSource {
        _ = registrationChanges
        return registrations
    }

    // MARK: - the checks on the organization's own app registrations (A5b)

    /// The checks a sign-in through the organization's own app registrations must pass
    /// before anything reads Graph: the organization's configuration, the tenant pin, the
    /// person just signed in, and the sign-in manager. The real ones (`checkRegistrations`)
    /// everywhere but the app's tests' windows made with a stand-in for the sign-in manager,
    /// whose tokens are not Microsoft's: those pass unless a test runs the real ones here.
    @ObservationIgnored var registrationChecks: @MainActor (OrganizationRegistration, String?, AdminAccount, any AppSignIn) async
        -> RegistrationCheckResult = { organization, pin, account, auth in
            await AppRootModel.checkRegistrations(organization, tenantPin: pin, account: account, auth: auth)
        }
    /// Which configuration passed them at the last sign-in, which every sign-in manager reads
    /// before it restores a session or asks for a token through the write app. The app's
    /// own; a test gives its own.
    @ObservationIgnored var registrationChecksPassed: RegistrationChecksPassed = .standard
    /// The organization's write app has no service principal in its tenant yet, as the
    /// checks found at this session's sign-in: the write switches say so, and nothing signs
    /// into it (A5 R1-2). False out of a session, and with Kainor's registrations.
    private(set) var writeAppNotSetUp = false

    /// What the write switches say while the organization's write app is not set up, or nil.
    var writeAppNote: String? {
        writeAppNotSetUp ? RegistrationCheckResult.writeAppNotSetUpLine : nil
    }

    /// The real checks, through the person's own organization's read app: the read app's
    /// token through the sign-in manager, and the reads through a Graph client of their own
    /// on `session`, ended when they are done. Every read is recorded in diagnostics, as the
    /// session's are.
    static func checkRegistrations(_ organization: OrganizationRegistration, tenantPin: String?, account: AdminAccount,
                                   auth: any AppSignIn, session: URLSession? = nil,
                                   ledger: SharedSessionLedger = .process,
                                   sessionEnds: SessionEndRecord = .standard) async -> RegistrationCheckResult {
        let connection = SessionConnection(session ?? GraphClient.makeSession())
        defer { connection.end() }
        let checks = RegistrationChecks(auth: SessionPinnedAuth(base: auth, tenantId: account.tenantId)) { watched in
            GraphClient(auth: watched, connection: connection, observer: { record in
                Task { await DiagnosticsRecorder.shared.record(GraphDiagnostics.event(for: record)) }
            }, ledger: ledger, sessionEnds: sessionEnds)
        }
        return await checks.afterSignIn(organization, tenantPin: tenantPin)
    }

    /// After a sign-in, before anything reads Graph: under the organization's own app
    /// registrations, the checks. Passed, it is recorded, so a later launch may restore the
    /// session and the write app is used only once found set up. Refused, the person is
    /// signed out as the organization's tenant pin signs them out, every sign-in cache is
    /// emptied (A2's rule), the sign-in screen says why, and the kind is recorded in
    /// diagnostics. True when the sign-in may go on. Always true with Kainor's.
    ///
    /// A refusal clears the record of a pass, whichever configuration it named: a check has
    /// failed, so nothing is restored or asked through the write app until a sign-in passes.
    ///
    /// `earlierToken` is the token the sign-in asked for whoever turned Instant alerts on here,
    /// before it removed their sign-in (Q12). A refused sign-in does not start a session, so
    /// the hand-over a session start makes (`RelayCoordinator.sessionStarted`) is made here
    /// instead: their Instant alerts are turned off with their own token, as they would have
    /// been had the checks passed, rather than the token being dropped and their
    /// organization's alerts left arriving on a phone they are no longer signed in on (A5c
    /// item 6, from A5b R1-8).
    private func passRegistrationChecks(for account: AdminAccount, auth: any AppSignIn,
                                        earlierToken: String? = nil) async -> Bool {
        writeAppNotSetUp = false
        guard let organization = registrations.organization else { return true }
        let result = await registrationChecks(organization, ManagedConfigStore.read().tenantPin, account, auth)
        switch result {
        case .passed(let notSetUp):
            registrationChecksPassed.record(organization, writeAppSetUp: organization.writeClientId != nil && !notSetUp)
            writeAppNotSetUp = organization.writeClientId != nil && notSetUp
            return true
        case .refused(let refusal):
            registrationChecksPassed.clear()
            try? await auth.refuseSignIn(account: account)
            _ = await auth.forgetEveryone()
            signInError = refusal.line
            await DiagnosticsRecorder.shared.record(SignInDiagnostics.registrationRefusedEvent(refusal))
            if let earlierToken { await relay.turnOff(with: earlierToken) }
            return false
        }
    }

    /// Clears the record of a pass unless it is for `source`'s configuration, exactly as it
    /// is. With Kainor's registrations nothing is checked, and the record is cleared too.
    private func clearChecksPassedUnlessFor(_ source: RegistrationSource) {
        if let organization = source.organization, registrationChecksPassed.passed(organization) { return }
        registrationChecksPassed.clear()
    }

    /// The read approval link the screens offer: the sign-in screen, the tour's last page
    /// and the signed-in notice of a missing read. None under the organization's own app
    /// registrations (A4 R1-5, A5b R1-2). Microsoft's approval page returns to Kainor's web
    /// address, which the organization's apps do not list, and whether it would take the
    /// app's own sign-in address instead cannot be shown without a tenant. So the sign-in
    /// screen says the organization's administrator grants consent in the Entra admin center.
    /// Settings' Update Waiting link is not given it: that section shows only for an install
    /// from before the split, which never applies under the organization's own.
    var readApprovalURL: URL? {
        signInApproval.link
    }

    /// What the sign-in screen shows of whose app registrations are in use and of the read
    /// approval link, decided on one reading of the source in use, so the two cannot
    /// disagree, while a managed change waits or at any other time (A5c item 6, from A5b
    /// R1-8): the organization's own and no link, or Kainor's and its link.
    var signInApproval: (organization: OrganizationRegistration?, link: URL?) {
        let source = registrationsShown
        if let organization = source.organization { return (organization, nil) }
        return (nil, AdminConsentLink.url(registration: .read, tenant: signedInTenantId, source: source))
    }

    /// Why `nobodyAndNothingUnderWay` does not hold, or nil when it does: someone acting as
    /// a person in the process (this window, another one, or the background check's
    /// restore), or a sign-in, restore or sign-out under way.
    private func whyNotNobodyAndNothingUnderWay(duringOwnRestore: Bool) -> RegistrationChangeRefusal? {
        if nobodyAndNothingUnderWay(duringOwnRestore: duringOwnRestore) { return nil }
        if case .live = mode { return .someoneSignedIn }
        return ledger.anyoneActs ? .someoneSignedIn : .underWay
    }

    /// Nobody is signed in anywhere in the process, by the ledger every sign-in manager
    /// shares, this window is not live, and no sign-in, restore or sign-out is under way in
    /// any window: what a change of configuration needs before and after emptying the caches.
    /// "Nobody is signed in" is that no manager acts as anyone (`anyoneActs`), not that the
    /// ledger names nobody: a restore that failed without Microsoft ending the session lets go
    /// of its person and leaves the ledger naming them, and the change must still go through
    /// then, since that cached account is what it empties (R2-1). `duringOwnRestore` is this
    /// window's launch restore settling the source before it restores anyone.
    private func nobodyAndNothingUnderWay(duringOwnRestore: Bool) -> Bool {
        if case .live = mode { return false }
        return !ledger.anyoneActs && !signIns.isUnderWay && !signOuts.isFinishing
            && (duringOwnRestore || !isRestoringSession)
    }

    /// The app's side of nobody being signed in. Shared by sign-out, by an organization's
    /// order to remove its data, and by Microsoft ending the session, so they cannot leave
    /// different things behind on screen. `forgetting` false keeps what is on disk, the
    /// saved searches, as a sign-in that has expired does.
    private func endSession(forgetting: Bool = true) {
        // Leaving the demo ends no session in the ledger, which is what lets a kept Send
        // Feedback draft go at every other session end (`UnansweredFeedback`), so the shelf is
        // told here: every draft kept in this window is let go, and a demo send's token kept in
        // the Keychain item for a relaunch is removed with it (F3d item 1, W2 items 5 and 11,
        // F7e).
        if mode == .demo { feedbackShelf.demoLeft(in: feedbackWindow) }
        sessionCheck?.cancel()
        sessionCheck = nil
        isSigningOut = false
        // Tenant-scoped data must not survive an account change (§7). Dropping the session
        // drops every service's cache with it.
        liveSession = nil
        operatingTenantId = nil
        updateWaiting = nil
        customersWaitingToMove = []
        demoCustomer = .contoso
        if forgetting { savedSearches.clear() }
        pendingSearch = nil
        mode = .signedOut
        consentState = nil
        readPermissions = .unknown
        readApprovalDismissed = false
        writeAppNotSetUp = false
        recomputeEntitlement()
    }

    // MARK: - the session check (CAE-PLAN.md, decisions 2 and 3)

    /// The loop that asks Microsoft every ten minutes while the app is in front.
    @ObservationIgnored private var sessionCheck: Task<Void, Never>?
    @ObservationIgnored private var lastSessionCheck: Date?

    /// Where Microsoft's end of a session is kept, by whichever request heard it: in front,
    /// at the restore, in the background check or the watch's background launch, or a
    /// request cancelled in flight (`SessionEndRecord`, fix 5a). The app acts on it once,
    /// the next time it is in front.
    let sessionEnds: SessionEndRecord
    /// The process's one ledger, which every sign-in manager ends its sessions in, and
    /// whose count says which session this window is showing.
    let ledger: SharedSessionLedger
    /// Instant alerts: given the session's setup, told of each session that begins, turned
    /// off at sign-out, and told when Microsoft ended the session (`act`). The app's one
    /// coordinator; a test gives its own.
    @ObservationIgnored private let relay: RelayCoordinator
    @ObservationIgnored private var sessionEndObserver: ObserverToken?
    /// The session this window began showing, by the ledger's count: a window can then tell
    /// Microsoft's end of it, heard by any manager in the process, from a sign-out elsewhere.
    @ObservationIgnored private(set) var showingSession = 0
    /// How many sessions this window has begun showing: a sign-out's tail leaves the window
    /// as it is when it has begun showing another since the sign-out began (L3).
    @ObservationIgnored private var sessionsShown = 0
    /// How many sign-outs this window has begun: one whose session was replaced meanwhile
    /// clears "Signing out…" only when no later one has begun here (L3, R1-5).
    @ObservationIgnored private var signOutsBegunHere = 0
    /// The sign-outs finishing in the process, which a sign-in waits for (L3). The process's
    /// own; a test gives its own.
    let signOuts: SignOutsUnderWay
    /// The sign-ins and restores under way in the process, which a change of the
    /// organization's app registrations waits out by refusing (A2, R1-2). The process's own;
    /// a test gives its own.
    let signIns: SignInsUnderWay
    /// Whether this window has said why Microsoft ended the session, since it last began
    /// showing one: so a window that did not act on the end says why once (R3-2), and none
    /// says it twice.
    @ObservationIgnored private var saidWhy = false

    #if DEBUG
    /// The app's own tests stand in for the erase here, so a test never erases the copy of
    /// the app on the simulator it runs in; the window's session still ends, as it does
    /// after a real erase. Nil everywhere else; not in a release build.
    @ObservationIgnored var eraseStandIn: (@MainActor () async -> Bool)?
    /// The stores the erase runs over, in place of the app's own (`appsOwn`), given the
    /// window's sign-in step: a test builds them with `OrganizationErase.over` on stores of
    /// its own, so the window's erase itself runs (F3b). Nil everywhere else.
    @ObservationIgnored var eraseStoresStandIn: ((@escaping @MainActor () async -> Bool) -> OrganizationErase)?
    /// Microsoft's SDK told the account left at sign-out: a test stands in for it, and sees
    /// whom it was told of. Nil everywhere else.
    @ObservationIgnored var appProtectionSigningOutStandIn: (@MainActor (String) async -> Void)?
    /// The same, also seeing whether the SDK was told the sign-out is part of this window's
    /// change of app registrations (A6c item 3). Used before the one above when both are set.
    /// Nil everywhere else.
    @ObservationIgnored var appProtectionMarkedSigningOutStandIn: (@MainActor (String, Bool) async -> Void)?
    /// And for whether the app is in front, which a test host always is.
    @ObservationIgnored var inFrontStandIn: (@MainActor () -> Bool)?
    /// How many of the session check's answers have come back to this window and been
    /// dealt with, acted on or not: a test waits for it before it looks at what was done.
    @ObservationIgnored private(set) var sessionChecksAnswered = 0
    /// The organization's approvals and the person's active roles, as the group-changes
    /// switch reads them (R1b): a test stands in for each, and nil from one is "cannot be
    /// read". Nil here, the app reads them.
    @ObservationIgnored var approvalsStandIn: (@MainActor () async -> [AppRegistration: Set<String>]?)?
    @ObservationIgnored var activeRolesStandIn: (@MainActor () async -> Set<String>?)?
    /// The customer list's store: a test stands in, so it never reads or writes the
    /// simulator's Keychain item. Nil here, the app uses the Keychain.
    @ObservationIgnored var tenantStoreStandIn: (any TenantStoring)?
    #endif

    init(sessionEnds: SessionEndRecord = .standard, ledger: SharedSessionLedger = .process, relay: RelayCoordinator? = nil,
         signOuts: SignOutsUnderWay? = nil, signIns: SignInsUnderWay? = nil) {
        self.sessionEnds = sessionEnds
        self.ledger = ledger
        self.relay = relay ?? .shared
        self.signOuts = signOuts ?? .process
        self.signIns = signIns ?? .process
    }

    /// iOS discarded the scenes whose sessions are `sessions`: each root model's own
    /// `feedbackShelf`, the one its view records its scene into, is told, once for each shelf
    /// (Z3, from Z2's review, R1-5; until then the delegate told `UnansweredFeedback.shared`,
    /// the same object in the app only because every root's shelf is that one). The shelf
    /// remembers that a view recorded into it, so it is told even when the root model that
    /// recorded is gone by then (Z3, review note R1-1).
    static func scenesDiscarded(_ sessions: [String]) {
        UnansweredFeedback.scenesDiscardedOnEveryShelf(sessions)
    }

    #if DEBUG
    /// A window's root with a stand-in for the sign-in manager (`AppSignIn`), for the app's
    /// own tests. The app never calls it, and `prepare()` makes the sign-in library's own.
    convenience init(sessionEnds: SessionEndRecord, ledger: SharedSessionLedger, relay: RelayCoordinator,
                     signIn: any AppSignIn, signOuts: SignOutsUnderWay? = nil, signIns: SignInsUnderWay? = nil) {
        self.init(sessionEnds: sessionEnds, ledger: ledger, relay: relay, signOuts: signOuts, signIns: signIns)
        auth = signIn
        // A stand-in's tokens are not Microsoft's, so the checks on the organization's own
        // app registrations pass here unless a test runs the real ones
        // (RegistrationChecksWiredTests), and what passed is kept in memory, never in the
        // simulator's defaults.
        registrationChecks = { _, _, _, _ in .passed(writeAppNotSetUp: false) }
        registrationChecksPassed = RegistrationChecksPassed(defaults: nil)
    }
    #endif

    /// The person signed in, while the app is live.
    private var liveAccount: AdminAccount? {
        if case .live(let account) = mode { return account }
        return nil
    }

    /// Whether the app is in front. Nothing is acted on, and nothing erased, from the
    /// background: a background check or the watch's background launch keeps what it heard
    /// for the next time the app is in front.
    private var isInFront: Bool {
        #if DEBUG
        if let inFrontStandIn { return inFrontStandIn() }
        #endif
        return UIApplication.shared.applicationState != .background
    }

    /// This window shows a live session for `account`, from this point in the process.
    /// Someone is signed in again, so an end taken earlier is no longer why a window is
    /// signed out (R3-2).
    ///
    /// `session` is the ledger's count for the session the window's sign-in manager signed
    /// in or restored (`goLive`). The window shows that session or none: one that has ended
    /// since is not shown, and false says so (fix 5a's last review, R4-2). Nil takes the
    /// session going on, as a test's window does.
    @discardableResult
    func beginShowing(_ account: AdminAccount, session: Int? = nil) -> Bool {
        let now = ledger.ended
        if let session, session != now { return false }
        showingSession = now
        sessionsShown += 1
        sessionEnds.sessionBegan()
        saidWhy = false
        mode = .live(account)
        return true
    }

    /// The window goes live for `account` only while its sign-in manager acts as that
    /// person, on the session the manager has: `now` is the manager's `currentSession`,
    /// read just before. Nobody, someone else, or a session that has ended since, and the
    /// window stays as it is, and false says so (R4-2).
    func goLive(_ account: AdminAccount, now: (account: AdminAccount, session: Int)?) -> Bool {
        guard let now, now.account.id == account.id else { return false }
        return beginShowing(account, session: now.session)
    }

    /// What the sign-in screen says when a sign-in in this window finished after the
    /// session it was for had ended: another window signed out, or Microsoft ended the
    /// session, while Microsoft's sign-in was open here (fix 5a's second review, R2-4).
    static let signInOvertakenLine = SignInFailureLine.overtaken(on: .phone)

    /// A sign-in in this window was overtaken by the end of the session it began in,
    /// `began` by the ledger's count. Says what happened: Microsoft's end, acted on here if
    /// nobody has yet, or a sign-out elsewhere. It used to say "Sign-in didn't complete.
    /// Check your connection and try again", which is not the reason (R2-4).
    func signInOvertaken(since began: Int) async {
        signInError = nil
        if await actOnRecordedEnd(for: nil) { return }
        if let microsofts = sessionEnds.answer(endingSession: began) {
            sayWhy(microsofts)
        } else if signInError == nil {
            signInError = Self.signInOvertakenLine
        }
    }

    /// The sign-in screen says why: Microsoft's answer.
    private func sayWhy(_ standing: SessionStanding) {
        signInError = standing.sentence
        saidWhy = true
    }

    /// The app came to the front, or a session began. Microsoft is asked whether the
    /// session still stands, unless it was asked in the last two minutes, and again every
    /// ten minutes until the app goes to the background. The rules and Microsoft's codes
    /// are in AuthKit's `SessionStanding`.
    func cameToFront() {
        sessionCheck?.cancel()
        sessionCheck = Task { [weak self] in
            // Microsoft's end, heard while the app was not in front, is acted on first, once,
            // and then there is no session left to check (fix 5a).
            if await self?.actOnRecordedEnd(for: self?.liveAccount) == true { return }
            await self?.checkSession(unlessWithin: SessionCheck.foregroundGap)
            while !Task.isCancelled {
                try? await Task.sleep(for: .seconds(SessionCheck.interval))
                guard !Task.isCancelled else { return }
                await self?.checkSession(unlessWithin: 0)
            }
        }
    }

    /// The app went to the background: no checks until it is back.
    func wentToBackground() {
        sessionCheck?.cancel()
        sessionCheck = nil
    }

    /// Whether Microsoft is asked now (fix 5b, raised by fix 2's second review). Not while
    /// a sign-in opened in the last ten minutes is open anywhere in the process: coming
    /// back from Authenticator or Microsoft's sign-in sheet would send the refresh token
    /// that sign-in is replacing, which Entra refuses after a revoke, and the check would
    /// end the session the person is renewing. One open longer than that holds nothing
    /// off (R2-1). Not within `gap` of this window's last check, nor of the last sign-in
    /// that finished in the process, from Sign in again or any other, which counts as a
    /// check. The rule is `SessionCheck.isDue`'s, in AuthKit.
    func sessionCheckIsDue(within gap: TimeInterval, now: Date = Date()) -> Bool {
        SessionCheck.isDue(lastCheck: lastSessionCheck, lastSignIn: ledger.lastSignIn,
                           newestOpenSignIn: ledger.newestOpenSignIn, gap: gap, now: now)
    }

    #if DEBUG
    /// The session check as the ten-minute loop asks it, now, for the app's own tests: the
    /// window's last check is forgotten first, so it is due. Not in a release build.
    func runSessionCheckForTests() async {
        lastSessionCheck = nil
        await checkSession(unlessWithin: 0)
    }
    #endif

    private func checkSession(unlessWithin gap: TimeInterval) async {
        #if DEBUG
        // For the measurement in CAE-PLAN.md, step 0: Microsoft Graph's own answer is timed.
        if ProcessInfo.processInfo.arguments.contains("-TenantKeepNoSessionCheck") { return }
        #endif
        guard case .live(let account) = mode, let auth else { return }
        guard sessionCheckIsDue(within: gap) else { return }
        lastSessionCheck = Date()
        let standing = await auth.checkSession()
        #if DEBUG
        defer { sessionChecksAnswered += 1 }
        #endif
        // The person may have signed out, or someone else signed in, while it was out.
        guard isSignedIn(as: account) else { return }
        await act(on: standing, for: account)
        // A session that still stands: what the check heard the read registration holds,
        // so an approval made since takes the banner away within one check.
        guard isSignedIn(as: account) else { return }
        await refreshReadPermissions(for: account, from: auth)
    }

    /// What the app does with Microsoft's answer (CAE-PLAN.md, decision 2). A revoke or a
    /// changed password ends the session: the person's sign-in is removed from every
    /// registration, so no launch restores it (fix 4), and the screens go back to the
    /// sign-in screen. Nothing else is removed, so the same person signing in again finds
    /// their customers, the customers waiting to move, their notification choices and their
    /// searches as they were. Instant alerts stays on, but its daily check-in asks silently,
    /// so it has no sign-in to ask through until the person taps Update on its screen. A
    /// disabled or deleted account is erased, as for an Intune wipe.
    private func act(on standing: SessionStanding, for account: AdminAccount?) async {
        // Never with the app in the background: nothing is erased from a background launch.
        // Never in the demo, which shows no one's session and is left as it is.
        guard standing.endsTheSession, isInFront, mode != .demo else { return }
        // Once in the process, whichever request heard it and whichever window or check
        // gets here first (fix 5a). What the record holds can be the stronger answer, a
        // disabled account another request heard.
        guard let standing = sessionEnds.claim() else {
            // Another window has taken it to act on. If this one was showing the session
            // that ended, it ends with it (this fix's first review, R1-5). Signed out then,
            // or already, restoring or newly opened, it says why too, and erases nothing
            // (R3-2).
            if case .live = mode, await auth?.currentAccount == nil { endSession(forgetting: false) }
            if case .signedOut = mode { sayWhy(sessionEnds.takenInProcess ?? standing) }
            return
        }
        if standing.erases {
            // Before the tokens go, as at sign-out. It needs a token the account may no
            // longer get, and gives up on its own after ten seconds.
            if let objectId = account?.objectId {
                await AppProtection.shared.signingOut(objectId: objectId, changeOfRegistrations: isChangingRegistrations)
            }
            _ = await eraseForOrganization()
        } else {
            await auth?.dropSession()
            endSession(forgetting: false)
            // The end removed the person's sign-in on TenantKeep Alerts with every other, so
            // the Instant Alerts screen says so from its next opening, not up to a day later
            // at the next check-in (fix 10).
            relay.sessionEndedByMicrosoft()
        }
        signInError = standing.sentence
        saidWhy = true
        // Marked acted on only now, once the erase has returned (R1-2): a process that ends
        // part way, as when iOS discards the app during the erase, leaves the answer
        // waiting, and the next launch in front erases again. An erase that returns
        // incomplete is marked all the same and not repeated, because repeating it would
        // erase the sign-in that follows at every launch; what it could not remove is what
        // `eraseForOrganization` reports as incomplete.
        sessionEnds.actedOn(standing)
    }

    /// Acts on Microsoft's end of a session, kept by whichever request heard it, when there
    /// is one waiting and the app is in front, out of the demo: the sentence, and the erase
    /// for a disabled or deleted account (`act`). True when there was one to act on.
    ///
    /// When another window or the check has acted on it already in this process, and
    /// nobody has signed in since, a window that is signed out and has not said why says
    /// it all the same, once, with nothing erased again, and false says there was nothing
    /// to act on, so a tap on Sign in goes on to sign in (this fix's third review, R3-2).
    @discardableResult
    func actOnRecordedEnd(for account: AdminAccount?) async -> Bool {
        guard isInFront, mode != .demo else { return false }
        guard let standing = sessionEnds.pending else {
            if case .signedOut = mode, !saidWhy, signInError == nil, let taken = sessionEnds.takenInProcess {
                sayWhy(taken)
            }
            return false
        }
        await act(on: standing, for: account)
        return true
    }

    /// Hears every session that ends in the process, whichever sign-in manager ended it:
    /// this window's, another iPad window's, the background check's or the watch's. The
    /// observer goes with the window.
    func observeSessionEnds() {
        guard sessionEndObserver == nil else { return }
        sessionEndObserver = ObserverToken(NotificationCenter.default.addObserver(
            forName: SharedSessionLedger.endedNotification, object: ledger, queue: .main
        ) { [weak self] _ in
            Task { @MainActor [weak self] in await self?.sessionEndedInProcess() }
        })
    }

    /// A session ended somewhere in the process, and this window's sign-in manager no
    /// longer acts as anyone, so this window's session has ended too (fix 4's last review,
    /// R4-5). When Microsoft ended the session this window was showing, it is acted on, once
    /// in the process and only in front, and the window says why wherever it was acted on
    /// (R1-5). A sign-out or an erase elsewhere ends it with nothing said. The demo and a
    /// signed-out window are left as they are.
    func sessionEndedInProcess() async {
        guard case .live = mode, await auth?.currentAccount == nil else { return }
        let microsofts = sessionEnds.answer(endingSession: showingSession)
        if let microsofts { await act(on: microsofts, for: liveAccount) }
        // In the background, or acted on elsewhere: this window's session ends here.
        if case .live = mode {
            endSession(forgetting: false)
            if let microsofts { sayWhy(microsofts) }
        }
    }

    // MARK: - Intune App Protection

    /// Gives Microsoft's SDK the one thing it asks the app for: a token for the Mobile
    /// Application Management service. Silently, for the person signed in, in their own
    /// organization, through the App Protection registration. Anything else is "none",
    /// and the SDK then enrols nobody. Asked of whichever window's sign-in manager acts as
    /// that person now, not of the window prepared last, which may be signed out while
    /// another is signed in (this fix's third review, R3-1).
    private func connectAppProtection() {
        AppProtection.shared.tokenSource = { objectId, resource in
            guard let scopes = AppRegistration.appManagementScopes(forResource: resource),
                  let signedIn = await SessionAuth.shared.windowSignedIn(as: objectId),
                  let token = try? await signedIn.manager.silentToken(scopes: scopes, tenantId: signedIn.account.tenantId)
            else { return nil }
            return AppProtectionToken(accessToken: token, username: signedIn.account.username,
                                      objectId: objectId, tenantId: signedIn.account.tenantId)
        }
        // The wipe is not set here: it is the app's, set at launch before any window exists
        // (`AppDelegate`, `OrganizationWipe`; third review, S4).
    }

    /// Intune ordered the organization's data off this device (a selective wipe).
    ///
    /// More than sign-out. Sign-out keeps what belongs to the install: the reveal count, the
    /// licence record, the list of customer organizations, notification choices, the shift
    /// log, and the person's own feedback requests. This keeps none of it: all seven Keychain
    /// items (MSAL's token cache, the reveal meter, the entitlement record, the MSP tenant
    /// list, the notification preferences with the break-glass accounts, the relay's alert
    /// key reference, and the feedback item `com.kainor.tenantkeep.oncall.feedback`, whose
    /// reply tokens are for requests sent from the managed app, F3b), every file the app
    /// wrote, and every setting of the app's own but one, or but two after a timed-out wait.
    /// The one is always the record that Microsoft ended a session (`SessionEndRecord`),
    /// which names nobody and which the sign-in after an ended session is to read (fix 5b).
    /// The second, when the erase stopped waiting for a feedback call that was out, is
    /// `feedback.eraseOwed` (`FeedbackEraseOwed`), one date that names nobody, written after
    /// the settings are erased so a late write of the feedback item is removed too (W2 item
    /// 7), and itself removed once that later removal succeeds (`FeedbackAtLaunch` carries
    /// it out at a launch with nobody signed in if the process ends first). Microsoft's SDK
    /// removes its own state and ends the enrolment itself, so it is not asked to here, and
    /// the settings it wrote are left alone (`AppProtection.isMicrosofts`).
    ///
    /// Nothing waits on a person. The one network call tells Kainor's alert service this
    /// phone has left, while a token can still say so, and gives up after eight seconds.
    /// Returns whether every store confirmed it.
    func eraseForOrganization() async -> Bool {
        #if DEBUG
        if let eraseStandIn {
            let complete = await eraseStandIn()
            endSession()
            return complete
        }
        if let eraseStoresStandIn {
            let complete = await eraseStoresStandIn({ await self.auth?.forgetEveryone() == true }).run()
            endSession()
            return complete
        }
        #endif
        // The app's own stores, in `OrganizationErase.over`'s order, with this window's
        // sign-in manager for the sign-ins.
        let complete = await OrganizationErase.appsOwn(signIns: { await self.auth?.forgetEveryone() == true }).run()
        endSession()
        return complete
    }

    private func isSignedIn(as account: AdminAccount) -> Bool {
        if case .live(let now) = mode { return now.id == account.id }
        return false
    }

    /// Intune app protection for the person who has just signed in or been restored.
    ///
    /// With a sign-in on the App Protection registration already on this device, Intune is
    /// asked at once whether a policy is targeted at them. Without one, nobody is sent to a
    /// sign-in their organization may never have approved: the app reads what the
    /// organization approved for everyone, and signs in only when that registration is
    /// there. When it is not, or cannot be read, the row in Settings is the way in.
    private func settleAppProtection(for account: AdminAccount) async {
        guard let auth, let objectId = account.objectId else { return }
        let enrol = AppRegistration.appProtection.serviceScopes
        if (try? await auth.silentToken(scopes: enrol, tenantId: account.tenantId)) != nil {
            if isSignedIn(as: account) { AppProtection.shared.signedIn(objectId: objectId) }
            return
        }
        guard let session = liveSession,
              session.tenantId.caseInsensitiveCompare(account.tenantId) == .orderedSame,
              ApprovalProbe.approvedInFull(
                .appProtection,
                approved: await ApprovalProbe(graph: session.graph, source: registrations).approvedScopes(for: [.appProtection]))
        else {
            if isSignedIn(as: account) { AppProtection.shared.notSignedIn() }
            return
        }
        guard isSignedIn(as: account) else { return }
        _ = await turnOnAppProtection()
    }

    /// Signs the person already signed in into the App Protection registration, then asks
    /// Intune whether a policy is targeted at them. Nil, or a sentence the screen can show.
    func turnOnAppProtection() async -> String? {
        guard let auth, case .live(let account) = mode, let objectId = account.objectId else { return "Sign in first." }
        guard (operatingTenantId ?? account.tenantId).caseInsensitiveCompare(account.tenantId) == .orderedSame else {
            return "Switch back to your own organization first. App protection comes from the organization you signed in to."
        }
        // The words name the app the token comes from: the organization's own app protection
        // app when its configuration names one, TenantKeep App Protection otherwise (A6c
        // item 2, A6b R2-3).
        let source = registrations
        do {
            _ = try await auth.token(scopes: AppRegistration.appProtection.serviceScopes, allowInteractive: true)
        } catch let error as AuthError {
            if case .differentAccount = error { return Self.differentAccountMessage }
            if ConsentDiagnostics.state(from: error) != nil { return AppProtectionWords.approvalNeeded(source) }
            if case .userCancelled = error { return AppProtectionWords.cancelled(source) }
            return AppProtectionWords.couldNotSignIn(source)
        } catch {
            return AppProtectionWords.couldNotSignIn(source)
        }
        guard isSignedIn(as: account) else { return nil }
        AppProtection.shared.signedIn(objectId: objectId)
        return nil
    }

    /// The scope a phone presents to Kainor's alert service, defined by the TenantKeep
    /// Alerts registration, which holds nothing on Microsoft Graph.
    enum InstantAlertsScope {
        static let register = AppRegistration.alerts.ownScopes[0]
    }

    func enterDemoMode() {
        isRestoringSession = false
        demoCustomer = .contoso
        // The demo's own "Allow role activation" starts off each time demo starts, as at
        // launch, not as an earlier demo in this launch left it (C11-c, W2 item 6).
        AppSettings.shared.demoPrivilegedActivationEnabled = false
        demoSavedSearches = SavedSearchLibrary(store: MemorySavedSearchStore(SavedSearch.demoExamples))
        mode = .demo
    }

    /// Demo mode's two sample customers, so the MSP switcher, and what a switch clears, can
    /// be tried and checked without a second tenant. The second is a calm tenant with
    /// nothing open, so anything left over from the first stands out.
    enum DemoCustomer: String {
        case contoso = "demo"
        case fabrikam = "demo-fabrikam"

        var label: String {
            switch self {
            case .contoso: return "demo.example"
            case .fabrikam: return "fabrikam.example (sample)"
            }
        }
    }

    private(set) var demoCustomer: DemoCustomer = .contoso

    /// Saved searches: one file on this device, read on first use in the foreground.
    let savedSearches = SavedSearchLibrary.shared
    /// Demo mode's, in memory with three examples, fresh each time demo starts.
    private(set) var demoSavedSearches = SavedSearchLibrary(store: MemorySavedSearchStore(SavedSearch.demoExamples))

    /// A tapped alert ready for the shell to open, after any switch it needed.
    var openRoute: AlertRoute?
    /// "Switched to contoso.com for this alert", shown briefly over the shell.
    var alertNotice: String?
    /// Why a tapped alert was not opened. Nothing is opened in its place.
    var alertFailure: String?

    /// Handles a tapped alert once there is a session to open it in. An alert about another
    /// organization switches to it first (decided 2026-10-27), so an MSP never reads
    /// customer B's alert against customer A's data. When the switch is not possible the
    /// alert is not opened at all, rather than opened in the wrong organization.
    func handlePendingAlert() async {
        guard let route = AlertRoute.pending else { return }
        switch mode {
        case .signedOut:
            return   // kept until a session is restored or demo starts
        case .demo:
            // The same rule between the two sample customers, so it can be seen and tested.
            AlertRoute.pending = nil
            if let target = route.tenantId.flatMap(DemoCustomer.init(rawValue:)), target != demoCustomer {
                _ = switchDemoCustomer(to: target.rawValue)
                alertNotice = "Switched to " + target.label + " for this alert"
            }
            openRoute = route
            return
        case .live:
            AlertRoute.pending = nil
        }
        let home = signedInTenantId?.lowercased()
        let current = (operatingTenantId ?? signedInTenantId)?.lowercased()
        if let target = route.tenantId, target == current {
            // Stays where it is, as the latest request, so a switch still out does not
            // move the session from under the alert (R1-3).
            switch await stayInCurrentTenant() {
            case .switched:
                break
            case .replaced:
                return
            case .failed(let error):
                let label = target == home
                    ? (signedInDomain ?? "your own organization")
                    : (savedTenants.first { $0.tenantId == target }?.label ?? target)
                alertFailure = SwitchFailure(auth: error, typed: label).title + ". The alert was not opened."
                return
            }
        } else if let target = route.tenantId {
            await refreshTenants()
            let label = target == home
                ? (signedInDomain ?? "your own organization")
                : (savedTenants.first { $0.tenantId == target }?.label ?? target)
            guard target == home || canSwitchTenants else {
                alertFailure = "This alert is about " + label + ". Switching organizations needs the MSP plan, so it was not opened here."
                return
            }
            switch await switchTenant(to: target == home ? nil : target) {
            case .switched:
                alertNotice = "Switched to " + label + " for this alert"
            case .replaced:
                // Something asked for later decides where the session is, and says so itself.
                return
            case .failed(let error):
                alertFailure = SwitchFailure(auth: error, typed: label).title + ". The alert was not opened."
                return
            }
        }
        openRoute = route
    }

    /// The demo's switch. Nil is home, as in the live switcher.
    func switchDemoCustomer(to tenantId: String?) -> AuthError? {
        let target = tenantId.flatMap(DemoCustomer.init(rawValue:)) ?? .contoso
        // As a live switch does (F3d item 2).
        if target != demoCustomer { dropKeptFeedback() }
        demoCustomer = target
        return nil
    }

    // MARK: - the Apple Watch (L8 item 1)

    /// What the wrist shows while the person signs out on the iPhone.
    static let watchSigningOutLine = "TenantKeep is signing out on your iPhone."
    /// What an approval or an activation from the wrist is answered with meanwhile.
    static let watchSigningOutDecideMessage = "TenantKeep is signing out on your iPhone, so nothing was approved or denied."
    static let watchSigningOutActivateMessage = "TenantKeep is signing out on your iPhone, so nothing was activated."

    /// What the watch is given in a live window: the session's handlers, or, from the moment
    /// sign-out ends the session's connection until the window has gone to the sign-in
    /// screen, handlers that say a sign-out is under way and read and send nothing (L8, from
    /// L1's review R2-1). The session's own would read on the ended connection, and the
    /// wrist's first glance said its read was cut off and to update now, which could not
    /// help. Nil out of a live session.
    func liveWatchHandlers(activationEnabled: Bool) -> WatchConnector.Handlers? {
        guard case .live = mode else { return nil }
        if isSigningOut {
            return WatchConnector.Handlers(
                // No organization named, as signed out: the wrist keeps nothing of it.
                glance: { WatchGlance(updatedAt: Date(), tenant: "", isDemo: false, problem: Self.watchSigningOutLine) },
                decide: { _, _, _ in WatchReply(outcome: .failed, message: Self.watchSigningOutDecideMessage) },
                activate: { _, _, _ in WatchReply(outcome: .failed, message: Self.watchSigningOutActivateMessage) })
        }
        guard let session = liveSession else { return nil }
        return WatchHandlers.live(
            graph: session.graph, privileged: session.privileged, tenant: operatingTenantLabel ?? "Your tenant",
            approvals: session.approvals, tenantPulse: session.tenantPulse, security: session.security,
            activationEnabled: activationEnabled)
    }

    // MARK: - Send Feedback (F3d)

    /// The Send Feedback screen kept after a send with no answer, with its draft and token:
    /// the app's one. A test gives its own.
    @ObservationIgnored var feedbackShelf: UnansweredFeedback = .shared

    /// What the first launch restore does to the feedback item with nobody kept signed in:
    /// the app's one. A test gives its own.
    @ObservationIgnored var feedbackAtLaunch: FeedbackAtLaunch = .shared

    /// My Requests' replies held in memory, dropped at a switch to another organization (F7e):
    /// the app's one. A test gives its own.
    @ObservationIgnored var feedbackInbox: FeedbackInbox = .shared

    /// This window, as its Send Feedback screens name it to the shelf (`feedbackWindow` in
    /// the environment, set by `AppRootView`).
    var feedbackWindow: ObjectIdentifier { ObjectIdentifier(self) }

    /// Lets go of this window's Send Feedback screens kept on the shelf, with the person's
    /// text, email, report and token, and removes the tokens kept in the Keychain item for a
    /// relaunch (F3d-b), so the screen next opens empty and a retry cannot carry a token into
    /// another organization or out of the demo (W2 items 5, 9 and 11). Another iPad window's
    /// kept screen and its token stay (F7e, W2b R1-4).
    private func dropKeptFeedback() {
        feedbackShelf.letGoOfEverything(in: feedbackWindow)
    }

    /// Kainor's replies to the requests kept on this phone, asked for at launch and each time
    /// the app comes back to the front: at most once a day, under My Requests' own rules
    /// (`FeedbackInbox.refresh(.daily)`: never while the organization has turned feedback off,
    /// with no service address, without App Attest, or with no request kept). Not in the demo,
    /// which never shows the requests kept on the phone, and never from the background: the
    /// launch asks only after the restore, which can wait on a sign-out, and the app may have
    /// gone to the background by then. Its own task, so the launch does not wait on it.
    func askForFeedbackReplies() {
        guard mode != .demo, isInFront else { return }
        let ask = askForFeedbackRepliesNow
        Task { await ask() }
    }

    /// The ask itself: the app's inbox. A test stands in for it.
    @ObservationIgnored var askForFeedbackRepliesNow: @MainActor () async -> Void = {
        _ = await FeedbackInbox.shared.refresh(.daily)
    }

    // MARK: - a saved search across organizations (phase 5 step D)

    /// A saved search for the shell to put on screen, after any switch it needed.
    var pendingSearch: SavedSearch?
    /// Why a row from the run across organizations was not opened.
    var searchFailure: String?

    /// Every organization a saved search runs in: the admin's own, then each saved customer.
    /// The admin's own alone under the organization's own app registrations, which reach no
    /// customer (A3b).
    var crossTenantTargets: [CrossTenantTarget] {
        var list: [CrossTenantTarget] = []
        if let home = signedInTenantId {
            list.append(CrossTenantTarget(tenantId: home.lowercased(), label: signedInDomain ?? "Your organization"))
        }
        guard registrations.reachesCustomers else { return list }
        for tenant in savedTenants where !list.contains(where: { $0.tenantId == tenant.tenantId.lowercased() }) {
            list.append(CrossTenantTarget(tenantId: tenant.tenantId.lowercased(), label: tenant.label))
        }
        return list
    }

    /// The live run: each organization read through a silent-only auth for that tenant.
    func crossTenantSetup(session: LiveSession) -> CrossTenantSearchSetup {
        let base: any AuthManaging = session.auth
        // The signed-in session's connections: each organization still gets its own auth
        // and its own Graph client, and the token goes with each request.
        let connection = session.connection
        return CrossTenantSearchSetup(
            targets: { [weak self] in self?.crossTenantTargets ?? [] },
            currentTenantId: { [weak self] in self?.operatingTenantId ?? self?.signedInTenantId },
            sources: { target in try await CrossTenantSources.live(base: base, tenantId: target.tenantId, connection: connection) },
            open: { [weak self] search, target in await self?.openSavedSearch(search, in: target) })
    }

    /// The demo run, across the two sample customers.
    var demoCrossTenantSetup: CrossTenantSearchSetup {
        CrossTenantSearchSetup(
            targets: {
                [DemoCustomer.contoso, DemoCustomer.fabrikam].map { CrossTenantTarget(tenantId: $0.rawValue, label: $0.label) }
            },
            currentTenantId: { [weak self] in self?.demoCustomer.rawValue },
            sources: { target in CrossTenantSources.demo(quiet: target.tenantId == DemoCustomer.fabrikam.rawValue) },
            open: { [weak self] search, target in await self?.openSavedSearch(search, in: target) })
    }

    /// A row tapped in the run: switch to that organization, then put the search on screen.
    /// The same rule as a tapped alert: if the switch fails, nothing is opened.
    func openSavedSearch(_ search: SavedSearch, in target: CrossTenantTarget) async {
        if case .demo = mode {
            let customer = DemoCustomer(rawValue: target.tenantId) ?? .contoso
            if customer != demoCustomer {
                _ = switchDemoCustomer(to: customer.rawValue)
                alertNotice = "Switched to " + customer.label
            }
            pendingSearch = search
            return
        }
        let home = signedInTenantId?.lowercased()
        let current = (operatingTenantId ?? signedInTenantId)?.lowercased()
        let wanted = target.tenantId.lowercased()
        if wanted == current {
            // Stays where it is, as the latest request, so a switch still out does not
            // move the session from under the search (R1-3).
            switch await stayInCurrentTenant() {
            case .switched:
                break
            case .replaced:
                return
            case .failed(let error):
                searchFailure = SwitchFailure(auth: error, typed: target.label).title + ". The search was not opened."
                return
            }
        } else {
            switch await switchTenant(to: wanted == home ? nil : wanted) {
            case .switched:
                alertNotice = "Switched to " + target.label
            case .replaced:
                // Something asked for later decides where the session is, and says so itself.
                return
            case .failed(let error):
                searchFailure = SwitchFailure(auth: error, typed: target.label).title + ". The search was not opened."
                return
            }
        }
        pendingSearch = search
    }

    /// Requests incremental consent for the device-write scope, used when the user turns
    /// on BitLocker rotation. Returns nil on success or a user-facing message on failure.
    ///
    /// Asking here, at the moment the toggle flips, means an admin discovers a blocked
    /// permission while sitting at their desk, not while standing at a broken machine.
    /// Requests consent for the PIM activation scopes.
    ///
    /// Mirrors `requestRotationConsent` deliberately: same opt-in shape, same incremental
    /// consent, same rule that a customer who never enables it never sees the permission
    /// requested. This one is the heavier ask of the two, it lets the app request a
    /// privilege escalation, so it stays off by default.
    func requestPrivilegedActivationConsent() async -> String? {
        // ALL of them, read and activate. Consenting to activation alone left the read
        // scopes unconsented, so the sheet failed the moment it opened. The reads go
        // through the read registration and activation through its own.
        let failure = await requestConsent(
            scopes: PrivilegedAccessGraph.allScopes + [PrivilegedAccessGraph.roleActiveReadScope],
            deniedMessage: "Your organization hasn't approved permission for TenantKeep to read which roles you can activate. An Entra administrator needs to grant it.")
        // The write gate stopped asking for a scope it could not get; it can now.
        if failure == nil { await liveSession?.actionRunner.roleCheckMayWork() }
        return failure
    }

    /// Requests the Conditional Access module's scopes, the first time the module is opened
    /// in an organization that has not consented yet. Read-only scopes, requested when the
    /// module is opened and not at sign-in, so an organization that only wants LAPS never
    /// sees them.
    func requestConditionalAccessConsent() async -> String? {
        await requestConsent(scopes: ConditionalAccessScopes.module,
                             deniedMessage: "Your organization hasn't approved permission for TenantKeep to read Conditional Access policies. An Entra administrator needs to grant it.")
    }

    /// Requests the Tenant pulse module's five read scopes, the first time it is opened.
    func requestTenantPulseConsent() async -> String? {
        await requestConsent(scopes: TenantPulseScopes.module,
                             deniedMessage: "Your organization hasn't approved permission for TenantKeep to read service health, Message Center, app credentials, Intune configuration and Secure Score. An Entra administrator needs to grant it.")
    }

    /// Requests the Sign-in triage scopes, the first time it is opened.
    func requestSignInTriageConsent() async -> String? {
        await requestConsent(scopes: SignInTriageScopes.module,
                             deniedMessage: "Your organization hasn't approved permission for TenantKeep to read the sign-in log, Conditional Access policies and basic user details. An Entra administrator needs to grant it.")
    }

    /// Requests `User.Read.All` alone, through the read registration, from the quiet offer
    /// under People's search results (Connor, 2026-11-28, "Quiet offer"): the one request
    /// that reads a second mail address could not get its token. Only an administrator can
    /// approve it, so the refusal says that calmly.
    func requestSecondAddressConsent() async -> String? {
        await requestConsent(scopes: SignInTriageScopes.secondAddressApproval,
                             deniedMessage: "Only an Entra administrator can approve this. Searching by name and sign-in address works as before.")
    }

    /// Requests the Security module's one read scope, the first time it is opened.
    func requestHuntingConsent() async -> String? {
        await requestConsent(scopes: [HuntingScopes.hunting],
                             deniedMessage: "Your organization hasn't approved permission for TenantKeep to run advanced hunting queries. An Entra administrator needs to grant it.")
    }

    func requestSecurityConsent() async -> String? {
        await requestConsent(scopes: SecurityScopes.module,
                             deniedMessage: "Your organization hasn't approved permission for TenantKeep to read security incidents and alerts. An Entra administrator needs to grant it.")
    }

    /// Requests the audit-log scope, only when "who changed this" is tapped.
    func requestConditionalAccessChangesConsent() async -> String? {
        await requestConsent(scopes: ConditionalAccessScopes.changes,
                             deniedMessage: "Your organization hasn't approved permission for TenantKeep to read the audit log. An Entra administrator needs to grant it.")
    }

    /// One consent request, the same shape every module uses: nil on success, or a
    /// sentence the screen can show.
    ///
    /// What a switch needs is split into one request per app registration, reads first.
    /// A write's registration is settled before Microsoft is asked for anything: its own,
    /// or the one app for every action, whichever this organization approved.
    ///
    /// `notNeededToTurnOn` names permissions a write's registration is asked for after the
    /// rest, in a request of their own with the rest, whose refusal leaves the switch on:
    /// Group Membership's Device.Read.All, which only adding a device needs (S3). That
    /// request is left out when it can only be refused (`worthAsking`, R1b).
    private func requestConsent(scopes: [String], deniedMessage: String, notNeededToTurnOn: Set<String> = []) async -> String? {
        guard let auth else { return "Sign in first." }
        var asking = AppRegistration.read
        do {
            for request in try ScopeRouter.requests(for: scopes) {
                asking = request.registration
                // The organization's write app has no service principal in its tenant yet:
                // nothing is asked of it, and the switch says why (A5 R1-2). The sign-in
                // manager refuses any token through it too.
                if asking != .read, writeAppNotSetUp { return RegistrationCheckResult.writeAppNotSetUpLine }
                await settleWriteRoute(for: asking)
                let needed = asking == .read ? request.scopes : request.scopes.filter { !notNeededToTurnOn.contains($0) }
                _ = try await auth.token(scopes: needed, allowInteractive: true)
                guard needed.count < request.scopes.count else { continue }
                // Not asked when it can only be refused, so a person who cannot approve it
                // does not meet Microsoft's "need admin approval" page every time (R1b).
                guard await worthAsking(for: request.scopes.filter(notNeededToTurnOn.contains),
                                        home: asking, auth: auth) else { continue }
                do {
                    _ = try await auth.token(scopes: request.scopes, allowInteractive: true)
                } catch let error as AuthError {
                    // Microsoft signing in somebody else is never "on", and neither is a
                    // session that ended or nobody signed in at this request (R1-2).
                    switch error {
                    case .differentAccount, .sessionEnded, .noAccount: throw error
                    default: break
                    }
                } catch {}
            }
            return nil
        } catch let error as AuthError {
            if case .differentAccount = error { return Self.differentAccountMessage }
            if ConsentDiagnostics.state(from: error) != nil {
                return asking == .read ? deniedMessage : Self.approvalNeeded(asking)
            }
            if case .userCancelled = error {
                return asking == .read
                    ? "Permission wasn't granted."
                    : "Permission wasn't granted. If Microsoft said approval is needed: " + Self.approvalNeeded(asking)
            }
            return "Couldn't request permission. Check your connection and try again."
        } catch {
            return "Couldn't request permission. Check your connection and try again."
        }
    }

    /// Whether to ask for `scopes`, which the switch turns on without (`notNeededToTurnOn`),
    /// through `home`'s route. Not when the organization's approvals say the route's
    /// approval lacks them and the person's active roles, read silently through the write
    /// gate's own role check, hold none that can approve them (`ApprovalProbe.worthAsking`).
    /// Asked when either cannot be read. Where they are approved, Microsoft answers the
    /// request without a prompt.
    ///
    /// Working in a customer organization, the roles count as unreadable, so it asks: a
    /// partner's roles there come through the partner's groups (GDAP), which the reading
    /// may not list for the person (R1-1).
    private func worthAsking(for scopes: [String], home: AppRegistration, auth: any AppSignIn) async -> Bool {
        let client = await auth.registrationRoute.client(for: home)
        guard let approved = await approvalsReading(home),
              scopes.contains(where: { approved[client]?.contains($0.lowercased()) != true }) else { return true }
        let own = await auth.currentAccount?.tenantId.lowercased()
        let operating = await auth.operatingTenantId?.lowercased()
        guard let own, own == operating else { return true }
        let roles = await activeRolesReading()
        return scopes.contains { ApprovalProbe.worthAsking(for: $0, through: client, approved: approved, activeRoles: roles) }
    }

    /// The organization's approvals of `home` and of TenantKeep Actions, nil when they
    /// cannot be read.
    private func approvalsReading(_ home: AppRegistration) async -> [AppRegistration: Set<String>]? {
        #if DEBUG
        if let approvalsStandIn { return await approvalsStandIn() }
        #endif
        guard let session = liveSession else { return nil }
        return await ApprovalProbe(graph: session.graph, source: registrations).approvedScopes(for: [home, .actions])
    }

    /// The person's active roles by template id, nil when they cannot be read.
    private func activeRolesReading() async -> Set<String>? {
        #if DEBUG
        if let activeRolesStandIn { return await activeRolesStandIn() }
        #endif
        guard let session = liveSession else { return nil }
        return try? await GraphRoleGate(graph: session.graph, privileged: session.privileged).activeRoleTemplateIds()
    }

    static let differentAccountMessage = "Microsoft signed in a different account, so TenantKeep did not use it and removed it from this device. If that account approved the permission for your organization, turn this on again to continue as yourself."

    /// What to tell a person whose organization has not approved a registration.
    static func approvalNeeded(_ registration: AppRegistration) -> String {
        if AppRegistration.separateWrites.contains(registration) {
            return "Your organization hasn't approved \(registration.displayName). An Entra administrator can approve it, or TenantKeep Actions for every kind of action, at tenantkeep.app/consent."
        }
        return "Your organization hasn't approved \(registration.displayName). An Entra administrator can approve it at tenantkeep.app/consent."
    }

    /// Decides which registration one kind of write uses in the organization being worked
    /// in, and tells the sign-in manager, before anything is asked of Microsoft.
    ///
    /// Set by hand in Settings, that is the answer. Otherwise the organization's own record
    /// of what it approved for everyone is read: the separate registration when it is
    /// approved, the combined one when only that is. When the record cannot be read,
    /// nothing changes, which leaves the separate registration, the narrower of the two.
    private func settleWriteRoute(for registration: AppRegistration) async {
        guard AppRegistration.separateWrites.contains(registration),
              let auth, let session = liveSession else { return }
        let tenant = session.tenantId
        var combined = await auth.registrationRoute.combined
        switch WriteRoutes.choice(for: tenant) {
        case .combined:
            combined.insert(registration)
        case .separate:
            combined.remove(registration)
        case .automatic:
            let approved = await ApprovalProbe(graph: session.graph, source: registrations).approvedScopes(for: [registration, .actions])
            switch ApprovalProbe.choose(for: registration, approved: approved) {
            case .some(.actions): combined.insert(registration)
            case .some:           combined.remove(registration)
            case .none:           break
            }
        }
        await auth.setCombinedWrites(combined, inTenant: tenant)
        WriteRoutes.store(combined: combined, for: tenant)
    }

    /// The same decision for every kind of write at once, when a session starts, so a
    /// feature that was already turned on keeps using the registration the organization
    /// approved without anyone flipping its switch again. Does nothing when the route was
    /// set by hand or the organization's approvals cannot be read.
    private func settleAllWriteRoutes() async {
        guard let auth, let session = liveSession else { return }
        let tenant = session.tenantId
        guard WriteRoutes.choice(for: tenant) == .automatic,
              let approved = await ApprovalProbe(graph: session.graph, source: registrations)
                .approvedScopes(for: AppRegistration.separateWrites + [.actions]) else { return }
        var combined = await auth.registrationRoute.combined
        for registration in AppRegistration.separateWrites {
            switch ApprovalProbe.choose(for: registration, approved: approved) {
            case .some(.actions): combined.insert(registration)
            case .some:           combined.remove(registration)
            case .none:           break
            }
        }
        // The answer is for the organization it was read in, and the person may have moved.
        guard liveSession?.tenantId == tenant else { return }
        await auth.setCombinedWrites(combined, inTenant: tenant)
        WriteRoutes.store(combined: combined, for: tenant)
    }

    /// Whether the organization has approved a kind of write on either route. Nil when its
    /// approvals cannot be read.
    private func isApproved(_ registration: AppRegistration) async -> Bool? {
        guard let session = liveSession else { return nil }
        guard let approved = await ApprovalProbe(graph: session.graph, source: registrations)
            .approvedScopes(for: [registration, .actions]) else { return nil }
        return ApprovalProbe.choose(for: registration, approved: approved) != nil
    }

    /// The setting in Settings, for the organization being worked in.
    var writeRouteChoice: WriteRouteChoice {
        WriteRoutes.choice(for: operatingTenantId ?? signedInTenantId ?? "")
    }

    func setWriteRouteChoice(_ choice: WriteRouteChoice) async {
        guard let tenant = operatingTenantId ?? signedInTenantId else { return }
        WriteRoutes.setChoice(choice, for: tenant)
        await auth?.setCombinedWrites(
            WriteRoutes.startingRoute(for: tenant, beforeTheSplit: readsThroughOriginalRegistration), inTenant: tenant)
        await settleAllWriteRoutes()
    }

    /// Signs the person into the read-only registration and moves reads onto it, for what
    /// `updateWaiting` names: their own organization first, and after that the one customer
    /// being worked in. Nil on success, or a sentence to show. Until it succeeds nothing
    /// changes.
    ///
    /// When their own organization moves, the customers saved on this device are recorded
    /// as still waiting, so each keeps the earlier sign-in until its own administrator
    /// approves the read-only app. Approval is per organization, and so is the move.
    func finishReadUpgrade() async -> String? {
        guard let auth else { return "Sign in first." }
        let customer = updateWaiting == .thisCustomer
        do {
            try await auth.moveReadsToReadRegistration(customers: savedTenants.map(\.tenantId))
            await refreshUpdateWaiting(from: auth)
            await settleAllWriteRoutes()
            return nil
        } catch let error as AuthError {
            if case .differentAccount = error { return Self.differentAccountMessage }
            if case .userCancelled = error {
                return customer
                    ? "Not finished. If Microsoft said approval is needed, this customer's Entra administrator can approve TenantKeep at tenantkeep.app/consent. Everything you could do before still works."
                    : "Not finished. If Microsoft said approval is needed, an Entra administrator can approve TenantKeep at tenantkeep.app/consent. Everything you could do before still works."
            }
            if ConsentDiagnostics.state(from: error) != nil {
                return customer
                    ? "This customer hasn't approved the read-only TenantKeep app yet. Its Entra administrator can approve it at tenantkeep.app/consent. Everything you could do before still works."
                    : "Your organization hasn't approved the read-only TenantKeep app yet. An Entra administrator can approve it at tenantkeep.app/consent. Everything you could do before still works."
            }
            return "Couldn't finish. Check your connection and try again."
        } catch {
            return "Couldn't finish. Check your connection and try again."
        }
    }

    /// The Mac admin password permission, when the switch is turned on. Microsoft accepts
    /// only the remote-actions permission for this function, so the switch explains that
    /// before this runs.
    func requestMacOSRevealConsent() async -> String? {
        await requestConsent(scopes: [LapsCredentialScopes.macOSReveal],
                             deniedMessage: "Your organization hasn't approved the permission Microsoft requires for reading Mac admin passwords. An Entra administrator needs to grant it.")
    }

    /// Requests consent to read users' display names. Same opt-in shape as the other two.
    func requestUserNamesConsent() async -> String? {
        await requestConsent(scopes: [UserNameResolver.scope],
                             deniedMessage: "Your organization hasn't approved permission for TenantKeep to read user names. An Entra administrator needs to grant it.")
    }

    /// The tenant's activation rules for one piece of eligible access.
    func privilegedPolicy(for access: EligibleAccess) async -> ActivationPolicy {
        guard let session = liveSession else { return .unknown }
        return await session.privileged.policy(for: access)
    }

    /// Reads what the signed-in user could activate.
    func loadEligibleAccess() async -> Result<[EligibleAccess], PrivilegedAccessError> {
        // No live session: nobody is signed in in this window, so nothing is sent, and the
        // form says so, as Activate's does. It was `notAuthorized`, worded as Microsoft
        // refusing a request it never saw (Z1, from L8-c's review, R1-3).
        guard let session = liveSession else { return .failure(.signInDidNotFinish(.noAccount)) }
        do {
            return .success(try await session.privileged.eligibleAccess())
        } catch let error as PrivilegedAccessError {
            return .failure(error)
        } catch is CancellationError {
            return .failure(.cancelled)
        } catch {
            return .failure(.transport)
        }
    }

    /// Activates one piece of eligible access, recording a failure in diagnostics.
    func activatePrivilegedAccess(
        _ access: EligibleAccess,
        justification: String,
        ticketNumber: String?,
        duration: String,
        policy: ActivationPolicy? = nil
    ) async -> Result<ActivationOutcome, PrivilegedAccessError> {
        // No live session: nobody is signed in in this window, so nothing is sent, and the
        // form says so ("You're signed out"), as the service says it for nobody signed in.
        // It was `notAuthorized`, worded as Microsoft refusing a request it never saw (L8-c's
        // review, R1-2).
        guard let session = liveSession else { return .failure(.signInDidNotFinish(.noAccount)) }
        // The URL system's code for a request cut off or dropped, carried to the event as
        // the reveals and the device list carry theirs (loop task 37, review R1-1).
        let capture = URLErrorCodeCapture()
        do {
            let outcome = try await URLErrorCodeCapture.$current.withValue(capture) {
                try await session.privileged.activate(
                    access, justification: justification, ticketNumber: ticketNumber, duration: duration, policy: policy)
            }
            return .success(outcome)
        } catch {
            // Recorded as `ActivationDiagnostics.event(forThrown:...)` decides, which the Mac
            // menu bar app records through as well (C10c item 2): the module's own error as it
            // is, a cancelled task as cut off, anything else as a transport error with the URL
            // system's code.
            await recordActivationFailure(error, access: access, capturedCode: capture.code)
            switch error {
            case let privileged as PrivilegedAccessError: return .failure(privileged)
            case is CancellationError: return .failure(.cancelled)
            default: return .failure(.transport)
            }
        }
    }

    /// Re-reads an activation request PIM already created, for the "Check again" button.
    ///
    /// **Not recorded in diagnostics, and that is deliberate.** A failed status read says
    /// nothing about the activation, which either succeeded or did not on its own; recording
    /// it would put a scary-looking entry in a support report for an operation that changed
    /// nothing. The failed activations that need explaining are already captured above.
    func recheckPrivilegedRequest(
        _ requestId: String,
        for access: EligibleAccess
    ) async -> Result<ActivationOutcome, PrivilegedAccessError> {
        // Nobody signed in in this window: said as that, as the read above says it (Z1).
        guard let session = liveSession else { return .failure(.signInDidNotFinish(.noAccount)) }
        do {
            let outcome = try await session.privileged
                .status(ofRequest: requestId, for: access)
            return .success(outcome)
        } catch let error as PrivilegedAccessError {
            return .failure(error)
        } catch is CancellationError {
            return .failure(.cancelled)
        } catch {
            return .failure(.transport)
        }
    }

    /// The control a screen offers beside the ended sentence, after one of its reads met
    /// Microsoft's end of the session (`AuthError.sessionEnded`): what the session check
    /// gives, for the BitLocker list and Privileged Access alike (fix 5b; fix 8).
    ///
    /// The request that heard the refusal has ended the session and kept Microsoft's answer
    /// (fix 5a), so the window's sign-in manager acts as nobody: a sign-in for the read's
    /// scopes could only answer `noAccount`. While this window is still live, the tap acts on
    /// the recorded end, with the person's account, so app protection hears of the sign-out
    /// before an erase, or, acted on already, ends this window's session and says why. It
    /// never starts an interactive sign-in over a live session (fix 5b's review, R2-4). Signed
    /// out, it is the sign-in screen's sign-in, which says why first when nothing has yet.
    func signInAfterSessionEnded() async {
        guard case .live(let account) = mode else {
            await signIn()
            return
        }
        if await actOnRecordedEnd(for: account) { return }
        await sessionEndedInProcess()
    }

    /// A failed activation reaches the support report, for the same reason a failed tenant
    /// switch does: the tenant policy that refused it is not reproducible here, so the
    /// Microsoft error code is the only thing that explains it.
    ///
    /// The role and the justification are NOT recorded. Which role somebody tried to
    /// activate and why is their business and their audit log's, not a support inbox's.
    private func recordActivationFailure(_ error: Error, access: EligibleAccess, capturedCode: Int?) async {
        let detail = await auth?.lastAuthFailure
        // The outcome, Graph's status and code, the MSAL detail and the URL system's code,
        // the request's own or a sign-in's for the activation: `ActivationDiagnostics` in
        // DiagnosticsKit (C10a, C10c). Which endpoint, so role and group failures are told
        // apart at a glance; a template, so no group or tenant identifier rides along.
        // Live only, so never marked as demo (C10c item 3): `activatePrivilegedAccess` needs
        // the live session, and the demo's Activate screens use the demo provider, which
        // records nothing here.
        await DiagnosticsRecorder.shared.record(ActivationDiagnostics.event(
            forThrown: error, activationPath: access.activationPath, detail: detail, capturedCode: capturedCode))
    }

    /// The Groups module's reads, asked for from the module: the directory, the
    /// Conditional Access policies that name a group, PIM for groups, and the people search
    /// Add members uses (`User.ReadBasic.All`, which the read-only registration already
    /// holds for People), all through the read-only registration. Never
    /// `GroupWriteScopes.write`, whether group changes are on or off: that is asked for only
    /// by Settings' switch (G2, from G1's reviews; R1-2).
    static let groupsModuleScopes = GroupWriteScopes.reads + [GroupWriteScopes.policies, GroupWriteScopes.pim, SignInTriageScopes.users]

    func requestGroupsConsent() async -> String? {
        await requestConsent(scopes: Self.groupsModuleScopes,
                             deniedMessage: "Your organization hasn't approved permission for TenantKeep to read its groups, the Conditional Access policies that name them, PIM for groups, and the people to add. An Entra administrator needs to grant it.")
    }

    /// The user action scopes together, the first time user actions are turned on.
    ///
    /// The membership write is asked for on its own first, then with Device.Read.All. An
    /// organization that approved TenantKeep Group Membership before Device.Read.All was
    /// added to it (G3, 2026-11-29) refuses only the second, and group changes to people
    /// still turn on; a device add then says the organization must approve that permission
    /// (S3, Connor, "People work without it"). The second request is not made when the
    /// organization's approvals show it lacks Device.Read.All and the person's active roles,
    /// read in their own organization, hold at least one and none that can approve it (R1b,
    /// Connor, 2026-11-30; R1-1).
    func requestGroupWritesConsent() async -> String? {
        await requestConsent(scopes: GroupWriteScopes.module,
                             deniedMessage: "Your organization hasn't approved permission for TenantKeep to change group membership. An Entra administrator needs to grant it.",
                             notNeededToTurnOn: [GroupWriteScopes.device])
    }

    func requestUserActionsConsent() async -> String? {
        let containment = [UserActionScopes.revokeSessions, UserActionScopes.enableDisable, UserActionScopes.userRead,
                           UserActionScopes.riskyUsers, UserActionScopes.riskRead]
        if let failure = await requestConsent(
            scopes: containment,
            deniedMessage: "Your organization hasn't approved permission for TenantKeep to read people's account state. An Entra administrator needs to grant it.") {
            return failure
        }
        // Removing sign-in methods and issuing a Temporary Access Pass are a registration of
        // their own, which an organization may leave out. Revoke and block must not wait
        // on it, so it is asked for only where it is approved, or where that cannot be
        // told, and a refusal leaves user actions on. Those rows say what they need.
        if await isApproved(.accountRecovery) != false {
            _ = await requestConsent(scopes: [UserActionScopes.authenticationMethods, UserActionScopes.temporaryAccessPass],
                                     deniedMessage: "")
        }
        return nil
    }

    /// Both write scopes together, the first time device actions are turned on. Microsoft
    /// splits them: sync, restart and lock need privileged operations; locate and key
    /// rotation need read-write. Asking for one would leave half the rows failing.
    func requestDeviceActionsConsent() async -> String? {
        await requestConsent(scopes: DeviceActionScopes.module, deniedMessage: "")
    }
}

/// One demo provider for the session, so the demo shift log survives moving between
/// devices.
private let demoDeviceActions = DemoDeviceActionsProvider()
private let demoUserActions = DemoUserActionsProvider()
private let demoGroupWrites = DemoGroupWritesProvider(large: PerfProbe.largeDemo)
private let demoApprovals = DemoApprovalsProvider()
private let demoQuietApprovals = DemoApprovalsProvider(quiet: true)
/// Demo eligible access, one for each sample customer, kept for the session so a demo
/// activation shows on the watch and stays active on a return to the tab.
private let demoPrivileged = DemoPrivilegedAccessProvider()
private let demoQuietPrivileged = DemoPrivilegedAccessProvider(quiet: true)

/// Demo notification choices: in memory, never the Keychain, and never checked in the
/// background because there is no tenant to check.
private let demoNotificationPreferences = InMemoryNotificationPreferencesStore()

/// The live module shell, keyed by the tenant being operated in and by the session. A switch
/// rebuilds every module's model, so nothing one customer loaded can stay on screen in
/// another (spec section 7). A new session in the same organization rebuilds them too, so no
/// screen keeps reading through one that has ended (loop task 41). Its own type so a test
/// can host it on a root of its own.
struct LiveShellHost<Shell: View>: View {
    let root: AppRootModel
    @ViewBuilder let shell: (AppRootModel.LiveSession) -> Shell

    var body: some View {
        if root.isSigningOut {
            // Sign-out has ended the session's connection while Instant alerts and the Intune
            // App SDK are still being told: no module screen is left waiting on a read that
            // will not come (C7).
            SigningOutPlaceholder()
                .transition(.opacity)
        } else if let session = root.liveSession {
            shell(session)
                .id(root.liveShellIdentity)
                .transition(.opacity)
        }
    }
}

/// What a window shows while a sign-out finishes: in place of the live shell, and in place
/// of the sign-in screen when the session has already gone here (C7, L3).
struct SigningOutPlaceholder: View {
    var body: some View {
        VStack(spacing: 12) {
            ProgressView()
            Text("Signing out…")
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .accessibilityElement(children: .combine)
    }
}

/// Runs `changed` when the live shell's identity moves: a switch, a sign-in or sign-out, or
/// a new session in the same organization. The watch is configured again through it, so it
/// is given the new session's services and not an ended one's (loop task 41).
struct FollowsLiveShell: ViewModifier {
    let root: AppRootModel
    let changed: () -> Void

    func body(content: Content) -> some View {
        content.onChange(of: root.liveShellIdentity) { _, _ in changed() }
    }
}

struct AppRootView: View {
    // Built on every init of this view and kept on the first: both initializers only set
    // defaults, and the work waits for `prepare()` and `armAtLaunch` in the task below.
    @State private var root = AppRootModel()
    @State private var appLock = AppLockModel(lockedAtLaunch: AppSettings.shared.appLockEffective)
    private let settings = AppSettings.shared
    @State private var showingSignedOutSettings = false
    @State private var lockPresenter = AppLockPresenter()
    /// The first-launch tour, before the sign-in screen and again from Settings (Q25).
    @State private var tour = FirstLaunchTour()
    /// The organization's own app registrations: typed entry or the confirmation screen, in
    /// this window (A4).
    @State private var registrationScreen: RegistrationScreen?
    /// Says why a registration link opened in this window was not used, over whatever the
    /// window shows (A4 R1-3).
    @State private var linkNotices = LinkNoticePresenter()
    /// A registration link that arrived while the launch restore had not answered, or while a
    /// change of app registrations was under way: answered once it has.
    @State private var pendingLink: Result<OrganizationRegistration, RegistrationLink.Problem>?
    /// The link waiting was opened while a change made from the confirmation screen, or from
    /// Settings over the sign-in screen, was working: it waits for that screen to close too,
    /// so the change's outcome is read first (A4 R1-2).
    @State private var linkWaitsForScreen = false
    /// Opens a request's thread from a notification of Kainor's reply, over whatever this
    /// window shows (loop F7b, R1-3).
    @State private var feedbackThreads = FeedbackThreadPresenter()

    /// The shell's identity: a new value is a new shell, for a switch of organization or
    /// sample customer, a sign-in, or a new session in the same organization (loop task 41).
    private var shellKey: AnyHashable {
        root.mode == .demo ? AnyHashable(root.demoCustomer.rawValue) : AnyHashable(root.liveShellIdentity)
    }

    var body: some View {
        let _ = PerfProbe.body("AppRootView")
        content
            // Settings, wherever it opens, offers the tour again through this.
            .environment(tour)
            // Send Feedback, wherever it opens, names this window to the shelf (F7e).
            .environment(\.feedbackWindow, root.feedbackWindow)
            // A switch cross-fades the old organization's shell into the new one instead of
            // cutting. The order is unchanged: the new shell is built from the new session.
            .animation(.easeInOut(duration: 0.25), value: shellKey)
            .modifier(AppLockLayer(appLock: appLock, presenter: lockPresenter))
            .background(WindowSceneReader(
                window: {
                    $0.overrideUserInterfaceStyle = settings.appearance.interfaceStyle
                    linkNotices.window = $0
                    feedbackThreads.window = $0
                    // A reply's tap that arrived before this window could show it (F7d, R2-2),
                    // after this layout pass. At a launch the restore's end opens it instead.
                    if !root.isRestoringSession { Task { @MainActor in openPendingFeedbackThread() } }
                },
                found: { scene in
                    lockPresenter.attach(to: scene, model: appLock)
                    // Which scene this window's Send Feedback drafts belong to, so closing the
                    // window for good lets go of them (Z1), on the root model's own shelf (Z2),
                    // the root held weakly so the shelf drops it once it is gone (Z3).
                    root.feedbackShelf.window(root.feedbackWindow, inScene: scene.session.persistentIdentifier, owner: root)
                }))
            .task {
                #if DEBUG
                AppRootModel.noteLaunchTask()
                #endif
                appLock.armAtLaunch(enabled: settings.appLockEffective)
                // Before anything can sign this window out or in: the tour shows here if it
                // has not been seen and no other window shows it.
                tour.attach(to: root)
                root.prepare()
                WatchConnector.shared.start()
                AlertsRunner.registerCategories()
                #if DEBUG
                RelayCoordinator.shared.runSelfTestIfAsked()
                await DigestAlerts.checkNowIfAsked()
                #endif
                #if DEBUG
                // Straight into demo mode for simulator screenshots and UI automation, which
                // cannot tap the button on the sign-in screen. Debug builds only, and it
                // reaches the same `.demo` branch the button does, so nothing new is exposed.
                if ProcessInfo.processInfo.arguments.contains("-TenantKeepDemo") {
                    root.enterDemoMode()
                    return
                }
                #endif
                // Before the entitlement refresh: restoring is what decides which screen is
                // shown, and the entitlement read does not depend on it.
                await root.restoreSession()
                await root.refreshEntitlementIfDue()
                await root.handlePendingAlert()
                openPendingFeedbackThread()
                // Kainor's replies, at most once a day (F3d items 6 and 7).
                root.askForFeedbackReplies()
            }
            .onChange(of: root.mode) { _, mode in
                switch mode {
                case .live: tour.sessionBegan()
                case .signedOut: tour.signedOut(withReason: root.signInError != nil)
                case .demo: break
                }
                configureWatch()
                Task { await root.handlePendingAlert() }
                openPendingFeedbackThread()
            }
            // A reason for the sign-in screen, heard while signed out, as at the launch
            // restore: the sign-in screen shows it, not the tour.
            .onChange(of: root.signInError) { _, error in
                if error != nil, case .signedOut = root.mode { tour.reasonShown() }
            }
            // A wipe that finds the sign-in screen's Settings open puts the tour in its place:
            // Settings does not come back over the sign-in screen when the tour ends.
            .onChange(of: tour.isShowing) { _, showing in
                if showing { showingSignedOutSettings = false }
            }
            .onReceive(NotificationCenter.default.publisher(for: .openModuleFromAlert)) { _ in
                Task { await root.handlePendingAlert() }
            }
            .onReceive(NotificationCenter.default.publisher(for: FeedbackReplyNotification.open)) { _ in
                openPendingFeedbackThread()
            }
            .overlay(alignment: .bottom) { AlertNoticeOverlay(root: root) }
            .background { RootAlertsHost(root: root) }
            // The organization or the session: the watch is given the new session's
            // services, not an ended one's (loop task 41).
            .modifier(FollowsLiveShell(root: root, changed: configureWatch))
            .onChange(of: root.demoCustomer) { _, _ in configureWatch() }
            // Sign-out began or finished: the wrist says so, rather than reading on the
            // session's ended connection (L8 item 1).
            .onChange(of: root.isSigningOut) { _, _ in configureWatch() }
            .onChange(of: settings.privilegedActivationEnabled) { _, _ in configureWatch() }
            .modifier(SceneChanges(appLock: appLock, root: root, settings: settings))
            .modifier(ConfirmMethodProvider())
            .modifier(MutedAlertsClearing())
            // THIS is the handler that actually runs for an opened URL, in the window iOS
            // opened it in, at a cold launch or later (see the note on AppDelegate). MSAL's
            // redirect goes to MSAL as before; a registration link is this window's to show.
            .onOpenURL { url in
                RegistrationLinkRouter.open(
                    url,
                    signInLibrary: { MSALRedirect.handle($0, sourceApplication: nil) },
                    registrationLink: { parsed in
                        pendingLink = parsed
                        answerPendingLink()
                    })
            }
            .onChange(of: root.isRestoringSession) { _, _ in answerPendingLink() }
            .onChange(of: root.isChangingRegistrations) { _, _ in answerPendingLink() }
            .onChange(of: registrationScreen) { _, _ in answerPendingLink() }
            .onChange(of: showingSignedOutSettings) { _, _ in answerPendingLink() }
            .sheet(item: $registrationScreen) { screen in
                RegistrationSheet(screen: screen,
                                  change: { await root.changeOrganizationRegistration($0) },
                                  close: { registrationScreen = nil })
            }
    }

    /// Opens the thread of a tapped notification of Kainor's reply, at a cold launch or while
    /// running. Not in the demo, which never shows the requests kept on the phone: the tap
    /// waits until the demo ends. Only a request this phone holds is opened, and only once
    /// this window can show it: until then the tap waits (F7d, R2-2).
    private func openPendingFeedbackThread() {
        feedbackThreads.openPending(inDemo: root.mode == .demo, held: { reference in
            FeedbackInbox.shared.reload()
            return FeedbackInbox.shared.request(reference)?.reference
        })
    }

    /// Answers the registration link that arrived, once the launch restore has and no change
    /// of app registrations is under way: the confirmation screen, or why it was not used.
    /// A link opened while a change worked from the confirmation screen or Settings waits
    /// for that screen to close as well (A4 R1-2). For the confirmation screen, Settings opened over the sign-in
    /// screen is closed first, so the screen for the link is what shows; a notice is shown
    /// over whatever is open, and closes nothing (A4 R1-3).
    private func answerPendingLink() {
        guard pendingLink != nil else { return }
        let screenOpen = registrationScreen != nil || showingSignedOutSettings
        if root.isChangingRegistrations {
            if screenOpen { linkWaitsForScreen = true }
            return
        }
        if linkWaitsForScreen {
            guard !screenOpen else { return }
            linkWaitsForScreen = false
        }
        guard let parsed = pendingLink, let answer = root.answer(toLink: parsed) else { return }
        pendingLink = nil
        switch answer {
        case .notice(let notice):
            linkNotices.show(notice)
        case .confirm(let registration):
            let settingsWasOpen = showingSignedOutSettings
            showingSignedOutSettings = false
            Task { @MainActor in
                // A sheet being dismissed does not let another be presented in the same moment.
                if settingsWasOpen { try? await Task.sleep(for: .milliseconds(600)) }
                registrationScreen = .confirm(registration)
            }
        }
    }

    /// The Apple Watch follows the phone's mode: demo, the signed-in tenant, or nothing.
    private func configureWatch() {
        switch root.mode {
        case .demo:
            let quiet = root.demoCustomer == .fabrikam
            WatchConnector.shared.configure(WatchHandlers.demo(approvals: quiet ? demoQuietApprovals : demoApprovals,
                                                               privileged: quiet ? demoQuietPrivileged : demoPrivileged, quiet: quiet))
        case .live:
            WatchConnector.shared.configure(root.liveWatchHandlers(activationEnabled: settings.privilegedActivationEnabled))
        default:
            WatchConnector.shared.configure(nil)
        }
    }

    @ViewBuilder
    private var content: some View {
        switch root.mode {
        case .signedOut:
            signedOut

        case .demo:
            let quiet = root.demoCustomer == .fabrikam
            ModuleShell(
                isDemo: true,
                isPro: true,
                credentials: CredentialsColumns(
                    makeListModel: {
                        DeviceListModel(
                            inventory: PerfProbe.largeDemo
                                ? DemoInventoryProvider(latency: .milliseconds(450), pageSize: 100, fillPageSize: 1000, quiet: quiet, fleet: PerfProbe.largeFleet)
                                : DemoInventoryProvider(quiet: quiet),
                            meter: RevealMeters.demo
                        )
                    },
                    tenantSwitcher: {
                        TenantSwitcherView(
                            homeTenantId: AppRootModel.DemoCustomer.contoso.rawValue,
                            homeLabel: AppRootModel.DemoCustomer.contoso.label,
                            operatingTenantId: root.demoCustomer.rawValue,
                            saved: [TenantReference(tenantId: AppRootModel.DemoCustomer.fabrikam.rawValue,
                                                    label: AppRootModel.DemoCustomer.fabrikam.label)],
                            resolve: { _ in .failure(.notFound) },
                            switchTo: { root.switchDemoCustomer(to: $0).map(SwitchAnswer.failed) ?? .switched },
                            remember: { _ in },
                            forget: { _ in },
                            consentURL: { _ in nil },
                            isDemo: true
                        )
                    },
                    tenantBanner: (label: root.demoCustomer.label, isAwayFromHome: root.demoCustomer != .contoso),
                    detailBuilder: { device in
                        DeviceDetailView(
                            model: DeviceDetailModel(
                                device: device,
                                provider: DemoLapsProvider(platform: device.platform,
                                                           macOSRevealEnabled: AppSettings.shared.macOSRevealEnabled),
                                bitLocker: DemoBitLockerService(),
                                isDemo: true,
                                actionsEnabled: AppSettings.shared.deviceActionsEffective,
                                meter: RevealMeters.demo,
                                // A Mac only: the demo service does not check the platform.
                                fileVault: device.platform == .macOS
                                    ? DemoFileVaultKeyService(revealEnabled: { AppSettings.macOSRevealIsOn() })
                                    : nil,
                                fileVaultRevealEnabled: { AppSettings.macOSRevealIsOn() }
                            ),
                            // Activate, where the live device screen offers it (C11), naming
                            // the device as the live sheet does (W2 item 9).
                            privilegedSheet: Self.demoActivateSheet(Self.demoRoles(quiet: quiet), deviceName: device.deviceName),
                            makeActionsModel: AppSettings.shared.deviceActionsEffective
                                ? { DeviceActionsModel(target: DeviceActionTarget(summary: device), provider: Self.demoCheckedDeviceActions(quiet: quiet)) }
                                : nil
                        )
                    }
                ),
                conditionalAccess: ConditionalAccessColumns(
                    makeListModel: { ConditionalAccessListModel(provider: DemoConditionalAccessProvider(quiet: quiet, large: PerfProbe.largeDemo)) },
                    makeDetailModel: { policy in
                        ConditionalAccessDetailModel(policy: policy, provider: DemoConditionalAccessProvider(quiet: quiet, large: PerfProbe.largeDemo))
                    }
                ),
                signInTriage: PeopleColumns(
                    makeModel: { SignInTriageModel(provider: DemoSignInTriageProvider(quiet: quiet)) },
                    makeDirectory: { PeopleDirectoryModel(provider: DemoSignInTriageProvider(quiet: quiet, large: PerfProbe.largeDemo)) },
                    makeUserActions: AppSettings.shared.userActionsEffective
                        ? { target in UserActionsModel(target: target, provider: Self.demoCheckedUserActions(quiet: quiet), tapIssuer: DemoTemporaryAccessPassService()) }
                        : nil,
                    makeDeviceActions: AppSettings.shared.deviceActionsEffective
                        ? { target in DeviceActionsModel(target: target, provider: Self.demoCheckedDeviceActions(quiet: quiet)) }
                        : nil,
                    snapshot: AppSettings.shared.userActionsEffective
                        ? { target in await demoUserActions.snapshot(of: target) }
                        : nil,
                    makeGroups: AppSettings.shared.groupWritesEffective
                        ? { member in
                            // The demo groups use the HD- prefix, so a reviewer sees an allowed change.
                            let policy = AppSettings.shared.groupWritePolicy
                            return PersonGroupsModel(member: member, provider: demoGroupWrites,
                                                     policy: GroupWritePolicy(mode: policy.mode, prefix: policy.prefix ?? "HD-", administrativeUnit: policy.administrativeUnit))
                        }
                        : nil,
                    // Activate, where the live person screen offers it (C11).
                    privilegedSheet: Self.demoActivateSheet(Self.demoRoles(quiet: quiet))
                ),
                groups: GroupsColumns(
                    makeDirectory: { GroupDirectoryModel(provider: demoGroupWrites) },
                    makePage: { id, listed in
                        // The demo groups use the HD- prefix, as on a person's page. Both are
                        // read again each time the page decides, not once (R1-3).
                        let demoPolicy: @MainActor () -> GroupWritePolicy = {
                            let policy = AppSettings.shared.groupWritePolicy
                            return GroupWritePolicy(mode: policy.mode, prefix: policy.prefix ?? "HD-", administrativeUnit: policy.administrativeUnit)
                        }
                        let people = DemoSignInTriageProvider(quiet: quiet, large: PerfProbe.largeDemo)
                        return GroupPageModel(groupId: id, listed: listed, provider: demoGroupWrites,
                                              policy: demoPolicy(),
                                              writesAllowed: AppSettings.shared.groupWritesEffective,
                                              searchPeople: { try await people.searchUsers(prefix: $0) })
                    }
                ),
                tenantPulse: TenantPulseColumns(
                    makeModel: { TenantPulseModel(provider: DemoTenantPulseProvider(quiet: quiet, large: PerfProbe.largeDemo)) }
                ),
                security: SecurityColumns(
                    makeModel: { SecurityListModel(provider: DemoSecurityProvider(quiet: quiet, large: PerfProbe.largeDemo)) },
                    makeDigestModel: { ThreatDigestModel(provider: DemoThreatDigestProvider()) },
                    emailHunting: DemoEmailHuntingProvider(quiet: quiet)
                ),
                settingsBuilder: {
                    SettingsView(
                        settings: AppSettings.shared,
                        requestDeviceActionsConsent: { nil },   // no tenant in demo mode
                        isDemo: true,
                        shiftLog: demoDeviceActions.shiftLog,
                        // The second sample customer has its own (empty) shift log, as a real
                        // customer would.
                        shiftLogTenantId: quiet ? AppRootModel.DemoCustomer.fabrikam.rawValue : DemoDeviceActionsProvider.tenant,
                        notificationTenants: [NotificationTenant(id: "demo", label: "Demo organization")],
                        notificationsStore: demoNotificationPreferences,
                        tenantId: nil,
                        meter: RevealMeters.demo,
                        endSession: { await root.signOut() },
                        // App Review evaluates in demo mode and must be able to reach the
                        // purchase screen. StoreKit talks to Apple, not to us.
                        subscriptions: root.subscriptions
                    )
                },
                // The same screen with the demo provider, which sends nothing and holds no
                // sign-in (`PrivilegedAccessView.demo`).
                privilegedColumn: { PrivilegedAccessView.demo(quiet ? demoQuietPrivileged : demoPrivileged) },
                makeApprovals: { ApprovalsModel(provider: quiet ? demoQuietApprovals : demoApprovals) },
                openRoute: $root.openRoute,
                savedSearches: root.demoSavedSearches,
                crossTenant: root.demoCrossTenantSetup,
                pendingSearch: $root.pendingSearch
            )
            .environment(\.awayTenant, quiet ? root.demoCustomer.label : nil)
            // Keyed by the sample customer, as the live shell is by tenant and session: a
            // switch rebuilds every module's model.
            .id(root.demoCustomer.rawValue)
            .transition(.opacity)

        case .live:
            if root.liveSession != nil {
                // Built on the session the host hands over, and built again whenever the
                // organization or the session changes (`LiveShellHost`).
                LiveShellHost(root: root) { session in
                    ModuleShell(
                        isDemo: false,
                        isPro: root.isPro,
                        credentials: CredentialsColumns(
                            makeListModel: {
                                DeviceListModel(
                                    inventory: session.inventory,
                                    meter: RevealMeters.live,
                                    isPro: root.isPro,
                                    nameResolver: session.names,
                                    settings: AppSettings.shared,
                                    shortcutStore: DeviceShortcutStores.live,
                                    // Keyed by the tenant being OPERATED in, not the signed-in
                                    // one, so an MSP's favourites follow the customer they
                                    // switched to.
                                    tenantId: root.operatingTenantId ?? root.signedInTenantId,
                                    // After Microsoft ended the session, the list's control is
                                    // the session check's sign-in, as the BitLocker list's is.
                                    signInAfterEnd: { await root.signInAfterSessionEnded() }
                                )
                            },
                            tenantSwitcher: root.canSwitchTenants ? { root.liveTenantSwitcher() } : nil,
                            onAppearRefresh: { await root.refreshTenants() },
                            tenantBanner: root.operatingTenantLabel.map {
                                (label: $0, isAwayFromHome: root.isOperatingAwayFromHome)
                            },
                            detailBuilder: { device in
                                DeviceDetailView(
                                    model: DeviceDetailModel(
                                        device: device,
                                        provider: session.provider(for: device.platform),
                                        bitLocker: session.bitLocker(),
                                        isDemo: false,
                                        actionsEnabled: AppSettings.shared.deviceActionsEffective,
                                        meter: RevealMeters.live,
                                        isPro: root.isPro,
                                        bitLockerApprovalLink: { await root.bitLockerApprovalURL() },
                                        bitLockerApprovalInEntra: root.registrations.organization != nil,
                                        passwordApprovalLink: { await root.passwordApprovalURL() },
                                        // After Microsoft ended the session: what the session
                                        // check gives, never a sign-in over a live session
                                        // (fix 5b; fix 8, from fix 5b's review, R2-4).
                                        signInAfterEnd: { await root.signInAfterSessionEnded() },
                                        fileVault: session.fileVault(for: device.platform),
                                        fileVaultRevealEnabled: { AppSettings.macOSRevealIsOn() }
                                    ),
                                    // Not offered when the organization turned Privileged Access off,
                                    // which also takes "Activate your role" off the device screen.
                                    privilegedSheet: AppModule.privilegedAccess.isEnabled ? {
                                        privilegedAccessView(deviceName: device.deviceName, embedded: false)
                                    } : nil,
                                    makeActionsModel: AppSettings.shared.deviceActionsEffective
                                        ? { DeviceActionsModel(target: DeviceActionTarget(summary: device), provider: session.deviceActions) }
                                        : nil
                                )
                            }
                        ),
                        conditionalAccess: ConditionalAccessColumns(
                            makeListModel: { ConditionalAccessListModel(provider: session.conditionalAccess) },
                            makeDetailModel: { policy in
                                ConditionalAccessDetailModel(policy: policy, provider: session.conditionalAccess)
                            },
                            requestConsent: { await root.requestConditionalAccessConsent() },
                            requestChangesConsent: { await root.requestConditionalAccessChangesConsent() }
                        ),
                        signInTriage: PeopleColumns(
                            makeModel: { SignInTriageModel(provider: session.signInTriage) },
                            makeDirectory: { PeopleDirectoryModel(provider: session.signInTriage) },
                            requestConsent: { await root.requestSignInTriageConsent() },
                            requestSecondAddressConsent: { await root.requestSecondAddressConsent() },
                            makeUserActions: AppSettings.shared.userActionsEffective
                                ? { target in UserActionsModel(target: target, provider: session.userActions, tapIssuer: session.temporaryAccessPass) }
                                : nil,
                            makeDeviceActions: AppSettings.shared.deviceActionsEffective
                                ? { target in DeviceActionsModel(target: target, provider: session.deviceActions) }
                                : nil,
                            snapshot: AppSettings.shared.userActionsEffective
                                ? { target in await session.userActions.snapshot(of: target) }
                                : nil,
                            makeGroups: AppSettings.shared.groupWritesEffective
                                ? { member in PersonGroupsModel(member: member, provider: session.groupWrites, policy: AppSettings.shared.groupWritePolicy) }
                                : nil,
                            // As on the device screen: not offered when the organization turned
                            // Privileged Access off.
                            privilegedSheet: AppModule.privilegedAccess.isEnabled ? {
                                privilegedAccessView(deviceName: nil, embedded: false)
                            } : nil
                        ),
                        groups: GroupsColumns(
                            makeDirectory: { GroupDirectoryModel(provider: session.groupWrites) },
                            makePage: { id, listed in
                                let people = session.signInTriage
                                // Policy and switch are read each time the page decides (R1-3). The
                                // module's permission request goes with the page, so a page opened
                                // from a person's groups offers it too (R1-1, R1-2).
                                return GroupPageModel(groupId: id, listed: listed, provider: session.groupWrites,
                                                      policy: AppSettings.shared.groupWritePolicy,
                                                      writesAllowed: AppSettings.shared.groupWritesEffective,
                                                      searchPeople: { try await people.searchUsers(prefix: $0) },
                                                      requestConsent: { await root.requestGroupsConsent() })
                            },
                            requestConsent: { await root.requestGroupsConsent() }
                        ),
                        tenantPulse: TenantPulseColumns(
                            makeModel: { TenantPulseModel(provider: session.tenantPulse) },
                            requestConsent: { await root.requestTenantPulseConsent() }
                        ),
                        security: SecurityColumns(
                            makeModel: { SecurityListModel(provider: session.security) },
                            makeDigestModel: { ThreatDigestModel(provider: session.threatDigest) },
                            requestConsent: { await root.requestSecurityConsent() },
                            emailHunting: session.emailHunting,
                            requestHuntingConsent: { await root.requestHuntingConsent() }
                        ),
                        settingsBuilder: {
                            SettingsView(
                                settings: AppSettings.shared,
                                requestDeviceActionsConsent: { await root.requestDeviceActionsConsent() },
                                requestUserActionsConsent: { await root.requestUserActionsConsent() },
                                requestGroupWritesConsent: { await root.requestGroupWritesConsent() },
                                isDemo: false,
                                shiftLog: session.shiftLog,
                                shiftLogTenantId: session.tenantId,
                                notificationTenants: root.notificationTenants,
                                notificationsStore: AlertsRunner.preferencesStore,
                                tenantId: root.signedInTenantId,
                                meter: RevealMeters.live,
                                isPro: root.isPro,
                                entitlement: Entitlements.live,
                                entitlementDidChange: { root.recomputeEntitlement() },
                                lastAuthFailure: { await session.auth.lastAuthFailure },
                                signedInDomain: root.signedInDomain,
                                signedInAccount: root.signedInUsername,
                                operatingLabel: root.isOperatingAwayFromHome ? root.operatingTenantLabel : nil,
                                endSession: { await root.signOut() },
                                // Nil hides Settings' role activation rows, for the same switch (R2-3).
                                requestPrivilegedConsent: AppModule.privilegedAccess.isEnabled
                                    ? { await root.requestPrivilegedActivationConsent() } : nil,
                                requestUserNamesConsent: { await root.requestUserNamesConsent() },
                                turnOnAppProtection: { await root.turnOnAppProtection() },
                                requestMacOSRevealConsent: { await root.requestMacOSRevealConsent() },
                                registrations: SettingsRegistrations(
                                    waiting: root.updateWaiting,
                                    awayFromHome: root.isOperatingAwayFromHome,
                                    customerCount: root.savedTenants.count,
                                    finishReadUpgrade: { await root.finishReadUpgrade() },
                                    // The link is for the organization Finish updating signs in to.
                                    readConsentURL: root.updateWaiting == .thisCustomer ? root.consentURL(for: .read) : root.readApprovalURL,
                                    writeRouteChoice: root.writeRouteChoice,
                                    setWriteRouteChoice: { await root.setWriteRouteChoice($0) },
                                    writeAppNote: root.writeAppNote),
                                privilegedSheet: AppModule.privilegedAccess.isEnabled ? {
                                    privilegedAccessView(deviceName: nil, embedded: false)
                                } : nil,
                                subscriptions: root.subscriptions,
                                appRegistrations: root.appRegistrationsSetting()
                            )
                        },
                        privilegedColumn: {
                            privilegedAccessView(deviceName: nil, embedded: true)
                        },
                        makeApprovals: { ApprovalsModel(provider: session.approvals) },
                        openRoute: $root.openRoute,
                        // Pro, like the modules most searches belong to.
                        savedSearches: root.isPro ? root.savedSearches : nil,
                        // MSP: the switcher's plan, and Pro for the saved searches it runs.
                        crossTenant: root.isPro && root.canSwitchTenants ? root.crossTenantSetup(session: session) : nil,
                        pendingSearch: $root.pendingSearch,
                        updateWaiting: root.updateWaiting,
                        readApproval: root.missingReadAreas.map { areas in
                            ReadApprovalNotice(areas: areas, consentURL: root.readApprovalURL,
                                               dismiss: { root.dismissReadApproval() })
                        }
                    )
                    .environment(\.awayTenant, root.isOperatingAwayFromHome ? root.operatingTenantLabel : nil)
                    // After a module's read met Microsoft's end of the session: what the session
                    // check gives, as the device list and Privileged Access offer (M4).
                    .environment(\.signInAfterSessionEnded, { await root.signInAfterSessionEnded() })
                }
                .transition(.opacity)
            } else {
                // A .live mode with no session shouldn't happen. Recover to signed out
                // rather than showing a blank screen or substituting a data source.
                ProgressView().task { await root.signOut() }
            }
        }
    }

    /// Activate from a demo device or person (C11): the demo's Privileged Access screen as a
    /// sheet, with the demo provider behind every closure, so nothing reaches Microsoft. Nil,
    /// as in the live app, when the organization turned Privileged Access off.
    static func demoActivateSheet(_ provider: DemoPrivilegedAccessProvider, deviceName: String? = nil,
                                  moduleOn: Bool = AppModule.privilegedAccess.isEnabled) -> (() -> PrivilegedAccessView)? {
        guard moduleOn else { return nil }
        // A sheet, not the module's column: it has its own Cancel and Done, and names the
        // device it is opened from, if any.
        return { PrivilegedAccessView.demo(provider).asSheet(deviceName: deviceName) }
    }

    /// The demo customer's eligible and active roles: the sample customer's, or the quiet
    /// second one's. The same provider the demo's Privileged Access column shows.
    static func demoRoles(quiet: Bool) -> DemoPrivilegedAccessProvider {
        quiet ? demoQuietPrivileged : demoPrivileged
    }

    /// The demo's device actions, refused as the live gate refuses them while none of their
    /// roles is active in the demo customer's roles (C11-c item 2, W2 item 3).
    static func demoCheckedDeviceActions(quiet: Bool) -> DemoRoleCheckedDeviceActions {
        demoDeviceActions.checkingRoles(in: demoRoles(quiet: quiet))
    }

    /// The demo's person actions, under the same check.
    static func demoCheckedUserActions(quiet: Bool) -> DemoRoleCheckedUserActions {
        demoUserActions.checkingRoles(in: demoRoles(quiet: quiet))
    }

    /// One construction for the three places PIM activation appears: the module column,
    /// the sheet from a device, and the sheet from Settings. Same closures, same root.
    private func privilegedAccessView(deviceName: String?, embedded: Bool) -> PrivilegedAccessView {
        PrivilegedAccessView(
            deviceName: deviceName,
            loadEligible: { await root.loadEligibleAccess() },
            activate: { access, justification, ticket, duration, policy in
                await root.activatePrivilegedAccess(
                    access, justification: justification,
                    ticketNumber: ticket, duration: duration, policy: policy)
            },
            requestConsent: { await root.requestPrivilegedActivationConsent() },
            policy: { await root.privilegedPolicy(for: $0) },
            recheck: { requestId, access in
                await root.recheckPrivilegedRequest(requestId, for: access)
            },
            // After Microsoft ended the session: what the session check gives (fix 8).
            signInAfterEnd: { await root.signInAfterSessionEnded() },
            isEmbedded: embedded
        )
    }

    @ViewBuilder
    private var signedOut: some View {
        if root.signOutFinishing {
            // A sign-out is finishing here or in another window: Sign in waits for it, so it
            // is not offered until it has finished (L3).
            SigningOutPlaceholder()
        } else {
            signedOutScreen
        }
    }

    @ViewBuilder
    private var signedOutScreen: some View {
        switch FirstLaunchTour.signedOutScreen(restoring: root.isRestoringSession, tourShowing: tour.isShowing,
                                               hasReason: root.signInError != nil) {
        case .restoring:
            // A brief, quiet placeholder rather than the sign-in screen. Flashing "Sign in
            // with Microsoft" at somebody who is already signed in reads as having been
            // logged out, which is alarming for no reason.
            VStack(spacing: 12) {
                ProgressView()
                Text("Restoring your session…")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        case .tour:
            // The whole window, on iPhone and iPad alike: nothing else is on screen yet.
            firstLaunchTour
        case .signIn:
            signInScreen
        }
    }

    private var firstLaunchTour: some View {
        let startingPage: Int
        #if DEBUG
        startingPage = FirstLaunchTour.requestedPage
        #else
        startingPage = 0
        #endif
        return TourView(
            ending: tour.ending(for: root),
            onSkip: { tour.skip() },
            startingPage: startingPage)
    }

    private var signInScreen: some View {
        VStack(spacing: 0) {
            let approval = root.signInApproval
            SignInView(
                consentState: root.consentState,
                consentURL: approval.link,
                isBusy: root.isSigningIn || root.isChangingRegistrations,
                onOpenSettings: { showingSignedOutSettings = true },
                organizationRegistration: approval.organization,
                onUseOrganizationRegistration: root.registrationLocked ? nil : { registrationScreen = .entry },
                busyTitle: root.isChangingRegistrations ? SignInView.changingRegistrationsTitle : nil
            ) {
                Task { await root.signIn() }
            }
            .sheet(isPresented: $showingSignedOutSettings) {
                // No tenant, so nothing tenant-scoped is offered: no consent requests, no
                // license, no sign-out. What IS here is the diagnostics report, with the
                // most recent sign-in failure attached, the reason this sheet exists.
                SettingsView(
                    settings: AppSettings.shared,
                    requestDeviceActionsConsent: { "Sign in first." },
                    isDemo: false,
                    tenantId: nil,
                    meter: RevealMeters.live,
                    isPro: root.isPro,
                    lastAuthFailure: { await root.auth?.lastAuthFailure },
                    hasSession: false,
                    appRegistrations: root.appRegistrationsSetting()
                )
            }

            if let error = root.signInError {
                Text(error)
                    .font(.footnote)
                    .foregroundStyle(.red)
                    .padding(.horizontal, 24)
                    .padding(.bottom, 8)
            }

            // Demo entry lives here so a reviewer (or a prospect) can evaluate the app
            // without a tenant. Understated on purpose, it isn't the primary path.
            Button("Explore with demo data") {
                root.enterDemoMode()
            }
            .font(.footnote.weight(.medium))
            .padding(.bottom, 20)
        }
    }

}

// MARK: - Graph diagnostics

// `GraphDiagnostics`, which turns a GraphClient call record into a diagnostics event, is in
// DiagnosticsKit since C10a, where the Mac menu bar app can use it too.

// MARK: - previews

#Preview("Device list (demo)") {
    NavigationStack {
        DeviceListView(
            model: DeviceListModel(inventory: DemoInventoryProvider(latency: .milliseconds(1))),
            isDemo: true,
            selection: .constant(nil),
            searchPresented: .constant(false)
        )
    }
}

#Preview("Windows detail (demo)") {
    NavigationStack {
        DeviceDetailView(
            model: DeviceDetailModel(
                device: DemoInventoryProvider.fleet[0],
                provider: DemoLapsProvider(platform: .windows, latency: .milliseconds(1)),
                bitLocker: DemoBitLockerService(latency: .milliseconds(1)),
                isDemo: true,
                actionsEnabled: true
            )
        )
    }
}

#Preview("Windows, not Entra-joined") {
    NavigationStack {
        DeviceDetailView(
            model: DeviceDetailModel(
                device: DemoInventoryProvider.fleet[4],
                provider: DemoLapsProvider(platform: .windows, latency: .milliseconds(1)),
                bitLocker: DemoBitLockerService(latency: .milliseconds(1)),
                isDemo: true,
                actionsEnabled: true
            )
        )
    }
}

#Preview("macOS detail (reveal unavailable)") {
    NavigationStack {
        DeviceDetailView(
            model: DeviceDetailModel(
                device: DemoInventoryProvider.fleet[5],
                provider: DemoLapsProvider(platform: .macOS, latency: .milliseconds(1)),
                bitLocker: DemoBitLockerService(latency: .milliseconds(1)),
                isDemo: true,
                actionsEnabled: true
            )
        )
    }
}

/// The notice after a switch made for an alert. Its own view, so a notice coming and going
/// redraws only itself, not the root. Keyed by its text, so a second notice within four
/// seconds stays its own four rather than going with the first.
private struct AlertNoticeOverlay: View {
    let root: AppRootModel

    var body: some View {
        ZStack(alignment: .bottom) {
            if let notice = root.alertNotice {
                NoticeCapsule(text: notice)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                    .task(id: notice) {
                        try? await Task.sleep(for: .seconds(4))
                        if root.alertNotice == notice { root.alertNotice = nil }
                    }
            }
        }
        .animation(.easeInOut(duration: 0.25), value: root.alertNotice)
    }
}

/// The two alerts the root can raise, read here rather than in the root's body.
private struct RootAlertsHost: View {
    let root: AppRootModel

    var body: some View {
        Color.clear
            .alert("Alert Not Opened", isPresented: Binding(
                get: { root.alertFailure != nil },
                set: { if !$0 { root.alertFailure = nil } })) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(root.alertFailure ?? "")
            }
            .alert("Search Not Opened", isPresented: Binding(
                get: { root.searchFailure != nil },
                set: { if !$0 { root.searchFailure = nil } })) {
                Button("OK", role: .cancel) {}
            } message: {
                Text(root.searchFailure ?? "")
            }
    }
}

/// The lock's part of the root, observed here rather than by the root's body, so locking
/// and unlocking redraw this layer and not the whole app (OPTIMIZATION-PLAN.md, step H).
///
/// The lock itself is a window above everything in this scene, sheets and alerts
/// included; see AppLockPresenter. The cover here is the fallback for the moment before
/// that window exists, and it never prompts on its own. A full cover rather than a
/// conditional branch, so the app underneath keeps its state: an admin who unlocks lands
/// back exactly where they were rather than on a freshly reloaded device list.
private struct AppLockLayer: ViewModifier {
    let appLock: AppLockModel
    let presenter: AppLockPresenter

    func body(content: Content) -> some View {
        content
            .accessibilityHidden(appLock.isLocked)
            .overlay {
                if appLock.isLocked {
                    AppLockScreen(model: appLock, promptsOnAppear: false)
                }
            }
            .onChange(of: appLock.isLocked, initial: true) { _, locked in presenter.setLocked(locked) }
    }
}

/// What the root does on a scene change, reading the scene phase itself. In the root's
/// body, every change rebuilt the whole app: twice for each Face ID prompt of a reveal
/// How this device confirms it's you, for every screen's words and icons. Read at launch
/// and again on each return from the background, since Face ID or a passcode can be set
/// up in Settings meanwhile; not after a Face ID prompt, which only passes through
/// inactive. Its own modifier, reading the scene phase itself, so the root does not redraw.
private struct ConfirmMethodProvider: ViewModifier {
    @Environment(\.scenePhase) private var scenePhase
    @State private var method = ConfirmMethod(BiometricGate().availability())
    @State private var wasInBackground = false

    func body(content: Content) -> some View {
        content
            .environment(\.confirmMethod, method)
            .onChange(of: scenePhase) { _, phase in
                if phase == .background { wasInBackground = true }
                guard phase == .active, wasInBackground else { return }
                wasInBackground = false
                let now = ConfirmMethod(BiometricGate().availability())
                if now != method { method = now }
            }
    }
}

/// (active, inactive, active), and for every notification banner and Control Center.
/// The same calls in the same order as before.
private struct SceneChanges: ViewModifier {
    let appLock: AppLockModel
    let root: AppRootModel
    let settings: AppSettings
    @Environment(\.scenePhase) private var scenePhase
    /// Set on the way into the background, so the return can be told from a prompt.
    @State private var wasInBackground = false

    func body(content: Content) -> some View {
        content
            .onChange(of: scenePhase) { _, phase in
                // Back from the background only, not from inactive: a Face ID prompt makes
                // the app inactive, and each one used to read the tenant for the wrist. The
                // way back passes through inactive, so the background is remembered.
                if phase == .background { wasInBackground = true }
                if phase == .active, wasInBackground {
                    wasInBackground = false
                    WatchConnector.shared.requestPush()
                    // Microsoft is asked whether the session still stands (CAE-PLAN.md).
                    root.cameToFront()
                    // And Kainor's feedback service for replies, at most once a day (F3d).
                    root.askForFeedbackReplies()
                }
                if phase == .background {
                    AlertsRunner.scheduleIfNeeded()
                    root.wentToBackground()
                    // Every countdown, from the root: an action is sent only while its Undo
                    // is on screen. The screens' own handlers sit on list rows that come
                    // and go with scrolling (second review, R2-24).
                    Task { await PendingActions.shared.cancelAll() }
                }
                // `isSigningIn` suppresses locking outright: a sign-in that outlasts the
                // grace period, waiting on an Authenticator push, must not return to a lock
                // screen sitting on top of MSAL's flow.
                appLock.sceneChanged(
                    to: phase,
                    enabled: settings.appLockEffective,
                    isSigningIn: root.isSigningIn)
            }
    }
}

/// Instant alerts ask the sign-in library for their token at the person's own organization
/// (V2.1-PLAN.md, item 5, D1).
extension MSALAuthManager: InstantAlertsSignIn {}

/// What `AppRootModel` asks of its sign-in manager: the sign-in library's in the app, a
/// stand-in in the app's tests, so the session check's answers, sign-out, a switch and
/// Instant alerts run there without signing anyone in (R2-30). Each member is the
/// manager's own, unchanged.
nonisolated protocol AppSignIn: AnyObject, WriteRouteSetting, InstantAlertsSignIn {
    var currentSession: (account: AdminAccount, session: Int)? { get async }
    var registrationRoute: RegistrationRoute { get async }
    var customersWaitingToMove: Set<String> { get async }
    var lastAuthFailure: AuthFailureDetail? { get async }
    var lastSessionStanding: SessionStanding? { get async }
    /// What the read registration holds, as the last sign-in or session check through it
    /// said, for the session going on (V2.1-ITEM9-PLANS.md, part 9b). Nothing reads it yet.
    var grantedReadScopes: [String]? { get async }
    func restoreSession() async -> AdminAccount?
    func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?)
        async throws -> (account: AdminAccount, earlierToken: String?)
    func refuseSignIn(account: AdminAccount) async throws
    func refuseRestore(account: AdminAccount) async throws
    func setActiveTenant(_ tenantId: String?) async throws
    func checkSession() async -> SessionStanding
    func dropSession() async
    func forgetEveryone() async -> Bool
    /// Whether any registration's cache still holds someone (A4, R1-1).
    var keepsAnyone: Bool { get async }
    /// Everyone the registrations' caches hold, or nil when a cache could not be read (F7e).
    var keptPeople: Set<String>? { get async }
    func forgetReadRoute(for tenantId: String) async
    func moveReadsToReadRegistration(customers: [String]) async throws
}

extension AppSignIn {
    /// For the app tests' stand-ins written before A4, which keep nobody between a sign-out
    /// and a restore. The sign-in library's manager answers for itself.
    var keepsAnyone: Bool { get async { false } }
    /// Read from `keepsAnyone`, for the stand-ins, whose caches can always be read.
    var keptPeople: Set<String>? { get async { await keepsAnyone ? ["someone"] : [] } }
}

extension MSALAuthManager: AppSignIn {}
