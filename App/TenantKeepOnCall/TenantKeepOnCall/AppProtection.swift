import Foundation
import AuthKit
import ManagedConfigKit
import RelayKit
import IntuneMAMSwift

// Intune App Protection.
//
// The one file that touches Microsoft's Intune App SDK, the only closed-source component in
// the app. The SDK is linked to the app target and nothing else: TenantKeepKit does not depend
// on it, so no module in the package can import it, and CredentialKit least of all.
//
// What that does not give: the SDK runs in the app's process. When an organization's policy
// is in force it hooks the pasteboard, files, the Keychain and the network for the whole
// app, credentials screen included, and there is no source to read. That is the trade an
// organization asks for when it targets the app with a policy, and it is said in the README.
//
// What happens with no policy: no hooks. The SDK still fetches its own feature settings from
// Microsoft at launch and keeps a few items of its own in the Keychain group
// com.microsoft.intune.mam. docs/NETWORK-TRANSPARENCY.md lists the host.
//
// The SDK never signs in. It asks this file for a token (`getAccessToken`), and the token
// comes from the app's own sign-in manager through the TenantKeep App Protection
// registration, or the organization's own app protection app when its configuration names
// one (A6b), which holds that one permission and nothing on Microsoft Graph. With no token
// to give, the SDK is told so and enrols nobody.

/// What the app shows about protection for the signed-in account.
enum AppProtectionState: Equatable, Sendable {
    /// Nothing has been asked of Intune for this account.
    case idle
    /// Asked, no answer yet.
    case checking
    /// A policy from the organization is in force.
    case managed
    /// Intune answered and no policy is targeted at this person.
    case notTargeted
    /// Intune answered that this person has no Intune licence, so no policy can apply.
    case notLicensed
    /// The TenantKeep App Protection registration has no sign-in to use.
    case needsSignIn
    /// Anything else, with Microsoft's status number for a support report.
    case failed(code: Int)
}

/// Gives the SDK a token for Microsoft's Mobile Application Management service, or nil.
typealias AppProtectionTokenSource = @Sendable (_ objectId: String, _ resource: String) async -> AppProtectionToken?

/// What the app says about turning app protection on, naming the app the token comes from:
/// Kainor's TenantKeep App Protection, approved at tenantkeep.app/consent, or the
/// organization's own app protection app when its configuration names one (A6b R1-3), which
/// its administrators approve in their own tenant and which tenantkeep.app/consent does not
/// reach. `source` is the registrations in use, as `RegistrationSource.resolve` reads them.
nonisolated enum AppProtectionWords {

    static func usesOrganizationsApp(_ source: RegistrationSource) -> Bool {
        source.organization?.appProtectionClientId != nil
    }

    /// The Settings footer before a policy applies.
    static func footer(_ source: RegistrationSource) -> String {
        let app = usesOrganizationsApp(source)
            ? "your organization's own app protection app, which an Entra administrator in your organization approves"
            : AppRegistration.appProtection.displayName + ", which your organization approves separately"
        return "For organizations that protect apps with Microsoft Intune. Turning this on signs you in to "
            + app + ", and asks Intune whether a policy applies to you. With no policy, nothing changes."
    }

    /// The footer for the registrations in use now.
    static var footerNow: String { footer(RegistrationsInUse.standard.source) }

    /// Microsoft says the app is not approved.
    static func approvalNeeded(_ source: RegistrationSource) -> String {
        guard usesOrganizationsApp(source) else {
            return "Your organization hasn't approved " + AppRegistration.appProtection.displayName
                + ". An Entra administrator can approve it at tenantkeep.app/consent."
        }
        return "Your organization hasn't approved its own app protection app. An Entra administrator in your organization can approve it in the Microsoft Entra admin center."
    }

    /// The person closed Microsoft's sign-in.
    static func cancelled(_ source: RegistrationSource) -> String {
        "Sign-in wasn't completed. If Microsoft said approval is needed: " + approvalNeeded(source)
    }

    /// Any other failure to get the token.
    static func couldNotSignIn(_ source: RegistrationSource) -> String {
        let app = usesOrganizationsApp(source) ? "your organization's app protection app" : AppRegistration.appProtection.displayName
        return "Couldn't sign in to " + app + ". Check your connection and try again."
    }
}

/// The app channel's `signIn.` keys kept through an unenrolment (`AppChannelKeep`), as a
/// change of app registrations made in the app reads and ends them (A6c item 1): whether
/// they alone set the registrations now, so they do not lock the setting, and the end of
/// their keeping. Over the app's own defaults; a test gives a suite of its own.
struct KeptSignInKeys {
    let onlyKept: () -> Bool
    let end: () -> Void

    init(defaults: UserDefaults) {
        onlyKept = { ManagedConfigStore.signInOnlyKept(in: defaults) }
        end = { AppProtection.endKeeping(in: defaults) }
    }

    static var standard: KeptSignInKeys { KeptSignInKeys(defaults: .standard) }
}

struct AppProtectionToken: Sendable {
    let accessToken: String
    let username: String
    let objectId: String
    let tenantId: String
}

@MainActor
@Observable
final class AppProtection {
    nonisolated deinit {} // DeinitPathTests
    static let shared = AppProtection()

    private(set) var state: AppProtectionState = .idle

    /// Whether an organization's policy is in force for the person signed in.
    private(set) var policyInForce = false
    /// What that policy lets a notification show. `full` with no policy.
    private(set) var notificationDetail = NotificationDetail.current()

    /// Why the Apple Watch is sent nothing, or nil when it may have the tenant's data.
    /// Microsoft's SDK does not exist on the watch, so a policy cannot protect what is sent
    /// there: while one is in force the phone sends nothing, unless the organization says
    /// otherwise with `watch.allowed`.
    var watchWithheld: String? {
        guard policyInForce, !ManagedConfigStore.shared.config.watchAllowed else { return nil }
        return "Your organization's Intune policy keeps TenantKeep's data on your iPhone."
    }

    /// Set once the app has a sign-in manager. Until then every request is answered "none".
    var tokenSource: AppProtectionTokenSource? {
        get { bridge.tokenSource.value }
        set { bridge.tokenSource.value = newValue }
    }

    /// Called when Intune orders this account's data removed (a selective wipe). Returns
    /// whether everything went.
    var wipe: (@Sendable (_ objectId: String) async -> Bool)? {
        get { bridge.wipe.value }
        set { bridge.wipe.value = newValue }
    }

    /// Everything the app wrote outside the Keychain: its Application Support and Caches
    /// folders, its temporary files, what it shares with the notification extension and the
    /// watch, and its settings. Microsoft's SDK keeps its own state elsewhere, in
    /// Library/.IntuneMAM and its Keychain group, and its settings are left alone.
    nonisolated static func eraseFilesAndSettings() -> Bool {
        let files = FileManager.default
        let group = "group.com.kainor.tenantkeep.oncall"
        var complete = true
        var doomed: [URL] = []
        for folder in [FileManager.SearchPathDirectory.applicationSupportDirectory, .cachesDirectory] {
            guard let url = files.urls(for: folder, in: .userDomainMask).first else { continue }
            doomed += (try? files.contentsOfDirectory(at: url, includingPropertiesForKeys: nil)) ?? []
        }
        doomed += (try? files.contentsOfDirectory(at: files.temporaryDirectory, includingPropertiesForKeys: nil)) ?? []
        if let shared = files.containerURL(forSecurityApplicationGroupIdentifier: group) {
            // The system keeps the group's settings under Library; those go by name below.
            doomed += ((try? files.contentsOfDirectory(at: shared, includingPropertiesForKeys: nil)) ?? [])
                .filter { $0.lastPathComponent != "Library" }
        }
        for url in doomed where Self.isOurs(url.lastPathComponent) {
            do {
                try files.removeItem(at: url)
            } catch {
                // Gone already is as good as removed.
                if files.fileExists(atPath: url.path) { complete = false }
            }
        }
        URLCache.shared.removeAllCachedResponses()
        for defaults in [UserDefaults.standard, UserDefaults(suiteName: group)].compactMap({ $0 }) {
            let standard = defaults === UserDefaults.standard
            eraseSettings(in: defaults, domain: standard ? (Bundle.main.bundleIdentifier ?? "") : group,
                          inUse: standard ? .standard : nil)
        }
        return complete
    }

    /// Every setting in one place but Microsoft's SDK's and one of the app's: the record that
    /// Microsoft ended a session (`SessionEndRecord`), which names nobody. An erase that
    /// follows a disabled account must not forget why the session ended (fix 5a), which the
    /// sign-in after it is to read (fix 5b).
    ///
    /// `inUse`, the record of the app registrations in use kept in `defaults`, is told to
    /// read again once its record has gone, so this process and the next launch agree on
    /// Kainor's (A3 R1-2). The erase empties the sign-ins before it reaches the settings, but
    /// a step that fails does not stop the ones after it (`OrganizationErase.run`), so this
    /// runs whether or not every sign-in and cache went. When they did not, an account can be
    /// left in the cache of an organization registration this record no longer names, which
    /// no sign-out under Kainor's reaches; the wipe then answers incomplete (A3 R2-2).
    nonisolated static func eraseSettings(in defaults: UserDefaults, domain: String, inUse: RegistrationsInUse? = nil) {
        for key in (defaults.persistentDomain(forName: domain) ?? [:]).keys
        where !Self.isMicrosofts(key) && !SessionEndRecord.outlastsAnErase(key) {
            defaults.removeObject(forKey: key)
        }
        inUse?.readAgain()
    }

    /// Whether a file or folder is the app's to delete. Not Microsoft's SDK's own folders,
    /// which it removes itself, and not the record iOS keeps in every container, which
    /// nobody can delete. Counting either as a failure made a wipe that removed everything
    /// report itself incomplete: seen on a phone, 2026-11-24.
    nonisolated static func isOurs(_ name: String) -> Bool {
        !name.hasPrefix(".IntuneMAM") && !name.hasPrefix(".com.apple.")
    }

    /// A settings key Microsoft's SDK may have written. The app writes none like it.
    nonisolated static func isMicrosofts(_ key: String) -> Bool {
        let lowered = key.lowercased()
        return lowered.hasPrefix("com.microsoft.") || lowered.contains("intune") || lowered.hasPrefix("mam")
    }

    private let bridge = Bridge()
    @ObservationIgnored private var observers: [any NSObjectProtocol] = []
    @ObservationIgnored private var lastSeen = ""

    private init() {}

    /// Before `willFinishLaunching` returns: the SDK reads its policy delegate there.
    func start() {
        bridge.report = { [weak self] state in
            Task { @MainActor [weak self] in
                self?.state = state
                self?.refresh()
            }
        }
        IntuneMAMEnrollmentManager.instance().delegate = bridge
        IntuneMAMPolicyManager.instance().delegate = bridge
        #if DEBUG
        // Microsoft's SDK says what it is doing to whoever asks. Debug builds ask.
        IntuneMAMPolicyManager.instance().logger = bridge
        #endif
        for name in [NSNotification.Name.IntuneMAMPolicyDidChange, .IntuneMAMAppConfigDidChange] {
            observers.append(NotificationCenter.default.addObserver(forName: name, object: nil, queue: .main) { [weak self] _ in
                Task { @MainActor [weak self] in self?.refresh() }
            })
        }
        refresh()
        Self.traceHoldings("at launch")
    }

    /// Debug builds only: the names of what the app holds, never the contents. For checking
    /// what an organization's wipe left behind.
    nonisolated static func traceHoldings(_ when: String) {
        #if DEBUG
        var lines: [String] = []
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecMatchLimit as String: kSecMatchLimitAll,
            kSecReturnAttributes as String: true
        ]
        var found: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &found)
        var items: [String: Int] = [:]
        for item in (found as? [[String: Any]]) ?? [] {
            let group = (item[kSecAttrAccessGroup as String] as? String ?? "?").split(separator: ".").dropFirst().joined(separator: ".")
            let service = String((item[kSecAttrService as String] as? String ?? "?").prefix(28))
            items[group + " | " + service, default: 0] += 1
        }
        lines.append("keychain status \(status), \(items.values.reduce(0, +)) items")
        for (name, count) in items.sorted(by: { $0.key < $1.key }) { lines.append("  keychain " + name + " x\(count)") }
        let files = FileManager.default
        for folder in [FileManager.SearchPathDirectory.applicationSupportDirectory, .documentDirectory] {
            guard let url = files.urls(for: folder, in: .userDomainMask).first,
                  let walker = files.enumerator(at: url, includingPropertiesForKeys: [.fileSizeKey]) else { continue }
            for case let file as URL in walker {
                let size = (try? file.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? nil
                if let size { lines.append("  file " + file.path.replacingOccurrences(of: url.path, with: url.lastPathComponent) + " \(size) bytes") }
            }
        }
        let group = "group.com.kainor.tenantkeep.oncall"
        if let shared = files.containerURL(forSecurityApplicationGroupIdentifier: group) {
            for item in (try? files.contentsOfDirectory(atPath: shared.path)) ?? [] where item != "Library" { lines.append("  shared " + item) }
        }
        let own = UserDefaults.standard.persistentDomain(forName: Bundle.main.bundleIdentifier ?? "") ?? [:]
        lines.append("  settings: " + own.keys.sorted().joined(separator: " "))
        lines.append("  shared settings: " + (UserDefaults(suiteName: group)?.persistentDomain(forName: group) ?? [:]).keys.sorted().joined(separator: " "))
        lines.append("  enrolled: " + (IntuneMAMEnrollmentManager.instance().enrolledAccountIds().isEmpty ? "nobody" : "someone")
                     + ", registered: " + (IntuneMAMEnrollmentManager.instance().registeredAccountIds().isEmpty ? "nobody" : "someone"))
        print("[AppProtection] holdings " + when + ":\n" + lines.joined(separator: "\n"))
        #endif
    }

    /// Reads what the organization's policy and configuration say now and puts each where
    /// the rest of the app looks for it: how much a notification may show, for the app and
    /// its notification extension; the configuration keys, beside the ones an enrolled
    /// device gets from iOS; and whether the watch is sent anything. With nobody enrolled
    /// all three go back to how an install with no policy looks.
    func refresh() {
        let enrolled = enrolledObjectId
        let managed = enrolled.map { isManaged(objectId: $0) } ?? false

        var detail = NotificationDetail.full
        if managed, let enrolled, let policy = IntuneMAMPolicyManager.instance().policy(forAccountId: enrolled) {
            switch policy.notificationPolicy {
            case .allow:        detail = .full
            case .blockOrgData: detail = .withoutDetails
            case .block:        detail = .none
            @unknown default:   detail = .withoutDetails
            }
        }
        // What the extension is given also withholds an alert's words while the organization
        // has Notifications off (Q10); `notificationDetail` stays the policy's alone.
        let forExtension = NotificationDetail.forExtension(policy: detail, organizationOff: ManagedConfigStore.read().isDisabled("notifications"))
        if forExtension != NotificationDetail.current() { forExtension.store() }
        if detail != notificationDetail {
            notificationDetail = detail
            // No notifications at all: the alert service is told to stop sending to this
            // phone, which is the only way to stop a relayed alert from appearing.
            if detail == .none { Task { await RelayCoordinator.shared.turnOffForSignOut() } }
        }

        // What the SDK holds for the account enrolled now: nil when nobody is enrolled or the
        // account has no configuration, which ends nothing kept through an unenrolment.
        var answer: [[String: Any]]?
        var arrived: Set<String> = []
        // For the device pass (A6b R1-2): whether the SDK had no configuration, an empty one,
        // or how many policies. A count, never the contents.
        var answered = "none"
        if let enrolled {
            let policies = IntuneMAMAppConfigManager.instance().appConfig(forAccountId: enrolled).fullData?.map { policy in
                Dictionary(uniqueKeysWithValues: policy.compactMap { key, value in (key as? String).map { ($0, value) } })
            }
            for policy in policies ?? [] { arrived.formUnion(policy.keys) }
            answer = policies.map { ManagedConfiguration.appChannelPolicies($0) }
            if let policies { answered = "\(policies.count) policies" }
        }
        // Each policy is kept on its own, so ManagedConfigStore combines them to the stricter
        // value. An earlier build kept one dictionary here; it is replaced on this first read.
        let fromAppChannel = Self.settleAppChannel(answer: answer, in: .standard)
        let seen = "policy " + (managed ? "in force" : "none") + ", notifications " + detail.rawValue
            + ", configuration keys kept " + ManagedConfiguration.keptKeyNames(fromAppChannel).joined(separator: " ")
            + ", arrived " + arrived.sorted().joined(separator: " ")
            + ", configuration answer " + answered + ", keeping " + (Self.keepState(in: .standard)?.rawValue ?? "none")
        if seen != lastSeen {
            lastSeen = seen
            Bridge.trace(seen)
        }

        if managed != policyInForce {
            policyInForce = managed
            WatchConnector.shared.requestPush(force: true)
        }
    }

    // MARK: - the app channel's keys through a change of app registrations (A6b)

    /// Puts what the SDK answered (`answer`, nil for no answer) where `ManagedConfigStore`
    /// reads the app channel, keeping the app channel's `signIn.` keys and `tenant.pin`
    /// through the unenrolment of a change of app registrations (`AppChannelKeep`). Writes
    /// only what changed, so a read that finds nothing new posts no change of settings.
    /// Returns what is held now.
    @discardableResult
    nonisolated static func storeAppChannel(answer: [[String: Any]]?, in defaults: UserDefaults) -> [[String: Any]] {
        let key = ManagedConfiguration.appChannelDefaultsKey
        let held = defaults.object(forKey: key)
        let settled = AppChannelKeep.settle(answer: answer, stored: ManagedConfiguration.storedAppPolicies(held),
                                            state: keepState(in: defaults))
        hold(settled.policies, held: held, in: defaults)
        setKeepState(settled.state, in: defaults)
        return settled.policies
    }

    /// What `refresh` does with the SDK's answer: puts it where `ManagedConfigStore` reads the
    /// app channel (`storeAppChannel`), then ends a keeping a managed devices policy disagrees
    /// with (A6d). Returns what is held now. Its own function so a test reaches the end step
    /// `refresh` runs beside Microsoft's SDK (Z1, from A6d's review, R1-7).
    nonisolated static func settleAppChannel(answer: [[String: Any]]?, in defaults: UserDefaults) -> [[String: Any]] {
        let held = storeAppChannel(answer: answer, in: defaults)
        return ManagedConfigStore.endKeepingWhereDeliveredDisagrees(in: defaults) ? [] : held
    }

    /// Before the SDK is asked to unenrol: a change of app registrations keeps the app
    /// channel's `signIn.` keys and `tenant.pin` until the next enrolment answers; anything
    /// else (an ordinary sign-out) keeps nothing. When a managed devices policy already
    /// disagrees with what is kept as the keeping begins, its kept keys are recorded beside it,
    /// so that disagreement goes on counting as it was and does not end the keeping (A6d R1-1).
    /// Only as it begins (nothing was kept before): a marked unenrolment while a keeping is
    /// under way leaves what was recorded, so a disagreeing policy that arrived meanwhile is
    /// not taken as one that already stood (Z1, from A6d's review, R2-1).
    nonisolated static func beforeUnenrolment(changeOfRegistrations: Bool, in defaults: UserDefaults) {
        let key = ManagedConfiguration.appChannelDefaultsKey
        let held = defaults.object(forKey: key)
        let begins = keepState(in: defaults) == nil
        let kept = AppChannelKeep.beforeUnenrolment(changeOfRegistrations: changeOfRegistrations,
                                                    stored: ManagedConfiguration.storedAppPolicies(held))
        hold(kept.policies, held: held, in: defaults)
        setKeepState(kept.state, in: defaults)
        if kept.state != nil, begins {
            setBesideDisagreement(AppChannelKeep.besideDisagreement(
                device: defaults.dictionary(forKey: ManagedConfiguration.userDefaultsKey), kept: kept.policies), in: defaults)
        }
    }

    /// Before the SDK is asked to enrol someone: what is kept now waits for that answer.
    nonisolated static func beforeEnrolment(in defaults: UserDefaults) {
        setKeepState(AppChannelKeep.enrolling(keepState(in: defaults)), in: defaults)
    }

    /// Signed in with the account still enrolled through the app the token now comes from:
    /// no enrolment will be asked for, so a keeping under way waits for the answer of the
    /// enrolment in force, which the SDK refreshes by itself. Without this, a keeping left
    /// waiting for an enrolment (a change's unenrolment that outlasted its ten seconds or did
    /// not complete) would keep the organization's other app-channel keys trimmed away for
    /// as long as the person stays signed in (A6b R2-2).
    nonisolated static func stillEnrolled(in defaults: UserDefaults) {
        beforeEnrolment(in: defaults)
    }

    /// At a sign-out, before the SDK is asked anything: settles what is kept, whatever the
    /// SDK holds, and says whether to ask it to unenrol (`registered`). An ordinary sign-out
    /// ends a keeping under way even when the SDK no longer holds the account, as after a
    /// change whose next sign-in got no token for app protection (A6b R1-1), so one sign-out
    /// has one outcome whatever the SDK's state.
    nonisolated static func atSignOut(registered: Bool, changeOfRegistrations: Bool, in defaults: UserDefaults) -> Bool {
        beforeUnenrolment(changeOfRegistrations: changeOfRegistrations, in: defaults)
        return registered
    }

    /// A change of app registrations made in the app while the `signIn.` keys that set them
    /// are only kept (`ManagedConfigStore.signInOnlyKept`): the keeping ends, and what it held
    /// goes, so the change is the one used (A6c item 1). The same end when a managed devices
    /// policy disagrees with what is kept (`ManagedConfigStore.endKeepingWhereDeliveredDisagrees`,
    /// A6d). Nothing changes with nothing kept.
    nonisolated static func endKeeping(in defaults: UserDefaults) {
        let key = ManagedConfiguration.appChannelDefaultsKey
        let held = defaults.object(forKey: key)
        let ended = AppChannelKeep.endedByAChangeInApp(stored: ManagedConfiguration.storedAppPolicies(held),
                                                       state: keepState(in: defaults))
        hold(ended.policies, held: held, in: defaults)
        setKeepState(ended.state, in: defaults)
    }

    private nonisolated static func keepState(in defaults: UserDefaults) -> AppChannelKeep.State? {
        AppChannelKeep.state(in: defaults)
    }

    /// What was recorded beside a keeping goes with it, whichever way it ends.
    private nonisolated static func setKeepState(_ state: AppChannelKeep.State?, in defaults: UserDefaults) {
        if state == nil { setBesideDisagreement(nil, in: defaults) }
        guard keepState(in: defaults) != state else { return }
        if let state { defaults.set(state.rawValue, forKey: AppChannelKeep.defaultsKey) } else { defaults.removeObject(forKey: AppChannelKeep.defaultsKey) }
    }

    /// Writes only what changed, as `hold` does.
    private nonisolated static func setBesideDisagreement(_ device: [String: Any]?, in defaults: UserDefaults) {
        let key = AppChannelKeep.besideDisagreementKey
        let held = defaults.dictionary(forKey: key)
        if let device {
            if held.map({ NSDictionary(dictionary: $0).isEqual(to: device) }) != true { defaults.set(device, forKey: key) }
        } else if held != nil {
            defaults.removeObject(forKey: key)
        }
    }

    private nonisolated static func hold(_ policies: [[String: Any]], held: Any?, in defaults: UserDefaults) {
        let key = ManagedConfiguration.appChannelDefaultsKey
        if policies.isEmpty {
            if held != nil { defaults.removeObject(forKey: key) }
        } else if !((held as? NSArray)?.isEqual(to: policies) ?? false) {
            defaults.set(policies, forKey: key)
        }
    }

    /// The object ID Intune holds a policy for on this device, if any.
    var enrolledObjectId: String? {
        IntuneMAMEnrollmentManager.instance().enrolledAccountId()
    }

    /// Whether a policy is in force for this account right now.
    func isManaged(objectId: String) -> Bool {
        IntuneMAMPolicyManager.instance().isAccountIdManaged(objectId)
    }

    /// Once the person has a sign-in on the App Protection registration. Asks Intune
    /// whether a policy is targeted at them.
    ///
    /// `enrolment` is what the SDK is told before it enrols anyone (A6): the client and
    /// authority the app's token for it comes from, which `RegistrationSource` chooses. An
    /// account the SDK holds through another app is unenrolled first, so an enrolment is
    /// never carried from one app to another; the sign-out a change of app registrations
    /// begins with unenrols too (`signingOut`), and this covers an enrolment kept from an
    /// earlier launch.
    func signedIn(objectId: String, enrolment: AppProtectionEnrolment = .for(RegistrationsInUse.standard.source)) {
        let manager = IntuneMAMEnrollmentManager.instance()
        let held = AppProtectionEnrolment(clientIdOverride: IntuneMAMSettings.aadClientIdOverride,
                                          authorityOverride: IntuneMAMSettings.aadAuthorityUriOverride)
        let enrolled = Self.holds(manager.enrolledAccountIds(), objectId)
        let startsOver = enrolment.startsOver(accountHeld: enrolled, held: held)
        if enrolled, !startsOver {
            // Intune already answered for this person; the SDK refreshes that by itself.
            state = isManaged(objectId: objectId) ? .managed : .notTargeted
            Self.stillEnrolled(in: .standard)
            refresh()
            return
        }
        state = .checking
        if startsOver || Self.holds(manager.registeredAccountIds(), objectId) {
            // Known but never enrolled: the SDK would try again once a day. Start over, so
            // the token it could not get last time is asked for now. Or enrolled through
            // another app than the one the token now comes from: a change of app
            // registrations, so the app channel's `signIn.` keys and `tenant.pin` are kept
            // through it (A6b).
            if startsOver { Self.beforeUnenrolment(changeOfRegistrations: true, in: .standard) }
            manager.deRegisterAndUnenrollAccountId(objectId, withWipe: false)
        }
        // After any unenrolment, which clears the overrides, and before the enrolment. Nil
        // clears one, and Info.plist's value stands.
        IntuneMAMSettings.aadClientIdOverride = enrolment.clientIdOverride
        IntuneMAMSettings.aadAuthorityUriOverride = enrolment.authorityOverride
        Self.beforeEnrolment(in: .standard)
        manager.registerAndEnrollAccountId(objectId)
    }

    /// Signed in, with no sign-in on the App Protection registration. Intune is not asked.
    func notSignedIn() {
        state = .needsSignIn
    }

    /// Before the account's tokens are deleted: the SDK needs one to tell Intune.
    /// The app removes its own data at sign-out, so the SDK is not asked to.
    ///
    /// Microsoft documents the call as blocking until its token arrives. Sign-out must not
    /// wait on Microsoft, so it is given ten seconds and then sign-out carries on.
    ///
    /// `changeOfRegistrations` is true when the window signing out is making a change of app
    /// registrations (`AppRootModel.isChangingRegistrations`): its own, and no other window's
    /// (A6c item 3). That mark alone decides. A change the organization's configuration asks
    /// for is made by a window's `settleRegistrations`, which marks its own sign-out, so the
    /// registrations wanted not yet being the ones in use no longer counts on its own: an
    /// ordinary sign-out while a refused managed change waits keeps nothing (A6d, taken on
    /// the standing word 2026-12-10). Until A6d it counted, read for the whole process.
    func signingOut(objectId: String, changeOfRegistrations: Bool) async {
        defer {
            state = .idle
            refresh()
        }
        // A sign-out that is part of a change of app registrations keeps the app channel's
        // `signIn.` keys and `tenant.pin` through the unenrolment, so the change they ask for
        // is not undone by their going (A6b). An ordinary sign-out keeps nothing, and ends a
        // keeping under way, before and whatever the SDK holds.
        guard Self.atSignOut(registered: Self.holds(IntuneMAMEnrollmentManager.instance().registeredAccountIds(), objectId),
                             changeOfRegistrations: changeOfRegistrations,
                             in: .standard) else { return }
        await withCheckedContinuation { (continuation: CheckedContinuation<Void, Never>) in
            let finished = Locked(false)
            let finish: @Sendable () -> Void = {
                if !finished.swap(true) { continuation.resume() }
            }
            Task.detached(priority: .userInitiated) {
                IntuneMAMEnrollmentManager.instance().deRegisterAndUnenrollAccountId(objectId, withWipe: false)
                finish()
            }
            Task.detached {
                try? await Task.sleep(for: .seconds(10))
                finish()
            }
        }
    }

    private static func holds(_ accounts: [Any], _ objectId: String) -> Bool {
        accounts.contains { ($0 as? String)?.caseInsensitiveCompare(objectId) == .orderedSame }
    }
}

/// Holds one value another thread may read.
private nonisolated final class Locked<Value>: @unchecked Sendable {
    private let lock = NSLock()
    private var stored: Value
    init(_ value: Value) { stored = value }
    var value: Value {
        get { lock.lock(); defer { lock.unlock() }; return stored }
        set { lock.lock(); defer { lock.unlock() }; stored = newValue }
    }
    /// Stores `new` and returns what was there, as one step.
    func swap(_ new: Value) -> Value {
        lock.lock(); defer { lock.unlock() }
        let old = stored
        stored = new
        return old
    }
}

/// The object the SDK calls. Not on the main actor: Microsoft calls these from whichever
/// thread it is on, `restartApplication` from a background one.
private nonisolated final class Bridge: NSObject, IntuneMAMEnrollmentDelegate, IntuneMAMPolicyDelegate, @unchecked Sendable {
    let tokenSource = Locked<AppProtectionTokenSource?>(nil)
    let wipe = Locked<(@Sendable (String) async -> Bool)?>(nil)
    var report: (@Sendable (AppProtectionState) -> Void)?

    // MARK: Tokens

    func getAccessToken(forAccountId oid: String, resource: String, completion: @escaping (IntuneMAMEnrollmentToken) -> Void) {
        let source = tokenSource.value
        nonisolated(unsafe) let completion = completion
        Task.detached {
            let answer = IntuneMAMEnrollmentToken()
            let token = await source?(oid, resource)
            Self.trace("token asked for " + resource + ": " + (token == nil ? "none to give" : "given"))
            if let token {
                answer.accessToken = token.accessToken
                answer.upn = token.username
                answer.oid = token.objectId
                answer.tenantId = token.tenantId
            } else {
                answer.error = NSError(domain: "com.kainor.tenantkeep.oncall.appProtection", code: 1, userInfo: [
                    NSLocalizedDescriptionKey: "No sign-in for the app protection registration."
                ])
            }
            completion(answer)
        }
    }

    // MARK: Outcomes

    func enrollmentRequest(with status: IntuneMAMEnrollmentStatus) {
        Self.trace("enrolment", status)
        report?(Self.state(for: status))
    }

    func policyRequest(with status: IntuneMAMEnrollmentStatus) {
        Self.trace("policy", status)
        // A refresh that changed nothing says nothing new about whether a policy is in force.
        guard status.statusCode != .policiesHaveNotChanged else { return }
        report?(Self.state(for: status))
    }

    func unenrollRequest(with status: IntuneMAMEnrollmentStatus) {
        Self.trace("unenrolment", status)
        // Only a real unenrolment changes anything. "Was not enrolled" is also reported
        // here, when an account that never enrolled is started over.
        if status.didSucceed { report?(.idle) }
    }

    /// Debug builds only, like the MSAL log: Microsoft's status number and its own words,
    /// which name the account, so never in a build anyone else runs.
    static func trace(_ what: String, _ status: IntuneMAMEnrollmentStatus? = nil) {
        #if DEBUG
        if let status {
            print("[AppProtection] " + what + ": status \(status.statusCode.rawValue), succeeded \(status.didSucceed), " + (status.errorString ?? "no detail"))
        } else {
            print("[AppProtection] " + what)
        }
        #endif
    }

    static func state(for status: IntuneMAMEnrollmentStatus) -> AppProtectionState {
        switch status.statusCode {
        case .newPoliciesReceived, .policiesHaveNotChanged, .alreadyEnrolled:
            return IntuneMAMPolicyManager.instance().isAccountIdManaged(status.accountId) ? .managed : .notTargeted
        case .noPolicyReceived, .licensedNotTargeted:
            return .notTargeted
        case .accountNotLicensed, .tenantMigration:
            // Microsoft uses the second for a tenant that is moving and for a missing licence.
            return .notLicensed
        case .authRequired:
            return .needsSignIn
        case .unenrollmentSuccess, .wipeReceived:
            return .idle
        default:
            return .failed(code: Int(status.statusCode.rawValue))
        }
    }

    // MARK: Orders From Intune

    /// The organization ordered this account's data removed from the app.
    ///
    /// Microsoft calls this from a background thread and wants no answer until the data is
    /// gone, so this thread waits while the app does it. A minute at most: the one step that
    /// can be slow is telling Kainor's alert service the phone has left, and that gives up
    /// by itself. An answer of false makes the SDK delete the app's files itself.
    func wipeData(forAccountId accountId: String) -> Bool {
        Self.trace("wipe ordered")
        guard let wipe = wipe.value else { return false }
        guard !Thread.isMainThread else {
            // Never seen, and waiting here for work the main thread must do would hang the
            // app. The data still goes; the SDK is told to remove the files as well.
            Task.detached { _ = await wipe(accountId) }
            return false
        }
        let finished = DispatchSemaphore(value: 0)
        let complete = Locked(false)
        Task.detached {
            complete.value = await wipe(accountId)
            finished.signal()
        }
        let done = finished.wait(timeout: .now() + 60) == .success && complete.value
        Self.trace(done ? "wipe complete" : "wipe incomplete")
        return done
    }

    /// The first policy needs a fresh process. False: the SDK says so and closes the app.
    func restartApplication() -> Bool {
        false
    }
}

#if DEBUG
/// The SDK's own account of what it does, on the console of a debug build. Its verbose
/// level may name the person, so that level is left out.
extension Bridge: IntuneMAMLogger {
    func log(_ message: String, level: IntuneMAMLogLevel) {
        guard level.rawValue != IntuneMAMLogLevelVerbose.rawValue else { return }
        print("[IntuneSDK] " + message)
    }
}
#endif
