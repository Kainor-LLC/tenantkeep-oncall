import Foundation
import Combine
import Observation
import AuthKit
import ManagedConfigKit

// The organization's settings, kept current. For an enrolled device iOS writes the managed
// dictionary into the app's defaults and posts a change when Intune pushes a new policy.
// For a phone that is not enrolled the same keys arrive through Intune's app channel once
// an app protection policy applies, and AppProtection writes them into the defaults too. So
// the store re-reads on every defaults change and publishes only real changes.

@MainActor
@Observable
final class ManagedConfigStore {
    nonisolated deinit {} // DeinitPathTests
    static let shared = ManagedConfigStore()

    private(set) var config: ManagedConfiguration

    @ObservationIgnored private var cancellable: AnyCancellable?

    private init() {
        config = Self.read()
        cancellable = NotificationCenter.default.publisher(for: UserDefaults.didChangeNotification)
            .receive(on: DispatchQueue.main)
            .sink { [weak self] _ in
                guard let self else { return }
                let fresh = Self.read()
                if fresh != self.config { self.config = fresh }
            }
    }

    /// Readable off the main actor too, for the background notification run.
    nonisolated static func read() -> ManagedConfiguration {
        ManagedConfiguration.parse(
            device: UserDefaults.standard.dictionary(forKey: ManagedConfiguration.userDefaultsKey),
            appPolicies: ManagedConfiguration.storedAppPolicies(UserDefaults.standard.object(forKey: ManagedConfiguration.appChannelDefaultsKey)))
    }

    /// The same, from `defaults`. `deliveredOnly` leaves out what of the app channel is only
    /// kept through an unenrolment (`AppChannelKeep.delivered`), so it reads what a policy
    /// delivers now (A6c item 1).
    nonisolated static func read(from defaults: UserDefaults, deliveredOnly: Bool = false) -> ManagedConfiguration {
        let stored = ManagedConfiguration.storedAppPolicies(defaults.object(forKey: ManagedConfiguration.appChannelDefaultsKey))
        return ManagedConfiguration.parse(
            device: defaults.dictionary(forKey: ManagedConfiguration.userDefaultsKey),
            appPolicies: deliveredOnly ? AppChannelKeep.delivered(stored, state: AppChannelKeep.state(in: defaults)) : stored)
    }

    /// What the organization's `signIn.` keys ask for now, as the sign-in side reads it (A3),
    /// kept keys included: they are what the registrations are set by until they end.
    nonisolated static func managedSignIn(in defaults: UserDefaults = .standard) -> ManagedSignIn {
        managedSignIn(from: read(from: defaults))
    }

    /// True when the `signIn.` keys that set the registrations now are only kept through an
    /// unenrolment (`AppChannelKeep`), and no policy delivers any now. Those do not lock the
    /// setting, so a change made in the app can replace them and end the keeping (A6c item 1,
    /// A6b R2-1's recommendation, taken 2026-12-09). Keys a managed devices policy delivers,
    /// or the app channel's once its answer rules, lock it as before.
    nonisolated static func signInOnlyKept(in defaults: UserDefaults = .standard) -> Bool {
        managedSignIn(from: read(from: defaults)).locks
            && !managedSignIn(from: read(from: defaults, deliveredOnly: true)).locks
    }

    /// The `signIn.` keys of `config`, checked again by AuthKit's own rules against the
    /// combined `tenant.pin`: the configuration read here decides only whether the keys are
    /// set and whether two policies disagree; whether the values can be used is
    /// `ManagedSignIn.reading`'s, the same check a configuration entered in the app passes.
    nonisolated static func managedSignIn(from config: ManagedConfiguration) -> ManagedSignIn {
        let signIn = config.signIn
        guard signIn.isPresent else { return .absent }
        if signIn.refusal == .settingsDisagree { return .refused(.settingsDisagree) }
        return .reading(tenantId: signIn.tenantId, readClientId: signIn.readClientId,
                        writeClientId: signIn.writeClientId, appProtectionClientId: signIn.appProtectionClientId,
                        tenantPin: config.tenantPin)
    }
}
