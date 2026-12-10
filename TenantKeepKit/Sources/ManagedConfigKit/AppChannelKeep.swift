import Foundation

// The app channel's `signIn.` keys and `tenant.pin`, kept through the unenrolment a change of
// app registrations makes (CUSTOM-APP-PLAN.md, A6b, decided by Connor 2026-12-09).
//
// Intune's app channel reaches the app only while someone is enrolled in app protection. A
// change of app registrations signs out first, and that sign-out unenrols, so keys that
// arrived through the app channel would vanish in the very sign-out that was to apply them
// (A3 R1-1), and a `tenant.pin` sent only there would clash, then vanish, and the change
// would turn back (A3 R2-1). So when the unenrolment is part of a change of app
// registrations, those keys are kept in the app's UserDefaults where the app channel's
// settings are, until the next enrolment's app configuration answers (then that answer
// rules) or a selective wipe (which erases every setting, these with them). An ordinary
// sign-out keeps nothing. No Keychain item and no permission: none of it is secret, and it
// is the organization's own configuration as Intune delivered it.
//
// An answer read before the next enrolment is asked for is still the old enrolment's (an
// unenrolment can outlast the ten seconds sign-out gives it), so it does not end the keeping:
// only one read once the app has asked the SDK to enrol again does, and only an answer that
// holds at least one of the organization's keys: an empty one is taken as not yet arrived.
// So an organization that removes every key from its app configuration while keys are kept
// leaves them kept until an ordinary sign-out or a selective wipe. An ordinary sign-out ends
// a keeping whether or not the SDK still holds the account (A6b R1-1).
//
// A known dead end, left open for Connor (A6b R2-1): every end above needs a sign-in that
// completes. Kept keys that nobody can sign in through (a wrong client ID sent only in a
// managed apps policy, or a device policy changed while the app channel's old value is kept)
// stay kept, and they lock the registration setting, so only reinstalling undoes them. Each
// way out (kept keys not locking, a failed sign-in ending the keeping, a time limit) changes
// a rule Connor set.
//
// Not proved on a device: whether Microsoft's Intune App SDK sends the configuration again
// after a re-enrolment. If it does not, the keys are read from a managed devices policy only
// and this keeping is removed (a `PRE-SUBMISSION-CHECKLIST.md` line). The same device pass
// traces, from the enrolment to the first configuration change, whether each read found no
// configuration, an empty one or some keys (a count, never the contents).
//
// Foundation only.

public enum AppChannelKeep {

    /// Where the keeping stands, kept in the app's defaults under `defaultsKey`. Absent when
    /// nothing is kept.
    public enum State: String, Sendable, Equatable {
        /// Unenrolled for a change of app registrations; no enrolment asked for since.
        case untilEnrolment
        /// An enrolment has been asked for since: its configuration's answer rules.
        case untilAnswer
    }

    /// Beside `ManagedConfiguration.appChannelDefaultsKey`, where the kept keys themselves
    /// stay.
    public static let defaultsKey = "appProtection.managedConfiguration.keptThroughUnenrolment"

    /// Whether `key` is one of those kept: a `signIn.` key, or `tenant.pin`.
    public static func isKept(_ key: String) -> Bool {
        key.hasPrefix("signIn.") || key == "tenant.pin"
    }

    /// What of the app channel's policies, as `ManagedConfiguration.appChannelPolicies` keeps
    /// them, is kept: each policy's kept keys, with the default policy's marker so a clash
    /// between two of them is settled as before. A policy with none of them is left out.
    public static func trimmed(_ policies: [[String: Any]]) -> [[String: Any]] {
        policies.compactMap { policy in
            var kept = policy.filter { isKept($0.key) }
            guard !kept.isEmpty else { return nil }
            if let marker = policy[ManagedConfiguration.defaultMarker] { kept[ManagedConfiguration.defaultMarker] = marker }
            return kept
        }
    }

    /// Before an unenrolment: what the app holds then, and whether it keeps it.
    /// `changeOfRegistrations` true when the unenrolment is part of a change of app
    /// registrations; false for an ordinary sign-out, which keeps nothing and ends any keeping
    /// still under way.
    public static func beforeUnenrolment(changeOfRegistrations: Bool,
                                         stored: [[String: Any]]) -> (policies: [[String: Any]], state: State?) {
        guard changeOfRegistrations else { return (stored, nil) }
        let kept = trimmed(stored)
        return (kept, kept.isEmpty ? nil : .untilEnrolment)
    }

    /// The app is about to ask the SDK to enrol someone: a keeping under way now waits for
    /// that enrolment's answer.
    public static func enrolling(_ state: State?) -> State? {
        state == .untilEnrolment ? .untilAnswer : state
    }

    /// What the app holds as the app channel's policies, and where the keeping stands, after
    /// a read of what the SDK has.
    ///
    /// - Parameters:
    ///   - answer: the app channel's policies for the account enrolled now, as
    ///     `ManagedConfiguration.appChannelPolicies` keeps them, or nil when the SDK has no
    ///     answer: nobody is enrolled, or the enrolled account has no configuration. While a
    ///     keeping waits for an answer, an empty one counts as none, so only an answer that
    ///     holds at least one of the organization's keys ends it.
    ///   - stored: what the app holds now.
    ///   - state: where the keeping stands, nil when nothing is kept.
    public static func settle(answer: [[String: Any]]?, stored: [[String: Any]],
                              state: State?) -> (policies: [[String: Any]], state: State?) {
        switch state {
        case nil:
            return (answer ?? [], nil)
        case .untilAnswer?:
            // An empty answer (none of the organization's keys, only the SDK's own or none)
            // is taken as no answer yet: whether the SDK reads that way between an
            // enrolment's report and its configuration's arrival is not known (A6b R1-2), and
            // ending the keeping on it would undo the change and sign the person out again.
            if let answer, !answer.isEmpty { return (answer, nil) }
        case .untilEnrolment?:
            break
        }
        let kept = trimmed(stored)
        return (kept, kept.isEmpty ? nil : state)
    }
}
