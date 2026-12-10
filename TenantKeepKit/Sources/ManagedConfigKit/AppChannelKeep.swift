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
// rules), a selective wipe (which erases every setting, these with them) or a change of app
// registrations made in the app (below). An ordinary sign-out keeps nothing. No Keychain
// item and no permission: none of it is secret, and it is the organization's own
// configuration as Intune delivered it.
//
// An answer read before the next enrolment is asked for is still the old enrolment's (an
// unenrolment can outlast the ten seconds sign-out gives it), so it does not end the keeping:
// only a read once the app has asked the SDK to enrol again does, or once a sign-in has found
// the account still enrolled through the app its token now comes from, when no enrolment is
// asked for and the enrolment in force answers (`enrolling`, which the app calls for both).
// Even then only an answer that holds at least one of the organization's keys ends it: an
// empty one is taken as not yet arrived. So an organization that removes every key from its
// app configuration while keys are kept leaves them kept until an ordinary sign-out, a
// selective wipe or a change made in the app. An ordinary sign-out ends a keeping whether or
// not the SDK still holds the account (A6b R1-1).
//
// Keys that are only kept do not lock the registration setting (A6c item 1, A6b R2-1's
// recommended way out, taken 2026-12-09): only keys a policy delivers now do (`delivered`).
// So kept keys nobody can sign in through (a wrong client ID sent only in a managed apps
// policy) can be replaced in the app, by Settings' way back (signed in or signed out) or a
// link, and that change ends the keeping (`endedByAChangeInApp`): every key kept goes,
// `tenant.pin` with the `signIn.` keys, as at an ordinary sign-out. The sign-in screen shows
// the organization's note while kept keys are in use, not its typed entry. The app decides
// "only kept" before the change's own sign-out, so keys a policy delivers while the change
// runs, which that sign-out then keeps, still refuse it (A6c R1-1). Before this, every
// end needed a sign-in that completes, and only reinstalling undid them. Still open, for
// Connor: `signIn.` keys a managed devices policy delivers lock the setting as before, so a
// device policy changed while the app channel's old value is kept (the two disagree, and
// neither is used) still has no way out short of a sign-in through TenantKeep's apps.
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

    /// Where the keeping stands in `defaults`, nil when nothing is kept.
    public static func state(in defaults: UserDefaults) -> State? {
        defaults.string(forKey: defaultsKey).flatMap(State.init(rawValue:))
    }

    /// What of the app channel's policies held (`stored`) a policy delivers now: all of them
    /// with nothing kept, none while a keeping is under way, when everything held is only kept
    /// (`beforeUnenrolment` and `settle` hold nothing else then). Only what this answers locks
    /// the registration setting (A6c item 1).
    public static func delivered(_ stored: [[String: Any]], state: State?) -> [[String: Any]] {
        state == nil ? stored : []
    }

    /// The registrations were changed in the app while the keys kept set them: the keeping
    /// ends and what it held goes, so the change made is the one used (A6c item 1). With
    /// nothing kept, what is held is a policy's answer, and stays.
    public static func endedByAChangeInApp(stored: [[String: Any]], state: State?) -> (policies: [[String: Any]], state: State?) {
        state == nil ? (stored, nil) : ([], nil)
    }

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
