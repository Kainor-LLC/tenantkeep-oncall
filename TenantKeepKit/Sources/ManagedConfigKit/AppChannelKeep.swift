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
// end needed a sign-in that completes, and only reinstalling undid them.
//
// Keys a policy delivers now win over keys only kept (A6d, taken on the standing word
// 2026-12-10). The app channel's own answer already rules once it arrives (`settle`). A
// managed devices policy that sets a kept key to another value (`deliveredDisagrees`: the
// `signIn.` keys to other values, `tenant.pin` to another tenant, a `signIn.tenantId` a kept
// pin refuses, or a pin that refuses a kept `signIn.tenantId`) ends the keeping: the kept
// keys are not read beside it (`inForce`), and the app removes them as it would at an
// ordinary sign-out. Before this, the two disagreed, neither was used, and the device
// policy's keys still locked the setting, with no way out short of a sign-in through
// TenantKeep's apps. A device policy that sets the same values, or other keys only, leaves
// the keeping as it was. Until A6d R1-3 a device `signIn.tenantId` beside a kept
// `tenant.pin` alone was left refused by that pin (A3 R2-1); now the delivered key wins.
//
// Only a disagreement that arises with keys only kept ends a keeping. Keys that were kept
// while the device policy already disagreed with them (both delivered, neither used) go on
// counting as that disagreement (`besideDisagreementKey`), so the registrations wanted do
// not flip at each answer and each change's sign-out (A6d R1-1). There is no rule that the
// device channel beats the app channel while both are delivered.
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

    /// Beside `defaultsKey`: the managed devices policy's kept keys (`signIn.` and
    /// `tenant.pin`) as they stood when the keeping began, recorded only when they already
    /// disagreed with what was kept then (`besideDisagreement(device:kept:)`). Absent otherwise.
    public static let besideDisagreementKey = "appProtection.managedConfiguration.keptBesideDisagreement"

    /// What `besideDisagreementKey` holds in `defaults`, nil when nothing is recorded.
    public static func besideDisagreement(in defaults: UserDefaults) -> [String: Any]? {
        defaults.dictionary(forKey: besideDisagreementKey)
    }

    /// Whether a managed devices policy's dictionary (`device`) and the app channel's
    /// policies held (`stored`) set the kept keys differently: both set the `signIn.` keys, to
    /// other values (or the policies held disagree among themselves); both set `tenant.pin`,
    /// to other tenants; or one sets `signIn.tenantId` and the other a `tenant.pin` that
    /// refuses it (A6d R1-3). False for keys only one of the two sets otherwise.
    static func disagree(device: [String: Any], stored: [[String: Any]]) -> Bool {
        let delivered = ManagedConfiguration.parse(device, from: .device)
        let kept = ManagedConfiguration.parseAppPolicies(stored)
        if delivered.signIn.isPresent, kept.signIn.isPresent,
           kept.signIn.disagree || !delivered.signIn.sameValues(as: kept.signIn) {
            return true
        }
        let keptPins = stored.compactMap { policy in
            ManagedConfiguration.parse(policy.filter { $0.key != ManagedConfiguration.defaultMarker }, from: .app).tenantPin
        }
        if let pin = delivered.tenantPin {
            if keptPins.contains(where: { $0 != pin }) { return true }
            // A delivered pin that refuses a kept `signIn.tenantId`, compared as
            // `ManagedConfiguration` settles the two.
            if kept.signIn.isPresent, let tenant = kept.signIn.tenantId, tenant != pin { return true }
        }
        // A delivered `signIn.tenantId` that a kept pin refuses.
        if delivered.signIn.isPresent, let tenant = delivered.signIn.tenantId, keptPins.contains(where: { $0 != tenant }) {
            return true
        }
        return false
    }

    /// When a keeping begins (`kept`, what is kept): the managed devices policy's kept keys,
    /// to record under `besideDisagreementKey`, when that policy already disagrees with what
    /// is kept; nil when it agrees, sets none of them, or there is none.
    public static func besideDisagreement(device: [String: Any]?, kept: [[String: Any]]) -> [String: Any]? {
        guard let device, !kept.isEmpty, disagree(device: device, stored: kept) else { return nil }
        return device.filter { isKept($0.key) }
    }

    /// Whether a managed devices policy's dictionary (`device`) disagrees with what is only
    /// kept (`stored`, while `state` says a keeping is under way), in any of the ways
    /// `disagree(device:stored:)` names. Then the delivered keys win and the keeping ends (A6d).
    /// False with nothing kept.
    ///
    /// `besideDisagreement` is what was recorded when the keeping began
    /// (`besideDisagreementKey`): keys that were kept while that policy already disagreed with
    /// them go on counting as the disagreement they were, so while the policy's kept keys are
    /// still those, this is false and the two are read together, refused as before, and
    /// TenantKeep's registrations stay in use (A6d R1-1, taken by the main session 2026-12-10).
    /// Otherwise each answer of the app channel and each marked sign-out would flip the
    /// registrations wanted and sign the person out again. A disagreement that arises with
    /// keys only kept (the policy changed since, or did not disagree then) ends the keeping.
    public static func deliveredDisagrees(device: [String: Any]?, stored: [[String: Any]], state: State?,
                                          besideDisagreement: [String: Any]?) -> Bool {
        guard state != nil, let device, !stored.isEmpty, disagree(device: device, stored: stored) else { return false }
        if let besideDisagreement,
           NSDictionary(dictionary: device.filter { isKept($0.key) }).isEqual(to: besideDisagreement) {
            return false
        }
        return true
    }

    /// What of the app channel's policies held (`stored`) is read beside the managed devices
    /// policy's dictionary (`device`): all of them, unless they are only kept and a delivered
    /// key disagrees with them (`deliveredDisagrees`), when none is (A6d).
    public static func inForce(device: [String: Any]?, stored: [[String: Any]], state: State?,
                               besideDisagreement: [String: Any]?) -> [[String: Any]] {
        deliveredDisagrees(device: device, stored: stored, state: state, besideDisagreement: besideDisagreement) ? [] : stored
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
