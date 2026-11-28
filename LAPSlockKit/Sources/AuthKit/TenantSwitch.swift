import Foundation

// How a session moves to another organization (second review, Can Wait).
//
// The switch used to set the tenant first and validate it after, putting the previous one
// back on a failure. While the validation was out, the tenant it had not yet proved was the
// one every request went to, and a second switch to it found it "already there" and
// returned without asking anything. The tenant is now set only once it has answered, so
// the tenant operated in is always one that validated, or the person's own.
//
// Setting the tenant only at the end means switches that overlap could finish in any
// order. The last one asked for wins: a switch that answers after a later switch or a
// return home was asked for commits nothing (review R1-1). A sign-in, a sign-out, a
// restore and a session Microsoft ended put the tenant back to the person's own too, so
// they are requests as well: a validation out across a sign-out and a sign-in as the same
// person commits nothing (Q1b).
//
// A switch replaced that way throws `Replaced`, not `AuthError.userCancelled`, so the app
// can tell it from a sign-in somebody closed and say nothing about it: what shows is the
// outcome of the request that replaced it (Q1b).
//
// It lives in AuthKit, beside `TenantPin`, because a package test cannot construct
// `MSALAuthManager` (it needs MSAL and a device), and a rule kept there could not be run
// by a test.

/// The order of a tenant switch: validate, then commit, and only the latest request.
///
/// One instance belongs to one session's owner (an actor), and every switch and every
/// return home goes through it.
public final class TenantSwitch {

    /// Counts requests. Only the request holding the latest number may commit.
    private var latest: UInt64 = 0

    /// A later switch, a return home, a sign-in, a sign-out, a restore or the session's end
    /// was asked for while this switch was out, so it committed nothing. Not a failure: the
    /// request that replaced it decides where the session is.
    public struct Replaced: Error, Equatable {
        public init() {}
    }

    public init() {}

    private func ask() -> UInt64 {
        latest &+= 1
        return latest
    }

    /// Returns to the person's own organization at once. No validation: it is where they
    /// signed in. Any switch still out was asked for before this, so it commits nothing.
    public func goHome(commit: () -> Void) {
        _ = ask()
        commit()
    }

    /// A sign-in, a sign-out, a restore or the session's end: the session starts again in
    /// the person's own organization. The same as `goHome` to the rule, a request that any
    /// switch still out was asked for before, so it commits nothing.
    public func startOver(clear: () -> Void) {
        _ = ask()
        clear()
    }

    /// Moves to `target` once `validate` has answered for it, and only while the person
    /// who asked is still signed in and nothing later was asked for. A validation that
    /// fails changes nothing, so the tenant that was current stays current.
    ///
    /// `current` is read when the switch starts and is the tenant operated in at that
    /// moment. Nothing else ever becomes current, so it has validated (or is the person's
    /// own organization), and a switch to it asks nothing. Asking for it still counts as
    /// the latest request, so a switch elsewhere that was out does not commit after it.
    ///
    /// Throws `AuthError.noAccount` when the person signed out during the validation, and
    /// `Replaced` when a later switch, a return home or a `startOver` replaced this one.
    ///
    /// `isolation` keeps the closures on the caller's actor.
    public func move(
        to target: TenantPin,
        current: TenantPin?,
        validate: (TenantPin) async throws -> Void,
        sessionStands: () -> Bool,
        commit: (TenantPin) -> Void,
        isolation: isolated (any Actor)? = #isolation
    ) async throws {
        let request = ask()
        if target == current { return }
        try await validate(target)
        // Validating waits on Microsoft, and the person can have signed out meanwhile.
        guard sessionStands() else { throw AuthError.noAccount }
        // Or asked for somewhere else, which is now where they want to be.
        guard request == latest else { throw Replaced() }
        commit(target)
    }
}
