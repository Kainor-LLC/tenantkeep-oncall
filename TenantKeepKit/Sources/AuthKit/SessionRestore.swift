import Foundation

/// What a launch may restore, decided from how many people each registration's cache
/// holds and whether this install has moved, and nothing else, so the decision can be
/// tested without MSAL.
///
/// Two rules, both from the outside review of build 13, and a third since fix 4 of the
/// session-ended fixes (CAE-PLAN.md, section 6):
///
/// - **The original registration is a fallback only for an install that never moved.**
///   It holds every write, so reads go through it only while the read registration's
///   cache is empty: an install from before the split that has not finished updating.
///   Once the read registration holds the person, a failure there (offline, a refresh
///   that fails, the read app disabled by the organization) ends at the sign-in screen.
///   It never falls back to tokens that can write.
/// - **A cache holding more than one person is not a session.** 1.0 had no same-account
///   check, so an administrator who once answered a prompt on a technician's phone can
///   still be in the original registration's cache. Restoring "the first" account could
///   sign the phone in as the wrong person, after the right one signed out. Nothing is
///   restored and every cache is emptied.
/// - **An empty read cache does not make an install one that never moved.** Sign-out, the
///   session ending and an erase remove the sign-in from every registration, and a removal
///   can fail on one and not another; MSAL also removes a refresh token Microsoft refused.
///   So whether the install has moved is recorded on its own (`ReadRouteStore.hasMoved`),
///   and an install that has moved with nobody on the read registration is emptied and
///   starts with a sign-in there.
public enum SessionRestore: Equatable, Sendable {
    /// Restore through this registration, and through no other if it fails.
    case through(AppRegistration)
    /// Nothing to restore: show the sign-in screen.
    case signIn
    /// Nobody can be restored from what is cached: remove everyone, then show the sign-in
    /// screen.
    case clearThenSignIn

    public static func plan(readAccounts: Int, originalAccounts: Int, movedToRead: Bool) -> SessionRestore {
        if readAccounts > 1 { return .clearThenSignIn }
        if readAccounts == 1 { return .through(.read) }
        if originalAccounts == 0 { return .signIn }
        if movedToRead || originalAccounts > 1 { return .clearThenSignIn }
        return .through(.actions)
    }

    /// The decision at a launch, from the caches themselves. A read registration holding
    /// anyone records that the install has moved, before anything is decided, so the record
    /// is there for every later launch whatever is removed after.
    public static func atLaunch(people: (AppRegistration) -> [String], routes: ReadRouteStore) -> SessionRestore {
        let read = people(.read).count
        if read > 0 { routes.recordMove() }
        return plan(readAccounts: read, originalAccounts: people(.actions).count, movedToRead: routes.hasMoved)
    }

    /// This decision where the sign-in goes through `source`. Under an organization's own
    /// app registrations `.actions` is the organization's write app, never the original
    /// registration an install from before the split lives on, so a session found there
    /// alone is not restored and reads never go through a registration that can write: the
    /// caches are emptied and the person signs in through the read app (A2, item 3).
    public func allowed(by source: RegistrationSource) -> SessionRestore {
        if self == .through(.actions), source.organization != nil { return .clearThenSignIn }
        return self
    }
}
