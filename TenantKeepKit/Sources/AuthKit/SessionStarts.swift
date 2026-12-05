import Foundation

/// How a session here begins and, when the organization (the managed configuration's tenant
/// pin) refuses it as soon as it has begun, how it is signed straight back out: fix 7 for a
/// sign-in from the sign-in screen, Q3 for a session restored at launch and for the
/// customers waiting to move.
///
/// A start changes two things the next session depends on: what Microsoft's end keeps
/// (`SessionEndRecord`) and the list of customers waiting to move (`ReadRouteStore`). A
/// session the organization refuses is not the person's, and neither is its sign-out, so
/// both are put back as the start found them. The sign-in manager holds one, and runs its
/// MSAL lines around it; the rules are here so a test can run them.
///
/// Only the session the last start here began, by the same person and begun the same way,
/// is refused this way, and only once: anything else is a plain sign-out, which forgets
/// the waiting customers and ends what a sign-in after Microsoft's end began (fix 5b).
/// In memory only, and nothing about the person but the account identifier the manager
/// already holds and the digest the list already keeps.
public final class SessionStarts: @unchecked Sendable {
    private let record: SessionEndRecord
    private let routes: ReadRouteStore
    private let lock = NSLock()
    private var last: Start?

    private struct Start {
        let person: String
        let how: ReadRouteStore.SessionStart
        let record: SessionEndRecord.BeforeSignIn
        let routes: ReadRouteStore.BeforeStart
    }

    public init(record: SessionEndRecord, routes: ReadRouteStore) {
        self.record = record
        self.routes = routes
    }

    /// A sign-in or a restore is beginning, or one did not finish: no earlier start can be
    /// refused after it.
    public func forget() {
        lock.withLock { last = nil }
    }

    /// The sign-in from the sign-in screen succeeded, for `person` in `tenant`, having
    /// asked with `prompt`. Signed in with credentials: the next sign-in here asks as usual,
    /// and the first through each other registration still asks for credentials (fix 5b).
    /// The customers still waiting to move stay with the person who began the list, so a
    /// sign-in the session needed (a sign-in frequency policy, a changed password, a
    /// revoke) does not undo the move. Anyone else starts with none, and so does a list
    /// that records nobody (R4-3). Until the second review (R2-1, 2026-11-24) every sign-in
    /// cleared it.
    public func signedIn(person: String, tenant: String, askedFor prompt: SignInPrompt) {
        let kept = record.signedIn(askedFor: prompt)
        let list = routes.keep(onlyFor: tenant, person: person, at: .signIn)
        lock.withLock { last = Start(person: person, how: .signIn, record: kept, routes: list) }
    }

    /// A session for `person` in `tenant` is being restored at launch. The record is left
    /// as it is; the list is kept for the person who began it, or adopted by them when it
    /// records nobody. The manager calls `forget()` if the restore then does not finish.
    public func restored(person: String, tenant: String) {
        let kept = record.restored()
        let list = routes.keep(onlyFor: tenant, person: person, at: .restore)
        lock.withLock { last = Start(person: person, how: .restore, record: kept, routes: list) }
    }

    /// The organization refused the session `person` began `how`. `signOut` signs everyone
    /// out as the person's own sign-out does, forgetting the waiting customers only when it
    /// is told to. For the session the last start here began, by that person and that way,
    /// it is told not to, and once it has run, or thrown, the record and the list hold what
    /// they held before that start (`SessionEndRecord.signInRefused`,
    /// `ReadRouteStore.startRefused`). Anything else is a plain sign-out.
    public func refuse(person: String, began how: ReadRouteStore.SessionStart,
                       signOut: (_ forgettingReadRoutes: Bool) async throws -> Void) async rethrows {
        let start: Start? = lock.withLock {
            defer { last = nil }
            guard let last, last.person == person, last.how == how else { return nil }
            return last
        }
        guard let start else { return try await signOut(true) }
        defer { routes.startRefused(start.routes) }
        try await record.signInRefused(start.record) { try await signOut(false) }
    }
}
