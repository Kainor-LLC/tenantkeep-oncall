import Foundation

// Build Spec §4 + §3.1. The token-provider seam.
//
// CredentialKit and InventoryKit depend on THIS protocol, never on MSAL directly.
// Why this matters:
//   1. Testability, tests inject a fake AuthManaging, so CredentialKit is verifiable
//      with zero Microsoft dependencies (Spec §13 unit tests).
//   2. BYO registration (§9), the concrete MSAL implementation is configured with a
//      client ID + authority that can come from the vendor default OR the customer's
//      own app registration, with no change to callers.
//   3. Isolation, keeps the MSAL binary out of the credential module's link graph.

/// A resolved, signed-in administrator account, scoped to exactly one tenant.
public struct AdminAccount: Sendable, Equatable, Identifiable {
    public let id: String            // MSAL account identifier (home account id)
    public let tenantId: String      // authoritative tenant, resolved from the ID token (§3.3)
    public let username: String      // UPN, for display only

    /// The directory object id of the signed-in user, the `oid` claim.
    ///
    /// **NOT the same as `id`, and the difference matters.** MSAL's account identifier is
    /// `{oid}.{utid}`, so anything that needs a *principal*, PIM self-activation, for one, 
    /// must use this and not `id`. Passing the MSAL identifier where Graph wants a principal
    /// targets a directory object that does not exist, and the request fails in a way that
    /// looks like a permissions problem rather than a wrong-id problem.
    ///
    /// Optional and defaulted so existing conformances and test doubles keep compiling.
    public let objectId: String?

    public init(id: String, tenantId: String, username: String, objectId: String? = nil) {
        self.id = id
        self.tenantId = tenantId
        self.username = username
        self.objectId = objectId
    }
}

// Equatable so tests can assert on a specific failure rather than merely that something
// threw. `underlying(String)` is the only payload and String is Equatable, so this is
// synthesised, and it matters for the §3.3 guard, whose whole job is to throw ONE specific
// error and not some other one that happens to also fail the call.
public extension AuthManaging {

    /// Default: only the tenant already being operated in, silently. Test doubles and the
    /// demo path get this; `MSALAuthManager` overrides it with a real per-tenant silent
    /// acquisition.
    func silentToken(scopes: [String], tenantId: String) async throws -> String {
        try await token(scopes: scopes, allowInteractive: false)
    }

    /// Default: ignore the challenge and fall through.
    ///
    /// Graph refuses privileged operations, PIM self-activation above all, unless MFA was
    /// satisfied in the CURRENT session, and says so with a claims challenge rather than a
    /// plain 403. The only legitimate response is to re-authenticate carrying those claims.
    /// There is no way to satisfy it locally: a device biometric gate is not an identity
    /// assertion, and treating one as though it were would be security theatre.
    ///
    /// This default exists so a token provider that never sees a challenge, every test
    /// double, and the demo path, keeps working unchanged. `MSALAuthManager` overrides it.
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        try await token(scopes: scopes, allowInteractive: allowInteractive)
    }

    /// Default: the signed-in account's own tenant, which is the only tenant a provider
    /// that cannot switch ever operates in. `MSALAuthManager`, `TenantScopedAuth` and
    /// `SessionPinnedAuth` say otherwise.
    var operatingTenantId: String? {
        get async { await currentAccount?.tenantId }
    }

    /// Default: the home object id, the only one a provider that cannot switch knows.
    func objectId(inTenant tenantId: String) async -> String? {
        await currentAccount?.objectId
    }
}

public enum AuthError: Error, Sendable, Equatable, SessionEndCarrying {
    case noAccount                   // nobody signed in
    case interactionRequired         // silent failed; caller must allow interactive
    case consentRequired             // scope not yet consented (incremental consent, §4)
    /// A silent request Microsoft refused because it has ended the session: Entra refused the
    /// refresh token. In the person's own organization, read by the session check's rules
    /// (`SessionStanding.from(refusal:keys:)` read ended, disabled or removed). In a customer
    /// organization, only when Entra refused it with `invalid_grant` and `bad_token`, on
    /// which the sign-in library deletes the one refresh token every organization shares,
    /// whatever code came with it (`SessionStanding.from(customerRefusal:keys:)`, ended at
    /// most). The sign-in library has already ended the session and kept the answer for the
    /// app to act on (`SessionEndRecord`, fix 5a in CAE-PLAN.md, section 6), so a screen may
    /// say the session ended and offers no retry. Never a prompt, `allowInteractive` or not:
    /// nobody is signed in to ask for. Where the refusal was heard, at home or in a customer,
    /// decides only what a screen says (`SessionStanding.endedSentence(heard:)`, L5).
    case sessionEnded(SessionEndHeard)
    case userCancelled
    case tenantMismatch              // token tenant != expected account tenant (§3.3 guard)
    case differentAccount            // an interactive sign-in came back as somebody else; their session was discarded
    case underlying(String)          // MSAL/other, message only, never contains a secret

    /// Where the end was heard, when this is `sessionEnded`; nil for every other case.
    public var sessionEndHeard: SessionEndHeard? {
        if case .sessionEnded(let heard) = self { return heard }
        return nil
    }

    /// What a token through a write registration is refused with under an organization's
    /// own app registrations that name no write app: there is nothing to sign into, and
    /// Kainor's write registration is not used in its place, so Microsoft is never asked.
    /// Named so a screen can say so in plain words, as the Mac reveals do (A5d item 4).
    public static let noWriteApp = AuthError.underlying("the organization's configuration has no write app")

    /// What an interactive request is refused with when Microsoft's sign-in page could not be
    /// shown: the app found no window to present it on (`MainActorUI.topViewController`), or
    /// the sign-in library could not present it (`MSALAuthManager.map`). Microsoft was never
    /// asked. Named so a reveal can say the page was not shown and what to do, where it said
    /// Microsoft stopped the sign-in with an error (I1c item 2). The words are the ones the
    /// window check always threw, so every other screen reads it as before.
    public static let signInPageNotShown = AuthError.underlying("no presenting view controller")
}

/// Where a refused refresh that ended the session was heard: in the person's own
/// organization, or in a customer organization they were working in, by the name the
/// person gave it on this device. It changes only what a screen says. The session ends,
/// and nothing is erased by a customer's refusal, the same either way.
///
/// The name is the label from the person's own list of organizations (`TenantReference`),
/// held in memory with the error for the screen that shows it. It is not kept with the
/// record of the end (`SessionEndRecord` names nobody), and no diagnostics outcome carries it.
public enum SessionEndHeard: Sendable, Equatable {
    case home
    /// A customer organization; nil when this device has no name for it.
    case customer(String?)

    /// Where an end was heard, from what the refusal meant (`SessionStanding`, read where it
    /// was asked) and the organization it was asked in. Only a customer's refusal reads
    /// `endedInCustomer`, so every other standing that ends the session was heard at home.
    /// `name` is asked for the customer's name by its tenant ID.
    public static func from(_ standing: SessionStanding, askedIn tenant: String?,
                            name: (String) -> String?) -> SessionEndHeard {
        guard standing == .endedInCustomer else { return .home }
        let named = tenant.flatMap { name($0.lowercased()) }?.trimmingCharacters(in: .whitespacesAndNewlines)
        return .customer(named?.isEmpty == false ? named : nil)
    }

    /// Where the end was heard, when `error` is Microsoft's end of the session in any of
    /// the forms a read can throw it: the sign-in's own `AuthError`, `GraphError`, or a
    /// module's error made from one (M4). Nil for every other failure.
    public static func carried(by error: Error) -> SessionEndHeard? {
        (error as? SessionEndCarrying)?.sessionEndHeard
    }
}

/// An error that can be Microsoft's end of the session (`AuthError.sessionEnded`), carried
/// through `GraphClient` to a module's own error. Each such type conforms, so a screen asks
/// one question whichever module its read came from, as with `SignInRenewalCarrying`.
public protocol SessionEndCarrying: Error {
    /// Where the end was heard, when this error is that end. Nil otherwise.
    var sessionEndHeard: SessionEndHeard? { get }
}

/// The contract CredentialKit/InventoryKit use to obtain access tokens.
/// Implemented by MSALAuthManager (in AuthKit) for production and by a fake in tests.
public protocol AuthManaging: Sendable {
    /// The currently signed-in account, if any.
    var currentAccount: AdminAccount? { get async }

    /// Acquire an access token for `scopes`, scoped to the current account's tenant authority.
    /// - allowInteractive: if true, may present UI on `interactionRequired`/`consentRequired`;
    ///   if false, silent-only (throws instead of showing UI). Metadata calls pass false;
    ///   the reveal path passes true so first-use consent for DeviceLocalCredential.Read.All
    ///   can be prompted (§4 incremental consent).
    /// - Returns: a bearer access token string. Callers must not log or persist it.
    func token(scopes: [String], allowInteractive: Bool) async throws -> String

    /// Acquire a token while satisfying a claims challenge.
    ///
    /// **A protocol REQUIREMENT, not merely an extension method, and that distinction is
    /// load-bearing.** A method that lives only in a protocol extension is statically
    /// dispatched, so calling it through `any AuthManaging` runs the extension's version
    /// even when the concrete type has its own, which would mean the claims were silently
    /// discarded and every privileged operation failed forever with "not authorized". It
    /// carries a default implementation below, so existing conformances and test doubles
    /// still satisfy it without change.
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String

    /// A silent token for one named tenant, without changing which tenant the app is
    /// operating in. Never interactive: this is for the background notification run,
    /// which has no window to show a prompt in and must not move the foreground's tenant
    /// under it. A requirement with a default, for the same dispatch reason as the claims
    /// method above.
    func silentToken(scopes: [String], tenantId: String) async throws -> String

    /// The tenant tokens are issued for, which is not the home tenant once an MSP has
    /// switched. Anything keyed by tenant (a cache, a log entry) keys by this. A requirement
    /// with a default, for the same dispatch reason as the claims method above.
    var operatingTenantId: String? { get async }

    /// The signed-in user's directory object id in `tenantId`. Not always the home `oid`:
    /// a guest in a customer tenant is a different object there, and a request naming a
    /// principal (PIM self-activation) must name that one. A requirement with a default.
    func objectId(inTenant tenantId: String) async -> String?

    /// Interactive account selection sign-in (uses /common or /organizations, §2.1).
    @discardableResult
    func signIn() async throws -> AdminAccount

    /// Sign out: clears MSAL cache for the account. The data layer teardown (§7) is the
    /// caller's responsibility and is triggered separately so tenant caches are wiped too.
    func signOut(account: AdminAccount) async throws
}
