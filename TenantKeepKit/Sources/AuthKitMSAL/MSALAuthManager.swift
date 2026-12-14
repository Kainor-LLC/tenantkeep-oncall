// iOS and, since phase 4 step C, macOS for the native Mac app. The only difference is how
// the presenting view controller is found (MainActorUI at the bottom). Since this compiles
// on macOS, `swift test` on the Mac now compiles this file for real, which closes the gap
// CLAUDE.md warns about; building the iOS app is still required, for the UIKit half.
// The guard must sit ABOVE the imports.
#if os(iOS) || os(macOS)

import Foundation
#if os(iOS)
import UIKit
#else
import AppKit
#endif
import MSAL
import AuthKit

// Build Spec §4, §2.1, §3.3, §9. The only file that imports MSAL.
//
// Responsibilities:
//   * interactive account-selection sign-in on /common (§2.1)
//   * per-account tenant-specific authority for silent acquisition (§2.1)
//   * tenant pinning: the token's tid must match the account's tenant (§3.3)
//   * ThisDeviceOnly, non-synced keychain for the MSAL token cache (§4)
//   * one MSAL client per app registration (AuthKit's AppRegistration), chosen from the
//     scopes a request names, so a read never travels through a registration that can
//     write, and every client is the same person in the same tenant
//
// Concurrency: MSAL dereferences the presenting view controller inside acquireToken, on
// the calling thread. This actor runs on the cooperative pool, so calling acquireToken
// from actor context touches UIKit off the main thread; with Microsoft Authenticator
// installed the broker return path then fails silently. The simulator never showed it,
// because without a broker the whole flow stays in-process. Every MSAL call that can
// present UI (acquireToken, signout) is therefore dispatched to the main thread first.
// Silent acquisition presents nothing and stays here. Any new MSAL entry point that can
// show a screen must be dispatched the same way.

/// What differs between the apps that sign in: where Microsoft returns to. The client IDs
/// and the authority are not here; both come from `RegistrationSource`, one per
/// registration: Kainor's client IDs at `common` (account selection, then each request
/// pinned to the account's tenant), or an organization's own apps at its own tenant.
public struct AuthConfiguration: Sendable {
    /// `msauth.{bundle id}://auth`, which every registration this app signs into must list.
    public let redirectUri: String

    public init(redirectUri: String) {
        self.redirectUri = redirectUri
    }

    /// The iPhone and iPad app.
    ///
    /// The bundle identifier of the app target MUST be com.kainor.tenantkeep.oncall, because the
    /// redirect URI below is derived from it. A mismatch produces an MSAL redirect error.
    ///
    /// The registrations themselves are multi-tenant public clients with no secret and
    /// delegated permissions only. Their client IDs are load-bearing: every shipped build
    /// references them, and every customer tenant's consent creates a service principal
    /// pointing at them. Changing or deleting one breaks every install.
    public static let vendorDefault = AuthConfiguration(
        redirectUri: "msauth.com.kainor.tenantkeep.oncall://auth"
    )
}

public actor MSALAuthManager: AuthManaging {
    private let config: AuthConfiguration
    /// One MSAL client per client ID and authority, built the first time it is needed. They
    /// share one keychain cache and nothing else: an account one client signed in is
    /// invisible to the others (verified on a phone), so each registration's first token is
    /// interactive. With Kainor's registrations that is one client per registration; under
    /// an organization's own, every write registration is the one write app and shares its
    /// client.
    private var applications: [ResolvedRegistration: MSALPublicClientApplication] = [:]
    /// Whose registrations each request goes through, asked again for every request: a
    /// change of configuration signs out first (`AppRootModel.useOrganizationRegistration`),
    /// and every manager in the process then builds its clients from the new one.
    private let registrations: @Sendable () -> RegistrationSource
    /// Which organization configuration passed the checks at the last sign-in (A5b): read
    /// before a restore and before any token through the write app. Handed in by whoever
    /// makes the manager, the phone's record by the iPhone app, which records it. Nil holds
    /// this manager to no record: the Mac menu bar app, which records no pass until its own
    /// checks are wired (A7), so a Mac under the organization's `signIn.` keys restores and
    /// uses the write app as before (A5b R1-1).
    private let checksPassed: RegistrationChecksPassed?

    /// The person this manager acts as, while the session it signed in or restored is the
    /// one going on in the process. Once any manager here ends a session (a sign-out in
    /// another iPad window, Microsoft's end heard by the background check), this one stops
    /// acting as them too: every request then finds nobody signed in (fix 5a, R4-5).
    private var pinnedAccount: AdminAccount? {
        get { signedIn.current(in: ledger) }
        set { signedIn.set(newValue, in: ledger) }
    }
    private var signedIn = SignedInPerson()

    /// The sessions ended in the process (sign-out, Microsoft's end, an erase), by any
    /// sign-in manager, the sign-ins open now, and who the session going on has signed in
    /// through each registration. Every request is asked and answered through it, so an
    /// answer that comes back after the session it was made for has ended is told apart,
    /// and removed unless the session going on has signed in there (`LateAnswer`). One for
    /// the whole process, not one per manager: the managers share the caches (R4-5).
    private let ledger = SharedSessionLedger.process

    /// Where Microsoft's end of a session is kept, whichever request heard it, for the app
    /// to act on the next time it is in front (`SessionEndRecord`, fix 5a).
    private let sessionEnds: SessionEndRecord
    /// The person's name for a customer organization, by tenant ID (`init`, L5).
    private let customerName: @Sendable (String) -> String?

    /// What the last sign-in from the sign-in screen, or the last restore at launch, began,
    /// and what Microsoft's end and the waiting customers held before it: for `refuseSignIn`
    /// and `refuseRestore`, when the organization refuses that session as soon as it has
    /// begun (fix 7, and Q3 for a restore and the waiting customers). The rules are
    /// `SessionStarts`', in AuthKit, where a test runs them.
    private let starts: SessionStarts

    /// How every silent request is sent and its answer read, waited for or not
    /// (`SilentRequest`, in AuthKit, where a test runs it).
    private var silentRequests: SilentRequest {
        SilentRequest(ledger: ledger, record: sessionEnds, keys: Self.answerKeys)
    }

    /// True when this install signed in before the split and the person's own organization
    /// has not moved to the read registration: the session itself lives on the original
    /// registration, and every organization's reads go through it, as they always did,
    /// until `moveReadsToReadRegistration()` succeeds.
    private var sessionOnOriginal = false

    /// After the person's own organization has moved: the customers that have not, which
    /// keep reading through the original registration until each approves the read one.
    /// The rules are in `ReadRoutes.swift`. Read from the store every time, never from a
    /// copy, because the background check builds its own manager.
    private let readRoutes: ReadRouteStore
    /// Customers the person was asked about through the read registration this session
    /// with no token coming back, and customers a silent request has already tried to move.
    private var askedRead: Set<String> = []
    private var probedRead = SilentMoveTries()

    /// Per tenant, the kinds of write that go through the combined registration because
    /// the organization approved that one and not the separate one. Decided by the app
    /// from what the organization approved; empty means every write uses its own.
    private var combinedWrites: [String: Set<AppRegistration>] = [:]

    /// The most recent MSAL failure, reduced to the allowlisted shape in `AuthFailureDetail`.
    ///
    /// Kept here rather than pushed into DiagnosticsKit because this module must not grow a
    /// dependency (the app layer records diagnostics from typed data; see Diagnostics.swift).
    /// The app reads this after a failed sign-in, and the support report reads it at export
    /// time, which covers silent token failures during browsing without wiring every call.
    /// Forgotten when a sign-in, a switch or a prompted token request begins
    /// (`KeptAuthFailure`, item 20).
    private var kept = KeptAuthFailure()
    public var lastAuthFailure: AuthFailureDetail? { kept.detail }

    /// The permissions Microsoft said the read registration holds, from the last sign-in
    /// or session check through it (V2.1-ITEM9-PLANS.md, part 9b). In this actor's memory
    /// only, for the session they were heard in, and cleared with it. The rules are
    /// `GrantedReadScopes`', in AuthKit, where a test runs them.
    private var granted = GrantedReadScopes()

    /// The read registration's granted permissions, while the session they were heard in
    /// goes on. Nil before the first sign-in or session check through the read registration,
    /// while the session lives on the original one, and once it has ended. Nothing reads it yet.
    public var grantedReadScopes: [String]? { granted.current(for: currentSession) }

    /// The customer tenant an MSP has switched into. Nil means "the signed-in account's own
    /// tenant", which is the only state a single-organization administrator is ever in.
    ///
    /// Deliberately NOT persisted here. A switch is a decision for one session; reopening the
    /// app puts you back in your own tenant, which is the safe default for a tool that
    /// reveals administrator passwords. Somebody handed an unlocked phone should not find it
    /// already pointed at a customer's directory.
    private var activeTenant: TenantPin?

    /// Every switch and return home goes through this, so the last one asked for wins.
    private let tenantSwitch = TenantSwitch()

    /// The tenant this manager will request tokens for, and will refuse tokens from any
    /// other. §3.3.
    private var operatingPin: TenantPin? {
        activeTenant ?? pinnedAccount.flatMap { TenantPin(expected: $0.tenantId) }
    }

    /// The tenant currently being operated in, for the UI. Nil when signed out.
    public var operatingTenantId: String? { operatingPin?.expected }

    /// True when operating somewhere other than the account's home tenant.
    public var isOperatingInAnotherTenant: Bool {
        guard let active = activeTenant, let home = pinnedAccount?.tenantId else { return false }
        return active.expected != home.lowercased()
    }

    /// - `registrations`: whose app registrations to sign in through, asked for every
    ///   request. By default the configuration in use on this device
    ///   (`RegistrationsInUse.standard`), the one the app reads too, so the background check
    ///   and every window read the same one, and a manager made without naming it signs in
    ///   where the app does.
    /// - `checksPassed`: the record of which organization configuration passed the checks at
    ///   a sign-in, read before a restore and before a token through the write app (A5b).
    ///   Nil, the default, holds the manager to none: the Mac menu bar app until A7.
    /// - `customerName`: the name the person gave a customer organization on this device,
    ///   by its tenant ID, for what a screen says when Microsoft ended the session while
    ///   working there (`SessionEndHeard`, L5). Asked only when such an end is heard; nil
    ///   gives the sentence that names no customer.
    public init(config: AuthConfiguration, readRoutes: ReadRouteStore = .standard,
                sessionEnds: SessionEndRecord = .standard,
                registrations: @escaping @Sendable () -> RegistrationSource = {
                    RegistrationsInUse.standard.source
                },
                checksPassed: RegistrationChecksPassed? = nil,
                customerName: @escaping @Sendable (String) -> String? = { _ in nil }) throws {
        self.config = config
        self.registrations = registrations
        self.checksPassed = checksPassed
        self.readRoutes = readRoutes
        self.sessionEnds = sessionEnds
        self.customerName = customerName
        self.starts = SessionStarts(record: sessionEnds, routes: readRoutes)

        #if DEBUG
        _ = Self.debugLoggingInstalled
        #endif

        // Built now so a bad configuration fails here, at launch, and not at first sign-in.
        // The read registration resolves under any source.
        guard let read = registrations().resolve(.read) else { throw AuthError.underlying("no read app") }
        self.applications = [read: try Self.makeApplication(read, config: config)]
    }

    /// The MSAL client for one client ID at one authority, as `RegistrationSource` resolved
    /// them. With Kainor's registrations, exactly what every build before 2.2 made: the
    /// registration's client ID at `https://login.microsoftonline.com/common`.
    private static func makeApplication(_ resolved: ResolvedRegistration, config: AuthConfiguration) throws -> MSALPublicClientApplication {
        let authority = try MSALAADAuthority(url: resolved.authority)
        let pcaConfig = MSALPublicClientApplicationConfig(
            clientId: resolved.clientId,
            redirectUri: config.redirectUri,
            authority: authority
        )
        // Keep tokens on this device only; never sync to iCloud Keychain (§4).
        pcaConfig.cacheConfig.keychainSharingGroup = Bundle.main.bundleIdentifier ?? "com.kainor.tenantkeep.oncall"
        return try MSALPublicClientApplication(configuration: pcaConfig)
    }

    private func application(for registration: AppRegistration) throws -> MSALPublicClientApplication {
        // Under an organization's configuration with no write app there is nothing to sign
        // into for a write, and Kainor's write registration is not used in its place.
        guard let resolved = registrations().resolve(registration) else {
            throw AuthError.noWriteApp
        }
        if let existing = applications[resolved] { return existing }
        let made = try Self.makeApplication(resolved, config: config)
        applications[resolved] = made
        return made
    }

    /// The registration the session lives on: the read one, or the original one for an
    /// install from before the split whose own organization has not moved. Sign-out talks
    /// to Microsoft through this one.
    private var primaryRegistration: AppRegistration { sessionOnOriginal ? .actions : .read }

    /// Whether `tenant`'s reads go through the original registration: every organization's
    /// while the session lives there, and afterwards a customer that has not moved.
    /// Never under an organization's own app registrations, where `.actions` is its write
    /// app (`RegistrationRoute.organizationApps`).
    private func readsThroughOriginal(in tenant: String) -> Bool {
        guard registrations().organization == nil else { return false }
        return sessionOnOriginal || waits(tenant)
    }

    /// A customer recorded as not having moved, for the person signed in. None under an
    /// organization's own app registrations: a list kept from Kainor's (Microsoft's end keeps
    /// it for the next sign-in) would send that customer's reads, and the probe that settles
    /// it, through `.actions`, which is then the organization's write app.
    private func waits(_ tenant: String) -> Bool {
        guard registrations().organization == nil else { return false }
        guard !sessionOnOriginal, let home = pinnedAccount?.tenantId else { return false }
        return readRoutes.waits(tenant, home: home)
    }

    // MARK: - which registration

    /// How requests reach the registrations in the tenant being operated in.
    public var registrationRoute: RegistrationRoute {
        route(in: operatingPin?.expected ?? "")
    }

    /// How requests reach the registrations in `tenant`, under the source in use now.
    private func route(in tenant: String) -> RegistrationRoute {
        RegistrationRoute(combined: combinedWrites[tenant.lowercased()] ?? [],
                          readsThroughOriginal: readsThroughOriginal(in: tenant),
                          organizationApps: registrations().organization != nil)
    }

    /// Records which kinds of write `tenantId` sends through the combined registration.
    /// An empty set means each uses its own. The app decides this from what the
    /// organization approved; nothing here guesses.
    public func setCombinedWrites(_ registrations: Set<AppRegistration>, inTenant tenantId: String) {
        combinedWrites[tenantId.lowercased()] = registrations.intersection(AppRegistration.separateWrites)
    }

    /// The registration and client a request for `scopes` in `tenant` goes through.
    private func client(for scopes: [String], tenant: String) throws -> MSALPublicClientApplication {
        // Under an organization's own app registrations there are no customers: a request for
        // any organization but the person's own is refused before a client is chosen, so it
        // never goes through the organization's client ID (A3b). Every request for a token in
        // a tenant a caller names chooses its client here; `probe` and `setActiveTenant` ask
        // the same rule. The few that call `application(for:)` directly (sign-in, the session
        // check, the hand-over, the move to the read registration, the read route's prompt)
        // pin the person's own organization under an organization's registrations.
        let source = registrations()
        guard source.reaches(tenant, home: pinnedAccount?.tenantId) else { throw RegistrationSource.customersUnavailable }
        let home: AppRegistration
        do {
            home = try ScopeRouter.registration(for: scopes)
        } catch ScopeRouter.RoutingError.unknownScope(let scope) {
            throw AuthError.underlying("no app registration holds " + scope)
        } catch ScopeRouter.RoutingError.mixedRegistrations {
            throw AuthError.underlying("the scopes belong to more than one app registration")
        } catch {
            throw AuthError.underlying("no scopes to ask for")
        }
        let registration = route(in: tenant).client(for: home)
        // No token through an organization's write app until the checks found it set up and
        // owned by the organization (A5b, from A5 R1-2): every request for a token chooses
        // its client here, so a switch, a device action or anything else is held back alike.
        guard RegistrationChecksPassed.allowsTokens(checksPassed, through: registration, under: source) else {
            throw RegistrationChecksPassed.writeAppNotChecked
        }
        return try application(for: registration)
    }

    public var currentAccount: AdminAccount? {
        get async { pinnedAccount }
    }

    /// Who this manager acts as, with the process ledger's count for the session it signed
    /// in or restored, read together: what a window goes live on (fix 5a's last review,
    /// R4-2). Nil when it acts as nobody.
    public var currentSession: (account: AdminAccount, session: Int)? {
        signedIn.currentSession(in: ledger)
    }

    /// The user's object id in `tenantId`, from MSAL's profile of the account in that tenant,
    /// which it records from that tenant's ID token. A guest in a customer tenant is a
    /// different object there than at home. Falls back to the home id when MSAL has no
    /// profile for the tenant, which is what was always sent before.
    public func objectId(inTenant tenantId: String) async -> String? {
        guard let account = pinnedAccount else { return nil }
        let wanted = tenantId.lowercased()
        guard wanted != account.tenantId.lowercased(),
              // The registration that organization reads through is the one that has its profile.
              let app = try? application(for: readsThroughOriginal(in: wanted) ? .actions : .read),
              let msalAccount = try? app.account(forIdentifier: account.id),
              let profile = msalAccount.tenantProfiles?.first(where: { $0.tenantId?.lowercased() == wanted })
        else { return account.objectId }
        return (profile.claims?["oid"] as? String) ?? profile.identifier ?? account.objectId
    }

    // MARK: - sign in

    @discardableResult
    public func signIn() async throws -> AdminAccount {
        try await signIn(handingOver: [], from: nil).account
    }

    /// `signIn()`, and before anyone else's sign-in is removed from this phone, one token
    /// for `scopes` for the earlier person `earlier` names, asked silently at their own
    /// organization's authority and never with a prompt: for Instant alerts, which only that
    /// person's token can remove from Kainor's alert service (Q12). Nil when `earlier` names
    /// nobody cached there but the person signing in (`SessionHandOver`), or when no token
    /// comes without a prompt within eight seconds. The person signing in is never asked
    /// for. The token is not kept here.
    public func signIn(handingOver scopes: [String], from earlier: (@Sendable (String) -> Bool)?)
        async throws -> (account: AdminAccount, earlierToken: String?) {
        // An earlier request's failure is not this sign-in's: one that fails before asking
        // Microsoft anything (no window to present on) must not carry that one's codes or be
        // read as its decline (items 20 and 21; C2's first review, R1-1).
        kept.begin()
        // Always the read registration. A person who signs in today has no session on the
        // original one to fall back to, and should not acquire one.
        starts.forget()
        let app = try application(for: .read)
        let webParams = try await MainActorUI.webviewParameters()
        let params = MSALInteractiveTokenParameters(scopes: Self.baseScopes, webviewParameters: webParams)
        // After Microsoft ended a session, credentials, so Authenticator cannot hand back
        // the session that ended (fix 5b). The rule is `SessionEndRecord`'s, in AuthKit.
        let prompt = sessionEnds.promptAtSignIn
        params.promptType = prompt == .credentials ? .login : .selectAccount

        let result = try await recording(.signIn) { try await acquireInteractive(app, params) }
        let account = try Self.account(from: result)
        self.pinnedAccount = account
        self.sessionOnOriginal = false
        keepGranted(from: result, heardAt: "signIn")
        // Signed in with credentials: the next sign-in here asks as usual, and the first
        // through each other registration still asks for credentials. The customers still
        // waiting to move stay with the person who began the list, and anyone else starts
        // with none (`SessionStarts.signedIn`, R2-1, R4-3).
        starts.signedIn(person: account.id, tenant: account.tenantId, askedFor: prompt)
        askedRead = []
        probedRead = SilentMoveTries()
        // A new account starts in its own tenant. Carrying a previous session's customer
        // tenant across a sign-in would be both confusing and wrong. A switch still out
        // commits nothing after it (Q1b).
        tenantSwitch.startOver { activeTenant = nil }
        // This install signs in through the read registration from now on, whatever is
        // removed later (`SessionRestore`).
        readRoutes.recordMove()
        // Asked while the earlier person is still cached, and after this person's session
        // has begun, so a refusal for them removes them and ends nothing of this one (fix 9).
        let handed = scopes.isEmpty ? nil : await earlierToken(scopes: scopes, otherThan: account.id, earlier)
        // Nor does anyone else's session on another registration survive it.
        sweep(.othersThan(account.id))
        return (account, handed)
    }

    /// The silent token `signIn(handingOver:from:)` asks for the earlier person.
    private func earlierToken(scopes: [String], otherThan incoming: String,
                              _ earlier: (@Sendable (String) -> Bool)?) async -> String? {
        guard let registration = try? ScopeRouter.registration(for: scopes),
              let app = try? application(for: registration),
              let cached = try? app.allAccounts(),
              let person = SessionHandOver.earlier(among: cached.map { $0.identifier ?? "" },
                                                   incoming: incoming, named: earlier),
              let found = cached.first(where: { $0.identifier == person }),
              let account = Self.account(from: found),
              let pin = TenantPin(expected: account.tenantId) else { return nil }
        return await withTaskGroup(of: String?.self) { group in
            group.addTask { await self.handOverToken(scopes: scopes, through: registration, account: account, pin: pin) }
            group.addTask {
                try? await Task.sleep(for: .seconds(8))
                return nil
            }
            let first = await group.next() ?? nil
            group.cancelAll()
            return first
        }
    }

    /// One silent request for `account` at `pin`'s authority, accepted only from it, and
    /// never a prompt. Straight to the silent sequence, not through `recording`: a refusal
    /// here is about the earlier person, and must not become the diagnostics report's last
    /// failure for the person signing in (Q12, its first review, R1-3). A token that lands
    /// after `earlierToken` stopped waiting is removed again by the ledger, since the
    /// sweep has removed this person by then (`SessionLedger.answered`, R1-1).
    private func handOverToken(scopes: [String], through registration: AppRegistration,
                               account: AdminAccount, pin: TenantPin) async -> String? {
        guard let app = try? application(for: registration),
              let msalAccount = try? app.account(forIdentifier: account.id),
              let authority = try? MSALAADAuthority(url: pin.authorityURL) else { return nil }
        let silent = MSALSilentTokenParameters(scopes: scopes, account: msalAccount)
        silent.authority = authority
        guard let result = try? await acquireSilent(app, silent),
              (try? pin.validate(returnedTenantId: Self.tenantId(of: result))) != nil else { return nil }
        return result.accessToken
    }

    /// Removes whoever `reason` names from every registration's cache, the original
    /// registration first and the read one last. The order and who goes are
    /// `AccountSweep`'s, in AuthKit, where they are tested. Sign-out, the session ending and
    /// the erase run their own sequences there (`signOut`, `dropSession`, `forgetEveryone`).
    @discardableResult
    private func sweep(_ reason: AccountSweep.Reason) -> Set<AppRegistration> {
        AccountSweep.run(reason,
                         people: { cachedPeople(on: $0) },
                         remove: { removeCached($0, from: $1) })
    }

    /// Who a registration's cache holds, by MSAL's account identifier: the accounts MSAL
    /// still counts as signed in there.
    private func cachedPeople(on registration: AppRegistration) -> [String] {
        guard let app = try? application(for: registration), let accounts = try? app.allAccounts() else { return [] }
        return accounts.map { $0.identifier ?? "" }
    }

    /// MSAL's removal: the account's tokens for that registration, and its record there of
    /// being signed in, so the registration no longer lists it.
    private func removeCached(_ person: String, from registration: AppRegistration) {
        // Recorded under the registration that stands for its client, as `registration(of:)`
        // asks under it: itself with Kainor's registrations.
        ledger.removed(person, from: registrations().sharing(registration) ?? registration)
        guard let app = try? application(for: registration), let accounts = try? app.allAccounts() else { return }
        for account in accounts where (account.identifier ?? "") == person {
            try? app.remove(account)
        }
    }

    /// Whether `account` has a sign-in on `registration`: the only registrations a request
    /// is made through silently.
    private func hasSession(_ account: AdminAccount, on registration: AppRegistration) -> Bool {
        guard let app = try? application(for: registration) else { return false }
        return (try? app.account(forIdentifier: account.id)) != nil
    }

    /// Restores a previous session without prompting, or returns nil.
    ///
    /// **Why this exists.** MSAL already holds the account and a refresh token in its
    /// keychain-backed cache, and nothing was asking for them, so every launch showed the
    /// sign-in screen and made the user tap a button that then succeeded silently. That is
    /// friction with no security value: the tokens were already on the device.
    ///
    /// **Entra still decides.** This only ever acquires silently. If the refresh token has
    /// expired, been revoked, or Conditional Access now demands reauthentication, the silent
    /// attempt fails and nil comes back, and the sign-in screen appears, which is exactly
    /// right. The app deliberately does NOT impose a session lifetime of its own: that is the
    /// tenant's policy to set, and second-guessing it would contradict the whole delegated
    /// model.
    ///
    /// **A token is acquired to prove it, not merely assumed.** Restoring on the presence of
    /// a cached account alone would show the device list and then fail on the first Graph
    /// call, which is worse than showing the sign-in screen.
    public func restoreSession() async -> AdminAccount? {
        // What this restore finds out, and nothing from an earlier check: a restore that
        // asks nobody (no session cached) must not be read as Microsoft's answer.
        lastSessionStanding = nil
        restoreProblem = nil
        // A restore begins a session of its own, and its check says what it holds.
        granted.clear()
        starts.forget()
        // `SessionRestore` holds the decision and its reasons. In short: an install from
        // before the split has its session on the original registration and none on the
        // read one, and carries on reading through the original until the person signs
        // into the read registration once (`moveReadsToReadRegistration`). Any other
        // install restores through the read registration or not at all, and a cache that
        // holds more than one person is emptied instead of guessed at. So is an install
        // that has moved with nobody left on the read registration: a removal that failed
        // on the original registration does not make it one that never moved.
        // Under an organization's own app registrations, only once the configuration passed
        // the checks at a sign-in (A5b): a session left by a sign-in whose checks were
        // refused or never finished is not restored, here, in the background check or in the
        // watch's background launch, and the person signs in again.
        switch SessionRestore.atLaunch(people: { cachedPeople(on: $0) }, routes: readRoutes)
            .allowed(by: registrations(), checked: checksPassed) {
        case .through(let registration):
            guard let account = await restore(through: registration) else { return nil }
            // Nobody else's session stays cached beside the one restored.
            sweep(.othersThan(account.id))
            return account
        case .clearThenSignIn:
            sweep(.unclearCache)
            return nil
        case .signIn:
            return nil
        }
    }

    private func restore(through registration: AppRegistration) async -> AdminAccount? {
        guard let app = try? application(for: registration),
              let msalAccount = (try? app.allAccounts())?.first,
              let account = Self.account(from: msalAccount)
        else { return nil }

        pinnedAccount = account
        sessionOnOriginal = (registration == .actions)
        // The waiting customers stay with the person who began the list, and what this
        // start found is kept for a refusal by the organization (`SessionStarts.restored`).
        starts.restored(person: account.id, tenant: account.tenantId)
        // A restored session starts in the account's own tenant. An MSP's customer selection
        // is deliberately not carried across a launch, operating in someone else's tenant
        // should be a decision made now, not one inherited from last week. A switch still
        // out commits nothing after it (Q1b).
        tenantSwitch.startOver { activeTenant = nil }

        // Microsoft is asked first whether the session still stands, with the cached token
        // skipped. A session it has ended must not come back on a token cached before the
        // end, which lasts up to an hour and a half. With no answer (no network) the cached
        // token decides, as before. CAE-PLAN.md, decisions 2 and 3. The session has been
        // ended where the answer was heard (`SilentRequest`), so it is not ended twice. The
        // check asks the person's own organization only, so the end was heard at home.
        if await checkSession().endsTheSession {
            starts.forget()
            restoreProblem = .sessionEnded(.home)
            return nil
        }

        do {
            _ = try await token(scopes: Self.baseScopes, allowInteractive: false)
            return account
        } catch {
            restoreProblem = error as? AuthError
            starts.forget()
            pinnedAccount = nil
            granted.clear()
            tenantSwitch.startOver { activeTenant = nil }
            sessionOnOriginal = false
            return nil
        }
    }

    /// Why the last restore found nobody to restore, when Microsoft was asked: the session
    /// ended, a sign-in needed, or a request that did not get through. Nil when nobody was
    /// signed in, or the restore was cut short. The background check reads it to say why
    /// it cannot check (fix 5a; this fix's first review, R1-4).
    public private(set) var restoreProblem: AuthError?

    /// What is still waiting to move to the read registration, for the organization
    /// being worked in: everything, this customer, or nothing.
    public var pendingReadUpdate: ReadUpdate? {
        if sessionOnOriginal { return .ownOrganization }
        if let tenant = operatingPin?.expected, waits(tenant) { return .thisCustomer }
        return nil
    }

    /// The customers still reading through the original registration, for the screens
    /// that list organizations. Empty until the person's own organization has moved, and
    /// under an organization's own app registrations, where nothing routes by the list
    /// (`waits`).
    public var customersWaitingToMove: Set<String> {
        guard registrations().organization == nil else { return [] }
        guard !sessionOnOriginal, let home = pinnedAccount?.tenantId else { return [] }
        return readRoutes.waiting(home: home)
    }

    /// Signs the same person into the read registration and moves reads onto it, for
    /// whatever `pendingReadUpdate` says is waiting. One interactive sign-in. Throws
    /// `consentRequired` or `userCancelled` when the organization has not approved the
    /// read registration, and reads then stay where they were, so nothing stops working.
    ///
    /// The person's own organization moves first, whichever organization is on screen:
    /// the session itself moves with it, and a customer cannot move before the session
    /// has. `customers` are the organizations saved on the device at that moment. They are
    /// recorded as waiting, so each keeps reading through the original registration until
    /// it has approved the read one. That is the only time the list is added to.
    ///
    /// Afterwards, in a waiting customer, this moves that customer alone.
    public func moveReadsToReadRegistration(customers: [String] = []) async throws {
        guard let account = pinnedAccount else { throw AuthError.noAccount }
        guard let home = TenantPin(expected: account.tenantId) else { throw AuthError.tenantMismatch }
        let read = try application(for: .read)

        if sessionOnOriginal {
            _ = try await interactiveToken(read, scopes: Self.baseScopes, account: account, pin: home, claims: nil)
            readRoutes.recordMove()
            var waiting = Set(customers.compactMap { TenantPin(expected: $0)?.expected })
            // The customer on screen was reading through the original a moment ago,
            // saved or not, and what is on screen must not stop.
            if let active = activeTenant { waiting.insert(active.expected) }
            sessionOnOriginal = false
            readRoutes.begin(home: home.expected, person: account.id, waiting: waiting)
            // It may have approved the read registration already.
            if let active = activeTenant, waits(active.expected),
               await probe(.read, pin: active, account: account).probe == .token {
                markMoved(active.expected)
            }
            return
        }

        guard let pin = operatingPin, waits(pin.expected) else { return }
        _ = try await interactiveToken(read, scopes: Self.baseScopes, account: account, pin: pin, claims: nil)
        markMoved(pin.expected)
    }

    /// A customer removed from the device leaves the list with its other data. If it is
    /// added again it reads through the read registration, like any customer added now.
    public func forgetReadRoute(for tenantId: String) {
        guard let home = pinnedAccount?.tenantId else { return }
        readRoutes.remove(tenantId, home: home)
    }

    private func markMoved(_ tenant: String) {
        guard let home = pinnedAccount?.tenantId else { return }
        readRoutes.remove(tenant, home: home)
        askedRead.remove(tenant)
    }

    private func forgetReadRoutes() {
        readRoutes.clear()
        askedRead = []
        probedRead = SilentMoveTries()
    }

    private struct ProbeAnswer {
        let probe: RouteProbe
        var error: AuthError?
        var detail: AuthFailureDetail?
    }

    /// One silent request for the sign-in scopes through `registration`, in `pin`'s
    /// organization, reduced to what it means for the route. Never a prompt.
    private func probe(_ registration: AppRegistration, pin: TenantPin, account: AdminAccount) async -> ProbeAnswer {
        guard registrations().reaches(pin.expected, home: account.tenantId) else {
            return ProbeAnswer(probe: .failed, error: RegistrationSource.customersUnavailable)
        }
        guard let app = try? application(for: registration) else {
            return ProbeAnswer(probe: .failed, error: .underlying("no client for the registration"))
        }
        guard let msalAccount = try? app.account(forIdentifier: account.id) else {
            // No session on this registration, so nothing to ask silently: it means asking
            // the person, from a tap (`ReadRoutes.enter`).
            return ProbeAnswer(probe: .needsPrompt, error: .interactionRequired)
        }
        do {
            let silent = MSALSilentTokenParameters(scopes: Self.baseScopes, account: msalAccount)
            silent.authority = try MSALAADAuthority(url: pin.authorityURL)
            let result = try await acquireSilent(app, silent)
            try pin.validate(returnedTenantId: Self.tenantId(of: result))   // §3.3 guard
            return ProbeAnswer(probe: .token)
        } catch let failure as MSALFailure {
            // An answer that ended the session has been read and acted on where it was
            // heard (`SilentRequest`), and says so, as `recording` does (fix 5a).
            let error = failure.standing.endsTheSession ? ended(failure) : Self.map(failure.error)
            return ProbeAnswer(probe: Self.routeProbe(from: failure.error), error: error,
                               detail: Self.detail(from: failure.error, step: .tokenSilent))
        } catch let error as AuthError {
            return ProbeAnswer(probe: .failed, error: error)
        } catch {
            return ProbeAnswer(probe: .failed, error: .underlying("the request did not finish"))
        }
    }

    /// For a customer that has not moved, before it is entered, from the tap that enters
    /// it: finds out whether it can move now, and otherwise proves the original
    /// registration still answers there, or asks the person to sign in to one of them. The
    /// read registration first, always, and the order and the rules are `ReadRoutes.enter`'s,
    /// in AuthKit, where a test runs them. Throws with nothing changed.
    private func settleReadRoute(for pin: TenantPin, account: AdminAccount) async throws {
        var answers: [AppRegistration: ProbeAnswer] = [:]
        let step = await ReadRoutes.enter(
            hasSession: { hasSession(account, on: $0) },
            probe: { registration in
                let answer = await probe(registration, pin: pin, account: account)
                answers[registration] = answer
                return answer.probe
            },
            askedReadBefore: askedRead.contains(pin.expected))
        let read = answers[.read], original = answers[.actions]

        switch step {
        case .read:
            markMoved(pin.expected)
        case .original:
            return
        case .ask(let registration):
            // Never a prompt for a session that ended while the probes were out: one of them
            // heard Microsoft end it, or it ended elsewhere. Nobody is signed in to ask for
            // (fix 5a; this fix's second review, R2-2). The rule is `PromptAfterSilent`'s.
            let heard: AuthError = [read, original].lazy.compactMap { $0?.error }
                .first { $0.sessionEndHeard != nil } ?? .interactionRequired
            if case .fail(let failure) = PromptAfterSilent.after(heard, allowInteractive: true,
                                                                 sessionStands: pinnedAccount?.id == account.id) {
                throw failure
            }
            if registration == .read { askedRead.insert(pin.expected) }
            _ = try await interactiveToken(try application(for: registration), scopes: Self.baseScopes,
                                           account: account, pin: pin, claims: nil)
            if registration == .read { markMoved(pin.expected) }
        case .notApproved:
            kept.keep(read?.detail)
            throw AuthError.consentRequired
        case .fail:
            kept.keep(read?.detail ?? original?.detail)
            throw read?.error ?? original?.error ?? AuthError.underlying("no answer from Microsoft")
        }
    }

    /// Builds an `AdminAccount` from a cached MSAL account.
    ///
    /// Separate from the `MSALResult` version because a restore has no result to read, only
    /// what the cache kept. Returns nil rather than throwing: a cache entry too incomplete to
    /// use is a reason to show the sign-in screen, not an error to surface.
    private static func account(from msalAccount: MSALAccount) -> AdminAccount? {
        let claims = msalAccount.accountClaims
        guard let tenantId = (claims?["tid"] as? String) ?? msalAccount.homeAccountId?.tenantId,
              let identifier = msalAccount.identifier, !identifier.isEmpty
        else { return nil }
        return AdminAccount(
            id: identifier,
            tenantId: tenantId,
            username: msalAccount.username ?? "",
            objectId: claims?["oid"] as? String)
    }

    /// Runs an MSAL call, and on failure reduces the raw error to `AuthFailureDetail`
    /// before mapping it to the public `AuthError`. The raw error never leaves this actor.
    private func recording<T>(_ step: AuthStep, _ body: () async throws -> T) async throws -> T {
        do {
            return try await body()
        } catch let failure as MSALFailure {
            let detail = Self.detail(from: failure.error, step: step)
            kept.keep(detail)
            // The Graph call this token was asked for, if one was, records the code with its
            // own outcome: a silent renewal that dropped during a module read recorded none
            // (item 20). The whole detail goes with it, for a caller that records the request
            // itself, such as the Mac's session line (C10c).
            TokenRequestNote.current?.noteFailure(detail)
            // A silent request whose refresh token Entra refused, read by the session check's
            // own rules where it was asked (`SilentRequest`): the session has ended and has
            // been ended, whichever request heard it first (fix 5a), and the screen that
            // asked can say so (fix 3). A customer organization's refusal ends it only when
            // MSAL deleted the refresh token every organization shares, and otherwise says
            // only that it refused. An interactive request is never read this way.
            if step == .tokenSilent, failure.standing.endsTheSession {
                throw ended(failure)
            }
            throw Self.map(failure.error)
        }
    }

    // MARK: - token acquisition

    /// Whether the registration `scopes` go through holds the person signed in, read from
    /// MSAL's cache on this device: no request to Microsoft and nothing that can prompt.
    /// False is what `token` answers with `interactionRequired` before asking anything,
    /// as after Microsoft ended a session and `dropSession` removed the person from every
    /// registration (fix 10). Nil when nobody is signed in or no registration holds the scopes.
    public func holdsSignIn(for scopes: [String]) -> Bool? {
        holdsSignIn(for: scopes, at: operatingPin)
    }

    /// The same, in the person's own organization, whichever one is being worked in.
    public func holdsOwnOrganizationSignIn(for scopes: [String]) -> Bool? {
        holdsSignIn(for: scopes, at: pinnedAccount.flatMap { TenantPin(expected: $0.tenantId) })
    }

    private func holdsSignIn(for scopes: [String], at pin: TenantPin?) -> Bool? {
        guard let account = pinnedAccount, let pin,
              let app = try? client(for: scopes, tenant: pin.expected) else { return nil }
        return (try? app.account(forIdentifier: account.id)) != nil
    }

    public func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        guard let account = pinnedAccount else { throw AuthError.noAccount }
        guard let pin = operatingPin else { throw AuthError.noAccount }
        return try await token(scopes: scopes, allowInteractive: allowInteractive, account: account, pin: pin)
    }

    /// A token asked for at the person's own organization's authority, and accepted only
    /// from it, whichever organization is being worked in. For Instant alerts, which an
    /// organization turns on for itself: a provider working in a customer still registers
    /// as their own organization (V2.1-PLAN.md, item 5, D1).
    public func ownOrganizationToken(scopes: [String], allowInteractive: Bool) async throws -> String {
        guard let account = pinnedAccount, let home = TenantPin(expected: account.tenantId) else { throw AuthError.noAccount }
        return try await token(scopes: scopes, allowInteractive: allowInteractive, account: account, pin: home)
    }

    private func token(scopes: [String], allowInteractive: Bool, account: AdminAccount, pin: TenantPin) async throws -> String {
        let app = try client(for: scopes, tenant: pin.expected)

        // A registration this person has not signed into on this device has nothing
        // cached, so there is nothing to try silently: its first token is interactive.
        guard let msalAccount = try? app.account(forIdentifier: account.id) else {
            guard allowInteractive else { throw AuthError.interactionRequired }
            return try await interactiveToken(app, scopes: scopes, account: account, pin: pin, claims: nil)
        }

        // Pin acquisition to the tenant we are deliberately operating in (§2.1, §3.3). For a
        // single-organization admin that is their own tenant; for an MSP who has switched, it
        // is the customer's, and for `ownOrganizationToken` always their own. Either way the
        // authority we ASK and the tenant we ACCEPT are the same value, which is the property
        // that makes the guard below meaningful.
        let silent = MSALSilentTokenParameters(scopes: scopes, account: msalAccount)
        silent.authority = try MSALAADAuthority(url: pin.authorityURL)

        do {
            let result = try await recording(.tokenSilent) { try await acquireSilent(app, silent) }
            try pin.validate(returnedTenantId: Self.tenantId(of: result))   // §3.3 guard
            return result.accessToken
        } catch let error as AuthError {
            // Never a prompt for a session Microsoft ended, nor for one that ended while this
            // request was out, by another request's refusal or a sign-out: nobody is signed
            // in to ask for (fix 5a). The rule is `PromptAfterSilent`'s, in AuthKit.
            switch PromptAfterSilent.after(error, allowInteractive: allowInteractive,
                                           sessionStands: pinnedAccount?.id == account.id) {
            case .prompt:
                return try await interactiveToken(app, scopes: scopes, account: account, pin: pin, claims: nil)
            case .fail(let failure):
                throw failure
            }
        }
    }

    /// Silent acquisition for one named tenant, leaving `activeTenant` exactly where it
    /// was. The same §3.3 guard applies: the tenant asked for is the tenant accepted. A
    /// token that needs interaction is a failure here, never a prompt.
    public func silentToken(scopes: [String], tenantId: String) async throws -> String {
        guard let account = pinnedAccount else { throw AuthError.noAccount }
        guard let pin = TenantPin(expected: tenantId) else { throw AuthError.tenantMismatch }
        // A customer that has not moved is tried on the read registration once a launch,
        // so it moves as soon as it has approved it, without waiting to be switched into.
        // Only with the app in front: a background launch asks the read registration
        // nothing for a waiting customer (`SilentMoveTries`, Q5).
        let inFront = waits(pin.expected) ? await MainActorUI.inFront() : false
        if probedRead.shouldTry(pin.expected, waiting: waits(pin.expected), inFront: inFront),
           await probe(.read, pin: pin, account: account).probe == .token {
            markMoved(pin.expected)
        }
        let app = try client(for: scopes, tenant: pin.expected)
        guard let msalAccount = try? app.account(forIdentifier: account.id) else { throw AuthError.interactionRequired }
        let silent = MSALSilentTokenParameters(scopes: scopes, account: msalAccount)
        silent.authority = try MSALAADAuthority(url: pin.authorityURL)
        let result = try await recording(.tokenSilent) { try await acquireSilent(app, silent) }
        try pin.validate(returnedTenantId: Self.tenantId(of: result))
        return result.accessToken
    }

    // MARK: - the session check (CAE-PLAN.md, decisions 2 and 3)

    /// What the last session check said, at a restore or in the app's own check. The app
    /// reads it after a restore comes back empty, to say why.
    public private(set) var lastSessionStanding: SessionStanding?

    /// Asks Microsoft whether the session still stands: one silent request for the sign-in
    /// permissions in the person's own organization, through the registration the session
    /// lives on, with the cached token skipped, so Entra has to accept the refresh token
    /// now. Never a prompt, and the token that comes back is not used. What the answer
    /// means is `SessionStanding.from(refusal:keys:)`, in AuthKit, where it is tested, read
    /// where the request was asked, as every silent request's is (`SilentRequest`): an
    /// answer for a session that has ended since is that session's, and reads `unknown`.
    public func checkSession() async -> SessionStanding {
        let askedThroughRead = primaryRegistration == .read
        guard let account = pinnedAccount,
              let home = TenantPin(expected: account.tenantId),
              let app = try? application(for: primaryRegistration),
              let msalAccount = try? app.account(forIdentifier: account.id)
        else { return .unknown }
        let silent = MSALSilentTokenParameters(scopes: Self.baseScopes, account: msalAccount)
        silent.forceRefresh = true
        let standing: SessionStanding
        do {
            silent.authority = try MSALAADAuthority(url: home.authorityURL)
            let result = try await acquireSilent(app, silent)
            try home.validate(returnedTenantId: Self.tenantId(of: result))
            // The answer already in hand is read for what the read registration holds, so an
            // approval made since shows within one check. Only through the read registration,
            // and only while the session asked for still lives there: an answer from the
            // original registration says nothing about the read one.
            if askedThroughRead, primaryRegistration == .read, pinnedAccount?.id == account.id {
                keepGranted(from: result, heardAt: "sessionCheck")
            }
            standing = .current
        } catch let failure as MSALFailure {
            standing = failure.standing
        } catch {
            standing = .unknown
        }
        lastSessionStanding = standing
        return standing
    }

    /// Where MSAL 1.9.0 keeps each part of a refused request (`MSALError.h`). Entra's
    /// `error_codes` are under `MSALSTSErrorCodesKey`, and its description, with the code,
    /// on the underlying error: the top description of a refused refresh is MSAL's own.
    private static var answerKeys: SessionStanding.AnswerKeys {
        SessionStanding.AnswerKeys(domain: MSALErrorDomain, codes: MSALSTSErrorCodesKey,
                                   description: MSALErrorDescriptionKey,
                                   oauthError: MSALOAuthErrorKey, subError: MSALOAuthSubErrorKey)
    }

    /// Microsoft's own end of a session (CAE-PLAN.md, section 1): the person's sign-in is
    /// removed from every registration, so no launch restores it on a token cached before
    /// the end, and this object stops acting as them. Nothing else is removed: the
    /// customers waiting to move, and everything the app keeps outside the sign-in, stay
    /// for the person's next sign-in. Nobody else's sign-in is touched. Sign-out is
    /// `signOut`, and an erase is `forgetEveryone`. The order is `AccountSweep.sessionEnded`'s.
    public func dropSession() {
        dropSession(person: pinnedAccount?.id)
    }

    /// The same for `person`, the person a refused request was asked for, whoever this
    /// object acts as when the answer comes: a restore cut short has let go of them without
    /// ending a session, and they must still be removed (fix 5a's last review, R4-1).
    private func dropSession(person: String?) {
        AccountSweep.sessionEnded(
            person: person,
            people: { cachedPeople(on: $0) },
            remove: { removeCached($0, from: $1) },
            end: {
                ledger.endSession()
                pinnedAccount = nil
                granted.clear()
                // A switch still out commits nothing after the end (Q1b).
                tenantSwitch.startOver { activeTenant = nil }
                sessionOnOriginal = false
                combinedWrites = [:]
                askedRead = []
                probedRead = SilentMoveTries()
            })
    }

    /// Removes every account from every registration, not only this person's: anyone 1.0
    /// or a removal that failed left cached goes too (Connor, 2026-11-25). The order is
    /// `AccountSweep.signOut`'s: every registration but the primary one first, then
    /// Microsoft's sign-out there, then every registration again and the session cleared,
    /// even when Microsoft's sign-out throws, so a failure there cannot leave a live
    /// session behind a sign-in screen.
    public func signOut(account: AdminAccount) async throws {
        try await signOut(account, forgettingReadRoutes: true)
    }

    /// `signOut(account:)`, which forgets the waiting customers; a refused session's
    /// (`SessionStarts.refuse`) leaves them to be put back as they were.
    private func signOut(_ account: AdminAccount, forgettingReadRoutes: Bool) async throws {
        let primary = primaryRegistration
        // The person's own choice: a session that began after Microsoft's end is over, so
        // the next one's sign-ins ask as usual (fix 5b). An end no sign-in has followed stays.
        sessionEnds.signedOut()
        try await AccountSweep.signOut(
            primary: primary,
            people: { cachedPeople(on: $0) },
            remove: { removeCached($0, from: $1) },
            atMicrosoft: { try await signOutAtMicrosoft(account, through: primary) },
            end: { if pinnedAccount?.id == account.id { clearSession(forgettingReadRoutes: forgettingReadRoutes) } })
    }

    /// The sign-in that just succeeded is refused by the organization (the managed
    /// configuration's tenant pin): signed out as `signOut` does, every account from every
    /// registration, and then what Microsoft's end keeps is put back as it was before that
    /// sign-in, so the next one still asks for credentials if this one did (fix 7), and so
    /// are the customers waiting to move (Q3). The rules are
    /// `SessionEndRecord.signInRefused`'s and `ReadRouteStore.startRefused`'s, in AuthKit.
    public func refuseSignIn(account: AdminAccount) async throws {
        try await refuse(account, began: .signIn)
    }

    /// The same for the session the last restore at launch restored, refused by the
    /// organization before anything is shown (Q3).
    public func refuseRestore(account: AdminAccount) async throws {
        try await refuse(account, began: .restore)
    }

    /// Only for the session the last sign-in or restore here began, by the same person:
    /// anything else is `signOut`, as before (`SessionStarts.refuse`).
    private func refuse(_ account: AdminAccount, began how: ReadRouteStore.SessionStart) async throws {
        try await starts.refuse(person: account.id, began: how) { forgetting in
            try await signOut(account, forgettingReadRoutes: forgetting)
        }
    }

    /// Microsoft's own sign-out, through the registration the session lives on. Nothing
    /// cached there for this account is indistinguishable from "already signed out".
    private func signOutAtMicrosoft(_ account: AdminAccount, through registration: AppRegistration) async throws {
        let app = try application(for: registration)
        guard let msalAccount = try? app.account(forIdentifier: account.id) else { return }
        let webParams = try await MainActorUI.webviewParameters()
        let params = MSALSignoutParameters(webviewParameters: webParams)
        try await performSignout(app, msalAccount, params)
    }

    /// Removes every cached sign-in on every registration and stops acting as anyone,
    /// without Microsoft's sign-out page. For an organization's order to remove its data
    /// from the app, which must not wait on a person or on a network. The order is
    /// `AccountSweep.erase`'s. Returns false when anything of anyone may be left: a
    /// registration still lists someone, or the Keychain group could not be emptied.
    @discardableResult
    public func forgetEveryone() -> Bool {
        AccountSweep.erase(
            people: { cachedPeople(on: $0) },
            remove: { removeCached($0, from: $1) },
            emptyGroup: { emptyCacheGroup() },
            end: { clearSession() })
    }

    /// Whether any registration's cache still holds someone, as `forgetEveryone` would find
    /// them. Read by the app before and after a change of app registrations at the launch
    /// restore, so the sign-in screen can say that a kept sign-in was ended by it (A4, R1-1).
    public var keepsAnyone: Bool {
        AppRegistration.allCases.contains { !cachedPeople(on: $0).isEmpty }
    }

    /// Everyone any registration's cache holds, by MSAL's account identifier. Read by the Mac
    /// menu bar app before a sign-in and after one that fails, so it puts an earlier pass of
    /// the checks back only when the sign-in kept nobody new (A5d item 7, from A7d R2-1).
    /// Nil when that cannot be told: a cache that could not be read, or an account with no
    /// identifier, which could be someone new. A registration the configuration in use has
    /// no app for (no write app) has no cache, and holds nobody (A5d-b R1-2).
    public var keptPeople: Set<String>? {
        var people = Set<String>()
        for registration in AppRegistration.allCases where registrations().resolve(registration) != nil {
            guard let app = try? application(for: registration), let accounts = try? app.allAccounts() else { return nil }
            for account in accounts {
                guard let person = account.identifier, !person.isEmpty else { return nil }
                people.insert(person)
            }
        }
        return people
    }

    /// Deletes everything left in the Keychain group the sign-in cache has to itself, and
    /// says whether that took: true when the group holds nothing now, as far as the
    /// Keychain says.
    ///
    /// MSAL's own removal takes the tokens and leaves its record of who was signed in: a
    /// name and a sign-in address, no credential. Seen on a phone after an organization's
    /// wipe, 2026-11-24. Nothing of the person is to stay, so the group is emptied. Nothing
    /// else lives there: the app's other items and Microsoft's Intune App SDK's are in
    /// other groups. The rule, and the data protection keychain both queries are confined
    /// to (which on a Mac keeps the delete off the login keychain), are `CacheGroupErase`'s.
    private func emptyCacheGroup() -> Bool {
        CacheGroupErase.run(
            bundleIdentifier: Bundle.main.bundleIdentifier ?? "com.kainor.tenantkeep.oncall",
            list: { query in
                var found: CFTypeRef?
                let status = SecItemCopyMatching(query as CFDictionary, &found)
                return (status, found as? [[String: Any]])
            },
            delete: { SecItemDelete($0 as CFDictionary) })
    }

    private func clearSession(forgettingReadRoutes: Bool = true) {
        ledger.endSession()
        pinnedAccount = nil
        granted.clear()
        // Sign-out and the erase: a switch still out commits nothing after them, even once
        // the same person has signed in again (Q1b).
        tenantSwitch.startOver { activeTenant = nil }
        sessionOnOriginal = false
        if forgettingReadRoutes {
            forgetReadRoutes()
        } else {
            askedRead = []
            probedRead = SilentMoveTries()
        }
        combinedWrites = [:]
    }

    // MARK: - interactive fallback (incremental consent, §4)

    /// One interactive request through `app`, for the person already signed in.
    ///
    /// **The account that comes back must be that person.** Microsoft's screen lets
    /// somebody else sign in instead, which is what happens when an administrator approves
    /// a permission on a technician's phone. The approval, if it was for the organization,
    /// is recorded at Microsoft and stands. The administrator's session is removed from
    /// this device and the request fails with `differentAccount`: reads and writes are
    /// always sent as the one person who signed in, in the one tenant they chose.
    private func interactiveToken(
        _ app: MSALPublicClientApplication,
        scopes: [String],
        account: AdminAccount,
        pin: TenantPin,
        claims: MSALClaimsRequest?
    ) async throws -> String {
        // A prompt is an attempt of its own: one with no window to present on asked
        // Microsoft nothing, and must not be read with an earlier request's code, such as
        // that of a silent renewal that dropped while browsing (C2's first review, R1-1).
        kept.begin()
        let webParams = try await MainActorUI.webviewParameters()
        let params = MSALInteractiveTokenParameters(scopes: scopes, webviewParameters: webParams)
        params.authority = try MSALAADAuthority(url: pin.authorityURL)
        params.loginHint = account.username
        if let claims { params.claimsRequest = claims }
        // The first sign-in through this registration after Microsoft ended a session asks
        // for credentials, so Authenticator cannot hand back what it held for this
        // registration from before the end (fix 5b). A registration that holds the person
        // has had its sign-in since. The rule is `SessionEndRecord`'s, in AuthKit.
        let holds = (try? app.account(forIdentifier: account.id)) != nil
        if sessionEnds.prompt(registrationHoldsThePerson: holds) == .credentials { params.promptType = .login }

        let result = try await recording(.tokenInteractive) { try await acquireInteractive(app, params) }
        guard result.account.identifier == account.id else {
            // The other person's session must not stay cached: a later launch could
            // restore it. If the one removal fails, the sweep still takes it. Nor do they
            // count as signed in there for an answer that comes back late.
            try? app.remove(result.account)
            if let registration = registration(of: app) {
                ledger.removed(result.account.identifier ?? "", from: registration)
            }
            sweep(.othersThan(account.id))
            throw AuthError.differentAccount
        }
        try pin.validate(returnedTenantId: Self.tenantId(of: result))
        return result.accessToken
    }

    /// Acquires a token while satisfying a claims challenge. See the default implementation
    /// in AuthKit for why this exists.
    ///
    /// A challenge always forces INTERACTIVE acquisition. That is the point: the challenge
    /// exists because the cached token does not meet the bar, so a silent retry would return
    /// the same inadequate token and the caller would loop. `allowInteractive: false` with a
    /// challenge present is therefore a failure rather than a silent attempt.
    public func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String {
        guard let claims, !claims.isEmpty else {
            return try await token(scopes: scopes, allowInteractive: allowInteractive)
        }
        guard allowInteractive else { throw AuthError.interactionRequired }
        // A renewal for a claims challenge is an attempt of its own, and the malformed claims
        // below ask Microsoft nothing (C2's first review, R1-1).
        kept.begin()

        guard let account = pinnedAccount else { throw AuthError.noAccount }
        guard let pin = operatingPin else { throw AuthError.noAccount }
        // MSALClaimsRequest reports parse failure through the NSError out-parameter rather
        // than by returning nil, so the error has to be inspected explicitly. A guard on the
        // return value compiles to nothing useful here, the initializer is non-optional.
        var claimsError: NSError?
        let claimsRequest = MSALClaimsRequest(jsonString: claims, error: &claimsError)
        if let claimsError {
            // Not something to retry differently. ClaimsChallenge validates the shape before
            // it ever reaches here, so this means the two disagree, which is a bug rather
            // than a user-facing condition.
            throw AuthError.underlying("malformed claims request (\(claimsError.code))")
        }

        let app = try client(for: scopes, tenant: pin.expected)
        return try await interactiveToken(app, scopes: scopes, account: account, pin: pin, claims: claimsRequest)
    }

    // MARK: - tenant switching (MSP tiers)

    /// Switches the tenant this manager operates in, or returns to the account's own tenant
    /// when `tenantId` is nil.
    ///
    /// The switch is VALIDATED before it is committed: a token is acquired for the target
    /// tenant first, and `activeTenant` only moves if that succeeds. Committing optimistically
    /// would leave the app pointed at a directory the user cannot read, turning one clear
    /// failure here into a confusing failure on every subsequent screen.
    ///
    /// The last switch asked for wins. One that answers after a later switch, a return
    /// home, a sign-in, a sign-out, a restore or the session's end commits nothing and
    /// throws `TenantSwitch.Replaced`.
    ///
    /// Expect `consentRequired` for a customer tenant whose administrator has not yet
    /// approved LAPSlock. That is not a bug and not something an MSP can self-serve: app
    /// consent is per-tenant, so the customer's admin has to grant it. `AdminConsentLink`
    /// already builds the right URL for a given tenant.
    public func setActiveTenant(_ tenantId: String?) async throws {
        // An earlier request's failure is not this switch's: one refused before asking
        // anything ("not a tenant id") must not carry that one's codes (item 20).
        kept.begin()
        guard let account = pinnedAccount else { throw AuthError.noAccount }

        guard let tenantId else {
            tenantSwitch.goHome { activeTenant = nil }
            return
        }

        guard let pin = TenantPin(expected: tenantId) else {
            throw AuthError.underlying("not a tenant id")
        }

        // No customers under an organization's own app registrations (A3b): refused before
        // anything is asked, and the tenant operated in stays where it was.
        guard registrations().reaches(pin.expected, home: account.tenantId) else {
            throw RegistrationSource.customersUnavailable
        }

        // Validated first and committed after, for every tenant, so the tenant operated in
        // is always one that has answered. "Already there" is that tenant, and asks nothing.
        // A switch that answers after a later switch or a return home was asked for
        // commits nothing. The order is `TenantSwitch.move`'s, in AuthKit, where a test
        // runs it.
        try await tenantSwitch.move(
            to: pin,
            current: operatingPin,
            validate: { target in
                // A customer that has not moved to the read registration is settled, with
                // both registrations named outright, and answers once one of them does.
                if waits(target.expected) {
                    try await settleReadRoute(for: target, account: account)
                } else {
                    _ = try await token(scopes: Self.baseScopes, allowInteractive: true, account: account, pin: target)
                }
            },
            sessionStands: { pinnedAccount?.id == account.id },
            commit: { activeTenant = $0 })
    }

    // MARK: - continuation wrappers

    /// Interactive acquisition. Dispatched to the main thread because MSAL touches UIKit
    /// inside this call, not only while building the parameters. See the concurrency note
    /// at the top of the file before changing this.
    ///
    /// A sign-in can stay open for as long as the person likes, on the Mac above all, and
    /// the session it was asked for can end meanwhile: a sign-out from the menu, Microsoft's
    /// end, an erase. MSAL saves what comes back before it answers, so that is removed
    /// again here and the request fails (`LateAnswer`). While it is open, a late answer on
    /// the same registration waits for it, since it may be saving the next session there.
    private func acquireInteractive(_ app: MSALPublicClientApplication, _ params: MSALInteractiveTokenParameters) async throws -> MSALResult {
        let ask = ledger.ask(through: registration(of: app), interactive: true)
        let endHeld: (isolated MSALAuthManager, String?) -> Void = { (me: isolated MSALAuthManager, person: String?) in me.dropSession(person: person) }
        let result: MSALResult
        do {
            result = try await withCheckedThrowingContinuation { cont in
                // Counted until the library calls back (`TokenRequestsInFlight`, A3).
                let inFlight = TokenRequestsInFlight.process
                inFlight.begin()
                DispatchQueue.main.async {
                    app.acquireToken(with: params) { result, error in
                        inFlight.end()
                        if let result { cont.resume(returning: result) }
                        else { cont.resume(throwing: MSALFailure(error: error)) }
                    }
                }
            }
        } catch {
            remove(ledger.unanswered(ask))
            silentRequests.signInClosed(on: self, endSession: endHeld)
            throw error
        }
        // An end heard while this sign-in was open, for someone no window shows, is decided
        // by whose answer this is: theirs, it is carried out first and this answer is late;
        // anyone else's, this sign-in becomes the session (`SilentRequest`, Q4).
        silentRequests.signInAnswering(ask, by: result.account.identifier ?? "", on: self, endSession: endHeld)
        let settled = settle(result, asked: ask)
        silentRequests.signInClosed(on: self, endSession: endHeld)
        guard settled == .use else { throw AuthError.noAccount }
        return result
    }

    /// The registration a client stands for: the first in `AppRegistration.allCases` that
    /// resolves to it (`RegistrationSource.sharing`), itself with Kainor's registrations.
    private func registration(of app: MSALPublicClientApplication) -> AppRegistration? {
        let source = registrations()
        return AppRegistration.allCases.first { registration in
            source.resolve(registration).flatMap { applications[$0] } === app
        }
    }

    /// What an answer is to the session going on, from the ledger, with the removals that
    /// calls for done: MSAL saved the answer to the cache before it answered.
    @discardableResult
    private func settle(_ result: MSALResult, asked ask: SessionLedger.Ask) -> LateAnswer {
        let (answer, removals) = ledger.answered(ask, by: result.account.identifier ?? "")
        remove(removals)
        return answer
    }

    private func remove(_ removals: [SessionLedger.Removal]) {
        for removal in removals { removeCached(removal.person, from: removal.registration) }
    }

    /// Sign-out can present a web view, so it gets the same treatment as acquireToken.
    private func performSignout(
        _ app: MSALPublicClientApplication,
        _ account: MSALAccount,
        _ params: MSALSignoutParameters
    ) async throws {
        return try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            DispatchQueue.main.async {
                app.signout(with: account, signoutParameters: params) { _, error in
                    if let error { cont.resume(throwing: Self.map(error)) } else { cont.resume(returning: ()) }
                }
            }
        }
    }

    /// Silent acquisition presents nothing, so it does not need the main thread.
    ///
    /// Cancellable: a cancelled caller gets `CancellationError` at once instead of waiting
    /// for MSAL's own network timeout, so the cross-tenant run's budget and the background
    /// check's deadline hold while a token refresh hangs on a weak connection. MSAL's
    /// answer, if it comes later, is still read: a token it fetched stays in MSAL's cache,
    /// unless the session it was asked for has ended by then, and a refusal is read as any
    /// other is, because MSAL has just deleted a refresh token it refused and no later
    /// request can hear why (fix 5a, fix 1's second review, R2-2).
    ///
    /// Sign-out stops waiting on two callers that can still be asking for a token, Instant
    /// alerts after eight seconds and the Intune SDK after ten, and a refresh that lands
    /// after the sign-out would put the person back in that registration's cache. So an
    /// answer that comes back after its session ended, waited for or not, is settled by
    /// `LateAnswer`.
    ///
    /// The sequence, and the reading of every answer, are `SilentRequest`'s, in AuthKit,
    /// where a test runs them. This hands it the request, the organization asked (from the
    /// authority every caller sets: only the person's own can erase), and its own three steps.
    private func acquireSilent(_ app: MSALPublicClientApplication, _ params: MSALSilentTokenParameters) async throws -> MSALResult {
        let ask = ledger.ask(through: registration(of: app), interactive: false)
        let asked = SilentRequest.Asked(ask: ask, tenant: params.authority?.url.lastPathComponent,
                                        home: pinnedAccount?.tenantId, person: params.account?.identifier)
        // The request is counted from here until the library calls back, waited for or not:
        // a change of configuration waits for it (`TokenRequestsInFlight`, A3).
        let app = CountedClient(app)
        do {
            return try await silentRequests.send(
                asked, on: self,
                request: { done in app.acquireTokenSilent(with: params) { result, error in done(result, error) } },
                use: { (me: isolated MSALAuthManager, result: MSALResult, ask: SessionLedger.Ask) in
                    me.settle(result, asked: ask) == .use
                },
                endSession: { (me: isolated MSALAuthManager, person: String?) in me.dropSession(person: person) },
                removePerson: { (me: isolated MSALAuthManager, person: String) in me.sweep(.sessionEnded(person)) })
        } catch let refused as SilentRequest.Refused {
            throw MSALFailure(error: refused.error, standing: refused.standing, tenant: asked.tenant)
        }
    }

    /// An MSAL client whose silent requests are counted in `TokenRequestsInFlight.process`
    /// from when each is handed to MSAL until MSAL calls back, whether or not anyone still
    /// waits for the answer. MSAL saves a token before it calls back and gives no way to stop
    /// a request, so a change of configuration waits for the count to reach none (A3).
    private struct CountedClient: @unchecked Sendable {
        let client: MSALPublicClientApplication
        init(_ client: MSALPublicClientApplication) { self.client = client }

        func acquireTokenSilent(with params: MSALSilentTokenParameters,
                                completionBlock: @escaping (MSALResult?, Error?) -> Void) {
            let inFlight = TokenRequestsInFlight.process
            inFlight.begin()
            client.acquireTokenSilent(with: params) { result, error in
                inFlight.end()
                completionBlock(result, error)
            }
        }
    }

    /// The session-ended error for a silent request's refusal that ended the session, saying
    /// where it was heard: at home, or in the customer asked, by the person's name for it.
    private func ended(_ failure: MSALFailure) -> AuthError {
        .sessionEnded(SessionEndHeard.from(failure.standing, askedIn: failure.tenant, name: customerName))
    }

    // MARK: - what the read registration holds (V2.1-ITEM9-PLANS.md, part 9b)

    /// Keeps what a successful answer through the read registration says it holds, for the
    /// session going on: the token's `scp` when it has one, otherwise the answer's `scopes`
    /// (`GrantedReadScopes.choose`). The token is only read, never kept. In development
    /// builds one line says how the two compare, in counts and true or false only.
    private func keepGranted(from result: MSALResult, heardAt step: String) {
        let chosen = GrantedReadScopes.choose(resultScopes: result.scopes, accessToken: result.accessToken)
        granted.keep(chosen.scopes, for: currentSession)
        #if DEBUG
        print(chosen.report.line(heardAt: step))
        #endif
    }

    // MARK: - debug logging

    #if DEBUG
    /// MSAL's own log stream, development builds only.
    ///
    /// Two guarantees, both deliberate. `piiEnabled` stays false, and any message MSAL
    /// flags as containing PII is dropped rather than printed, so tokens, account
    /// identifiers, and authorization codes never reach the console. And the whole block
    /// is compiled out of Release, so a shipping build has no MSAL log sink at all.
    ///
    /// This exists because a broker failure on a real device is otherwise diagnosable only
    /// by reading Main Thread Checker stack traces, which is how the off-main bug above
    /// was eventually found. A static let makes the callback install exactly once; MSAL
    /// raises if it is set twice.
    private static let debugLoggingInstalled: Void = {
        MSALGlobalConfig.loggerConfig.logLevel = .verbose
        MSALGlobalConfig.loggerConfig.piiEnabled = false
        MSALGlobalConfig.loggerConfig.setLogCallback { _, message, containsPII in
            guard !containsPII, let message else { return }
            print("[MSAL] \(message)")
        }
    }()
    #endif

    // MARK: - helpers

    /// Browse/metadata scopes granted at sign-in (§4).
    /// The reveal scopes and `BitLockerKey.ReadBasic.All` are requested later, on demand.
    ///
    /// AuthKit's `SignInScopes.all`, the one list, which CredentialKit's
    /// `LapsCredentialScopes.signInBaseline` also reads. Read from AuthKit and never from
    /// CredentialKit: AuthKitMSAL must not depend on CredentialKit, or the credential
    /// module would end up in MSAL's link graph and break the §3.1 isolation boundary.
    private static let baseScopes = SignInScopes.all

    private static func account(from result: MSALResult) throws -> AdminAccount {
        let tid = result.tenantProfile.tenantId
            ?? (result.account.accountClaims?["tid"] as? String)
        guard let tenantId = tid else {
            throw AuthError.underlying("missing tenant id in token")
        }
        return AdminAccount(
            id: result.account.identifier ?? "",
            tenantId: tenantId,
            username: result.account.username ?? "",
            // The oid claim, which is the DIRECTORY object id. Deliberately read from the
            // claims rather than split out of `identifier`: the identifier's `{oid}.{utid}`
            // shape is an MSAL implementation detail, and anything that needs a principal id
            // should not depend on it holding.
            objectId: result.account.accountClaims?["oid"] as? String
        )
    }

    /// §3.3 cross-tenant guard: reject any token whose tid differs from the pinned account.
    /// The tenant a token actually came back for. The comparison against what we asked for
    /// lives in `TenantPin.validate`, where it is unit tested, MSALResult cannot be
    /// constructed on macOS, so a comparison written here could not be.
    private static func tenantId(of result: MSALResult) -> String? {
        result.tenantProfile.tenantId ?? (result.account.accountClaims?["tid"] as? String)
    }

    /// Reduces an MSAL error to the allowlisted support-report shape. Reads only fixed
    /// userInfo keys. The description is consulted for an `AADSTS` code by regex and then
    /// discarded, it can contain the failing URL, and a broker redirect URL can contain an
    /// authorization code, which is why no field here is a description.
    ///
    /// The URL system's code is kept for any error that carries one, MSAL's or not: MSAL
    /// passes a plain network failure up as the `NSURLErrorDomain` error itself, and one it
    /// wrapped carries it as an underlying error (`AuthFailureDetail.urlErrorCode(of:)`, a
    /// number only).
    ///
    /// Internal rather than private only so the app's tests can run it (`@testable`,
    /// `MSALFailureDetailTests`); nothing outside this file calls it.
    static func detail(from error: Error?, step: AuthStep) -> AuthFailureDetail {
        guard let error = error as NSError?, error.domain == MSALErrorDomain else {
            return AuthFailureDetail(step: step, urlErrorCode: AuthFailureDetail.urlErrorCode(of: error))
        }
        let info = error.userInfo
        return AuthFailureDetail(
            step: step,
            msalErrorCode: error.code,
            aadErrorCode: AuthFailureDetail.extractAADCode(from: info[MSALErrorDescriptionKey] as? String),
            oauthError: info[MSALOAuthErrorKey] as? String,
            correlationId: info[MSALCorrelationIDKey] as? String,
            httpStatus: (info[MSALHTTPResponseCodeKey] as? NSNumber)?.intValue,
            // MSAL sets the broker version key only when the Authenticator broker handled
            // the request. Its presence is the broker-path flag; its value is not kept.
            brokerInvolved: info[MSALBrokerVersionKey] != nil,
            urlErrorCode: AuthFailureDetail.urlErrorCode(of: error)
        )
    }

    /// What a failed silent request says about a registration in one organization. Reads
    /// the same fixed keys `detail(from:)` does, and keeps nothing.
    private static func routeProbe(from error: Error?) -> RouteProbe {
        guard let error = error as NSError?, error.domain == MSALErrorDomain else { return .failed }
        let subError = error.userInfo
            .filter { $0.key.lowercased().contains("suberror") }
            .compactMap { $0.value as? String }
            .joined(separator: " ")
        return RouteProbe.failure(
            aadCode: AuthFailureDetail.extractAADCode(from: error.userInfo[MSALErrorDescriptionKey] as? String),
            subError: subError,
            interactionRequired: error.code == MSALError.interactionRequired.rawValue)
    }

    /// The sign-in library's internal codes for a sign-in page it could not present: no view
    /// controller to present it on, or a request made where no page can be shown (an
    /// extension). Microsoft was not asked.
    static let pageNotPresentedCodes: Set<Int> = [
        MSALInternalError.internalErrorNoViewController.rawValue,
        MSALInternalError.internalErrorAttemptToOpenURLFromExtension.rawValue,
        MSALInternalError.internalErrorUINotSupportedInExtension.rawValue,
    ]

    /// Maps MSAL errors onto AuthError. Never includes secret material in the message.
    /// Internal rather than private only so the app's tests can run it (`MSALFailureDetailTests`).
    static func map(_ error: Error?) -> AuthError {
        guard let error = error as NSError? else { return .underlying("unknown") }

        if error.domain == MSALErrorDomain {
            // The page was never shown, so the line says so rather than that Microsoft
            // stopped the sign-in (I1c item 2). Read before the other codes: MSAL reports it
            // as an internal error, which otherwise maps to "MSAL error -50000".
            if let internalCode = (error.userInfo[MSALInternalErrorCodeKey] as? NSNumber)?.intValue,
               pageNotPresentedCodes.contains(internalCode) {
                return .signInPageNotShown
            }
            if error.code == MSALError.interactionRequired.rawValue {
                return .interactionRequired
            }
            if error.code == MSALError.userCanceled.rawValue {
                return .userCancelled
            }
            // Some tenants surface consent as a server error with a sub-error.
            // The sub-error key constant name varies across MSAL versions, so match
            // defensively over userInfo rather than referencing a specific symbol.
            let subErrorText = error.userInfo
                .filter { $0.key.lowercased().contains("suberror") }
                .compactMap { $0.value as? String }
                .joined(separator: " ")
                .lowercased()
            if subErrorText.contains("consent") {
                return .consentRequired
            }
            return .underlying("MSAL error \(error.code)")   // no secret material
        }
        return .underlying(error.localizedDescription)
    }
}

/// The allowlisted detail of the sign-in manager's most recent failure, as the app reads it
/// after a failed sign-in, switch or activation (`lastAuthFailure`), forgotten when a new
/// attempt begins.
///
/// It was never forgotten, so a failure thrown before any request was made (no window to
/// present the sign-in on, a tenant ID that is not one) was read with an earlier request's
/// detail of the same step: its URL system code, or its Entra code read as a decline
/// (MASTER-TODO "After 2.1" items 20 and 21). Internal rather than private only so the app's
/// tests can run it (`MSALLastFailureTests`).
struct KeptAuthFailure: Sendable, Equatable {
    private(set) var detail: AuthFailureDetail?

    /// The detail of a failure just met, or none.
    mutating func keep(_ detail: AuthFailureDetail?) {
        self.detail = detail
    }

    /// A sign-in, a switch or a prompted token request begins: whatever an earlier request
    /// kept is forgotten, of any step. The app copies the MSAL, Entra and correlation fields
    /// of the sign-in's and the switch's failure with no step check (`recordSignInFailure`,
    /// `recordTenantSwitchFailure`), so another step's detail kept across a new attempt rode
    /// on a failure that asked Microsoft nothing (C2's first review, R1-1).
    ///
    /// A silent request does not begin one: a module read's renewal records its own code
    /// with its call (`TokenRequestNote`), and what the last one that failed kept stays for
    /// the support report until another failure replaces it or an attempt begins.
    ///
    /// The note bound to the task that asked (`TokenRequestNote.current`) forgets too: a
    /// reveal's prompt that follows its own refused silent request and then fails before
    /// asking Microsoft anything was read with the silent request's code, an older request's
    /// than the one that failed (I1b's first review, R1-1).
    mutating func begin() {
        detail = nil
        TokenRequestNote.current?.forget()
    }
}

/// Carries the raw MSAL error from a completion closure back onto the actor, where it is
/// reduced and mapped. Private so a raw error cannot escape this file.
private struct MSALFailure: Error {
    let error: Error?
    /// For a silent request, what the refusal meant for the person's own session, read
    /// where it was asked (`SilentRequest`).
    var standing: SessionStanding = .unknown
    /// The organization a silent request was asked in, by tenant ID.
    var tenant: String?
}

// MARK: - main-actor UI access

/// All UIKit and AppKit touching happens here, on the main actor. The MSALAuthManager actor
/// reaches these with `await`, which is what keeps the concurrency checker happy.
///
/// Note that this is necessary but not sufficient: MSAL also dereferences the presenting
/// controller inside acquireToken. See the concurrency note at the top of the file.
@MainActor
private enum MainActorUI {

    static func webviewParameters() throws -> MSALWebviewParameters {
        MSALWebviewParameters(authPresentationViewController: try topViewController())
    }

    /// Whether the app is in front, as `AppRootModel.isInFront` reads it: not a background
    /// launch, nor an app put away. The Mac menu bar app is always in front.
    static func inFront() -> Bool {
        #if os(iOS)
        UIApplication.shared.applicationState != .background
        #else
        true
        #endif
    }

    #if os(macOS)
    /// The key window's controller, or any visible window's. A menu bar app may have no
    /// window open; then a small transparent one hosts the sign-in sheet and is closed with
    /// the app. MSAL presents ASWebAuthenticationSession on macOS, which needs an anchor.
    static func topViewController() throws -> NSViewController {
        if let controller = NSApplication.shared.keyWindow?.contentViewController
            ?? NSApplication.shared.windows.first(where: { $0.isVisible })?.contentViewController {
            return controller
        }
        let controller = NSViewController()
        controller.view = NSView(frame: NSRect(x: 0, y: 0, width: 1, height: 1))
        let window = NSWindow(contentViewController: controller)
        window.styleMask = [.borderless]
        window.isReleasedWhenClosed = false
        window.setFrame(NSRect(x: 0, y: 0, width: 1, height: 1), display: false)
        window.orderFront(nil)
        anchors.append(window)
        return controller
    }

    private static var anchors: [NSWindow] = []
    #else

    static func topViewController() throws -> UIViewController {
        let activeScene = UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .first { $0.activationState == .foregroundActive }

        guard
            let scene = activeScene ?? UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first,
            let root = (scene.keyWindow ?? scene.windows.first)?.rootViewController
        else {
            throw AuthError.signInPageNotShown
        }

        var top = root
        while let presented = top.presentedViewController { top = presented }
        return top
    }
    #endif
}

#endif // os(iOS) || os(macOS)
