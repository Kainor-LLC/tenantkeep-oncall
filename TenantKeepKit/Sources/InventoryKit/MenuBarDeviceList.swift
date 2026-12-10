import Foundation
import AuthKit

/// The Mac menu bar app's device list: where its read of the tenant stands, and where Try
/// again and Load the rest carry on from. Here rather than in the Mac app, which has no test
/// bundle, so a test runs it, as `MenuBarDeviceLine` is (Q17).
///
/// Until Q17 the Mac read the tenant from the first page every time it read at all, so Try
/// again after a page that failed on a large tenant started again from the top, and a part
/// of a serial number typed on a list that stopped short found nothing, with no word that
/// the list was not all loaded. Now, as on the iPhone since a1bac35:
///
/// - `refresh` reads from the first page, as Refresh and the first opening of Devices do.
/// - `carryOn` asks for the next-page link a failed walk stopped at, with what is loaded
///   kept. It reads from the first page instead when the first page was what failed, or
///   when Graph refused the next-page link itself with a lasting 4xx
///   (`InventoryError.refusesTheLink`), since asking for that link again fails the same way.
/// - `controls` offers Load the rest for part of a serial typed on a list that stopped short,
///   and Try again, neither of them once the read met a claims challenge.
///
/// No page is asked for again by itself and there is no cap, as before: a failure stops the
/// walk and is shown, with Try again.
@MainActor
public final class MenuBarDeviceList {
    /// Every device loaded, in name order.
    public private(set) var devices: [ManagedDeviceSummary] = []
    /// The walk stopped on a failure with pages still to read, so the list is not the whole
    /// tenant. A refresh whose first page failed leaves it as it was: the list on screen is
    /// still the one from before the refresh.
    public private(set) var unfinished = false
    /// Carrying on reads from the first page: nothing has been read yet, the first page
    /// failed, or Graph refused the next-page link for itself.
    public private(set) var readsFromTheStart = true

    private let inventory: any DeviceInventoryProviding

    public init(inventory: any DeviceInventoryProviding) {
        self.inventory = inventory
    }

    /// Reads the tenant from the first page. The list from before stays until the first page
    /// arrives. `onPage` is called with the whole list after each page, and returns false to
    /// stop reading, as when the session the read began in has gone. A failure is thrown,
    /// with what was loaded kept.
    public func refresh(onPage: ([ManagedDeviceSummary]) -> Bool) async throws {
        await inventory.reset()
        let first: DevicePage
        do {
            first = try await inventory.loadFirstPage()
        } catch {
            readsFromTheStart = true
            throw error
        }
        readsFromTheStart = false
        unfinished = false
        devices = first.devices.sorted(by: DeviceSearch.inNameOrder)
        guard onPage(devices) else { return }
        try await walk(onPage: onPage)
    }

    /// The session this list belongs to has ended, on a sign-out, Microsoft's end of the
    /// session, or the erase: the inventory's cache is emptied, as
    /// `DeviceInventoryProviding.reset()` says it must be, and the list's own copy is
    /// cleared. Returns once the cache is empty. A read already in flight may still put
    /// pages back into the list's copy after this, but nothing of it reaches the screen (the
    /// Mac lets go of this list and checks its session count before showing a page), and the
    /// inventory's cache stays empty (it drops a page that arrives after its reset). As
    /// on the iPhone, where `LiveSession`'s end is followed by the inventory's reset (C1).
    public func endSession() async {
        devices = []
        unfinished = false
        readsFromTheStart = true
        await inventory.reset()
    }

    /// Try again, Load the rest, and the read after Sign in again: carries on from the
    /// next-page link the last walk stopped at, or reads from the first page when that is
    /// what carrying on means (`readsFromTheStart`).
    public func carryOn(onPage: ([ManagedDeviceSummary]) -> Bool) async throws {
        if readsFromTheStart { return try await refresh(onPage: onPage) }
        try await walk(onPage: onPage)
    }

    private func walk(onPage: ([ManagedDeviceSummary]) -> Bool) async throws {
        do {
            while try await inventory.hasMore() {
                guard let page = try await inventory.loadNextPage() else { break }
                devices = DeviceSearch.merged(devices, adding: page.devices)
                guard onPage(devices) else { return }
            }
        } catch {
            unfinished = true
            readsFromTheStart = (error as? InventoryError)?.refusesTheLink ?? false
            throw error
        }
        unfinished = false
    }

    /// What the Mac shows beneath the device list's error line and its search, decided here
    /// so a test runs it (Q17 review R1-1 to R1-3).
    public struct Controls: Equatable, Sendable {
        /// Try again beneath a failed read.
        public var tryAgain = false
        /// The serial note and Load the rest beneath a search.
        public var loadTheRest = false
        /// A read is running over a list already on screen: a carry-on or a refresh. The
        /// error line from before stays until it ends, so this says something is reading.
        public var reading = false
        /// The menu's Refresh. Not while the devices' Sign in again is open with Microsoft:
        /// a read sent then runs beside the prompt, and Sign in again reads the list again
        /// itself once the sign-in is done (Q23). Nor while another sign-in that Refresh's
        /// reads would run beside is open: the roles' Sign in again, or a role activation's.
        public var refresh = true

        public init(tryAgain: Bool = false, loadTheRest: Bool = false, reading: Bool = false, refresh: Bool = true) {
            self.tryAgain = tryAgain
            self.loadTheRest = loadTheRest
            self.reading = reading
            self.refresh = refresh
        }
    }

    /// The controls for the device list as it stands.
    ///
    /// - `failed`: an error line is on screen.
    /// - `query`: what is typed in the search.
    /// - `unfinished`: the walk stopped with devices still to read.
    /// - `loading`: a read is running.
    /// - `hasDevices`: a list is on screen. With none, the Mac shows its own Reading devices
    ///   in place of the list, so `reading` is not needed.
    /// - `metChallenge`: the read met a claims challenge, offered, with Microsoft or still
    ///   refused (`SignInRenewalOffer.metChallenge`). As on the iPhone, neither Try again
    ///   nor Load the rest is offered then: reading again without the sign-in meets the same
    ///   challenge, and one sent while Microsoft's prompt is open runs beside it. Sign in
    ///   again reads again itself once the sign-in is done, and Refresh reads from the start.
    /// - `signingIn`: the devices' Sign in again is open with Microsoft
    ///   (`SignInRenewalOffer.isSigningIn`). Refresh is not offered then.
    /// - `otherSignInOpen`: a sign-in Refresh also reads beside is open: the roles' or Tenant
    ///   Pulse's Sign in again, or Privileged Access's own sign-in during an activation
    ///   (`otherSignInOpen(roles:pulse:activating:)`). Refresh waits for it too (Q23, item 31).
    ///
    /// Load the rest is for what was typed that may be part of a serial number on a list that
    /// stopped short: the Mac searches only what is loaded, so such a search can miss a device.
    public static func controls(failed: Bool, query: String, unfinished: Bool, loading: Bool,
                                hasDevices: Bool, metChallenge: Bool, signingIn: Bool = false,
                                otherSignInOpen: Bool = false) -> Controls {
        let mayReadAgain = !loading && !metChallenge
        return Controls(
            tryAgain: failed && mayReadAgain,
            loadTheRest: unfinished && mayReadAgain && DeviceSearch.looksLikePartOfASerial(query),
            reading: loading && hasDevices,
            refresh: !signingIn && !otherSignInOpen)
    }

    /// Whether a sign-in other than the devices' own, that Refresh would read beside, is open
    /// with Microsoft: the roles' Sign in again, Tenant Pulse's Sign in again, or Privileged
    /// Access's own sign-in during an activation. Each sign-in is named at the call, as its
    /// own argument, so the call shows which ones the Mac passes. Until Q23e R1-2 the Mac
    /// left out Tenant Pulse's, so Refresh read service health beside its open sign-in. The
    /// sign-in reads again itself once it ends (`MacModel.signInAgain`).
    public static func otherSignInOpen(roles: Bool, pulse: Bool, activating: Bool) -> Bool {
        roles || pulse || activating
    }

    public static let serialNote = "Not every device is loaded, so a device with this serial number may not be in the list yet. Load the rest to search every serial number."
}

/// The Mac menu bar app's signed-in session's one connection, with the device inventory and
/// the Graph client read through it. The Graph client serves Tenant Pulse and the approval
/// read, and the Mac's Privileged Access service is made on `connection` too, so the
/// session's end stops all of them, as `LiveSession.end()` does on the iPhone. Here rather
/// than in the Mac app, so a package test runs the end (L4).
///
/// Until L4 the Mac made a URLSession for each reader and never ended any of them, so a read
/// or a 429 retry of a session that had ended could still be sent after a sign-out.
public final class MenuBarLiveConnection: Sendable {
    /// The session's one connection. Every reader of the session sends through it.
    public let connection: SessionConnection
    /// The session's device inventory, on `connection`.
    public let inventory: DeviceInventoryService
    /// The session's Graph client, on `connection`: the one the Mac's Tenant Pulse and its
    /// approval read use, so neither makes a client of its own (L4 review, R1-1).
    public let graph: GraphClient

    /// `connection` is the app's own in the app; a test passes one over a stub.
    public init(auth: any AuthManaging, pageSize: Int,
                connection: SessionConnection = SessionConnection(GraphClient.makeSession())) {
        self.connection = connection
        self.inventory = DeviceInventoryService(auth: auth, pageSize: pageSize, connection: connection)
        self.graph = GraphClient(auth: auth, connection: connection)
    }

    /// The session has ended: the inventory is closed first, so its walk ends as a stop
    /// rather than as a cut-off it asks again, then the connection ends, which refuses every
    /// request from then on and cancels those still out. In that order, as on the iPhone
    /// (loop tasks 33 and 35). Safe to call more than once and from any thread. The
    /// inventory's cache is emptied by `MenuBarDeviceList.endSession()`.
    public func end() {
        inventory.close()
        connection.end()
    }
}

/// The Mac menu bar app's one device read at a time, and what a second request for one
/// does while it runs. Here rather than in the Mac app, which has no test bundle, so a test
/// runs it (Q23).
///
/// - A request while a read of the same session runs waits for it, rather than paging the
///   tenant again beside it, which appended the same pages twice.
/// - A refresh asked for while a carry-on runs (Try again, Load the rest, the read after
///   Sign in again) reads from the first page once the carry-on ends. It used to wait for
///   the carry-on and read nothing, so Refresh did not refresh.
/// - A read left running by a session the app has let go of (`session` is the app's count
///   of them, which only grows) is not waited for. The new session's read starts at once:
///   waiting for the old one, which puts nothing on screen, left the new session with no
///   devices read. A request of a session let go of starts nothing once a later one reads.
@MainActor
public final class MenuBarDeviceReads {
    public enum Kind: Sendable, Equatable { case refresh, carryOn }

    private struct Running {
        let task: Task<Void, Never>
        let kind: Kind
        let session: Int
    }
    private var running: Running?

    public init() {}

    /// The kind of read running, nil when none is.
    public var runningKind: Kind? { running?.kind }

    /// Runs `read` as the one device read, or waits for the one running as above. Returns
    /// when the read asked for, or the one it joined, has ended.
    public func run(_ kind: Kind, session: Int, _ read: @escaping @MainActor () async -> Void) async {
        while let current = running, current.session >= session {
            // A later session reads now, and this request's session is gone.
            if current.session > session { return }
            await current.task.value

            // Ended, and either nobody else started one meanwhile or the one started is for
            // this request too: a refresh covers a carry-on, and the same kind covers itself.
            if kind == .carryOn || current.kind == .refresh { return }
            // A refresh after a carry-on: start it, unless a read began meanwhile.
            if running?.task == current.task { running = nil }
        }
        let task = Task { await read() }
        running = Running(task: task, kind: kind, session: session)
        await task.value
        if running?.task == task { running = nil }
    }
}

/// The Mac menu bar app's status read: what the fifteen-minute timer and opening the menu
/// when the status is due read (`MacModel.refreshStatus`). The session line, then service
/// health, but not while Tenant Pulse's own Sign in again is open with Microsoft: a read
/// sent then runs beside the prompt and is refused, and Sign in again reads service health
/// itself once the sign-in ends (`MacModel.signInAgain`). The status read reads neither the
/// devices nor the roles. Here rather than in the Mac app, which has no test bundle, so a
/// test runs it (L2 R1-2).
@MainActor
public enum MenuBarStatusRead {
    /// Runs one status read. `pulseSignInOpen` is asked after the session line is read, so a
    /// sign-in that opened while it was read is waited for too.
    public static func run(checkSession: () async -> Void,
                           pulseSignInOpen: () -> Bool,
                           readPulse: () async -> Void) async {
        await checkSession()
        guard !pulseSignInOpen() else { return }
        await readPulse()
    }
}

/// The Mac menu bar app's sign-in line after a failed sign-in, and the approval link beside
/// it, as the iPhone's approval banner offers one (C12; MASTER-TODO item 21). Here rather
/// than in the Mac app, which has no test bundle, so a test runs it, as `MenuBarStatusRead`
/// is.
///
/// The line is `SignInFailureLine.mac(for:kept:)`'s. The link is offered when the line is
/// about the organization's approval: an approval the error names, or a decline the kept
/// detail names, as `SignInFailureLine.macFailure(for:kept:)` decides it with the line, and only for the states the
/// iPhone's banner offers its link for (`ConsentState.actionLabel`). It is the read
/// registration's link for the registrations the Mac signs in through, at `organizations`
/// with Kainor's (`AdminConsentLink.url(registration: .read, source:)`), as on the iPhone's
/// sign-in screen, where no tenant is known yet.
public struct MenuBarSignInFailure: Equatable, Sendable {
    /// What the menu says, worded for TenantKeep Menu Bar.
    public let line: String
    /// Microsoft's page where an Entra administrator approves TenantKeep for the whole
    /// organization, or nil when the failure is not about that approval.
    public let approvalLink: URL?

    public init(line: String, approvalLink: URL?) {
        self.line = line
        self.approvalLink = approvalLink
    }

    /// The failure to show after a sign-in threw `error`, with `kept` the detail the sign-in
    /// manager kept for it (`lastAuthFailure`), and `source` whose registrations that
    /// sign-in went through. Nil when nothing is to be said, as after a cancel.
    public static func after(_ error: Error, kept: AuthFailureDetail?, source: RegistrationSource) -> MenuBarSignInFailure? {
        // The line and the state it is about come from one decision, so the link cannot be
        // offered beside a line that is not about the approval (C12 review, R1-3).
        guard let failure = SignInFailureLine.macFailure(for: error, kept: kept) else { return nil }
        return MenuBarSignInFailure(line: failure.line, approvalLink: failure.consent?.actionLabel != nil
                                    ? AdminConsentLink.url(registration: .read, source: source) : nil)
    }
}
