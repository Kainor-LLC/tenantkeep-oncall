import XCTest
import AuthKit
@testable import InventoryKit

// Q17: the Mac menu bar app's device list carries on from where a failed read stopped, reads
// from the first page when Graph refused the next-page link or the first page failed, reads
// from the first page on a refresh, and offers to load the rest for part of a serial on a
// list that stopped short. The Mac app has no test bundle; `MacModel.loadDevices` hands its
// reads to `MenuBarDeviceList`, which these run.

/// Pages scripted by number, with the next-page link kept on a failure, as Graph's is.
private actor PagedInventory: DeviceInventoryProviding {
    private let pages: [[ManagedDeviceSummary]]
    /// Errors to throw, by the 1-based page being fetched, each used once.
    private var failures: [Int: [Error]]
    private var cursor = 0
    private(set) var firstPageReads = 0
    /// The 1-based page numbers asked for after the first, in order.
    private(set) var nextPagesAsked: [Int] = []

    init(pages: [[ManagedDeviceSummary]], failures: [Int: [Error]] = [:]) {
        self.pages = pages
        self.failures = failures
    }

    func fail(page: Int, with error: Error) { failures[page, default: []].append(error) }

    private func failure(for page: Int) -> Error? {
        guard var queue = failures[page], !queue.isEmpty else { return nil }
        let error = queue.removeFirst()
        failures[page] = queue
        return error
    }

    func loadFirstPage() async throws -> DevicePage {
        firstPageReads += 1
        if let error = failure(for: 1) { throw error }
        cursor = 1
        return DevicePage(devices: pages.first ?? [], nextLink: cursor < pages.count ? "next" : nil)
    }

    func loadNextPage() async throws -> DevicePage? {
        guard cursor > 0, cursor < pages.count else { return nil }
        nextPagesAsked.append(cursor + 1)
        if let error = failure(for: cursor + 1) { throw error }
        let page = pages[cursor]
        cursor += 1
        return DevicePage(devices: page, nextLink: cursor < pages.count ? "next" : nil)
    }

    func cachedDevices() async throws -> [ManagedDeviceSummary] { Array(pages.prefix(cursor).joined()) }
    func hasMore() async throws -> Bool { cursor > 0 && cursor < pages.count }
    func reset() async { cursor = 0 }
}

@MainActor
final class MenuBarDeviceListTests: XCTestCase {

    private func device(_ name: String) -> ManagedDeviceSummary {
        ManagedDeviceSummary(id: name, entraDeviceId: nil, deviceName: name, platform: .windows)
    }

    /// Three pages of two devices each.
    private func threePages() -> [[ManagedDeviceSummary]] {
        [[device("A1"), device("A2")], [device("B1"), device("B2")], [device("C1"), device("C2")]]
    }

    private func names(_ list: MenuBarDeviceList) -> [String] { list.devices.map(\.deviceName) }

    func testTryAgainAfterAFailedPageCarriesOnFromItsLink() async throws {
        let inventory = PagedInventory(pages: threePages(), failures: [3: [InventoryError.serviceUnavailable(status: 503)]])
        let list = MenuBarDeviceList(inventory: inventory)
        do {
            try await list.refresh { _ in true }
            XCTFail("page 3 fails")
        } catch {}
        XCTAssertTrue(list.unfinished)
        XCTAssertFalse(list.readsFromTheStart)
        XCTAssertEqual(names(list), ["A1", "A2", "B1", "B2"], "what was loaded is kept")

        try await list.carryOn { _ in true }
        let firstPageReads = await inventory.firstPageReads
        let asked = await inventory.nextPagesAsked
        XCTAssertEqual(firstPageReads, 1, "Try again does not read the tenant again from the top")
        XCTAssertEqual(asked, [2, 3, 3], "it asks for the page that failed, from its link")
        XCTAssertFalse(list.unfinished)
        XCTAssertEqual(names(list), ["A1", "A2", "B1", "B2", "C1", "C2"])
    }

    /// C1: the Mac's sign-out (`MacModel.forgetSession`) ends the list's session, which
    /// empties the inventory's cache, as `DeviceInventoryProviding.reset()` says the
    /// teardown must, rather than only letting the list go.
    func testTheSessionsEndEmptiesTheInventorysCache() async throws {
        let inventory = PagedInventory(pages: threePages(), failures: [3: [InventoryError.serviceUnavailable(status: 503)]])
        let list = MenuBarDeviceList(inventory: inventory)
        try? await list.refresh { _ in true }
        let held = try await inventory.cachedDevices().count
        XCTAssertEqual(held, 4, "two pages loaded before the end")
        XCTAssertTrue(list.unfinished)

        await list.endSession()

        let left = try await inventory.cachedDevices()
        XCTAssertEqual(left, [], "nothing of the session that ended stays in the inventory")
        let more = try await inventory.hasMore()
        XCTAssertFalse(more, "no next-page link of the session that ended is kept")
        XCTAssertEqual(names(list), [])
        XCTAssertFalse(list.unfinished)
        XCTAssertTrue(list.readsFromTheStart, "a read after the end starts from the first page")
    }

    func testALinkGraphRefusedIsReadFromTheStart() async throws {
        let inventory = PagedInventory(pages: threePages(), failures: [3: [InventoryError.transport(status: 400)]])
        let list = MenuBarDeviceList(inventory: inventory)
        do {
            try await list.refresh { _ in true }
            XCTFail("page 3 is refused")
        } catch {}
        XCTAssertTrue(list.unfinished)
        XCTAssertTrue(list.readsFromTheStart, "a lasting 4xx for the link itself")

        try await list.carryOn { _ in true }
        let firstPageReads = await inventory.firstPageReads
        let asked = await inventory.nextPagesAsked
        XCTAssertEqual(firstPageReads, 2, "the refused link is not asked for again")
        XCTAssertEqual(asked, [2, 3, 2, 3])
        XCTAssertFalse(list.unfinished)
        XCTAssertEqual(names(list), ["A1", "A2", "B1", "B2", "C1", "C2"])
    }

    func testAPassingFailureOfTheLinkIsNotReadFromTheStart() async {
        for error: Error in [InventoryError.transport(status: 408), InventoryError.throttled(retryAfter: nil),
                             InventoryError.notAuthorized, AuthError.sessionEnded(.home), URLError(.timedOut)] {
            let inventory = PagedInventory(pages: threePages(), failures: [2: [error]])
            let list = MenuBarDeviceList(inventory: inventory)
            try? await list.refresh { _ in true }
            XCTAssertTrue(list.unfinished, "\(error)")
            XCTAssertFalse(list.readsFromTheStart, "\(error) carries on from the link")
        }
    }

    func testAFailedFirstPageIsReadAgainFromTheStart() async throws {
        let inventory = PagedInventory(pages: threePages(), failures: [1: [InventoryError.serviceUnavailable(status: 503)]])
        let list = MenuBarDeviceList(inventory: inventory)
        do {
            try await list.refresh { _ in true }
            XCTFail("the first page fails")
        } catch {}
        XCTAssertTrue(list.readsFromTheStart)
        try await list.carryOn { _ in true }
        let firstPageReads = await inventory.firstPageReads
        XCTAssertEqual(firstPageReads, 2)
        XCTAssertEqual(list.devices.count, 6)
    }

    func testARefreshReadsFromTheStart() async throws {
        let inventory = PagedInventory(pages: threePages(), failures: [3: [InventoryError.serviceUnavailable(status: 503)]])
        let list = MenuBarDeviceList(inventory: inventory)
        try? await list.refresh { _ in true }
        XCTAssertTrue(list.unfinished)

        try await list.refresh { _ in true }
        let firstPageReads = await inventory.firstPageReads
        let asked = await inventory.nextPagesAsked
        XCTAssertEqual(firstPageReads, 2, "Refresh reads the first page even with a link to carry on from")
        XCTAssertEqual(asked, [2, 3, 2, 3])
        XCTAssertFalse(list.unfinished)
        XCTAssertEqual(list.devices.count, 6)
    }

    /// A refresh of a whole list whose first page fails keeps the list from before, which is
    /// still whole, so no Load the rest is offered over it.
    func testARefreshOfAWholeListThatFailsAtOnceLeavesItWhole() async throws {
        let inventory = PagedInventory(pages: threePages())
        let list = MenuBarDeviceList(inventory: inventory)
        try await list.refresh { _ in true }
        XCTAssertFalse(list.unfinished)
        await inventory.fail(page: 1, with: InventoryError.serviceUnavailable(status: 503))
        do {
            try await list.refresh { _ in true }
            XCTFail("the refresh's first page fails")
        } catch {}
        XCTAssertFalse(list.unfinished)
        XCTAssertEqual(list.devices.count, 6)
        XCTAssertFalse(loadTheRest("5CD12", list))
    }

    func testAStoppedReadShowsNothingMore() async throws {
        let inventory = PagedInventory(pages: threePages())
        let list = MenuBarDeviceList(inventory: inventory)
        var calls = 0
        try await list.refresh { _ in calls += 1; return false }
        XCTAssertEqual(calls, 1)
        let asked = await inventory.nextPagesAsked
        XCTAssertEqual(asked, [], "a session let go of asks for no more pages")
    }

    /// The controls with nothing else in play: no error line unless `failed`, a list on
    /// screen, nothing reading, no challenge met.
    private func controls(_ query: String = "", _ list: MenuBarDeviceList, failed: Bool = true, loading: Bool = false,
                          metChallenge: Bool = false) -> MenuBarDeviceList.Controls {
        MenuBarDeviceList.controls(failed: failed, query: query, unfinished: list.unfinished, loading: loading,
                                   hasDevices: !list.devices.isEmpty, metChallenge: metChallenge)
    }

    private func loadTheRest(_ query: String, _ list: MenuBarDeviceList, loading: Bool = false,
                             metChallenge: Bool = false) -> Bool {
        controls(query, list, loading: loading, metChallenge: metChallenge).loadTheRest
    }

    func testPartOfASerialOnAListThatStoppedShortOffersTheRest() async {
        let inventory = PagedInventory(pages: threePages(), failures: [2: [InventoryError.serviceUnavailable(status: 503)]])
        let list = MenuBarDeviceList(inventory: inventory)
        XCTAssertFalse(loadTheRest("5CD12", list), "nothing read yet is not a list that stopped short")
        try? await list.refresh { _ in true }
        XCTAssertTrue(loadTheRest("5CD12", list))
        XCTAssertFalse(loadTheRest("5CD12", list, loading: true), "not while a read is running")
        XCTAssertFalse(loadTheRest("LAPTOP-ABC", list), "a device name is not part of a serial")
        XCTAssertFalse(loadTheRest("5C", list))
    }

    /// Q17 review R1-1 and R1-2: once the read met a claims challenge (offered, with
    /// Microsoft, or still refused), neither Try again nor Load the rest is offered, as on the
    /// iPhone. Reading again without the sign-in meets the same challenge, and a read sent
    /// while Microsoft's prompt is open would run beside it.
    func testNoReadAgainIsOfferedOnceTheReadMetAChallenge() async {
        let inventory = PagedInventory(pages: threePages(), failures: [2: [InventoryError.serviceUnavailable(status: 503)]])
        let list = MenuBarDeviceList(inventory: inventory)
        try? await list.refresh { _ in true }
        XCTAssertTrue(list.unfinished)

        let met = controls("5CD12", list, metChallenge: true)
        XCTAssertFalse(met.tryAgain, "Sign in again, not Try again")
        XCTAssertFalse(met.loadTheRest, "not beside Sign in again or Microsoft's prompt")

        let notMet = controls("5CD12", list)
        XCTAssertTrue(notMet.tryAgain)
        XCTAssertTrue(notMet.loadTheRest)
        XCTAssertFalse(controls("5CD12", list, failed: false).tryAgain, "no Try again with no error line")
    }

    /// Q17 review R1-3: while a carry-on or a refresh runs over a list already on screen, the
    /// error line from before stays and both buttons go, so the controls say a read is running.
    func testAReadOverAListOnScreenSaysItIsReading() async {
        let inventory = PagedInventory(pages: threePages(), failures: [2: [InventoryError.serviceUnavailable(status: 503)]])
        let list = MenuBarDeviceList(inventory: inventory)
        XCTAssertFalse(controls("", list, loading: true).reading,
                       "with nothing on screen the Mac shows Reading devices in place of the list")
        try? await list.refresh { _ in true }

        let running = controls("5CD12", list, loading: true)
        XCTAssertTrue(running.reading)
        XCTAssertFalse(running.tryAgain)
        XCTAssertFalse(running.loadTheRest)
        XCTAssertFalse(controls("5CD12", list).reading, "nothing is reading")
    }
}

// Q23 (18): the Mac's one device read at a time. `MacModel.loadDevices` hands every read to
// `MenuBarDeviceReads`, which these run, and its Refresh button follows `Controls.refresh`.

/// Holds a read open until the test lets it go.
@MainActor
private final class Gate {
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private var isOpen = false
    func wait() async {
        if isOpen { return }
        await withCheckedContinuation { waiters.append($0) }
    }
    func open() {
        isOpen = true
        let waiting = waiters
        waiters = []
        for waiter in waiting { waiter.resume() }
    }
}

@MainActor
final class MenuBarDeviceReadsTests: XCTestCase {

    private var log: [String] = []

    private func settle(_ done: () -> Bool) async {
        for _ in 0..<400 where !done() { try? await Task.sleep(for: .milliseconds(5)) }
    }

    /// Lets every task started so far run up to its next wait.
    private func pause() async {
        for _ in 0..<20 { await Task.yield() }
        try? await Task.sleep(for: .milliseconds(20))
    }

    /// A Refresh asked for while Try again carries on reads from the first page once the
    /// carry-on ends. It waited for the carry-on and read nothing.
    func testARefreshDuringACarryOnReadsFromTheTopOnceItEnds() async {
        let reads = MenuBarDeviceReads()
        let gate = Gate()
        let carryOn = Task { await reads.run(.carryOn, session: 1) { self.log.append("carry on"); await gate.wait() } }
        await settle { reads.runningKind == .carryOn }
        let refresh = Task { await reads.run(.refresh, session: 1) { self.log.append("refresh") } }
        await pause()
        XCTAssertEqual(log, ["carry on"], "not beside the carry-on")

        gate.open()
        await carryOn.value
        await refresh.value
        XCTAssertEqual(log, ["carry on", "refresh"])
        XCTAssertNil(reads.runningKind)
    }

    /// Two Refreshes during one carry-on read from the top once, together.
    func testTwoRefreshesDuringACarryOnReadOnce() async {
        let reads = MenuBarDeviceReads()
        let gate = Gate()
        let carryOn = Task { await reads.run(.carryOn, session: 1) { self.log.append("carry on"); await gate.wait() } }
        await settle { reads.runningKind == .carryOn }
        let first = Task { await reads.run(.refresh, session: 1) { self.log.append("refresh") } }
        let second = Task { await reads.run(.refresh, session: 1) { self.log.append("refresh") } }
        await pause()
        gate.open()
        _ = await (carryOn.value, first.value, second.value)
        XCTAssertEqual(log, ["carry on", "refresh"])
    }

    /// A request while a refresh runs waits for it and reads nothing more: the refresh is
    /// the read from the top. So does a second carry-on during a carry-on.
    func testARequestDuringARefreshJoinsIt() async {
        for (running, asked) in [(MenuBarDeviceReads.Kind.refresh, MenuBarDeviceReads.Kind.refresh),
                                 (.refresh, .carryOn), (.carryOn, .carryOn)] {
            log = []
            let reads = MenuBarDeviceReads()
            let gate = Gate()
            let first = Task { await reads.run(running, session: 1) { self.log.append("first"); await gate.wait() } }
            await settle { reads.runningKind == running }
            let second = Task { await reads.run(asked, session: 1) { self.log.append("second") } }
            await pause()
            gate.open()
            _ = await (first.value, second.value)
            XCTAssertEqual(log, ["first"], "\(asked) during \(running)")
        }
    }

    /// A read left running by a session the Mac let go of is not waited for: the next
    /// session's read starts at once. It waited, and the old read put nothing on screen, so
    /// the new session had no devices. A request of the old session starts nothing then.
    func testAReadOfASessionLetGoOfIsNotWaitedFor() async {
        let reads = MenuBarDeviceReads()
        let gate = Gate()
        let old = Task { await reads.run(.refresh, session: 1) { self.log.append("old"); await gate.wait() } }
        await settle { reads.runningKind == .refresh }

        let new = Task { await reads.run(.refresh, session: 2) { self.log.append("new") } }
        await settle { log.contains("new") }
        XCTAssertEqual(log, ["old", "new"], "read while the old one is still out")
        guard log.contains("new") else {
            gate.open()
            _ = await (old.value, new.value)
            return
        }
        await new.value


        let gateNew = Gate()
        let newer = Task { await reads.run(.carryOn, session: 2) { self.log.append("new carry on"); await gateNew.wait() } }
        await settle { reads.runningKind == .carryOn }
        await reads.run(.refresh, session: 1) { self.log.append("old again") }
        XCTAssertEqual(log, ["old", "new", "new carry on"], "the old session's request starts nothing")

        gate.open()
        await old.value
        XCTAssertEqual(reads.runningKind, .carryOn, "the old read ending leaves the new one running")
        gateNew.open()
        await newer.value
        XCTAssertNil(reads.runningKind)
    }

    /// Refresh is not offered while the devices' Sign in again is open with Microsoft.
    func testRefreshIsNotOfferedWhileTheDevicesSignInIsOpen() {
        let open = MenuBarDeviceList.controls(failed: true, query: "", unfinished: true, loading: false,
                                              hasDevices: true, metChallenge: true, signingIn: true)
        XCTAssertFalse(open.refresh)
        let done = MenuBarDeviceList.controls(failed: true, query: "", unfinished: true, loading: false,
                                              hasDevices: true, metChallenge: true, signingIn: false)
        XCTAssertTrue(done.refresh)
    }

    /// Q23 item (31): Refresh also reads the roles, so it waits while the roles' Sign in
    /// again or an activation's sign-in is open, as it waits for the devices' one.
    func testRefreshIsNotOfferedWhileAnotherSignInItWouldReadBesideIsOpen() {
        let open = MenuBarDeviceList.controls(failed: false, query: "", unfinished: false, loading: false,
                                              hasDevices: true, metChallenge: false, signingIn: false, otherSignInOpen: true)
        XCTAssertFalse(open.refresh)
        XCTAssertEqual(open.tryAgain, false)
        let none = MenuBarDeviceList.controls(failed: false, query: "", unfinished: false, loading: false,
                                              hasDevices: true, metChallenge: false, signingIn: false, otherSignInOpen: false)
        XCTAssertTrue(none.refresh)
    }

    /// Q23e review R1-2: Refresh reads service health too, so it waits while Tenant Pulse's
    /// Sign in again is open, as it waits for the roles' one and an activation's, and is
    /// offered again once it ends.
    func testRefreshIsNotOfferedWhileTenantPulsesSignInIsOpen() {
        func controls(roles: Bool = false, pulse: Bool = false, activating: Bool = false) -> MenuBarDeviceList.Controls {
            MenuBarDeviceList.controls(
                failed: false, query: "", unfinished: false, loading: false, hasDevices: true,
                metChallenge: false, signingIn: false,
                otherSignInOpen: MenuBarDeviceList.otherSignInOpen(roles: roles, pulse: pulse, activating: activating))
        }
        XCTAssertFalse(controls(pulse: true).refresh, "Tenant Pulse's Sign in again is open")
        XCTAssertFalse(controls(roles: true).refresh, "the roles' Sign in again is open")
        XCTAssertFalse(controls(activating: true).refresh, "an activation's sign-in is open")
        XCTAssertTrue(controls().refresh, "every sign-in has ended")
    }
}

/// L2 review R1-2: the Mac's fifteen-minute status read, and opening the menu when the status
/// is due, read service health while Tenant Pulse's Sign in again was open, costing a refused
/// read. `MacModel.refreshStatus` hands its reads to `MenuBarStatusRead`, which these run.
@MainActor
final class MenuBarStatusReadTests: XCTestCase {

    private var log: [String] = []

    private func statusRead(pulseSignInOpen: @escaping () -> Bool,
                            duringSessionCheck: () -> Void = {}) async {
        await MenuBarStatusRead.run(
            checkSession: { log.append("session"); duringSessionCheck() },
            pulseSignInOpen: pulseSignInOpen,
            readPulse: { log.append("pulse") })
    }

    /// With Tenant Pulse's Sign in again open, the session line is read and service health
    /// is not.
    func testTheStatusReadSkipsServiceHealthWhileItsSignInIsOpen() async {
        await statusRead(pulseSignInOpen: { true })
        XCTAssertEqual(log, ["session"])
    }

    /// With no sign-in open, the status read reads both, the session line first, as before.
    func testTheStatusReadReadsServiceHealthWhenNoSignInIsOpen() async {
        await statusRead(pulseSignInOpen: { false })
        XCTAssertEqual(log, ["session", "pulse"])
    }

    /// A sign-in that opens while the session line is read is waited for too.
    func testASignInThatOpensDuringTheSessionCheckIsWaitedFor() async {
        var open = false
        await statusRead(pulseSignInOpen: { open }, duringSessionCheck: { open = true })
        XCTAssertEqual(log, ["session"])
    }

    /// Once the sign-in has ended, the next status read reads service health again.
    func testTheNextStatusReadAfterTheSignInEndsReadsServiceHealth() async {
        var open = true
        await statusRead(pulseSignInOpen: { open })
        open = false
        await statusRead(pulseSignInOpen: { open })
        XCTAssertEqual(log, ["session", "session", "pulse"])
    }
}

// C12 (MASTER-TODO item 21): when the organization's approval is missing or was declined,
// the Mac's sign-in line offers the approval link, as the iPhone's banner does.
// `MacModel.signIn` shows what `MenuBarSignInFailure.after` gives.
final class MenuBarSignInFailureTests: XCTestCase {

    private let link = AdminConsentLink.url(registration: .read, source: .kainor)

    func testAMissingApprovalOffersTheReadApprovalLink() throws {
        let failure = try XCTUnwrap(MenuBarSignInFailure.after(AuthError.consentRequired, kept: nil, source: .kainor))
        XCTAssertEqual(failure.line, SignInFailureLine.macConsent(.organizationApprovalRequired))
        XCTAssertTrue(failure.line.contains("TenantKeep Menu Bar"))
        XCTAssertNotNil(link)
        XCTAssertEqual(failure.approvalLink, link)

        let named = MenuBarSignInFailure.after(AuthError.underlying("AADSTS65001: not consented"), kept: nil, source: .kainor)
        XCTAssertEqual(named?.approvalLink, link)
    }

    func testADeclineOffersTheLinkWhetherTheErrorOrTheKeptDetailNamesIt() {
        XCTAssertEqual(MenuBarSignInFailure.after(AuthError.underlying("AADSTS65004: declined"), kept: nil, source: .kainor)?.approvalLink, link)

        let kept = AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS65004", oauthError: "access_denied")
        let declined = MenuBarSignInFailure.after(AuthError.userCancelled, kept: kept, source: .kainor)
        XCTAssertEqual(declined?.line, SignInFailureLine.macConsent(.declined))
        XCTAssertEqual(declined?.approvalLink, link)
    }

    func testOtherFailuresOfferNoLink() {
        // A missing role is not fixed by an approval, and the iPhone's banner offers no link.
        let role = MenuBarSignInFailure.after(AuthError.underlying("Authorization_RequestDenied"), kept: nil, source: .kainor)
        XCTAssertEqual(role?.line, SignInFailureLine.macConsent(.roleMissing))
        XCTAssertNil(role?.approvalLink)

        for error: Error in [AuthError.tenantMismatch, AuthError.noAccount, AuthError.interactionRequired,
                             AuthError.underlying("MSAL error -50000"), URLError(.notConnectedToInternet)] {
            let failure = MenuBarSignInFailure.after(error, kept: nil, source: .kainor)
            XCTAssertEqual(failure?.line, SignInFailureLine.mac(for: error), "\(error)")
            XCTAssertNil(failure?.approvalLink, "\(error)")
        }

        // A decline kept from another step is not this sign-in's.
        let otherStep = AuthFailureDetail(step: .tokenSilent, aadErrorCode: "AADSTS65004")
        XCTAssertNil(MenuBarSignInFailure.after(AuthError.underlying("MSAL error -50000"), kept: otherStep, source: .kainor)?.approvalLink)
    }

    func testACancelSaysNothing() {
        XCTAssertNil(MenuBarSignInFailure.after(AuthError.userCancelled, kept: nil, source: .kainor))
    }

    /// A2, item 4: the link is for the registrations the sign-in went through. Under an
    /// organization's own, its read app in its own tenant, never Kainor's read registration.
    func testTheLinkIsForTheSourceTheSignInWentThrough() throws {
        let organization = try OrganizationRegistration(
            tenant: "11111111-2222-4333-8444-555555555555", readClientId: "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee",
            writeClientId: nil, origin: .enteredInApp)
        let source = RegistrationSource(organization: organization)
        let failure = try XCTUnwrap(MenuBarSignInFailure.after(AuthError.consentRequired, kept: nil, source: source))
        let url = try XCTUnwrap(failure.approvalLink)
        XCTAssertEqual(url, AdminConsentLink.url(registration: .read, source: source))
        let items = URLComponents(url: url, resolvingAgainstBaseURL: false)?.queryItems ?? []
        XCTAssertEqual(items.first { $0.name == "client_id" }?.value, organization.readClientId)
        XCTAssertTrue(url.absoluteString.hasPrefix("https://login.microsoftonline.com/" + organization.tenant + "/"))
        XCTAssertNotEqual(url, link)
    }
}

// L4: the Mac's session ends its one connection, as the iPhone's `LiveSession.end()` does.
// `MacModel` sends the device inventory, the Graph client and Privileged Access through
// `MenuBarLiveConnection.connection` and calls `end()` when the session is let go of. A real
// URLSession, really invalidated, with requests answered by a stub that counts them.

/// Answers every request with 200 and an empty list, and counts those for the running test.
private final class LiveConnectionStub: URLProtocol, @unchecked Sendable {
    static let lock = NSLock()
    nonisolated(unsafe) static var sent = 0
    nonisolated(unsafe) static var counting: String?

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }

    override func startLoading() {
        Self.lock.withLock {
            if let marker = Self.counting, request.allHTTPHeaderFields?["Authorization"]?.contains(marker) == true { Self.sent += 1 }
        }
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: "HTTP/1.1", headerFields: nil)!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data("{\"value\":[]}".utf8))
        client?.urlProtocolDidFinishLoading(self)
    }

    override func stopLoading() {}

    static func reset(counting marker: String) { lock.withLock { sent = 0; counting = marker } }
    static var count: Int { lock.withLock { sent } }

    static func connection() -> SessionConnection {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [LiveConnectionStub.self]
        return SessionConnection(URLSession(configuration: cfg))
    }
}

/// Signed in as one person, with a token that names the running test.
private struct LiveConnectionAuth: AuthManaging {
    let token: String
    var currentAccount: AdminAccount? { get async { AdminAccount(id: "a.t", tenantId: "t", username: "admin@example.com") } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { token }
    func signIn() async throws -> AdminAccount { throw AuthError.userCancelled }
    func signOut(account: AdminAccount) async throws {}
}

final class MenuBarLiveConnectionTests: XCTestCase {

    private let marker = UUID().uuidString

    override func setUp() {
        super.setUp()
        LiveConnectionStub.reset(counting: marker)
    }

    func testTheSessionsEndRefusesEveryReaderAndSendsNothing() async throws {
        let auth = LiveConnectionAuth(token: marker)
        let live = MenuBarLiveConnection(auth: auth, pageSize: 5, connection: LiveConnectionStub.connection())
        // The session's own Graph client, the one the Mac's Tenant Pulse and approval read use.
        let graph = live.graph
        let read = GraphRequest(path: "/admin/serviceAnnouncement/healthOverviews", scopes: ["ServiceHealth.Read.All"])

        // Open, both readers send through the one connection.
        _ = try await live.inventory.loadFirstPage()
        _ = try await graph.send(read)
        XCTAssertEqual(LiveConnectionStub.count, 2)

        live.end()

        XCTAssertTrue(live.connection.hasEnded)
        do {
            _ = try await live.connection.data(for: URLRequest(url: URL(string: "https://graph.microsoft.com/v1.0/organization")!))
            XCTFail("an ended connection sends nothing")
        } catch {
            XCTAssertTrue(error is SessionConnectionEnded, "\(error)")
        }
        do {
            _ = try await live.inventory.loadFirstPage()
            XCTFail("the inventory of a session that ended reads nothing")
        } catch {
            XCTAssertTrue(error is InventoryClosed, "\(error)")
        }
        do {
            _ = try await graph.send(read)
            XCTFail("the Graph client of a session that ended sends nothing")
        } catch {
            XCTAssertEqual(error as? GraphError, .cancelled, "\(error)")
        }
        XCTAssertEqual(LiveConnectionStub.count, 2, "a request was sent after the session's end")

        // A second end changes nothing.
        live.end()
        XCTAssertTrue(live.connection.hasEnded)
    }
}

// C12 review, R1-3: the Mac's line and its approval link come from one decision.
final class MenuBarSignInFailureOneDecisionTests: XCTestCase {

    func testTheLinkIsOfferedExactlyWhenTheLineIsAboutAnApprovalThatOffersOne() {
        let signInDecline = AuthFailureDetail(step: .signIn, aadErrorCode: "AADSTS65004", oauthError: "access_denied")
        let otherStep = AuthFailureDetail(step: .tokenSilent, aadErrorCode: "AADSTS65004")
        // Each case with what it must come to, not only that `after()` agrees with
        // `macFailure` (L4's review, R2-3): the consent state, the line and whether the
        // approval link is offered. A nil line says nothing at all.
        let approval = SignInFailureLine.macConsent(.organizationApprovalRequired)
        let declined = SignInFailureLine.macConsent(.declined)
        let role = SignInFailureLine.macConsent(.roleMissing)
        let didNotComplete = SignInFailureLine.didNotComplete
        let cases: [(Error, AuthFailureDetail?, ConsentState?, String?, Bool)] = [
            (AuthError.consentRequired, nil, .organizationApprovalRequired, approval, true),
            (AuthError.underlying("AADSTS65001: not consented"), nil, .organizationApprovalRequired, approval, true),
            (AuthError.underlying("AADSTS65004: declined"), nil, .declined, declined, true),
            (AuthError.underlying("Authorization_RequestDenied"), nil, .roleMissing, role, false),
            (AuthError.userCancelled, signInDecline, .declined, declined, true),
            (AuthError.userCancelled, otherStep, nil, nil, false),
            (AuthError.underlying("MSAL error -50000"), signInDecline, .declined, declined, true),
            (AuthError.underlying("MSAL error -50000"), otherStep, nil, didNotComplete, false),
            (AuthError.tenantMismatch, nil, nil, SignInFailureLine.differentOrganization, false),
            (AuthError.noAccount, nil, nil, SignInFailureLine.overtaken(on: .mac), false),
            (AuthError.interactionRequired, nil, nil, didNotComplete, false),
            (URLError(.notConnectedToInternet), nil, nil, didNotComplete, false),
        ]
        for (error, kept, consent, line, offersLink) in cases {
            let decided = SignInFailureLine.macFailure(for: error, kept: kept)
            let shown = MenuBarSignInFailure.after(error, kept: kept, source: .kainor)
            XCTAssertEqual(decided?.consent, consent, "\(error)")
            XCTAssertEqual(decided?.line, line, "\(error)")
            XCTAssertEqual(shown?.line, line, "\(error)")
            XCTAssertEqual(shown?.line, SignInFailureLine.mac(for: error, kept: kept), "\(error)")
            XCTAssertEqual(shown?.approvalLink, offersLink ? AdminConsentLink.url(registration: .read, source: .kainor) : nil, "\(error)")
            XCTAssertEqual(shown?.approvalLink != nil, decided?.consent?.actionLabel != nil, "\(error)")
        }
    }
}
