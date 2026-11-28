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

        public init(tryAgain: Bool = false, loadTheRest: Bool = false, reading: Bool = false) {
            self.tryAgain = tryAgain
            self.loadTheRest = loadTheRest
            self.reading = reading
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
    ///
    /// Load the rest is for what was typed that may be part of a serial number on a list that
    /// stopped short: the Mac searches only what is loaded, so such a search can miss a device.
    public static func controls(failed: Bool, query: String, unfinished: Bool, loading: Bool,
                                hasDevices: Bool, metChallenge: Bool) -> Controls {
        let mayReadAgain = !loading && !metChallenge
        return Controls(
            tryAgain: failed && mayReadAgain,
            loadTheRest: unfinished && mayReadAgain && DeviceSearch.looksLikePartOfASerial(query),
            reading: loading && hasDevices)
    }

    public static let serialNote = "Not every device is loaded, so a device with this serial number may not be in the list yet. Load the rest to search every serial number."
}
