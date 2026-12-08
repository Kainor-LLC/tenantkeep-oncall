import Foundation
import AuthKit

// Build Spec §5 + App Store Review Guideline 2.1.
//
// WHY A PROTOCOL HERE
// Three consumers need device inventory from different sources:
//
//   1. The live app          → DeviceInventoryService (Microsoft Graph)
//   2. SwiftUI previews/dev  → DemoInventoryProvider (no network, no tenant)
//   3. App Store review      → DemoInventoryProvider
//
// (3) is not a nicety. Apple's reviewers cannot sign into a customer's Entra tenant,
// and Guideline 2.1 requires a reviewer to be able to evaluate an app behind a login.
// For an enterprise tool gated on a tenant, a demo mode is the standard answer, and
// its absence is a common rejection reason. So the seam is a shipping requirement, not
// developer convenience.

public protocol DeviceInventoryProviding: Sendable {
    /// Fetches the first page, replacing whatever was cached.
    @discardableResult
    func loadFirstPage() async throws -> DevicePage
    /// Counts a first-page load now, as its caller asks for it, without waiting for the
    /// source: the number to pass to `loadFirstPage(counted:)`. Two loads then stand in the
    /// order they were asked for, whatever order they reach the source in.
    func countFirstPage() -> Int
    /// The first page, for a load counted by `countFirstPage()`. A load counted before
    /// another, or before a reset, replaces nothing.
    @discardableResult
    func loadFirstPage(counted: Int) async throws -> DevicePage
    /// Fetches and appends the next page. Nil when exhausted.
    @discardableResult
    func loadNextPage() async throws -> DevicePage?
    /// Everything loaded so far.
    func cachedDevices() async throws -> [ManagedDeviceSummary]
    /// Whether another page exists.
    func hasMore() async throws -> Bool
    /// Full teardown, called on sign-out and account switch (§7): on the iPhone after
    /// `LiveSession.end()`, on the Mac by `MenuBarDeviceList.endSession()`. Releasing the
    /// provider is not the teardown.
    func reset() async
    /// Devices the source finds for what was typed, for while the list is still loading
    /// and the devices loaded match nothing. Best effort: nothing on failure.
    func lookup(_ query: String) async -> [ManagedDeviceSummary]
}

extension DeviceInventoryProviding {
    public func lookup(_ query: String) async -> [ManagedDeviceSummary] { [] }
    /// A source with no count of its own loads each first page as it is asked.
    public func countFirstPage() -> Int { 0 }
    @discardableResult
    public func loadFirstPage(counted: Int) async throws -> DevicePage { try await loadFirstPage() }
}

extension DeviceInventoryService: DeviceInventoryProviding {}
