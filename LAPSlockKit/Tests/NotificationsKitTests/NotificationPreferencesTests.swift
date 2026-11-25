import XCTest
@testable import NotificationsKit

final class NotificationPreferencesTests: XCTestCase {

    func test_activeKindsNeedTheTenantOnUnpausedAndBreakGlassNeedsAccounts() {
        var prefs = TenantAlertPreferences(tenantId: "T1", label: "contoso.com", enabled: true, kinds: [.securityIncident, .breakGlassSignIn, .serviceIncident])
        XCTAssertEqual(prefs.tenantId, "t1")
        XCTAssertEqual(prefs.activeKinds, [.serviceIncident, .securityIncident], "no accounts, no break-glass check")
        prefs.breakGlassUPNs = ["bg@contoso.com"]
        XCTAssertEqual(prefs.activeKinds, [.serviceIncident, .breakGlassSignIn, .securityIncident])
        prefs.paused = true
        XCTAssertEqual(prefs.activeKinds, [])
        prefs.paused = false
        prefs.enabled = false
        XCTAssertEqual(prefs.activeKinds, [])
    }

    func test_upnCleaning() {
        let cleaned = TenantAlertPreferences.cleanUPNs([" BG1@Contoso.com ", "bg1@contoso.com", "not-an-address", "@contoso.com", "a@b", "x'y@contoso.com", "bg2@contoso.onmicrosoft.com"])
        XCTAssertEqual(cleaned, ["bg1@contoso.com", "bg2@contoso.onmicrosoft.com"])
    }

    func test_upsertAndQueries() {
        var all = NotificationPreferences()
        XCTAssertFalse(all.anythingToCheck)
        all.upsert(TenantAlertPreferences(tenantId: "t1", label: "a", enabled: true, kinds: [.serviceIncident]))
        all.upsert(TenantAlertPreferences(tenantId: "t2", label: "b", enabled: true, kinds: [.serviceIncident], paused: true))
        XCTAssertTrue(all.anythingToCheck)
        XCTAssertEqual(all.paused.map(\.tenantId), ["t2"])
        all.upsert(TenantAlertPreferences(tenantId: "T1", label: "renamed", enabled: false))
        XCTAssertEqual(all.tenants.count, 2)
        XCTAssertEqual(all.tenant("t1")?.label, "renamed")
        XCTAssertFalse(all.tenant("t1")!.enabled)
    }

    func test_preferencesRoundTripThroughJSON() throws {
        let prefs = NotificationPreferences(tenants: [TenantAlertPreferences(tenantId: "t1", label: "a", enabled: true, kinds: [.breakGlassSignIn], breakGlassUPNs: ["bg@a.com"])])
        let data = try JSONEncoder().encode(prefs)
        XCTAssertEqual(try JSONDecoder().decode(NotificationPreferences.self, from: data), prefs)
    }

    func test_inMemoryStore() throws {
        let store = InMemoryNotificationPreferencesStore()
        XCTAssertTrue(try store.load().tenants.isEmpty)
        try store.save(NotificationPreferences(tenants: [TenantAlertPreferences(tenantId: "t", label: "l")]))
        XCTAssertEqual(try store.load().tenants.count, 1)
        try store.clear()
        XCTAssertTrue(try store.load().tenants.isEmpty)
    }

    /// The organization's accounts from Intune join the person's, in its own tenant only.
    func test_theOrganizationsBreakGlassAccountsAreWatchedInItsOwnTenantOnly() {
        let own = ["a@contoso.com"]
        let managed = ["bg1@contoso.com", "A@contoso.com"]
        XCTAssertEqual(TenantAlertPreferences.watchedUPNs(own: own, managed: managed, managedTenant: "t-home", tenantId: "T-HOME"),
                       ["a@contoso.com", "bg1@contoso.com"])
        XCTAssertEqual(TenantAlertPreferences.watchedUPNs(own: own, managed: managed, managedTenant: "t-home", tenantId: "t-customer"), own,
                       "a customer's tenant is not the organization's own")
        XCTAssertEqual(TenantAlertPreferences.watchedUPNs(own: own, managed: [], managedTenant: "t-home", tenantId: "t-home"), own)
        XCTAssertEqual(TenantAlertPreferences.watchedUPNs(own: [], managed: managed, managedTenant: nil, tenantId: "t-home"), [],
                       "no tenant to apply them to")
    }

    // MARK: - clearing the organization's list (V2.1-PLAN.md, item 6)

    /// The accounts when there are any; an empty list only once a clear was confirmed;
    /// otherwise no list, which the alert service takes as "keep what you have".
    func test_anEmptyListIsSentOnlyWhenAClearWasConfirmed() {
        XCTAssertEqual(TenantAlertPreferences.breakGlassToSend(watched: ["bg@contoso.com"], clearPending: false), ["bg@contoso.com"])
        XCTAssertEqual(TenantAlertPreferences.breakGlassToSend(watched: ["bg@contoso.com"], clearPending: true), ["bg@contoso.com"],
                       "accounts added since the clear are sent, and replace the list")
        XCTAssertEqual(TenantAlertPreferences.breakGlassToSend(watched: [], clearPending: true), [])
        XCTAssertNil(TenantAlertPreferences.breakGlassToSend(watched: [], clearPending: false),
                     "a list never filled, or a clear already sent, sends nothing and clears nothing")
    }

    /// The clear waits across launches: it is in the Keychain item, which is this JSON.
    func test_aPendingClearIsKeptWithThePreferences() throws {
        var tenant = TenantAlertPreferences(tenantId: "t1", label: "a", enabled: true, kinds: [.breakGlassSignIn])
        tenant.breakGlassClearPending = true
        let prefs = NotificationPreferences(tenants: [tenant])
        let read = try JSONDecoder().decode(NotificationPreferences.self, from: JSONEncoder().encode(prefs))
        XCTAssertEqual(read, prefs)
        XCTAssertTrue(read.tenant("t1")!.breakGlassClearPending)
    }

    /// An item saved before the flag existed still reads, with nothing pending. Otherwise
    /// `load()` would return empty preferences and every choice and account would be lost.
    func test_preferencesSavedBeforeTheFlagStillRead() throws {
        let old = #"{"tenants":[{"tenantId":"t1","label":"Contoso","enabled":true,"kinds":["breakGlassSignIn"],"breakGlassUPNs":["bg@contoso.com"],"paused":false}]}"#
        let read = try JSONDecoder().decode(NotificationPreferences.self, from: Data(old.utf8))
        let tenant = try XCTUnwrap(read.tenant("t1"))
        XCTAssertEqual(tenant.breakGlassUPNs, ["bg@contoso.com"])
        XCTAssertEqual(tenant.kinds, [.breakGlassSignIn])
        XCTAssertTrue(tenant.enabled)
        XCTAssertFalse(tenant.breakGlassClearPending)
    }

    /// Once the service has taken the empty list, that organization's clear is done, and
    /// another organization's is left as it was.
    func test_aSentClearEndsForItsOrganizationOnly() {
        var prefs = NotificationPreferences(tenants: [
            TenantAlertPreferences(tenantId: "t1", label: "a", breakGlassClearPending: true),
            TenantAlertPreferences(tenantId: "t2", label: "b", breakGlassClearPending: true),
        ])
        prefs.breakGlassClearSent(tenantId: "T1")
        XCTAssertFalse(prefs.tenant("t1")!.breakGlassClearPending)
        XCTAssertTrue(prefs.tenant("t2")!.breakGlassClearPending)
        XCTAssertNil(TenantAlertPreferences.breakGlassToSend(watched: [], clearPending: prefs.tenant("t1")!.breakGlassClearPending),
                     "after that, a check-in sends no list")
        prefs.breakGlassClearSent(tenantId: "t-none")
        XCTAssertEqual(prefs.tenants.count, 2, "an organization with no preferences is not added")
    }
}
