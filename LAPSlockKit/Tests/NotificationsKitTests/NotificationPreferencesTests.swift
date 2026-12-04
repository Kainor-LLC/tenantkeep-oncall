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

    // MARK: - the incident severity choice (V2.1-PLAN.md, item 16)

    func test_theIncidentSeverityDefaultsToHighOnlyAndRoundTrips() throws {
        XCTAssertEqual(TenantAlertPreferences(tenantId: "t1", label: "a").incidentSeverity, .highOnly)
        let tenant = TenantAlertPreferences(tenantId: "t1", label: "a", enabled: true, kinds: [.securityIncident],
                                            incidentSeverity: .highAndMedium)
        let prefs = NotificationPreferences(tenants: [tenant])
        let read = try JSONDecoder().decode(NotificationPreferences.self, from: JSONEncoder().encode(prefs))
        XCTAssertEqual(read, prefs)
        XCTAssertEqual(read.tenant("t1")?.incidentSeverity, .highAndMedium)
    }

    /// An item saved before the choice existed reads as high only, with everything else kept.
    func test_preferencesSavedBeforeTheChoiceReadAsHighOnly() throws {
        let old = #"{"tenants":[{"tenantId":"t1","label":"Contoso","enabled":true,"kinds":["securityIncident"],"breakGlassUPNs":[],"paused":false,"breakGlassClearPending":false}]}"#
        let tenant = try XCTUnwrap(JSONDecoder().decode(NotificationPreferences.self, from: Data(old.utf8)).tenant("t1"))
        XCTAssertEqual(tenant.incidentSeverity, .highOnly)
        XCTAssertEqual(tenant.kinds, [.securityIncident])
        XCTAssertTrue(tenant.enabled)
    }

    /// A value this build does not know reads as high only rather than losing the item.
    func test_anUnknownChoiceReadsAsHighOnly() throws {
        let later = #"{"tenants":[{"tenantId":"t1","label":"Contoso","enabled":true,"kinds":["securityIncident"],"breakGlassUPNs":["bg@contoso.com"],"paused":false,"incidentSeverity":"everything"}]}"#
        let tenant = try XCTUnwrap(JSONDecoder().decode(NotificationPreferences.self, from: Data(later.utf8)).tenant("t1"))
        XCTAssertEqual(tenant.incidentSeverity, .highOnly)
        XCTAssertEqual(tenant.breakGlassUPNs, ["bg@contoso.com"])
    }

    func test_whichSeveritiesEachChoiceIncludes() {
        XCTAssertTrue(IncidentSeverityChoice.highOnly.includes(severity: "high"))
        XCTAssertFalse(IncidentSeverityChoice.highOnly.includes(severity: "medium"))
        XCTAssertTrue(IncidentSeverityChoice.highAndMedium.includes(severity: "high"))
        XCTAssertTrue(IncidentSeverityChoice.highAndMedium.includes(severity: "Medium"))
        for choice in IncidentSeverityChoice.allCases {
            for other in ["low", "informational", "unknown", "unknownFutureValue", ""] {
                XCTAssertFalse(choice.includes(severity: other), "\(choice) \(other)")
            }
        }
    }

    func test_theChoiceAndTheIncidentWords() {
        XCTAssertEqual(IncidentSeverityChoice.highOnly.label, "High only")
        XCTAssertEqual(IncidentSeverityChoice.highAndMedium.label, "High and medium")
        let kind = AlertKind.securityIncident
        XCTAssertEqual(kind.title(incidents: .highOnly), "High-severity security incidents")
        XCTAssertEqual(kind.detail(incidents: .highOnly), "An open high-severity incident appears.")
        XCTAssertEqual(kind.title(incidents: .highAndMedium), "High and medium-severity security incidents")
        XCTAssertEqual(kind.detail(incidents: .highAndMedium), "An open incident of high or medium severity appears.")
        for other in AlertKind.allCases where other != .securityIncident {
            XCTAssertEqual(other.title(incidents: .highAndMedium), other.title)
            XCTAssertEqual(other.detail(incidents: .highAndMedium), other.detail)
            XCTAssertEqual(other.singular(incidents: .highAndMedium), other.singular)
            XCTAssertEqual(other.plural(incidents: .highAndMedium), other.plural)
        }
        for choice in IncidentSeverityChoice.allCases {
            for text in [kind.title(incidents: choice), kind.detail(incidents: choice), choice.label] {
                XCTAssertFalse(text.contains("\u{2014}"), text)
            }
        }
    }

    /// The notification follows the choice: at high and medium it does not call every
    /// incident high-severity.
    func test_theNotificationFollowsTheChoice() {
        let high = AlertCopy.alert(tenantId: "t1", label: "Contoso", kind: .securityIncident, count: 2)
        XCTAssertEqual(high.title, "High-severity security incidents")
        XCTAssertEqual(high.body, "Contoso: 2 new high-severity incidents")
        let both = AlertCopy.alert(tenantId: "t1", label: "Contoso", kind: .securityIncident, count: 1, incidents: .highAndMedium)
        XCTAssertEqual(both.title, "High and medium-severity security incidents")
        XCTAssertEqual(both.body, "Contoso: 1 new high or medium-severity incident")

        let planned = AlertPlanner().plan(tenantId: "t1", label: "Contoso",
                                          observations: [AlertObservation(kind: .securityIncident, keys: ["a", "b"])],
                                          incidents: .highAndMedium, lastSeen: { _ in [] })
        XCTAssertEqual(planned.alerts.map(\.body), ["Contoso: 2 new high or medium-severity incidents"])
    }
}
