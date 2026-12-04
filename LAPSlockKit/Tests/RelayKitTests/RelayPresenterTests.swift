import XCTest
@testable import RelayKit

/// What the notification extension writes on an opened alert (V2.1-ITEM11-PLAN.md, loop 2).
/// The extension hands its `UNMutableNotificationContent` to `RelayPresenter.present`; here a
/// plain object stands in for it, starting as the relay's placeholder would.
final class RelayPresenterTests: XCTestCase {

    private final class Content: RelayNotificationContent {
        var title = "TenantKeep"
        var subtitle = "placeholder subtitle"
        var body = "New alert"
        var threadIdentifier = "placeholder"
        var userInfo: [AnyHashable: Any] = ["e": ["enc": "x", "ct": "y"]]
        var silenced = false
        var passive = false
        func silence() { silenced = true }
        func makePassive() { passive = true }
    }

    private let tenant = "c0ffee00-1111-2222-3333-444455556666"
    private let raised = 1_800_000_000

    private func alert(kind: String = "conditionalAccessChange", link: String? = "tenantkeep://ca/1") -> RelayAlert {
        RelayAlert(v: 1, id: "11111111-2222-3333-4444-555555555555", at: raised, tenant: tenant, kind: kind,
                   title: "Policy changed", body: "Block legacy auth was edited by someone", link: link)
    }

    /// Late enough that a shown alert carries the lateness subtitle.
    private var late: Date { Date(timeIntervalSince1970: TimeInterval(raised + 3600)) }

    func testAKindNotQuietedShowsAsBefore() {
        let content = Content()
        let display = RelayPresenter.present(alert(), on: content, detail: .full,
                                             quiet: [tenant: ["securityIncident"]], now: late)
        XCTAssertEqual(display, .show)
        XCTAssertEqual(content.title, "Policy changed")
        XCTAssertEqual(content.body, "Block legacy auth was edited by someone")
        XCTAssertTrue(content.subtitle.hasPrefix("Raised "), content.subtitle)
        XCTAssertEqual(content.threadIdentifier, "relay-" + tenant)
        XCTAssertEqual(content.userInfo["tenantId"] as? String, tenant)
        XCTAssertEqual(content.userInfo["relayKind"] as? String, "conditionalAccessChange")
        XCTAssertEqual(content.userInfo["link"] as? String, "tenantkeep://ca/1")
        XCTAssertNil(content.userInfo["e"])
        XCTAssertFalse(content.silenced, "a shown alert keeps the sound it came with")
        XCTAssertFalse(content.passive, "and its interruption level")
    }

    func testAShownAlertFollowsTheIntunePolicy() {
        let withheld = Content()
        RelayPresenter.present(alert(), on: withheld, detail: .withoutDetails, quiet: nil, now: late)
        XCTAssertEqual(withheld.title, NotificationDetail.withheldTitle)
        XCTAssertEqual(withheld.body, NotificationDetail.withheldBody)
        XCTAssertEqual(withheld.subtitle, "placeholder subtitle", "no lateness without full detail, as before")

        let none = Content()
        RelayPresenter.present(alert(), on: none, detail: .none, quiet: nil, now: late)
        XCTAssertEqual(none.title, NotificationDetail.withheldTitle)
        XCTAssertEqual(none.body, NotificationDetail.withheldBody)
    }

    /// The quiet choice is made before anything from the alert is written: no words, no
    /// lateness, no link, no organization, and the placeholder's subtitle is cleared too.
    func testAQuietedKindCarriesOnlyTheStub() {
        let content = Content()
        let display = RelayPresenter.present(alert(), on: content, detail: .full,
                                             quiet: [tenant: ["conditionalAccessChange"]], now: late)
        XCTAssertEqual(display, .quiet)
        XCTAssertEqual(content.title, RelayStub.quiet.title)
        XCTAssertEqual(content.body, RelayStub.quiet.body)
        XCTAssertEqual(content.subtitle, "")
        XCTAssertEqual(content.threadIdentifier, "relay-muted")
        XCTAssertTrue(content.userInfo.isEmpty)
        XCTAssertTrue(content.silenced, "no sound")
        XCTAssertTrue(content.passive, "passive")
        for text in [content.title, content.subtitle, content.body, content.threadIdentifier] {
            XCTAssertFalse(text.contains("Policy"), text)
            XCTAssertFalse(text.contains(tenant), text)
            XCTAssertFalse(text.contains("Raised"), text)
        }
    }

    func testTheQuietListIsPerOrganizationAndAnUnknownKindShows() {
        let other = Content()
        XCTAssertEqual(RelayPresenter.present(alert(), on: other, detail: .full,
                                              quiet: ["c0ffee00-9999-2222-3333-444455556666": ["conditionalAccessChange"]]), .show)
        XCTAssertEqual(other.title, "Policy changed")

        let unknown = Content()
        XCTAssertEqual(RelayPresenter.present(alert(kind: "somethingNew"), on: unknown, detail: .full,
                                              quiet: [tenant: ["somethingNew"]]), .show, "an unknown kind always shows")
    }

    /// Only once Apple grants filtering: this build never passes true.
    func testDropOnlyWithFilteringAndThenNothingIsLeft() {
        XCTAssertFalse(RelayDisplay.filteringEntitled)
        let content = Content()
        let display = RelayPresenter.present(alert(), on: content, detail: .full,
                                             quiet: [tenant: ["conditionalAccessChange"]], canFilter: true, now: late)
        XCTAssertEqual(display, .drop)
        XCTAssertEqual(content.title, "")
        XCTAssertEqual(content.subtitle, "")
        XCTAssertEqual(content.body, "")
        XCTAssertTrue(content.userInfo.isEmpty)
    }
}
