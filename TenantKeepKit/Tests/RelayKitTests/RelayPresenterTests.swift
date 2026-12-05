import XCTest
import CryptoKit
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

    private func alert(kind: String = "conditionalAccessChange", link: String? = "tenantkeep://ca/1",
                       severity: RelayIncidentSeverity? = nil) -> RelayAlert {
        RelayAlert(v: 1, id: "11111111-2222-3333-4444-555555555555", at: raised, tenant: tenant, kind: kind,
                   title: "Policy changed", body: "Block legacy auth was edited by someone", link: link, severity: severity)
    }

    /// Late enough that a shown alert carries the lateness subtitle.
    private var late: Date { Date(timeIntervalSince1970: TimeInterval(raised + 3600)) }

    func testAKindNotQuietedShowsAsBefore() {
        let content = Content()
        let display = RelayPresenter.present(alert(), on: content, detail: .full,
                                             quiet: [tenant: ["securityIncident"]], incidentFloor: nil, now: late)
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
        RelayPresenter.present(alert(), on: withheld, detail: .withoutDetails, quiet: nil, incidentFloor: nil, now: late)
        XCTAssertEqual(withheld.title, NotificationDetail.withheldTitle)
        XCTAssertEqual(withheld.body, NotificationDetail.withheldBody)
        XCTAssertEqual(withheld.subtitle, "placeholder subtitle", "no lateness without full detail, as before")

        let none = Content()
        RelayPresenter.present(alert(), on: none, detail: .none, quiet: nil, incidentFloor: nil, now: late)
        XCTAssertEqual(none.title, NotificationDetail.withheldTitle)
        XCTAssertEqual(none.body, NotificationDetail.withheldBody)
    }

    /// The quiet choice is made before anything from the alert is written: no words, no
    /// lateness, no link, no organization, and the placeholder's subtitle is cleared too.
    func testAQuietedKindCarriesOnlyTheStub() {
        let content = Content()
        let display = RelayPresenter.present(alert(), on: content, detail: .full,
                                             quiet: [tenant: ["conditionalAccessChange"]], incidentFloor: nil, now: late)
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
                                              quiet: ["c0ffee00-9999-2222-3333-444455556666": ["conditionalAccessChange"]], incidentFloor: nil), .show)
        XCTAssertEqual(other.title, "Policy changed")

        let unknown = Content()
        XCTAssertEqual(RelayPresenter.present(alert(kind: "somethingNew"), on: unknown, detail: .full,
                                              quiet: [tenant: ["somethingNew"]], incidentFloor: nil), .show, "an unknown kind always shows")
    }

    /// A security incident below the organization's floor carries only its own stub; one at
    /// the floor, or with no severity, shows (V2.1-PLAN.md, item 16).
    func testAnIncidentBelowTheFloorCarriesOnlyItsStub() {
        let floor: [String: RelayIncidentSeverity] = [tenant: .high]
        let medium = Content()
        let display = RelayPresenter.present(alert(kind: "securityIncident", severity: .medium), on: medium, detail: .full,
                                             quiet: nil, incidentFloor: floor, now: late)
        XCTAssertEqual(display, .quiet)
        XCTAssertEqual(medium.title, RelayStub.belowSeverity.title)
        XCTAssertEqual(medium.body, RelayStub.belowSeverity.body)
        XCTAssertEqual(medium.subtitle, "")
        XCTAssertEqual(medium.threadIdentifier, "relay-muted")
        XCTAssertTrue(medium.userInfo.isEmpty)
        XCTAssertTrue(medium.silenced)
        XCTAssertTrue(medium.passive)

        let high = Content()
        XCTAssertEqual(RelayPresenter.present(alert(kind: "securityIncident", severity: .high), on: high, detail: .full,
                                              quiet: nil, incidentFloor: floor, now: late), .show)
        XCTAssertEqual(high.title, "Policy changed")

        let unread = Content()
        XCTAssertEqual(RelayPresenter.present(alert(kind: "securityIncident"), on: unread, detail: .full,
                                              quiet: nil, incidentFloor: floor, now: late), .show, "no severity shows")

        let kindOff = Content()
        XCTAssertEqual(RelayPresenter.present(alert(kind: "securityIncident", severity: .medium), on: kindOff, detail: .full,
                                              quiet: [tenant: ["securityIncident"]], incidentFloor: floor, now: late), .quiet)
        XCTAssertEqual(kindOff.body, RelayStub.quiet.body, "a kind turned off says so")
    }

    /// Only once Apple grants filtering: this build never passes true.
    func testDropOnlyWithFilteringAndThenNothingIsLeft() {
        XCTAssertFalse(RelayDisplay.filteringEntitled)
        let content = Content()
        let display = RelayPresenter.present(alert(), on: content, detail: .full,
                                             quiet: [tenant: ["conditionalAccessChange"]], incidentFloor: nil, canFilter: true, now: late)
        XCTAssertEqual(display, .drop)
        XCTAssertEqual(content.title, "")
        XCTAssertEqual(content.subtitle, "")
        XCTAssertEqual(content.body, "")
        XCTAssertTrue(content.userInfo.isEmpty)
    }

    /// The pin of an organization removed from the phone is kept, and that is why it is: an
    /// alert from it still opens with its pin and is quieted with the stub, with none of its
    /// words, no sound and passive. Without the pin the same alert cannot be opened, and the
    /// extension would show its "could not be verified" notice with the alert's sound, which
    /// says more and is not true.
    func testAnAlertFromARemovedOrganizationOpensWithItsPinAndIsQuieted() throws {
        let store = MemoryRelayStateStore()
        let phone = RelayPhone(store: store)
        try phone.turnOn(environment: "sandbox")
        try phone.setDeviceToken(Data((0..<32).map { UInt8($0) }), environment: "sandbox")
        let sender = P256.KeyAgreement.PrivateKey()
        try phone.pin(SenderPin(tenant: tenant, senderKey: sender.publicKey.x963Representation))
        try phone.setQuietKinds(QuietKinds.forRemovedOrganization, for: tenant)
        let code = try phone.pairingCode()
        let sent = RelayAlert(v: 1, id: UUID().uuidString, at: Int(Date().timeIntervalSince1970), tenant: tenant,
                              kind: "breakGlassSignIn", title: "Fabrikam: break-glass sign-in", body: "bg-admin signed in",
                              link: "tenantkeep://people")
        let env = try RelayTestSender.seal(sent, to: Base64URL.decode(code.publicKey)!, deviceToken: code.deviceToken, sender: sender)

        let opened = try phone.open(enc: env.enc, ct: env.ct)
        let content = Content()
        let display = RelayPresenter.present(opened, on: content, detail: .full, quiet: phone.quietKinds(),
                                             incidentFloor: phone.incidentFloors())
        XCTAssertEqual(display, .quiet)
        XCTAssertEqual(content.title, RelayStub.quiet.title)
        XCTAssertEqual(content.body, RelayStub.quiet.body)
        XCTAssertTrue(content.userInfo.isEmpty)
        XCTAssertTrue(content.silenced)
        XCTAssertTrue(content.passive)

        var unpinned = try XCTUnwrap(store.load())
        unpinned.pins = [:]
        let withoutPin = RelayPhone(store: MemoryRelayStateStore(unpinned))
        XCTAssertThrowsError(try withoutPin.open(enc: env.enc, ct: env.ct), "without its pin the alert cannot be opened")
    }
}
