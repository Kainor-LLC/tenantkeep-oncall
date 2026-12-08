import XCTest
import AuthKit
import CredentialKit
import InventoryKit
@testable import TenantKeepOnCall

// The BitLocker list in an organization that has not granted BitLockerKey.ReadBasic.All.
// The sign-in never asks for it (SignInScopes in AuthKit), so until 2.1 the list failed
// there with a generic line and nothing ever asked. These run the device screen's model.

/// Sign-in for an organization that has not granted the BitLocker list permission: a silent
/// request for it needs Microsoft to ask, until it has been asked for with a prompt, unless
/// `askAnswer` says how that prompt ends instead. Keeps every request.
private actor UngrantedAuth: AuthManaging {
    struct Ask: Equatable {
        let scopes: [String]
        let interactive: Bool
    }
    private(set) var asks: [Ask] = []
    private var granted = false
    private let askAnswer: AuthError?
    private let refusal: AuthError

    init(askAnswer: AuthError? = nil, refusal: AuthError = .interactionRequired) {
        self.askAnswer = askAnswer
        self.refusal = refusal
    }

    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com") }
    }

    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        asks.append(Ask(scopes: scopes, interactive: allowInteractive))
        if allowInteractive {
            if let askAnswer { throw askAnswer }
            granted = true
            return "token"
        }
        guard granted else { throw refusal }
        return "token"
    }

    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

/// The live BitLocker service for the ask, so the button runs CredentialKit's own request,
/// over the stand-in sign-in above. The list asks that sign-in silently, as the live list
/// does, and answers with one key instead of calling Graph.
private struct StandInBitLocker: BitLockerKeyProviding {
    let auth: UngrantedAuth
    private let live: BitLockerService

    init(auth: UngrantedAuth) {
        self.auth = auth
        self.live = BitLockerService(auth: auth)
    }

    var listScopes: [String] { live.listScopes }
    var revealScopes: [String] { live.revealScopes }

    func keys(forEntraDeviceId entraDeviceId: String) async throws -> [BitLockerKeyInfo] {
        _ = try await auth.token(scopes: live.listScopes, allowInteractive: false)
        return [BitLockerKeyInfo(id: "key-1", volumeType: .operatingSystemVolume, createdDateTime: nil, deviceId: entraDeviceId)]
    }

    func requestListPermission() async throws {
        try await live.requestListPermission()
    }

    func reveal(keyId: String, info: BitLockerKeyInfo) async throws -> RevealedRecoveryKey {
        throw CredentialError.notAuthorized
    }
}

@MainActor
private final class Count {
    var value = 0
}

@MainActor
final class BitLockerListPermissionTests: XCTestCase {
    private let windows = DemoInventoryProvider.fleet[0]
    private let listOnly = UngrantedAuth.Ask(scopes: ["BitLockerKey.ReadBasic.All"], interactive: false)
    private let askedWithAPrompt = UngrantedAuth.Ask(scopes: ["BitLockerKey.ReadBasic.All"], interactive: true)

    private func model(_ bitLocker: any BitLockerKeyProviding, link: (@MainActor () async -> URL?)? = nil) -> DeviceDetailModel {
        DeviceDetailModel(device: windows,
                          provider: DemoLapsProvider(platform: .windows, latency: .milliseconds(1)),
                          bitLocker: bitLocker,
                          isDemo: false,
                          bitLockerApprovalLink: link)
    }

    private func query(_ url: URL?) -> [String: String] {
        let items = url.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false)?.queryItems } ?? []
        return Dictionary(uniqueKeysWithValues: items.map { ($0.name, $0.value ?? "") })
    }

    /// The silent token needing consent is not a failure to load: the section says
    /// TenantKeep has not been allowed, and offers to ask. Consent arrives as interaction
    /// required through the session's sign-in, and as consent required from the manager.
    func testWhenTheListsSilentTokenNeedsConsentTheSectionSaysTenantKeepHasNotBeenAllowed() async {
        for refusal in [AuthError.interactionRequired, .consentRequired] {
            let screen = model(StandInBitLocker(auth: UngrantedAuth(refusal: refusal)))
            await screen.loadBitLockerKeys()
            XCTAssertTrue(screen.bitLockerListNeedsPermission, "\(refusal)")
            XCTAssertEqual(screen.bitLockerListError,
                           "TenantKeep has not been allowed to read BitLocker recovery key details in this organization.")
            XCTAssertTrue(screen.bitLockerKeys.isEmpty)
            XCTAssertTrue(screen.keysRead)
        }
    }

    /// Opening a device's screen loads its keys, and that never shows a Microsoft prompt,
    /// even where the permission is missing: one silent request, then the offer to ask.
    func testOpeningTheScreenNeverAsksWithAPrompt() async {
        let auth = UngrantedAuth()
        let screen = model(StandInBitLocker(auth: auth))
        await screen.loadBitLockerKeys()
        let asks = await auth.asks
        XCTAssertEqual(asks, [listOnly])
        XCTAssertFalse(asks.contains { $0.interactive })
        XCTAssertTrue(screen.bitLockerListNeedsPermission, "the section offers to ask instead")
        XCTAssertFalse(screen.isAskingForBitLockerPermission)
    }

    /// The button: one request for the list permission alone, with Microsoft's prompt, then
    /// the list, silently, which now loads.
    func testTheButtonAsksForTheListPermissionAloneWithAPromptThenLoadsTheList() async {
        let auth = UngrantedAuth()
        let screen = model(StandInBitLocker(auth: auth))
        await screen.loadBitLockerKeys()
        await screen.askForBitLockerListPermission()
        let asks = await auth.asks
        XCTAssertEqual(asks, [listOnly, askedWithAPrompt, listOnly])
        XCTAssertFalse(screen.bitLockerListNeedsPermission)
        XCTAssertNil(screen.bitLockerListError)
        XCTAssertEqual(screen.bitLockerKeys.map(\.id), ["key-1"])
        XCTAssertNil(screen.bitLockerPermissionNote)
        XCTAssertNil(screen.bitLockerApprovalURL)
        XCTAssertFalse(screen.isAskingForBitLockerPermission)
    }

    /// Where an administrator must approve, the section says so and offers the approval
    /// link for the two BitLocker permissions, and the list is not asked for again.
    func testWhenAnAdministratorMustApproveTheSectionOffersTheApprovalLink() async throws {
        let link = DeviceDetailModel.bitLockerApprovalLink(route: RegistrationRoute(), tenant: "tenant-1", source: .kainor)
        let built = Count()
        let auth = UngrantedAuth(askAnswer: .consentRequired)
        let screen = model(StandInBitLocker(auth: auth), link: { built.value += 1; return link })
        await screen.loadBitLockerKeys()
        await screen.askForBitLockerListPermission()
        XCTAssertEqual(screen.bitLockerPermissionNote, "An administrator needs to approve this permission for your organization.")
        XCTAssertEqual(screen.bitLockerApprovalURL, link)
        XCTAssertNotNil(link)
        XCTAssertEqual(built.value, 1)
        XCTAssertTrue(screen.bitLockerListNeedsPermission, "still offers to ask")
        XCTAssertFalse(screen.isAskingForBitLockerPermission)
        let asks = await auth.asks
        XCTAssertEqual(asks, [listOnly, askedWithAPrompt])
    }

    /// Microsoft's approval page can end as a closed prompt, so that is offered the link
    /// too. Signed out, there is nothing for an administrator to approve yet.
    func testAClosedPromptIsOfferedTheLinkAndASignOutIsNot() async {
        let link = URL(string: "https://login.microsoftonline.com/tenant-1/v2.0/adminconsent")
        let closed = model(StandInBitLocker(auth: UngrantedAuth(askAnswer: .userCancelled)), link: { link })
        await closed.loadBitLockerKeys()
        await closed.askForBitLockerListPermission()
        XCTAssertEqual(closed.bitLockerPermissionNote, "Permission wasn't granted.")
        XCTAssertEqual(closed.bitLockerApprovalURL, link)

        let signedOut = model(StandInBitLocker(auth: UngrantedAuth(askAnswer: .noAccount)), link: { link })
        await signedOut.loadBitLockerKeys()
        await signedOut.askForBitLockerListPermission()
        XCTAssertEqual(signedOut.bitLockerPermissionNote, "You're signed out. Sign in again, then ask for permission.")
        XCTAssertNil(signedOut.bitLockerApprovalURL)
    }

    /// The link names the two BitLocker permissions and nothing else, for the organization,
    /// through the registration its reads go through: the read-only one, or the original
    /// one while the organization has not moved.
    func testTheApprovalLinkIsForTheTwoBitLockerPermissionsThroughTheReadsRegistration() throws {
        let both = "https://graph.microsoft.com/BitLockerKey.ReadBasic.All https://graph.microsoft.com/BitLockerKey.Read.All"
        let read = try XCTUnwrap(DeviceDetailModel.bitLockerApprovalLink(route: RegistrationRoute(), tenant: "contoso.com", source: .kainor))
        XCTAssertEqual(query(read)["scope"], both)
        XCTAssertEqual(query(read)["client_id"], AppRegistration.read.clientId)
        XCTAssertTrue(read.absoluteString.contains("login.microsoftonline.com/contoso.com/v2.0/adminconsent"))

        let original = try XCTUnwrap(DeviceDetailModel.bitLockerApprovalLink(route: RegistrationRoute(readsThroughOriginal: true), tenant: "contoso.com", source: .kainor))
        XCTAssertEqual(query(original)["scope"], both)
        XCTAssertEqual(query(original)["client_id"], AppRegistration.actions.clientId)
    }

    /// A2: under the organization's own app registrations the link names its read app, in
    /// its own tenant, and never its write app, even on a route that says reads go through
    /// the original registration.
    func testUnderTheOrganizationsOwnAppsTheLinkIsForItsReadApp() throws {
        let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
        let readApp = "11111111-2222-4333-8444-555555555555"
        let writeApp = "66666666-7777-4888-9999-aaaaaaaaaaaa"
        let source = RegistrationSource(organization: try OrganizationRegistration(
            tenant: tenant, readClientId: readApp, writeClientId: writeApp, origin: .enteredInApp))
        let both = "https://graph.microsoft.com/BitLockerKey.ReadBasic.All https://graph.microsoft.com/BitLockerKey.Read.All"
        for route in [RegistrationRoute(organizationApps: true),
                      RegistrationRoute(readsThroughOriginal: true, organizationApps: true)] {
            let link = try XCTUnwrap(DeviceDetailModel.bitLockerApprovalLink(route: route, tenant: "contoso.com", source: source))
            XCTAssertEqual(query(link)["client_id"], readApp)
            XCTAssertEqual(query(link)["scope"], both)
            XCTAssertTrue(link.absoluteString.hasPrefix("https://login.microsoftonline.com/" + tenant + "/v2.0/adminconsent"))
        }
    }

    /// Each sign-in failure gets a line that says what happened. None says the session
    /// expired: a Graph 401 used to, and a missing permission got the generic line.
    func testEveryBitLockerLineSaysWhatHappenedAndNoneSaysTheSessionExpired() {
        let notAllowed = "TenantKeep has not been allowed to read BitLocker recovery key details in this organization."
        XCTAssertEqual(DeviceDetailModel.describeBitLockerList(AuthError.interactionRequired), notAllowed)
        XCTAssertEqual(DeviceDetailModel.describeBitLockerList(AuthError.consentRequired), notAllowed)
        XCTAssertEqual(DeviceDetailModel.describeBitLockerList(AuthError.userCancelled),
                       "The Microsoft prompt was closed, so the recovery keys weren't loaded.")
        XCTAssertEqual(DeviceDetailModel.describeBitLockerList(AuthError.noAccount),
                       "You're signed out, so the recovery keys can't load. Sign in again to see them.")
        XCTAssertEqual(DeviceDetailModel.describeBitLockerList(CredentialError.consentRequired),
                       "Microsoft didn't accept the sign-in sent with this request. Try again.")
        XCTAssertEqual(DeviceDetailModel.describeBitLockerReveal(CredentialError.consentRequired),
                       "Microsoft didn't accept the sign-in sent with this request. Try again.")

        let errors: [Error] = [AuthError.noAccount, AuthError.interactionRequired, AuthError.consentRequired,
                               AuthError.userCancelled, AuthError.tenantMismatch, AuthError.differentAccount,
                               AuthError.underlying("MSAL error -50000"), CredentialError.consentRequired]
        for error in errors {
            for line in [DeviceDetailModel.describeBitLockerList(error) ?? "", DeviceDetailModel.describeBitLockerPermission(error),
                         DeviceDetailModel.describeBitLockerReveal(error)] {
                XCTAssertFalse(line.isEmpty, "\(error)")
                XCTAssertFalse(line.lowercased().contains("expired"), "\(error): " + line)
                XCTAssertFalse(line.contains("\u{2014}"), "no em dashes: " + line)
            }
        }
    }

    /// Fix 3's last review: on a refused refresh the list showed the ended sentence with no
    /// control, where it used to show the permission button. Now it gives what the session
    /// check gives: the window's sign-in, which says why on the sign-in screen and then signs
    /// in with credentials (fix 5b). Not the permission request, which a refused refresh
    /// cannot answer. The demo has none to give.
    func testARefusedRefreshOffersTheSignInAsTheSessionCheckGivesIt() async {
        let signIns = Count()
        let screen = DeviceDetailModel(device: windows,
                                       provider: DemoLapsProvider(platform: .windows, latency: .milliseconds(1)),
                                       bitLocker: StandInBitLocker(auth: UngrantedAuth(refusal: .sessionEnded(.home))),
                                       isDemo: false,
                                       signInAfterEnd: { signIns.value += 1 })
        await screen.loadBitLockerKeys()
        XCTAssertEqual(screen.bitLockerListError, SessionStanding.endedSentence)
        XCTAssertTrue(screen.bitLockerListSessionEnded)
        // Heard in a customer: the customer's sentence, with the same sign-in (L5).
        let inCustomer = DeviceDetailModel(device: windows,
                                           provider: DemoLapsProvider(platform: .windows, latency: .milliseconds(1)),
                                           bitLocker: StandInBitLocker(auth: UngrantedAuth(refusal: .sessionEnded(.customer("contoso.com")))),
                                           isDemo: false,
                                           signInAfterEnd: {})
        await inCustomer.loadBitLockerKeys()
        XCTAssertEqual(inCustomer.bitLockerListError, SessionStanding.endedSentence(heard: .customer("contoso.com")))
        XCTAssertTrue(inCustomer.bitLockerListSessionEnded)
        XCTAssertTrue(inCustomer.offersSignInAfterEnd)
        XCTAssertTrue(screen.offersSignInAfterEnd)
        XCTAssertFalse(screen.bitLockerListNeedsPermission, "not the permission request")
        await screen.signInAfterSessionEnded()
        XCTAssertEqual(signIns.value, 1, "the window's sign-in")

        // Any other failure offers no sign-in, and the demo has none.
        let other = model(StandInBitLocker(auth: UngrantedAuth(refusal: .underlying("MSAL error -50000"))))
        await other.loadBitLockerKeys()
        XCTAssertFalse(other.bitLockerListSessionEnded)
        await other.signInAfterSessionEnded()
        XCTAssertFalse(other.offersSignInAfterEnd)
    }

    /// The demo's list never needs permission, so its section is as it was.
    func testTheDemoListLoadsAsBefore() async {
        let screen = DeviceDetailModel(device: windows,
                                       provider: DemoLapsProvider(platform: .windows, latency: .milliseconds(1)),
                                       bitLocker: DemoBitLockerService(latency: .milliseconds(1)),
                                       isDemo: true)
        await screen.loadBitLockerKeys()
        XCTAssertFalse(screen.bitLockerListNeedsPermission)
        XCTAssertNil(screen.bitLockerListError)
        XCTAssertEqual(screen.bitLockerKeys.count, 3)
    }
}
