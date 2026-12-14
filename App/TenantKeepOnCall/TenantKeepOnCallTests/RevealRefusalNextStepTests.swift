import XCTest
import AuthKit
@testable import AuthKitMSAL
import CredentialKit
import DiagnosticsKit
import InventoryKit
import LicensingKit
import PlatformSecurity
import PrivilegedAccessKit
import SwiftUI
@testable import TenantKeepOnCall

// I1b: a reveal refused at the sign-in says Microsoft's code and gives a way forward. A first
// reveal on an iPad showed a generic Microsoft error and nothing to do about it. These run the
// device page's password and BitLocker key reveals through CredentialKit's own readers
// (`WindowsLapsProvider`, `BitLockerService`) over a stand-in sign-in that notes its failure
// for the request's task as the sign-in manager does (`TokenRequestNote`, as
// `MSALAuthManager.recording` notes it) and then throws. They check the line, the approval
// link under it, what the report records, and that nothing else about the reveal changed:
// the meter before Face ID, Face ID before the request, no charge for any failure.

/// A prompt that follows the silent request's refusal in the same token request, as
/// `MSALAuthManager.token` makes one for consent or interaction required: it begins as the
/// manager's does (`KeptAuthFailure.begin`), then notes `detail` when Microsoft refused it,
/// or nothing when it failed before Microsoft was asked or answered and was refused after.
private struct Prompt {
    let noting: AuthFailureDetail?
}

/// One failure the sign-in answers a reveal's token request with, and the allowlisted detail it
/// notes for it first, as the sign-in manager does. Changed between taps.
private final class SignInAnswer: @unchecked Sendable {
    private let lock = NSLock()
    private var error: AuthError
    private var detail: AuthFailureDetail?
    private var prompt: Prompt?
    private var count = 0
    init(_ error: AuthError, noting detail: AuthFailureDetail?, then prompt: Prompt? = nil) {
        self.error = error; self.detail = detail; self.prompt = prompt
    }
    func set(_ error: AuthError, noting detail: AuthFailureDetail?, then prompt: Prompt? = nil) {
        lock.withLock { self.error = error; self.detail = detail; self.prompt = prompt }
    }
    var requests: Int { lock.withLock { count } }
    func next() -> (AuthError, AuthFailureDetail?, Prompt?) {
        lock.withLock { count += 1; return (error, detail, prompt) }
    }
}

/// The sign-in: every token request fails, after noting its detail for the task that asked;
/// with a prompt, the silent request's detail first, then the prompt begins and notes its own.
private struct RefusingAuth: AuthManaging {
    let answer: SignInAnswer
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        let (error, detail, prompt) = answer.next()
        if let detail { TokenRequestNote.current?.noteFailure(detail) }
        if let prompt {
            var kept = KeptAuthFailure()
            kept.keep(detail)
            kept.begin()
            if let noted = prompt.noting { TokenRequestNote.current?.noteFailure(noted) }
        }
        throw error
    }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

/// A password reader that notes a sign-in detail and then fails with `error`, for the failures
/// CredentialKit's reader cannot give without a network: a Graph refusal after a token, a
/// claims challenge, a Mac.
private final class NotingPassword: LocalAdminCredentialProviding, @unchecked Sendable {
    let platform: DevicePlatform
    let capabilities = CredentialCapabilities(supportsMetadata: false, supportsReveal: true, usesBetaAPI: false,
                                              offersPortalHandoff: false, unavailabilityReason: nil)
    let metadataScopes = [LapsCredentialScopes.metadataBasic]
    let revealScopes = [LapsCredentialScopes.reveal]
    let error: Error
    let detail: AuthFailureDetail
    init(platform: DevicePlatform, error: Error, noting detail: AuthFailureDetail) {
        self.platform = platform; self.error = error; self.detail = detail
    }
    func metadata(for target: DeviceCredentialTarget) async throws -> CredentialMetadata {
        CredentialMetadata(lastBackupDateTime: nil, lastRotationDateTime: nil)
    }
    func reveal(for target: DeviceCredentialTarget) async throws -> RevealedCredential {
        TokenRequestNote.current?.noteFailure(detail)
        throw error
    }
    func portalURL(for target: DeviceCredentialTarget) -> URL? { nil }
}

/// Face ID: answers yes and keeps each prompt.
private final class StandInFaceID: @unchecked Sendable {
    private let lock = NSLock()
    private var asked: [BiometricPurpose] = []
    var prompts: [BiometricPurpose] { lock.withLock { asked } }
    func authenticate(_ purpose: BiometricPurpose) -> BiometricGateOutcome {
        lock.withLock { asked.append(purpose) }
        return .authenticated
    }
}

/// Counts the approval links built.
@MainActor
private final class Built {
    var password = 0
    var bitLocker = 0
}

private final class QuietAuth: AuthManaging, @unchecked Sendable {
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

private let key = BitLockerKeyInfo(id: "key-1", volumeType: .operatingSystemVolume, createdDateTime: nil, deviceId: "entra-1")
private let correlation = "0b2c6a6e-6c39-4a8e-9a43-4d1a3b5f7e21"
/// What the sign-in manager keeps for a prompt Microsoft refused for want of consent.
private let consentRefused = AuthFailureDetail(step: .tokenInteractive, msalErrorCode: -50000,
                                               aadErrorCode: "AADSTS65001", oauthError: "invalid_grant",
                                               correlationId: correlation)

private func query(_ url: URL?) -> [String: String] {
    let items = url.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false)?.queryItems } ?? []
    return Dictionary(uniqueKeysWithValues: items.map { ($0.name, $0.value ?? "") })
}

/// The reveal events recorded after `before`, oldest first.
private func revealEvents(after before: Set<UUID>) async -> [DiagnosticEvent] {
    await DiagnosticsRecorder.shared.recentEvents()
        .filter { !before.contains($0.id) && $0.operation == .credentialReveal }
}

private func recordedSoFar() async -> Set<UUID> {
    Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
}

@MainActor
final class RevealRefusalNextStepTests: XCTestCase {
    private enum Path: CaseIterable { case password, bitLocker }

    private struct Run {
        let screen: DeviceDetailModel
        let answer: SignInAnswer
        let faceID: StandInFaceID
        let meter: RevealMeter
        let built: Built
    }

    private let lapsBoth = "https://graph.microsoft.com/DeviceLocalCredential.ReadBasic.All https://graph.microsoft.com/DeviceLocalCredential.Read.All"
    private let bitLockerBoth = "https://graph.microsoft.com/BitLockerKey.ReadBasic.All https://graph.microsoft.com/BitLockerKey.Read.All"

    private var windows: ManagedDeviceSummary {
        DemoInventoryProvider.fleet.first {
            $0.platform == .windows && $0.revealBlockedReason == nil && $0.entraDeviceId?.isEmpty == false
        }!
    }

    private var mac: ManagedDeviceSummary {
        DemoInventoryProvider.fleet.first { $0.platform == .macOS && $0.revealBlockedReason == nil }!
    }

    /// The page as the live app builds it, with CredentialKit's readers over `RefusingAuth`
    /// and the approval links built as the app builds them, for Kainor's registrations.
    private func live(_ error: AuthError, noting detail: AuthFailureDetail?, then prompt: Prompt? = nil,
                      inEntra: Bool = false,
                      provider: (any LocalAdminCredentialProviding)? = nil,
                      bitLocker: (any BitLockerKeyProviding)? = nil,
                      device: ManagedDeviceSummary? = nil) -> Run {
        let answer = SignInAnswer(error, noting: detail, then: prompt)
        let auth = RefusingAuth(answer: answer)
        let faceID = StandInFaceID()
        let meter = RevealMeter(policy: RevealAllowancePolicy(freeRevealsPerWindow: 5), store: InMemoryRevealLedgerStore())
        let built = Built()
        let screen = DeviceDetailModel(
            device: device ?? windows,
            provider: provider ?? WindowsLapsProvider(auth: auth),
            bitLocker: bitLocker ?? BitLockerService(auth: auth),
            isDemo: false,
            meter: meter,
            bitLockerApprovalLink: {
                built.bitLocker += 1
                return DeviceDetailModel.bitLockerApprovalLink(route: RegistrationRoute(), tenant: "tenant-1", source: .kainor)
            },
            bitLockerApprovalInEntra: inEntra,
            passwordApprovalLink: {
                built.password += 1
                return DeviceDetailModel.passwordApprovalLink(route: RegistrationRoute(), tenant: "tenant-1", source: .kainor)
            },
            gateAvailability: { .biometricsAvailable(kind: .faceID) },
            authenticate: { faceID.authenticate($0) })
        return Run(screen: screen, answer: answer, faceID: faceID, meter: meter, built: built)
    }

    private func tap(_ path: Path, on screen: DeviceDetailModel) async {
        switch path {
        case .password: await screen.reveal()
        case .bitLocker: await screen.revealBitLockerKey(key)
        }
    }

    /// The line the reveal had before this change, for `error`.
    private func plainLine(_ path: Path, _ error: Error) -> String {
        path == .password ? DeviceDetailModel.describe(error) : DeviceDetailModel.describeBitLockerReveal(error)
    }

    private func nothingShownOrCharged(_ run: Run, _ what: String, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertNil(run.screen.revealedSecret, what, file: file, line: line)
        XCTAssertNil(run.screen.revealedBitLockerSecret, what, file: file, line: line)
        XCTAssertEqual(run.screen.revealedItem, .none, what, file: file, line: line)
        XCTAssertEqual(run.meter.remaining(isPro: false), 5, what + ": no reveal charged", file: file, line: line)
        XCTAssertEqual(run.screen.remainingReveals, 5, what, file: file, line: line)
    }

    // MARK: - the approval link

    /// A password reveal Microsoft refused for want of consent: the line names Microsoft's code,
    /// and under it is the approval link for the two Windows LAPS permissions alone, through
    /// the read registration, for this tenant. Face ID came first, once, then one token
    /// request; nothing was shown or charged. The BitLocker link is not built.
    func testARefusedPasswordRevealNamesTheCodeAndOffersTheWindowsLapsApprovalLink() async throws {
        let run = live(.consentRequired, noting: consentRefused)
        await run.screen.reveal()
        XCTAssertEqual(run.faceID.prompts.count, 1)
        XCTAssertEqual(run.answer.requests, 1)
        XCTAssertEqual(run.screen.errorMessage,
                       "Microsoft didn't grant TenantKeep permission to read local administrator passwords in this organization, so the password wasn't shown. An administrator may need to approve it. Microsoft's code: AADSTS65001.")
        XCTAssertEqual(run.screen.revealApprovalArea, .windowsLapsPassword)
        let link = try XCTUnwrap(run.screen.revealApprovalURL)
        XCTAssertEqual(query(link)["scope"], lapsBoth)
        XCTAssertEqual(query(link)["client_id"], AppRegistration.read.clientId)
        XCTAssertTrue(link.absoluteString.hasPrefix("https://login.microsoftonline.com/tenant-1/v2.0/adminconsent"))
        XCTAssertFalse(run.screen.revealApprovalInEntraShown)
        XCTAssertEqual(run.built.password, 1)
        XCTAssertEqual(run.built.bitLocker, 0)
        nothingShownOrCharged(run, "password")
    }

    /// The same for a BitLocker key: the two BitLocker permissions alone, and the password's
    /// link is not built.
    func testARefusedKeyRevealNamesTheCodeAndOffersTheBitLockerApprovalLink() async throws {
        let run = live(.consentRequired, noting: consentRefused)
        await run.screen.revealBitLockerKey(key)
        XCTAssertEqual(run.faceID.prompts.count, 1)
        XCTAssertEqual(run.answer.requests, 1)
        XCTAssertEqual(run.screen.errorMessage,
                       "Microsoft didn't grant TenantKeep permission to read recovery keys in this organization, so the key wasn't shown. An administrator may need to approve it. Microsoft's code: AADSTS65001.")
        XCTAssertEqual(run.screen.revealApprovalArea, .bitLockerKeys)
        let link = try XCTUnwrap(run.screen.revealApprovalURL)
        XCTAssertEqual(query(link)["scope"], bitLockerBoth)
        XCTAssertEqual(query(link)["client_id"], AppRegistration.read.clientId)
        XCTAssertEqual(run.built.bitLocker, 1)
        XCTAssertEqual(run.built.password, 0)
        nothingShownOrCharged(run, "key")
    }

    /// The password's link is built as the key list's is: the two Windows LAPS permissions,
    /// through the registration the organization's reads go through (the original one while it
    /// has not moved), and under the organization's own app registrations its read app in its
    /// own tenant.
    func testThePasswordLinkGoesThroughTheRegistrationTheReadsGoThrough() throws {
        let original = try XCTUnwrap(DeviceDetailModel.passwordApprovalLink(route: RegistrationRoute(readsThroughOriginal: true),
                                                                            tenant: "contoso.com", source: .kainor))
        XCTAssertEqual(query(original)["scope"], lapsBoth)
        XCTAssertEqual(query(original)["client_id"], AppRegistration.actions.clientId)
        XCTAssertTrue(original.absoluteString.contains("login.microsoftonline.com/contoso.com/v2.0/adminconsent"))

        let tenant = "4470dc21-a4b7-4729-a232-56d4c0eedf73"
        let readApp = "11111111-2222-4333-8444-555555555555"
        let source = RegistrationSource(organization: try OrganizationRegistration(
            tenant: tenant, readClientId: readApp, writeClientId: "66666666-7777-4888-9999-aaaaaaaaaaaa", origin: .enteredInApp))
        let own = try XCTUnwrap(DeviceDetailModel.passwordApprovalLink(route: RegistrationRoute(organizationApps: true),
                                                                       tenant: "contoso.com", source: source))
        XCTAssertEqual(query(own)["client_id"], readApp)
        XCTAssertEqual(query(own)["scope"], lapsBoth)
        XCTAssertTrue(own.absoluteString.hasPrefix("https://login.microsoftonline.com/" + tenant + "/v2.0/adminconsent"))
    }

    /// Under the organization's own app registrations there is no link to give: the words that
    /// say where its administrator grants consent, and no link is built.
    func testUnderTheOrganizationsOwnAppsTheRevealGivesTheEntraWords() async {
        for path in Path.allCases {
            let run = live(.consentRequired, noting: consentRefused, inEntra: true)
            await tap(path, on: run.screen)
            XCTAssertTrue(run.screen.revealApprovalInEntraShown, "\(path)")
            XCTAssertNil(run.screen.revealApprovalURL, "\(path)")
            XCTAssertNotNil(run.screen.revealApprovalArea, "\(path)")
            XCTAssertEqual(run.built.password + run.built.bitLocker, 0, "\(path)")
            nothingShownOrCharged(run, "\(path)")
        }
    }

    /// The key list's rule decides: consent required, a closed prompt and a failure the
    /// sign-in does not name get the link; interaction required, a sign-out, another account,
    /// another organization and an ended session do not.
    func testTheLinkFollowsTheKeyListsRule() async {
        let offered: [AuthError] = [.consentRequired, .userCancelled, .underlying("MSAL error -50000")]
        let notOffered: [AuthError] = [.interactionRequired, .noAccount, .differentAccount, .tenantMismatch,
                                       .sessionEnded(.home)]
        for path in Path.allCases {
            for error in offered {
                let run = live(error, noting: nil)
                await tap(path, on: run.screen)
                XCTAssertNotNil(run.screen.revealApprovalURL, "\(path) \(error)")
                nothingShownOrCharged(run, "\(path) \(error)")
            }
            for error in notOffered {
                let run = live(error, noting: nil)
                await tap(path, on: run.screen)
                XCTAssertNil(run.screen.revealApprovalURL, "\(path) \(error)")
                XCTAssertNil(run.screen.revealApprovalArea, "\(path) \(error)")
                XCTAssertFalse(run.screen.revealApprovalInEntraShown, "\(path) \(error)")
                XCTAssertEqual(run.built.password + run.built.bitLocker, 0, "\(path) \(error)")
                nothingShownOrCharged(run, "\(path) \(error)")
            }
        }
    }

    /// The link goes when the next reveal starts, and is not left under a line about
    /// something else.
    func testTheLinkGoesWhenTheNextRevealStarts() async {
        let run = live(.consentRequired, noting: consentRefused)
        await run.screen.reveal()
        XCTAssertNotNil(run.screen.revealApprovalURL)
        run.answer.set(.noAccount, noting: nil)
        await run.screen.revealBitLockerKey(key)
        XCTAssertNil(run.screen.revealApprovalURL)
        XCTAssertNil(run.screen.revealApprovalArea)
        XCTAssertEqual(run.screen.errorMessage, "You're signed out, so the recovery key can't be shown.")
    }

    // MARK: - Microsoft's code

    /// The code ends the line for consent required, interaction required and a failure the
    /// sign-in does not name, and only the code: never the description it came from.
    func testTheCodeEndsTheLineForTheThreeFailuresThatNeedIt() async {
        let detail = AuthFailureDetail(step: .tokenSilent, msalErrorCode: -50002, aadErrorCode: "AADSTS50020")
        for path in Path.allCases {
            for error in [AuthError.consentRequired, .interactionRequired, .underlying("MSAL error -50002")] {
                let run = live(error, noting: detail)
                await tap(path, on: run.screen)
                XCTAssertEqual(run.screen.errorMessage, plainLine(path, error) + " Microsoft's code: AADSTS50020.",
                               "\(path) \(error)")
                nothingShownOrCharged(run, "\(path) \(error)")
            }
        }
    }

    /// No code kept, no sentence; and the other failures' lines say what they said before,
    /// whatever was noted.
    func testNoCodeNoSentenceAndOtherLinesAreUnchanged() async {
        for path in Path.allCases {
            for error in [AuthError.consentRequired, .interactionRequired, .underlying("MSAL error -50000")] {
                for detail in [nil, AuthFailureDetail(step: .tokenInteractive, msalErrorCode: -50000)] {
                    let run = live(error, noting: detail)
                    await tap(path, on: run.screen)
                    XCTAssertEqual(run.screen.errorMessage, plainLine(path, error), "\(path) \(error) \(String(describing: detail))")
                }
            }
            for error in [AuthError.userCancelled, .noAccount, .differentAccount, .tenantMismatch] {
                let run = live(error, noting: consentRefused)
                await tap(path, on: run.screen)
                XCTAssertEqual(run.screen.errorMessage, plainLine(path, error), "\(path) \(error)")
            }
        }
    }

    /// This reveal's code, not an earlier reveal's. The code is what this reveal's own token
    /// requests noted for its task (`revealSignInDetail`), never the manager's last failure: a
    /// reveal whose request noted nothing follows one that Microsoft refused with a code, and
    /// says no code and records none. Within one reveal, a silent request's code followed by a
    /// prompt is `testAPromptHasItsOwnCodeOrNoneNeverTheSilentRequests`.
    func testTheCodeIsThisRevealsNeverAnEarlierOnes() async {
        for path in Path.allCases {
            let run = live(.consentRequired, noting: consentRefused)
            await tap(path, on: run.screen)
            XCTAssertTrue(run.screen.errorMessage?.hasSuffix("Microsoft's code: AADSTS65001.") == true, "\(path)")

            run.answer.set(.underlying("no presenting view controller"), noting: nil)
            let before = await recordedSoFar()
            await tap(path, on: run.screen)
            XCTAssertEqual(run.screen.errorMessage, plainLine(path, AuthError.underlying("no presenting view controller")), "\(path)")
            XCTAssertFalse(run.screen.errorMessage?.contains("AADSTS") == true, "\(path)")
            let events = await revealEvents(after: before)
            XCTAssertEqual(events.count, 1, "\(path)")
            XCTAssertNil(events.first?.aadErrorCode, "\(path)")
            XCTAssertNil(events.first?.correlationId, "\(path)")
            XCTAssertNil(events.first?.msalErrorCode, "\(path)")
        }
    }

    /// Within one reveal: the silent request is refused with a code and a correlation ID, then
    /// the prompt begins (`KeptAuthFailure.begin`, as `MSALAuthManager.interactiveToken` calls
    /// it before asking for a window). A prompt with no window to present on, or one that
    /// answered with another account or organization, asked nothing that failed: no code on the
    /// line and none of the silent request's fields on the record. A prompt Microsoft refused
    /// carries its own code, never the silent request's (I1b's first review, R1-1).
    func testAPromptHasItsOwnCodeOrNoneNeverTheSilentRequests() async {
        let silentRefused = AuthFailureDetail(step: .tokenSilent, msalErrorCode: -50002, aadErrorCode: "AADSTS65001",
                                              oauthError: "invalid_grant", correlationId: correlation)
        let notAsked: [AuthError] = [.underlying("no presenting view controller"), .differentAccount, .tenantMismatch]
        for path in Path.allCases {
            for error in notAsked {
                let run = live(error, noting: silentRefused, then: Prompt(noting: nil))
                let before = await recordedSoFar()
                await tap(path, on: run.screen)
                XCTAssertEqual(run.screen.errorMessage, plainLine(path, error), "\(path) \(error)")
                let events = await revealEvents(after: before)
                XCTAssertEqual(events.count, 1, "\(path) \(error)")
                XCTAssertNil(events.first?.aadErrorCode, "\(path) \(error)")
                XCTAssertNil(events.first?.msalErrorCode, "\(path) \(error)")
                XCTAssertNil(events.first?.oauthError, "\(path) \(error)")
                XCTAssertNil(events.first?.correlationId, "\(path) \(error)")
                nothingShownOrCharged(run, "\(path) \(error)")
            }

            let promptRefused = AuthFailureDetail(step: .tokenInteractive, msalErrorCode: -50000, aadErrorCode: "AADSTS65004")
            let run = live(.underlying("MSAL error -50000"), noting: silentRefused, then: Prompt(noting: promptRefused))
            let before = await recordedSoFar()
            await tap(path, on: run.screen)
            XCTAssertEqual(run.screen.errorMessage,
                           plainLine(path, AuthError.underlying("MSAL error -50000")) + " Microsoft's code: AADSTS65004.", "\(path)")
            let events = await revealEvents(after: before)
            XCTAssertEqual(events.first?.aadErrorCode, "AADSTS65004", "\(path)")
            XCTAssertNil(events.first?.correlationId, "\(path): the silent request's")
        }
    }

    /// The rule under it: a prompted request's beginning forgets what the note bound to its
    /// task holds, the detail and the URL system's code, as it forgets the manager's last
    /// failure; a note bound to another task is left alone.
    func testAPromptsBeginningForgetsTheNoteOfItsOwnTaskOnly() async {
        let note = TokenRequestNote()
        let other = TokenRequestNote()
        other.noteFailure(AuthFailureDetail(step: .tokenSilent, urlErrorCode: -1009))
        TokenRequestNote.$current.withValue(note) {
            note.noteFailure(AuthFailureDetail(step: .tokenSilent, aadErrorCode: "AADSTS65001", urlErrorCode: -1005))
            XCTAssertEqual(note.detail?.aadErrorCode, "AADSTS65001")
            var kept = KeptAuthFailure()
            kept.begin()
            XCTAssertNil(note.detail)
            XCTAssertNil(note.urlErrorCode)
        }
        XCTAssertEqual(other.urlErrorCode, -1009)
    }

    // MARK: - the connection

    /// A reveal whose silent renewal dropped on the connection (an expired token, no network)
    /// is not offered the approval link, which would not mend it, and its record carries the
    /// URL system's code the sign-in noted for it (I1b's first review, R1-2 and R1-3).
    func testARevealThatDroppedOnTheConnectionGetsNoApprovalLinkAndRecordsItsCode() async {
        let dropped = AuthFailureDetail(step: .tokenSilent, urlErrorCode: -1009)
        for path in Path.allCases {
            let run = live(.underlying("The Internet connection appears to be offline."), noting: dropped)
            let before = await recordedSoFar()
            await tap(path, on: run.screen)
            XCTAssertNil(run.screen.revealApprovalURL, "\(path)")
            XCTAssertNil(run.screen.revealApprovalArea, "\(path)")
            XCTAssertEqual(run.built.password + run.built.bitLocker, 0, "\(path)")
            XCTAssertFalse(run.screen.errorMessage?.contains("Microsoft's code") == true, "\(path)")
            let events = await revealEvents(after: before)
            XCTAssertEqual(events.first?.urlErrorCode, -1009, "\(path)")
            nothingShownOrCharged(run, "\(path)")
        }
        XCTAssertTrue(DeviceDetailModel.revealMayNeedApproval(AuthError.underlying("x"), detail: nil))
        XCTAssertFalse(DeviceDetailModel.revealMayNeedApproval(AuthError.underlying("x"), detail: dropped))
    }

    // MARK: - the report

    /// The report's line for the failed reveal carries the same code, with the MSAL code and
    /// the correlation ID the sign-in kept for it, and is still recorded as what it was.
    func testTheRevealsReportLineCarriesTheSameCode() async {
        for path in Path.allCases {
            let run = live(.consentRequired, noting: consentRefused)
            let before = await recordedSoFar()
            await tap(path, on: run.screen)
            let events = await revealEvents(after: before)
            XCTAssertEqual(events.count, 1, "\(path)")
            let event = events.first
            XCTAssertEqual(event?.outcome, .consentRequired, "\(path)")
            XCTAssertEqual(event?.aadErrorCode, "AADSTS65001", "\(path)")
            XCTAssertEqual(event?.msalErrorCode, -50000, "\(path)")
            XCTAssertEqual(event?.oauthError, "invalid_grant", "\(path)")
            XCTAssertEqual(event?.correlationId, correlation, "\(path)")
            XCTAssertNil(event?.httpStatus, "\(path): the token endpoint's status is not Graph's")
        }
    }

    /// A failure that is not the sign-in's carries no sign-in code, even where a token request
    /// of the same reveal noted one before Graph answered.
    func testAGraphRefusalCarriesNoSignInCode() async {
        let provider = NotingPassword(platform: .windows, error: CredentialError.notAuthorized, noting: consentRefused)
        let run = live(.consentRequired, noting: nil, provider: provider)
        let before = await recordedSoFar()
        await run.screen.reveal()
        XCTAssertEqual(run.screen.errorMessage, DeviceDetailModel.describe(CredentialError.notAuthorized))
        XCTAssertNil(run.screen.revealApprovalURL)
        XCTAssertTrue(run.screen.lastFailureWasMissingRole)
        let events = await revealEvents(after: before)
        XCTAssertEqual(events.map(\.outcome), [.notAuthorized])
        XCTAssertNil(events.first?.aadErrorCode)
    }

    // MARK: - nothing else changes

    /// A claims challenge is answered as before: Sign in again with its own line, no error
    /// line, no code and no link.
    func testAClaimsChallengeIsAsBefore() async {
        let claims = #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#
        let challenge = CredentialError.signInRenewal(SignInRenewal(challenge: ClaimsChallenge(json: claims)!,
                                                                    scopes: [LapsCredentialScopes.reveal], auth: QuietAuth()))
        let run = live(.consentRequired, noting: nil,
                       provider: NotingPassword(platform: .windows, error: challenge, noting: consentRefused))
        await run.screen.reveal()
        XCTAssertNil(run.screen.errorMessage)
        XCTAssertNotNil(run.screen.credentialSignInLine)
        XCTAssertNil(run.screen.revealApprovalURL)
        XCTAssertNil(run.screen.revealApprovalArea)
        nothingShownOrCharged(run, "challenge")
    }

    /// A Mac's password asks for its permission at the Settings switch: its line gets no code
    /// and no link, as before.
    func testAMacPasswordRevealIsAsBefore() async {
        let run = live(.consentRequired, noting: nil,
                       provider: NotingPassword(platform: .macOS, error: AuthError.consentRequired, noting: consentRefused),
                       device: mac)
        let before = await recordedSoFar()
        await run.screen.reveal()
        XCTAssertEqual(run.screen.errorMessage, DeviceDetailModel.describe(AuthError.consentRequired, platform: .macOS))
        XCTAssertNil(run.screen.revealApprovalURL)
        XCTAssertNil(run.screen.revealApprovalArea)
        XCTAssertEqual(run.built.password + run.built.bitLocker, 0)
        let events = await revealEvents(after: before)
        XCTAssertNil(events.first?.aadErrorCode)
    }

    /// The meter is still checked before Face ID: out of reveals, no prompt, no token request,
    /// no link.
    func testTheMeterStillComesBeforeFaceIDAndTheRequest() async {
        for path in Path.allCases {
            let answer = SignInAnswer(.consentRequired, noting: consentRefused)
            let auth = RefusingAuth(answer: answer)
            let faceID = StandInFaceID()
            let meter = RevealMeter(policy: RevealAllowancePolicy(freeRevealsPerWindow: 0), store: InMemoryRevealLedgerStore())
            let screen = DeviceDetailModel(
                device: windows, provider: WindowsLapsProvider(auth: auth), bitLocker: BitLockerService(auth: auth),
                isDemo: false, meter: meter,
                bitLockerApprovalLink: { URL(string: "https://example.com/b") },
                passwordApprovalLink: { URL(string: "https://example.com/p") },
                gateAvailability: { .biometricsAvailable(kind: .faceID) },
                authenticate: { faceID.authenticate($0) })
            await tap(path, on: screen)
            XCTAssertTrue(faceID.prompts.isEmpty, "\(path)")
            XCTAssertEqual(answer.requests, 0, "\(path)")
            XCTAssertNil(screen.revealApprovalURL, "\(path)")
        }
    }

    /// The words: plain, no em dashes, each control with its own VoiceOver label.
    func testTheApprovalWordsArePlain() {
        for area in [DeviceDetailModel.RevealApprovalArea.windowsLapsPassword, .bitLockerKeys] {
            let words = DeviceDetailView.revealApprovalWords(area)
            for text in [words.permissions, words.reading] {
                XCTAssertFalse(text.contains("\u{2014}"))
                XCTAssertFalse(text.contains("!"))
            }
        }
        XCTAssertEqual(DeviceDetailView.revealApprovalWords(.windowsLapsPassword).reading, "Windows LAPS passwords")
        XCTAssertEqual(DeviceDetailView.revealApprovalWords(.bitLockerKeys).reading, "BitLocker recovery keys")
    }

    // MARK: - where the line shows, and a page that never showed (I1c)

    /// A failed key reveal's line, and the approval rows that go with it, are BitLocker
    /// Recovery Keys' and not the password's; a failed password reveal's are the password's
    /// and not BitLocker's. The next reveal takes the last one's line away, wherever it was,
    /// so one failure is on screen at a time.
    func testAKeyRevealsFailureShowsUnderBitLockerAndThePasswordsUnderThePassword() async throws {
        let run = live(.consentRequired, noting: consentRefused)
        await run.screen.revealBitLockerKey(key)
        let keyLine = "Microsoft didn't grant TenantKeep permission to read recovery keys in this organization, so the key wasn't shown. An administrator may need to approve it. Microsoft's code: AADSTS65001."
        XCTAssertEqual(run.screen.bitLockerRevealErrorMessage, keyLine)
        XCTAssertNil(run.screen.passwordErrorMessage, "nothing under the password")
        XCTAssertEqual(run.screen.errorPlace, .bitLockerKey(id: key.id))
        XCTAssertEqual(run.screen.revealApprovalArea, .bitLockerKeys)
        XCTAssertEqual(query(try XCTUnwrap(run.screen.revealApprovalURL))["scope"], bitLockerBoth)

        await run.screen.reveal()
        let passwordLine = "Microsoft didn't grant TenantKeep permission to read local administrator passwords in this organization, so the password wasn't shown. An administrator may need to approve it. Microsoft's code: AADSTS65001."
        XCTAssertEqual(run.screen.passwordErrorMessage, passwordLine)
        XCTAssertNil(run.screen.bitLockerRevealErrorMessage, "the key's line is gone")
        XCTAssertEqual(run.screen.revealApprovalArea, .windowsLapsPassword)
        XCTAssertEqual(query(try XCTUnwrap(run.screen.revealApprovalURL))["scope"], lapsBoth)

        await run.screen.revealBitLockerKey(key)
        XCTAssertEqual(run.screen.bitLockerRevealErrorMessage, keyLine)
        XCTAssertNil(run.screen.passwordErrorMessage, "the password's line is gone")
        nothingShownOrCharged(run, "key")
    }

    /// The same, as the screen draws it (review R1-1): after a refused key reveal, its line
    /// and its approval rows come after the BitLocker Recovery Keys header and not between
    /// the Local Administrator Password header and it; after a refused password reveal, the
    /// other way round.
    func testTheScreenDrawsEachRevealsFailureInItsOwnSection() async throws {
        let library = try XCTUnwrap(dlopen("/usr/lib/libAccessibility.dylib", RTLD_NOW), "libAccessibility")
        typealias Enabled = @convention(c) () -> Bool
        typealias SetEnabled = @convention(c) (Bool) -> Void
        let enabled = unsafeBitCast(try XCTUnwrap(dlsym(library, "_AXSApplicationAccessibilityEnabled")), to: Enabled.self)
        let setEnabled = unsafeBitCast(try XCTUnwrap(dlsym(library, "_AXSApplicationAccessibilitySetEnabled")), to: SetEnabled.self)
        let wasEnabled = enabled()
        setEnabled(true)
        defer { setEnabled(wasEnabled) }

        let run = live(.consentRequired, noting: consentRefused)
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: 400, height: 4000)
        window.traitOverrides.horizontalSizeClass = .compact
        window.rootViewController = UIHostingController(rootView: NavigationStack { DeviceDetailView(model: run.screen) })
        window.isHidden = false
        defer { window.isHidden = true }
        window.layoutIfNeeded()
        try? await Task.sleep(for: .seconds(1))

        let passwordHeader = "Local Administrator Password", keysHeader = "BitLocker Recovery Keys"
        let keyLine = "Microsoft didn't grant TenantKeep permission to read recovery keys in this organization, so the key wasn't shown. An administrator may need to approve it. Microsoft's code: AADSTS65001."
        let passwordLine = "Microsoft didn't grant TenantKeep permission to read local administrator passwords in this organization, so the password wasn't shown. An administrator may need to approve it. Microsoft's code: AADSTS65001."
        let keyRow = "Send the approval link for BitLocker recovery keys to an administrator"
        let passwordRow = "Send the approval link for Windows LAPS passwords to an administrator"

        /// The drawn labels with where each sits on screen, once `wanted` shows, or after
        /// three seconds. Subview order is not screen order, so each is placed by its frame.
        func drawn(showing wanted: String) async throws -> [(label: String, y: CGFloat)] {
            let root = try XCTUnwrap(window.rootViewController?.view)
            for _ in 0..<30 {
                root.setNeedsLayout()
                root.layoutIfNeeded()
                if placed(root).contains(where: { $0.label.contains(wanted) }) { break }
                try? await Task.sleep(for: .milliseconds(100))
            }
            return placed(root)
        }
        /// Where `text` sits in `read`: inside the password section, after the keys header,
        /// or above both.
        func place(_ text: String, in read: [(label: String, y: CGFloat)]) -> String {
            guard let at = read.first(where: { $0.label.contains(text) })?.y else { return "not drawn" }
            guard let password = read.first(where: { $0.label == passwordHeader })?.y,
                  let keys = read.first(where: { $0.label == keysHeader })?.y else { return "headers not drawn" }
            if at > password && at < keys { return "password" }
            if at > keys { return "keys" }
            return "above both"
        }

        await run.screen.revealBitLockerKey(key)
        let afterKey = try await drawn(showing: keyLine)
        XCTAssertEqual(place(keyLine, in: afterKey), "keys", "\(afterKey)")
        XCTAssertEqual(place(keyRow, in: afterKey), "keys", "\(afterKey)")
        XCTAssertEqual(place(passwordLine, in: afterKey), "not drawn")
        XCTAssertEqual(place(passwordRow, in: afterKey), "not drawn")

        await run.screen.reveal()
        let afterPassword = try await drawn(showing: passwordLine)
        XCTAssertEqual(place(passwordLine, in: afterPassword), "password", "\(afterPassword)")
        XCTAssertEqual(place(passwordRow, in: afterPassword), "password", "\(afterPassword)")
        XCTAssertEqual(place(keyLine, in: afterPassword), "not drawn")
        XCTAssertEqual(place(keyRow, in: afterPassword), "not drawn")
    }

    /// Every label shown on screen, with the top of its frame in screen coordinates. A view
    /// that is hidden, transparent or outside the window is skipped, with all it holds.
    private func placed(_ object: NSObject) -> [(label: String, y: CGFloat)] {
        if let view = object as? UIView {
            if view.isHidden || view.alpha == 0 { return [] }
            if let window = view.window, !view.convert(view.bounds, to: window).intersects(window.bounds) { return [] }
        }
        var all: [(label: String, y: CGFloat)] = []
        if let label = object.accessibilityLabel, !label.isEmpty {
            all.append((label, object.accessibilityFrame.minY))
        }
        for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += placed(element) }
        if let view = object as? UIView { for subview in view.subviews { all += placed(subview) } }
        return all
    }

    /// A key reveal that stops before any request (out of reveals) says so under BitLocker
    /// Recovery Keys too, not under the password.
    func testAKeyRevealStoppedBeforeTheRequestShowsUnderBitLocker() async {
        let answer = SignInAnswer(.consentRequired, noting: nil)
        let auth = RefusingAuth(answer: answer)
        let meter = RevealMeter(policy: RevealAllowancePolicy(freeRevealsPerWindow: 0), store: InMemoryRevealLedgerStore())
        let screen = DeviceDetailModel(
            device: windows, provider: WindowsLapsProvider(auth: auth), bitLocker: BitLockerService(auth: auth),
            isDemo: false, meter: meter,
            gateAvailability: { .biometricsAvailable(kind: .faceID) },
            authenticate: { _ in .authenticated })
        await screen.revealBitLockerKey(key)
        XCTAssertNotNil(screen.bitLockerRevealErrorMessage)
        XCTAssertNil(screen.passwordErrorMessage)
        await screen.reveal()
        XCTAssertNotNil(screen.passwordErrorMessage)
        XCTAssertNil(screen.bitLockerRevealErrorMessage)
        XCTAssertEqual(answer.requests, 0)
    }

    /// A key reveal takes away a FileVault reveal's line too, as the other two reveals do.
    func testAKeyRevealClearsTheFileVaultLine() async {
        let run = live(.consentRequired, noting: nil)
        run.screen.fileVaultError = "an earlier FileVault line"
        await run.screen.revealBitLockerKey(key)
        XCTAssertNil(run.screen.fileVaultError)
    }

    /// Microsoft's sign-in page could not be shown (no window to present it on, or the sign-in
    /// library could not present it): every reveal says so and what to do, offers no approval
    /// link, and names no code. A failure Microsoft gave keeps its own line.
    func testAPageThatCouldNotBeShownSaysSoAndMicrosoftsRefusalKeepsItsLine() async {
        let notShown = AuthError.signInPageNotShown
        let expected: [Path: String] = [
            .password: "TenantKeep couldn't open Microsoft's sign-in page for the password, so the password wasn't shown. Bring TenantKeep to the front and try again.",
            .bitLocker: "TenantKeep couldn't open Microsoft's sign-in page for the recovery key, so the key wasn't shown. Bring TenantKeep to the front and try again.",
        ]
        let silentRefused = AuthFailureDetail(step: .tokenSilent, msalErrorCode: -50002, aadErrorCode: "AADSTS65001",
                                              oauthError: "invalid_grant", correlationId: correlation)
        for path in Path.allCases {
            let run = live(notShown, noting: silentRefused, then: Prompt(noting: nil))
            await tap(path, on: run.screen)
            let line = path == .password ? run.screen.passwordErrorMessage : run.screen.bitLockerRevealErrorMessage
            XCTAssertEqual(line, expected[path], "\(path)")
            XCTAssertFalse(line?.contains("Microsoft stopped") == true, "\(path)")
            XCTAssertNil(run.screen.revealApprovalURL, "\(path): Microsoft was never asked")
            XCTAssertNil(run.screen.revealApprovalArea, "\(path)")
            XCTAssertEqual(run.built.password + run.built.bitLocker, 0, "\(path)")
            nothingShownOrCharged(run, "\(path)")

            run.answer.set(.underlying("MSAL error -50000"), noting: nil)
            await tap(path, on: run.screen)
            XCTAssertEqual(run.screen.errorMessage, plainLine(path, AuthError.underlying("MSAL error -50000")), "\(path)")
            XCTAssertTrue(run.screen.errorMessage?.hasPrefix("Microsoft stopped the sign-in for") == true, "\(path)")
            XCTAssertNotNil(run.screen.revealApprovalURL, "\(path): as before")
        }
        XCTAssertEqual(DeviceDetailModel.describe(notShown, platform: .macOS),
                       "TenantKeep couldn't open Microsoft's sign-in page for the password, so the password wasn't shown. Bring TenantKeep to the front and try again.")
        XCTAssertEqual(DeviceDetailModel.describeFileVaultReveal(notShown),
                       "TenantKeep couldn't open Microsoft's sign-in page for the recovery key, so the key wasn't shown. Bring TenantKeep to the front and try again.")
    }

    // MARK: - where Sign in again shows, the key list's ask, Activate your role (I1d)

    /// A claims challenge carrying `scopes`, as a reader hands it on.
    private func claimsChallenge(_ scopes: [String]) -> CredentialError {
        let claims = #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#
        return .signInRenewal(SignInRenewal(challenge: ClaimsChallenge(json: claims)!, scopes: scopes, auth: QuietAuth()))
    }

    /// The page with readers whose answers change between taps: the password's rotation
    /// details and reveal, and the key's reveal.
    private func switching(metadata: Error? = nil, password: Error?, key keyError: Error?)
        -> (run: Run, password: SwitchingPassword, keys: SwitchingBitLocker) {
        let password = SwitchingPassword(metadata: metadata, reveal: password)
        let keys = SwitchingBitLocker(reveal: keyError)
        let run = live(.consentRequired, noting: nil, provider: password, bitLocker: keys)
        return (run, password, keys)
    }

    /// I1d items 1 to 3: a claims challenge on a key reveal offers Sign in again with the key
    /// reveal's own line (BitLocker Recovery Keys'), not the password's; on a password reveal,
    /// the reverse; and the next reveal takes the last one's away, wherever it was, as it does
    /// the failure line. A reveal that fails some other way still clears it as it starts.
    func testAKeyRevealsSignInAgainIsBitLockersAndThePasswordsIsThePasswords() async {
        let page = switching(password: claimsChallenge([LapsCredentialScopes.reveal]),
                             key: claimsChallenge([LapsCredentialScopes.bitLockerKeys]))
        let screen = page.run.screen

        await screen.revealBitLockerKey(key)
        XCTAssertEqual(screen.keyRevealSignInLine, SignInRenewal.needsRenewingLine)
        XCTAssertTrue(screen.keyRevealSignIn.offer.isOffered)
        XCTAssertNil(screen.credentialSignInLine, "nothing under the password")
        XCTAssertFalse(screen.credentialSignIn.offer.metChallenge)

        await screen.reveal()
        XCTAssertEqual(screen.credentialSignInLine, SignInRenewal.needsRenewingLine)
        XCTAssertTrue(screen.credentialSignIn.offer.isOffered)
        XCTAssertNil(screen.keyRevealSignInLine, "the key's Sign in again is gone")
        XCTAssertFalse(screen.keyRevealSignIn.offer.metChallenge)

        await screen.revealBitLockerKey(key)
        XCTAssertEqual(screen.keyRevealSignInLine, SignInRenewal.needsRenewingLine)
        XCTAssertNil(screen.credentialSignInLine, "the password's Sign in again is gone")

        // A password reveal that fails on the connection, with no challenge, still takes the
        // key's away: it goes when the reveal starts, not with the password's own answer.
        page.password.set(reveal: URLError(.networkConnectionLost))
        await screen.reveal()
        XCTAssertNil(screen.keyRevealSignInLine)
        XCTAssertNotNil(screen.passwordErrorMessage)

        // And the other way.
        page.password.set(reveal: claimsChallenge([LapsCredentialScopes.reveal]))
        await screen.reveal()
        XCTAssertNotNil(screen.credentialSignInLine)
        page.keys.set(reveal: URLError(.networkConnectionLost))
        await screen.revealBitLockerKey(key)
        XCTAssertNil(screen.credentialSignInLine)
        XCTAssertNotNil(screen.bitLockerRevealErrorMessage)
        nothingShownOrCharged(page.run, "challenges")
    }

    /// The rotation details' Sign in again is not a reveal's: a key reveal leaves it under the
    /// password, and its own shows under BitLocker beside it.
    func testAKeyRevealLeavesTheRotationDetailsSignInAgain() async {
        let page = switching(metadata: claimsChallenge([LapsCredentialScopes.metadataBasic]), password: nil,
                             key: claimsChallenge([LapsCredentialScopes.bitLockerKeys]))
        let screen = page.run.screen
        await screen.loadMetadata()
        XCTAssertTrue(screen.credentialSignIn.offer.isWaiting(on: DeviceDetailModel.metadataRead))

        await screen.revealBitLockerKey(key)
        XCTAssertEqual(screen.credentialSignInLine, SignInRenewal.needsRenewingLine, "the rotation details' stays")
        XCTAssertTrue(screen.credentialSignIn.offer.isWaiting(on: DeviceDetailModel.metadataRead))
        XCTAssertEqual(screen.keyRevealSignInLine, SignInRenewal.needsRenewingLine)
    }

    /// Hosts the page as the app shows it on an iPhone, tall enough for every section.
    private func host(_ view: DeviceDetailView) throws -> UIWindow {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: 400, height: 4000)
        window.traitOverrides.horizontalSizeClass = .compact
        window.rootViewController = UIHostingController(rootView: NavigationStack { view })
        window.isHidden = false
        window.layoutIfNeeded()
        return window
    }

    /// Runs `body` with the accessibility tree built, as VoiceOver would have it.
    private func withAccessibility(_ body: () async throws -> Void) async throws {
        let library = try XCTUnwrap(dlopen("/usr/lib/libAccessibility.dylib", RTLD_NOW), "libAccessibility")
        typealias Enabled = @convention(c) () -> Bool
        typealias SetEnabled = @convention(c) (Bool) -> Void
        let enabled = unsafeBitCast(try XCTUnwrap(dlsym(library, "_AXSApplicationAccessibilityEnabled")), to: Enabled.self)
        let setEnabled = unsafeBitCast(try XCTUnwrap(dlsym(library, "_AXSApplicationAccessibilitySetEnabled")), to: SetEnabled.self)
        let wasEnabled = enabled()
        setEnabled(true)
        defer { setEnabled(wasEnabled) }
        try await body()
    }

    /// The drawn labels with where each sits, once `wanted` shows, or after three seconds.
    private func drawn(in window: UIWindow, showing wanted: (String) -> Bool) async throws -> [(label: String, y: CGFloat)] {
        let root = try XCTUnwrap(window.rootViewController?.view)
        for _ in 0..<30 {
            root.setNeedsLayout()
            root.layoutIfNeeded()
            if placed(root).contains(where: { wanted($0.label) }) { break }
            try? await Task.sleep(for: .milliseconds(100))
        }
        return placed(root)
    }

    /// Every section a label equal to `text` is drawn in: "password" between the Local
    /// Administrator Password and BitLocker Recovery Keys headers, "keys" after the second,
    /// "above both" before the first. Empty when it is not drawn. A set: one control is
    /// read more than once, by its cell and by itself.
    private func sections(of text: String, in read: [(label: String, y: CGFloat)]) -> Set<String> {
        guard let password = read.first(where: { $0.label == "Local Administrator Password" })?.y,
              let keys = read.first(where: { $0.label == "BitLocker Recovery Keys" })?.y else { return ["headers not drawn"] }
        return Set(read.filter { $0.label == text }.map { at in
            if at.y > password && at.y < keys { return "password" }
            if at.y > keys { return "keys" }
            return "above both"
        })
    }

    /// I1d item 3, as the screen draws it: after a claims challenge on a key reveal, its line
    /// and Sign in again are drawn under BitLocker Recovery Keys and nowhere under the
    /// password; after one on a password reveal, under the password and nowhere under
    /// BitLocker.
    func testTheScreenDrawsEachRevealsSignInAgainInItsOwnSection() async throws {
        try await withAccessibility {
            let page = switching(password: claimsChallenge([LapsCredentialScopes.reveal]),
                                 key: claimsChallenge([LapsCredentialScopes.bitLockerKeys]))
            let window = try host(DeviceDetailView(model: page.run.screen))
            defer { window.isHidden = true }
            try? await Task.sleep(for: .seconds(1))
            let line = SignInRenewal.needsRenewingLine, button = "Sign in again"

            await page.run.screen.revealBitLockerKey(key)
            let afterKey = try await drawn(in: window) { $0 == line }
            XCTAssertEqual(sections(of: line, in: afterKey), ["keys"], "\(afterKey)")
            XCTAssertEqual(sections(of: button, in: afterKey), ["keys"], "\(afterKey)")

            await page.run.screen.reveal()
            let afterPassword = try await drawn(in: window) { [self] _ in
                sections(of: line, in: placed(window)) == ["password"]
            }
            XCTAssertEqual(sections(of: line, in: afterPassword), ["password"], "\(afterPassword)")
            XCTAssertEqual(sections(of: button, in: afterPassword), ["password"], "\(afterPassword)")
        }
    }

    /// I1d item 5 (I1c's review, R2-2): after a key reveal refused for want of a role, with
    /// role activation on, Activate your role is drawn under BitLocker Recovery Keys and not
    /// under the password; after a password reveal refused the same way, under the password.
    func testTheScreenDrawsActivateYourRoleUnderTheRefusedReveal() async throws {
        let was = AppSettings.shared.privilegedActivationEnabled
        AppSettings.shared.privilegedActivationEnabled = true
        defer { AppSettings.shared.privilegedActivationEnabled = was }
        try await withAccessibility {
            let page = switching(password: CredentialError.notAuthorized, key: CredentialError.notAuthorized)
            let sheet = {
                PrivilegedAccessView(deviceName: nil,
                                     loadEligible: { .success([]) },
                                     activate: { _, _, _, _, _ in .failure(.noEligibleAccess) },
                                     requestConsent: nil,
                                     policy: { _ in .unknown })
            }
            let window = try host(DeviceDetailView(model: page.run.screen, privilegedSheet: sheet, settings: .shared))
            defer { window.isHidden = true }
            try? await Task.sleep(for: .seconds(1))
            let activate = "Activate your role"

            await page.run.screen.revealBitLockerKey(key)
            XCTAssertTrue(page.run.screen.lastFailureWasMissingRole)
            let afterKey = try await drawn(in: window) { $0 == activate }
            XCTAssertEqual(sections(of: activate, in: afterKey), ["keys"], "\(afterKey)")

            await page.run.screen.reveal()
            let afterPassword = try await drawn(in: window) { [self] _ in
                sections(of: activate, in: placed(window)) == ["password"]
            }
            XCTAssertEqual(sections(of: activate, in: afterPassword), ["password"], "\(afterPassword)")
        }
    }

    /// I1d item 4 (I1c's review, R1-3): the key list's Ask for permission follows the
    /// reveal's rule. Where Microsoft's sign-in page could not be shown, or the ask dropped on
    /// the connection, it offers no approval link; a failure Microsoft gave unnamed still gets
    /// it, as before.
    func testTheKeyListsAskOffersNoLinkForAPageNotShownOrADroppedConnection() async {
        let dropped = AuthFailureDetail(step: .tokenInteractive, urlErrorCode: -1005)
        let cases: [(AuthError, AuthFailureDetail?, Bool)] = [
            (.signInPageNotShown, nil, false),
            (.underlying("MSAL error"), dropped, false),
            (.underlying("MSAL error -50000"), nil, true),
            (.consentRequired, consentRefused, true),
        ]
        for (error, detail, offered) in cases {
            let run = live(.interactionRequired, noting: nil)
            await run.screen.loadBitLockerKeys()
            XCTAssertTrue(run.screen.bitLockerListNeedsPermission, "\(error)")
            run.answer.set(error, noting: detail)
            await run.screen.askForBitLockerListPermission()
            XCTAssertNotNil(run.screen.bitLockerPermissionNote, "\(error)")
            XCTAssertEqual(run.screen.bitLockerApprovalURL != nil, offered, "\(error) \(String(describing: detail))")
            XCTAssertEqual(run.built.bitLocker, offered ? 1 : 0, "\(error)")
            XCTAssertTrue(run.screen.bitLockerListNeedsPermission, "\(error): still offers to ask")
        }
    }

    // MARK: - the key list's ask for a page not shown, the key's Sign in again, a Mac (I1e)

    /// I1e item 1: when Microsoft's sign-in page could not be shown, the key list's Ask for
    /// permission says so and how to go on, not to check the connection; a failure Microsoft
    /// gave unnamed keeps its line.
    func testTheKeyListsAskSaysAPageNotShownWasNotAskedAndOtherFailuresKeepTheirLine() async {
        let cases: [(AuthError, String)] = [
            (.signInPageNotShown,
             "TenantKeep couldn't open Microsoft's sign-in page, so permission wasn't asked for. Bring TenantKeep to the front and try again."),
            (.underlying("MSAL error -50000"), "Permission wasn't granted. Check your connection and try again."),
            (.noWriteApp, "Permission wasn't granted. Check your connection and try again."),
        ]
        for (error, expected) in cases {
            let run = live(.interactionRequired, noting: nil)
            await run.screen.loadBitLockerKeys()
            XCTAssertTrue(run.screen.bitLockerListNeedsPermission, "\(error)")
            run.answer.set(error, noting: nil)
            await run.screen.askForBitLockerListPermission()
            XCTAssertEqual(run.screen.bitLockerPermissionNote, expected, "\(error)")
            XCTAssertEqual(DeviceDetailModel.describeBitLockerPermission(error), expected, "\(error)")
        }
    }

    /// I1e item 2 (I1d's review, R1-1): the key reveal's own Sign in again, tapped while the
    /// rotation details also wait on a sign-in, makes the key reveal again from the meter and
    /// Face ID, and the one sign-in reads the rotation details again too: the key shows, one
    /// reveal is charged, and neither Sign in again is left on screen.
    func testTheKeyRevealsSignInAgainRevealsTheKeyAndReadsTheRotationDetailsAgain() async {
        let page = switching(metadata: claimsChallenge([LapsCredentialScopes.metadataBasic]), password: nil,
                             key: claimsChallenge([LapsCredentialScopes.bitLockerKeys]))
        let screen = page.run.screen
        await screen.loadMetadata()
        await screen.revealBitLockerKey(key)
        XCTAssertNotNil(screen.credentialSignInLine)
        XCTAssertNotNil(screen.keyRevealSignInLine)
        XCTAssertEqual(page.run.faceID.prompts.count, 1)
        XCTAssertEqual(page.password.metadataReads, 1)
        nothingShownOrCharged(page.run, "challenged")

        page.password.set(metadata: nil)
        page.keys.answerWithAKey()
        await screen.keyRevealSignIn.signIn()

        XCTAssertEqual(page.run.faceID.prompts.count, 2, "Face ID again, before the key")
        XCTAssertEqual(screen.revealedItem, .bitLockerKey(id: key.id))
        XCTAssertNotNil(screen.revealedBitLockerSecret)
        XCTAssertEqual(page.run.meter.remaining(isPro: false), 4, "one reveal charged")
        XCTAssertEqual(page.password.metadataReads, 2, "the rotation details read again by the same sign-in")
        XCTAssertNil(screen.keyRevealSignInLine)
        XCTAssertNil(screen.credentialSignInLine)
        XCTAssertFalse(screen.credentialSignIn.offer.isWaiting(on: DeviceDetailModel.metadataRead))
    }

    /// I1e item 3 (I1d's review, R1-2): on a Mac, the password reveal and the FileVault key
    /// reveal take each other's Sign in again away as they start, so one reveal's offer shows
    /// at a time, as a key reveal and the password do on Windows.
    func testOnAMacThePasswordAndFileVaultRevealsClearEachOthersSignInAgain() async {
        let password = SwitchingPassword(metadata: nil, reveal: claimsChallenge([LapsCredentialScopes.macOSReveal]),
                                         platform: .macOS)
        let vault = SwitchingFileVault(reveal: claimsChallenge([LapsCredentialScopes.fileVaultKey]))
        let faceID = StandInFaceID()
        let screen = DeviceDetailModel(
            device: mac,
            provider: password,
            bitLocker: SwitchingBitLocker(reveal: nil),
            isDemo: false,
            meter: RevealMeter(policy: RevealAllowancePolicy(freeRevealsPerWindow: 5), store: InMemoryRevealLedgerStore()),
            fileVault: vault,
            fileVaultRevealEnabled: { true },
            gateAvailability: { .biometricsAvailable(kind: .faceID) },
            authenticate: { faceID.authenticate($0) })

        await screen.revealFileVaultKey()
        XCTAssertEqual(screen.fileVaultSignIn.offer.line, SignInRenewal.needsRenewingLine)
        XCTAssertNil(screen.credentialSignInLine)

        await screen.reveal()
        XCTAssertEqual(screen.credentialSignInLine, SignInRenewal.needsRenewingLine)
        XCTAssertNil(screen.fileVaultSignIn.offer.line, "the FileVault reveal's Sign in again is gone")
        XCTAssertFalse(screen.fileVaultSignIn.offer.metChallenge)

        await screen.revealFileVaultKey()
        XCTAssertEqual(screen.fileVaultSignIn.offer.line, SignInRenewal.needsRenewingLine)
        XCTAssertNil(screen.credentialSignInLine, "the password reveal's Sign in again is gone")
        XCTAssertFalse(screen.credentialSignIn.offer.metChallenge)

        // It goes when the other reveal starts, whatever that reveal's own answer is.
        password.set(reveal: URLError(.networkConnectionLost))
        await screen.reveal()
        XCTAssertNil(screen.fileVaultSignIn.offer.line)
        password.set(reveal: claimsChallenge([LapsCredentialScopes.macOSReveal]))
        await screen.reveal()
        XCTAssertNotNil(screen.credentialSignInLine)
        vault.set(reveal: URLError(.networkConnectionLost))
        await screen.revealFileVaultKey()
        XCTAssertNil(screen.credentialSignInLine)
        XCTAssertNotNil(screen.fileVaultError)
    }
}

/// A password reader whose rotation details and reveal answers change between taps.
private final class SwitchingPassword: LocalAdminCredentialProviding, @unchecked Sendable {
    let platform: DevicePlatform
    let capabilities = CredentialCapabilities(supportsMetadata: true, supportsReveal: true, usesBetaAPI: false,
                                              offersPortalHandoff: false, unavailabilityReason: nil)
    let metadataScopes = [LapsCredentialScopes.metadataBasic]
    let revealScopes = [LapsCredentialScopes.reveal]
    private let lock = NSLock()
    private var metadataError: Error?
    private var revealError: Error?
    private var metadataCount = 0
    init(metadata: Error?, reveal: Error?, platform: DevicePlatform = .windows) {
        metadataError = metadata; revealError = reveal; self.platform = platform
    }
    func set(reveal error: Error?) { lock.withLock { revealError = error } }
    func set(metadata error: Error?) { lock.withLock { metadataError = error } }
    /// How many times the rotation details were read.
    var metadataReads: Int { lock.withLock { metadataCount } }

    func metadata(for target: DeviceCredentialTarget) async throws -> CredentialMetadata {
        if let error = lock.withLock({ metadataCount += 1; return metadataError }) { throw error }
        return CredentialMetadata(lastBackupDateTime: nil, lastRotationDateTime: nil)
    }
    func reveal(for target: DeviceCredentialTarget) async throws -> RevealedCredential {
        if let error = lock.withLock({ revealError }) { throw error }
        XCTFail("every reveal here is refused")
        throw CredentialError.notAuthorized
    }
    func portalURL(for target: DeviceCredentialTarget) -> URL? { nil }
}

/// A BitLocker reader whose key reveal answer changes between taps. The list has one key.
private final class SwitchingBitLocker: BitLockerKeyProviding, @unchecked Sendable {
    let listScopes = [LapsCredentialScopes.bitLockerKeysBasic]
    let revealScopes = [LapsCredentialScopes.bitLockerKeys]
    private let lock = NSLock()
    private var revealError: Error?
    private var answers = false
    init(reveal: Error?) { revealError = reveal }
    func set(reveal error: Error?) { lock.withLock { revealError = error } }
    /// From now on, a reveal with no error answers with a key.
    func answerWithAKey() { lock.withLock { answers = true; revealError = nil } }

    func keys(forEntraDeviceId entraDeviceId: String) async throws -> [BitLockerKeyInfo] { [key] }
    func requestListPermission() async throws {}
    func reveal(keyId: String, info: BitLockerKeyInfo) async throws -> RevealedRecoveryKey {
        let (error, answers) = lock.withLock { (revealError, self.answers) }
        if let error { throw error }
        guard answers else {
            XCTFail("every reveal here is refused")
            throw CredentialError.notAuthorized
        }
        return RevealedRecoveryKey(info: info, secret: SensitiveValue(bytes: Array("111111-222222".utf8), encoding: .utf8))
    }
}

/// A Mac's FileVault key reader whose answer changes between taps. Every answer is a refusal.
private final class SwitchingFileVault: FileVaultKeyProviding, @unchecked Sendable {
    let revealScopes = [LapsCredentialScopes.fileVaultKey]
    private let lock = NSLock()
    private var revealError: Error
    init(reveal: Error) { revealError = reveal }
    func set(reveal error: Error) { lock.withLock { revealError = error } }
    func reveal(for target: DeviceCredentialTarget) async throws -> SensitiveValue {
        throw lock.withLock { revealError }
    }
}
