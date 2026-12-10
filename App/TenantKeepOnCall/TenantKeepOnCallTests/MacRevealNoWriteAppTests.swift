import XCTest
import AuthKit
import CredentialKit
import InventoryKit
import LicensingKit
import PlatformSecurity
@testable import TenantKeepOnCall

// A5d item 4: under an organization's own app registrations that name no write app, a Mac's
// password and FileVault key reveals have no app to ask their permission through, and the
// sign-in manager refuses the token with `AuthError.noWriteApp`. The device screen says so in
// plain words, the Mac menu bar app's, not "Microsoft stopped the sign-in", since Microsoft was
// never asked. These run the screen's model over the real Mac reveal readers (`MacOSLapsProvider`,
// `FileVaultKeyService`), whose token request is refused as the sign-in manager refuses it.
//
// What no test here reaches: `MSALAuthManager.application(for:)` throwing `AuthError.noWriteApp`
// for a write registration the configuration does not resolve. That is inside `#if os(iOS)`
// with MSAL, which no test runs.

/// The sign-in manager under a configuration with no write app: every token is refused as
/// `MSALAuthManager` refuses one through a write registration it cannot resolve.
private final class NoWriteAppAuth: AuthManaging, @unchecked Sendable {
    let refusal: AuthError
    private let lock = NSLock()
    private var asked = 0
    init(_ refusal: AuthError = .noWriteApp) { self.refusal = refusal }
    var tokens: Int { lock.withLock { asked } }
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        lock.withLock { asked += 1 }
        throw refusal
    }
    func signIn() async throws -> AdminAccount { throw AuthError.noAccount }
    func signOut(account: AdminAccount) async throws {}
}

@MainActor
final class MacRevealNoWriteAppTests: XCTestCase {
    private var mac: ManagedDeviceSummary {
        DemoInventoryProvider.fleet.first { $0.platform == .macOS }!
    }

    private func meter() -> RevealMeter {
        RevealMeter(policy: RevealAllowancePolicy(freeRevealsPerWindow: 5), store: InMemoryRevealLedgerStore())
    }

    private func screen(_ auth: NoWriteAppAuth, meter: RevealMeter) -> DeviceDetailModel {
        DeviceDetailModel(
            device: mac,
            provider: MacOSLapsProvider(auth: auth, revealEnabled: { true }),
            bitLocker: DemoBitLockerService(latency: .milliseconds(1)),
            isDemo: false,
            meter: meter,
            fileVault: FileVaultKeyService(auth: auth, revealEnabled: { true }),
            fileVaultRevealEnabled: { true },
            gateAvailability: { .biometricsAvailable(kind: .faceID) },
            authenticate: { _ in .authenticated })
    }

    func testAMacPasswordRevealWithNoWriteAppSaysSoAndChargesNothing() async {
        let auth = NoWriteAppAuth()
        let meter = meter()
        let screen = screen(auth, meter: meter)
        await screen.reveal()
        XCTAssertEqual(auth.tokens, 1, "the reveal asked for its token")
        XCTAssertEqual(screen.errorMessage,
                       "Your organization's app registrations for TenantKeep have no write app, so the password wasn't shown. Your organization can add one.")
        XCTAssertNil(screen.revealedSecret)
        XCTAssertEqual(meter.remaining(isPro: false), 5, "nothing charged")
    }

    func testAFileVaultKeyRevealWithNoWriteAppSaysSoAndChargesNothing() async {
        let auth = NoWriteAppAuth()
        let meter = meter()
        let screen = screen(auth, meter: meter)
        await screen.revealFileVaultKey()
        XCTAssertEqual(auth.tokens, 1, "the reveal asked for its token")
        XCTAssertEqual(screen.fileVaultError,
                       "Your organization's app registrations for TenantKeep have no write app, so the recovery key wasn't shown. Your organization can add one.")
        XCTAssertNil(screen.revealedFileVaultSecret)
        XCTAssertEqual(meter.remaining(isPro: false), 5, "nothing charged")
    }

    /// The words are the plain line, never Microsoft's, and never the unchecked write app's,
    /// which tells the person to sign out and in again once the app is added.
    func testTheLineIsNeitherMicrosoftsNorTheUncheckedWriteApps() {
        for said in [DeviceDetailModel.describe(AuthError.noWriteApp, platform: .macOS),
                     DeviceDetailModel.describeFileVaultReveal(AuthError.noWriteApp)] {
            XCTAssertFalse(said.contains("Microsoft stopped the sign-in"), said)
            XCTAssertFalse(said.hasPrefix(RegistrationCheckResult.writeAppNotSetUpLine), said)
            XCTAssertFalse(said.contains("\u{2014}"), "no em dash")
        }
    }

    /// Any other failure the sign-in library reports keeps Microsoft's line.
    func testAnotherSignInFailureKeepsMicrosoftsLine() async {
        let auth = NoWriteAppAuth(.underlying("library"))
        let screen = screen(auth, meter: meter())
        await screen.reveal()
        XCTAssertTrue(screen.errorMessage?.hasPrefix("Microsoft stopped the sign-in for the password") ?? false,
                      screen.errorMessage ?? "nil")
    }
}
