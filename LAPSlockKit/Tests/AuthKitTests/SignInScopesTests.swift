import XCTest
@testable import AuthKit

/// The one list of what every sign-in asks for. AuthKitMSAL signs in, restores and checks the
/// session with it, and CredentialKit's `signInBaseline` is it (pinned in CredentialKitTests).
final class SignInScopesTests: XCTestCase {

    /// Exactly these three. The restore asks for them silently and drops the session when
    /// that fails, so anything added here signs out everyone in an organization that has not
    /// granted it, at their next launch.
    func testTheSignInAsksForExactlyTheseThree() {
        XCTAssertEqual(SignInScopes.all, [
            "DeviceManagementManagedDevices.Read.All",
            "Device.Read.All",
            "DeviceLocalCredential.ReadBasic.All"
        ])
    }

    /// The BitLocker list permission is asked for on a device's screen, never here.
    func testTheSignInAsksForNoBitLockerPermission() {
        XCTAssertFalse(SignInScopes.all.contains { $0.lowercased().hasPrefix("bitlockerkey.") })
    }

    /// The sign-in is the read registration's, which cannot write.
    func testTheSignInGoesThroughTheReadRegistration() throws {
        XCTAssertEqual(try ScopeRouter.registration(for: SignInScopes.all), .read)
    }
}
