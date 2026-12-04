import Foundation
import AuthKit

// FileVault personal recovery keys for Macs, item 9a of 2.1 (V2.1-ITEM9-PLANS.md in the
// private repo).
//
//     GET /beta/deviceManagement/managedDevices/{id}/getFileVaultKey
//
// Seen on 2026-12-03 against a Mac enrolled through Automated Device Enrollment: 200 with
// { "@odata.context": "...", "value": "XXXX-XXXX-XXXX-XXXX-XXXX-XXXX" }, a 29-character key.
// The parser also takes a bare JSON string. Not yet seen: the answer without an Intune role
// that can view keys (expected 403) and for a Mac with no escrowed key (404 or an empty 200).
//
// The same permission and the same switch as the Mac password reveal: Microsoft files both
// under DeviceManagementManagedDevices.PrivilegedOperations.All, which lives in the device
// actions registration. No list or existence call: the function returns the key itself, and
// Intune records every call, so it is made only when someone asks to see the key.
//
// Same rules as the other credential reads: ephemeral session, JSONSerialization (no Codable
// model ever holds the key), the bytes straight into SensitiveValue, nothing logged. The
// caller passes the meter check and the biometric gate before calling `reveal(for:)`.

/// Reveals a Mac's FileVault personal recovery key.
public protocol FileVaultKeyProviding: Sendable {
    /// Graph scopes the reveal needs. The same as the Mac password reveal's.
    var revealScopes: [String] { get }

    /// Retrieves the key. Caller MUST have passed the biometric gate first. Throws
    /// `CredentialError.unsupportedOnPlatform` while the Settings switch is off, before any
    /// token request.
    func reveal(for target: DeviceCredentialTarget) async throws -> SensitiveValue
}

public struct FileVaultKeyService: FileVaultKeyProviding {
    public let revealScopes = [LapsCredentialScopes.fileVaultKey]

    /// User-facing copy for the switch being off: what happened and the next step.
    static let revealOffReason =
        "Revealing FileVault recovery keys is off. Turn it on in Settings, Actions and Permissions. "
        + "You can also open this Mac in Intune to view the key there."

    private let auth: AuthManaging
    private let session: URLSession
    private let revealEnabled: @Sendable () -> Bool

    /// `revealEnabled` is the Settings switch. Defaults to off, so anything built without it
    /// cannot reveal a key by accident.
    public init(auth: AuthManaging, revealEnabled: @escaping @Sendable () -> Bool = { false }) {
        self.init(auth: auth, revealEnabled: revealEnabled, session: GraphHTTP.makeSession())
    }

    /// For this module's tests only, which answer the requests themselves. Internal, so
    /// nothing outside CredentialKit can hand a credential read a session of its own.
    init(auth: AuthManaging, revealEnabled: @escaping @Sendable () -> Bool, session: URLSession) {
        self.auth = auth
        self.session = session
        self.revealEnabled = revealEnabled
    }

    public func reveal(for target: DeviceCredentialTarget) async throws -> SensitiveValue {
        // Checked here as well as by the app: the switch is the only thing standing in front
        // of a beta function that returns a secret.
        guard revealEnabled() else {
            throw CredentialError.unsupportedOnPlatform(platform: .macOS, reason: Self.revealOffReason)
        }
        guard target.platform == .macOS else {
            throw CredentialError.unsupportedOnPlatform(
                platform: target.platform, reason: "FileVault recovery keys exist only for Macs.")
        }
        guard let managedDeviceId = target.managedDeviceId, !managedDeviceId.isEmpty else {
            throw CredentialError.missingIdentifier("Intune managed device ID is required for macOS.")
        }
        // allowInteractive: true so a first reveal can still prompt consent if the switch's
        // own prompt was skipped (another organization, a revoked grant).
        let token = try await auth.token(scopes: revealScopes, allowInteractive: true)
        var req = URLRequest(url: GraphHTTP.url(
            version: "beta",
            path: "/deviceManagement/managedDevices/\(managedDeviceId)/getFileVaultKey"))
        req.setValue("Bearer \(token)", forHTTPHeaderField: "Authorization")
        req.setValue("application/json", forHTTPHeaderField: "Accept")

        let (data, response) = try await session.data(for: req)
        try GraphHTTP.validateRead(response, scopes: revealScopes, auth: auth)
        return try Self.key(from: data)
    }

    /// Parses the function's answer. Static and pure so every branch is tested without a
    /// tenant.
    ///
    /// Takes `{ "value": "..." }`, as seen, or a bare JSON string. A missing, null, empty or
    /// whitespace-only value, or an empty body, is `emptyCredentialSet`: Intune holds no key
    /// for this Mac.
    /// Anything else is `decodeFailure`, which carries nothing from the body.
    static func key(from data: Data) throws -> SensitiveValue {
        if data.allSatisfy({ $0 == 0x20 || $0 == 0x09 || $0 == 0x0A || $0 == 0x0D }) {
            throw CredentialError.emptyCredentialSet
        }
        // try? on purpose: the error JSONSerialization throws is replaced, so nothing it says
        // about the body travels further.
        guard let root = try? JSONSerialization.jsonObject(with: data, options: [.fragmentsAllowed]) else {
            throw CredentialError.decodeFailure
        }
        let key: String
        if let object = root as? [String: Any] {
            if object["value"] == nil || object["value"] is NSNull {
                throw CredentialError.emptyCredentialSet
            }
            guard let value = object["value"] as? String else { throw CredentialError.decodeFailure }
            key = value
        } else if let bare = root as? String {
            key = bare
        } else if root is NSNull {
            throw CredentialError.emptyCredentialSet
        } else {
            throw CredentialError.decodeFailure
        }
        // A recovery key is letters, digits and dashes, so a value of only whitespace is no
        // key. MacOSLapsProvider keeps such a value, because a password may hold spaces.
        guard !key.allSatisfy(\.isWhitespace) else { throw CredentialError.emptyCredentialSet }
        return SensitiveValue(bytes: Array(key.utf8), encoding: .utf8)
    }
}

// MARK: - demo

/// Demo double. The key has the real shape, six groups of four separated by dashes, but the
/// first group is DEMO and every other group is one repeated character, so no one can take it
/// for a real key. The same Mac shows the same key every time.
public struct DemoFileVaultKeyService: FileVaultKeyProviding {
    public let revealScopes: [String] = []
    public let isDemo = true

    private let latency: Duration
    private let revealEnabled: @Sendable () -> Bool

    /// `revealEnabled` is the Settings switch, as `DemoLapsProvider`'s Mac reveal takes it.
    public init(latency: Duration = .milliseconds(500), revealEnabled: Bool = false) {
        self.init(latency: latency, revealEnabled: { revealEnabled })
    }

    /// The Settings switch read at each reveal, as the live service reads it, so a switch
    /// turned on or off after the device page was built is the one that counts.
    public init(latency: Duration = .milliseconds(500), revealEnabled: @escaping @Sendable () -> Bool) {
        self.latency = latency
        self.revealEnabled = revealEnabled
    }

    public func reveal(for target: DeviceCredentialTarget) async throws -> SensitiveValue {
        guard revealEnabled() else {
            throw CredentialError.unsupportedOnPlatform(platform: .macOS, reason: FileVaultKeyService.revealOffReason)
        }
        try await Task.sleep(for: latency)
        let fake = Self.demoKey(for: target.managedDeviceId ?? "")
        return SensitiveValue(bytes: Array(fake.utf8), encoding: .utf8)
    }

    /// DEMO and five groups of one repeated letter or digit, from the device's identifier.
    static func demoKey(for managedDeviceId: String) -> String {
        let alphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
        let digest = demoStableHash(managedDeviceId)
        let groups = (0..<5).map { i in
            String(repeating: String(alphabet[Int((digest >> (UInt64(i) * 5)) % UInt64(alphabet.count))]), count: 4)
        }
        return (["DEMO"] + groups).joined(separator: "-")
    }
}
