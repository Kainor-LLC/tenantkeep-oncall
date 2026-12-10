import Foundation
import DeviceCheck

// App Attest for Send Feedback. The feedback service takes requests only from Kainor's apps
// and checks it with Apple's App Attest (`feedback/README.md`, "App Attest"): once per
// install the app attests a key over a challenge from the service, then every call carries an
// assertion over that call. Behind a protocol so the tests can run the whole exchange; the
// real one is `DCAppAttestService`, which a test cannot reach (the simulator does not support
// it, and a real attestation needs Apple's servers).

public enum FeedbackAttestError: Error, Equatable {
    /// The key is unknown to App Attest or cannot be used again (an app that was deleted and
    /// installed again keeps its Keychain item but not its key; a key already attested).
    case invalidKey
    /// Apple's server could not be reached.
    case unavailable
    /// Any other refusal.
    case failed
}

public protocol FeedbackAttesting: Sendable {
    var isSupported: Bool { get }
    func generateKey() async throws -> String
    func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data
    func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data
}

/// `DCAppAttestService`. Not run by any test.
public struct DeviceAppAttest: FeedbackAttesting {
    public init() {}

    public var isSupported: Bool { DCAppAttestService.shared.isSupported }

    public func generateKey() async throws -> String {
        do { return try await DCAppAttestService.shared.generateKey() } catch { throw Self.mapped(error) }
    }

    public func attestKey(_ keyId: String, clientDataHash: Data) async throws -> Data {
        do { return try await DCAppAttestService.shared.attestKey(keyId, clientDataHash: clientDataHash) } catch { throw Self.mapped(error) }
    }

    public func generateAssertion(_ keyId: String, clientDataHash: Data) async throws -> Data {
        do { return try await DCAppAttestService.shared.generateAssertion(keyId, clientDataHash: clientDataHash) } catch { throw Self.mapped(error) }
    }

    public static func mapped(_ error: Error) -> FeedbackAttestError {
        guard let dc = error as? DCError else { return .failed }
        switch dc.code {
        case .invalidKey: return .invalidKey
        case .serverUnavailable: return .unavailable
        default: return .failed
        }
    }
}
