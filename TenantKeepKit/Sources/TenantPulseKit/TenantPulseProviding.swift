import Foundation
import AuthKit

// The seam between the Tenant pulse screen and Microsoft Graph. Four calls, one per card,
// so the screen can render whatever came back and say what did not.

public protocol TenantPulseProviding: Sendable {
    func health() async throws -> ServiceHealthReport
    /// Messages worth showing, already filtered and ordered.
    func messages() async throws -> [ServiceMessage]
    /// Everything with an end date, across app registrations, SAML apps, the Apple push
    /// certificate and VPP tokens. The caller applies the window.
    func expiringItems() async throws -> [ExpiringItem]
    func secureScore() async throws -> SecureScoreSummary?
    /// The latest `snapshots` days only, for a caller that shows the latest score or
    /// yesterday's change.
    func secureScore(snapshots: Int) async throws -> SecureScoreSummary?
}

extension TenantPulseProviding {
    public func secureScore(snapshots: Int) async throws -> SecureScoreSummary? {
        try await secureScore()
    }
}

public enum TenantPulseError: Error, Sendable, Equatable, SignInRenewalCarrying, SessionEndCarrying {
    case consentRequired
    /// Microsoft ended the session (`GraphError.sessionEnded`): the screen says so, with
    /// where it was heard, and offers the sign-in (M4). Not a permission.
    case sessionEnded(SessionEndHeard)
    /// A read refused with a claims challenge: the screen offers Sign in again.
    case signInRenewal(SignInRenewal)
    case notAuthorized
    case throttled(retryAfter: TimeInterval?)
    case serviceUnavailable(status: Int)
    case transport(status: Int)
    case decodeFailure
    case cancelled
    /// The sign-in answered for another account and was refused (`GraphError.differentAccount`).
    /// Nothing was read. Recorded as a tenant mismatch; until loop task 43 it was `cancelled`.
    case differentAccount

    public init(_ error: GraphError) {
        switch error {
        case .consentRequired:                self = .consentRequired
        case .sessionEnded(let heard):        self = .sessionEnded(heard)
        case .signInRenewal(let renewal):     self = .signInRenewal(renewal)
        case .notAuthorized:                  self = .notAuthorized
        // A read's 401 without a claims challenge: the account cannot read this.
        case .unauthorized:                   self = .notAuthorized
        case .notFound:                       self = .transport(status: 404)
        case .badRequest:                     self = .transport(status: 400)
        case .throttled(let retryAfter):      self = .throttled(retryAfter: retryAfter)
        case .serviceUnavailable(let status): self = .serviceUnavailable(status: status)
        case .transport(let status):          self = .transport(status: status)
        case .decodeFailure:                  self = .decodeFailure
        case .cancelled:                      self = .cancelled
        case .differentAccount:                self = .differentAccount
        }
    }

    public var signInRenewal: SignInRenewal? {
        if case .signInRenewal(let renewal) = self { return renewal }
        return nil
    }

    public var sessionEndHeard: SessionEndHeard? {
        if case .sessionEnded(let heard) = self { return heard }
        return nil
    }
}

/// The delegated scopes this module asks for, verified against the Graph reference on
/// 2026-10-25. Spec section 5.
public enum TenantPulseScopes {
    /// healthOverviews and issues.
    public static let health = "ServiceHealth.Read.All"
    /// Message Center.
    public static let messages = "ServiceMessage.Read.All"
    /// App registrations and service principals, with their credentials.
    public static let applications = "Application.Read.All"
    /// The Apple push certificate and VPP tokens. The token list also accepts
    /// DeviceManagementApps.Read.All; this one covers both calls, so it is the one asked for.
    public static let deviceConfig = "DeviceManagementServiceConfig.Read.All"
    /// Secure Score.
    public static let security = "SecurityEvents.Read.All"

    /// Requested when the module is first opened.
    public static let module = [health, messages, applications, deviceConfig, security]
}
