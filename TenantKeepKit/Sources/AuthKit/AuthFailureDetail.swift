import Foundation

// Build Spec, structured auth failure detail for the support report.
//
// Why this exists: a device-only sign-in failure surfaced as "check your
// connection". Diagnosing it took a cable, Xcode and Console.app; the MSAL log named the
// cause in one line. A customer hitting the same thing has none of those, and the support
// report gave them nothing to send. This type is what the report was missing.
//
// Why it is shaped like this: the obvious fix, put the error description in the report, is
// the one thing that must not happen. MSAL error descriptions can carry the URL that failed,
// and a broker redirect URL can carry an authorization code. So this is an ALLOWLIST: every
// field is a number, a bool, or a string that has been checked against a fixed shape.
// There is no description field, and there must never be one.
//
// AuthKit is protocols and plain types only, so this lives here and both AuthKitMSAL (which
// fills it in) and the app (which records it) can see it without a new module dependency.

/// Which auth step failed.
public enum AuthStep: String, Sendable, Codable, Equatable {
    case signIn
    case tokenSilent
    case tokenInteractive
}

/// What a failed MSAL call is willing to tell support. Every field allowlisted.
public struct AuthFailureDetail: Sendable, Equatable, Codable {
    public let step: AuthStep
    /// `NSError.code` from the MSAL error domain. A number; carries nothing.
    public let msalErrorCode: Int?
    /// Entra's own code, e.g. `AADSTS50076`. Extracted from the error text by shape and
    /// stored WITHOUT the text around it. This is the field Microsoft support asks for.
    public let aadErrorCode: String?
    /// OAuth error string, e.g. `invalid_grant`. Fixed vocabulary, checked by shape.
    public let oauthError: String?
    /// Entra correlation ID for the request. A GUID. Identifies a request, not a person.
    public let correlationId: String?
    /// HTTP status of the token endpoint response, when there was one.
    public let httpStatus: Int?
    /// Whether the Microsoft Authenticator broker ANSWERED the request. The broker
    /// failure was a broker-path bug, and knowing which path was taken is half the diagnosis.
    ///
    /// Answered, not opened. MSAL sets `MSALBrokerVersionKey` only on a response that came
    /// back through the broker, so launching Authenticator and abandoning it reads as
    /// `false` in practice. There is no signal for "opened", and the
    /// report label says `broker-responded` so nobody reads more into it than it knows.
    public let brokerInvolved: Bool?
    /// The URL system's code when the failure was a network one: the error's own in
    /// `NSURLErrorDomain`, or the first such code down its chain of underlying errors
    /// (`urlErrorCode(domain:code:userInfo:)`). A number in `urlErrorCodeRange` and nothing
    /// else: never the failing URL or the description. Added because a dropped connection
    /// during sign-in or a tenant switch was recorded as unknown with no number at all.
    public let urlErrorCode: Int?

    public init(
        step: AuthStep,
        msalErrorCode: Int? = nil,
        aadErrorCode: String? = nil,
        oauthError: String? = nil,
        correlationId: String? = nil,
        httpStatus: Int? = nil,
        brokerInvolved: Bool? = nil,
        urlErrorCode: Int? = nil
    ) {
        self.step = step
        self.msalErrorCode = msalErrorCode
        self.aadErrorCode = Self.sanitizedAADCode(aadErrorCode)
        self.oauthError = Self.sanitizedOAuthError(oauthError)
        self.correlationId = Self.sanitizedGUID(correlationId)
        self.httpStatus = httpStatus
        self.brokerInvolved = brokerInvolved
        self.urlErrorCode = urlErrorCode.flatMap { Self.urlErrorCodeRange.contains($0) ? $0 : nil }
    }

    // MARK: - the URL system's code

    /// The range `NSURLErrorDomain` uses, the same range `DiagnosticEvent` accepts. AuthKit
    /// cannot see DiagnosticsKit, so the range is written here too.
    public static let urlErrorCodeRange: ClosedRange<Int> = -3999...(-1)

    /// How far down a chain of underlying errors the URL system's code is looked for. MSAL
    /// converts each underlying error in turn (`MSALErrorConverter`), so a network failure can
    /// sit more than one level down; a few levels is all MSAL builds.
    static let underlyingDepth = 4

    /// The URL system's code for an error given by its parts: its own code when its domain
    /// is `NSURLErrorDomain`, otherwise the first `NSURLErrorDomain` code down the chain of
    /// `NSUnderlyingErrorKey` errors, at most `underlyingDepth` levels. Nil for anything
    /// else, and for a code outside `urlErrorCodeRange`. Reads the domain, the code and that
    /// one key, and nothing else: no description, no failing URL.
    ///
    /// MSAL hands a plain network failure up as the `NSURLErrorDomain` error itself, so the
    /// top level is read first; an error MSAL wrapped carries it as an underlying error. A
    /// pure function over the error's parts so a test can run it on macOS, where the sign-in
    /// manager compiles to nothing that calls it.
    public static func urlErrorCode(domain: String, code: Int, userInfo: [String: Any]) -> Int? {
        var domain = domain, code = code, userInfo = userInfo
        for _ in 0...underlyingDepth {
            if domain == NSURLErrorDomain {
                return urlErrorCodeRange.contains(code) ? code : nil
            }
            guard let next = userInfo[NSUnderlyingErrorKey] as? NSError else { return nil }
            domain = next.domain
            code = next.code
            userInfo = next.userInfo
        }
        return nil
    }

    /// `urlErrorCode(domain:code:userInfo:)` for an error.
    public static func urlErrorCode(of error: Error?) -> Int? {
        guard let error = error as NSError? else { return nil }
        return urlErrorCode(domain: error.domain, code: error.code, userInfo: error.userInfo)
    }

    // MARK: - allowlist shapes

    /// Finds an `AADSTS` code inside arbitrary text and returns ONLY the code. The text is
    /// discarded. This is how an error description contributes to the report without the
    /// description itself ever being stored.
    public static func extractAADCode(from text: String?) -> String? {
        guard let text,
              let range = text.range(of: "AADSTS[0-9]{4,8}", options: .regularExpression)
        else { return nil }
        return String(text[range])
    }

    static func sanitizedAADCode(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return t.range(of: "^AADSTS[0-9]{4,8}$", options: .regularExpression) != nil ? t : nil
    }

    /// RFC 6749 error strings are lowercase words and underscores. Anything else is not
    /// an OAuth error and is dropped.
    static func sanitizedOAuthError(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        return t.range(of: "^[a-z_]{3,40}$", options: .regularExpression) != nil ? t : nil
    }

    static func sanitizedGUID(_ raw: String?) -> String? {
        guard let raw else { return nil }
        let t = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        let pattern = "^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
        return t.range(of: pattern, options: .regularExpression) != nil ? t.lowercased() : nil
    }

    /// The report fragment. Fixed keys, allowlisted values, nothing else.
    public var reportFragment: String {
        var parts: [String] = ["auth=\(step.rawValue)"]
        if let msalErrorCode { parts.append("msal=\(msalErrorCode)") }
        if let aadErrorCode { parts.append("aad=\(aadErrorCode)") }
        if let oauthError { parts.append("oauth=\(oauthError)") }
        if let httpStatus { parts.append("http=\(httpStatus)") }
        if let brokerInvolved { parts.append("broker-responded=\(brokerInvolved ? "yes" : "no")") }
        if let urlErrorCode { parts.append("urlError=\(urlErrorCode)") }
        if let correlationId { parts.append("correlation-id=\(correlationId)") }
        return parts.joined(separator: "  ")
    }
}
