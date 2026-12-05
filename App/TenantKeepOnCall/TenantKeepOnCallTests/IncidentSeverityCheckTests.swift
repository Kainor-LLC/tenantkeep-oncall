import XCTest
import AuthKit
import NotificationsKit
@testable import TenantKeepOnCall

// The background check follows the organization's incident severity choice (V2.1-PLAN.md,
// item 16). These run `AlertSources.keys(for: .securityIncident)`, the read the background
// run makes for that kind, against a stand-in Graph that keeps every request. What they do
// not reach: `AlertsRunner.run` itself, which needs a restored MSAL session; it builds the
// sources from each organization's preferences (`sources(for:)`) and passes the same choice
// to the planner, whose words are run in NotificationsKit's tests.

/// Every token request answers.
private final class AnyToken: AuthManaging, @unchecked Sendable {
    var currentAccount: AdminAccount? {
        get async { AdminAccount(id: "acct", tenantId: "tenant-1", username: "tech@example.com", objectId: "oid-1") }
    }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

/// Microsoft Graph's incidents, stood in for: every incident of every severity and status,
/// or only the high ones, or only the high and medium ones, as Graph answers the filter.
private final class IncidentsGraph: URLProtocol {
    nonisolated(unsafe) static var kept: [String] = []
    static let lock = NSLock()

    static var addresses: [String] { lock.withLock { kept } }
    static func reset() { lock.withLock { kept = [] } }

    static let incidents: [(id: String, severity: String, status: String)] = [
        ("high-open", "high", "active"),
        ("high-resolved", "high", "resolved"),
        ("medium-open", "medium", "inProgress"),
        ("medium-resolved", "medium", "resolved"),
        ("low-open", "low", "active"),
        ("informational-open", "informational", "active"),
    ]

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let address = request.url?.absoluteString.removingPercentEncoding ?? ""
        Self.lock.withLock { Self.kept.append(address) }
        let highAndMedium = address.contains("(severity eq 'medium' or severity eq 'high')")
        let highOnly = !highAndMedium && address.contains("severity eq 'high'")
        let value = Self.incidents
            .filter { incident in
                if highAndMedium { return incident.severity == "high" || incident.severity == "medium" }
                if highOnly { return incident.severity == "high" }
                return true
            }
            .map { ["id": $0.id, "severity": $0.severity, "status": $0.status] }
        let data = (try? JSONSerialization.data(withJSONObject: ["value": value])) ?? Data()
        let response = HTTPURLResponse(url: request.url!, statusCode: 200, httpVersion: nil,
                                       headerFields: ["Content-Type": "application/json"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: data)
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}

    static func session() -> URLSession {
        let configuration = URLSessionConfiguration.ephemeral
        configuration.protocolClasses = [IncidentsGraph.self]
        return URLSession(configuration: configuration)
    }
}

final class IncidentSeverityCheckTests: XCTestCase {

    private func sources(_ choice: IncidentSeverityChoice) -> AlertSources {
        AlertSources(graph: GraphClient(auth: AnyToken(), session: IncidentsGraph.session(), retryPolicy: .none),
                     breakGlassUPNs: [], incidentSeverity: choice)
    }

    /// High only, the default: Graph is asked for high alone, as before, and only open high
    /// incidents are keys.
    func testHighOnlyKeepsOpenHighIncidents() async throws {
        IncidentsGraph.reset()
        let keys = await sources(.highOnly).keys(for: .securityIncident)
        XCTAssertEqual(keys, ["high-open"])
        XCTAssertEqual(IncidentsGraph.addresses.count, 1)
        let address = try XCTUnwrap(IncidentsGraph.addresses.first)
        XCTAssertTrue(address.contains("severity eq 'high'"), address)
        XCTAssertFalse(address.contains("severity eq 'medium'"), address)
    }

    /// High and medium: Graph is asked for the two severities alone, so low and
    /// informational incidents cannot fill the pages it reads and push an open high one
    /// out (review R1-1). Open high and medium incidents are keys; closed ones are not.
    func testHighAndMediumKeepsOpenHighAndMediumIncidents() async throws {
        IncidentsGraph.reset()
        let keys = await sources(.highAndMedium).keys(for: .securityIncident)
        XCTAssertEqual(keys, ["high-open", "medium-open"])
        XCTAssertEqual(IncidentsGraph.addresses.count, 1)
        let address = try XCTUnwrap(IncidentsGraph.addresses.first)
        XCTAssertTrue(address.contains("and (severity eq 'medium' or severity eq 'high')"), address)
    }

    /// Sources built without a choice are high only, as the check was before it.
    func testTheDefaultIsHighOnly() {
        let plain = AlertSources(graph: GraphClient(auth: AnyToken(), session: IncidentsGraph.session(), retryPolicy: .none),
                                 breakGlassUPNs: [])
        XCTAssertEqual(plain.incidentSeverity, .highOnly)
        XCTAssertEqual(TenantAlertPreferences(tenantId: "t", label: "a").incidentSeverity, .highOnly)
    }
}
