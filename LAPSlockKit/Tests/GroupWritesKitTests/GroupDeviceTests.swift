import XCTest
import AuthKit
import ActionGateKit
import PrivilegedAccessKit
@testable import GroupWritesKit

// Devices in a group (G3, decided by Connor on 2026-11-29: "Add and remove"), and the group
// context kept only when its three reads answered (G2 R3-1, folded into G3). Each test runs
// the code: the policy and the review as plain values, the service against a stub of Graph.

// MARK: - stubs

/// Signs in as one admin. A token asked for any scope in `consentFor` finds that permission
/// not granted, as Microsoft answers a scope the organization never approved. Records every
/// scope asked for.
private final class DeviceAuth: AuthManaging, @unchecked Sendable {
    let consentFor: Set<String>
    private let lock = NSLock()
    private var asked: [[String]] = []
    var scopesAsked: [[String]] { lock.withLock { asked } }

    init(consentFor: Set<String> = []) { self.consentFor = consentFor }

    var currentAccount: AdminAccount? { get async { AdminAccount(id: "a.b", tenantId: "t", username: "admin@example.com", objectId: "a") } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String {
        lock.withLock { asked.append(scopes) }
        if !consentFor.isDisjoint(with: scopes) { throw AuthError.noAccount }
        return "token"
    }
    func signIn() async throws -> AdminAccount { AdminAccount(id: "a.b", tenantId: "t", username: "admin@example.com", objectId: "a") }
    func signOut(account: AdminAccount) async throws {}
}

/// Answers by the first route whose fragment the URL holds, and records every request.
/// Unmatched requests get an empty list.
private final class DeviceStub: URLProtocol {
    struct Route { let fragment: String; let status: Int; let body: String }
    struct Sent { let url: String; let method: String; let headers: [String: String]; let body: Data? }
    nonisolated(unsafe) static var routes: [Route] = []
    nonisolated(unsafe) static var sentRequests: [Sent] = []
    static let lock = NSLock()

    static func reset(_ routes: [Route] = []) { lock.withLock { self.routes = routes; sentRequests = [] } }
    static var sent: [Sent] { lock.withLock { sentRequests } }
    static func sent(_ fragment: String) -> [Sent] { sent.filter { $0.url.contains(fragment) } }

    override class func canInit(with request: URLRequest) -> Bool { true }
    override class func canonicalRequest(for request: URLRequest) -> URLRequest { request }
    override func startLoading() {
        let raw = request.url?.absoluteString ?? ""
        let url = raw.removingPercentEncoding ?? raw
        var body = request.httpBody
        if body == nil, let stream = request.httpBodyStream {
            stream.open()
            var data = Data()
            var buffer = [UInt8](repeating: 0, count: 4096)
            while stream.hasBytesAvailable {
                let read = stream.read(&buffer, maxLength: buffer.count)
                if read <= 0 { break }
                data.append(buffer, count: read)
            }
            stream.close()
            body = data
        }
        let route: Route? = Self.lock.withLock {
            Self.sentRequests.append(Sent(url: url, method: request.httpMethod ?? "GET", headers: request.allHTTPHeaderFields ?? [:], body: body))
            return Self.routes.first { url.contains($0.fragment) }
        }
        let status = route?.status ?? 200
        let response = HTTPURLResponse(url: request.url!, statusCode: status, httpVersion: "HTTP/1.1",
                                       headerFields: ["Content-Type": "application/json", "request-id": "rid"])!
        client?.urlProtocol(self, didReceive: response, cacheStoragePolicy: .notAllowed)
        client?.urlProtocol(self, didLoad: Data((route?.body ?? #"{"value":[]}"#).utf8))
        client?.urlProtocolDidFinishLoading(self)
    }
    override func stopLoading() {}
    static func session() -> URLSession {
        let cfg = URLSessionConfiguration.ephemeral
        cfg.protocolClasses = [DeviceStub.self]
        return URLSession(configuration: cfg)
    }
}

private final class NoRoles: RoleGateChecking, @unchecked Sendable {
    func activeRoleTemplateIds() async throws -> Set<String> { [] }
    func eligibleAccess() async -> [EligibleAccess] { [] }
}

private struct DeviceHarness {
    let service: GroupWritesService
    let log: InMemoryShiftLog
    let auth: DeviceAuth

    init(auth: DeviceAuth = DeviceAuth()) {
        let graph = GraphClient(auth: auth, session: DeviceStub.session(), retryPolicy: .none, tracer: GraphResponseTracer(), sleep: { _ in })
        let log = InMemoryShiftLog()
        let runner = ActionRunner(graph: graph, gate: NoRoles(), log: log, tenantId: { "t" }, now: { Date() })
        self.service = GroupWritesService(graph: graph, runner: runner, log: log, tenantId: { "t" })
        self.log = log
        self.auth = auth
    }
}

private let security = DirectoryGroup(id: "g1", displayName: "HD-Kiosks")
private let microsoft365 = DirectoryGroup(id: "g365", displayName: "Sales Team", groupTypes: ["Unified"], mailEnabled: true)
private let kiosk = DirectoryDevice(id: "d1", displayName: "KIOSK-01", operatingSystem: "Windows", operatingSystemVersion: "10.0.26100",
                                    trustType: "AzureAd").asGroupMember
private let lab = DirectoryDevice(id: "d2", displayName: "WS-LAB-009", operatingSystem: "Windows", trustType: "ServerAd").asGroupMember
private let jane = GroupMember(userId: "u1", label: "Jane Okafor")
private let all = GroupWritePolicy(mode: .all)

private func page(_ group: DirectoryGroup, _ facts: GroupFacts = GroupFacts()) -> GroupPage {
    GroupPage(group: group, facts: facts, ownerCount: 1)
}

// MARK: - the decision and the review

final class GroupDeviceChangeTests: XCTestCase {

    /// Devices can be in security groups only. Adding one to a Microsoft 365 group is
    /// refused with Entra's rule, while a person may still be added there.
    func testAddingADeviceToAMicrosoft365GroupIsRefused() {
        let review = GroupChangeReview.adding([kiosk, lab], to: page(microsoft365), policy: all, strict: false, knownMembers: [])
        XCTAssertTrue(review.toSend.isEmpty)
        XCTAssertNil(review.tier)
        XCTAssertEqual(review.refused.map(\.reviewLine), [
            "KIOSK-01 will not be added. Devices can only be in security groups.",
            "WS-LAB-009 will not be added. Devices can only be in security groups."
        ])
        XCTAssertNil(all.decide(microsoft365, GroupFacts(), adding: true).blockedReason, "a person may be added to the same group")
        XCTAssertNil(all.decide(microsoft365, GroupFacts(), adding: false, member: .device).blockedReason,
                     "the rule is about adding; Entra never puts a device there to remove")
    }

    /// Dynamic, role-assignable, PIM, synced and mail-only groups refuse a device as they
    /// refuse a person, with the same reason; group changes off refuses both.
    func testTheGroupRulesRefuseADeviceAsTheyRefuseAPerson() {
        let cases: [(String, DirectoryGroup, GroupFacts, GroupWritePolicy)] = [
            ("dynamic", DirectoryGroup(id: "d", displayName: "All Kiosks", groupTypes: ["DynamicMembership"]), GroupFacts(), all),
            ("role-assignable", DirectoryGroup(id: "r", displayName: "Helpdesk Admins", isAssignableToRole: true), GroupFacts(), all),
            ("PIM", security, GroupFacts(pim: .eligible), all),
            ("synced", DirectoryGroup(id: "s", displayName: "Finance (AD)", onPremisesSyncEnabled: true), GroupFacts(), all),
            ("mail only", DirectoryGroup(id: "m", displayName: "Approvers", securityEnabled: true, mailEnabled: true), GroupFacts(), all),
            ("changes off", security, GroupFacts(), GroupWritePolicy(mode: .none))
        ]
        for (name, group, facts, policy) in cases {
            let forPerson = policy.decide(group, facts, adding: true).blockedReason
            XCTAssertNotNil(forPerson, name)
            let review = GroupChangeReview.adding([kiosk], to: page(group, facts), policy: policy, strict: false, knownMembers: [])
            XCTAssertTrue(review.actions.isEmpty, name)
            XCTAssertEqual(review.refused.first?.refusal, forPerson, name)
            let removal = GroupChangeReview.removing(DirectoryMember(id: "d1", odataType: "#microsoft.graph.device", displayName: "KIOSK-01"),
                                                     from: page(group, facts), policy: policy, strict: false, knownMembers: ["d1"])
            XCTAssertTrue(removal.actions.isEmpty, name)
            XCTAssertEqual(removal.refused.first?.refusal, policy.decide(group, facts, adding: false).blockedReason, name)
        }
    }

    /// Adding a device asks for the membership write and Device.Read.All on one token;
    /// adding a person asks for the write alone. The device's directory object id is what
    /// the body names.
    func testAddingADeviceAsksForTheWriteAndTheDeviceReadTogether() throws {
        let review = GroupChangeReview.adding([kiosk, jane, lab], to: page(security), policy: all, strict: false, knownMembers: ["d2"])
        XCTAssertEqual(review.toSend.map(\.member.userId), ["d1", "u1"])
        XCTAssertEqual(review.refused.map(\.reviewLine), ["WS-LAB-009 will not be added. Already a member of HD-Kiosks."])
        let device = try XCTUnwrap(review.actions.first)
        XCTAssertEqual(device.request.scopes, [GroupWriteScopes.write, GroupWriteScopes.device])
        XCTAssertEqual(device.request.scopes, ["GroupMember.ReadWrite.All", "Device.Read.All"])
        XCTAssertEqual(device.request.method, .post)
        XCTAssertEqual(device.request.path, "/groups/g1/members/$ref")
        let body = try XCTUnwrap(device.request.body.flatMap { try JSONSerialization.jsonObject(with: $0) as? [String: String] })
        XCTAssertEqual(body, ["@odata.id": "https://graph.microsoft.com/v1.0/directoryObjects/d1"])
        XCTAssertEqual(device.target.id, "g1/d1")
        XCTAssertEqual(device.successCopy, "KIOSK-01 added to HD-Kiosks.")
        XCTAssertEqual(review.actions[1].request.scopes, [GroupWriteScopes.write], "a person's add is as before")
        XCTAssertEqual(try ScopeRouter.registration(for: device.request.scopes), .groupMembership)
    }

    /// Removing a device asks for the write alone, never Device.Read.All, from the review
    /// and from the row as Graph lists it.
    func testRemovingADeviceAsksForTheWriteAlone() throws {
        let member = DirectoryMember(id: "d1", odataType: "#microsoft.graph.device", displayName: "KIOSK-01")
        XCTAssertEqual(member.asChangeableMember, GroupMember(userId: "d1", label: "KIOSK-01", kind: .device))
        XCTAssertNil(member.asGroupMember, "the person's side still sees people only")
        let review = GroupChangeReview.removing(member, from: page(security), policy: all, strict: false, knownMembers: ["d1"])
        let action = try XCTUnwrap(review.actions.first)
        XCTAssertEqual(action.request.method, .delete)
        XCTAssertEqual(action.request.path, "/groups/g1/members/d1/$ref")
        XCTAssertEqual(action.request.scopes, [GroupWriteScopes.write])
        XCTAssertFalse(action.request.scopes.contains("Device.Read.All"))
        XCTAssertEqual(review.changes.first?.reviewLine, "KIOSK-01 will be removed.")
        XCTAssertEqual(action.title, "Remove member")
        XCTAssertEqual(GroupWriteKind.remove.action(group: security, member: kiosk, decision: all.decide(security, GroupFacts(), adding: false),
                                                    strict: false).request.scopes, [GroupWriteScopes.write])
    }

    /// A group's licences go to people. The licence line is not said for a device; the
    /// Conditional Access lines and the typed name are, as for a person.
    func testALicensingGroupSaysNoLicenceLineForADevice() {
        let licensed = DirectoryGroup(id: "l", displayName: "E5 Devices", assignedLicenses: [.init(skuId: "s")])
        let devices = GroupChangeReview.adding([kiosk, lab], to: page(licensed), policy: all, strict: false, knownMembers: [])
        XCTAssertFalse(devices.warnings.contains { $0.contains("license") }, "\(devices.warnings)")
        let people = GroupChangeReview.adding([jane], to: page(licensed), policy: all, strict: false, knownMembers: [])
        XCTAssertTrue(people.warnings.contains("This group assigns licenses. Adding them uses a license."))
        let excluded = GroupChangeReview.adding([kiosk], to: page(security, GroupFacts(conditionalAccessExcludes: ["Block legacy"])),
                                                policy: all, strict: false, knownMembers: [])
        XCTAssertEqual(excluded.tier, .destructive)
        XCTAssertTrue(excluded.warnings.contains("Adding them exempts them from Block legacy."))
    }

    func testTheReviewCountsWhatItNames() {
        XCTAssertEqual(GroupChangeReview.count([kiosk]), "1 device")
        XCTAssertEqual(GroupChangeReview.count([kiosk, lab]), "2 devices")
        XCTAssertEqual(GroupChangeReview.count([jane]), "1 person")
        XCTAssertEqual(GroupChangeReview.count([jane, jane]), "2 people")
        XCTAssertEqual(GroupChangeReview.count([jane, kiosk]), "2 members")
        XCTAssertTrue(GroupChangeReview.adding([kiosk, lab], to: page(security), policy: all, strict: false, knownMembers: []).isDevicesOnly)
        XCTAssertFalse(GroupChangeReview.adding([kiosk, jane], to: page(security), policy: all, strict: false, knownMembers: []).isDevicesOnly)
    }

    func testADevicesRowSaysHowItIsJoinedAndWhetherItIsEnabled() {
        XCTAssertEqual(DirectoryDevice(id: "d", displayName: "PC", operatingSystem: "Windows", operatingSystemVersion: "10.0.26100", trustType: "AzureAd").detail,
                       "Windows 10.0.26100, Microsoft Entra joined, Enabled")
        XCTAssertEqual(DirectoryDevice(id: "d", displayName: "PC", operatingSystem: "Windows", trustType: "ServerAd", accountEnabled: false).detail,
                       "Windows, Microsoft Entra hybrid joined, Disabled")
        XCTAssertEqual(DirectoryDevice(id: "d", displayName: "Phone", operatingSystem: "iOS", trustType: "Workplace").detail,
                       "iOS, Microsoft Entra registered, Enabled")
        XCTAssertEqual(DirectoryDevice(id: "d", displayName: nil).name, "d")
        XCTAssertEqual(DirectoryMember(id: "d", odataType: "#microsoft.graph.device", displayName: "PC").kindLabel, "Device")
    }
}

// MARK: - over Graph

final class GroupDeviceServiceTests: XCTestCase {

    override func setUp() {
        super.setUp()
        DeviceStub.reset()
    }

    /// The search is GET /devices with $search on the name, the advanced query, through the
    /// read-only registration's Directory.Read.All, and it decodes what a row needs.
    func testTheDeviceSearchIsTheAdvancedQueryThroughTheReadRegistration() async throws {
        DeviceStub.reset([.init(fragment: "/v1.0/devices?", status: 200,
                                body: #"{"value":[{"id":"obj-1","displayName":"KIOSK-01","operatingSystem":"Windows","operatingSystemVersion":"10.0.26100","trustType":"AzureAd","accountEnabled":false}]}"#)])
        let harness = DeviceHarness()
        let found = try await harness.service.searchDevices(#"ki"os\k"#)
        XCTAssertEqual(found, [DirectoryDevice(id: "obj-1", displayName: "KIOSK-01", operatingSystem: "Windows", operatingSystemVersion: "10.0.26100",
                                               trustType: "AzureAd", accountEnabled: false)])
        let sent = try XCTUnwrap(DeviceStub.sent.first)
        XCTAssertEqual(sent.method, "GET")
        XCTAssertTrue(sent.url.contains("/v1.0/devices?"), sent.url)
        XCTAssertTrue(sent.url.contains(#"$search="displayName:kiosk""#), sent.url)
        XCTAssertTrue(sent.url.contains("$select=" + DirectoryDevice.selectFields.joined(separator: ",")), sent.url)
        XCTAssertTrue(sent.url.contains("$count=true"), sent.url)
        XCTAssertEqual(sent.headers["ConsistencyLevel"], "eventual")
        XCTAssertEqual(harness.auth.scopesAsked, [GroupWriteScopes.reads])
        XCTAssertEqual(try ScopeRouter.registration(for: GroupWriteScopes.reads), .read)

        let none = try await harness.service.searchDevices("k")
        XCTAssertEqual(none, [])
        XCTAssertEqual(DeviceStub.sent.count, 1, "one character asks Graph nothing")
    }

    /// Sent and logged: a device add asks for the write and Device.Read.All on one token, a
    /// device removal and a person's add for the write alone.
    func testEachChangeAsksForWhatItNeedsAndNoMore() async throws {
        DeviceStub.reset([.init(fragment: "members", status: 204, body: "")])
        let harness = DeviceHarness()
        let add = GroupChangeReview.adding([kiosk, jane], to: page(security), policy: all, strict: false, knownMembers: [])
        let run = await harness.service.runEach(add.actions)
        XCTAssertEqual(run.requested.count, 2)
        let removal = GroupChangeReview.removing(DirectoryMember(id: "d1", odataType: "#microsoft.graph.device", displayName: "KIOSK-01"),
                                                 from: page(security), policy: all, strict: false, knownMembers: ["d1"])
        let removed = await harness.service.runEach(removal.actions)
        XCTAssertEqual(removed.requested.count, 1)

        XCTAssertEqual(harness.auth.scopesAsked, [["GroupMember.ReadWrite.All", "Device.Read.All"],
                                                  ["GroupMember.ReadWrite.All"],
                                                  ["GroupMember.ReadWrite.All"]])
        XCTAssertEqual(DeviceStub.sent.map(\.method), ["POST", "POST", "DELETE"])
        XCTAssertEqual(DeviceStub.sent[2].url, "https://graph.microsoft.com/v1.0/groups/g1/members/d1/$ref")
        let body = try XCTUnwrap(DeviceStub.sent[0].body.flatMap { try JSONSerialization.jsonObject(with: $0) as? [String: String] })
        XCTAssertEqual(body["@odata.id"], "https://graph.microsoft.com/v1.0/directoryObjects/d1")
        let entries = await harness.log.entries(tenantId: "t")
        XCTAssertEqual(Set(entries.map(\.targetId)), ["g1/d1", "g1/u1"], "each logged on its own")
        XCTAssertEqual(entries.count, 3)
    }

    /// An organization that has not approved Device.Read.All on Group Membership yet: a
    /// device add fails as a permission not granted, sends nothing and stops the run, while
    /// removing a device and adding a person go on as before.
    func testWithoutTheDeviceReadADeviceAddFailsAndTheRestStillWork() async throws {
        DeviceStub.reset([.init(fragment: "members", status: 204, body: "")])
        let harness = DeviceHarness(auth: DeviceAuth(consentFor: [GroupWriteScopes.device]))
        let add = GroupChangeReview.adding([kiosk, lab], to: page(security), policy: all, strict: false, knownMembers: [])
        let run = await harness.service.runEach(add.actions)
        XCTAssertEqual(run.sent.map(\.outcome), [.failed(.consentRequired)])
        XCTAssertEqual(run.stoppedBy, .failed(.consentRequired))
        XCTAssertEqual(run.notSent.map(\.target.id), ["g1/d2"])
        XCTAssertTrue(DeviceStub.sent.isEmpty, "nothing reached Graph")

        let person = await harness.service.runEach(GroupChangeReview.adding([jane], to: page(security), policy: all, strict: false, knownMembers: []).actions)
        XCTAssertEqual(person.requested.count, 1)
        let removal = GroupChangeReview.removing(DirectoryMember(id: "d1", odataType: "#microsoft.graph.device", displayName: "KIOSK-01"),
                                                 from: page(security), policy: all, strict: false, knownMembers: ["d1"])
        let removed = await harness.service.runEach(removal.actions)
        XCTAssertEqual(removed.requested.count, 1, "removing a device never needs Device.Read.All")
    }
}

// MARK: - the context, kept only when its reads answered (G2 R3-1)

final class GroupContextKeptTests: XCTestCase {

    private let unitFound = DeviceStub.Route(fragment: "/directory/administrativeUnits?", status: 200, body: #"{"value":[{"id":"au1"}]}"#)
    private let unitGroups = DeviceStub.Route(fragment: "/administrativeUnits/au1/members", status: 200, body: #"{"value":[{"id":"g-hd"}]}"#)
    private let owned = DeviceStub.Route(fragment: "/me/ownedObjects", status: 200, body: #"{"value":[{"id":"g-own"}]}"#)
    private let policies = DeviceStub.Route(fragment: "conditionalAccess", status: 200,
                                            body: #"{"value":[{"displayName":"Require MFA","state":"enabled","conditions":{"users":{"excludeGroups":["g-bg"]}}}]}"#)

    private func reads(replacing fragment: String, with status: Int) -> [DeviceStub.Route] {
        [unitFound, unitGroups, owned, policies].map { $0.fragment == fragment ? .init(fragment: fragment, status: status, body: "{}") : $0 }
    }

    /// A read that fails for a passing reason (throttling, a 5xx) leaves the context as
    /// "could not be read" for this page, and it is not kept: the next page reads all three
    /// again and, once they answer, keeps what they said.
    func testAContextWithAFailedReadIsNotKeptAndOneThatAnsweredIs() async throws {
        for (fragment, status) in [("conditionalAccess", 503), ("conditionalAccess", 429), ("conditionalAccess", 500),
                                   ("/me/ownedObjects", 503), ("/directory/administrativeUnits?", 502), ("/administrativeUnits/au1/members", 429)] {
            DeviceStub.reset(reads(replacing: fragment, with: status))
            let service = DeviceHarness().service
            let first = await service.context(administrativeUnit: "Helpdesk")
            let kept = await service.cachedContext
            XCTAssertNil(kept, "\(fragment) \(status): not kept for ten minutes")
            if fragment == "conditionalAccess" { XCTAssertFalse(first.conditionalAccessKnown, "\(status)") }

            DeviceStub.reset([unitFound, unitGroups, owned, policies])
            let second = await service.context(administrativeUnit: "Helpdesk")
            XCTAssertEqual(DeviceStub.sent("conditionalAccess").count, 1, "\(fragment) \(status): the policies were read again")
            XCTAssertTrue(second.conditionalAccessKnown)
            XCTAssertEqual(second.conditionalAccessExcludes, ["g-bg": ["Require MFA"]])
            XCTAssertEqual(second.ownedGroupIds, ["g-own"])
            XCTAssertEqual(second.administrativeUnitGroupIds, ["g-hd"])
            let nowKept = await service.cachedContext
            XCTAssertEqual(nowKept?.context, second, "\(fragment) \(status): kept once all three answered")

            _ = await service.context(administrativeUnit: "Helpdesk")
            XCTAssertEqual(DeviceStub.sent("conditionalAccess").count, 1, "the kept context is used, nothing read again")
        }
    }

    /// No unit by that name is an answer, not a failure: that context is kept.
    func testNoUnitByThatNameIsAnAnswer() async {
        DeviceStub.reset([owned, policies])
        let service = DeviceHarness().service
        let context = await service.context(administrativeUnit: "Helpdesk")
        XCTAssertFalse(context.administrativeUnitFound)
        let kept = await service.cachedContext
        XCTAssertNotNil(kept)
    }
}

// MARK: - the demo

final class DemoGroupDevicesTests: XCTestCase {

    func testTheDemoHasDevicesInAGroupToSearchAndToAddAndRemove() async throws {
        let demo = DemoGroupWritesProvider(latency: .zero)
        let printers = try await demo.page(for: "g-hd-printers", administrativeUnit: "Helpdesk Managed Groups")
        let before = try await demo.membersPage(of: "g-hd-printers", after: nil).items
        XCTAssertEqual(before.filter { $0.kind == .device }.map(\.title), ["PRN-FLOOR3-01", "WS-LAB-009"])

        let found = try await demo.searchDevices("desktop")
        XCTAssertEqual(found.map(\.name), ["DESKTOP-FRONT01", "DESKTOP-FRONT02"])
        XCTAssertTrue(DemoGroupWritesProvider.devices.contains { !$0.isEnabled }, "one disabled device")
        XCTAssertEqual(Set(DemoGroupWritesProvider.devices.compactMap(\.trustType)), ["AzureAd", "ServerAd", "Workplace"])

        let policy = GroupWritePolicy(mode: .tagged, prefix: "HD-")
        let review = GroupChangeReview.adding(found.map(\.asGroupMember), to: printers, policy: policy, strict: false,
                                              knownMembers: Set(before.map(\.id)))
        XCTAssertEqual(review.toSend.count, 2)
        _ = await demo.runEach(review.actions)
        let after = try await demo.membersPage(of: "g-hd-printers", after: nil).items
        XCTAssertEqual(after.filter { $0.kind == .device }.count, 4, "added devices are listed as devices")
        XCTAssertTrue(after.contains { $0.id == "d-desktop-front01" && $0.kind == .device })

        let lab = try XCTUnwrap(after.first { $0.id == "d-ws-lab-009" })
        let removal = GroupChangeReview.removing(lab, from: printers, policy: policy, strict: false, knownMembers: Set(after.map(\.id)))
        XCTAssertEqual(removal.toSend.count, 1)
        _ = await demo.runEach(removal.actions)
        let finally = try await demo.membersPage(of: "g-hd-printers", after: nil).items
        XCTAssertFalse(finally.contains { $0.id == "d-ws-lab-009" })

        let sales = try await demo.page(for: "g-sales", administrativeUnit: "Helpdesk Managed Groups")
        let refused = GroupChangeReview.adding([found[0].asGroupMember], to: sales, policy: GroupWritePolicy(mode: .all), strict: false, knownMembers: [])
        XCTAssertEqual(refused.refused.first?.refusal, "Devices can only be in security groups.")
    }
}
