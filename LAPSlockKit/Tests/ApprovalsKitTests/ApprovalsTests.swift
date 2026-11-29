import XCTest
import AuthKit
import ActionGateKit
@testable import ApprovalsKit

final class ApprovalsTests: XCTestCase {

    func testDurationsInWords() {
        XCTAssertEqual(PendingApproval.words(isoDuration: "PT8H"), "8 hours")
        XCTAssertEqual(PendingApproval.words(isoDuration: "PT1H30M"), "1 hour 30 minutes")
        XCTAssertEqual(PendingApproval.words(isoDuration: "P1DT2H"), "1 day 2 hours")
        XCTAssertNil(PendingApproval.words(isoDuration: "garbage"))
    }

    func testARoleDecisionIsABetaPatchOnTheStep() throws {
        let approval = DemoApprovalsProvider.samples()[0]
        let action = ApprovalsService.action(approval, .approve, justification: "ok, CHG-2207 checked",
                                             stagePath: "/roleManagement/directory/roleAssignmentApprovals/ap-1/steps/s1",
                                             version: .beta, scope: ApprovalScopes.roles)
        XCTAssertEqual(action.request.method, .patch)
        XCTAssertEqual(action.request.version, .beta)
        XCTAssertEqual(action.request.template, "/roleManagement/directory/roleAssignmentApprovals/{id}/steps/{stepId}")
        XCTAssertEqual(action.tier, .confirm)
        XCTAssertEqual(action.id, "pim.approve")
        let json = try XCTUnwrap(JSONSerialization.jsonObject(with: XCTUnwrap(action.request.body)) as? [String: String])
        XCTAssertEqual(json["reviewResult"], "Approve")
        XCTAssertEqual(json["justification"], "ok, CHG-2207 checked")
        XCTAssertEqual(action.request.scopes, ["RoleAssignmentSchedule.ReadWrite.Directory"])
    }

    /// D4: under strict, Approve asks for the typed name, the app lock and the undo window;
    /// Deny asks for the app lock only; without strict, both are the sheet.
    func testUnderStrictApprovingAsksForWhatADestructiveWriteAsksFor() {
        XCTAssertEqual(ApprovalDecision.approve.requirements(strict: true),
                       [.typedName, .appLockReprompt, .undoWindow(seconds: UndoWindow.standardSeconds)])
        XCTAssertEqual(ApprovalDecision.deny.requirements(strict: true), [.confirmSheet, .appLockReprompt])
        XCTAssertEqual(ApprovalDecision.approve.requirements(strict: false), [.confirmSheet])
        XCTAssertEqual(ApprovalDecision.deny.requirements(strict: false), [.confirmSheet])
    }

    func testAGroupDecisionIsAV1PatchOnTheStage() {
        let approval = DemoApprovalsProvider.samples()[1]
        let action = ApprovalsService.action(approval, .deny, justification: "not on the rota",
                                             stagePath: "/x", version: .v1_0, scope: ApprovalScopes.groups)
        XCTAssertEqual(action.request.template, "/identityGovernance/privilegedAccess/group/assignmentApprovals/{id}/stages/{stageId}")
        XCTAssertEqual(action.id, "pim.deny")
        XCTAssertTrue(action.successCopy.hasPrefix("Denied."))
        XCTAssertEqual(action.target.label, "Priya Natarajan for Ops On-Call (PIM), member")
    }

    func testDecodingAPendingRequest() throws {
        let json = #"""
        {"value":[
         {"id":"r1","approvalId":"a1","status":"PendingApproval","justification":"Audit","createdDateTime":"2026-10-27T01:00:00Z",
          "principal":{"@odata.type":"#microsoft.graph.user","displayName":"Sam Reyes","userPrincipalName":"sam@c.com"},
          "roleDefinition":{"displayName":"Global Reader"},
          "scheduleInfo":{"startDateTime":"2026-10-27T01:00:00Z","expiration":{"type":"afterDuration","duration":"PT4H"}},
          "ticketInfo":{"ticketNumber":"INC-1","ticketSystem":"ServiceNow"}},
         {"id":"r2","approvalId":"","status":"PendingApproval"},
         {"id":"r3","approvalId":"a3","status":"Granted"}
        ]}
        """#
        struct Page: Decodable { let value: [RequestRecord] }
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        let page = try decoder.decode(Page.self, from: Data(json.utf8))
        let models = page.value.compactMap { $0.model(.role) }
        XCTAssertEqual(models.count, 1, "no approval id, or already granted, is not waiting on anyone")
        let first = try XCTUnwrap(models.first)
        XCTAssertEqual(first.requester, "Sam Reyes")
        XCTAssertEqual(first.target, "Global Reader")
        XCTAssertEqual(first.ticket, "ServiceNow INC-1")
        XCTAssertEqual(first.durationText, "4 hours")
        XCTAssertNil(first.access)
    }

    /// Q23 item (4): under strict an approval asks for the requester's name typed back. A
    /// request whose principal Graph sent without a name or address is never asked to be
    /// typed back as "Someone": the role's or group's name is asked for instead, and the
    /// word "approve" when Graph named that neither.
    func testWhatAnApprovalAsksToBeTypedBackWhenGraphNamesNobody() throws {
        let json = #"""
        {"value":[
         {"id":"named","approvalId":"a1","status":"PendingApproval",
          "principal":{"displayName":"Sam Reyes","userPrincipalName":"sam@c.com"},"roleDefinition":{"displayName":"Global Reader"}},
         {"id":"address","approvalId":"a2","status":"PendingApproval",
          "principal":{"displayName":" ","userPrincipalName":"sam@c.com"},"roleDefinition":{"displayName":"Global Reader"}},
         {"id":"nobody","approvalId":"a3","status":"PendingApproval","principal":{},"roleDefinition":{"displayName":"Global Reader"}},
         {"id":"nothing","approvalId":"a4","status":"PendingApproval"}
        ]}
        """#
        struct Page: Decodable { let value: [RequestRecord] }
        let page = try JSONDecoder().decode(Page.self, from: Data(json.utf8))
        let models = Dictionary(uniqueKeysWithValues: page.value.compactMap { $0.model(.role) }.map { ($0.id, $0) })

        XCTAssertEqual(models["named"]?.typedBack, "Sam Reyes")
        XCTAssertEqual(models["address"]?.typedBack, "sam@c.com", "a blank name falls to the address")
        XCTAssertEqual(models["nobody"]?.requester, "Someone", "still shown as Someone")
        XCTAssertEqual(models["nobody"]?.typedBack, "Global Reader", "the role's name, not Someone")
        XCTAssertEqual(models["nothing"]?.target, "A directory role")
        XCTAssertEqual(models["nothing"]?.typedBack, PendingApproval.typedBackWord, "neither named: the word approve")
        XCTAssertFalse(models.values.contains { $0.typedBack == "Someone" })
    }

    /// Q23 item (27): a name Graph sends with spaces around it is asked for without them,
    /// from the list and from a request made with them, so what is typed can match it.
    func testANameSentWithSurroundingSpacesIsTypedBackWithoutThem() throws {
        let json = #"""
        {"value":[
         {"id":"spaced","approvalId":"a1","status":"PendingApproval",
          "principal":{"displayName":"  Sam Reyes ","userPrincipalName":"sam@c.com"},"roleDefinition":{"displayName":"Global Reader"}},
         {"id":"spacedRole","approvalId":"a2","status":"PendingApproval","principal":{},"roleDefinition":{"displayName":" Global Reader  "}}
        ]}
        """#
        struct Page: Decodable { let value: [RequestRecord] }
        let page = try JSONDecoder().decode(Page.self, from: Data(json.utf8))
        let models = Dictionary(uniqueKeysWithValues: page.value.compactMap { $0.model(.role) }.map { ($0.id, $0) })
        XCTAssertEqual(models["spaced"]?.typedBack, "Sam Reyes")
        XCTAssertEqual(models["spaced"]?.requester, "Sam Reyes")
        XCTAssertEqual(models["spacedRole"]?.typedBack, "Global Reader")

        let made = PendingApproval(id: "r", kind: .group, approvalId: "a", requester: " Jo Okafor ", requesterUPN: nil,
                                   target: "Ops", justification: nil, ticket: nil, requested: nil, start: nil, duration: nil)
        XCTAssertEqual(made.typedBack, "Jo Okafor")
        let groupOnly = PendingApproval(id: "g", kind: .group, approvalId: "a", requester: "Someone", requesterUPN: nil,
                                        target: " Ops On-Call ", justification: nil, ticket: nil, requested: nil, start: nil,
                                        duration: nil, requesterNamed: false)
        XCTAssertEqual(groupOnly.typedBack, "Ops On-Call")
    }

    func testDemoDecisionsRemoveTheRequestAndAreLogged() async throws {
        let demo = DemoApprovalsProvider(latency: .zero)
        let before = try await demo.pending()
        XCTAssertEqual(before.count, 3)
        let outcome = await demo.decide(before[0], .approve, justification: "checked")
        XCTAssertTrue(outcome.isRequested)
        let after = try await demo.pending()
        XCTAssertEqual(after.count, 2)
        let entry = await demo.lastLogEntry(requestId: before[0].id)
        XCTAssertEqual(entry?.actionId, "pim.approve")
    }

    func testTheQuietDemoCustomerHasItsOwnRequestOnly() async throws {
        let demo = DemoApprovalsProvider(latency: .zero, quiet: true)
        let pending = try await demo.pending()
        XCTAssertEqual(pending.map { $0.requester }, ["Alex Kim"])
        XCTAssertFalse(DemoApprovalsProvider.samples().contains { $0.requester == "Alex Kim" })
    }

    func testApprovingNeedsNoNewScope() {
        XCTAssertEqual(Set(ApprovalScopes.module), ["RoleAssignmentSchedule.ReadWrite.Directory", "PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup"])
    }
}
