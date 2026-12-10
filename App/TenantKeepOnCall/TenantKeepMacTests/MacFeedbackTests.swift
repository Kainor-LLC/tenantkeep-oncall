import XCTest
import AppKit
import Security
import DiagnosticsKit
import FeedbackKit
import InventoryKit
import PrivilegedAccessKit
@testable import TenantKeep_Menu_Bar

// Send Feedback on the Mac (F6b, `MacFeedback`). Run by value in the Mac app: what the email
// holds and where it goes, the organization's `feedback.disabled`, the Mac's Keychain item and
// the erase that removes it, and the reason the window gives for email. The window itself
// (`MacFeedbackWindow`, `MacSendFeedbackView`) is drawn on screen and no test reaches it.

/// The Mac's feedback item, counting the erases.
private final class CountingFeedbackItem: MacFeedbackItem, @unchecked Sendable {
    private let lock = NSLock()
    private var count = 0
    var erased: Int { lock.withLock { count } }
    func erase() -> Bool {
        lock.withLock { count += 1 }
        return true
    }
}

/// No eligible access, and no activation.
private struct NoAccess: PrivilegedAccessProviding {
    func eligibleAccess() async throws -> [EligibleAccess] { [] }
    func policy(for access: EligibleAccess) async -> ActivationPolicy { .unknown }
    func activate(_ access: EligibleAccess, justification: String, ticketNumber: String?,
                  duration: String, policy: ActivationPolicy?) async throws -> ActivationOutcome {
        throw PrivilegedAccessError.cancelled
    }
    func status(ofRequest requestId: String, for access: EligibleAccess) async throws -> ActivationOutcome {
        throw PrivilegedAccessError.cancelled
    }
}

@MainActor
final class MacFeedbackTests: XCTestCase {

    private func demoModel() -> MacModel {
        MacModel(demoInventory: DemoInventoryProvider(latency: .zero, pageSize: 5), privileged: NoAccess())
    }

    /// The subject and body a mailto link carries, decoded.
    private func mailParts(_ url: URL) -> (address: String, subject: String, body: String)? {
        guard let components = URLComponents(url: url, resolvingAgainstBaseURL: false), components.scheme == "mailto" else { return nil }
        let items = components.queryItems ?? []
        guard let subject = items.first(where: { $0.name == "subject" })?.value,
              let body = items.first(where: { $0.name == "body" })?.value else { return nil }
        return (components.path, subject, body)
    }

    private func report(events: Int) -> String {
        let lines = (0..<events).map { "[F\($0 + 1)] 2026-12-09T10:00:00Z  graph.read  network" }
        return ([DiagnosticReportText.heading + " Recent events"] + lines).joined(separator: "\n")
    }

    // MARK: why the Mac is email only

    func testTheReasonIsThisBuildUnlessTheOrganizationTurnedFeedbackOff() {
        // This build carries neither the service's address nor the App Attest entitlement.
        XCTAssertEqual(MacFeedback.reason(feedbackDisabled: false), .notInThisBuild)
        XCTAssertEqual(MacFeedback.reason(feedbackDisabled: true), .organizationTurnedOff)
    }

    // MARK: feedback.disabled, a managed preference

    func testFeedbackDisabledIsReadOnlyWhenForced() {
        for value: Any in [true, "true", " Yes ", "1", NSNumber(value: 1)] {
            XCTAssertTrue(MacModel.Policy { $0 == "feedback.disabled" ? value : nil }.feedbackDisabled, "\(value)")
        }
        for value: Any in [false, "false", "no", "0", "maybe", NSNumber(value: 0)] {
            XCTAssertFalse(MacModel.Policy { $0 == "feedback.disabled" ? value : nil }.feedbackDisabled, "\(value)")
        }
        XCTAssertFalse(MacModel.Policy { _ in nil }.feedbackDisabled)
        // It takes away only Send Feedback, never the app.
        XCTAssertFalse(MacModel.Policy { $0 == "feedback.disabled" ? true : nil }.disabled)
        XCTAssertFalse(MacModel.Policy { $0 == "menuBar.disabled" ? true : nil }.feedbackDisabled)
    }

    func testTheWindowReadsTheOrganizationsSettingEachTime() {
        let model = demoModel()
        var forced: [String: Any] = [:]
        model.policyNow = { MacModel.Policy { forced[$0] } }
        let feedback = model.makeFeedbackModel()
        XCTAssertEqual(feedback.reason, .notInThisBuild)
        forced["feedback.disabled"] = true
        XCTAssertEqual(feedback.reason, .organizationTurnedOff, "a profile that arrives while the window is open applies at once")
        XCTAssertEqual(feedback.reason.line, FeedbackEmailReason.organizationTurnedOff.line)
    }

    // MARK: the request

    func testTheReportIsAttachedForABugOnlyUntilTheToggleIsChanged() {
        let feedback = MacFeedbackModel(feedbackDisabled: { false })
        XCTAssertTrue(feedback.attachReport)
        feedback.kind = .feature
        XCTAssertFalse(feedback.attachReport)
        feedback.attachReport = true
        feedback.kind = .feature
        XCTAssertTrue(feedback.attachReport, "the same kind again leaves the person's choice")
        feedback.kind = .bug
        XCTAssertTrue(feedback.attachReport)
        feedback.kind = .question
        XCTAssertFalse(feedback.attachReport)
    }

    func testEmailIsOfferedForSomeTextWithinTheLimitOnceTheReportIsBuilt() {
        let feedback = MacFeedbackModel(feedbackDisabled: { false })
        feedback.text = "It crashed"
        XCTAssertFalse(feedback.canEmail, "a bug's report is attached and not built yet")
        feedback.setReport("report")
        XCTAssertTrue(feedback.canEmail)
        feedback.text = "  \n "
        XCTAssertFalse(feedback.canEmail)
        feedback.text = String(repeating: "a", count: FeedbackLimits.textCharacters)
        XCTAssertTrue(feedback.canEmail)
        XCTAssertEqual(feedback.countLine, "5,000 of 5,000 characters")
        feedback.text += "a"
        XCTAssertFalse(feedback.canEmail)
        XCTAssertEqual(feedback.countLine, "Over the limit of 5,000 characters.")

        let question = MacFeedbackModel(feedbackDisabled: { false })
        question.kind = .question
        question.text = "How?"
        XCTAssertTrue(question.canEmail, "no report attached, nothing to wait for")
    }

    func testTheDraftCarriesNoReplyEmail() {
        let feedback = MacFeedbackModel(feedbackDisabled: { false })
        feedback.text = "Hello"
        XCTAssertEqual(feedback.draft.email, "")
        XCTAssertNil(feedback.draft.sentEmail)
    }

    // MARK: the email

    func testTheEmailGoesToSupportWithTheKindTheTextAndTheTrimmedReport() throws {
        let feedback = MacFeedbackModel(feedbackDisabled: { false })
        feedback.text = "The menu froze? Twice + once"
        feedback.setReport(report(events: 60))
        var opened: URL?
        let line = feedback.email(appVersion: "2.2", open: { opened = $0; return true }, pasteboard: NSPasteboard(name: .init("MacFeedbackTests-unused")))
        XCTAssertNil(line, "nothing to say once the mail app opened")
        let parts = try XCTUnwrap(opened.flatMap(mailParts))
        XCTAssertEqual(parts.address, "support@kainor.com")
        XCTAssertEqual(parts.subject, "TenantKeep Menu Bar feedback: Bug (2.2)")
        let trimmed = DiagnosticReportText.trimmedForEmail(report(events: 60), eventLimit: MacDiagnostics.emailedEventLimit,
                                                           fullReportAction: MacDiagnostics.fullReportAction)
        XCTAssertNotEqual(trimmed, report(events: 60), "60 events are trimmed for the link")
        XCTAssertEqual(parts.body, "Kind: Bug\n\nThe menu froze? Twice + once\n\n" + trimmed)
        XCTAssertTrue(parts.body.contains(MacDiagnostics.fullReportAction))
    }

    func testTheEmailLeavesTheReportOutWhenNotAttached() throws {
        let feedback = MacFeedbackModel(feedbackDisabled: { false })
        feedback.text = "An idea"
        feedback.setReport("the report")
        feedback.attachReport = false
        var opened: URL?
        _ = feedback.email(appVersion: "2.2", open: { opened = $0; return true }, pasteboard: NSPasteboard(name: .init("MacFeedbackTests-unused")))
        let parts = try XCTUnwrap(opened.flatMap(mailParts))
        XCTAssertEqual(parts.body, "Kind: Bug\n\nAn idea")
    }

    func testThePreviewListsWhatTheEmailHolds() throws {
        let feedback = MacFeedbackModel(feedbackDisabled: { false })
        feedback.kind = .security
        feedback.attachReport = true
        feedback.text = "A leak"
        feedback.setReport(report(events: 3))
        let fields = feedback.previewFields(appVersion: "2.2")
        XCTAssertEqual(fields.map(\.title), ["To", "Subject", "Kind", "Text", "Diagnostic Report"])
        XCTAssertEqual(fields.map(\.value), ["support@kainor.com", "TenantKeep Menu Bar feedback: Security problem (2.2)",
                                            "Security problem", "A leak", MacFeedback.report(feedback.draft)!])
        var opened: URL?
        _ = feedback.email(appVersion: "2.2", open: { opened = $0; return true }, pasteboard: NSPasteboard(name: .init("MacFeedbackTests-unused")))
        let parts = try XCTUnwrap(opened.flatMap(mailParts))
        XCTAssertEqual(parts.subject, fields[1].value)
        XCTAssertEqual(parts.body, "Kind: " + fields[2].value + "\n\n" + fields[3].value + "\n\n" + fields[4].value)

        feedback.attachReport = false
        XCTAssertEqual(feedback.previewFields(appVersion: "2.2").last?.value, "Not attached")
    }

    func testWithNoMailAppTheEmailIsCopiedAndTheWindowSaysSo() {
        let feedback = MacFeedbackModel(feedbackDisabled: { false })
        feedback.kind = .question
        feedback.text = "Where?"
        let pasteboard = NSPasteboard(name: .init("MacFeedbackTests-" + UUID().uuidString))
        defer { pasteboard.releaseGlobally() }
        let line = feedback.email(appVersion: "2.2", open: { _ in false }, pasteboard: pasteboard)
        XCTAssertEqual(line, "No mail app opened, so the email is copied. Paste it into an email to support@kainor.com.")
        XCTAssertEqual(pasteboard.string(forType: .string), "Kind: Question\n\nWhere?")
    }

    func testNothingIsOpenedOrCopiedBeforeThereIsSomethingToSend() {
        let feedback = MacFeedbackModel(feedbackDisabled: { false })
        feedback.kind = .question
        let pasteboard = NSPasteboard(name: .init("MacFeedbackTests-" + UUID().uuidString))
        defer { pasteboard.releaseGlobally() }
        var opened = false
        XCTAssertNil(feedback.email(appVersion: "2.2", open: { _ in opened = true; return true }, pasteboard: pasteboard))
        XCTAssertFalse(opened)
        XCTAssertNil(pasteboard.string(forType: .string))
    }

    // MARK: the Mac's Keychain item and the erase

    func testTheMacsItemIsItsOwnAndNeverSynchronized() {
        XCTAssertEqual(KeychainFeedbackStore.menuBarService, "com.kainor.tenantkeep.menubar.feedback")
        let query = KeychainFeedbackStore.menuBar.baseQuery
        XCTAssertEqual(query[kSecAttrService as String] as? String, "com.kainor.tenantkeep.menubar.feedback")
        XCTAssertEqual(query[kSecAttrSynchronizable as String] as? Bool, false)
        XCTAssertTrue(MacModel(demoInventory: DemoInventoryProvider(latency: .zero, pageSize: 5), privileged: NoAccess())
            .feedbackItem is KeychainFeedbackStore, "the model's item is the Keychain's until a test gives its own")
    }

    func testAnOrganizationsEraseRemovesTheFeedbackItem() async {
        let model = demoModel()
        let item = CountingFeedbackItem()
        model.feedbackItem = item
        let suite = "MacFeedbackTests-" + UUID().uuidString
        let settings = UserDefaults(suiteName: suite)!
        settings.set(true, forKey: "someSetting")
        defer { settings.removePersistentDomain(forName: suite) }
        model.eraseSettingsForTests = suite

        await model.eraseForTests()

        XCTAssertEqual(item.erased, 1)
        XCTAssertNil(UserDefaults(suiteName: suite)!.object(forKey: "someSetting"), "the erase ran on the test's settings")
    }

    // MARK: the window goes with the session (A6d item 10, F6b R1-5)

    /// The real window, opened from the menu's model and closed by its session's end: a
    /// sign-out (Leave demo here) and an erase. A window opened from another model stays.
    func testASignOutClosesTheSendFeedbackWindowOpenedFromThatMenu() async {
        let model = demoModel()
        addTeardownBlock { @MainActor in MacFeedbackWindow.close(openedFrom: model) }
        MacFeedbackWindow.show(app: model)
        XCTAssertTrue(MacFeedbackWindow.isOpen)

        await demoModel().signOut()
        XCTAssertTrue(MacFeedbackWindow.isOpen, "another menu's sign-out leaves it open")

        await model.signOut()
        XCTAssertFalse(MacFeedbackWindow.isOpen, "its text and report went with it")
    }

    func testAnEraseClosesTheSendFeedbackWindow() async {
        let model = demoModel()
        model.feedbackItem = CountingFeedbackItem()
        let suite = "MacFeedbackTests-" + UUID().uuidString
        defer { UserDefaults(suiteName: suite)!.removePersistentDomain(forName: suite) }
        model.eraseSettingsForTests = suite
        addTeardownBlock { @MainActor in MacFeedbackWindow.close(openedFrom: model) }
        MacFeedbackWindow.show(app: model)
        XCTAssertTrue(MacFeedbackWindow.isOpen)

        await model.eraseForTests()

        XCTAssertFalse(MacFeedbackWindow.isOpen)
    }
}
