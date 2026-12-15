import XCTest
import SwiftUI
@testable import TenantKeepOnCall

// FS6: My Requests drawn in a window and driven as VoiceOver drives it. Each row offers Remove
// as its swipe action (VoiceOver's custom action is the same swipe action), which asks first,
// with a message that says whether the service still has the request; removing it takes it off
// the list and out of the item. Requests closed as Done or Won't Do are listed under Closed.
// The stand-ins are in FeedbackThreadsTests.swift.

@MainActor
final class MyRequestsRemovalTests: XCTestCase {

    private var windows: [UIWindow] = []

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
    }

    // MARK: - helpers

    private func withAccessibility(_ body: () async throws -> Void) async throws {
        let library = try XCTUnwrap(dlopen("/usr/lib/libAccessibility.dylib", RTLD_NOW), "libAccessibility")
        typealias Enabled = @convention(c) () -> Bool
        typealias SetEnabled = @convention(c) (Bool) -> Void
        let enabled = unsafeBitCast(try XCTUnwrap(dlsym(library, "_AXSApplicationAccessibilityEnabled")), to: Enabled.self)
        let setEnabled = unsafeBitCast(try XCTUnwrap(dlsym(library, "_AXSApplicationAccessibilitySetEnabled")), to: SetEnabled.self)
        let wasEnabled = enabled()
        setEnabled(true)
        defer { setEnabled(wasEnabled) }
        try await body()
    }

    private func host(_ inbox: FeedbackInbox) throws -> UIWindow {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = scene.screen.bounds
        window.rootViewController = UIHostingController(rootView: NavigationStack {
            Form { MyRequestsSection(inbox: inbox) }
        })
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        return window
    }

    private func everything(_ object: NSObject) -> [NSObject] {
        var all: [NSObject] = [object]
        for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += everything(element) }
        if let view = object as? UIView { for subview in view.subviews { all += everything(subview) } }
        return all
    }

    private func labels(_ window: UIWindow) -> [String] {
        everything(window).compactMap(\.accessibilityLabel).filter { !$0.isEmpty }
    }

    private func settle(_ done: () -> Bool, file: StaticString = #filePath, line: UInt = #line) async {
        await waitFor(within: .seconds(5), every: .milliseconds(40), file: file, line: line,
                      meanwhile: { RunLoop.main.run(until: Date().addingTimeInterval(0.01)) }, done)
    }

    /// The row of `reference`, by the label VoiceOver reads for it.
    private func row(_ inbox: FeedbackInbox, _ reference: String, in window: UIWindow,
                     file: StaticString = #filePath, line: UInt = #line) async throws -> NSObject {
        let request = try XCTUnwrap(inbox.request(reference), file: file, line: line)
        let label = inbox.rowLabel(request)
        await settle({ everything(window).contains { $0.accessibilityLabel == label } }, file: file, line: line)
        return try XCTUnwrap(everything(window).first { $0.accessibilityLabel == label }, "\(labels(window))", file: file, line: line)
    }

    /// Runs the row's swipe action named `name`, as VoiceOver's actions rotor does.
    private func swipe(_ name: String, on row: NSObject, file: StaticString = #filePath, line: UInt = #line) throws {
        let actions = row.accessibilityCustomActions ?? []
        let action = try XCTUnwrap(actions.first { $0.name == name }, "actions: \(actions.map(\.name))", file: file, line: line)
        if let handler = action.actionHandler {
            XCTAssertTrue(handler(action), file: file, line: line)
        } else {
            let target = try XCTUnwrap(action.target as? NSObject, file: file, line: line)
            target.perform(action.selector, with: action)
        }
    }

    /// The confirmation's title, read anywhere in the window once it is shown.
    private func confirmation(_ reference: String, in window: UIWindow, file: StaticString = #filePath, line: UInt = #line) async {
        let title = "Remove \(reference) from My Requests?"
        await settle({ labels(window).contains(title) }, file: file, line: line)
    }

    // MARK: - tests

    func testTheSwipeAsksWithTheMessageForARequestTheServiceStillHasAndRemovesIt() async throws {
        try await withAccessibility {
            let service = F4Service()
            service.answer = { request, _ in
                F4Service.threadsAnswer(["token-1": F4.thread("TK-1", status: "planned"), "token-2": F4.thread("TK-2")])(request)
            }
            let store = F4.store([F4.request(1), F4.request(2)])
            let inbox = F4.inbox(service, store)
            await inbox.refresh(.opened)
            let window = try host(inbox)

            let tk1 = try await row(inbox, "TK-1", in: window)
            try swipe("Remove", on: tk1)
            await confirmation("TK-1", in: window)
            XCTAssertTrue(labels(window).contains(FeedbackInbox.removalMessageOnRecord), "\(labels(window))")
            XCTAssertFalse(labels(window).contains(FeedbackInbox.removalMessageNotOnRecord))
            XCTAssertEqual(store.record.requests.count, 2, "nothing removed before the confirmation")

            // The dialog's button: the swipe action is the row's custom action, not an element.
            let remove = try XCTUnwrap(everything(window).first { $0.accessibilityLabel == "Remove" && $0.accessibilityTraits.contains(.button) },
                                       "\(labels(window))")
            XCTAssertTrue(remove.accessibilityActivate())
            await settle { inbox.request("TK-1") == nil }
            XCTAssertEqual(store.record.requests.map(\.reference), ["TK-2"], "gone from the item")
            XCTAssertEqual(service.requests(to: "/feedback/push").count, 0, "Notify me of replies was off: nothing sent")
        }
    }

    func testTheSwipeAsksWithTheMessageForARequestTheServiceNoLongerHas() async throws {
        try await withAccessibility {
            let service = F4Service()
            // TK-2 is left out of an answered read: no longer on record.
            service.answer = { request, _ in F4Service.threadsAnswer(["token-1": F4.thread("TK-1")])(request) }
            let inbox = F4.inbox(service, F4.store([F4.request(1), F4.request(2)]))
            await inbox.refresh(.opened)
            let window = try host(inbox)

            let tk2 = try await row(inbox, "TK-2", in: window)
            try swipe("Remove", on: tk2)
            await confirmation("TK-2", in: window)
            XCTAssertTrue(labels(window).contains(FeedbackInbox.removalMessageNotOnRecord), "\(labels(window))")
            XCTAssertFalse(labels(window).contains(FeedbackInbox.removalMessageOnRecord))
        }
    }

    func testASwipeRemovalThatDoesNotGoIsSaidUnderTheList() async throws {
        try await withAccessibility {
            let service = F4Service()
            service.answer = { request, _ in
                F4Service.threadsAnswer(["token-1": F4.thread("TK-1"), "token-2": F4.thread("TK-2")])(request)
            }
            let store = F4.store([F4.request(1), F4.request(2)])
            let inbox = F4.inbox(service, store)
            await inbox.refresh(.opened)
            let window = try host(inbox)
            let line = "This phone couldn't remove TK-1 from My Requests. Try again."
            XCTAssertFalse(labels(window).contains(line))

            store.failSave = true
            let tk1 = try await row(inbox, "TK-1", in: window)
            try swipe("Remove", on: tk1)
            await confirmation("TK-1", in: window)
            let remove = try XCTUnwrap(everything(window).first { $0.accessibilityLabel == "Remove" && $0.accessibilityTraits.contains(.button) },
                                       "\(labels(window))")
            XCTAssertTrue(remove.accessibilityActivate())
            await settle { labels(window).contains(line) }
            XCTAssertTrue(labels(window).contains(line), "\(labels(window))")
            XCTAssertNotNil(inbox.request("TK-1"), "still listed")
        }
    }

    func testClosedRequestsAreUnderClosedAndStillOfferTheSwipe() async throws {
        try await withAccessibility {
            let service = F4Service()
            service.answer = { request, _ in
                F4Service.threadsAnswer(["token-1": F4.thread("TK-1", status: "done"), "token-2": F4.thread("TK-2", status: "planned")])(request)
            }
            let inbox = F4.inbox(service, F4.store([F4.request(1), F4.request(2)]))
            await inbox.refresh(.opened)
            let window = try host(inbox)

            let tk1 = try await row(inbox, "TK-1", in: window)
            _ = try await row(inbox, "TK-2", in: window)
            // In the order they are drawn, top to bottom.
            @MainActor func top(_ label: String) throws -> CGFloat {
                try XCTUnwrap(everything(window).first { $0.accessibilityLabel == label }, "\(labels(window))").accessibilityFrame.minY
            }
            let closed = try top("Closed")
            let open = try top(inbox.rowLabel(try XCTUnwrap(inbox.request("TK-2"))))
            let done = try top(inbox.rowLabel(try XCTUnwrap(inbox.request("TK-1"))))
            XCTAssertLessThan(open, closed, "the open request first")
            XCTAssertLessThan(closed, done, "the closed one under Closed")
            XCTAssertEqual(inbox.openRequests.map(\.reference), ["TK-2"])
            XCTAssertEqual(inbox.closedRequests.map(\.reference), ["TK-1"])
            XCTAssertNotNil(tk1.accessibilityCustomActions?.first { $0.name == "Remove" }, "a closed request can be removed too")
        }
    }
}
