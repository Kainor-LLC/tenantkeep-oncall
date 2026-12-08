import XCTest
@testable import ManagedConfigKit

/// `feedback.disabled` (release 2.1, F3): true turns Send Feedback's sending from the app
/// off, leaving email. Like the app lock it can only take something away, so it is on if
/// any source says true, from either channel or any managed apps policy.
final class FeedbackDisabledTests: XCTestCase {

    func test_unsetLeavesSendingOn() {
        let config = ManagedConfiguration.parse(nil)
        XCTAssertFalse(config.feedbackDisabled)
        XCTAssertFalse(ManagedConfiguration.parse(["confirmation.level": "strict"]).feedbackDisabled)
    }

    func test_parsedFromEveryBooleanShape() {
        for value: Any in [true, NSNumber(value: 1), "true", "YES", " 1 "] {
            let config = ManagedConfiguration.parse(["feedback.disabled": value])
            XCTAssertTrue(config.feedbackDisabled, "\(value)")
            XCTAssertEqual(config.appliedKeys, ["feedback.disabled"])
            XCTAssertEqual(config.problems, [])
        }
        for value: Any in [false, NSNumber(value: 0), "false", "no"] {
            let config = ManagedConfiguration.parse(["feedback.disabled": value])
            XCTAssertFalse(config.feedbackDisabled, "\(value)")
            XCTAssertEqual(config.appliedKeys, ["feedback.disabled"])
        }
    }

    func test_aBadValueIsReportedAndLeavesSendingOn() {
        let config = ManagedConfiguration.parse(["feedback.disabled": "sometimes"])
        XCTAssertFalse(config.feedbackDisabled)
        XCTAssertEqual(config.appliedKeys, [])
        XCTAssertEqual(config.problems, ["feedback.disabled: expected true or false"])
    }

    func test_theSummaryLineSaysEmailOnly() {
        XCTAssertEqual(ManagedConfiguration.parse(["feedback.disabled": true]).summaryLines, ["Feedback by email only"])
        XCTAssertEqual(ManagedConfiguration.parse(["feedback.disabled": false]).summaryLines, ["Feedback from the app allowed"])
    }

    func test_eitherChannelTurnsSendingOff() {
        let key = "feedback.disabled"
        XCTAssertTrue(ManagedConfiguration.parse(device: [key: true], appChannel: nil).feedbackDisabled)
        XCTAssertTrue(ManagedConfiguration.parse(device: nil, appChannel: [key: "true"]).feedbackDisabled)
        let appLoosens = ManagedConfiguration.parse(device: [key: true], appChannel: [key: false])
        XCTAssertTrue(appLoosens.feedbackDisabled, "the app channel cannot turn sending back on")
        XCTAssertEqual(appLoosens.appliedKeys, [key])
        XCTAssertTrue(ManagedConfiguration.parse(device: [key: false], appChannel: [key: true]).feedbackDisabled)
        XCTAssertFalse(ManagedConfiguration.parse(device: [key: false], appChannel: [key: "false"]).feedbackDisabled)
    }

    func test_theAppChannelKeepsTheKeyAndAnyPolicyTurnsSendingOff() {
        let key = "feedback.disabled"
        let kept = ManagedConfiguration.appChannelPolicies([[key: true, "IntuneMAMOwnThing": "x"]])
        XCTAssertEqual(ManagedConfiguration.keptKeyNames(kept), [key], "the key is TenantKeep's, so the app channel keeps it")
        let policies = ManagedConfiguration.appChannelPolicies([[key: false], [key: true]])
        XCTAssertTrue(ManagedConfiguration.parse(device: nil, appPolicies: policies).feedbackDisabled,
                      "a later policy cannot turn sending back on, nor an earlier one")
        let reversed = ManagedConfiguration.appChannelPolicies([[key: true], [key: false]])
        XCTAssertTrue(ManagedConfiguration.parse(device: nil, appPolicies: reversed).feedbackDisabled)
    }
}
