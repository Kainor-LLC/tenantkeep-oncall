import XCTest
@testable import FeedbackKit

// Loop FS1b (FS1's review note R2-1): a process that hosts tests never sends to the address
// the build carries, whether or not the device has App Attest. The app's own test,
// SendFeedbackTests.testTheTestHostNeverHasThePublishedServiceAddress, runs the same rule in
// the app's test host against the shipped Info.plist.

final class FeedbackTestHostAddressTests: XCTestCase {

    private let published = "https://kainor-feedback-prod-func.azurewebsites.net"

    func testAProcessThatHostsTestsGetsTheTestAddressAndNeverTheBundledOne() throws {
        let address = FeedbackRoute.address(bundled: published, hostsTests: true)
        XCTAssertEqual(address, FeedbackRoute.testHostAddress)
        let base = try XCTUnwrap(FeedbackRoute.serviceURL(address), "the test address reads as a base, so the device's own reason still shows")
        XCTAssertNotEqual(base.host, URL(string: published)?.host)
        XCTAssertTrue(base.host?.hasSuffix(".invalid") ?? false, "it never resolves")
        XCTAssertEqual(FeedbackRoute.decide(feedbackDisabled: false, serviceAddress: address, attestSupported: true), .inApp(base),
                       "with App Attest, a sender is built only at the test address")
        XCTAssertEqual(FeedbackRoute.address(bundled: nil, hostsTests: true), FeedbackRoute.testHostAddress)
    }

    func testAnyOtherProcessGetsTheBundledAddress() {
        XCTAssertEqual(FeedbackRoute.address(bundled: published, hostsTests: false), published)
        XCTAssertNil(FeedbackRoute.address(bundled: nil, hostsTests: false))
    }

    func testThisTestProcessCountsAsHostingTests() {
        XCTAssertTrue(FeedbackRoute.processHostsTests)
        XCTAssertEqual(FeedbackRoute.bundledAddress, FeedbackRoute.testHostAddress)
    }
}
