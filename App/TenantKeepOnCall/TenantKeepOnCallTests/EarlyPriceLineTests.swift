import XCTest
import SwiftUI
import SubscriptionKit
import Vision
@testable import TenantKeepOnCall

// The early price line on the Pro and MSP purchase rows, as the Subscription section draws
// them: the row is hosted in a list and VoiceOver's label is read back from the drawing. The
// date rule, the subscriber rule, the organization licence rule and the wait for the App
// Store's answer are SubscriptionKit's (EarlyPriceTests); here the line they give, or nil,
// goes into the row the section uses, and the row's own timeline takes it down at the end.

@MainActor
final class EarlyPriceLineTests: XCTestCase {
    private var windows: [UIWindow] = []

    override func tearDown() async throws {
        windows.forEach { $0.isHidden = true }
        windows = []
    }

    private func host(_ view: some View) throws -> UIView {
        let scene = try XCTUnwrap(UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.first)
        let window = UIWindow(windowScene: scene)
        window.frame = CGRect(x: 0, y: 0, width: 402, height: 874)
        window.rootViewController = UIHostingController(rootView: view)
        window.isHidden = false
        window.layoutIfNeeded()
        windows.append(window)
        RunLoop.main.run(until: Date().addingTimeInterval(0.4))
        return try XCTUnwrap(window.rootViewController?.view)
    }

    private func labels(_ object: NSObject) -> [String] {
        var all: [String] = []
        if let label = object.accessibilityLabel, !label.isEmpty { all.append(label) }
        for element in (object.accessibilityElements ?? []).compactMap({ $0 as? NSObject }) { all += labels(element) }
        if let view = object as? UIView { for subview in view.subviews { all += labels(subview) } }
        return all
    }

    /// What VoiceOver is given for each row of a hosted view. A cell and the element inside it
    /// both report the label, so each row's words are kept once, in order. The three rows
    /// differ by price, so nothing real is folded.
    private func rowLabels(_ view: UIView) -> [String] {
        var seen = Set<String>()
        return labels(view).filter { $0.hasPrefix("TenantKeep ") && seen.insert($0).inserted }
    }

    private struct Offer { let name: String; let intro: String?; let price: String; let period: String }

    private let offers = [
        Offer(name: "TenantKeep Pro", intro: "1 month free", price: "$2.99", period: "month"),
        Offer(name: "TenantKeep Pro", intro: nil, price: "$29.99", period: "year"),
        Offer(name: "TenantKeep MSP", intro: nil, price: "$49.99", period: "year"),
    ]

    /// The rows as the Subscription section builds them, each asking for the line it would
    /// give. `line` is handed the moment the row asks about.
    private func list(ends: Date = EarlyPrice.endsAt, line: @escaping (Date) -> String?) -> some View {
        let offers = self.offers
        return List {
            Section("Subscription") {
                ForEach(offers.indices, id: \.self) { index in
                    let offer = offers[index]
                    SubscriptionOfferRow(displayName: offer.name, introductoryOffer: offer.intro,
                                         displayPrice: offer.price, periodLabel: offer.period,
                                         earlyPriceLine: line, earlyPriceEnds: ends) {}
                }
            }
        }
    }

    /// The rows at a fixed moment, for a person in the given state.
    private func list(subscription: SubscriptionEntitlement = .none, answered: Bool = true,
                      isPro: Bool = false, at now: Date) -> some View {
        list { _ in EarlyPrice.line(subscription: subscription, appStoreHasAnswered: answered, isPro: isPro, at: now) }
    }

    private func rows(subscription: SubscriptionEntitlement = .none, answered: Bool = true,
                      isPro: Bool = false, at now: Date) throws -> [String] {
        rowLabels(try host(list(subscription: subscription, answered: answered, isPro: isPro, at: now)))
    }

    private func utc(_ day: Int, _ hour: Int, _ minute: Int) throws -> Date {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(identifier: "UTC")!
        return try XCTUnwrap(calendar.date(from: DateComponents(year: 2027, month: 1, day: day, hour: hour, minute: minute)))
    }

    private let earlyLine = "Early price. Subscribe by January 31 and keep this price for as long as you stay subscribed."

    private let withoutLine = [
        "TenantKeep Pro, 1 month free, $2.99 per month",
        "TenantKeep Pro, $29.99 per year",
        "TenantKeep MSP, $49.99 per year",
    ]

    func testAt1159UTCVoiceOverReadsEachPriceThenTheLine() throws {
        XCTAssertEqual(try rows(at: try utc(31, 11, 59)), withoutLine.map { $0 + ", " + earlyLine })
    }

    func testAt1200UTCTheLineIsGone() throws {
        XCTAssertEqual(try rows(at: try utc(31, 12, 0)), withoutLine)
    }

    func testASubscriberIsNotShownTheLine() throws {
        let before = try utc(31, 11, 59)
        for product in SubscriptionProduct.allCases {
            let read = try rows(subscription: SubscriptionEntitlement(activeProducts: [product]), at: before)
            XCTAssertEqual(read, withoutLine, product.rawValue)
        }
    }

    func testSomeoneProThroughAnOrganizationLicenceSeesTheRowsWithoutTheLine() throws {
        XCTAssertEqual(try rows(isPro: true, at: try utc(31, 11, 59)), withoutLine)
    }

    func testTheLineWaitsForTheAppStoresAnswer() throws {
        XCTAssertEqual(try rows(answered: false, at: try utc(31, 11, 59)), withoutLine)
    }

    /// A screen left open across the end: nothing outside the rows redraws them, and the line
    /// goes at the end because each row's timeline asks again then.
    func testAScreenLeftOpenDropsTheLineAtTheEnd() throws {
        let end = Date().addingTimeInterval(1.5)
        let view = try host(list(ends: end) { now in
            EarlyPrice.line(subscription: .none, appStoreHasAnswered: true, isPro: false, at: now, endsAt: end)
        })
        XCTAssertEqual(rowLabels(view), withoutLine.map { $0 + ", " + earlyLine }, "shown before the end")
        RunLoop.main.run(until: end.addingTimeInterval(1.5))
        XCTAssertEqual(rowLabels(view), withoutLine, "gone after the end, with no other redraw")
    }

    /// One row, with the end a few seconds away, as the off-screen tests below host it.
    private func lateRow(ends end: Date) -> SubscriptionOfferRow {
        let offer = offers[0]
        return SubscriptionOfferRow(displayName: offer.name, introductoryOffer: offer.intro,
                                    displayPrice: offer.price, periodLabel: offer.period,
                                    earlyPriceLine: { now in
                                        EarlyPrice.line(subscription: .none, appStoreHasAnswered: true,
                                                        isPro: false, at: now, endsAt: end)
                                    }, earlyPriceEnds: end) {}
    }

    @Observable fileprivate final class PushedPages { var path: [Int] = [] }

    private struct PushHost: View {
        @Bindable var pages: PushedPages
        let row: SubscriptionOfferRow
        var body: some View {
            NavigationStack(path: $pages.path) {
                Form { Section("Subscription") { row } }
                    .navigationDestination(for: Int.self) { _ in Text("A page") }
            }
        }
    }

    /// A page pushed over Settings across the end: the row has no task while it is covered,
    /// and when the page is popped the line is gone without anything else redrawing.
    func testARowUnderAPushedPageAtTheEndDropsTheLineOnReturn() throws {
        let end = Date().addingTimeInterval(3)
        let pages = PushedPages()
        let view = try host(PushHost(pages: pages, row: lateRow(ends: end)))
        let shown = withoutLine[0] + ", " + earlyLine
        XCTAssertEqual(rowLabels(view), [shown], "shown before the end")
        pages.path = [1]
        RunLoop.main.run(until: end.addingTimeInterval(1.5))
        pages.path = []
        RunLoop.main.run(until: Date().addingTimeInterval(2))
        XCTAssertEqual(rowLabels(view), [withoutLine[0]], "gone after returning past the end")
    }

    private func scrollView(in view: UIView) -> UIScrollView? {
        if let scroll = view as? UIScrollView { return scroll }
        for subview in view.subviews { if let found = scrollView(in: subview) { return found } }
        return nil
    }

    /// The row scrolled out of sight across the end: when it is scrolled back the line is gone.
    func testARowScrolledAwayAtTheEndDropsTheLineOnReturn() throws {
        let end = Date().addingTimeInterval(3)
        let row = lateRow(ends: end)
        let view = try host(Form {
            Section("Subscription") { row }
            Section("Other") { ForEach(0..<80, id: \.self) { Text("Filler \($0)") } }
        })
        let shown = withoutLine[0] + ", " + earlyLine
        XCTAssertEqual(rowLabels(view), [shown], "shown before the end")
        let scroll = try XCTUnwrap(scrollView(in: view))
        scroll.setContentOffset(CGPoint(x: 0, y: 2500), animated: false)
        RunLoop.main.run(until: end.addingTimeInterval(1.5))
        scroll.setContentOffset(CGPoint(x: 0, y: -scroll.adjustedContentInset.top), animated: false)
        RunLoop.main.run(until: Date().addingTimeInterval(1.5))
        XCTAssertEqual(rowLabels(view), [withoutLine[0]], "gone after scrolling back past the end")
    }

    /// The words drawn on screen, read back from the drawing by text recognition.
    private func drawn(_ view: some View) throws -> String {
        let hosted = try host(view)
        let format = UIGraphicsImageRendererFormat()
        format.scale = 3
        let image = UIGraphicsImageRenderer(bounds: hosted.bounds, format: format).image { _ in
            hosted.drawHierarchy(in: hosted.bounds, afterScreenUpdates: true)
        }
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        request.usesLanguageCorrection = false
        request.recognitionLanguages = ["en-US"]
        try VNImageRequestHandler(cgImage: try XCTUnwrap(image.cgImage)).perform([request])
        return (request.results ?? []).compactMap { $0.topCandidates(1).first?.string }.joined(separator: " ")
    }

    func testTheLineIsDrawnUntilTheEnd() throws {
        let before = try drawn(list(at: try utc(31, 11, 59)))
        XCTAssertTrue(before.contains("TenantKeep MSP"), before)
        XCTAssertTrue(before.contains("Early price"), before)
        XCTAssertTrue(before.contains("January 31"), before)
        let after = try drawn(list(at: try utc(31, 12, 0)))
        XCTAssertTrue(after.contains("TenantKeep MSP"), after)
        XCTAssertFalse(after.contains("Early price"), after)
        let subscriber = try drawn(list(subscription: SubscriptionEntitlement(activeProducts: [.proMonthly]),
                                        at: try utc(31, 11, 59)))
        XCTAssertFalse(subscriber.contains("Early price"), subscriber)
        let organization = try drawn(list(isPro: true, at: try utc(31, 11, 59)))
        XCTAssertTrue(organization.contains("TenantKeep MSP"), organization)
        XCTAssertFalse(organization.contains("Early price"), organization)
    }
}
