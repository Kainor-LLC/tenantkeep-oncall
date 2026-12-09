import XCTest
import SwiftUI
import SubscriptionKit
import Vision
@testable import TenantKeepOnCall

// The early price line on the Pro and MSP purchase rows, as the Subscription section draws
// them: the row is hosted in a list and VoiceOver's label is read back from the drawing. The
// date rule and the subscriber rule are SubscriptionKit's (EarlyPriceTests); here the line
// they give, or nil, goes into the row the section uses.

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

    private struct Offer { let name: String; let intro: String?; let price: String; let period: String }

    private let offers = [
        Offer(name: "TenantKeep Pro", intro: "1 month free", price: "$2.99", period: "month"),
        Offer(name: "TenantKeep Pro", intro: nil, price: "$29.99", period: "year"),
        Offer(name: "TenantKeep MSP", intro: nil, price: "$49.99", period: "year"),
    ]

    /// The rows as the Subscription section builds them, with the line it would give.
    private func list(entitlement: SubscriptionEntitlement, at now: Date, zone: TimeZone) -> some View {
        let line = EarlyPrice.line(for: entitlement, at: now, timeZone: zone)
        let offers = self.offers
        return List {
            Section("Subscription") {
                ForEach(offers.indices, id: \.self) { index in
                    let offer = offers[index]
                    SubscriptionOfferRow(displayName: offer.name, introductoryOffer: offer.intro,
                                         displayPrice: offer.price, periodLabel: offer.period,
                                         earlyPriceLine: line) {}
                }
            }
        }
    }

    /// What VoiceOver is given for each row.
    private func rows(entitlement: SubscriptionEntitlement, at now: Date, zone: TimeZone) throws -> [String] {
        let view = list(entitlement: entitlement, at: now, zone: zone)
        // A cell and the element inside it both report the label, so each row's words are
        // kept once, in order. The three rows differ by price, so nothing real is folded.
        var seen = Set<String>()
        return labels(try host(view)).filter { $0.hasPrefix("TenantKeep ") && seen.insert($0).inserted }
    }

    private func date(_ year: Int, _ month: Int, _ day: Int, _ hour: Int, _ minute: Int, in zone: TimeZone) throws -> Date {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = zone
        return try XCTUnwrap(calendar.date(from: DateComponents(year: year, month: month, day: day, hour: hour, minute: minute)))
    }

    private let zone = TimeZone(identifier: "America/Chicago")!
    private let earlyLine = "Early price. Subscribe by January 31 and keep this price for as long as you stay subscribed."

    func testJanuary31At2359VoiceOverReadsEachPriceThenTheLine() throws {
        let read = try rows(entitlement: .none, at: try date(2027, 1, 31, 23, 59, in: zone), zone: zone)
        XCTAssertEqual(read, [
            "TenantKeep Pro, 1 month free, $2.99 per month, " + earlyLine,
            "TenantKeep Pro, $29.99 per year, " + earlyLine,
            "TenantKeep MSP, $49.99 per year, " + earlyLine,
        ])
    }

    func testFebruary1At0000TheLineIsGone() throws {
        let read = try rows(entitlement: .none, at: try date(2027, 2, 1, 0, 0, in: zone), zone: zone)
        XCTAssertEqual(read, [
            "TenantKeep Pro, 1 month free, $2.99 per month",
            "TenantKeep Pro, $29.99 per year",
            "TenantKeep MSP, $49.99 per year",
        ])
    }

    func testASubscriberIsNotShownTheLine() throws {
        let before = try date(2027, 1, 31, 23, 59, in: zone)
        for product in SubscriptionProduct.allCases {
            let read = try rows(entitlement: SubscriptionEntitlement(activeProducts: [product]), at: before, zone: zone)
            XCTAssertEqual(read.count, 3, product.rawValue)
            XCTAssertFalse(read.contains { $0.contains("Early price") }, product.rawValue)
        }
    }

    /// The words drawn on screen, read back from the drawing by text recognition.
    private func drawn(entitlement: SubscriptionEntitlement, at now: Date) throws -> String {
        let view = try host(list(entitlement: entitlement, at: now, zone: zone))
        let format = UIGraphicsImageRendererFormat()
        format.scale = 3
        let image = UIGraphicsImageRenderer(bounds: view.bounds, format: format).image { _ in
            view.drawHierarchy(in: view.bounds, afterScreenUpdates: true)
        }
        let request = VNRecognizeTextRequest()
        request.recognitionLevel = .accurate
        request.usesLanguageCorrection = false
        request.recognitionLanguages = ["en-US"]
        try VNImageRequestHandler(cgImage: try XCTUnwrap(image.cgImage)).perform([request])
        return (request.results ?? []).compactMap { $0.topCandidates(1).first?.string }.joined(separator: " ")
    }

    func testTheLineIsDrawnUntilFebruary1() throws {
        let before = try drawn(entitlement: .none, at: try date(2027, 1, 31, 23, 59, in: zone))
        XCTAssertTrue(before.contains("TenantKeep MSP"), before)
        XCTAssertTrue(before.contains("Early price"), before)
        XCTAssertTrue(before.contains("January 31"), before)
        let after = try drawn(entitlement: .none, at: try date(2027, 2, 1, 0, 0, in: zone))
        XCTAssertTrue(after.contains("TenantKeep MSP"), after)
        XCTAssertFalse(after.contains("Early price"), after)
        let subscriber = try drawn(entitlement: SubscriptionEntitlement(activeProducts: [.proMonthly]),
                                   at: try date(2027, 1, 31, 23, 59, in: zone))
        XCTAssertFalse(subscriber.contains("Early price"), subscriber)
    }
}
