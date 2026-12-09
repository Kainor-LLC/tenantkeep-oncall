import XCTest
import CoreImage
@testable import AuthKit

/// A8a: `tools/setup/New-TenantKeepCustomApp.ps1` and the app held to the same fixtures in
/// `tools/setup/tests/fixtures`. Its Pester tests hold the script to them; these hold the app.
///
/// - `read-app-allow-list.json`: what an organization's read app may hold beside the read
///   registration's list. The script creates the read app with exactly the read list and
///   these; `RegistrationChecks.allowedOnReadApp` must be exactly the same set, so a read app
///   the script makes is never refused at sign-in, and nothing more is allowed than it makes.
/// - `registration-link-qr.txt`: the link the script prints for a sample tenant and two
///   client IDs, then the QR code it draws for it, one row of modules to a line. The app must
///   take the link, and the drawn code must read back as the link.
/// - `registration-link-qr-read-only.txt`: the same for a run with no write app, the default,
///   whose link is shorter and so drawn as a smaller code.
final class CustomAppScriptFixtureTests: XCTestCase {

    private var fixtures: URL {
        // Tests/AuthKitTests/this file -> TenantKeepKit -> the repository
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("tools/setup/tests/fixtures")
    }

    private func adds() throws -> [String] {
        let data = try Data(contentsOf: fixtures.appendingPathComponent("read-app-allow-list.json"))
        let json = try XCTUnwrap(try JSONSerialization.jsonObject(with: data) as? [String: Any])
        return try XCTUnwrap(json["addsToTheReadList"] as? [String])
    }

    private func linkFixture(_ name: String = "registration-link-qr.txt") throws -> (link: String, rows: [String]) {
        let text = try String(contentsOf: fixtures.appendingPathComponent(name), encoding: .utf8)
        let lines = text.split(whereSeparator: \.isNewline).map(String.init).filter { !$0.isEmpty }
        XCTAssertGreaterThan(lines.count, 21)
        return (lines[0], Array(lines.dropFirst()))
    }

    func testTheReadAllowListIsExactlyWhatTheScriptGivesTheReadApp() throws {
        let adds = try adds()
        XCTAssertFalse(adds.isEmpty)
        let script = Set((AppRegistration.read.scopes + adds).map(ReadPermissionCheck.normalize))
        XCTAssertEqual(RegistrationChecks.allowedOnReadApp, script)
        XCTAssertEqual(RegistrationChecks.notAllowed(in: AppRegistration.read.scopes + adds), [])
    }

    func testTheScriptsLinkIsOneTheAppTakes() throws {
        let link = try linkFixture().link
        let url = try XCTUnwrap(URL(string: link))
        guard case .success(let registration) = RegistrationLink.parse(url) else {
            return XCTFail("the app refuses the script's link: " + String(describing: RegistrationLink.parse(url)))
        }
        XCTAssertEqual(registration.tenant, "11111111-1111-1111-1111-111111111111")
        XCTAssertEqual(registration.readClientId, "22222222-0000-0000-0000-000000000001")
        XCTAssertEqual(registration.writeClientId, "22222222-0000-0000-0000-000000000002")
    }

    func testTheScriptsReadOnlyLinkIsOneTheAppTakes() throws {
        let link = try linkFixture("registration-link-qr-read-only.txt").link
        let url = try XCTUnwrap(URL(string: link))
        guard case .success(let registration) = RegistrationLink.parse(url) else {
            return XCTFail("the app refuses the script's link: " + String(describing: RegistrationLink.parse(url)))
        }
        XCTAssertEqual(registration.tenant, "11111111-1111-1111-1111-111111111111")
        XCTAssertEqual(registration.readClientId, "22222222-0000-0000-0000-000000000001")
        XCTAssertNil(registration.writeClientId)
    }

    func testTheScriptsQRCodeReadsBackAsItsLink() throws {
        try assertCodeReadsBack("registration-link-qr.txt")
    }

    func testTheScriptsReadOnlyQRCodeReadsBackAsItsLink() throws {
        try assertCodeReadsBack("registration-link-qr-read-only.txt")
    }

    private func assertCodeReadsBack(_ name: String, file: StaticString = #filePath, line: UInt = #line) throws {
        let (link, rows) = try linkFixture(name)
        let size = rows.count
        XCTAssertTrue(rows.allSatisfy { $0.count == size && $0.allSatisfy { $0 == "0" || $0 == "1" } }, "a square of modules", file: file, line: line)

        // Drawn as a phone would see it: eight pixels a module, a quiet zone of four.
        let scale = 8, quiet = 4
        let side = (size + 2 * quiet) * scale
        var pixels = [UInt8](repeating: 255, count: side * side)
        for (r, row) in rows.enumerated() {
            for (c, module) in row.enumerated() where module == "1" {
                for dy in 0..<scale {
                    for dx in 0..<scale { pixels[((r + quiet) * scale + dy) * side + (c + quiet) * scale + dx] = 0 }
                }
            }
        }
        let image = CIImage(bitmapData: Data(pixels), bytesPerRow: side, size: CGSize(width: side, height: side),
                            format: .L8, colorSpace: CGColorSpaceCreateDeviceGray())
        let detector = try XCTUnwrap(CIDetector(ofType: CIDetectorTypeQRCode, context: nil,
                                                options: [CIDetectorAccuracy: CIDetectorAccuracyHigh]))
        let read = detector.features(in: image).compactMap { ($0 as? CIQRCodeFeature)?.messageString }
        XCTAssertEqual(read, [link], file: file, line: line)
    }
}
