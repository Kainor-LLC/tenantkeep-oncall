import XCTest
import AuthKitMSAL
import RelayKit
import WatchBridgeKit
import SubscriptionKit
@testable import TenantKeepOnCall

// TenantKeep On-Call as its own app (N1, NEW-APP-PLAN.md): every identifier derived from the
// app's ID moved to com.kainor.tenantkeep.oncall together. One left behind fails quietly on
// a phone (a sign-in that never comes back, an extension that cannot read the relay key, a
// background run iOS refuses), so these check the built app against itself: the bundle the
// tests run in, the extension inside it, its Info.plist, and the constants the code uses.
// The entitlements and the StoreKit file are read from the source tree, because a simulator
// build does not expose what was signed in; whether the portal grants them is a device check.

final class BundleIdentityTests: XCTestCase {
    private let appID = "com.kainor.tenantkeep.oncall"

    private var info: [String: Any] { Bundle.main.infoDictionary ?? [:] }

    private func sourceFile(_ path: String) -> URL {
        URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent()
            .deletingLastPathComponent()
            .appendingPathComponent(path)
    }

    private func plist(_ path: String) throws -> [String: Any] {
        let data = try Data(contentsOf: sourceFile(path))
        return try XCTUnwrap(PropertyListSerialization.propertyList(from: data, format: nil) as? [String: Any])
    }

    func testTheAppAndItsTestsRunUnderTheNewID() {
        XCTAssertEqual(Bundle.main.bundleIdentifier, appID)
        XCTAssertEqual(Bundle(for: Self.self).bundleIdentifier, appID + "Tests")
    }

    func testTheNotificationExtensionInsideTheAppIsUnderTheAppID() throws {
        let plugIns = try XCTUnwrap(Bundle.main.builtInPlugInsURL)
        let found = (try? FileManager.default.contentsOfDirectory(at: plugIns, includingPropertiesForKeys: nil)) ?? []
        let ids = found.compactMap { Bundle(url: $0)?.bundleIdentifier }
        XCTAssertTrue(ids.contains(appID + ".RelayNotificationService"), "found " + ids.joined(separator: ", "))
    }

    func testTheSignInRedirectIsTheOneTheURLSchemeAndAppProtectionUse() throws {
        let redirect = AuthConfiguration.vendorDefault.redirectUri
        XCTAssertEqual(redirect, "msauth." + appID + "://auth")
        let types = try XCTUnwrap(info["CFBundleURLTypes"] as? [[String: Any]])
        let schemes = types.flatMap { ($0["CFBundleURLSchemes"] as? [String]) ?? [] }
        XCTAssertTrue(schemes.contains("msauth." + appID))
        let mam = try XCTUnwrap(info["IntuneMAMSettings"] as? [String: Any])
        XCTAssertEqual(mam["ADALRedirectUri"] as? String, redirect)
        XCTAssertEqual(mam["ADALCacheKeychainGroupOverride"] as? String, appID)
        XCTAssertEqual(mam["AppGroupIdentifiers"] as? [String], [NotificationDetail.appGroup])
    }

    /// Under a policy that encrypts organization data, Microsoft's SDK protects the app's
    /// files at the level this names, and without it at complete protection, which locks them
    /// about ten seconds after the phone locks: a background launch then died paging in a
    /// file (TestFlight 2.1 (19), loop task 46). Read from the built app, which is what the
    /// SDK reads.
    func testAppProtectionKeepsFilesReadableAfterTheFirstUnlock() throws {
        let mam = try XCTUnwrap(info["IntuneMAMSettings"] as? [String: Any])
        XCTAssertEqual(mam["MaxFileProtectionLevel"] as? String, "NSFileProtectionCompleteUntilFirstUserAuthentication")
        XCTAssertEqual(mam["MaxFileProtectionLevel"] as? String, FileProtectionType.completeUntilFirstUserAuthentication.rawValue)
    }

    func testTheBackgroundRunIsOneIOSPermits() {
        XCTAssertEqual(AlertsRunner.taskIdentifier, appID + ".notifications.refresh")
        XCTAssertEqual(info["BGTaskSchedulerPermittedIdentifiers"] as? [String], [AlertsRunner.taskIdentifier])
    }

    func testTheSharedGroupsInTheCodeAreTheOnesTheEntitlementsName() throws {
        XCTAssertEqual(NotificationDetail.appGroup, "group." + appID)
        XCTAssertEqual(RelayContract.accessGroupSuffix, appID + ".relay")
        XCTAssertEqual(ComplicationSnapshot.appGroup, "group." + appID + ".watch")

        for path in ["TenantKeepOnCall/TenantKeepOnCall.entitlements", "RelayNotificationService/RelayNotificationService.entitlements"] {
            let granted = try plist(path)
            XCTAssertEqual(granted["com.apple.security.application-groups"] as? [String], [NotificationDetail.appGroup], path)
            let keychain = (granted["keychain-access-groups"] as? [String]) ?? []
            XCTAssertTrue(keychain.contains("$(AppIdentifierPrefix)" + RelayContract.accessGroupSuffix), path)
        }
        for path in ["OnCallWatch Watch App/OnCallWatch.entitlements", "OnCallComplications/OnCallComplications.entitlements"] {
            let granted = try plist(path)
            XCTAssertEqual(granted["com.apple.security.application-groups"] as? [String], [ComplicationSnapshot.appGroup], path)
        }
    }

    // The "TenantKeep On-Call StoreKit" scheme names its StoreKit configuration by a path
    // relative to the project's xcshareddata folder. A renamed file the scheme does not follow
    // leaves the scheme running with no configuration, and Xcode says nothing until a purchase
    // fails.
    func testTheStoreKitSchemePointsAtTheStoreKitFile() throws {
        let scheme = sourceFile("TenantKeepOnCall.xcodeproj/xcshareddata/xcschemes/TenantKeep On-Call StoreKit.xcscheme")
        let xml = try String(contentsOf: scheme, encoding: .utf8)
        let block = try XCTUnwrap(xml.range(of: "<StoreKitConfigurationFileReference"), "the scheme has no StoreKit configuration")
        let rest = xml[block.upperBound...]
        let open = try XCTUnwrap(rest.range(of: "identifier = \""))
        let close = try XCTUnwrap(rest[open.upperBound...].range(of: "\""))
        let identifier = String(rest[open.upperBound..<close.lowerBound])
        let target = sourceFile("TenantKeepOnCall.xcodeproj/xcshareddata")
            .appendingPathComponent(identifier)
            .standardizedFileURL
        XCTAssertEqual(target.lastPathComponent, "TenantKeepOnCall.storekit")
        XCTAssertTrue(FileManager.default.fileExists(atPath: target.path), target.path)
    }

    func testTheStoreKitFileSellsExactlyTheCataloguesProducts() throws {
        let data = try Data(contentsOf: sourceFile("TenantKeepOnCall.storekit"))
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let groups = (root["subscriptionGroups"] as? [[String: Any]]) ?? []
        let products = groups.flatMap { ($0["subscriptions"] as? [[String: Any]]) ?? [] }
        let ids = Set(products.compactMap { $0["productID"] as? String })
        XCTAssertEqual(ids, Set(SubscriptionProduct.allCases.map(\.rawValue)))
        XCTAssertTrue(ids.allSatisfy { $0.hasPrefix(appID + ".") })
    }

    // TenantKeep On-Call's subscription group in App Store Connect, created 2026-12-01. The
    // old app's group was 22357230; a StoreKit file left on it tests purchases against the
    // wrong group.
    func testTheStoreKitFileUsesTheNewAppsSubscriptionGroup() throws {
        let data = try Data(contentsOf: sourceFile("TenantKeepOnCall.storekit"))
        let root = try XCTUnwrap(JSONSerialization.jsonObject(with: data) as? [String: Any])
        let groups = (root["subscriptionGroups"] as? [[String: Any]]) ?? []
        XCTAssertEqual(groups.compactMap { $0["id"] as? String }, ["22652016"])
        let products = groups.flatMap { ($0["subscriptions"] as? [[String: Any]]) ?? [] }
        XCTAssertEqual(products.count, SubscriptionProduct.allCases.count)
        for product in products {
            XCTAssertEqual(product["subscriptionGroupID"] as? String, "22652016", product["productID"] as? String ?? "")
        }
    }
}
