import XCTest
import Security
@testable import AuthKit

/// The erase's emptying of the sign-in cache's Keychain group (fix 6, R1-1), run against a
/// Keychain of the test's own: no real keychain is read or written.
///
/// The fake behaves as a Mac's did when probed read-only on 2026-11-28: a query that does
/// not name the data protection keychain goes to the login keychain, which ignores the
/// access group, so it matches every generic password there; a query that names it is held
/// to the group.
final class CacheGroupEraseTests: XCTestCase {

    private final class FakeKeychain {
        struct Item { let group: String; let dataProtection: Bool }
        var items: [Item]
        init(_ items: [Item]) { self.items = items }

        private func matches(_ item: Item, _ query: [String: Any]) -> Bool {
            if query[kSecUseDataProtectionKeychain as String] as? Bool == true {
                guard item.dataProtection else { return false }
                if let group = query[kSecAttrAccessGroup as String] as? String { return item.group == group }
                return true
            }
            // The login keychain: the access group narrows nothing.
            return !item.dataProtection
        }

        func list(_ query: [String: Any]) -> (status: OSStatus, items: [[String: Any]]?) {
            let found = items.filter { matches($0, query) }
            if found.isEmpty { return (errSecItemNotFound, nil) }
            return (errSecSuccess, found.map { [kSecAttrAccessGroup as String: $0.group] })
        }

        func delete(_ query: [String: Any]) -> OSStatus {
            let before = items.count
            items.removeAll { matches($0, query) }
            return items.count == before ? errSecItemNotFound : errSecSuccess
        }
    }

    private let menuBar = "com.kainor.tenantkeep.menubar"
    private let ownGroup = "ABCDE12345.com.kainor.tenantkeep.menubar"

    func testTheEraseRemovesTheSignInCacheAndNothingElseTheMacHolds() {
        let keychain = FakeKeychain([
            .init(group: ownGroup, dataProtection: true),
            .init(group: ownGroup, dataProtection: true),
            .init(group: "ABCDE12345.com.example.other", dataProtection: true),
            // The person's own passwords in the login keychain. One even carries the app's
            // group name, as nothing stops a file-based item from having it.
            .init(group: "", dataProtection: false),
            .init(group: ownGroup, dataProtection: false),
            .init(group: "com.apple.safari", dataProtection: false)
        ])

        let emptied = CacheGroupErase.run(bundleIdentifier: menuBar, list: keychain.list, delete: keychain.delete)

        XCTAssertTrue(emptied)
        XCTAssertFalse(keychain.items.contains { $0.dataProtection && $0.group == ownGroup },
                       "the sign-in cache's group is emptied")
        XCTAssertEqual(keychain.items.filter { !$0.dataProtection }.count, 3,
                       "nothing in the login keychain is touched")
        XCTAssertTrue(keychain.items.contains { $0.group == "ABCDE12345.com.example.other" },
                      "another group in the data protection keychain is kept")
    }

    func testBothQueriesNameTheDataProtectionKeychain() {
        XCTAssertEqual(CacheGroupErase.listQuery[kSecUseDataProtectionKeychain as String] as? Bool, true)
        XCTAssertEqual(CacheGroupErase.deleteQuery(group: ownGroup)[kSecUseDataProtectionKeychain as String] as? Bool, true)
        XCTAssertEqual(CacheGroupErase.deleteQuery(group: ownGroup)[kSecAttrAccessGroup as String] as? String, ownGroup)
    }

    func testAnEmptyKeychainIsAnEmptyGroup() {
        let keychain = FakeKeychain([])
        XCTAssertTrue(CacheGroupErase.run(bundleIdentifier: menuBar, list: keychain.list, delete: keychain.delete))
    }

    func testAListingThatFailsSaysSomethingMayBeLeft() {
        var deletes = 0
        let emptied = CacheGroupErase.run(
            bundleIdentifier: menuBar,
            list: { _ in (errSecInteractionNotAllowed, nil) },
            delete: { _ in deletes += 1; return errSecSuccess })
        XCTAssertFalse(emptied)
        XCTAssertEqual(deletes, 0)
    }

    func testADeleteThatFailsSaysSomethingMayBeLeft() {
        let emptied = CacheGroupErase.run(
            bundleIdentifier: menuBar,
            list: { _ in (errSecSuccess, [[kSecAttrAccessGroup as String: self.ownGroup]]) },
            delete: { _ in errSecInteractionNotAllowed })
        XCTAssertFalse(emptied)
    }
}
