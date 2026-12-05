import Foundation
import Security

// Emptying the Keychain group the sign-in cache has to itself, for an erase
// (`MSALAuthManager.forgetEveryone`). The sign-in manager hands in the Keychain's two
// calls; a test hands in a Keychain of its own, so the rule is run without touching a real
// one.
//
// Both queries name the data protection keychain. On a Mac a query without it goes to the
// file-based login keychain as well, which ignores the access group: a delete by group
// would then match every generic password the person has, not only the sign-in cache's.
// Found by fix 6's review (R1-1), when the Mac menu bar app first called the erase. The
// sign-in library keeps its cache in the data protection keychain on a Mac, and on iOS
// every item is in it, so the key changes nothing there (as in RelayKit's `RelayKeychain`).

public enum CacheGroupErase {

    public typealias List = (_ query: [String: Any]) -> (status: OSStatus, items: [[String: Any]]?)
    public typealias Delete = (_ query: [String: Any]) -> OSStatus

    /// The query that lists every generic password this app can see, with its attributes.
    public static var listQuery: [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecMatchLimit as String: kSecMatchLimitAll,
         kSecReturnAttributes as String: true,
         kSecUseDataProtectionKeychain as String: true]
    }

    /// The query that deletes every generic password in `group`, and nothing outside it.
    public static func deleteQuery(group: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrAccessGroup as String: group,
         kSecUseDataProtectionKeychain as String: true]
    }

    /// Deletes everything in each access group whose name ends in `.` + `bundleIdentifier`
    /// (the group's full name carries the team's prefix, read off an item in it). True when
    /// the group holds nothing now, as far as the Keychain says; false when the listing or a
    /// delete failed.
    public static func run(bundleIdentifier: String, list: List, delete: Delete) -> Bool {
        let own = "." + bundleIdentifier
        let listed = list(listQuery)
        // Nothing in the Keychain at all is a group with nothing in it.
        if listed.status == errSecItemNotFound { return true }
        guard listed.status == errSecSuccess, let items = listed.items else { return false }
        let groups = Set(items.compactMap { $0[kSecAttrAccessGroup as String] as? String }.filter { $0.hasSuffix(own) })
        var emptied = true
        for group in groups {
            let deleted = delete(deleteQuery(group: group))
            if deleted != errSecSuccess && deleted != errSecItemNotFound { emptied = false }
        }
        return emptied
    }
}
