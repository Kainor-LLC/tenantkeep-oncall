import Foundation
import Security
import UIKit
import DiagnosticsKit

// Whether this iPhone has been unlocked since it last restarted (loop task 46).
//
// The app tells Microsoft's Intune App SDK, under a policy that encrypts organization data,
// to protect its files until the first unlock after a restart rather than whenever the phone
// is locked (`MaxFileProtectionLevel` in Info.plist). So once the phone has been unlocked
// once, the background check and a request from the watch read what they need with the phone
// locked, as they always meant to. Before that first unlock nothing protected can be read:
// not the app's files, not an after-first-unlock Keychain item, not the sign-in cache. The two
// background paths ask this first and, before the first unlock, stop: nothing read, nothing
// written, nothing retried, one diagnostics event.
//
// Not `UIApplication.isProtectedDataAvailable` alone: that is false whenever the phone is
// locked, after the first unlock too, so it would stop the very runs the cap is for. It is
// used only as the quick yes. Then three readings, none of which depends on one item the
// person may never have made (review R1-1):
//
// 1. Any Keychain item of the app's own, kept at an after-first-unlock class. iOS refuses to
//    read one with `errSecInteractionNotAllowed` only before the first unlock. Only the groups
//    whose items the app and the sign-in library make are asked, one by one, never Microsoft's
//    Intune App SDK's group (`com.microsoft.intune.mam`), which the app neither reads nor
//    writes (review R2-1). The groups: the app's default one (`com.microsoft.adalcache`, first
//    in the entitlement, where the notification switches and the licence are added), the alert
//    key's, and the sign-in library's cache (the app's own identifier), asked last, so its
//    contents are only touched when nothing else of the app's answers. The sign-in cache
//    answers for everyone signed in. An item's contents are asked for, because that is what
//    iOS refuses, and dropped unread.
// 2. When there is no such item at all, nobody is signed in and no switch is saved. Then the
//    app's own settings answer: iOS cannot read them before the first unlock either, so any
//    setting read back means it has happened. The Threat Digest's switch is one of them.
// 3. Nothing in either: an install with nothing stored, or one not yet unlocked. Both paths
//    stop. With nobody signed in, no switch saved and no setting at all there is nothing for
//    either to do, so nothing is lost; the check still asks for its next run.

enum FirstUnlock {
    /// What the answer is made from. A test sets its own.
    struct Readings {
        /// `UIApplication.isProtectedDataAvailable`.
        var protectedDataAvailable: @MainActor () -> Bool
        /// The status of reading any after-first-unlock Keychain item in the app's own groups:
        /// success, not found, or the refusal.
        var keychain: @MainActor () -> OSStatus
        /// Whether the app's own settings read back with anything in them.
        var settingsReadable: @MainActor () -> Bool
    }

    static var readings = Readings.live

    /// The answer both background paths ask.
    static func hasHappened() -> Bool { answer(readings) }

    /// True when the phone has been unlocked since it restarted, as the readings tell it.
    static func answer(_ readings: Readings) -> Bool {
        if readings.protectedDataAvailable() { return true }
        switch readings.keychain() {
        case errSecInteractionNotAllowed: return false
        case errSecItemNotFound: return readings.settingsReadable()
        // An item read, or another failure, is not the refusal: the path runs as before.
        default: return true
        }
    }

    /// The one line a skipped path leaves in the diagnostics report. Kept in memory with the
    /// rest of the report, never on disk.
    static func recordSkipped() async {
        await DiagnosticsRecorder.shared.record(.tokenSilent, .notUnlockedSinceRestart)
    }

    /// What the wrist is told when its request arrived before the first unlock.
    static let watchMessage = "Your iPhone hasn't been unlocked since it restarted. Unlock it, then try again."
}

extension FirstUnlock.Readings {
    /// The phone's own.
    static let live = FirstUnlock.Readings(
        protectedDataAvailable: { UIApplication.shared.isProtectedDataAvailable },
        keychain: {
            let prefix = (Bundle.main.object(forInfoDictionaryKey: "TKAppIdentifierPrefix") as? String)
                .flatMap { $0.isEmpty || $0.contains("$(") ? nil : $0 }
            let groups = FirstUnlock.ownGroups(teamPrefix: prefix, bundleIdentifier: Bundle.main.bundleIdentifier)
            return FirstUnlock.readAnyAfterFirstUnlockItem(groups: groups, copy: FirstUnlock.copyMatching)
        },
        settingsReadable: {
            guard let name = Bundle.main.bundleIdentifier else { return false }
            return !(UserDefaults.standard.persistentDomain(forName: name) ?? [:]).isEmpty
        })
}

extension FirstUnlock {
    /// The two after-first-unlock classes, this device only first: the sign-in cache, the
    /// switches, the licence and the alert key are kept at it.
    nonisolated static let afterFirstUnlockClasses: [CFString] = [kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                                                      kSecAttrAccessibleAfterFirstUnlock]

    /// `SecItemCopyMatching`, the item's contents dropped as soon as they arrive.
    nonisolated static func copyMatching(_ query: [String: Any]) -> OSStatus {
        var found: CFTypeRef?
        defer { found = nil }
        return SecItemCopyMatching(query as CFDictionary, &found)
    }

    /// Microsoft's Intune App SDK's group, which is never asked.
    nonisolated static let intuneGroupSuffix = "com.microsoft.intune.mam"

    /// The app's own groups, in the order they are asked, with the team's prefix: the default
    /// group, the alert key's, then the sign-in library's cache. None without a prefix (a build
    /// that was not signed): the settings reading then decides.
    nonisolated static func ownGroups(teamPrefix: String?, bundleIdentifier: String?) -> [String] {
        guard let teamPrefix, !teamPrefix.isEmpty else { return [] }
        let appID = bundleIdentifier ?? "com.kainor.tenantkeep.oncall"
        return ["com.microsoft.adalcache", appID + ".relay", appID].map { teamPrefix + $0 }
    }

    /// The query for one generic password of `accessibility` in `group`.
    nonisolated static func query(accessibility: CFString, group: String) -> [String: Any] {
        [kSecClass as String: kSecClassGenericPassword,
         kSecAttrAccessGroup as String: group,
         kSecAttrAccessible as String: accessibility,
         kSecMatchLimit as String: kSecMatchLimitOne,
         kSecReturnData as String: true,
         kSecUseDataProtectionKeychain as String: true]
    }

    /// Reads one item of each class in each of `groups` until one answers: the refusal or a
    /// read decides; not found only when no group holds anything at either class. Nothing is
    /// kept.
    nonisolated static func readAnyAfterFirstUnlockItem(groups: [String], copy: ([String: Any]) -> OSStatus) -> OSStatus {
        var last = errSecItemNotFound
        for group in groups where !group.hasSuffix(intuneGroupSuffix) {
            for accessibility in afterFirstUnlockClasses {
                let status = copy(query(accessibility: accessibility, group: group))
                if status == errSecItemNotFound { continue }
                if status == errSecInteractionNotAllowed || status == errSecSuccess { return status }
                last = status
            }
        }
        return last
    }
}
