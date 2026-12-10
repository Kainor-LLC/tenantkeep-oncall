// FeedbackKit, the feedback code the iPhone app and the Mac menu bar app share (loop F6a,
// decided by Connor 2026-12-09): request building, the sender, App Attest, threads and seen
// marks, recovery, Notify me of replies and the Keychain item. The screens stay here. Exported
// to the whole app module, and so to its tests, as it was when this code was the app's own.
@_exported import FeedbackKit

// The seventh Keychain item, `com.kainor.tenantkeep.oncall.feedback` (approved by Connor on
// 2026-12-07, FEEDBACK-PLAN.md). What it holds, and its rules, are FeedbackKit's
// (`FeedbackKeychainRecord`, `KeychainFeedbackStore`): after first unlock, this device only,
// never synchronized, and nothing a person wrote. FeedbackKit names no item: this is the
// iPhone's name for it, passed in.
//
// It is not cleared at sign-out, like the other items that belong to the install. An
// organization's erase removes it (`OrganizationErase`, W2 item 7).

extension KeychainFeedbackStore {
    /// The iPhone's item.
    static let service = "com.kainor.tenantkeep.oncall.feedback"

    /// The iPhone's item.
    init() {
        self.init(service: Self.service)
    }
}
