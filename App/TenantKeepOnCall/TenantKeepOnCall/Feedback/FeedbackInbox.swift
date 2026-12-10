import Foundation
import AuthKit
import ManagedConfigKit

// My Requests (release 2.1, loop F4): the app's inbox. `FeedbackInbox` itself is in FeedbackKit
// (loop F6a); here it is made on the seventh Keychain item, this build's service address, the
// organization's `feedback.disabled` and the process's session ledger.

extension FeedbackInbox {
    /// The app's, on the seventh Keychain item and this build's service address.
    static let shared = FeedbackInbox.live()

    /// The organization's `feedback.disabled` read each time, this build's address and the
    /// device's App Attest, as Send Feedback decides them.
    static func live() -> FeedbackInbox {
        let attest = DeviceAppAttest()
        let supported = attest.isSupported
        return FeedbackInbox(store: KeychainFeedbackStore(), route: {
            FeedbackRoute.decide(feedbackDisabled: ManagedConfigStore.shared.config.feedbackDisabled,
                                 serviceAddress: FeedbackRoute.bundledAddress, attestSupported: supported)
        }, makeSender: { FeedbackSender(base: $0, attest: attest, store: KeychainFeedbackStore()) }, push: .shared,
        ledger: SharedSessionLedger.process, openedGap: Self.openedGap)
    }
}

/// Every session end in the process is announced by the one ledger, which the inbox hears
/// through FeedbackKit's protocol, since FeedbackKit imports no AuthKit.
extension SharedSessionLedger: @retroactive FeedbackSessionEnds {}
