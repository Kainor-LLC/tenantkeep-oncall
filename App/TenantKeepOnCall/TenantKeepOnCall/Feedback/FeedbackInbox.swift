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
    /// device's App Attest, as Send Feedback decides them, hearing the process's session ledger
    /// and asking on opening at most once a minute. A test gives its own item, route and sender
    /// (loop F7e, W2's review), or its own App Attest to run the app's route (loop FS1c), and
    /// the ledger and the gap stay the app's.
    static func live(store: (any FeedbackRecordStoring)? = nil, route: (@MainActor () -> FeedbackRoute)? = nil,
                     attest: (any FeedbackAttesting)? = nil,
                     makeSender: (@MainActor (URL) -> FeedbackSender)? = nil) -> FeedbackInbox {
        let attest = attest ?? DeviceAppAttest()
        let supported = attest.isSupported
        return FeedbackInbox(store: store ?? KeychainFeedbackStore(), route: route ?? {
            FeedbackRoute.decide(feedbackDisabled: ManagedConfigStore.shared.config.feedbackDisabled,
                                 serviceAddress: FeedbackRoute.bundledAddress, attestSupported: supported)
        }, makeSender: makeSender ?? { FeedbackSender(base: $0, attest: attest, store: KeychainFeedbackStore()) }, push: .shared,
        ledger: SharedSessionLedger.process, openedGap: Self.openedGap)
    }
}

/// Every session end in the process is announced by the one ledger, which the inbox hears
/// through FeedbackKit's protocol, since FeedbackKit imports no AuthKit.
extension SharedSessionLedger: @retroactive FeedbackSessionEnds {}
