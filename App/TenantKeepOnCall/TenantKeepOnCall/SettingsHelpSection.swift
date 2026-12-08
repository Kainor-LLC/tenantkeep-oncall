import SwiftUI
import AuthKit

/// Settings, Help: Send Feedback, and the one way to show the first-launch tour again. On the
/// first page of Settings, where it is found without looking; the tour was a row on About,
/// where a person who had never seen the tour (a restored session skips it) did not find it.
/// The replay is the Settings sheet's own (`TourReplay`), presented over Settings by
/// `SettingsView`.
struct SettingsHelpSection: View {
    @Binding var replay: TourReplay
    /// The window's tour. Nil in previews, where there is nothing to show again.
    let tour: FirstLaunchTour?
    /// The most recent MSAL failure, for the report Send Feedback can attach.
    var lastAuthFailure: (() async -> AuthFailureDetail?)? = nil
    /// Demo data: My Requests shows its sample, and nothing is asked of the feedback service.
    var isDemo = false

    /// The section's identity, which the `settings-help` screenshot scrolls to.
    static let anchor = "settings.help"

    /// Whether the tour row is offered: only where there is a tour to show again.
    var isOffered: Bool { tour != nil }

    private var inbox: FeedbackInbox { isDemo ? FeedbackInbox.demo : FeedbackInbox.shared }

    /// What VoiceOver reads for the Send Feedback row's badge, or nil with none.
    static func unreadValue(_ count: Int) -> String? {
        switch count {
        case 0: nil
        case 1: "1 unread reply"
        default: "\(count) unread replies"
        }
    }

    var body: some View {
        Section {
            NavigationLink {
                SendFeedbackView(lastAuthFailure: lastAuthFailure, isDemo: isDemo)
            } label: {
                Label("Send Feedback", systemImage: "bubble.left.and.text.bubble.right")
            }
            .badge(inbox.unseenTotal)
            .accessibilityValue(Self.unreadValue(inbox.unseenTotal) ?? "")
            .accessibilityHint("Send Kainor a bug, a feature request, a question or a security problem, and read the replies.")
            if isOffered {
                Button(action: showTour) {
                    Label("Show the tour", systemImage: "questionmark.circle")
                }
                .accessibilityLabel("Show the tour")
                .accessibilityHint("Shows the pages from the first launch.")
            }
        } header: {
            Text("Help")
        }
        .id(Self.anchor)
        // Opening Help asks for replies and status (loop F4).
        .task { await inbox.refresh(.opened) }
    }

    /// The row's action: begins the replay over Settings, as About's row did.
    func showTour() {
        replay.begin(over: tour)
    }
}
