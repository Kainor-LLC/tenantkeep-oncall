import SwiftUI

/// Settings, Help: the one way to show the first-launch tour again. On the first page of
/// Settings, where it is found without looking; it was a row on About, where a person who had
/// never seen the tour (a restored session skips it) did not find it. The replay is the
/// Settings sheet's own (`TourReplay`), presented over Settings by `SettingsView`.
struct SettingsHelpSection: View {
    @Binding var replay: TourReplay
    /// The window's tour. Nil in previews, where there is nothing to show again.
    let tour: FirstLaunchTour?

    /// The section's identity, which the `settings-help` screenshot scrolls to.
    static let anchor = "settings.help"

    /// Whether the row is offered: only where there is a tour to show again.
    var isOffered: Bool { tour != nil }

    var body: some View {
        if isOffered {
            Section {
                Button(action: showTour) {
                    Label("Show the tour", systemImage: "questionmark.circle")
                }
                .accessibilityLabel("Show the tour")
                .accessibilityHint("Shows the pages from the first launch.")
            } header: {
                Text("Help")
            }
            .id(Self.anchor)
        }
    }

    /// The row's action: begins the replay over Settings, as About's row did.
    func showTour() {
        replay.begin(over: tour)
    }
}
