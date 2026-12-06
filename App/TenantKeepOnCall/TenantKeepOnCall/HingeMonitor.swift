import SwiftUI
import UIKit

// The fold. iOS 27.1 reports a device's hinge through a UIKit interaction and nothing in
// SwiftUI, so this is the one bridge: a zero-size view that carries the interaction and
// publishes the posture. The shell reads it to put a column boundary on the hinge when
// the device is open, so a credential card never straddles the fold.
//
// Status and angle are all the interaction gives; it says nothing about where the hinge
// is. On the iPhone Duo in landscape it is the vertical centre line of the inner display
// (measured in phase 1), which is what the shell's half-width rule relies on. A device
// with a hinge somewhere else needs a different rule and is a phase of its own.

enum HingePosture: Equatable {
    case unknown
    case closed
    case partiallyOpen
    case fullyOpen

    /// Open enough that the display spans the fold.
    var isOpen: Bool { self == .partiallyOpen || self == .fullyOpen }
}

struct HingeMonitor: UIViewRepresentable {
    @Binding var posture: HingePosture

    /// DEBUG only: pretend the device is open, so the half-width rule can be checked on an
    /// iPad simulator, where nothing can fold.
    static var forcedOpen: Bool {
        #if DEBUG
        return CommandLine.arguments.contains("-TenantKeepHingeOpen")
        #else
        return false
        #endif
    }

    func makeCoordinator() -> Coordinator {
        Coordinator(binding: $posture)
    }

    func makeUIView(context: Context) -> UIView {
        let view = UIView(frame: .zero)
        view.isUserInteractionEnabled = false
        view.isAccessibilityElement = false
        if Self.forcedOpen {
            context.coordinator.report(.fullyOpen)
            return view
        }
        if #available(iOS 27.1, *) {
            let coordinator = context.coordinator
            let interaction = UIHingeInteraction { _, update in
                coordinator.report(HingePosture(update.hinge?.status))
            }
            view.addInteraction(interaction)
        }
        return view
    }

    func updateUIView(_ uiView: UIView, context: Context) {
        context.coordinator.binding = $posture
    }

    @MainActor
    final class Coordinator {
        nonisolated deinit {} // DeinitPathTests
        var binding: Binding<HingePosture>

        init(binding: Binding<HingePosture>) {
            self.binding = binding
        }

        func report(_ posture: HingePosture) {
            // A state write from inside a view update is refused; the interaction's
            // callback can land there, so the write is deferred a turn.
            Task { @MainActor [weak self] in
                guard let self, self.binding.wrappedValue != posture else { return }
                self.binding.wrappedValue = posture
            }
        }
    }
}

extension HingePosture {
    @available(iOS 27.1, *)
    init(_ status: UIHinge.Status?) {
        switch status {
        case .closed?:        self = .closed
        case .partiallyOpen?: self = .partiallyOpen
        case .fullyOpen?:     self = .fullyOpen
        default:              self = .unknown
        }
    }
}

/// The column rule, kept as a function so the arithmetic is in one place.
enum HingeLayout {
    /// When the device is open with a regular width, the sidebar hides and the content
    /// column ends at the centre of the display, which is where the hinge is, so the
    /// whole detail column, where credentials appear, sits on the other half.
    ///
    /// The centre of the DISPLAY, not of the safe area: the Duo's landscape safe area is
    /// inset on both sides, and half of the inset width landed the boundary 42 points
    /// short of the fold on the first run. The column starts at the leading inset, so its
    /// width is half the full width less that inset.
    ///
    /// `sidebarShown` is kept for a layout that tiles a sidebar beside the list; the open
    /// posture today has no sidebar column, the modules are a menu, so it is false.
    static let sidebarWidth: CGFloat = 260
    static let minimumContent: CGFloat = 180

    static func contentWidth(fullWidth: CGFloat, leadingInset: CGFloat, sidebarShown: Bool, open: Bool, ideal: CGFloat, fraction: CGFloat = 0.5) -> CGFloat {
        guard open else { return ideal }
        let share = (fullWidth * fraction - leadingInset).rounded(.down)
        return max(minimumContent, sidebarShown ? share - sidebarWidth : share)
    }
}

/// How wide the list column is, chosen from the menu and remembered. Balanced is the
/// default everywhere: on an open device it is the hinge, on iPad the width the list has
/// always had. The other two are for people who want the detail or the list to breathe.
enum ListWidthPreset: String, CaseIterable, Identifiable {
    case compact
    case narrow
    case balanced
    case wide

    var id: String { rawValue }

    var label: String {
        switch self {
        case .compact:  return "Compact list"
        case .narrow:   return "Narrow list"
        case .balanced: return "Balanced"
        case .wide:     return "Wide list"
        }
    }

    var symbol: String {
        switch self {
        case .compact:  return "rectangle.leadingthird.inset.filled"
        case .narrow:   return "rectangle.lefthalf.inset.filled"
        case .balanced: return "rectangle.split.2x1"
        case .wide:     return "rectangle.righthalf.inset.filled"
        }
    }

    /// The share of the display the list takes when the device is open. Balanced is the
    /// fold itself; the others move the boundary off it, which is the person's choice.
    var openFraction: CGFloat {
        switch self {
        case .compact:  return 0.28
        case .narrow:   return 0.38
        case .balanced: return 0.5
        case .wide:     return 0.62
        }
    }

    /// The ideal width of the content column in the three-column layout.
    var tiledIdeal: CGFloat {
        switch self {
        case .compact:  return 250
        case .narrow:   return 300
        case .balanced: return 380
        case .wide:     return 480
        }
    }

    static let key = "settings.listWidthPreset"

    static var stored: ListWidthPreset {
        ListWidthPreset(rawValue: UserDefaults.standard.string(forKey: key) ?? "") ?? .balanced
    }

    func store() {
        UserDefaults.standard.set(rawValue, forKey: Self.key)
    }
}

/// The three-column shell's widths. Before iOS 26 an iPad tiles every column it shows and
/// gives the detail what is left over: 104 points on an iPad mini in portrait, 194 on an
/// 11-inch iPad (measured on iOS 18.6). Where a readable detail does not fit beside the
/// modules and the list, the modules become a menu in the list's toolbar, as they are on an
/// open fold. From iOS 26 the system keeps the detail's width itself.
struct ShellColumns: Equatable {
    static let detailMinimum: CGFloat = 320
    static let listMinimum: CGFloat = 250
    /// No list width leaves too little from here up.
    static let everythingFits: CGFloat = HingeLayout.sidebarWidth + ListWidthPreset.wide.tiledIdeal + detailMinimum

    @MainActor static var tilesEverything: Bool {
        if #available(iOS 26, *) { return false }
        return UIDevice.current.userInterfaceIdiom == .pad
    }

    let sidebarFits: Bool
    /// A module list that does not fit is as wide as the shell: iOS then refuses to show it,
    /// to a swipe from the edge as much as to a button.
    let sidebar: CGFloat
    let list: CGFloat

    init(width: CGFloat, list ideal: CGFloat) {
        sidebarFits = width >= HingeLayout.sidebarWidth + ideal + Self.detailMinimum
        sidebar = sidebarFits ? HingeLayout.sidebarWidth : width
        list = sidebarFits ? ideal : max(Self.listMinimum, min(ideal, width - Self.detailMinimum))
    }
}
