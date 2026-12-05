import SwiftUI
import UIKit
import PlatformSecurity

// Visual identity, carried over from kainor.com so the product reads as one thing.
//
// DESIGN NOTE: the palette and the pit-lane language come from the marketing site, but
// the structure here is deliberately iOS-native, List, NavigationStack, SF Symbols.
// A heavily custom-chromed iOS app reads as a ported web page, which is the last
// impression an infrastructure tool wants to give.
//
// The one typographic conviction: every piece of MACHINE DATA is monospaced, 
// passwords, device identifiers, serial numbers, the countdown. This is functional, not
// stylistic. An admin transcribing a random 14-character password into a console needs
// unambiguous glyphs and fixed advance width; proportional text turns l/1/I and 0/O
// into a guessing game and costs a failed logon attempt.

public enum Brand {

    // Hex rather than fractional components, so these values can be compared by eye against
    // `design/icons/README.md`, which is where the identity is defined. The previous
    // fractional triples were impossible to check against the mark, which is part of how the
    // accent drifted out of the palette unnoticed.

    /// The icon's navy field. Dark surfaces and the credential card.
    public static let field = fixed(0x16233A)

    /// Secondary text on the navy field.
    public static let mist = fixed(0xA9B6C6)

    /// The accent, for surfaces that follow the system appearance, buttons, tints, list
    /// rows, banners.
    ///
    /// ADAPTIVE, and it has to be. Both values are the icon's steel: as drawn for light
    /// appearance, lifted for dark. A single value cannot serve both, measured against
    /// white, the icon's steel is 5.30:1 and the lifted one only 3.09:1; against a dark
    /// system background the ranking reverses.
    public static let accent = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark ? uiFixed(0x6E96C2) : uiFixed(0x4A6E96)
    })

    /// The accent on the navy credential card, which is navy in BOTH appearances and so
    /// takes a fixed value rather than an adaptive one.
    ///
    /// The lifted steel, at 5.09:1 on the field. **The icon's steel as drawn measures 2.97:1
    /// here, below the 3.0 floor for a UI component**, which is why this token exists
    /// separately instead of the mark's colour being used directly. The countdown ring and
    /// the reveal timer live on this surface, so it is the one place the accent must not be
    /// taken on faith.
    public static let accentOnField = fixed(0x6E96C2)

    /// The fill behind a list's selected row, where iOS takes it from the list's tint (iPad,
    /// beside a detail). Fixed in both appearances: the row's text is white on it, and the
    /// lifted accent left white at 3.09:1. Dark enough for white on every pill a row carries.
    public static let selection = fixed(0x385682)

    private static func fixed(_ hex: UInt32) -> Color { Color(uiColor: uiFixed(hex)) }

    private static func uiFixed(_ hex: UInt32) -> UIColor {
        UIColor(
            red:   CGFloat((hex >> 16) & 0xFF) / 255,
            green: CGFloat((hex >> 8) & 0xFF) / 255,
            blue:  CGFloat(hex & 0xFF) / 255,
            alpha: 1
        )
    }

    /// Monospaced type for machine data, at a few deliberate sizes.
    ///
    /// Each size is the text style nearest it, so the type follows Dynamic Type: an admin
    /// who enlarges text to read a password off the screen gets a larger password. A fixed
    /// point size did not scale at all.
    public static func data(_ size: CGFloat, weight: Font.Weight = .regular) -> Font {
        .system(textStyle(nearest: size), design: .monospaced, weight: weight)
    }

    /// The text style whose default size is nearest `size`.
    static func textStyle(nearest size: CGFloat) -> Font.TextStyle {
        switch size {
        case ..<11.5: return .caption2
        case ..<12.5: return .caption
        case ..<14:   return .footnote
        case ..<16:   return .subheadline
        case ..<16.5: return .callout
        case ..<19:   return .body
        case ..<21:   return .title3
        case ..<25:   return .title2
        default:      return .title
        }
    }

    /// Small uppercase label used for field names. Encodes "this is a record field",
    /// which is true of the content rather than decorative. Pair with
    /// `.textCase(.uppercase)` rather than uppercasing the string.
    public static let fieldLabel = Font.system(.caption2, design: .monospaced, weight: .medium)
}

// MARK: - list headers and notes

/// A section of a module's list whose header and note scroll with its rows. A plain list pins
/// a section's own header and footer over its rows, and at the largest text sizes they covered
/// them. Here each belongs to a section with no rows, so there is nothing to pin it over. The
/// margins keep the spacing one section has where a list puts space between sections.
struct ScrollingSection<Content: View, Header: View>: View {
    /// What a list beside a detail puts above and below the rows of a section with a header or
    /// a note, at every text size, on an iPhone and an iPad. The header's or the note's own
    /// section brings it on its side of the rows; the other side is set here.
    private static var besideDetailSpace: CGFloat { 8 }

    /// Before iOS 26 a plain list draws a footer larger and semibold, in its header's style, and
    /// one given the size of the other notes was drawn on a grey band. There the note is a row,
    /// as the incidents' is.
    private static var noteIsARow: Bool {
        if #available(iOS 26, *) { false } else { true }
    }

    let note: String?
    @Environment(\.listIsBesideDetail) private var besideDetail
    let content: Content
    let header: Header

    init(note: String? = nil, @ViewBuilder content: () -> Content, @ViewBuilder header: () -> Header) {
        self.note = note
        self.content = content()
        self.header = header()
    }

    var body: some View {
        let hasHeader = Header.self != EmptyView.self
        if hasHeader {
            Section {} header: { header }.space(.bottom, 0)
        }
        Section {
            content
            if Self.noteIsARow, let note {
                Text(note)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .listRowSeparator(.hidden)
                    .listRowBackground(Color.clear)
                    .selectionDisabled()
            }
        }
            .space(.top, besideDetail && note != nil && !hasHeader ? Self.besideDetailSpace : nil)
            .space(.bottom, note != nil ? 0 : besideDetail && hasHeader ? Self.besideDetailSpace : nil)
            // Above a note, where one section draws a line only in a list beside a detail.
            .listSectionSeparator(note != nil && besideDetail && !Self.noteIsARow ? .visible : .automatic, edges: .bottom)
            // Under a header, where one section draws no line.
            .listSectionSeparator(hasHeader ? .hidden : .automatic, edges: .top)
        if !Self.noteIsARow, let note {
            Section {} footer: { Text(note) }.space(.top, 0)
        }
    }
}

extension ScrollingSection where Header == EmptyView {
    init(note: String?, @ViewBuilder content: () -> Content) {
        self.init(note: note, content: content) { EmptyView() }
    }
}

private extension View {
    /// The space on one side of a section, or nil for the list's own. Before iOS 26 it is always
    /// the list's own.
    @ViewBuilder
    func space(_ edge: Edge.Set, _ length: CGFloat?) -> some View {
        if #available(iOS 26.0, *) { listSectionMargins(edge, length) } else { self }
    }
}

// MARK: - search

extension View {
    /// The search field of a module's list: on screen when the list opens and while it scrolls.
    func listSearch(text: Binding<String>, isPresented: Binding<Bool>? = nil, prompt: LocalizedStringKey) -> some View {
        modifier(ListSearch(text: text, isPresented: isPresented, prompt: prompt))
    }
}

/// Before iOS 26 a list in a stack hides its search field under the title until it is pulled
/// down, on an iPhone and in a narrow iPad window, so there it is asked to stay. Beside a detail
/// on an iPad, and from iOS 26, the system's own place shows it.
struct ListSearch: ViewModifier {
    @Binding var text: String
    let isPresented: Binding<Bool>?
    let prompt: LocalizedStringKey
    @Environment(\.listIsBesideDetail) private var besideDetail

    @MainActor static func staysOnScreen(besideDetail: Bool) -> Bool {
        if #available(iOS 26, *) { return false }
        return !besideDetail || UIDevice.current.userInterfaceIdiom == .phone
    }

    func body(content: Content) -> some View {
        let placement: SearchFieldPlacement = Self.staysOnScreen(besideDetail: besideDetail) ? .navigationBarDrawer(displayMode: .always) : .automatic
        if let isPresented {
            content.searchable(text: $text, isPresented: isPresented, placement: placement, prompt: prompt)
        } else {
            content.searchable(text: $text, placement: placement, prompt: prompt)
        }
    }
}

// MARK: - selected rows

/// A list beside a detail column. Its selected row is filled with `Brand.selection`; the
/// controls inside its rows keep the accent.
struct SelectionList<Content: View>: View {
    @Binding var selection: String?
    @ViewBuilder let content: () -> Content

    var body: some View {
        List(selection: $selection) {
            Group { content() }.tint(Brand.accent)
        }
        .tint(Brand.selection)
    }
}

extension EnvironmentValues {
    /// The module's list is the middle of three columns, in the style iOS gives a list there.
    /// Set by the module shell: the columns' own size class is compact either way. Not set
    /// in a stack, or on the iPhone Duo open, where the list is the first of two columns.
    @Entry var listIsBesideDetail: Bool = false

    /// Set on a list row's content by `legibleWhenSelected`.
    @Entry var rowIsSelected: Bool = false
}

extension View {
    /// For a list row's content: its `rowSecondary` and `rowTextColor` text takes full strength
    /// on the selected row, whose fill, accent or grey, left it hard to read. Told by the list,
    /// because iOS does not raise `backgroundProminence` here.
    func legibleWhenSelected(_ selected: Bool) -> some View { environment(\.rowIsSelected, selected) }

    /// A row's secondary text.
    func rowSecondary() -> some View { modifier(RowText(style: AnyShapeStyle(.secondary))) }

    /// A row's coloured text. The words say it either way.
    func rowTextColor(_ color: Color) -> some View { modifier(RowText(style: AnyShapeStyle(color))) }
}

private struct RowText: ViewModifier {
    let style: AnyShapeStyle
    @Environment(\.rowIsSelected) private var selected

    func body(content: Content) -> some View {
        content.foregroundStyle(selected ? AnyShapeStyle(.primary) : style)
    }
}

// MARK: - shared primitives

/// A labelled row of machine data. Label is proportional (it's prose), value is
/// monospaced (it's data), the distinction is the point.
struct DataRow: View {
    let label: String
    let value: String?
    var monospaced: Bool = true
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        if let value, !value.isEmpty {
            // At the accessibility sizes the label goes above the value: a fixed label
            // column broke both mid-word.
            if typeSize.isAccessibilitySize {
                VStack(alignment: .leading, spacing: 2) {
                    labelText
                    valueText(value)
                }
            } else {
                HStack(alignment: .firstTextBaseline) {
                    labelText.frame(width: 116, alignment: .leading)
                    valueText(value)
                    Spacer(minLength: 0)
                }
            }
        }
    }

    private var labelText: some View {
        Text(label)
            .textCase(.uppercase)
            .font(Brand.fieldLabel)
            .foregroundStyle(.secondary)
    }

    private func valueText(_ value: String) -> some View {
        Text(value)
            .font(monospaced ? Brand.data(14) : .subheadline)
            .textSelection(.enabled)
    }
}

/// Platform glyph. Kept literal, an admin scanning a list identifies by silhouette
/// faster than by reading the OS name.
struct PlatformIcon: View {
    let systemName: String
    var body: some View {
        Image(systemName: systemName)
            .font(.title3)
            .frame(width: 30)
            .foregroundStyle(.secondary)
    }
}

/// Status pill for a device's compliance / freshness. Only appears when there is
/// something worth flagging: a row with no pill is a healthy row.
struct StatusPill: View {
    enum Kind {
        case noncompliant
        case stale(days: Int)

        var text: String {
            switch self {
            case .noncompliant: return "Not compliant"
            case .stale(let days): return "Last seen \(days)d ago"
            }
        }
        var color: Color {
            switch self {
            case .noncompliant: return .orange
            case .stale: return .secondary
            }
        }
    }

    let kind: Kind

    var body: some View {
        Text(kind.text)
            .font(.caption2.weight(.medium))
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(kind.color.opacity(0.14), in: Capsule())
            .rowTextColor(kind.color)
    }
}

/// Persistent demo indicator. Required, not optional: a screen showing
/// DEMO-Not-A-Real-Password must never be mistakable for a live tenant.
/// Which organization's devices are on screen.
///
/// Always shown in the live path, not only when switched. For a single-organization admin it
/// is quiet context; for an MSP it is the answer to the question that matters most before
/// revealing a password, whose directory am I actually looking at. A tool where that is
/// ambiguous is a tool that eventually reveals the right password to the wrong ticket.
///
/// Away from home it becomes a warning rather than a label. Absence of a banner is easy to
/// miss; a differently coloured banner is not.
struct TenantBanner: View {
    let label: String
    /// True when operating somewhere other than the signed-in account's own organization.
    let isAwayFromHome: Bool

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: isAwayFromHome ? "building.2.fill" : "building.2")
            Text(isAwayFromHome ? "Working in \(label)" : label)
                .font(.caption.weight(.medium))
                .lineLimit(1)
                .truncationMode(.middle)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        // Opaque, and out to the screen's edges, as the demo banner is and for its reasons.
        .background {
            ZStack {
                Rectangle().fill(Color(.systemBackground))
                if isAwayFromHome {
                    Rectangle().fill(Brand.accent.opacity(0.16))
                }
            }
            .ignoresSafeArea(edges: .horizontal)
        }
        .foregroundStyle(isAwayFromHome ? Brand.accent : .secondary)
        .overlay(alignment: .bottom) {
            Divider().ignoresSafeArea(edges: .horizontal)
        }
        .accessibilityLabel(isAwayFromHome
            ? "Working in another organization, \(label)"
            : "Organization, \(label)")
    }
}

struct DemoBanner: View {
    /// Demo mode's second sample customer, when it is the one on screen.
    @Environment(\.awayTenant) private var awayTenant

    var body: some View {
        HStack(spacing: 8) {
            Image(systemName: "theatermasks.fill")
            Text(awayTenant.map { "Demo data, working in " + $0 } ?? "Demo data, not connected to a tenant")
                .font(.caption.weight(.medium))
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 16)
        .padding(.vertical, 8)
        // Opaque backing, layered: a solid system background first so scrolled content
        // can't show through, then the orange wash on top for the warning colour. The color
        // by name, not the `.background` style: in a sidebar column that style is clear.
        // Out to the screen's edges, past the safe area at either side.
        .background {
            ZStack {
                Rectangle().fill(Color(.systemBackground))
                Rectangle().fill(Brand.accent.opacity(0.16))
            }
            .ignoresSafeArea(edges: .horizontal)
        }
        .foregroundStyle(Brand.accent)
        .overlay(alignment: .bottom) {
            Divider().ignoresSafeArea(edges: .horizontal)
        }
    }
}

extension View {
    /// The banner above a page of demo data, as every list and device screen has it.
    func demoBanner(_ isDemo: Bool) -> some View {
        safeAreaInset(edge: .top) {
            if isDemo { DemoBanner() }
        }
    }
}

// MARK: - the organization a write lands in

extension EnvironmentValues {
    /// The organization the screens are working in when it is not the signed-in account's
    /// own: an MSP in a customer's tenant, or demo mode's second sample customer. Nil at
    /// home. Set once on the module shell and read by the demo banner and by every write
    /// confirmation, so no confirmation can name a different organization from the banner.
    @Entry var awayTenant: String? = nil

    /// How this device confirms it's you: Face ID, Touch ID or the passcode, for the app's
    /// own words and icons. Set once on the root by `ConfirmMethodProvider`.
    @Entry var confirmMethod: ConfirmMethod = .faceID
}

/// A write confirmation's message, with the organization named when the write lands
/// somewhere other than the admin's own. For confirmation dialogs, which take only text.
func confirmationMessage(_ message: String, awayTenant: String?) -> String {
    guard let awayTenant else { return message }
    return message + "\n\nThis runs in " + awayTenant + ", not your own organization."
}

/// The same warning as a row, for the confirmation sheets and forms. Nothing at home.
struct AwayTenantNote: View {
    @Environment(\.awayTenant) private var awayTenant

    var body: some View {
        if let awayTenant {
            Label("This runs in " + awayTenant + ", not your own organization.", systemImage: "building.2.fill")
                .font(.footnote.weight(.semibold))
                .foregroundStyle(Brand.accent)
        }
    }
}

/// A short notice over the shell, gone after a few seconds: "Switched to contoso.com for
/// this alert". Announced to VoiceOver as it appears.
struct NoticeCapsule: View {
    let text: String

    var body: some View {
        Label(text, systemImage: "building.2.fill")
            .font(.footnote.weight(.semibold))
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .background(.regularMaterial, in: Capsule())
            .foregroundStyle(Brand.accent)
            .padding(.bottom, 24)
            .onAppear { AccessibilityNotification.Announcement(text).post() }
    }
}

// MARK: - dark mode support

extension Brand {
    /// The credential card sits on the app background. In light mode the navy provides
    /// its own separation; in dark mode it can read as a muddy smudge against near-black,
    /// so a hairline border restores the edge.
    static func cardBorder(for scheme: ColorScheme) -> Color {
        scheme == .dark ? Brand.mist.opacity(0.22) : .clear
    }
}
