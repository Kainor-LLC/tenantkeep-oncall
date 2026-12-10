import Foundation
import UIKit
import AuthKit

// Where a URL the app is opened with goes, and what a window answers a registration link
// with (CUSTOM-APP-PLAN.md, A4; the link decided by Connor 2026-12-08).
//
// Two kinds of URL open this app. MSAL's redirect, `msauth.com.kainor.tenantkeep.oncall://`,
// carries the answer of a broker sign-in and goes to MSAL exactly as before. The link an
// organization's configuration arrives as, `tenantkeep-oncall://registration?...`, is the
// app's own, malformed or not, and never reaches MSAL. Every link ends at the confirmation
// screen or at a sentence saying why it was not used; none is applied without the person's
// confirm.

enum RegistrationLinkRouter {

    enum Destination: Equatable {
        /// MSAL's redirect, or anything else that is not the app's link scheme: handed to
        /// MSAL, which returns false for a URL it does not know, as before A4.
        case signInLibrary
        /// The app's own link scheme.
        case registrationLink
    }

    static func destination(of url: URL) -> Destination {
        RegistrationLink.isRegistrationScheme(url) ? .registrationLink : .signInLibrary
    }

    /// Sends `url` to the sign-in library or, parsed, to `registrationLink`. Returns what
    /// the sign-in library returned for its URLs, and true for a registration link, which is
    /// always answered. Both the window's `.onOpenURL` and the app delegate go through here.
    @discardableResult
    static func open(_ url: URL, signInLibrary: (URL) -> Bool,
                     registrationLink: (Result<OrganizationRegistration, RegistrationLink.Problem>) -> Void) -> Bool {
        switch destination(of: url) {
        case .signInLibrary:
            return signInLibrary(url)
        case .registrationLink:
            registrationLink(RegistrationLink.parse(url))
            return true
        }
    }
}

/// What a window shows for the organization's own app registrations: the typed entry, or
/// the confirmation screen for a configuration typed or arrived as a link.
enum RegistrationScreen: Identifiable, Equatable {
    case entry
    case confirm(OrganizationRegistration)

    var id: String {
        switch self {
        case .entry: "entry"
        case .confirm(let registration):
            "confirm " + registration.tenant + " " + registration.readClientId + " " + (registration.writeClientId ?? "")
                + " " + (registration.appProtectionClientId ?? "")
        }
    }
}

/// What a window answers a registration link with.
enum RegistrationLinkAnswer: Equatable {
    /// The confirmation screen, which saves only on the person's confirm.
    case confirm(OrganizationRegistration)
    /// A sentence saying why the link was not used. Nothing was changed.
    case notice(RegistrationLinkNotice)
}

/// Why a registration link was not used, in plain words.
enum RegistrationLinkNotice: Equatable, Identifiable {
    case malformed
    case unknownParameter
    case invalid(OrganizationRegistration.Problem)
    /// The organization's Intune configuration sets the `signIn.` keys (A3).
    case managed
    /// Someone is signed in in this window.
    case signedIn
    /// Demo data is shown.
    case demo

    init(_ problem: RegistrationLink.Problem) {
        switch problem {
        case .malformed: self = .malformed
        case .unknownParameter: self = .unknownParameter
        case .invalid(let field): self = .invalid(field)
        }
    }

    var id: String { title + message }

    var title: String {
        switch self {
        case .malformed, .unknownParameter, .invalid: "Link Not Used"
        case .managed: "Managed by Your Organization"
        case .signedIn: "Sign Out First"
        case .demo: "Demo Data"
        }
    }

    var message: String {
        let unchanged = " Nothing was changed."
        switch self {
        case .malformed:
            return "This isn't a TenantKeep app registration link, or part of it is missing or repeated." + unchanged
                + " Ask for the link again, or enter the IDs on the sign-in screen."
        case .unknownParameter:
            // Only when the parts TenantKeep reads can't be used on their own: beside ones
            // that can, a part it doesn't know is ignored (A6b, A6 R1-4).
            return "This link has a part TenantKeep doesn't recognize, and the parts it reads (tenant, read, write and protection) can't be used on their own, so it wasn't used." + unchanged
                + " Make the link again with the setup script or on tenantkeep.app."
        case .invalid(let problem):
            return "This link can't be used. " + RegistrationEntry.sentence(for: problem) + unchanged
        case .managed:
            return "Your organization manages which app registrations TenantKeep uses, through Intune. This link changes nothing."
        case .signedIn:
            return "You're signed in. A link never signs anyone out. To use these app registrations, sign out, then open the link again." + unchanged
        case .demo:
            return "You're exploring demo data, which never uses an organization's app registrations. Leave demo data, then open the link again." + unchanged
        }
    }
}

extension AppRootModel {

    /// What this window answers a registration link with, or nil while its launch restore
    /// has not answered: the link waits for it, so a person being restored is told to sign
    /// out rather than shown a screen that would sign them out (A4). Nil too while a change
    /// of app registrations is under way here: the link waits for it, so it neither replaces
    /// nor closes the screen of a change still working (A4 R1-2).
    ///
    /// Demo data, then the organization's managed configuration, then someone signed in
    /// here, each refuse the link whatever it holds; otherwise a malformed link is refused
    /// by kind and a good one opens the confirmation screen. Nothing here saves anything.
    func answer(toLink parsed: Result<OrganizationRegistration, RegistrationLink.Problem>) -> RegistrationLinkAnswer? {
        guard !isRestoringSession, !isChangingRegistrations else { return nil }
        switch mode {
        case .demo: return .notice(.demo)
        case .live: return .notice(registrationLocked ? .managed : .signedIn)
        case .signedOut: break
        }
        if registrationLocked { return .notice(.managed) }
        switch parsed {
        case .success(let registration): return .confirm(registration)
        case .failure(let problem): return .notice(RegistrationLinkNotice(problem))
        }
    }

    /// Settings' line for whose app registrations are in use, read as the diagnostics report
    /// reads them, with the way back to TenantKeep's (A4). Nil in demo mode, which never
    /// reaches the configuration. Whether the keys that set them are only kept is read from
    /// this window's own reading (`keptSignIn`), as `registrationLocked` reads it (A6d item 2).
    /// The way back is this window's change, which marks its own sign-out
    /// (`isChangingRegistrations`).
    func appRegistrationsSetting() -> AppRegistrationsSetting? {
        if case .demo = mode { return nil }
        let managed = managedSignIn()
        return AppRegistrationsSetting(
            inUse: registrationsShown, managed: managed,
            wanted: .choosing(managed: managed, entered: registrationStore.load()),
            signInOnlyKept: keptSignIn.onlyKept(),
            goBack: { [weak self] in
                await self?.changeOrganizationRegistration(nil) ?? .refused(.unavailable, signedOut: false)
            })
    }
}

/// Shows why a registration link was not used over whatever this window is showing: the
/// sign-in screen, a sheet, or a sheet on a sheet (A4 R1-3). An alert attached to the root
/// view is not shown while that view presents a sheet, so the notice is presented by the
/// controller on top instead. A sheet already closing is passed over, and a presentation
/// still moving is waited for. The app lock is a window of its own above this one, so the
/// notice never shows over it.
@MainActor
final class LinkNoticePresenter {
    nonisolated deinit {} // DeinitPathTests

    /// The window this presenter shows in: the one `AppRootView` is drawn in.
    weak var window: UIWindow?

    init(window: UIWindow? = nil) { self.window = window }

    /// The controller a notice is presented by now, or nil while the window has none.
    func presenter() -> UIViewController? {
        guard var top = window?.rootViewController else { return nil }
        while let next = top.presentedViewController, !next.isBeingDismissed { top = next }
        return top
    }

    /// Presents `notice`, once any presentation under way has finished.
    func show(_ notice: RegistrationLinkNotice, animated: Bool = true) {
        guard let top = presenter() else { return }
        if let moving = top.transitionCoordinator ?? top.presentedViewController?.transitionCoordinator {
            moving.animate(alongsideTransition: nil) { [weak self] _ in self?.show(notice, animated: animated) }
            return
        }
        let alert = UIAlertController(title: notice.title, message: notice.message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "OK", style: .cancel))
        top.present(alert, animated: animated)
    }
}
