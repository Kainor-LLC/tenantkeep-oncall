import Foundation
import AuthKit

// An organization's own app registrations on the Mac menu bar app (CUSTOM-APP-PLAN.md, A7):
// the same configuration, managed preferences and checks as the iPhone.
//
// Entered here: typed (tenant, read app, optional write app), or a registration link pasted as
// text. Each is checked by A1's rules (`OrganizationRegistration`) and A5's entry check
// (`RegistrationChecks.atEntry`), then shown on a confirmation step with the tenant and both
// IDs in full. Nothing is kept before the person confirms (`MacModel.changeOrganizationRegistration`).
// Kept in this app's own UserDefaults (`OrganizationRegistrationStore`), never a Keychain item.
//
// The link's URL scheme, `tenantkeep-oncall`, is not registered by this app: the iPhone and
// iPad app, which owns it, runs on Apple silicon Macs too, and two apps on one Mac claiming
// one scheme leave macOS to choose which opens a link. So a link reaches the Mac by being
// pasted, and ends at the same confirmation step, read by the iPhone's rules: a part it does
// not know is ignored beside known parts that can be used on their own, and the app
// protection app a link names is shown and saved, though the Mac does not enrol (A6d item 4).

/// The A5 checks after a sign-in through the organization's read app, through their public
/// entry point (`RegistrationChecks.afterSignIn`), as the iPhone runs them.
enum MacRegistrationChecks {
    /// What the checks came to. The read app's token, whose `scp` and `tid` claims the checks
    /// read, comes from `auth` pinned to the account's own tenant (`SessionPinnedAuth`), and
    /// the reads go through it on a connection of their own over `session` (a new one when
    /// nil), ended when they are done.
    static func run(_ organization: OrganizationRegistration, tenantPin: String?, account: AdminAccount,
                    auth: any AuthManaging, session: URLSession? = nil) async -> RegistrationCheckResult {
        let connection = SessionConnection(session ?? GraphClient.makeSession())
        defer { connection.end() }
        let checks = RegistrationChecks(auth: SessionPinnedAuth(base: auth, tenantId: account.tenantId)) { watched in
            GraphClient(auth: watched, connection: connection)
        }
        return await checks.afterSignIn(organization, tenantPin: tenantPin)
    }
}

/// Why a change of app registrations on the Mac was refused, each in plain words.
enum MacRegistrationChangeRefusal: Equatable {
    case managed, demo, underWay, requestsStillOut, cachesNotEmptied, notSaved, unavailable

    var sentence: String {
        switch self {
        case .managed:
            "Your organization manages which app registrations TenantKeep uses on this Mac, through a configuration profile, so they can't be changed here."
        case .demo:
            "Demo data never uses an organization's app registrations. Leave demo first."
        case .underWay:
            "A sign-in or a session restore is under way. Try again when it has finished."
        case .requestsStillOut:
            "TenantKeep was still waiting for Microsoft to answer an earlier request. Try again in a moment."
        case .cachesNotEmptied:
            "TenantKeep couldn't empty its sign-in records on this Mac. Try again. If it keeps happening, quit and open TenantKeep Menu Bar again."
        case .notSaved:
            "TenantKeep couldn't save the app registrations on this Mac. Try again."
        case .unavailable:
            "The sign-in library could not start, so nothing was changed."
        }
    }
}

/// What a change of app registrations came to.
enum MacRegistrationChangeAnswer: Equatable {
    case changed
    /// Refused, and whether the person had already been signed out for it.
    case refused(MacRegistrationChangeRefusal, signedOut: Bool)

    /// What the confirmation step says, or nil when the change was made.
    var sentence: String? {
        guard case .refused(let refusal, let signedOut) = self else { return nil }
        return (signedOut ? "You were signed out, but the app registrations were not changed. "
                          : "Nothing was changed. ") + refusal.sentence
    }
}

/// What the menu shows about whose app registrations are in use, and whether the organization
/// locks the setting and why.
struct MacRegistrationsSetting: Equatable {
    let inUse: RegistrationSource
    let managed: ManagedSignIn
    let wanted: RegistrationSource

    var line: String {
        switch inUse.organization?.origin {
        case nil: "TenantKeep's"
        case .enteredInApp: "Your organization's, saved on this Mac"
        case .managedConfiguration: "Your organization's, from a configuration profile"
        }
    }

    var isLocked: Bool { managed.locks }

    /// Why the setting is locked, or nil when it is not.
    var lockReason: String? {
        switch managed {
        case .absent:
            return nil
        case .configured:
            return "Your organization sets these through a configuration profile on this Mac, so they can't be changed here."
        case .refused(let refusal):
            let why: String
            switch refusal {
            case .invalid: why = "a value in it is missing or not valid"
            case .clashesWithTenantPin: why = "its tenant is not the one TenantKeep is pinned to"
            case .settingsDisagree: why = "two of its profiles set different values"
            }
            return "Your organization's configuration profile names app registrations TenantKeep can't use, because "
                + why + ", so TenantKeep's are used. They can't be changed here."
        }
    }

    /// Entry is offered while nothing locks the setting.
    var offersEntry: Bool { !isLocked }
    /// The way back is offered for a configuration saved on this Mac, never while locked.
    var offersWayBack: Bool { !isLocked && wanted.organization?.origin == .enteredInApp }
    /// The configuration wanted is not yet the one in use: it is put in use at the next sign-in.
    var changeWaiting: Bool { inUse != wanted }

    /// What the menu says while a change waits, or nil when none does. The organization is
    /// named as the cause only when its managed preferences are, or were, behind the change;
    /// a configuration saved on this Mac whose caches could not be emptied yet is not its doing.
    var changeWaitingLine: String? {
        guard changeWaiting else { return nil }
        if managed != .absent || inUse.organization?.origin == .managedConfiguration {
            return Self.organizationChangedLine
        }
        return wanted.organization == nil ? Self.tenantKeepsNextLine : Self.savedNextLine
    }

    static let organizationChangedLine = "Your organization changed this. The change is used at the next sign-in."
    static let savedNextLine = "The app registrations saved on this Mac are used from the next sign-in."
    static let tenantKeepsNextLine = "TenantKeep's app registrations are used from the next sign-in."
}

/// The steps of entering, confirming and going back, apart from the view so a test runs them.
@MainActor
@Observable
final class MacRegistrationFlow {
    nonisolated deinit {} // app-test-check.sh

    enum Screen: Equatable {
        case entry
        case confirm(OrganizationRegistration)
        case wayBack
    }

    enum Field: Equatable { case tenant, read, write, link }

    /// What is wrong with what was entered: the field it is under (nil for the whole
    /// configuration, as a refusal at entry), and the sentence.
    struct Problem: Equatable {
        let field: Field?
        let sentence: String
    }

    private(set) var screen: Screen?
    var tenant = ""
    var readClientId = ""
    var writeClientId = ""
    var link = ""
    /// What is wrong with what was entered, and the field it is under.
    private(set) var problem: Problem?
    /// Why the last confirm was refused.
    private(set) var refusal: String?
    private(set) var isWorking = false
    /// Said once a change is made, until the next sign-in begins (A7b R1-6).
    var finished: String? {
        guard let finishedLine, signIns() == finishedAtSignIn else { return nil }
        return finishedLine
    }
    private var finishedLine: String?
    @ObservationIgnored private var finishedAtSignIn = 0

    @ObservationIgnored private let change: (OrganizationRegistration?) async -> MacRegistrationChangeAnswer
    @ObservationIgnored private let managed: () -> ManagedSignIn
    @ObservationIgnored private let tenantPin: () -> String?
    /// How many sign-ins have begun (`MacModel.signInsBegun`).
    @ObservationIgnored private let signIns: () -> Int

    init(change: @escaping (OrganizationRegistration?) async -> MacRegistrationChangeAnswer,
         managed: @escaping () -> ManagedSignIn, tenantPin: @escaping () -> String?,
         signIns: @escaping () -> Int = { 0 }) {
        self.change = change
        self.managed = managed
        self.tenantPin = tenantPin
        self.signIns = signIns
    }

    convenience init(model: MacModel) {
        self.init(change: { await model.changeOrganizationRegistration($0) },
                  managed: { model.policyNow().signIn },
                  tenantPin: { model.policyNow().tenantPin },
                  signIns: { model.signInsBegun })
    }

    /// Typed entry, or the lock's reason when the organization manages the setting.
    func openEntry() {
        guard opened() else { return }
        tenant = ""; readClientId = ""; writeClientId = ""; link = ""
        screen = .entry
    }

    /// The confirmation step for going back to TenantKeep's registrations.
    func openWayBack() {
        guard opened() else { return }
        screen = .wayBack
    }

    private func opened() -> Bool {
        problem = nil
        refusal = nil
        finishedLine = nil
        guard !managed().locks else {
            refusal = MacRegistrationChangeRefusal.managed.sentence
            return false
        }
        return true
    }

    /// Continue from typed entry: the confirmation step for a configuration that passes, or
    /// the first problem, under its field.
    func continueEntry() {
        guard screen == .entry else { return }
        do {
            let registration = try OrganizationRegistration(tenant: tenant, readClientId: readClientId,
                                                            writeClientId: writeClientId, origin: .enteredInApp)
            proceed(registration)
        } catch let found as OrganizationRegistration.Problem {
            problem = Problem(field: Self.field(of: found), sentence: Self.sentence(for: found))
        } catch {
            problem = Problem(field: .tenant, sentence: Self.sentence(for: .tenantNotRecognized))
        }
    }

    /// Continue from a pasted registration link: the same confirmation step, or why the link
    /// is not used.
    func continueWithLink() {
        guard screen == .entry else { return }
        let text = link.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let url = URL(string: text), RegistrationLink.isRegistrationScheme(url) else {
            problem = Problem(field: .link, sentence: Self.notALinkLine)
            return
        }
        // The iPhone's rule for a part it does not know (A6b, A6 R1-4): ignored beside known
        // parts that can be used on their own, refused otherwise, so a link the iPhone takes
        // is taken here too (A6d item 4).
        switch RegistrationLink.parse(url) {
        case .success(let registration):
            proceed(registration)
        case .failure(.malformed):
            problem = Problem(field: .link, sentence: Self.notALinkLine)
        case .failure(.unknownParameter):
            problem = Problem(field: .link, sentence: Self.unknownPartLine)
        case .failure(.invalid(let found)):
            problem = Problem(field: .link, sentence: Self.sentence(for: found))
        }
    }

    private func proceed(_ registration: OrganizationRegistration) {
        if let refused = RegistrationChecks.atEntry(registration, tenantPin: tenantPin()) {
            problem = Problem(field: nil, sentence: refused.line)
            return
        }
        problem = nil
        refusal = nil
        screen = .confirm(registration)
    }

    /// The person confirmed the step shown: the configuration is kept and put in use, or
    /// TenantKeep's are, through `MacModel.changeOrganizationRegistration`. True when it was.
    @discardableResult
    func confirm() async -> Bool {
        guard !isWorking else { return false }
        let wanted: OrganizationRegistration?
        switch screen {
        case .confirm(let registration): wanted = registration
        case .wayBack: wanted = nil
        case .entry, nil: return false
        }
        isWorking = true
        refusal = nil
        let answer = await change(wanted)
        isWorking = false
        guard answer == .changed else {
            refusal = answer.sentence
            return false
        }
        screen = nil
        finishedLine = wanted == nil ? Self.wentBackLine : Self.savedLine
        finishedAtSignIn = signIns()
        return true
    }

    /// Back from the confirmation step to typed entry, with what was typed kept.
    func back() {
        guard !isWorking, case .confirm = screen else { return }
        refusal = nil
        screen = .entry
    }

    /// Nothing is kept. Not while a confirm is working.
    func cancel() {
        guard !isWorking else { return }
        screen = nil
        problem = nil
        refusal = nil
        tenant = ""; readClientId = ""; writeClientId = ""; link = ""
    }

    /// The rows the confirmation step shows, each in full, so every character can be compared
    /// with what the organization created. The app protection app has a row when a pasted
    /// link names one (`protection=`), as on the iPhone (A6d item 4).
    static func rows(_ registration: OrganizationRegistration) -> [(label: String, value: String)] {
        [("Tenant", registration.tenant),
         ("Read app", registration.readClientId),
         ("Write app", registration.writeClientId ?? noWriteApp)]
            + (registration.appProtectionClientId.map { [("App protection app", $0)] } ?? [])
    }

    /// Said under the rows when the configuration names an app protection app, or nil.
    static func appProtectionLine(_ registration: OrganizationRegistration) -> String? {
        registration.appProtectionClientId == nil ? nil : notUsedHereLine
    }

    static let noWriteApp = "None. Roles can't be activated here."
    static let notUsedHereLine = "This Mac doesn't use Intune app protection, so the app protection app is saved with the others but not signed in to here."
    static let whatHappens = [
        "Anyone signed in to TenantKeep Menu Bar on this Mac is signed out.",
        "TenantKeep empties its sign-in records on this Mac.",
        "The next sign-in goes to your organization's tenant, through these apps.",
    ]
    static let checkedAtSignIn = "At the next sign-in TenantKeep checks that these apps belong to the organization you sign in to, and that the read app can't make changes. If not, you are signed out and the menu says why."
    static let wayBackExplanation = "Anyone signed in to TenantKeep Menu Bar on this Mac is signed out and its sign-in records are emptied. The next sign-in goes through TenantKeep's apps, which your organization approves separately."
    static let macPlatformLine = "For this Mac, each app needs the iOS / macOS platform with the bundle ID com.kainor.tenantkeep.menubar."
    static let savedLine = "Saved. The next sign-in goes through your organization's app registrations."
    static let wentBackLine = "The next sign-in uses TenantKeep's app registrations."
    static let notALinkLine = "That isn't a TenantKeep registration link. It starts with tenantkeep-oncall://registration."
    static let unknownPartLine = "That link has a part TenantKeep doesn't recognize, and the parts it reads (tenant, read, write and protection) can't be used on their own, so it isn't used. Make the link again from your organization's setup."

    /// The field a problem is in.
    static func field(of problem: OrganizationRegistration.Problem) -> Field {
        switch problem {
        case .tenantMissing, .tenantNotRecognized: .tenant
        case .readClientIdMissing, .readClientIdNotGUID: .read
        case .writeClientIdNotGUID, .writeClientIdSameAsRead: .write
        // Typed entry on the Mac has no app protection field, so these come from a link only
        // (A6b; the Mac does not enrol in app protection).
        case .appProtectionClientIdNotGUID, .appProtectionClientIdSameAsAnother: .link
        }
    }

    /// Each problem in plain words, the iPhone's (`RegistrationEntry.sentence`).
    static func sentence(for problem: OrganizationRegistration.Problem) -> String {
        switch problem {
        case .tenantMissing:
            "Enter your organization's tenant ID, or one of its domains."
        case .tenantNotRecognized:
            "The tenant must be your organization's tenant ID, from the Overview page in the Entra admin center, or one of its domains, such as contoso.com. common, organizations and consumers are not one organization."
        case .readClientIdMissing:
            "Enter the read app's Application (client) ID."
        case .readClientIdNotGUID:
            "The read app's ID isn't an Application (client) ID. Copy it from the app's Overview page in the Entra admin center."
        case .writeClientIdNotGUID:
            "The write app's ID isn't an Application (client) ID. Copy it from the app's Overview page in the Entra admin center, or leave it empty."
        case .writeClientIdSameAsRead:
            "The write app must be a different app from the read app, so that the read sign-in can't make changes."
        case .appProtectionClientIdNotGUID:
            "The app protection app's ID isn't an Application (client) ID. Copy it from the app's Overview page in the Entra admin center, or leave it empty."
        case .appProtectionClientIdSameAsAnother:
            "The app protection app must be a different app from the read app and the write app."
        }
    }
}
