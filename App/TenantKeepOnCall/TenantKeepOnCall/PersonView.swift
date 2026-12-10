import SwiftUI
import AuthKit
import SignInTriageKit
import UserActionsKit
import DeviceActionsKit
import GroupWritesKit

// A person's page (DIGEST-AND-PEOPLE-PLAN.md, step L): the People module's detail column,
// pushed over the directory on iPhone and beside it on iPad. Their account at a glance,
// their actions, leaver checklist and groups, and their recent sign-ins with two filters.
// Each of those opens on this page's own stack, so Back returns to the person, not to the
// directory.

extension DirectoryUser {
    /// The address they sign in with. Nil when they have none, or an empty one.
    var signInAddress: String? {
        guard let upn = userPrincipalName, !upn.isEmpty else { return nil }
        return upn
    }
}

/// What the person's page opens.
enum PersonPage: Hashable {
    case actions
    case leaver
    case groups
    /// A group from the person's groups, by id: its page in the Groups module, here.
    case group(String)
    case signIn(String)
}

/// The detail column for People: the person's page, with what it opens pushed on top.
/// Built again for each person, so nothing of one person's stays on the next one's page.
struct PersonColumn: View {
    let user: DirectoryUser
    let model: SignInTriageModel
    let people: PeopleColumns
    let isDemo: Bool
    /// A group's page, for a group in the person's groups. Nil where the Groups module is
    /// off or not in this plan, and then no group opens from here.
    var makeGroupPage: ((String) -> GroupPageModel)? = nil
    /// A member on that group's page opens their own person page.
    var openPerson: ((DirectoryMember) -> Void)? = nil

    @State private var path: [PersonPage] = []
    /// Bumped on the way back from what changes the account, so the lines read it again.
    @State private var snapshotTick = 0

    var body: some View {
        NavigationStack(path: $path) {
            PersonView(
                user: user,
                model: model,
                requestConsent: people.requestConsent,
                actionsAvailable: people.makeUserActions != nil,
                groupsAvailable: people.makeGroups != nil,
                snapshot: people.snapshot,
                snapshotTick: snapshotTick)
            .demoBanner(isDemo)
            .navigationDestination(for: PersonPage.self) { page in
                destination(page).demoBanner(isDemo)
            }
        }
        .onChange(of: path) { old, new in
            // Back from the actions, the checklist or the groups: what was done shows in
            // the account lines.
            if old.dropFirst(new.count).contains(where: { !$0.isSignIn }) { snapshotTick += 1 }
        }
        #if DEBUG
        .task {
            // `-TenantKeepShot confirm` and `confirm-typed`, in demo data, go on to the
            // person's actions. Once the page is on screen, not as the stack's first
            // path: a path set before the column had arrived was sometimes dropped.
            guard ["confirm", "confirm-typed"].contains(ScreenshotRoute.requestedInDemo ?? "") else { return }
            try? await Task.sleep(for: .seconds(1))
            path = [.actions]
        }
        #endif
    }

    @ViewBuilder
    private func destination(_ page: PersonPage) -> some View {
        switch page {
        case .actions, .leaver:
            if let makeUserActions = people.makeUserActions, let upn = user.signInAddress {
                let target = UserActionTarget(userId: user.id, userPrincipalName: upn, displayName: user.displayName)
                PersonActionsPage(
                    make: { makeUserActions(target) },
                    mode: page == .leaver ? .leaver : .actions,
                    makeDeviceActions: people.makeDeviceActions,
                    privilegedSheet: people.privilegedSheet,
                    isDemo: isDemo)
            }
        case .groups:
            if let makeGroups = people.makeGroups {
                let member = GroupMember(userId: user.id, label: user.displayName ?? user.userPrincipalName ?? user.id)
                PersonGroupsView(make: { makeGroups(member) },
                                 openGroup: makeGroupPage == nil ? nil : { group in path.append(.group(group.id)) })
            }
        case .group(let id):
            if let makeGroupPage {
                GroupPageView(make: { makeGroupPage(id) }, openPerson: openPerson)
            }
        case .signIn(let id):
            if let event = model.signIn(id) {
                SignInDetailView(event: event, glossary: model.glossary)
            }
        }
    }
}

private extension PersonPage {
    var isSignIn: Bool {
        if case .signIn = self { return true }
        return false
    }
}

/// Actions and the leaver checklist, one page with the switch between them in its title bar.
/// Internal rather than private so a test can host it and tap its "Activate your role".
struct PersonActionsPage: View {
    let make: () -> UserActionsModel
    @State var mode: PersonActionsView.Mode
    let makeDeviceActions: ((DeviceActionTarget) -> DeviceActionsModel)?
    let privilegedSheet: (() -> PrivilegedAccessView)?
    /// Demo data: "Activate your role" follows the demo's own role activation switch.
    var isDemo = false
    var settings: AppSettings = .shared
    @State private var showingPrivilegedSheet = false

    var body: some View {
        // "Activate your role" is offered only when PIM activation is turned on, as on the
        // device screen: before this it was never wired here, in Actions or the checklist.
        // In demo data, the demo's own switch, not the signed-in one (C11-d item 2).
        PersonActionsView(make: make, mode: $mode,
                          activate: privilegedSheet != nil && settings.roleActivationOn(demo: isDemo)
                              ? { showingPrivilegedSheet = true } : nil,
                          makeDeviceActions: makeDeviceActions)
            .sheet(isPresented: $showingPrivilegedSheet) {
                if let privilegedSheet { privilegedSheet().opened(from: .userAction) }
            }
    }
}

struct PersonView: View {
    let user: DirectoryUser
    @Bindable var model: SignInTriageModel
    var requestConsent: (() async -> String?)?
    /// User actions are on: Actions, the leaver checklist and the account lines.
    let actionsAvailable: Bool
    /// Group changes are on: the Groups row.
    let groupsAvailable: Bool
    /// The person's state at a glance. Nil when user actions are off.
    var snapshot: ((UserActionTarget) async -> PersonSnapshot)?
    let snapshotTick: Int

    @State private var personSnapshot: PersonSnapshot?
    @State private var refreshTick = 0
    @State private var consentMessage: String?
    /// The window's sign-in after a read met Microsoft's end of the session (M4). Nil in demo.
    @Environment(\.signInAfterSessionEnded) private var signInAfterEnd

    var body: some View {
        List {
            personSection
            filterSection
            signInsSection
        }
        .navigationTitle(user.displayName ?? user.signInAddress ?? "Person")
        .navigationBarTitleDisplayMode(.inline)
        .toolbarBackground(.visible, for: .navigationBar)
        .task(id: String(snapshotTick) + "#" + String(refreshTick)) { await loadSnapshot() }
        .refreshable {
            refreshTick += 1
            await model.refreshSignIns()
        }
    }

    private var isGuest: Bool { DirectoryEntry(user).isGuest }

    private var target: UserActionTarget? {
        guard let upn = user.signInAddress else { return nil }
        return UserActionTarget(userId: user.id, userPrincipalName: upn, displayName: user.displayName)
    }

    private func loadSnapshot() async {
        guard let snapshot, let target else { personSnapshot = nil; return }
        let fresh = await snapshot(target)
        guard !Task.isCancelled else { return }
        personSnapshot = fresh
    }

    /// Who they are, then their actions, leaver checklist and groups, then their account at
    /// a glance. The links come before the account lines so they stay where they are: the
    /// lines arrive a moment later, and above the links they pushed them down by about 160
    /// points, under a tap already on its way.
    private var personSection: some View {
        Section {
            HStack(spacing: 8) {
                Text(user.signInAddress ?? user.mail ?? user.id)
                    .font(Brand.data(13))
                    .textSelection(.enabled)
                    .lineLimit(2)
                if isGuest {
                    Spacer(minLength: 8)
                    Text("Guest")
                        .font(.caption2.weight(.semibold))
                        .padding(.horizontal, 6).padding(.vertical, 2)
                        .background(Color.secondary.opacity(0.16), in: Capsule())
                }
            }
            // Both need an address; without one they would open an empty page.
            if actionsAvailable, target != nil {
                NavigationLink(value: PersonPage.actions) {
                    Label("Actions", systemImage: "person.badge.shield.checkmark")
                }
                NavigationLink(value: PersonPage.leaver) {
                    Label("Leaver Checklist", systemImage: "checklist")
                }
            }
            if groupsAvailable {
                NavigationLink(value: PersonPage.groups) {
                    Label("Groups", systemImage: "person.2.square.stack")
                }
            }
            if snapshot == nil || target == nil {
                EmptyView()
            } else if let snap = personSnapshot {
                let lines: [(String, String, Bool)] = [
                    snap.signInLine.map { ($0, snap.accountEnabled == false ? "nosign" : "checkmark.circle", snap.accountEnabled == false) },
                    snap.riskLine.map { ($0, "exclamationmark.triangle", snap.isRisky) },
                    snap.methodsLine.map { ($0, "key", false) },
                    snap.devicesLine.map { ($0, "laptopcomputer", false) }
                ].compactMap { $0 }
                ForEach(lines, id: \.0) { line in
                    Label(line.0, systemImage: line.1)
                        .font(.footnote)
                        .foregroundStyle(line.2 ? Color.orange : Color.secondary)
                }
            } else {
                HStack(spacing: 8) { ProgressView(); Text("Reading their account").font(.footnote).foregroundStyle(.secondary) }
            }
        } header: {
            Text(user.displayName ?? user.signInAddress ?? "")
        }
    }

    private var filterSection: some View {
        Section {
            Toggle("Failures only", isOn: $model.failuresOnly)
            Toggle("Last 24 hours", isOn: $model.last24Hours)
        } header: {
            Text("Sign-ins")
        } footer: {
            Text("Interactive sign-ins, newest first. Up to 20.")
        }
    }

    @ViewBuilder
    private var signInsSection: some View {
        Section {
            if model.hasNoSignInAddress {
                Text("This account has no sign-in address, so its sign-ins can't be looked up.")
                    .foregroundStyle(.secondary)
            } else if model.isLoadingSignIns && model.signIns.isEmpty {
                HStack(spacing: 8) { ProgressView(); Text("Reading the sign-in log…").font(.footnote).foregroundStyle(.secondary) }
            } else if let error = model.signInsError {
                Label {
                    Text(error).font(.footnote)
                } icon: {
                    Image(systemName: "exclamationmark.triangle").foregroundStyle(.orange)
                }
                if model.signInAgain.endHeard != nil, signInAfterEnd != nil {
                    // Microsoft ended the session: Try again would ask for a token nobody
                    // can be given (M4).
                    SignInAfterEndButton(signIn: model.signInAgain)
                } else if model.lastFailureWasConsent, let requestConsent {
                    ConsentRequestButton(request: requestConsent) { refusal in
                        consentMessage = refusal
                        if refusal == nil { model.reloadSignIns() }
                    }
                    if let consentMessage {
                        Text(consentMessage).font(.footnote).foregroundStyle(.secondary)
                    }
                } else if model.signInAgain.offer.metChallenge {
                    // Try again would send the token Microsoft refused.
                    SignInAgainButton(signIn: model.signInAgain)
                } else {
                    Button("Try again") { model.reloadSignIns() }
                }
            } else if model.signIns.isEmpty {
                Text(model.failuresOnly ? "No failed sign-ins in this window." : "No sign-ins in this window.")
                    .foregroundStyle(.secondary)
            } else {
                ForEach(model.signIns) { event in
                    NavigationLink(value: PersonPage.signIn(event.id)) {
                        SignInRow(event: event, glossary: model.glossary)
                    }
                }
            }
        }
    }
}
