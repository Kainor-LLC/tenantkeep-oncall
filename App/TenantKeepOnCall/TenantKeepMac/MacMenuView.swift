import SwiftUI
import AuthKit
import DiagnosticsKit
import InventoryKit
import PrivilegedAccessKit

struct MacMenuView: View {
    let model: MacModel
    @State private var tab: Tab
    /// Entering the organization's own app registrations, or going back to TenantKeep's (A7).
    @State private var registrationFlow: MacRegistrationFlow
    /// What the menu says after Copy Diagnostic Report or Email to Support, until the next.
    @State private var diagnosticsNote: String?

    init(model: MacModel, initialTab: Tab = .devices) {
        self.model = model
        _tab = State(initialValue: initialTab)
        _registrationFlow = State(initialValue: MacRegistrationFlow(model: model))
    }

    enum Tab: String, CaseIterable, Identifiable {
        case devices, roles, pulse
        var id: String { rawValue }
        var label: String {
            switch self {
            case .devices: return "Devices"
            case .roles:   return "Roles"
            case .pulse:   return "Pulse"
            }
        }
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if registrationFlow.screen != nil, !model.turnedOffByOrganization {
                MacRegistrationPanel(flow: registrationFlow)
            } else if model.turnedOffByOrganization {
                Text("TenantKeep Menu Bar").font(.headline)
                Label("Your organization has turned this app off on its Macs. Nothing is signed in and nothing is read.", systemImage: "lock")
                    .font(.caption).foregroundStyle(.secondary)
            } else {
                header
            }
            if model.mode != .signedOut, !model.turnedOffByOrganization, registrationFlow.screen == nil {
                // No Roles view when the organization turned Privileged Access off.
                let shown = Tab.allCases.filter { $0 != .roles || !model.privilegedAccessOff }
                Picker("View", selection: $tab) {
                    ForEach(shown) { Text($0.label).tag($0) }
                }
                .pickerStyle(.segmented)
                .labelsHidden()
                Group {
                    switch shown.contains(tab) ? tab : .devices {
                    case .devices: MacDevicesView(model: model)
                    case .roles:   MacRolesView(model: model)
                    case .pulse:   MacPulseView(model: model)
                    }
                }
                .frame(minHeight: 260, alignment: .top)
            }
            if let message = model.message {
                Text(message).font(.caption).foregroundStyle(.orange)
                // Beside a sign-in line about the organization's approval, as the iPhone's
                // banner offers it (C12).
                if let approvalLink = model.approvalLink {
                    HStack {
                        Link("Approve for your organization", destination: approvalLink)
                            .accessibilityHint("For an Entra administrator. Opens Microsoft's approval page in your browser.")
                        Button("Copy the approval link") {
                            NSPasteboard.general.clearContents()
                            NSPasteboard.general.setString(approvalLink.absoluteString, forType: .string)
                        }
                        .accessibilityHint("Copies the link, to send to an Entra administrator.")
                    }
                    .buttonStyle(.borderless)
                    .font(.caption)
                }
            }
            Divider()
                .onAppear { model.menuOpened() }
            // The diagnostic report, built by DiagnosticsKit as on the iPhone, from events
            // kept in memory only (C10b, `MacDiagnostics`). Offered signed out too, where a
            // failed sign-in is what needs reporting.
            HStack {
                Button("Copy Diagnostic Report") {
                    Task { diagnosticsNote = await model.copyDiagnosticReport() }
                }
                .accessibilityHint("Copies a report of recent sign-in and read outcomes for support. It holds no passwords, keys or tokens.")
                Button("Email to Support") {
                    Task { diagnosticsNote = await model.emailDiagnosticReport() }
                }
                .accessibilityHint("Opens your mail app with the report, addressed to " + DiagnosticReportText.supportAddress + ".")
                // A bug, a feature request, a question or a security problem, by email from
                // a window of its own (F6b, `MacFeedback`).
                Button("Send Feedback…") { MacFeedbackWindow.show(app: model) }
                    .accessibilityHint("Opens a window to write to Kainor. It goes by email from your mail app.")
            }
            .buttonStyle(.borderless)
            .font(.caption)
            if let diagnosticsNote {
                Text(diagnosticsNote).font(.caption).foregroundStyle(.secondary)
            }
            HStack {
                if model.mode != .signedOut, !model.turnedOffByOrganization {
                    // Not while the devices', the roles' or Tenant Pulse's Sign in again is
                    // open with Microsoft, which reads again itself once it is done, nor
                    // during an activation's sign-in (Q23, Q23e R1-2).
                    Button("Refresh") { Task { await model.refreshAll() } }
                        .disabled(!model.deviceControls.refresh)

                    Button(model.mode == .demo ? "Leave demo" : "Sign out") { Task { await model.signOut() } }
                }
                Spacer()
                Button("Quit") { NSApplication.shared.terminate(nil) }
            }
            .buttonStyle(.borderless)
            .font(.callout)
        }
        .padding(14)
        .frame(width: 380)
    }

    @ViewBuilder
    private var header: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text("TenantKeep Menu Bar").font(.headline)
            switch model.mode {
            case .signedOut:
                if model.restoring {
                    // No Sign in while the last session is being restored (`MacModel.restoring`).
                    HStack(spacing: 6) {
                        ProgressView().controlSize(.small)
                        Text("Restoring your session…").font(.caption).foregroundStyle(.secondary)
                    }
                    .accessibilityElement(children: .combine)
                } else {
                    Text("Sign in with your work account. The same account and the same rules as on your iPhone.")
                        .font(.caption).foregroundStyle(.secondary)
                    HStack {
                        Button(model.busy ? "Signing in…" : "Sign in") { Task { await model.signIn() } }
                            .disabled(model.busy)
                            .keyboardShortcut(.defaultAction)
                        // Not while a sign-in is under way (`MacModel.enterDemo`, A7 R2-4).
                        Button("Try the demo") { model.enterDemo() }
                            .disabled(model.busy)
                    }
                    .disabled(model.changingRegistrations)
                    Divider()
                    MacRegistrationsSection(model: model, flow: registrationFlow)
                }
            case .demo, .live:
                if let account = model.account {
                    Text(account.username).font(.caption).foregroundStyle(.secondary)
                }
                if model.mode == .demo {
                    Text("Demo data, not connected to a tenant").font(.caption).foregroundStyle(.orange)
                } else if let problem = model.sessionProblem {
                    Label(problem, systemImage: "exclamationmark.triangle").font(.caption).foregroundStyle(.orange)
                } else if let checked = model.sessionCheckedAt {
                    Label("Session good, checked " + checked.formatted(.relative(presentation: .named)), systemImage: "checkmark.seal")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
    }
}

struct MacDevicesView: View {
    @Bindable var model: MacModel
    @State private var expanded: String?

    var body: some View {
        let controls = model.deviceControls
        VStack(alignment: .leading, spacing: 6) {
            TextField("Device, person, serial or model", text: $model.query)
                .task { await model.devicesTabOpened() }
                .textFieldStyle(.roundedBorder)
            if model.devicesLoading && model.devices.isEmpty {
                ProgressView("Reading devices").controlSize(.small)
            } else if let error = model.devicesError {
                Text(error).font(.caption).foregroundStyle(.orange)
                MacSignInAgain(model: model, read: .devices)
                // Carries on from where the read stopped (Q17). Not once the read met a
                // claims challenge, as on the iPhone: Sign in again reads again itself.
                if controls.tryAgain {
                    Button("Try again") { Task { await model.carryOnLoadingDevices() } }
                        .font(.caption)
                        .accessibilityHint("Carries on reading the device list.")
                }
            }
            if controls.reading {
                ProgressView("Reading devices").controlSize(.small)
            }
            if controls.loadTheRest {
                Text(MenuBarDeviceList.serialNote).font(.caption).foregroundStyle(.secondary)
                Button("Load the rest") { Task { await model.carryOnLoadingDevices() } }
                    .font(.caption)
                    .accessibilityHint("Loads every device not loaded yet, so a search for part of a serial number covers the whole tenant.")
            }
            ScrollView {
                LazyVStack(alignment: .leading, spacing: 6) {
                    ForEach(model.results, id: \.id) { device in
                        VStack(alignment: .leading, spacing: 2) {
                            Button {
                                expanded = expanded == device.id ? nil : device.id
                            } label: {
                                HStack {
                                    Text(device.deviceName).font(.body.monospaced())
                                    Spacer()
                                    Text(device.complianceState ?? "").font(.caption2).foregroundStyle(device.complianceState == "compliant" ? Color.secondary : Color.orange)
                                }
                            }
                            .buttonStyle(.plain)
                            Text([device.userDisplayName ?? device.userPrincipalName, device.operatingSystemRaw, device.osVersion].compactMap { $0 }.joined(separator: " · "))
                                .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            if expanded == device.id {
                                Group {
                                    if let serial = device.serialNumber { Text("Serial " + serial).textSelection(.enabled) }
                                    if let model = device.model { Text([device.manufacturer, model].compactMap { $0 }.joined(separator: " ")) }
                                    if let synced = device.lastSyncDateTime { Text("Last check-in " + synced.formatted(.relative(presentation: .named))) }
                                    Text("Passwords and recovery keys are revealed in the full app, with Touch ID, never in the menu bar.")
                                        .foregroundStyle(.secondary)
                                }
                                .font(.caption)
                            }
                        }
                        Divider()
                    }
                }
            }
            .frame(maxHeight: 260)
            if !model.query.isEmpty && model.results.isEmpty && !model.devicesLoading {
                Text("No device matches.").font(.caption).foregroundStyle(.secondary)
            }
        }
    }
}

struct MacRolesView: View {
    let model: MacModel
    @State private var selected: EligibleAccess?
    @State private var justification = ""
    @State private var duration = ActivationRequest.defaultDuration
    @State private var outcome: String?

    /// What the view says above the list (L8 item 5, so a test sees what it shows).
    enum Notice: Equatable {
        case reading
        /// The read failed with this line; `tryAgain` when a first read was cut off.
        case failed(String, tryAgain: Bool)
        /// A read found nothing eligible.
        case nothingToActivate
        case none
    }

    static func notice(for model: MacModel) -> Notice {
        if model.rolesLoading { return .reading }
        if let error = model.rolesError {
            // A first read cut off: nothing is known yet, so a way to read it again (C3).
            return .failed(error, tryAgain: error == MenuBarActivation.interruptedReadLine)
        }
        // The iPhone's words for a check that found nothing (L1).
        if model.roles.saysNothingToActivate { return .nothingToActivate }
        return .none
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            switch Self.notice(for: model) {
            case .reading:
                ProgressView("Reading eligible roles").controlSize(.small)
            case .failed(let error, let tryAgain):
                Text(error).font(.caption).foregroundStyle(.secondary)
                MacSignInAgain(model: model, read: .roles)
                if tryAgain {
                    Button("Try again") { Task { await model.loadRoles() } }
                }
            case .nothingToActivate:
                Text(ActivationLines.nothingToActivateTitle).font(.caption.weight(.semibold))
                Text(ActivationLines.nothingToActivateExplanation).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            case .none:
                EmptyView()
            }
            ForEach(model.eligible, id: \.id) { access in
                Button {
                    selected = access
                    outcome = nil
                } label: {
                    HStack {
                        Image(systemName: selected?.id == access.id ? "largecircle.fill.circle" : "circle")
                        Text(access.displayName ?? "Eligible access")
                    }
                }
                .buttonStyle(.plain)
            }
            if let access = selected {
                Divider()
                TextField("Justification, for your tenant's audit log", text: $justification)
                    .textFieldStyle(.roundedBorder)
                Picker("For", selection: $duration) {
                    ForEach(ActivationRequest.durations, id: \.iso) { Text($0.label).tag($0.iso) }
                }
                Button(model.busy ? "Activating…" : "Activate " + (access.displayName ?? "")) {
                    Task { outcome = await model.activate(access, justification: justification, duration: duration) }
                }
                .disabled(model.busy || justification.trimmingCharacters(in: .whitespaces).count < 3)
                if let outcome { Text(outcome).font(.caption) }
            }
        }
    }
}

struct MacPulseView: View {
    let model: MacModel

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            if let error = model.pulseError {
                Text(error).font(.caption).foregroundStyle(.secondary)
                MacSignInAgain(model: model, read: .pulse)
            } else if model.degraded.isEmpty {
                Label("All services operational", systemImage: "checkmark.circle").foregroundStyle(.green)
            } else {
                Label(model.degraded.count == 1 ? "1 service degraded" : String(model.degraded.count) + " services degraded",
                      systemImage: "exclamationmark.triangle").foregroundStyle(.orange)
                ForEach(model.degraded, id: \.self) { Text($0).font(.caption) }
            }
            if let expiring = model.expiringSoon {
                LabeledContent("Expiring in 30 days", value: String(expiring))
            }
            if let score = model.secureScorePercent {
                LabeledContent("Secure Score", value: String(score) + "%")
            }
        }
    }
}

/// "Sign in again", under a read Microsoft refused with a claims challenge. Nothing otherwise,
/// and nothing once the read is still refused after signing in.
struct MacSignInAgain: View {
    let model: MacModel
    let read: MacModel.RenewableRead

    var body: some View {
        let offer = model.offer(read)
        if offer.isOffered || offer.isSigningIn {
            Button(offer.isSigningIn ? "Signing in…" : "Sign in again") {
                Task { await model.signInAgain(read) }
            }
            .disabled(offer.isSigningIn)
            .accessibilityLabel(offer.isSigningIn ? "Signing in" : "Sign in again")
            .accessibilityHint(offer.isSigningIn
                               ? "Microsoft's sign-in is open. This reads again when it finishes."
                               : "Opens Microsoft's sign-in for your account, then reads this again.")
        }
        if let note = model.signInNotes[read] {
            Text(note).font(.caption).foregroundStyle(.secondary)
        }
    }
}

#Preview("Menu, demo") {
    MacMenuView(model: MacModel(demo: true))
}
