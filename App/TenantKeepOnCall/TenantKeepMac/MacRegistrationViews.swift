import SwiftUI
import AuthKit

/// The menu's lines about whose app registrations this Mac signs in through, under the
/// signed-out header: what is in use, the organization's lock and its reason, and the ways to
/// enter the organization's own or go back to TenantKeep's (A7).
struct MacRegistrationsSection: View {
    let model: MacModel
    let flow: MacRegistrationFlow

    var body: some View {
        let setting = model.registrationsSetting
        VStack(alignment: .leading, spacing: 4) {
            LabeledContent("App registrations", value: setting.line)
                .font(.caption)
                .accessibilityElement(children: .combine)
            if let organization = setting.inUse.organization {
                Text("Tenant " + organization.tenant)
                    .font(.caption.monospaced()).foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
            if let waiting = setting.changeWaitingLine {
                Text(waiting).font(.caption).foregroundStyle(.secondary)
            }
            if let reason = setting.lockReason {
                Label(reason, systemImage: "lock.fill")
                    .font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            if let finished = flow.finished {
                Text(finished).font(.caption).foregroundStyle(.secondary)
            }
            if let refusal = flow.refusal, flow.screen == nil {
                Text(refusal).font(.caption).foregroundStyle(.orange)
                    .fixedSize(horizontal: false, vertical: true)
            }
            HStack {
                if setting.offersEntry {
                    Button("Use your organization's own app registration…") { flow.openEntry() }
                        .accessibilityHint("Enter the tenant and app IDs your organization created for TenantKeep. You confirm them before anything changes.")
                }
                if setting.offersWayBack {
                    Button("Use TenantKeep's app registrations…") { flow.openWayBack() }
                        .accessibilityHint("Asks you to confirm before anything changes.")
                }
            }
            .buttonStyle(.borderless)
            .font(.caption)
        }
    }
}

/// Typed entry, the confirmation step and the way back, in place of the menu's content while
/// one is open.
struct MacRegistrationPanel: View {
    @Bindable var flow: MacRegistrationFlow

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            switch flow.screen {
            case .entry:
                entry
            case .confirm(let registration):
                confirmation(registration)
            case .wayBack:
                wayBack
            case nil:
                EmptyView()
            }
        }
    }

    private var entry: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Your Organization's Apps").font(.headline)
            Text("Enter the IDs of the app registrations your organization created for TenantKeep. You'll see them again to confirm before anything changes.")
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            Text(MacRegistrationFlow.macPlatformLine)
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            field(.tenant, title: "Tenant", prompt: "Tenant ID or domain", text: $flow.tenant)
            field(.read, title: "Read app", prompt: "Application (client) ID", text: $flow.readClientId)
            field(.write, title: "Write app", prompt: "Optional", text: $flow.writeClientId)
            if let problem = flow.problem, problem.field == nil {
                problemLine(problem.sentence)
            }
            HStack {
                Button("Cancel") { flow.cancel() }
                Spacer()
                Button("Continue") { flow.continueEntry() }
                    .keyboardShortcut(.defaultAction)
                    .accessibilityHint("Shows the app registrations to confirm before anything changes")
            }
            Divider()
            Text("Or paste a registration link from your organization's setup.")
                .font(.caption).foregroundStyle(.secondary)
            field(.link, title: "Registration link", prompt: "tenantkeep-oncall://registration?…", text: $flow.link)
            Button("Use this link") { flow.continueWithLink() }
                .accessibilityHint("Shows the app registrations in the link to confirm before anything changes")
        }
    }

    private func confirmation(_ registration: OrganizationRegistration) -> some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Confirm App Registrations").font(.headline)
            ForEach(MacRegistrationFlow.rows(registration), id: \.label) { row in
                VStack(alignment: .leading, spacing: 2) {
                    Text(row.label).font(.caption.weight(.semibold))
                    Text(row.value).font(.caption.monospaced()).textSelection(.enabled)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .accessibilityElement(children: .combine)
            }
            if let protection = MacRegistrationFlow.appProtectionLine(registration) {
                Text(protection).font(.caption).foregroundStyle(.secondary)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Text("When You Confirm").font(.caption.weight(.semibold))
            ForEach(MacRegistrationFlow.whatHappens, id: \.self) { line in
                Label(line, systemImage: "arrow.right.circle").font(.caption)
                    .fixedSize(horizontal: false, vertical: true)
            }
            Label(MacRegistrationFlow.checkedAtSignIn, systemImage: "checkmark.shield")
                .font(.caption).foregroundStyle(.secondary)
                .fixedSize(horizontal: false, vertical: true)
            working
            HStack {
                Button("Back") { flow.back() }.disabled(flow.isWorking)
                Button("Cancel") { flow.cancel() }.disabled(flow.isWorking)
                Spacer()
                Button("Use these app registrations") { Task { await flow.confirm() } }
                    .disabled(flow.isWorking)
                    .keyboardShortcut(.defaultAction)
                    .accessibilityHint("Signs out, empties the sign-in records and saves these app registrations")
            }
        }
    }

    private var wayBack: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("Go Back to TenantKeep's App Registrations").font(.headline)
            Text(MacRegistrationFlow.wayBackExplanation).font(.caption)
                .fixedSize(horizontal: false, vertical: true)
            working
            HStack {
                Button("Cancel") { flow.cancel() }.disabled(flow.isWorking)
                Spacer()
                Button("Use TenantKeep's app registrations") { Task { await flow.confirm() } }
                    .disabled(flow.isWorking)
                    .keyboardShortcut(.defaultAction)
                    .accessibilityHint("Signs out, empties the sign-in records and forgets your organization's app registrations on this Mac")
            }
        }
    }

    @ViewBuilder
    private var working: some View {
        if flow.isWorking {
            HStack(spacing: 6) {
                ProgressView().controlSize(.small)
                Text("Signing out and emptying sign-in records. This can take up to 20 seconds.")
                    .font(.caption).foregroundStyle(.secondary)
            }
            .accessibilityElement(children: .combine)
        }
        if let refusal = flow.refusal {
            problemLine(refusal)
        }
    }

    private func field(_ which: MacRegistrationFlow.Field, title: String, prompt: String, text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Text(title).font(.caption.weight(.semibold))
            TextField(prompt, text: text)
                .textFieldStyle(.roundedBorder)
                .font(.caption.monospaced())
                .autocorrectionDisabled()
                .accessibilityLabel(title)
            if let problem = flow.problem, problem.field == which {
                problemLine(problem.sentence)
            }
        }
    }

    private func problemLine(_ sentence: String) -> some View {
        Label(sentence, systemImage: "exclamationmark.triangle")
            .font(.caption).foregroundStyle(.orange)
            .fixedSize(horizontal: false, vertical: true)
    }
}
