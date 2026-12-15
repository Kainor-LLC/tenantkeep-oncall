import SwiftUI

// My Requests in Send Feedback, and a request's thread (release 2.1, loop F4). The words and
// what each control does are decided by `FeedbackInbox`, which the tests run; these views only
// lay them out.

/// The section in Send Feedback: each kept request still open, newest first, with its
/// reference, kind, when it was sent, its status in words, and a count of Kainor's replies not
/// yet opened; and, where Send Feedback sends from the app, Find my requests (loop F5), so a new
/// phone with no requests kept still has the section. Requests Kainor closed as Done or Won't
/// Do follow under Closed (FS6). Every row can be removed from My Requests by a swipe, behind
/// the same confirmation as the request's own page.
struct MyRequestsSection: View {
    let inbox: FeedbackInbox

    /// The request whose removal is being confirmed, by reference.
    @State private var removing: String?

    var body: some View {
        if !inbox.requests.isEmpty || inbox.keychainUnreadable || inbox.offersRecovery {
            Section {
                ForEach(inbox.openRequests, id: \.reference) { request in
                    requestRow(request)
                }
                if inbox.openRequests.isEmpty && !inbox.closedRequests.isEmpty {
                    Text("No open requests.")
                        .foregroundStyle(.secondary)
                }
                if inbox.offersRecovery {
                    NavigationLink {
                        FeedbackRecoveryView(inbox: inbox)
                    } label: {
                        Label("Find my requests", systemImage: "envelope.badge")
                    }
                    .accessibilityHint("Brings back requests you sent with your email, from this phone or another.")
                }
            } header: {
                Text("My Requests")
            } footer: {
                VStack(alignment: .leading, spacing: 4) {
                    // A removal asked by a swipe that did not go (FS6 R1-4).
                    if let line = inbox.removalListLine {
                        Text(line)
                    }
                    if let line = inbox.listLine {
                        Text(line)
                    } else if inbox.reading {
                        Text("Checking for replies…")
                    }
                }
            }
            if !inbox.closedRequests.isEmpty {
                Section {
                    ForEach(inbox.closedRequests, id: \.reference) { request in
                        requestRow(request)
                    }
                } header: {
                    Text("Closed")
                }
            }
        }
    }

    /// One request's row: opens its page, shows its unread replies, and offers Remove by a swipe.
    private func requestRow(_ request: FeedbackKeychainRecord.Request) -> some View {
        NavigationLink {
            FeedbackThreadView(inbox: inbox, reference: request.reference)
        } label: {
            row(request)
                .accessibilityElement(children: .ignore)
                .accessibilityLabel(inbox.rowLabel(request))
        }
        .badge(inbox.unseen(request.reference))
        .accessibilityHint("Shows the replies and lets you answer.")
        .swipeActions(edge: .trailing, allowsFullSwipe: false) {
            if inbox.offersRemoval(request.reference) {
                Button {
                    removing = request.reference
                } label: {
                    Label("Remove", systemImage: "trash")
                }
                .tint(.red)
            }
        }
        .confirmationDialog("Remove \(request.reference) from My Requests?", isPresented: Binding(
            get: { removing == request.reference },
            set: { if !$0, removing == request.reference { removing = nil } }), titleVisibility: .visible) {
            Button("Remove", role: .destructive) {
                Task { await inbox.remove(request.reference) }
            }
        } message: {
            Text(inbox.removalMessage(request.reference))
        }
    }

    private func row(_ request: FeedbackKeychainRecord.Request) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            HStack(alignment: .firstTextBaseline) {
                Text(request.reference)
                    .font(.headline)
                Spacer(minLength: 8)
                Text(inbox.statusWords(request.reference))
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            Text(subtitle(request))
                .font(.subheadline)
                .foregroundStyle(.secondary)
        }
    }

    private func subtitle(_ request: FeedbackKeychainRecord.Request) -> String {
        let sent = "Sent " + request.sent.formatted(date: .abbreviated, time: .omitted)
        guard let kind = FeedbackInbox.kindLabel(request) else { return sent }
        return kind + " · " + sent
    }
}

/// One request: its status, Kainor's replies and the person's answers in order, with time, and
/// the answer box. Opening it clears the request's badge.
struct FeedbackThreadView: View {
    let inbox: FeedbackInbox
    let reference: String

    @State private var text = ""
    @State private var confirmingRemoval = false
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        Form {
            requestSection
            if let push = inbox.push, push.isOffered, inbox.request(reference) != nil {
                notificationsSection(push)
            }
            repliesSection
            answerSection
            if !inbox.isDemo, inbox.request(reference) != nil {
                removalSection
            }
        }
        .navigationTitle(reference)
        // Again whenever a read brings a new reply of Kainor's while it is open, even one that
        // follows a deleted one and leaves the count as it was.
        .task(id: inbox.thread(reference)?.kainorTimes ?? []) {
            await inbox.markSeen(reference)
        }
        .confirmationDialog("Remove \(reference) from My Requests?", isPresented: $confirmingRemoval, titleVisibility: .visible) {
            Button("Remove", role: .destructive) {
                Task {
                    await inbox.remove(reference)
                    if inbox.request(reference) == nil { dismiss() }
                }
            }
        } message: {
            Text(inbox.removalMessage(reference))
        }
    }

    private var requestSection: some View {
        Section {
            LabeledContent("Reference", value: reference)
                .textSelection(.enabled)
            if let request = inbox.request(reference) {
                if let kind = FeedbackInbox.kindLabel(request) {
                    LabeledContent("Kind", value: kind)
                }
                LabeledContent("Sent", value: request.sent.formatted(date: .abbreviated, time: .shortened))
            }
            LabeledContent("Status", value: inbox.statusWords(reference))
        } header: {
            Text("Request")
        }
    }

    /// Notify me of replies (loop F7b), off until turned on.
    private func notificationsSection(_ push: FeedbackPush) -> some View {
        Section {
            Toggle("Notify me of replies", isOn: Binding(
                get: { push.isOn(reference) },
                set: { value in Task { await push.set(reference, on: value) } }))
                .disabled(push.isChanging(reference))
                .accessibilityHint("Sends a notification when Kainor replies to this request.")
            if let line = push.line(reference) {
                Text(line)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("Notifications")
        } footer: {
            Text("The notification says only that Kainor replied. While this is on, the feedback service holds this phone's push address for this request.")
        }
    }

    private var repliesSection: some View {
        Section {
            let replies = inbox.replies(reference)
            if replies.isEmpty {
                Text("No replies yet.")
                    .foregroundStyle(.secondary)
            } else {
                ForEach(Array(replies.enumerated()), id: \.offset) { _, reply in
                    VStack(alignment: .leading, spacing: 4) {
                        HStack(alignment: .firstTextBaseline) {
                            Text(reply.author)
                                .font(.subheadline.weight(.semibold))
                            Spacer(minLength: 8)
                            if let at = reply.at {
                                Text(at.formatted(date: .abbreviated, time: .shortened))
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        Text(verbatim: reply.text)
                            .textSelection(.enabled)
                    }
                    .accessibilityElement(children: .combine)
                }
            }
        } header: {
            Text("Replies")
        }
    }

    private var answerSection: some View {
        Section {
            Text(SendFeedbackModel.doNotInclude)
                .font(.footnote)
                .foregroundStyle(.secondary)
            TextEditor(text: $text)
                .frame(minHeight: 120)
                .disabled(inbox.answerBlock(reference) != nil)
                .accessibilityLabel("Your answer")
                .accessibilityHint(SendFeedbackModel.doNotInclude)
            Button {
                Task {
                    if await inbox.answer(reference, text: text) { text = "" }
                }
            } label: {
                if inbox.answering.contains(FeedbackReference.key(reference)) {
                    HStack(spacing: 8) {
                        ProgressView()
                        Text("Sending…")
                    }
                } else {
                    Label("Send answer", systemImage: "paperplane")
                }
            }
            .disabled(!inbox.canAnswer(reference) || !FeedbackAnswerText.canSend(text))
            if let line = inbox.answerLine(reference) {
                Text(line)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        } header: {
            Text("Your Answer")
        } footer: {
            Text(FeedbackAnswerText.isTooLong(text)
                 ? "Over the limit of \(FeedbackLimits.textCharacters.formatted()) characters."
                 : "\(text.count.formatted()) of \(FeedbackLimits.textCharacters.formatted()) characters")
        }
    }
}

extension FeedbackThreadView {
    /// Remove from My Requests (FS6): offered for any request this device holds, behind the
    /// confirmation.
    var removalSection: some View {
        Section {
            Button(role: .destructive) {
                confirmingRemoval = true
            } label: {
                Label("Remove from My Requests", systemImage: "trash")
            }
            .disabled(!inbox.offersRemoval(reference))
            .accessibilityHint("Removes this request from this device only.")
            if let line = inbox.removalLine(reference) {
                Text(line)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
    }
}

/// A request's thread opened from a notification of Kainor's reply (loop F7b), over whatever
/// the window shows, with its replies read again.
struct FeedbackThreadFromNotification: View {
    let reference: String
    let close: () -> Void
    private let inbox = FeedbackInbox.shared

    var body: some View {
        NavigationStack {
            FeedbackThreadView(inbox: inbox, reference: reference)
                .toolbar {
                    ToolbarItem(placement: .confirmationAction) {
                        Button("Done", action: close)
                    }
                }
        }
        // Presented by UIKit, outside the app's scene, so the app's accent is set here (F7d, R2-3).
        .tint(Brand.accent)
        .task { await inbox.refresh(.notified) }
    }
}
