import Foundation
import RelayKit
import UIKit
import UserNotifications
import WatchConnectivity
import WatchBridgeKit
import AuthKit
import ActionGateKit
import ApprovalsKit
import PrivilegedAccessKit
import TenantPulseKit
import SecurityKit
import AuthKitMSAL
import ManagedConfigKit

// The phone's side of the Apple Watch companion, phase 4 step B, spec 3.13.
//
// The watch is a remote for the phone: it never holds a token, so every Graph call it asks
// for happens here, with the phone's own session and the same services the phone's screens
// use, through the same gate. What goes back is a WatchGlance or a WatchReply from
// WatchBridgeKit, which by construction cannot carry a credential.
//
// The glance goes out as application context: the latest state, which the watch reads when
// it next looks, so the phone does not need the watch to be awake. Requests come in as
// messages, which wake the phone in the background when the watch asks.

@MainActor
final class WatchConnector: NSObject {
    nonisolated deinit {} // DeinitPathTests
    static let shared = WatchConnector()

    struct Handlers {
        var glance: @MainActor () async -> WatchGlance
        var decide: @MainActor (String, Bool, String) async -> WatchReply
        var activate: @MainActor (String, String, Int) async -> WatchReply
    }

    private var handlers: Handlers?
    /// For a request that woke the app in the background before any screen said which
    /// mode it is in. Dropped as soon as the screens configure.
    private var headless: Handlers?
    /// The headless request's session, ended when the screens take over: its requests still
    /// out finish, and none of its readers starts another (loop task 35).
    private var headlessSession: AppRootModel.LiveSession?
    /// False until the app's screens have said which mode it is in. A background launch for
    /// the notification check builds no screens, and must not tell the watch "signed out".
    private var configured = false
    private var session: WCSession? { WCSession.isSupported() ? WCSession.default : nil }

    /// The one push running, and whether another was asked for while it ran
    /// (OPTIMIZATION-PLAN.md, step F). Pushes used to start on every activation, each Face ID
    /// prompt included, several at once at launch, each reading seven services.
    private var pushTask: Task<Void, Never>?
    private var pushAgain = false
    /// Moves on every configure, so a glance built for the previous tenant is never sent.
    private var generation = 0
    private var lastPushed: Date?
    /// The counts the watch face last had, so it is woken only when they change.
    private var lastComplication: ComplicationSnapshot?
    /// Unforced pushes, at most this often. The wrist can ask for Update now at any time.
    static let minimumInterval: TimeInterval = 10 * 60

    func start() {
        guard let session, session.delegate == nil else { return }
        session.delegate = self
        session.activate()
    }

    /// Set when the mode changes: demo, live, or signed out (nil).
    func configure(_ handlers: Handlers?) {
        self.handlers = handlers
        headless = nil
        headlessSession?.connection.end(cancellingInFlight: false)
        headlessSession = nil
        configured = true
        generation += 1
        requestPush(force: true)
    }

    /// Asks for the glance to be sent. Forced for a tenant or mode change, a newly reachable
    /// watch and a write from the wrist; otherwise only when the last push is more than
    /// `minimumInterval` old. One runs at a time; a request while it runs runs it once more.
    func requestPush(force: Bool = false) {
        if !force, let lastPushed, Date().timeIntervalSince(lastPushed) < Self.minimumInterval { return }
        if pushTask != nil {
            pushAgain = true
            return
        }
        pushTask = Task { [weak self] in await self?.runPushes() }
    }

    /// For the background check: a push if one is due, finished before the check returns.
    func pushIfDue() async {
        requestPush()
        await pushTask?.value
    }

    private func runPushes() async {
        repeat {
            pushAgain = false
            await pushOnce()
        } while pushAgain
        pushTask = nil
    }

    /// Sends the latest glance, if a watch with the app is paired. Signed out sends an empty
    /// glance, so the wrist never shows a previous session's tenant.
    private func pushOnce() async {
        guard configured, let session, session.activationState == .activated, session.isPaired, session.isWatchAppInstalled else { return }
        let built = generation
        let glance: WatchGlance
        if let withheld = AppProtection.shared.watchWithheld {
            // An Intune app protection policy is in force and cannot reach the watch, so
            // nothing of the tenant is sent there. The same empty glance as signed out.
            glance = WatchGlance(updatedAt: Date(), tenant: "", isDemo: false, problem: withheld)
        } else if let handlers {
            glance = await handlers.glance().fitted()
        } else {
            glance = WatchGlance(updatedAt: Date(), tenant: "", isDemo: false, problem: "Sign in on your iPhone.")
        }
        // Built for a tenant the app has since left: the push the switch asked for follows.
        guard built == generation else { return }
        send(glance, over: session)
    }

    /// The glance as application context, and the face's counts over the complication
    /// channel when they changed: that one wakes the watch, from a budget of about fifty a day.
    private func send(_ glance: WatchGlance, over session: WCSession) {
        lastPushed = Date()
        PerfProbe.mark("watchPush", "approvals=" + String(glance.approvals.count))
        if let context = try? WatchBridge.encode(glance) {
            try? session.updateApplicationContext(context)
        }
        guard !glance.tenant.isEmpty else { return }
        let snapshot = ComplicationSnapshot(glance)
        guard !snapshot.shows(sameAs: lastComplication), session.isComplicationEnabled,
              session.remainingComplicationUserInfoTransfers > 0 else { return }
        session.transferCurrentComplicationUserInfo(snapshot.userInfo)
        lastComplication = snapshot
    }

    func handle(_ request: WatchRequest) async -> WatchReply {
        // A request can wake the app before the phone has been unlocked since it restarted.
        // Then nothing protected can be read, the sign-in cache included, so nothing is
        // restored, read or done: the wrist is told why, and the report says so once (loop
        // task 46). The wrist asks again when the person does; nothing here retries.
        guard FirstUnlock.hasHappened() else {
            await FirstUnlock.recordSkipped()
            return WatchReply(outcome: .failed, message: FirstUnlock.watchMessage)
        }
        // Nor is anything read or done for the wrist while the policy keeps data off it.
        if let withheld = AppProtection.shared.watchWithheld {
            return WatchReply(outcome: .failed, message: withheld)
        }
        var active = handlers
        if active == nil, !configured { active = await headlessHandlers() }
        guard let handlers = active else {
            return WatchReply(outcome: .failed, message: "Sign in on your iPhone first.")
        }
        if let problem = request.problem { return WatchReply(outcome: .failed, message: problem) }
        let reply: WatchReply
        switch request {
        case .refresh:
            let glance = await handlers.glance().fitted()
            if configured, let session { send(glance, over: session) }
            return WatchReply(outcome: .done, message: "Updated.", glance: glance)
        case .decide(let id, let approve, let reason):
            reply = await handlers.decide(id, approve, reason)
        case .activate(let id, let reason, let hours):
            reply = await handlers.activate(id, reason, hours)
        }
        // Answered as soon as the write returns. The fresh glance follows as application
        // context, rather than holding the wrist's spinner through a re-read of the tenant,
        // long enough on a weak link for the watch to give up on an approval that went through.
        requestPush(force: true)
        return reply
    }

    /// A request from the wrist can launch the app in the background, once iOS has put it
    /// away overnight, with no screen built to configure the watch. Answering "sign in
    /// first" then made Approve and Activate on the wrist useless until the phone app was
    /// opened. So the live session is restored the way the background check restores it:
    /// silently, the organization's tenant pin honoured, the live providers only, and
    /// nothing at all when nobody is signed in.
    private func headlessHandlers() async -> Handlers? {
        if let headless { return headless }
        guard let manager = await SessionAuth.shared.restoredManager(),
              let start = await Self.headlessStart(on: manager, pin: ManagedConfigStore.read().tenantPin,
                                                   windows: SessionAuth.shared.windowSignInManagers) else { return nil }
        let account = start.account
        let tenant = start.tenant
        let session = AppRootModel.LiveSession(auth: manager, tenantId: tenant, home: account)
        headlessSession = session
        let domain = account.username.split(separator: "@").last.map(String.init)
        let built = WatchHandlers.live(
            graph: session.graph, privileged: session.privileged, tenant: domain ?? "Your tenant",
            approvals: session.approvals, tenantPulse: session.tenantPulse, security: session.security,
            activationEnabled: AppSettings.shared.privilegedActivationEnabled)
        headless = built
        return built
    }

    /// Who a request that woke the app acts as, and in which organization, with the write
    /// routes the phone gives a session it restores: the organization's choice of action
    /// app as last read or set in Settings, and the one app for every action for an install
    /// from before the split whose approvals have not been read (`WriteRoutes.startingRoute`).
    /// A manager restored only for the wrist started with none, so every write asked for
    /// its own registration, which an organization that approved only TenantKeep Actions
    /// never approved (AUTH-5, the watch half). Nil when nobody is signed in or the account
    /// is outside the tenant pin. Apart from the sign-in library so a test runs it.
    ///
    /// The routes are set only on a manager the background launch restored. A window's
    /// manager, which `restoredManager()` hands back when a window is signed in (a request
    /// from the wrist during a foreground launch, or with the app open), has its routes set
    /// by its window, which settles them from the organization's approvals as they are read:
    /// setting them here from the last stored choice could overwrite a fresher settle (Q8's
    /// review). `windows` are the windows' managers.
    static func headlessStart<Auth: WriteRouteSetting & AnyObject>(
        on auth: Auth, pin: String?, windows: [AnyObject]
    ) async -> (account: AdminAccount, tenant: String)? {
        guard let account = await auth.currentAccount else { return nil }
        if let pin, account.tenantId.lowercased() != pin { return nil }
        let tenant = await auth.operatingTenantId ?? account.tenantId
        guard !windows.contains(where: { $0 === auth }) else { return (account, tenant) }
        let beforeTheSplit = await auth.pendingReadUpdate != nil
        await auth.setCombinedWrites(
            WriteRoutes.startingRoute(for: tenant, beforeTheSplit: beforeTheSplit), inTenant: tenant)
        return (account, tenant)
    }

    /// For a step the wrist cannot do, such as a fresh MFA prompt: the phone says so where
    /// the admin will see it.
    static func notifyFinishOnPhone(_ body: String) async {
        guard let shown = NotificationDetail.current().shown(title: "Finish on your iPhone", body: body) else { return }
        let content = UNMutableNotificationContent()
        content.title = shown.title
        content.body = shown.body
        content.userInfo = ["module": "privilegedAccess", "tab": "approvals"]
        let request = UNNotificationRequest(identifier: "watch-finish-" + UUID().uuidString, content: content, trigger: nil)
        try? await UNUserNotificationCenter.current().add(request)
    }
}

/// What `WatchConnector.headlessStart` needs of the sign-in manager, so a test can stand in
/// for it: who is signed in, where, whether reads still wait to move, and the write routes.
nonisolated protocol WriteRouteSetting: AuthManaging {
    var pendingReadUpdate: ReadUpdate? { get async }
    func setCombinedWrites(_ registrations: Set<AppRegistration>, inTenant tenantId: String) async
}

extension MSALAuthManager: WriteRouteSetting {}

/// Carries WatchConnectivity's reply handler across to the main actor. It is called once.
private final class ReplyBox: @unchecked Sendable {
    nonisolated deinit {} // DeinitPathTests
    let send: ([String: Any]) -> Void
    init(_ send: @escaping ([String: Any]) -> Void) { self.send = send }
}

extension WatchConnector: WCSessionDelegate {
    nonisolated func session(_ session: WCSession, activationDidCompleteWith activationState: WCSessionActivationState, error: Error?) {
        Task { @MainActor in self.requestPush(force: true) }
    }

    nonisolated func sessionDidBecomeInactive(_ session: WCSession) {}

    /// Switching to another watch: reactivate so the new one gets the glance.
    nonisolated func sessionDidDeactivate(_ session: WCSession) {
        session.activate()
    }

    nonisolated func sessionWatchStateDidChange(_ session: WCSession) {
        Task { @MainActor in self.requestPush(force: true) }
    }

    nonisolated func session(_ session: WCSession, didReceiveMessage message: [String: Any], replyHandler: @escaping ([String: Any]) -> Void) {
        let box = ReplyBox(replyHandler)
        let request = WatchBridge.decode(WatchRequest.self, from: message)
        Task { @MainActor in
            // A request can arrive with the app in the background; ask for the time to
            // finish the Graph work and answer.
            let background = UIApplication.shared.beginBackgroundTask(withName: "watch-request")
            defer { UIApplication.shared.endBackgroundTask(background) }
            let reply: WatchReply
            if let request {
                reply = await self.handle(request)
            } else {
                reply = WatchReply(outcome: .failed, message: "Update TenantKeep on your iPhone and your watch to the same version.")
            }
            box.send((try? WatchBridge.encode(reply)) ?? [:])
        }
    }
}

// MARK: - building the handlers

enum WatchHandlers {
    /// Whether the organization has turned Privileged Access off (`modules.disabled`), read
    /// at the moment of asking, as the strict confirmation is. The phone then hides the
    /// module and its Approvals tab, and the wrist lists no requests, eligible access or
    /// active roles, and decides and activates nothing, from a background launch too.
    /// Before the second review (R2-3, 2026-11-24) nothing on the watch's paths read it.
    nonisolated static var privilegedAccessOff: Bool {
        ManagedConfigStore.read().isDisabled(AppModule.privilegedAccess.rawValue)
    }

    /// An activation from the wrist whose read of what can be activated was cut off before
    /// Microsoft answered (C3).
    static let eligibleReadInterruptedMessage = "Reading what you can activate was interrupted before Microsoft answered, so nothing was activated. Try again."

    static let privilegedAccessOffMessage = "Your organization has turned off Privileged Access in TenantKeep."

    /// Approve from the wrist under strict: not sent (V2.1-PLAN.md, item 5, D4).
    static let strictApproveOnPhoneMessage = "Not sent. Your organization asks you to approve on your iPhone."
    static let strictApproveOnPhoneNotice = "Your organization asks for the requester's name, Face ID and ten seconds to undo before an approval. Approve it in TenantKeep on your iPhone."

    /// Demo: the demo approvals provider, fixed counts, and the demo eligible access the
    /// phone's Activate tab uses, so a demo activation on either shows on both. Quiet is the
    /// second sample customer, whose counts are all zero, so the wrist follows a switch.
    /// Nothing here holds a sign-in or the live service: an activation changes the demo
    /// provider's list and says it was demo.
    @MainActor
    static func demo(approvals: any ApprovalsProviding, privileged: DemoPrivilegedAccessProvider,
                     quiet: Bool = false) -> WatchConnector.Handlers {
        WatchConnector.Handlers(
            glance: {
                let pending = (try? await approvals.pending()) ?? []
                // Privileged Access off: none of it shown, as on the live glance.
                let privilegedOff = privilegedAccessOff
                let eligible = privilegedOff ? [] : (try? await privileged.eligibleAccess()) ?? []
                let active = privilegedOff ? [] : await privileged.activeAccess()
                return WatchGlance(
                    updatedAt: Date(), tenant: quiet ? "fabrikam.example (sample)" : "Demo tenant", isDemo: true,
                    health: quiet
                        ? .init(degradedServices: 0, openIncidents: 0, expiringSoon: 0, secureScorePercent: 72)
                        : .init(degradedServices: 1, openIncidents: 2, expiringSoon: 3, secureScorePercent: 61),
                    activeRoles: active.map { .init(name: $0.name, endsAt: $0.endsAt) },
                    eligible: eligible.map { access in
                        var isGroup = false
                        if case .group = access.kind { isGroup = true }
                        return .init(id: access.id, name: access.label, isGroup: isGroup)
                    },
                    approvals: pending.map(summary))
            },
            decide: { id, approve, reason in
                await decide(approvals, id: id, approve: approve, reason: reason, known: [])
            },
            activate: { id, reason, hours in
                guard !privilegedAccessOff else {
                    return WatchReply(outcome: .failed, message: privilegedAccessOffMessage)
                }
                guard let access = (try? await privileged.eligibleAccess())?.first(where: { $0.id == id }) else {
                    return WatchReply(outcome: .failed, message: "That access is no longer eligible.")
                }
                let name = access.label
                let demo = " " + DemoPrivilegedAccessProvider.nothingSentLine
                do {
                    _ = try await privileged.activate(access, justification: reason, ticketNumber: nil,
                                                      duration: "PT" + String(hours) + "H", policy: nil)
                    return WatchReply(outcome: .done, message: name + " is active." + demo)
                } catch PrivilegedAccessError.alreadyActive {
                    return WatchReply(outcome: .failed, message: name + " is already active." + demo)
                } catch {
                    return WatchReply(outcome: .failed, message: activationFailed(error, name: name).message + demo)
                }
            })
    }

    /// What the live handlers keep between pushes, for one tenant's session.
    @MainActor
    final class Memory {
        nonisolated deinit {} // DeinitPathTests
        /// Expiring items change by the day, and reading them walks every app registration.
        static let expiringLife: TimeInterval = 6 * 3_600
        private var expiring: (items: [ExpiringItem], at: Date)?
        /// The last approvals and eligible access read, so a decision or an activation from
        /// the wrist does not read the list again first.
        var pending: [PendingApproval] = []
        var eligible: [EligibleAccess] = []
        /// What the glance listed as eligible last, nil until a read of it has spoken.
        private var eligibleShown: [EligibleAccess]?

        /// What the glance lists as eligible after its read, nil when it was not read, and
        /// whether to say that read was interrupted, as the iPhone's Activate form does (C3b):
        /// a read cut off before Microsoft answered keeps what the glance listed before, and
        /// one with nothing before it says it was interrupted rather than show an empty list.
        /// Until C3b a cut-off read took Activate off the wrist even with a list known.
        func glanceEligible(after read: Result<[EligibleAccess], Error>?) -> (list: [EligibleAccess], interrupted: Bool) {
            switch read {
            case nil:
                eligibleShown = nil
                return ([], false)
            case .success(let list)?:
                eligible = list
                eligibleShown = list
                return (list, false)
            case .failure(let error)? where (error as? PrivilegedAccessError) == .cancelled:
                return (eligibleShown ?? [], eligibleShown == nil)
            case .failure?:
                eligibleShown = []
                return ([], false)
            }
        }

        func expiringItems(_ read: () async throws -> [ExpiringItem]) async -> [ExpiringItem]? {
            if let expiring, Date().timeIntervalSince(expiring.at) < Self.expiringLife { return expiring.items }
            guard let items = try? await read() else { return expiring?.items }
            expiring = (items, Date())
            return items
        }
    }

    /// Live: the session's services, every read silent, every write through the gate.
    ///
    /// The glance reads what it shows and no more (OPTIMIZATION-PLAN.md, step F): the
    /// service statuses without the issues and their posts, the latest Secure Score rather
    /// than a month, incident statuses without their alerts and evidence, and expiring
    /// items from memory for six hours.
    ///
    /// `windowEnd` is the end the window has heard (`SignInAgain.endHeardInProcess`); a test
    /// gives its own.
    @MainActor
    static func live(graph: GraphClient, privileged: PrivilegedAccessService, tenant: String, approvals: any ApprovalsProviding,
                     tenantPulse: TenantPulseService, security: SecurityService, activationEnabled: Bool,
                     windowEnd: @escaping @MainActor () -> SessionEndHeard? = SignInAgain.endHeardInProcess) -> WatchConnector.Handlers {
        let gate = GraphRoleGate(graph: graph, privileged: privileged)
        let memory = Memory()
        return WatchConnector.Handlers(
            glance: {
                // Privileged Access off: nothing of it is read, so nothing of it is shown.
                let privilegedOff = privilegedAccessOff
                // What each read failed with, for the glance's line (W1).
                let failed = GlanceFailures()
                async let overviews = failed.read { try await tenantPulse.healthOverviews() }
                async let expiring = memory.expiringItems { try await failed.passing { try await tenantPulse.expiringItems() } }
                async let score = failed.read { try await tenantPulse.secureScore(snapshots: 1) }
                async let incidents = failed.read { try await security.incidentStatuses(highOnly: false) }
                async let pending: [PendingApproval]? = privilegedOff ? [] : (failed.read { try await approvals.pending() })
                async let roles: [ActiveRole]? = privilegedOff ? nil : (failed.read { try await gate.activeRoles() })
                async let eligible = activationEnabled && !privilegedOff ? (failed.read { try await privileged.eligibleAccess() }) : nil
                let horizon = Date().addingTimeInterval(30 * 86_400)
                let latest = await score??.latest
                let percent = latest.flatMap { s -> Int? in
                    guard let current = s.currentScore, let max = s.maxScore, max > 0 else { return nil }
                    return Int((current / max * 100).rounded())
                }
                let pendingList = await pending
                if let pendingList { memory.pending = pendingList }
                // Answered, failed (and how), or not read at all, for what the glance lists (C3b).
                let eligibleRead: Result<[EligibleAccess], Error>?
                if let answer = await eligible {
                    eligibleRead = .success(answer)
                } else {
                    eligibleRead = failed.failure(answering: [EligibleAccess].self).map { .failure($0) }
                }
                let eligibleList = memory.glanceEligible(after: eligibleRead)
                return WatchGlance(
                    updatedAt: Date(), tenant: tenant, isDemo: false,
                    health: .init(degradedServices: await overviews?.filter { !$0.isOperational }.count,
                                  openIncidents: await incidents?.filter(\.isOpen).count,
                                  expiringSoon: await expiring?.filter { $0.expiresAt <= horizon }.count,
                                  secureScorePercent: percent),
                    activeRoles: (await roles ?? []).map { .init(name: $0.name, endsAt: $0.endsAt) },
                    eligible: eligibleList.list.map { access in
                        var isGroup = false
                        if case .group = access.kind { isGroup = true }
                        return .init(id: access.id, name: access.displayName ?? "Eligible access", isGroup: isGroup)
                    },
                    approvals: (pendingList ?? []).map(summary),
                    problem: glanceProblem(failures: failed.all, approvalsRead: pendingList != nil,
                                           eligibleInterrupted: eligibleList.interrupted, windowEnd: windowEnd))
            },
            decide: { id, approve, reason in
                let reply = await decide(approvals, id: id, approve: approve, reason: reason, known: memory.pending)
                if reply.outcome == .done { memory.pending.removeAll { $0.id == id } }
                return reply
            },
            activate: { id, reason, hours in
                guard !privilegedAccessOff else {
                    return WatchReply(outcome: .failed, message: privilegedAccessOffMessage)
                }
                guard activationEnabled else {
                    return WatchReply(outcome: .failed, message: "Turn on role activation in Settings on your iPhone, under Actions and Permissions, first.")
                }
                var known = memory.eligible.first(where: { $0.id == id })
                if known == nil {
                    do {
                        known = try await privileged.eligibleAccess().first(where: { $0.id == id })
                    } catch PrivilegedAccessError.cancelled {
                        // Cut off before Microsoft answered: not "no longer eligible", which
                        // would be a guess (C3). Nothing was sent.
                        return WatchReply(outcome: .failed, message: eligibleReadInterruptedMessage)
                    } catch {
                        // Any other failure says what it said before.
                    }
                }
                guard let access = known else {
                    return WatchReply(outcome: .failed, message: "That access is no longer eligible.")
                }
                let name = access.displayName ?? "the role"
                do {
                    let outcome = try await privileged.activate(access, justification: reason, ticketNumber: nil, duration: "PT" + String(hours) + "H")
                    switch outcome {
                    case .activated:              return WatchReply(outcome: .done, message: name + " is active.")
                    case .provisioning:           return WatchReply(outcome: .done, message: name + " is being applied. It becomes active on its own.")
                    case .pendingApproval:        return WatchReply(outcome: .done, message: "Sent for approval. " + name + " activates when an approver agrees.")
                    case .requested(_, let status): return WatchReply(outcome: .done, message: "Requested. PIM says " + status + ".")
                    case .refused(let status):    return WatchReply(outcome: .failed, message: "PIM refused: " + status + ".")
                    }
                } catch PrivilegedAccessError.claimsChallenge {
                    await WatchConnector.notifyFinishOnPhone("Activating " + name + " needs a fresh sign-in step. Open TenantKeep to finish.")
                    return WatchReply(outcome: .finishOnPhone, message: "Microsoft wants a fresh sign-in. Finish on your iPhone.")
                } catch {
                    return activationFailed(error, name: name)
                }
            })
    }

    /// What the wrist is told when an activation failed, other than a claims challenge.
    /// A sign-in that did not finish said "Your policy may need a ticket number" until fix 6
    /// (fix 3's last review, R2-3): nothing was sent then, and a ticket number would not
    /// help. Every other failure says what it said before.
    static func activationFailed(_ error: Error, name: String) -> WatchReply {
        switch error as? PrivilegedAccessError {
        case .signInDidNotFinish(.sessionEnded(let heard))?, .sessionEnded(_, let heard)?:
            return WatchReply(outcome: .failed, message: endedLine(heard))
        case .signInDidNotFinish?:
            return WatchReply(outcome: .failed, message: "The sign-in this needed didn't finish, so " + name + " was not activated. Activate it on your iPhone.")
        case .cancelled?:
            // Cut off before Microsoft answered: it may have arrived, so this does not say it
            // was not activated, and nothing sends it again (loop task 37).
            return WatchReply(outcome: .failed, message: "Activating " + name + " was interrupted before Microsoft answered, so it may or may not be active. Check your active roles before you try again.")
        case .notSent?:
            // Stopped before it was sent, as when the session ended first: nothing reached
            // Microsoft (C3).
            return WatchReply(outcome: .failed, message: "TenantKeep stopped before sending the activation, so " + name + " was not activated.")
        default:
            return WatchReply(outcome: .failed, message: "Couldn't activate " + name + ". Your policy may need a ticket number; use your iPhone.")
        }
    }

    /// What the wrist is told when Microsoft ended the session, by where it was heard: the
    /// words it always had at home, and in a customer the sign-in screen's point, shorter
    /// for a watch: that organization's sign-in policy can end it (L5). `consequence` is what
    /// the end stopped, nil for the glance, which stopped nothing the person asked for (W1).
    static func endedLine(_ heard: SessionEndHeard, so consequence: String? = "nothing was activated") -> String {
        let so = consequence.map { ", so " + $0 } ?? ""
        switch heard {
        case .home:
            return "Microsoft ended your sign-in" + so + ". Open TenantKeep on your iPhone to sign in again."
        case .customer(let name):
            return "Microsoft ended your sign-in while TenantKeep was working in " + (name ?? "a customer organization")
                + so + ". That organization's sign-in policy can do this. Open TenantKeep on your iPhone to sign in again."
        }
    }

    /// The glance's line. Microsoft's end of the session, heard by one of its reads, or by
    /// the window when a read failed as one after an end does: the ended line, in place of
    /// "Couldn't read PIM approvals." or a count gone missing with nothing said (W1).
    /// Otherwise what it always said: the approvals line when they could not be read. Then,
    /// when the first read of what can be activated was cut off, that it was interrupted, as
    /// the iPhone's form says under Check Interrupted (C3b).
    @MainActor
    static func glanceProblem(failures: [Error], approvalsRead: Bool, eligibleInterrupted: Bool = false,
                              windowEnd: @MainActor () -> SessionEndHeard?) -> String? {
        let heard = failures.lazy.compactMap(endHeard(by:)).first
            ?? (failures.contains(where: followsAnEnd) ? windowEnd() : nil)
        if let heard { return endedLine(heard, so: nil) }
        if !approvalsRead { return "Couldn't read PIM approvals." }
        return eligibleInterrupted ? glanceEligibleInterruptedLine : nil
    }

    /// The glance's line when its first read of what can be activated was cut off before
    /// Microsoft answered (C3b).
    static let glanceEligibleInterruptedLine = "Checking what you can activate was cut off before Microsoft answered. Update now to try again."

    /// Where the end was heard, when a glance read's failure is Microsoft's end. Privileged
    /// Access's error carries it in a case of its own.
    private static func endHeard(by error: Error) -> SessionEndHeard? {
        if case .sessionEnded(_, let heard)? = error as? PrivilegedAccessError { return heard }
        return SessionEndHeard.carried(by: error)
    }

    /// A glance read that found nobody signed in after an end: consent required, as the
    /// modules hand it on (`SignInAgain.followsAnEnd`), or Privileged Access's refusal for no
    /// account (`PrivilegedAccessService.attemptList`).
    @MainActor
    private static func followsAnEnd(_ error: Error) -> Bool {
        if let pim = error as? PrivilegedAccessError { return pim == .consentRequired || pim == .notAuthorized }
        return SignInAgain.followsAnEnd(error)
    }

    /// What the glance's reads failed with, kept while they run together (W1).
    final class GlanceFailures: @unchecked Sendable {
        nonisolated deinit {} // DeinitPathTests
        private let lock = NSLock()
        private var kept: [Error] = []
        /// Each failure by the type of answer its read was for. The glance's reads each
        /// answer with a type of their own, so this tells whose failure it was (C3b).
        private var byAnswer: [ObjectIdentifier: Error] = [:]

        var all: [Error] { lock.withLock { kept } }

        /// The failure of the read that answers with a `T`, nil when none failed.
        func failure<T>(answering: T.Type) -> Error? {
            lock.withLock { byAnswer[ObjectIdentifier(T.self)] }
        }

        /// `body`'s answer, or nil when it failed, which is kept.
        func read<T>(_ body: () async throws -> T) async -> T? {
            try? await passing(body)
        }

        /// `body`'s answer, its failure kept and thrown on.
        func passing<T>(_ body: () async throws -> T) async throws -> T {
            do {
                return try await body()
            } catch {
                lock.withLock {
                    kept.append(error)
                    byAnswer[ObjectIdentifier(T.self)] = error
                }
                throw error
            }
        }
    }

    static func summary(_ approval: PendingApproval) -> WatchGlance.Approval {
        WatchGlance.Approval(id: approval.id, requester: approval.requester, target: approval.targetLabel,
                             duration: approval.durationText, reason: approval.justification, askedAt: approval.requested)
    }

    /// The request is looked up among those the last glance read, and read again only when
    /// it is not there. Graph refuses a request somebody else already decided, so a
    /// remembered one cannot be decided twice.
    static func decide(_ approvals: any ApprovalsProviding, id: String, approve: Bool, reason: String,
                       known: [PendingApproval]) async -> WatchReply {
        // The organization's switch first: a decision from the wrist is still a decision.
        if privilegedAccessOff {
            return WatchReply(outcome: .failed, message: privilegedAccessOffMessage)
        }
        // A strict organization asks for Face ID before a decision is sent, as the phone's
        // own screen does, and for an approval the requester's name typed back and the undo
        // window too (V2.1-PLAN.md, item 5, D4). The wrist can give none of them, so nothing
        // is sent from here. Here, in the one function both the foreground and the
        // background handlers call.
        if ManagedConfigStore.read().confirmationLevel == .strict {
            if approve {
                await WatchConnector.notifyFinishOnPhone(strictApproveOnPhoneNotice)
                return WatchReply(outcome: .finishOnPhone, message: strictApproveOnPhoneMessage)
            }
            await WatchConnector.notifyFinishOnPhone("Your organization asks for Face ID before an approval. Open TenantKeep to finish.")
            return WatchReply(outcome: .finishOnPhone, message: "Your organization asks for Face ID first. Finish on your iPhone.")
        }
        var found = known.first(where: { $0.id == id })
        if found == nil { found = (try? await approvals.pending())?.first(where: { $0.id == id }) }
        guard let approval = found else {
            return WatchReply(outcome: .failed, message: ApprovalsError.nothingToDecide.message)
        }
        switch await approvals.decide(approval, approve ? .approve : .deny, justification: reason) {
        case .requested:
            return WatchReply(outcome: .done, message: (approve ? "Approved " : "Denied ") + approval.requester + ".")
        case .challenged:
            await WatchConnector.notifyFinishOnPhone("Deciding " + approval.requester + "'s request needs a fresh sign-in step.")
            return WatchReply(outcome: .finishOnPhone, message: "Microsoft wants a fresh sign-in. Finish on your iPhone.")
        case .needsActivation, .notAuthorized:
            return WatchReply(outcome: .failed, message: "Microsoft refused: you are not an approver for this request.")
        case .failed(let failure):
            if case .refused(let reason) = failure { return WatchReply(outcome: .failed, message: reason) }
            return WatchReply(outcome: .failed, message: failure.description)
        }
    }
}
