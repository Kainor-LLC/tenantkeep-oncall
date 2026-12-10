import Foundation
import AuthKit
import ActionGateKit
import PrivilegedAccessKit

// PIM approvals, phase 4 step A, pulled forward from phase 5 so the Apple Watch has a
// decision to make. Requests waiting for the signed-in admin's approval, for directory
// roles and for PIM groups, and the approve or deny that answers one.
//
// Approving is a write, so it goes through the action runner at the confirm tier with a
// justification. No role template is required up front: the approver is whoever the
// role's policy names, so Graph decides, and the gate turns a 403 into plain words.
//
// Where Microsoft put it: the lists are v1.0 for both. Deciding a group request is v1.0.
// Deciding a directory role request exists only on beta, so those two calls are pinned to
// beta and the Graph change watch carries them.
//
// Imports Foundation, AuthKit, ActionGateKit and PrivilegedAccessKit (for the consented
// scope names). The isolation guard keeps CredentialKit out of its link graph.

public enum ApprovalScopes {
    /// The same scopes activation already consents; approving needs nothing new.
    public static let roles = PrivilegedAccessGraph.roleActivateScope
    public static let groups = PrivilegedAccessGraph.groupActivateScope
    public static let module = [roles, groups]
}

public struct PendingApproval: Sendable, Equatable, Identifiable {
    public enum Kind: String, Sendable, Equatable { case role, group }

    /// The schedule request's id.
    public let id: String
    public let kind: Kind
    public let approvalId: String
    public let requester: String
    public let requesterUPN: String?
    /// The role or the group.
    public let target: String
    /// For a group: member or owner.
    public let access: String?
    public let justification: String?
    public let ticket: String?
    public let requested: Date?
    public let start: Date?
    /// ISO 8601 duration as Graph sent it, "PT8H".
    public let duration: String?
    public let end: Date?
    /// Whether Graph gave the requester's name or address. When it gave neither,
    /// `requester` is the stand-in "Someone", which is never asked to be typed back.
    public let requesterNamed: Bool
    /// Whether Graph gave the role's or the group's name. When it did not, `target` is a
    /// stand-in such as "A directory role".
    public let targetNamed: Bool

    public init(id: String, kind: Kind, approvalId: String, requester: String, requesterUPN: String?, target: String,
                access: String? = nil, justification: String?, ticket: String?, requested: Date?, start: Date?,
                duration: String?, end: Date? = nil, requesterNamed: Bool = true, targetNamed: Bool = true) {
        self.id = id
        self.kind = kind
        self.approvalId = approvalId
        self.requester = requester
        self.requesterUPN = requesterUPN
        self.target = target
        self.access = access
        self.justification = justification
        self.ticket = ticket
        self.requested = requested
        self.start = start
        self.duration = duration
        self.end = end
        self.requesterNamed = requesterNamed
        self.targetNamed = targetNamed
    }

    /// What an approval under strict asks to be typed back: the requester's name; with no
    /// name or address from Graph, the role's or the group's name; with neither, the word
    /// "approve". Never the stand-in "Someone", which names nobody.
    /// Without the spaces around it, so a name Graph sends with them can still be matched
    /// by what is typed, which is trimmed too (Q23b review, R1-4).
    public var typedBack: String {
        if requesterNamed { return requester.trimmingCharacters(in: .whitespacesAndNewlines) }
        if targetNamed { return target.trimmingCharacters(in: .whitespacesAndNewlines) }
        return Self.typedBackWord
    }

    /// What is typed back when Graph named neither the requester nor what they asked for.
    public static let typedBackWord = "approve"

    /// "Global Reader", "Ops On-Call (PIM), member".
    public var targetLabel: String { access.map { target + ", " + $0 } ?? target }

    /// "8 hours", "30 minutes", "until 27 Oct 18:00", or nil.
    public var durationText: String? {
        if let duration, let text = Self.words(isoDuration: duration) { return text }
        return nil
    }

    static func words(isoDuration: String) -> String? {
        guard isoDuration.hasPrefix("P") else { return nil }
        var days = 0, hours = 0, minutes = 0
        var number = ""
        var inTime = false
        for ch in isoDuration.dropFirst() {
            if ch == "T" { inTime = true; continue }
            if ch.isNumber { number.append(ch); continue }
            let n = Int(number) ?? 0
            number = ""
            switch ch {
            case "D": days = n
            case "H": hours = n
            case "M": if inTime { minutes = n }
            default: break
            }
        }
        var parts: [String] = []
        if days > 0 { parts.append(days == 1 ? "1 day" : String(days) + " days") }
        if hours > 0 { parts.append(hours == 1 ? "1 hour" : String(hours) + " hours") }
        if minutes > 0 { parts.append(minutes == 1 ? "1 minute" : String(minutes) + " minutes") }
        return parts.isEmpty ? nil : parts.joined(separator: " ")
    }
}

public enum ApprovalDecision: String, Sendable, Equatable {
    case approve = "Approve"
    case deny = "Deny"

    public var title: String { self == .approve ? "Approve" : "Deny" }

    /// What the screen collects before the decision is sent, in order (V2.1-PLAN.md, item 5,
    /// D4). Without strict, the confirmation sheet. Under the organization's strict
    /// confirmation, an approval asks for what a write of that weight asks for: the
    /// requester's name typed back, the app lock again and the ten-second undo window. A
    /// denial takes nothing away from anyone, so it stays the sheet and the app lock.
    public func requirements(strict: Bool) -> [ConfirmationRequirement] {
        guard strict else { return [.confirmSheet] }
        switch self {
        case .approve: return ActionTier.destructive.requirements
        case .deny:    return [.confirmSheet, .appLockReprompt]
        }
    }
}

public enum ApprovalsError: Error, Sendable, Equatable, SignInRenewalCarrying, SessionEndCarrying {
    case consentRequired
    /// Microsoft ended the session (`GraphError.sessionEnded`): the screen says so, with
    /// where it was heard, and offers the sign-in (M4). Not a permission.
    case sessionEnded(SessionEndHeard)
    /// The list refused with a claims challenge: the screen offers Sign in again.
    case signInRenewal(SignInRenewal)
    case notAuthorized
    case unavailable
    case nothingToDecide

    public var message: String {
        switch self {
        case .consentRequired: return "This organization hasn't granted TenantKeep the PIM permissions yet. Turn on role activation in Settings, under Actions and Permissions."
        case .notAuthorized:   return "Your account can't read PIM approvals here."
        case .unavailable:     return "Microsoft Entra isn't answering right now. Try again shortly."
        case .nothingToDecide: return "This request no longer needs your decision. Someone may have answered it already."
        case .signInRenewal:   return SignInRenewal.needsRenewingLine
        case .sessionEnded(let heard): return SessionStanding.endedSentence(heard: heard)
        }
    }

    public var signInRenewal: SignInRenewal? {
        if case .signInRenewal(let renewal) = self { return renewal }
        return nil
    }

    public var sessionEndHeard: SessionEndHeard? {
        if case .sessionEnded(let heard) = self { return heard }
        return nil
    }
}

public protocol ApprovalsProviding: Sendable {
    func pending() async throws -> [PendingApproval]
    /// The decision sheet opened: finds my stage now, so the tap sends at once. Nil when
    /// there is something to decide or it could not tell; the error when there is not.
    func prepare(_ approval: PendingApproval) async -> ApprovalsError?
    func decide(_ approval: PendingApproval, _ decision: ApprovalDecision, justification: String) async -> ActionOutcome
    func lastLogEntry(requestId: String) async -> ShiftLogEntry?
}

public extension ApprovalsProviding {
    func prepare(_ approval: PendingApproval) async -> ApprovalsError? { nil }
}

// MARK: - wire models

struct RequestRecord: Decodable, Sendable {
    struct Principal: Decodable, Sendable { let displayName: String?; let userPrincipalName: String? }
    struct Named: Decodable, Sendable { let displayName: String? }
    struct Schedule: Decodable, Sendable {
        struct Expiration: Decodable, Sendable { let duration: String?; let endDateTime: Date? }
        let startDateTime: Date?
        let expiration: Expiration?
    }
    struct Ticket: Decodable, Sendable { let ticketNumber: String?; let ticketSystem: String? }

    let id: String
    let approvalId: String?
    let status: String?
    let justification: String?
    let createdDateTime: Date?
    let accessId: String?
    let principal: Principal?
    let roleDefinition: Named?
    let group: Named?
    let scheduleInfo: Schedule?
    let ticketInfo: Ticket?

    func model(_ kind: PendingApproval.Kind) -> PendingApproval? {
        guard let approvalId, !approvalId.isEmpty, (status ?? "PendingApproval") == "PendingApproval" else { return nil }
        let ticket = [ticketInfo?.ticketSystem, ticketInfo?.ticketNumber].compactMap { $0?.isEmpty == false ? $0 : nil }.joined(separator: " ")
        // A name of only spaces names nobody, and could not be typed back to match. The
        // spaces around a name are dropped, so it can be typed back.
        func named(_ value: String?) -> String? {
            guard let trimmed = value?.trimmingCharacters(in: .whitespacesAndNewlines), !trimmed.isEmpty else { return nil }
            return trimmed
        }
        let requester = named(principal?.displayName) ?? named(principal?.userPrincipalName)
        let target = named(kind == .role ? roleDefinition?.displayName : group?.displayName)
        return PendingApproval(
            id: id, kind: kind, approvalId: approvalId,
            requester: requester ?? "Someone",
            requesterUPN: principal?.userPrincipalName,
            target: target ?? (kind == .role ? "A directory role" : "A PIM group"),
            access: kind == .group ? accessId : nil,
            justification: justification?.isEmpty == false ? justification : nil,
            ticket: ticket.isEmpty ? nil : ticket,
            requested: createdDateTime,
            start: scheduleInfo?.startDateTime,
            duration: scheduleInfo?.expiration?.duration,
            end: scheduleInfo?.expiration?.endDateTime,
            requesterNamed: requester != nil,
            targetNamed: target != nil)
    }
}

struct StageRecord: Decodable, Sendable {
    let id: String
    let assignedToMe: Bool?
    let status: String?
}

// MARK: - live

public actor ApprovalsService: ApprovalsProviding {
    public static let rolePendingPath = "/roleManagement/directory/roleAssignmentScheduleRequests/filterByCurrentUser(on='approver')"
    public static let groupPendingPath = "/identityGovernance/privilegedAccess/group/assignmentScheduleRequests/filterByCurrentUser(on='approver')"

    private let graph: GraphClient
    private let runner: ActionRunner?
    private let log: any ShiftLogging
    private let tenantId: @Sendable () async -> String
    private let now: @Sendable () -> Date
    /// Set when Graph refused the trimmed `$expand` once; the session then expands whole objects.
    private var trimmedExpandRefused = false
    /// The stage found when a decision sheet opened, by request id, and when.
    private var prepared: [String: (path: String, readAt: Date)] = [:]
    /// How long a stage found at sheet open is used before it is looked up again.
    static let preparedFor: TimeInterval = 120
    /// Microsoft's end of the session, once this service has heard it: by a stage lookup when
    /// a decision sheet opened or at a tap (loop task 42c), by a decision's own token
    /// (loop task 43b), by either list's read, or elsewhere in the process, as the client's
    /// record of the end has it (loop task C5, 19a). Every later decision fails with it and
    /// asks for no token: once the end is heard the sign-in is left, and asking again would
    /// find nobody signed in, which GraphClient reads as consent required.
    ///
    /// Kept for the service's life, which is safe because the service belongs to one
    /// session: `LiveSession` builds one, and a sign-in, a restore or a tenant switch builds
    /// a new `LiveSession` and with it a new service (loop task 41 rebuilds the shell on a new
    /// session), so a person who signs in again never decides through a service that heard
    /// the old session end.
    private var heardEnd: SessionEndHeard?

    public init(graph: GraphClient, runner: ActionRunner, log: any ShiftLogging, tenantId: @escaping @Sendable () async -> String,
                now: @escaping @Sendable () -> Date = { Date() }) {
        self.graph = graph
        self.runner = runner
        self.log = log
        self.tenantId = tenantId
        self.now = now
    }

    /// Read only, for the background notification check. `decide` refuses without sending.
    public init(readingWith graph: GraphClient) {
        self.graph = graph
        self.runner = nil
        self.log = InMemoryShiftLog()
        self.tenantId = { "" }
        self.now = { Date() }
    }

    /// Both lists. One failing does not hide the other: a tenant may use PIM for roles and
    /// not for groups. Only when both fail does this throw, and then Microsoft's end of the
    /// session wins whichever list heard it (M4, second review R2-2).
    public func pending() async throws -> [PendingApproval] {
        async let roles = list(.role)
        async let groups = list(.group)
        let (r, g) = await (roles, groups)
        switch (r, g) {
        case (.failure(let roleError), .failure(let groupError)):
            throw Self.failure(roleError, groupError)
        default:
            let all = ((try? r.get()) ?? []) + ((try? g.get()) ?? [])
            return all.sorted { ($0.requested ?? .distantPast) > ($1.requested ?? .distantPast) }
        }
    }

    /// What the list expands. Trimmed, the role or group comes with its name only: a whole
    /// role definition carries every permission it grants (OPTIMIZATION-PLAN.md, step G).
    /// The principal stays whole, because it is a directory object and its name is not a
    /// property Graph can select on that type.
    static func expand(_ kind: PendingApproval.Kind, trimmed: Bool) -> String {
        switch (kind, trimmed) {
        case (.role, true):   return "principal,roleDefinition($select=id,displayName)"
        case (.group, true):  return "principal,group($select=id,displayName)"
        case (.role, false):  return "principal,roleDefinition"
        case (.group, false): return "principal,group"
        }
    }

    private static func listRequest(_ kind: PendingApproval.Kind, query: [URLQueryItem], suffix: String = "") -> GraphRequest {
        GraphRequest(
            path: kind == .role ? rolePendingPath : groupPendingPath,
            template: (kind == .role ? "/roleManagement/directory/roleAssignmentScheduleRequests/filterByCurrentUser(approver)"
                                     : "/identityGovernance/privilegedAccess/group/assignmentScheduleRequests/filterByCurrentUser(approver)") + suffix,
            query: [URLQueryItem(name: "$filter", value: "status eq 'PendingApproval'")] + query,
            scopes: [kind == .role ? ApprovalScopes.roles : ApprovalScopes.groups])
    }

    private func list(_ kind: PendingApproval.Kind) async -> Result<[PendingApproval], ApprovalsError> {
        let trimmed = !trimmedExpandRefused
        let request = Self.listRequest(kind, query: [URLQueryItem(name: "$expand", value: Self.expand(kind, trimmed: trimmed))])
        do {
            let items = try await graph.collection(RequestRecord.self, from: request, maxPages: 3).items
            return .success(items.compactMap { $0.model(kind) })
        } catch GraphError.badRequest where trimmed {
            trimmedExpandRefused = true
            return await list(kind)
        } catch let error as GraphError {
            switch error {
            case .consentRequired: return .failure(.consentRequired)
            case .sessionEnded(let heard):
                // Kept, so the next decision says the end rather than consent required (19a).
                heardEnd = heard
                return .failure(.sessionEnded(heard))
            case .signInRenewal(let renewal): return .failure(.signInRenewal(renewal))
            case .notAuthorized, .unauthorized: return .failure(.notAuthorized)
            default:               return .failure(.unavailable)
            }
        } catch {
            return .failure(.unavailable)
        }
    }

    /// The ids of the requests waiting for me, with nothing expanded: for the background
    /// check, which needs only to tell a new one. The same rules as `pending()`: one list
    /// failing does not hide the other, and a 400 falls back to that list's full read.
    public func pendingIds() async throws -> Set<String> {
        async let roles = ids(.role)
        async let groups = ids(.group)
        let (r, g) = await (roles, groups)
        switch (r, g) {
        case (.failure(let roleError), .failure(let groupError)):
            throw Self.failure(roleError, groupError)
        default:
            return ((try? r.get()) ?? []).union((try? g.get()) ?? [])
        }
    }

    /// What both lists failing throws: the role list's error, as before, unless only the
    /// group list's request heard Microsoft's end. The two run at once and only the first
    /// token request refused hears the end; the other finds nobody signed in, which reads as
    /// consent required and made the screen ask for the PIM permissions.
    static func failure(_ roleError: ApprovalsError, _ groupError: ApprovalsError) -> ApprovalsError {
        roleError.sessionEndHeard == nil && groupError.sessionEndHeard != nil ? groupError : roleError
    }

    private struct IdRecord: Decodable, Sendable {
        let id: String
        let approvalId: String?
        let status: String?
    }

    private func ids(_ kind: PendingApproval.Kind) async -> Result<Set<String>, ApprovalsError> {
        let request = Self.listRequest(kind, query: [URLQueryItem(name: "$select", value: "id,approvalId,status")], suffix: "?ids")
        do {
            let items = try await graph.collection(IdRecord.self, from: request, maxPages: 3).items
            // The same test `RequestRecord.model` applies, so the keys match the full read's.
            return .success(Set(items.filter { !($0.approvalId ?? "").isEmpty && ($0.status ?? "PendingApproval") == "PendingApproval" }.map(\.id)))
        } catch GraphError.badRequest {
            return await list(kind).map { Set($0.map(\.id)) }
        } catch let error as GraphError {
            switch error {
            case .consentRequired: return .failure(.consentRequired)
            case .sessionEnded(let heard):
                // Kept, so the next decision says the end rather than consent required (19a).
                heardEnd = heard
                return .failure(.sessionEnded(heard))
            case .signInRenewal(let renewal): return .failure(.signInRenewal(renewal))
            case .notAuthorized, .unauthorized: return .failure(.notAuthorized)
            default:               return .failure(.unavailable)
            }
        } catch {
            return .failure(.unavailable)
        }
    }

    private struct Route {
        let base: String
        let version: GraphAPIVersion
        let collection: String
        let scope: String
    }

    private static func route(_ approval: PendingApproval) -> Route {
        switch approval.kind {
        case .group:
            return Route(base: "/identityGovernance/privilegedAccess/group/assignmentApprovals/" + approval.approvalId,
                         version: .v1_0, collection: "stages", scope: ApprovalScopes.groups)
        case .role:
            return Route(base: "/roleManagement/directory/roleAssignmentApprovals/" + approval.approvalId,
                         version: .beta, collection: "steps", scope: ApprovalScopes.roles)
        }
    }

    private enum StageLookup {
        case mine(path: String)
        case nothingToDecide
        /// The lookup failed, and what it met (loop task 43b). Until then every failure but
        /// the end was not found, and the screen said Microsoft no longer had the object.
        case failed(ActionOutcome)
        /// The lookup's token met Microsoft's end of the session (loop task 42c).
        case ended(SessionEndHeard)
    }

    /// What a lookup Microsoft refused says: a 403, or a 401 with no challenge. Microsoft
    /// does not say why, so this does not say the account isn't an approver (loop task C5,
    /// 19e); a write's own 403 still says that, as the gate reads it.
    public static let lookupRefusedLine = "Microsoft refused to let your account read this request's approval, so your decision wasn't sent."
    /// What a lookup Microsoft answered with a server error, or with something unreadable,
    /// says. Only the lookup, a read, went out, so the decision was not carried out
    /// (loop task C5, 19d).
    public static let lookupFailedLine = "Microsoft Entra couldn't show this request's approval just now, so your decision wasn't sent. Try again shortly."
    /// What a lookup the connection cut off says, for the same reason (loop task C5, 19d).
    public static let lookupCutOffLine = "The connection failed before TenantKeep could read this request's approval, so your decision wasn't sent. Try again."
    /// What a lookup answered with a status below 500 that Graph's client has no case for
    /// (418, say) says. Such a refusal may last, so this does not say "just now" or "try
    /// again shortly" (L1, from C5's review R1-2). Only the lookup went out.
    public static func lookupUnexpectedLine(status: Int) -> String {
        "Microsoft Entra answered with an error TenantKeep didn't expect (HTTP " + String(status) + ") when it read this request's approval, so your decision wasn't sent. If it happens again, send a diagnostics report " + fromSettings
    }

    private static let fromSettings = "from Settings."

    /// What a decision refused at the organization's write app says, before anything was
    /// sent: the write switches' words, with the decision's own ending, as every other
    /// lookup line ends (A5e item 2, A5d-b's review R1-4). The app has not passed the checks.
    public static let writeAppNotSetUpLine = "Your organization's write app isn't set up in its tenant yet, so your decision wasn't sent. Once an Entra administrator has added it, sign out and sign in again."
    /// The same, when the organization's app registrations name no write app at all
    /// (`AuthError.noWriteApp`, A5e item 1). It said the cut-off line until A5e.
    public static let noWriteAppLine = "Your organization's app registrations for TenantKeep have no write app, so your decision wasn't sent. Your organization can add one."

    /// The decision's line for a refusal at the write app, from the error a token request
    /// threw or from the reason `ActionRunner` gave the write, nil for anything else.
    static func writeAppLine(for error: Error) -> String? {
        if WriteAppRefusal.isNoWriteApp(error) { return noWriteAppLine }
        return RegistrationChecksPassed.refusalLine(for: error) == nil ? nil : writeAppNotSetUpLine
    }

    static func writeAppLine(forReason reason: String) -> String? {
        if reason == WriteAppRefusal.noWriteAppLine { return noWriteAppLine }
        return reason == RegistrationCheckResult.writeAppNotSetUpLine ? writeAppNotSetUpLine : nil
    }

    /// A refusal's reason as the Apple Watch shows it, whose Settings are on the iPhone: a
    /// reason that ends by pointing at Settings (`lookupUnexpectedLine`, today the only one)
    /// says "Settings on your iPhone", as the watch's own lines do; any other reason is left
    /// as it is (L8, from L1's review R2-4).
    public static func onTheWatch(_ reason: String) -> String {
        guard reason.hasSuffix(fromSettings) else { return reason }
        return String(reason.dropLast(fromSettings.count)) + "from Settings on your iPhone."
    }

    /// What a failed stage lookup met, as the decision's outcome (loop task 43b). Nothing was
    /// sent and nothing is retried. Read as `ActionRunner` reads the same errors on a write,
    /// except where the lookup is a read: a claims challenge on the read is the challenge,
    /// which both screens already word; a 403, or a 401 with no challenge, is a refusal of the
    /// read whose reason Microsoft does not give (`lookupRefusedLine`, C5 19e); and a server
    /// error, an unreadable answer or a cut-off connection says the decision wasn't sent
    /// (`lookupFailedLine`, `lookupCutOffLine`, C5 19d), never a write's "may not have been
    /// carried out"; and a status below 500 with no case of its own says so without calling
    /// it temporary (`lookupUnexpectedLine`, L1). Those are `refused`, whose reason every
    /// screen shows as it is.
    static func lookupOutcome(_ error: Error) -> ActionOutcome {
        // The lookup's token refused at the organization's write app, unchecked or not set up
        // in its tenant, or not named by its app registrations (A5e): nothing was sent, and
        // the decision says the plain line the write switches say, with that the decision
        // wasn't sent, not that the connection failed (A5d item 1).
        if let line = writeAppLine(for: error) { return .failed(.refused(reason: line)) }
        guard let error = error as? GraphError else { return .failed(.refused(reason: lookupCutOffLine)) }
        switch error {
        case .notFound:                       return .failed(.notFound)
        case .consentRequired:                return .failed(.consentRequired)
        case .notAuthorized, .unauthorized:   return .failed(.refused(reason: lookupRefusedLine))
        case .signInRenewal(let renewal):     return .challenged(renewal.challenge)
        case .throttled(let retryAfter):      return .failed(.throttled(retryAfter: retryAfter))
        case .serviceUnavailable:             return .failed(.refused(reason: lookupFailedLine))
        case .transport(let status):          return .failed(.refused(reason: status > 0 ? lookupUnexpectedLine(status: status) : lookupCutOffLine))
        case .decodeFailure:                  return .failed(.refused(reason: lookupFailedLine))
        case .badRequest(let code):           return .failed(.badRequest(code: code))
        case .cancelled:                      return .failed(.cancelled)
        case .differentAccount:               return .failed(.differentAccount)
        // Caught before this by `lookUpStage`; here so the switch says what each one is.
        case .sessionEnded(let heard):        return .failed(.sessionEnded(heard))
        }
    }

    /// The stage or step assigned to me that is still in progress.
    private func lookUpStage(_ approval: PendingApproval) async -> StageLookup {
        let route = Self.route(approval)
        var lookup = GraphRequest(version: route.version, path: route.base + "/" + route.collection,
                                  template: approval.kind == .role ? "/roleManagement/directory/roleAssignmentApprovals/{id}/steps"
                                                                   : "/identityGovernance/privilegedAccess/group/assignmentApprovals/{id}/stages",
                                  scopes: [route.scope])
        // An unchecked write app's refusal comes back as it is, for `lookupOutcome`'s line.
        lookup.carriesWriteAppRefusal = true
        let stages: [StageRecord]
        do {
            stages = try await graph.collection(StageRecord.self, from: lookup, maxPages: 1).items
        } catch GraphError.sessionEnded(let heard) {
            return .ended(heard)
        } catch {
            return .failed(Self.lookupOutcome(error))
        }
        guard let mine = stages.first(where: { ($0.assignedToMe ?? false) && ($0.status ?? "") == "InProgress" }) else {
            return .nothingToDecide
        }
        return .mine(path: route.base + "/" + route.collection + "/" + mine.id)
    }

    /// The end this service has heard, or failing that one heard elsewhere in the process,
    /// which is then kept (loop task C5, 19a).
    private func endHeard() -> SessionEndHeard? {
        if heardEnd == nil, let elsewhere = graph.sessionEndHeardInProcess { heardEnd = elsewhere }
        return heardEnd
    }

    public func prepare(_ approval: PendingApproval) async -> ApprovalsError? {
        // The end already heard: nothing is looked up, and the decision says so.
        guard endHeard() == nil else { return nil }
        switch await lookUpStage(approval) {
        case .mine(let path):
            prepared[approval.id] = (path, now())
            return nil
        case .nothingToDecide:
            prepared[approval.id] = nil
            return .nothingToDecide
        case .failed:
            return nil
        case .ended(let heard):
            // Kept for every decision after, which says so; the sheet opens as it does when
            // the lookup could not be read.
            prepared[approval.id] = nil
            heardEnd = heard
            return nil
        }
    }

    /// Sends the decision through the gate, to the stage found when the sheet opened if
    /// that was in the last `preparedFor` seconds, or to the one found now. A stage that
    /// changed meanwhile fails the write as it always could; it is never sent twice.
    public func decide(_ approval: PendingApproval, _ decision: ApprovalDecision, justification: String) async -> ActionOutcome {
        // Microsoft ended the session, heard by this service at a sheet's lookup, at a tap's,
        // by a decision's token, by a list's read, or elsewhere in the process: nothing is
        // looked up or sent, no token is asked for, and the decision says the sign-in ended
        // (loop tasks 42c, 43b and C5).
        if let heardEnd = endHeard() {
            return await notSent(approval, decision, justification: justification, heard: heardEnd)
        }
        let stagePath: String
        if let ready = prepared[approval.id], now().timeIntervalSince(ready.readAt) < Self.preparedFor {
            stagePath = ready.path
        } else {
            switch await lookUpStage(approval) {
            case .mine(let path):   stagePath = path
            case .nothingToDecide:  return .failed(.refused(reason: ApprovalsError.nothingToDecide.message))
            // What the lookup met, not sent and not retried (loop task 43b).
            case .failed(let outcome): return outcome
            // The lookup's token met Microsoft's end: nothing was sent, and the decision says
            // the sign-in ended rather than that the object is gone (loop task 42c).
            case .ended(let heard):
                heardEnd = heard
                return await notSent(approval, decision, justification: justification, heard: heard)
            }
        }
        prepared[approval.id] = nil
        let route = Self.route(approval)
        let action = Self.action(approval, decision, justification: justification, stagePath: stagePath, version: route.version, scope: route.scope)
        guard let runner else { return .failed(.refused(reason: "This copy of the service only reads.")) }
        let outcome = await runner.run(action)
        // The decision's own token met the end: the runner logged it; every decision after
        // fails with it without asking (loop task 43b).
        if case .failed(.sessionEnded(let heard)) = outcome { heardEnd = heard }
        // The decision's own token refused at the write app, after a lookup made while it
        // was still allowed: the decision's words, as the lookup's refusal says (A5e item 2).
        // The shift log keeps the runner's line.
        if case .failed(.refused(let reason)) = outcome, let line = Self.writeAppLine(forReason: reason) {
            return .failed(.refused(reason: line))
        }
        return outcome
    }

    /// A decision stopped because Microsoft ended the session before it reached the gate:
    /// one shift log line, "not sent: session ended", as the wipe's listing end writes, with
    /// the approval as its target so `lastLogEntry(requestId:)` finds it (loop task 42c,
    /// Connor 2026-12-06). Nothing is sent. The read-only copy has no runner and logs nothing.
    private func notSent(_ approval: PendingApproval, _ decision: ApprovalDecision, justification: String,
                         heard: SessionEndHeard) async -> ActionOutcome {
        let ended = ActionOutcome.failed(.sessionEnded(heard))
        guard let runner else { return ended }
        let route = Self.route(approval)
        let marker = Self.action(approval, decision, justification: justification, stagePath: route.base,
                                 version: route.version, scope: route.scope)
        await runner.log(marker, outcome: ended, requestId: nil)
        return ended
    }

    static func action(_ approval: PendingApproval, _ decision: ApprovalDecision, justification: String,
                       stagePath: String, version: GraphAPIVersion, scope: String) -> WriteAction {
        let body = try? JSONSerialization.data(withJSONObject: ["reviewResult": decision.rawValue, "justification": justification])
        let template = approval.kind == .role ? "/roleManagement/directory/roleAssignmentApprovals/{id}/steps/{stepId}"
                                              : "/identityGovernance/privilegedAccess/group/assignmentApprovals/{id}/stages/{stageId}"
        let request = GraphRequest(method: .patch, version: version, path: stagePath, template: template, body: body, scopes: [scope])
        let words = decision == .approve
            ? "Approved. " + approval.requester + " can activate " + approval.targetLabel + " once every approver has agreed."
            : "Denied. " + approval.requester + " is told their request for " + approval.targetLabel + " was denied."
        return WriteAction(id: "pim." + decision.rawValue.lowercased(), title: decision.title + " PIM request",
                           tier: .confirm,
                           target: ActionTarget(label: approval.requester + " for " + approval.targetLabel, id: approval.id),
                           request: request, successCopy: words)
    }

    public func lastLogEntry(requestId: String) async -> ShiftLogEntry? {
        let tenant = await tenantId()
        return await log.entries(tenantId: tenant).first { $0.targetId == requestId }
    }
}

// MARK: - demo

public actor DemoApprovalsProvider: ApprovalsProviding {
    public static let tenant = "demo"
    private let latency: Duration
    private let log = InMemoryShiftLog()
    private var decided: Set<String> = []
    /// The second sample customer in demo mode: a calm tenant with nothing open, so switching
    /// customers shows different data and anything left over from the first stands out.
    private let quiet: Bool

    public init(latency: Duration = .milliseconds(600), quiet: Bool = false) {
        self.latency = latency
        self.quiet = quiet
    }

    public static func samples(now: Date = Date()) -> [PendingApproval] {
        [
            PendingApproval(id: "req-1", kind: .role, approvalId: "ap-1", requester: "Sam Reyes", requesterUPN: "sam.reyes@demo.example",
                            target: "Exchange Administrator", justification: "Mail flow rule for the finance migration, change CHG-2207",
                            ticket: "ServiceNow CHG-2207", requested: now.addingTimeInterval(-6 * 60), start: now, duration: "PT4H"),
            PendingApproval(id: "req-2", kind: .group, approvalId: "ap-2", requester: "Priya Natarajan", requesterUPN: "priya.n@demo.example",
                            target: "Ops On-Call (PIM)", access: "member", justification: "Covering the overnight rota",
                            ticket: nil, requested: now.addingTimeInterval(-38 * 60), start: now, duration: "PT8H"),
            PendingApproval(id: "req-3", kind: .role, approvalId: "ap-3", requester: "Jane Okafor", requesterUPN: "jane.okafor@demo.example",
                            target: "Global Administrator", justification: nil, ticket: nil,
                            requested: now.addingTimeInterval(-3 * 3600), start: now, duration: "PT1H")
        ]
    }

    /// The second sample customer's one request: someone the first customer does not have,
    /// so a switch that left the first customer's list on screen would show.
    public static func quietSamples(now: Date = Date()) -> [PendingApproval] {
        [
            PendingApproval(id: "req-f1", kind: .role, approvalId: "ap-f1", requester: "Alex Kim", requesterUPN: "alex.kim@fabrikam.example",
                            target: "Helpdesk Administrator", justification: "Password resets for the Monday intake",
                            ticket: nil, requested: now.addingTimeInterval(-12 * 60), start: now, duration: "PT2H")
        ]
    }

    public func pending() async throws -> [PendingApproval] {
        try? await Task.sleep(for: latency)
        return (quiet ? Self.quietSamples() : Self.samples()).filter { !decided.contains($0.id) }
    }

    public func decide(_ approval: PendingApproval, _ decision: ApprovalDecision, justification: String) async -> ActionOutcome {
        try? await Task.sleep(for: latency)
        decided.insert(approval.id)
        let action = ApprovalsService.action(approval, decision, justification: justification, stagePath: "/demo", version: .v1_0, scope: ApprovalScopes.roles)
        await log.append(ShiftLogEntry(at: Date(), tenantId: Self.tenant, actionId: action.id, actionTitle: action.title,
                                       targetLabel: action.target.label, targetId: approval.id, outcome: "requested", requestId: "demo"))
        return .requested(requestId: "demo")
    }

    public func lastLogEntry(requestId: String) async -> ShiftLogEntry? {
        await log.entries(tenantId: Self.tenant).first { $0.targetId == requestId }
    }
}
