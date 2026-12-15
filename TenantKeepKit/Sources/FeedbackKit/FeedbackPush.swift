import CryptoKit
import Foundation
import Observation
import UserNotifications

// Notify me of replies (release 2.2, loop F7b; FEEDBACK-PLAN.md, Push (F7)). The service's part
// is F7a: `POST /feedback/push` with a request's reply token turns notifications of Kainor's
// replies on, with the phone's push address and environment, or off. The notification says only
// "Kainor replied to your request." and carries the reference.
//
// - The switch is per request, in its thread, and off until the person turns it on. Turning it
//   on asks iOS whether the app may show notifications when it has never been asked, as Instant
//   alerts does, since iOS gives no push address before that.
// - The address sent is the one Apple handed over in this launch, never a kept one, with the
//   environment of this build (the 2.0 BadDeviceToken lesson in CLAUDE.md). Nothing keeps it:
//   the seventh Keychain item holds only which requests have the switch on.
// - No push address leaves the phone unless the switch is on for that request: the switch is
//   kept on before the address is sent, and read again as each call goes. It is put back off
//   when the service refused the address; when the answer was lost, off is sent first, and the
//   switch stays on if that is not taken either, since the service may hold the address.
// - At each launch, while any request has the switch on, the app asks Apple for its address,
//   and the first address of the launch, and any new one after it, is sent for each of them
//   whose last address the service took was another (F7d, R2-5): the item keeps the SHA-256 of
//   that address and the environment, never the address, so a launch with the same address
//   sends nothing and launches cannot use up the service's 20 push changes in ten minutes.
// - An address the service no longer holds is sent again (loop F7e): a threads read that says
//   the service holds none for a request (`FeedbackInbox`) forgets the hash, and a launch more
//   than `resendAfter` (7 days) after the service last took the address sends it once more
//   whatever the hash says, so an address dropped without the phone hearing of it is put back
//   within a week. The item keeps the date it was last taken beside the hash, never the address.
// - Those sends of an address the service already took are spread (loop Z1, from F7e's
//   review, R2-2): at most `resendsPerLaunch` (5) calls in one launch, the requests whose
//   address was taken longest ago first, so the service's 20 push changes in ten minutes are
//   not used up by switches nobody touched. One whose send was not taken goes by when it was
//   tried, so the next launch tries it after the others (Z2), not first every time. One refused, rate limited or unanswered shows
//   nothing under its switch: it is sent again at a later launch, and recorded in
//   `FeedbackFailureLog`. A new address is not one of them: it goes for every request at once,
//   and a failure shows under the switch (F7b R1-6), since replies miss this phone until then.
// - When the organization turns feedback off (`feedback.disabled`), each request with the
//   switch on is sent one off, so the service deletes its address, and the switches are cleared
//   (F7d, R1-7, decided by Connor 2026-12-09). After that nothing is sent, but an off that was
//   not taken is tried again once at each later launch while the item says it is owed, at most
//   `offTries` times in all.
// - Nothing else is sent while the organization has turned feedback off, the build has no
//   service address, or the device cannot use App Attest (`FeedbackRoute`), nor in the demo.
//
// Every failure is recorded by kind and status in `FeedbackFailureLog`, never the token or the
// address.

/// Why Notify me of replies could not be turned on or off, by kind. The only thing recorded.
public enum FeedbackPushFailure: String, CaseIterable, Sendable {
    /// iOS will not show this app's notifications: the person said no, now or before.
    case notificationsOff
    /// Apple's push service gave no address in time, or refused this phone.
    case noAddress
    /// `503 unavailable` to turning on: the service has no push key configured.
    case notAvailable
    /// `404 not_found`: the service knows no request for this token.
    case notOnRecord
    case attestRefused
    case rateLimited
    case network
    case service
    /// The Keychain item could not be read or would not take the switch, so nothing was sent.
    case keychain

    public init(_ failure: FeedbackFailure) {
        self = switch failure {
        case .attestRefused: .attestRefused
        case .rateLimited: .rateLimited
        case .network: .network
        case .service: .service
        case .keychain: .keychain
        }
    }

    /// Whether this answer says the service kept no address: what was refused before it was
    /// stored, or never sent. Otherwise (no answer, or one that does not say) it may hold it.
    public var nothingKept: Bool {
        switch self {
        case .network, .service: false
        case .notificationsOff, .noAddress, .notAvailable, .notOnRecord, .attestRefused, .rateLimited, .keychain: true
        }
    }

    /// The line under the switch.
    public var line: String {
        switch self {
        case .notificationsOff:
            "Notifications from TenantKeep are off. Turn them on in Settings, then try again."
        case .noAddress:
            "Apple's push service didn't give this phone an address. Check the connection and try again."
        case .notAvailable:
            "Notifications for replies aren't available yet."
        case .notOnRecord:
            "This request is no longer on record, so replies can't be announced."
        case .attestRefused:
            "The feedback service couldn't confirm this is the genuine app."
        case .rateLimited:
            "Too many changes for now. Wait a few minutes and try again."
        case .network:
            "The feedback service couldn't be reached. Check the connection and try again."
        case .service:
            "The feedback service couldn't make the change just now. Try again shortly."
        case .keychain:
            "This phone couldn't read or keep where it keeps your requests, so nothing was changed."
        }
    }
}

public enum FeedbackPushOutcome: Equatable, Sendable {
    /// The service took it, and says whether push is now on.
    case done(on: Bool)
    case failed(FeedbackPushFailure)
}

/// The body of `POST /feedback/push`: `{"deviceToken","environment","on":true,"token"}` to turn
/// it on, `{"on":false,"token"}` to turn it off.
public struct FeedbackPushBody: Encodable, Equatable {
    public let token: String
    public let on: Bool
    public let deviceToken: String?
    public let environment: String?

    public init(token: String, on: Bool, deviceToken: String?, environment: String?) {
        self.token = token
        self.on = on
        self.deviceToken = deviceToken
        self.environment = environment
    }

    /// The bytes sent, and the bytes the assertion signs. Encoded once, so the two are the same.
    public func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }
}

@MainActor
@Observable
public final class FeedbackPush {
    nonisolated deinit {} // DeinitPathTests

    /// Requests with the switch on, by `FeedbackReference.key`, as the Keychain item holds them.
    public private(set) var on: Set<String> = []
    /// Requests whose switch is being changed, by key, and to what.
    public private(set) var changing: [String: Bool] = [:]
    /// Why the last change did not go, by key.
    public private(set) var failures: [String: FeedbackPushFailure] = [:]
    /// Requests whose turn-on got no answer and whose off was not taken either, so the switch
    /// stays on and the next launch sends the address again (F7d, R2-4).
    public private(set) var unconfirmed: Set<String> = []

    /// How many launches try an off owed since the organization turned feedback off, one try
    /// each, before it is given up (F7d, R1-7).
    public static let offTries = 3
    /// How long after the service last took a request's address a launch sends it again, though
    /// the address has not changed (F7e): the backstop for an address the service dropped, or
    /// one Apple returned to after an answer that was lost.
    public static let resendAfter: TimeInterval = 7 * 24 * 60 * 60
    /// How many calls one launch makes to send an address the service already took, with no
    /// date or one older than `resendAfter` (Z1): the rest wait for a later launch. A new
    /// address is not counted.
    public static let resendsPerLaunch = 5
    /// The line under a switch left on after a lost answer (F7d, R2-4).
    public static let unconfirmedLine = "The feedback service didn't confirm the change, so this stays on. The app will try again the next time it starts."

    /// The push address Apple handed over in this launch, lowercase hex. Never kept.
    @ObservationIgnored public private(set) var address: String?
    /// Apple's refusal in this launch, until an address arrives.
    @ObservationIgnored private var refusal: String?
    /// The sending of a new address to each request with the switch on, while it runs.
    @ObservationIgnored public private(set) var resending: Task<Void, Never>?
    /// The organization's off, while it runs (`followOrganization()`).
    @ObservationIgnored public private(set) var settling: Task<Void, Never>?
    /// Requests whose owed off was tried in this launch, by key: once a launch.
    @ObservationIgnored private var offsTried: Set<String> = []
    /// Whether this launch has gone through the offs owed.
    @ObservationIgnored private var owedOffsTried = false
    /// The reply tokens of removed requests whose owed off was tried in this launch: once a launch (FS6).
    @ObservationIgnored private var removedOffsTried: Set<String> = []
    /// The calls this launch has made to send an address the service already took (Z1).
    @ObservationIgnored private var resentThisLaunch = 0
    @ObservationIgnored private var organizationWatch: (any NSObjectProtocol)?

    @ObservationIgnored private let store: any FeedbackRecordStoring
    @ObservationIgnored private let route: @MainActor () -> FeedbackRoute
    @ObservationIgnored private let serviceBase: @MainActor () -> URL?
    @ObservationIgnored private let makeSender: @MainActor (URL) -> FeedbackSender
    @ObservationIgnored private let gate: FeedbackCallGate
    @ObservationIgnored private let failureLog: FeedbackFailureLog
    @ObservationIgnored private let environment: String
    @ObservationIgnored private let notificationStatus: @MainActor () async -> UNAuthorizationStatus
    @ObservationIgnored private let askToNotify: @MainActor () async -> Bool
    @ObservationIgnored private let register: @MainActor () -> Void
    @ObservationIgnored private let addressWait: Duration
    @ObservationIgnored private let now: () -> Date
    @ObservationIgnored private var sender: (base: URL, sender: FeedbackSender)?

    /// - Parameters:
    ///   - environment: `sandbox` or `production`, this build's.
    ///   - notificationStatus: whether iOS will show this app's notifications.
    ///   - askToNotify: asks iOS, and says whether it may.
    ///   - register: asks Apple for this phone's push address, which arrives at `registered(token:)`.
    ///   - addressWait: how long turning on waits for the address.
    ///   - serviceBase: the service's address whatever the organization's switch says, for the
    ///     offs owed once it turns feedback off; nil for the route's own.
    ///   - now: the time, for when an address was last taken (F7e).
    public init(store: any FeedbackRecordStoring, route: @escaping @MainActor () -> FeedbackRoute,
         serviceBase: (@MainActor () -> URL?)? = nil,
         makeSender: @escaping @MainActor (URL) -> FeedbackSender, gate: FeedbackCallGate? = nil,
         failures: FeedbackFailureLog? = nil, environment: String,
         notificationStatus: @escaping @MainActor () async -> UNAuthorizationStatus,
         askToNotify: @escaping @MainActor () async -> Bool, register: @escaping @MainActor () -> Void,
         addressWait: Duration = .seconds(20), now: @escaping () -> Date = Date.init) {
        self.store = store
        self.route = route
        self.serviceBase = serviceBase ?? {
            if case .inApp(let base) = route() { return base }
            return nil
        }
        self.makeSender = makeSender
        self.gate = gate ?? .shared
        self.failureLog = failures ?? .shared
        self.environment = environment
        self.notificationStatus = notificationStatus
        self.askToNotify = askToNotify
        self.register = register
        self.addressWait = addressWait
        self.now = now
    }

    // MARK: - what the switch shows

    /// Reads which requests have the switch on again.
    public func reload() {
        guard let record = try? store.load() else { return }
        let fresh = Set(record.requests.filter(\.push).map { FeedbackReference.key($0.reference) })
        // Set only on a change, so a view reading the switch is not drawn again for nothing.
        if fresh != on { on = fresh }
    }

    /// Whether the switch shows on: what it is being changed to while a change is under way.
    public func isOn(_ reference: String) -> Bool {
        let key = FeedbackReference.key(reference)
        return changing[key] ?? on.contains(key)
    }

    public func isChanging(_ reference: String) -> Bool { changing[FeedbackReference.key(reference)] != nil }

    /// Whether the switch is offered: only where feedback goes from the app.
    public var isOffered: Bool {
        if case .inApp = route() { return true }
        return false
    }

    /// The line under the switch, or nil.
    public func line(_ reference: String) -> String? {
        let key = FeedbackReference.key(reference)
        if let to = changing[key] { return to ? "Turning on…" : "Turning off…" }
        if unconfirmed.contains(key) { return Self.unconfirmedLine }
        return failures[key]?.line
    }

    // MARK: - the switch

    /// Turns Notify me of replies on or off for `reference`. Nothing happens while a change
    /// to it is under way, or where feedback does not go from the app.
    public func set(_ reference: String, on turnOn: Bool) async {
        let key = FeedbackReference.key(reference)
        guard changing[key] == nil, case .inApp(let base) = route() else { return }
        changing[key] = turnOn
        failures[key] = nil
        unconfirmed.remove(key)
        defer { changing[key] = nil }
        // An organization's erase after this point: nothing here writes the item back (Z1).
        let asked = gate.erasures
        let failure = turnOn ? await turnOnChecked(reference, base: base, since: asked)
            : await turnOffChecked(reference, base: base, since: asked)
        if erased(since: asked) {
            // The erase removed the request with the item: no line under a switch for a
            // request that is gone, and nothing recorded as a Keychain failure (Z2, from Z1's
            // review, R1-3).
            unconfirmed.remove(key)
        } else if let failure {
            failures[key] = failure
        }
        reload()
    }

    /// Whether an organization's erase has removed the feedback item since `asked`.
    private func erased(since asked: Int) -> Bool { gate.erasures != asked }

    /// `failure` recorded, unless an organization's erase overtook the change since `asked`,
    /// which is not a failure of the Keychain or the service: then nil, recording nothing (Z2).
    private func recorded(_ failure: FeedbackPushFailure, unlessErasedSince asked: Int) async -> FeedbackPushFailure? {
        erased(since: asked) ? nil : await recorded(failure)
    }

    private func turnOnChecked(_ reference: String, base: URL, since asked: Int) async -> FeedbackPushFailure? {
        guard let held = try? store.load(), held.requests.contains(where: { FeedbackReference.same($0.reference, reference) }) else {
            return await recorded(.keychain)
        }
        // Before anything else: iOS gives an app no push address until it may show notifications.
        let status = await notificationStatus()
        let allowed: Bool
        switch status {
        case .authorized, .provisional: allowed = true
        #if os(iOS)
        // An App Clip's: not on macOS, where the package's tests build.
        case .ephemeral: allowed = true
        #endif
        case .notDetermined: allowed = await askToNotify()
        default: allowed = false
        }
        guard allowed else { return await recorded(.notificationsOff) }
        guard let address = await addressThisLaunch() else { return await recorded(.noAddress) }
        // The switch is kept on before the address leaves, so it never leaves while it is off.
        // Not kept once the organization has turned feedback off meanwhile.
        guard await keep(reference, on: true, since: asked) else { return isOffered ? await recorded(.keychain, unlessErasedSince: asked) : nil }
        // The token is read when the call goes, so a recovery while iOS or Apple was asked
        // sends the token the phone holds then (F7b R1-9), and only while the switch is still
        // on and feedback still goes from the app, as for a new address (F7d, R2-1).
        let outcome = await sender(for: base).push(tokenAtSend: { [weak self] in self?.tokenWhileOn(reference) },
                                                   address: address, environment: environment)
        switch outcome {
        case .done(on: true)?:
            await markSent(reference, address: address, since: asked)
            return nil
        case nil:
            // The switch went off meanwhile, or the request left this phone: nothing was sent.
            return token(reference) == nil ? await recorded(.notOnRecord, unlessErasedSince: asked) : nil
        case .done(on: false)?:
            // The service answered, and holds no address for it.
            return await putBack(reference, after: await recorded(.service), since: asked)
        case .failed(let failure)? where failure.nothingKept:
            return await putBack(reference, after: failure, since: asked)
        case .failed(let failure)?:
            // No answer, or one that does not say the address was refused: the service may
            // hold it (F7b R1-2). Off is sent before the switch shows off. If off is not taken
            // either, the switch stays on, as the service may have it, and the next launch's
            // send or a turn-off settles it.
            let off = await sender(for: base).push(tokenAtSend: { [weak self] in self?.token(reference) },
                                                   address: nil, environment: environment)
            switch off {
            case .done?, .failed(.notOnRecord)?, nil: return await putBack(reference, after: failure, since: asked)
            case .failed?:
                // Only while the switch is still on: the organization may have cleared it and
                // owed its off meanwhile (F7d R1-4).
                let key = FeedbackReference.key(reference)
                guard on.contains(key) else { return failure }
                unconfirmed.insert(key)
                return failure
            }
        }
    }

    private func turnOffChecked(_ reference: String, base: URL, since asked: Int) async -> FeedbackPushFailure? {
        guard let held = try? store.load(), held.requests.contains(where: { FeedbackReference.same($0.reference, reference) }) else {
            return await recorded(.keychain)
        }
        switch await sender(for: base).push(tokenAtSend: { [weak self] in self?.token(reference) }, address: nil, environment: environment) {
        case .done?, .failed(.notOnRecord)?, nil:
            // Off at the service, or no record there, or on this phone, to hold an address.
            return await keep(reference, on: false, since: asked) ? nil : await recorded(.keychain, unlessErasedSince: asked)
        case .failed(let failure)?:
            // Still on at the service, so it still shows on.
            return failure
        }
    }

    /// The reply token this phone holds for `reference` now, or nil.
    private func token(_ reference: String) -> String? {
        (try? store.load())?.requests.first { FeedbackReference.same($0.reference, reference) }?.token
    }

    /// The reply token for `reference` while its switch is on and feedback goes from the app,
    /// or nil.
    private func tokenWhileOn(_ reference: String) -> String? {
        guard isOffered, let request = (try? store.load())?.requests.first(where: { FeedbackReference.same($0.reference, reference) }),
              request.push else { return nil }
        return request.token
    }

    /// What the item keeps for an address the service took: the SHA-256 of the address and
    /// this build's environment, never the address.
    public func sentHash(_ address: String) -> String {
        SHA256.hash(data: Data((address + " " + environment).utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// Records that the service took `address` for `reference`, and when, while its switch is on.
    /// Nothing once an organization's erase has removed the item since `asked` (Z1).
    private func markSent(_ reference: String, address: String, since asked: Int) async {
        let inTurn = await gate.turn(since: asked)
        defer { gate.leave() }
        guard inTurn, var record = try? store.load() else { return }
        record.markPushSent(reference, hash: sentHash(address), at: now())
        try? store.save(record)
    }

    /// Puts the switch back off after a turn-on the service did not take. A Keychain item that
    /// will not take that is recorded too: the switch then stays on (F7b R1-5).
    private func putBack(_ reference: String, after failure: FeedbackPushFailure, since asked: Int) async -> FeedbackPushFailure {
        if !(await keep(reference, on: false, since: asked)) { _ = await recorded(.keychain, unlessErasedSince: asked) }
        return failure
    }

    private func recorded(_ failure: FeedbackPushFailure) async -> FeedbackPushFailure {
        await failureLog.record(push: failure, httpStatus: nil)
        return failure
    }

    /// Keeps the switch in the Keychain item. False when the item would not take it, or, to
    /// turn on, once feedback no longer goes from the app (F7d, R1-7), or once an
    /// organization's erase has removed the item since `asked`, which this does not write back
    /// (Z1, from F7e's review, R1-5).
    private func keep(_ reference: String, on value: Bool, since asked: Int) async -> Bool {
        let inTurn = await gate.turn(since: asked)
        defer { gate.leave() }
        guard inTurn else { return false }
        if value, !isOffered { return false }
        guard var record = try? store.load() else { return false }
        record.setPush(reference, on: value)
        guard (try? store.save(record)) != nil else { return false }
        let key = FeedbackReference.key(reference)
        if value { on.insert(key) } else { on.remove(key); unconfirmed.remove(key) }
        return true
    }

    /// This launch's address: the one Apple already gave, or one asked for now, waiting up to
    /// `addressWait`. Nil when Apple refused or gave none in time.
    private func addressThisLaunch() async -> String? {
        if let address { return address }
        refusal = nil
        register()
        let clock = ContinuousClock()
        let deadline = clock.now.advanced(by: addressWait)
        while address == nil, refusal == nil, clock.now < deadline {
            try? await Task.sleep(for: .milliseconds(50))
        }
        return address
    }

    private func sender(for base: URL) -> FeedbackSender {
        if let sender, sender.base == base { return sender.sender }
        let made = makeSender(base)
        sender = (base, made)
        return made
    }

    // MARK: - Apple's address

    /// At launch: asks Apple for this phone's address while any request has the switch on and
    /// feedback goes from the app. Apple asks for registration at every launch, since an
    /// address can change.
    public func registerIfOn() {
        reload()
        guard !on.isEmpty, isOffered else { return }
        register()
    }

    /// From the app delegate, once Apple gives the phone its address. The first in a launch,
    /// and any that differs from it, is sent for each request with the switch on.
    public func registered(token: Data) {
        let hex = token.map { String(format: "%02x", $0) }.joined()
        refusal = nil
        guard hex != address else { return }
        address = hex
        let previous = resending
        resending = Task { [weak self] in
            await previous?.value
            await self?.resend(hex)
        }
    }

    /// From the app delegate: Apple refused this phone.
    public func registrationFailed(_ reason: String) {
        refusal = reason
    }

    /// Sends `address` for each request with the switch on whose address the service last took
    /// is another, or was taken more than `resendAfter` ago (F7e), but one whose switch is
    /// being changed, which sends its own. Whether a request has the switch on is read again when its
    /// call goes, not from the list read at the start, so a request turned off while earlier
    /// ones were sent is not sent the address (F7b R1-1). One the service no longer knows is
    /// turned off here.
    ///
    /// A request the service last took another address for, or none, is sent this one, and a
    /// failure shows under its switch (F7b R1-6): Apple gave a new address, so replies would
    /// not reach this phone until it is taken. A request the service took this very address
    /// for, whose date is missing or more than `resendAfter` old, is the backstop: at most
    /// `resendsPerLaunch` such calls in a launch, the date longest ago first (none before
    /// any, then the oldest request; one tried and not taken by when it was tried, Z2), and
    /// any other failure shows nothing under the switch,
    /// which the person did not touch: the request is sent again at a later launch (Z1, from
    /// F7e's review, R2-2; until then each was sent in one launch and each failure shown).
    private func resend(_ address: String) async {
        guard address == self.address, case .inApp(let base) = route(), let record = try? store.load() else { return }
        // An organization's erase after this point: nothing here writes the item back (Z1).
        let asked = gate.erasures
        let hash = sentHash(address)
        let due = record.requests.filter { $0.push && !takenLately($0, hash: hash) }
        // A request the service last took another address for, or none, is sent this one as
        // before (F7d R2-5), every one, and a failure shows (F7b R1-6). A request the service
        // took this very address for, with no date or one more than `resendAfter` ago, is the
        // backstop (F7e): spread, oldest first, and quiet (Z1). One a launch tried and the
        // service did not take goes by when it was tried, so it comes after the others at the
        // next launch rather than first every time (Z2, from Z1's review, R1-4).
        let fresh = due.filter { $0.pushSent != hash }.sorted { $0.sent < $1.sent }
        let backstop = due.filter { $0.pushSent == hash }
            .sorted { (Self.backstopOrder($0), $0.sent) < (Self.backstopOrder($1), $1.sent) }
        for (request, isBackstop) in fresh.map({ ($0, false) }) + backstop.map({ ($0, true) }) {
            if isBackstop, resentThisLaunch >= Self.resendsPerLaunch { break }
            let key = FeedbackReference.key(request.reference)
            let outcome = await sender(for: base).push(tokenAtSend: { [weak self] in
                self?.tokenToResend(request.reference, address: address)
            }, address: address, environment: environment)
            if isBackstop, outcome != nil { resentThisLaunch += 1 }
            switch outcome {
            case nil:
                continue
            case .failed(.notOnRecord)?:
                _ = await keep(request.reference, on: false, since: asked)
            case .failed(let failure)?:
                // Recorded by the sender. A backstop shows nothing under the switch (Z1), and
                // goes after the others at the next launch (Z2).
                if isBackstop { await markTried(request.reference, hash: hash, since: asked) }
                if !isBackstop, changing[key] == nil { failures[key] = failure }
            case .done(on: false)?:
                let failure = await recorded(.service)
                if isBackstop { await markTried(request.reference, hash: hash, since: asked) }
                if !isBackstop, changing[key] == nil { failures[key] = failure }
            case .done(on: true)?:
                await markSent(request.reference, address: address, since: asked)
                if changing[key] == nil {
                    failures[key] = nil
                    unconfirmed.remove(key)
                }
            }
        }
        reload()
    }

    /// Where a backstop request comes in a launch's order (Z1, Z2): when a launch last tried it
    /// and the service did not take it, otherwise when the service last took its address, and
    /// none, a hash an F7d build kept, before any.
    static func backstopOrder(_ request: FeedbackKeychainRecord.Request) -> Date {
        request.pushTriedAt ?? request.pushSentAt ?? .distantPast
    }

    /// Records that the backstop's send of the address with `hash` for `reference` was not
    /// taken, so the next launch tries it after the others (Z2). Nothing once an
    /// organization's erase has removed the item since `asked`.
    private func markTried(_ reference: String, hash: String, since asked: Int) async {
        let inTurn = await gate.turn(since: asked)
        defer { gate.leave() }
        guard inTurn, var record = try? store.load() else { return }
        record.markPushTried(reference, hash: hash, at: now())
        try? store.save(record)
    }

    /// Whether the service took the address with `hash` for `request` less than `resendAfter`
    /// ago, so a launch need not send it (F7d R2-5, F7e). A hash with no date, kept by an F7d
    /// build, or a date ahead of the clock, is not taken as lately.
    private func takenLately(_ request: FeedbackKeychainRecord.Request, hash: String) -> Bool {
        guard request.pushSent == hash, let at = request.pushSentAt else { return false }
        let age = now().timeIntervalSince(at)
        return age >= 0 && age < Self.resendAfter
    }

    /// The token to send `address` with for `reference`, read as the call goes: nil when its
    /// switch is off or being changed, or a newer address has arrived.
    private func tokenToResend(_ reference: String, address: String) -> String? {
        guard address == self.address, changing[FeedbackReference.key(reference)] == nil,
              let request = (try? store.load())?.requests.first(where: { FeedbackReference.same($0.reference, reference) }),
              request.push else { return nil }
        return request.token
    }

    // MARK: - the organization's switch (F7d, R1-7)

    /// At launch, and whenever the managed configuration changes: once the organization has
    /// turned feedback off, every switch that is on is cleared and owes the service one off,
    /// so it deletes the address; then each owed off is sent, once in this launch. One not
    /// taken is tried again at the next launch, while the item still says it is owed, at most
    /// `offTries` times in all. Nothing else is sent.
    public func followOrganization() {
        let previous = settling
        settling = Task { [weak self] in
            await previous?.value
            await self?.settleOffs()
        }
    }

    /// Follows the organization's switch now and at each change of the managed configuration
    /// for the rest of the launch.
    public func watchOrganization() {
        followOrganization()
        guard organizationWatch == nil else { return }
        // The store's own observer reads the change on a later turn of the main queue; the two
        // task hops below put `settleOffs()` after it. That order is not enforced: should the
        // route still read the old configuration, the next defaults write, or the next launch,
        // settles it.
        organizationWatch = NotificationCenter.default.addObserver(forName: UserDefaults.didChangeNotification, object: nil,
                                                                   queue: .main) { [weak self] _ in
            Task { @MainActor in self?.followOrganization() }
        }
    }

    private func settleOffs() async {
        let turnedOff = route() == .emailOnly(.organizationTurnedOff)
        // While feedback goes from the app no off becomes owed, so once this launch's owed
        // offs were tried, a change of configuration that leaves it so costs nothing (F7d R1-3).
        guard turnedOff || !owedOffsTried else { return }
        // An organization's erase after this point: nothing here writes the item back (Z2,
        // from Z1's review, R1-1), as for the switch and the address's mark.
        let asked = gate.erasures
        if turnedOff {
            let inTurn = await gate.turn(since: asked)
            if inTurn, var record = try? store.load() {
                let owed = record.owePushOffs(tries: Self.offTries)
                if !owed.isEmpty, (try? store.save(record)) != nil {
                    on = []
                    unconfirmed = []
                    // Once a launch is once for each owing: a request turned on again and
                    // caught by a second turn-off in this launch sends its off (F7d R1-1).
                    for reference in owed { offsTried.remove(FeedbackReference.key(reference)) }
                }
            }
            gate.leave()
        }
        guard let base = serviceBase() else {
            // No service to send to: each removed request's off still counts a try (FS6 R1-6),
            // so one that can never be sent does not stay in the item for good.
            await settleRemovedOffs(base: nil, since: asked)
            reload()
            return
        }
        guard let record = try? store.load() else { return }
        owedOffsTried = true
        for request in record.requests where (request.pushOffOwed ?? 0) > 0 {
            let key = FeedbackReference.key(request.reference)
            guard !offsTried.contains(key) else { continue }
            offsTried.insert(key)
            let outcome = await sender(for: base).push(tokenAtSend: { [weak self] in
                self?.owedToken(request.reference)
            }, address: nil, environment: environment)
            let taken: Bool
            switch outcome {
            case nil: continue
            case .done?, .failed(.notOnRecord)?: taken = true
            case .failed?: taken = false
            }
            let inTurn = await gate.turn(since: asked)
            if inTurn, var record = try? store.load() {
                record.settleOwedOff(request.reference, taken: taken)
                try? store.save(record)
            }
            gate.leave()
            // The item is gone: nothing is owed any more, and nothing more is sent.
            guard inTurn else { break }
        }
        await settleRemovedOffs(base: base, since: asked)
        reload()
    }

    // MARK: - a request removed from My Requests (FS6)

    /// A request was just removed from My Requests and left an off owed: it is sent now, after
    /// any organization's off under way, whatever the organization's switch says, as an owed
    /// off is. One not taken is tried again at each later launch (`followOrganization()`),
    /// at most `offTries` times in all, with no request left in the list to show it.
    public func sendRemovedOffs() {
        let previous = settling
        settling = Task { [weak self] in
            await previous?.value
            guard let self else { return }
            await self.settleRemovedOffs(base: self.serviceBase(), since: self.gate.erasures)
            self.reload()
        }
    }

    /// Sends each off owed for a removed request, once in this launch: taken, or the service
    /// has no such request, and it goes; otherwise one fewer try is left. With no service to
    /// send to (`base` nil) each still counts a try not taken, so an off that can never be sent
    /// goes once its tries are used, as one refused does (R1-6). Nothing once an organization's
    /// erase has removed the item since `asked`.
    ///
    /// After `offTries` tries not taken the off is given up, as F7d gives up the organization's
    /// (decided by Connor 2026-12-14, FS6 R1-6): the service may then keep the address, so a
    /// notification of Kainor's reply, which carries no text, can still arrive for a request
    /// this device no longer holds, and opening it shows nothing.
    private func settleRemovedOffs(base: URL?, since asked: Int) async {
        guard let record = try? store.load() else { return }
        for off in record.offsOwed where !removedOffsTried.contains(off.token) {
            removedOffsTried.insert(off.token)
            let taken: Bool
            if let base {
                let outcome = await sender(for: base).push(tokenAtSend: { [weak self] in
                    self?.removedOffToken(off.token)
                }, address: nil, environment: environment)
                switch outcome {
                case nil: continue
                case .done?, .failed(.notOnRecord)?: taken = true
                case .failed?: taken = false
                }
            } else {
                taken = false
            }
            let inTurn = await gate.turn(since: asked)
            if inTurn, var record = try? store.load() {
                record.settleRemovedOff(token: off.token, taken: taken)
                try? store.save(record)
            }
            gate.leave()
            guard inTurn else { break }
        }
    }

    /// The reply token to send a removed request's owed off with, read as the call goes: nil
    /// once none is owed for it.
    private func removedOffToken(_ token: String) -> String? {
        guard let record = try? store.load(), record.offsOwed.contains(where: { $0.token == token }) else { return nil }
        return token
    }

    /// The reply token to send an owed off with, read as the call goes: nil once none is owed,
    /// as after the switch was turned on again.
    private func owedToken(_ reference: String) -> String? {
        guard let request = (try? store.load())?.requests.first(where: { FeedbackReference.same($0.reference, reference) }),
              !request.push, (request.pushOffOwed ?? 0) > 0 else { return nil }
        return request.token
    }
}

// MARK: - the notification

/// A notification of Kainor's reply, F7a's payload exactly: `{"aps":{"alert":{"body":"Kainor
/// replied to your request."}},"reference":"TK-142"}`. Told apart from Instant alerts' by its
/// `reference`, which none of theirs carries, and by having none of what theirs carry: the
/// relay's envelope `e` or a `module` or `link` to open. The notification extension never sees
/// it: iOS runs the extension only for a payload with `mutable-content`, which the relay's
/// carry and this does not, and the extension passes on unchanged anything without `e`.
public enum FeedbackReplyNotification {
    public static let open = Notification.Name("tenantkeep.openFeedbackThread")

    /// The request a notification is about, or nil when it is not a notification of a reply.
    public static func reference(in userInfo: [AnyHashable: Any]) -> String? {
        guard userInfo["e"] == nil, userInfo["module"] == nil, userInfo["link"] == nil,
              let reference = userInfo["reference"] as? String, FeedbackReference.isValid(reference) else { return nil }
        return reference
    }
}
