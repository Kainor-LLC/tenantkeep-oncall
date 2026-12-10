import CryptoKit
import Foundation
import Observation
import SwiftUI
import UIKit
import UserNotifications
import ManagedConfigKit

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
nonisolated enum FeedbackPushFailure: String, CaseIterable, Sendable {
    /// iOS will not show this app's notifications: the person said no, now or before.
    case notificationsOff
    /// Apple's push service gave no address in time, or refused this phone.
    case noAddress
    /// The service has no push key yet (`503 unavailable` to turning on).
    case notAvailable
    /// `404 not_found`: the service knows no request for this token.
    case notOnRecord
    case attestRefused
    case rateLimited
    case network
    case service
    /// The Keychain item could not be read or would not take the switch, so nothing was sent.
    case keychain

    init(_ failure: FeedbackFailure) {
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
    var nothingKept: Bool {
        switch self {
        case .network, .service: false
        case .notificationsOff, .noAddress, .notAvailable, .notOnRecord, .attestRefused, .rateLimited, .keychain: true
        }
    }

    /// The line under the switch.
    var line: String {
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

nonisolated enum FeedbackPushOutcome: Equatable, Sendable {
    /// The service took it, and says whether push is now on.
    case done(on: Bool)
    case failed(FeedbackPushFailure)
}

/// The body of `POST /feedback/push`: `{"deviceToken","environment","on":true,"token"}` to turn
/// it on, `{"on":false,"token"}` to turn it off.
nonisolated struct FeedbackPushBody: Encodable, Equatable {
    let token: String
    let on: Bool
    let deviceToken: String?
    let environment: String?

    /// The bytes sent, and the bytes the assertion signs. Encoded once, so the two are the same.
    func encoded() throws -> Data {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.sortedKeys, .withoutEscapingSlashes]
        return try encoder.encode(self)
    }
}

@MainActor
@Observable
final class FeedbackPush {
    nonisolated deinit {} // DeinitPathTests

    /// The app's, on the seventh Keychain item and this build's service address.
    static let shared = FeedbackPush.live()

    /// Requests with the switch on, by `FeedbackReference.key`, as the Keychain item holds them.
    private(set) var on: Set<String> = []
    /// Requests whose switch is being changed, by key, and to what.
    private(set) var changing: [String: Bool] = [:]
    /// Why the last change did not go, by key.
    private(set) var failures: [String: FeedbackPushFailure] = [:]
    /// Requests whose turn-on got no answer and whose off was not taken either, so the switch
    /// stays on and the next launch sends the address again (F7d, R2-4).
    private(set) var unconfirmed: Set<String> = []

    /// How many launches try an off owed since the organization turned feedback off, one try
    /// each, before it is given up (F7d, R1-7).
    static let offTries = 3
    /// The line under a switch left on after a lost answer (F7d, R2-4).
    static let unconfirmedLine = "The feedback service didn't confirm the change, so this stays on. The app will try again the next time it starts."

    /// The push address Apple handed over in this launch, lowercase hex. Never kept.
    @ObservationIgnored private(set) var address: String?
    /// Apple's refusal in this launch, until an address arrives.
    @ObservationIgnored private var refusal: String?
    /// The sending of a new address to each request with the switch on, while it runs.
    @ObservationIgnored private(set) var resending: Task<Void, Never>?
    /// The organization's off, while it runs (`followOrganization()`).
    @ObservationIgnored private(set) var settling: Task<Void, Never>?
    /// Requests whose owed off was tried in this launch, by key: once a launch.
    @ObservationIgnored private var offsTried: Set<String> = []
    /// Whether this launch has gone through the offs owed.
    @ObservationIgnored private var owedOffsTried = false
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
    @ObservationIgnored private var sender: (base: URL, sender: FeedbackSender)?

    /// - Parameters:
    ///   - environment: `sandbox` or `production`, this build's.
    ///   - notificationStatus: whether iOS will show this app's notifications.
    ///   - askToNotify: asks iOS, and says whether it may.
    ///   - register: asks Apple for this phone's push address, which arrives at `registered(token:)`.
    ///   - addressWait: how long turning on waits for the address.
    ///   - serviceBase: the service's address whatever the organization's switch says, for the
    ///     offs owed once it turns feedback off; nil for the route's own.
    init(store: any FeedbackRecordStoring, route: @escaping @MainActor () -> FeedbackRoute,
         serviceBase: (@MainActor () -> URL?)? = nil,
         makeSender: @escaping @MainActor (URL) -> FeedbackSender, gate: FeedbackCallGate? = nil,
         failures: FeedbackFailureLog? = nil, environment: String,
         notificationStatus: @escaping @MainActor () async -> UNAuthorizationStatus,
         askToNotify: @escaping @MainActor () async -> Bool, register: @escaping @MainActor () -> Void,
         addressWait: Duration = .seconds(20)) {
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
    }

    static func live() -> FeedbackPush {
        // The app makes this at every launch, a background one included, before any session
        // can end in it: Send Feedback's shelf is made here too, so it hears every session end
        // and removes a failed send's token kept for a relaunch (loop F3d), even in a launch
        // where Send Feedback is never opened.
        UnansweredFeedback.startListening()
        let attest = DeviceAppAttest()
        let supported = attest.isSupported
        return FeedbackPush(store: KeychainFeedbackStore(), route: {
            FeedbackRoute.decide(feedbackDisabled: ManagedConfigStore.shared.config.feedbackDisabled,
                                 serviceAddress: FeedbackRoute.bundledAddress, attestSupported: supported)
        }, serviceBase: {
            if case .inApp(let base) = FeedbackRoute.decide(feedbackDisabled: false, serviceAddress: FeedbackRoute.bundledAddress,
                                                            attestSupported: supported) { return base }
            return nil
        }, makeSender: { FeedbackSender(base: $0, attest: attest) },
        // The same rule as Instant alerts': an Xcode build's address is Apple's sandbox's.
        environment: RelayCoordinator.environment,
        notificationStatus: { await UNUserNotificationCenter.current().notificationSettings().authorizationStatus },
        askToNotify: { await AlertsRunner.requestAuthorization() },
        register: { UIApplication.shared.registerForRemoteNotifications() })
    }

    // MARK: - what the switch shows

    /// Reads which requests have the switch on again.
    func reload() {
        guard let record = try? store.load() else { return }
        let fresh = Set(record.requests.filter(\.push).map { FeedbackReference.key($0.reference) })
        // Set only on a change, so a view reading the switch is not drawn again for nothing.
        if fresh != on { on = fresh }
    }

    /// Whether the switch shows on: what it is being changed to while a change is under way.
    func isOn(_ reference: String) -> Bool {
        let key = FeedbackReference.key(reference)
        return changing[key] ?? on.contains(key)
    }

    func isChanging(_ reference: String) -> Bool { changing[FeedbackReference.key(reference)] != nil }

    /// Whether the switch is offered: only where feedback goes from the app.
    var isOffered: Bool {
        if case .inApp = route() { return true }
        return false
    }

    /// The line under the switch, or nil.
    func line(_ reference: String) -> String? {
        let key = FeedbackReference.key(reference)
        if let to = changing[key] { return to ? "Turning on…" : "Turning off…" }
        if unconfirmed.contains(key) { return Self.unconfirmedLine }
        return failures[key]?.line
    }

    // MARK: - the switch

    /// Turns Notify me of replies on or off for `reference`. Nothing happens while a change
    /// to it is under way, or where feedback does not go from the app.
    func set(_ reference: String, on turnOn: Bool) async {
        let key = FeedbackReference.key(reference)
        guard changing[key] == nil, case .inApp(let base) = route() else { return }
        changing[key] = turnOn
        failures[key] = nil
        unconfirmed.remove(key)
        defer { changing[key] = nil }
        let failure = turnOn ? await turnOnChecked(reference, base: base) : await turnOffChecked(reference, base: base)
        if let failure { failures[key] = failure }
        reload()
    }

    private func turnOnChecked(_ reference: String, base: URL) async -> FeedbackPushFailure? {
        guard let held = try? store.load(), held.requests.contains(where: { FeedbackReference.same($0.reference, reference) }) else {
            return await recorded(.keychain)
        }
        // Before anything else: iOS gives an app no push address until it may show notifications.
        let status = await notificationStatus()
        let allowed: Bool = switch status {
        case .authorized, .provisional, .ephemeral: true
        case .notDetermined: await askToNotify()
        default: false
        }
        guard allowed else { return await recorded(.notificationsOff) }
        guard let address = await addressThisLaunch() else { return await recorded(.noAddress) }
        // The switch is kept on before the address leaves, so it never leaves while it is off.
        // Not kept once the organization has turned feedback off meanwhile.
        guard await keep(reference, on: true) else { return isOffered ? await recorded(.keychain) : nil }
        // The token is read when the call goes, so a recovery while iOS or Apple was asked
        // sends the token the phone holds then (F7b R1-9), and only while the switch is still
        // on and feedback still goes from the app, as for a new address (F7d, R2-1).
        let outcome = await sender(for: base).push(tokenAtSend: { [weak self] in self?.tokenWhileOn(reference) },
                                                   address: address, environment: environment)
        switch outcome {
        case .done(on: true)?:
            await markSent(reference, address: address)
            return nil
        case nil:
            // The switch went off meanwhile, or the request left this phone: nothing was sent.
            return token(reference) == nil ? await recorded(.notOnRecord) : nil
        case .done(on: false)?:
            // The service answered, and holds no address for it.
            return await putBack(reference, after: await recorded(.service))
        case .failed(let failure)? where failure.nothingKept:
            return await putBack(reference, after: failure)
        case .failed(let failure)?:
            // No answer, or one that does not say the address was refused: the service may
            // hold it (F7b R1-2). Off is sent before the switch shows off. If off is not taken
            // either, the switch stays on, as the service may have it, and the next launch's
            // send or a turn-off settles it.
            let off = await sender(for: base).push(tokenAtSend: { [weak self] in self?.token(reference) },
                                                   address: nil, environment: environment)
            switch off {
            case .done?, .failed(.notOnRecord)?, nil: return await putBack(reference, after: failure)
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

    private func turnOffChecked(_ reference: String, base: URL) async -> FeedbackPushFailure? {
        guard let held = try? store.load(), held.requests.contains(where: { FeedbackReference.same($0.reference, reference) }) else {
            return await recorded(.keychain)
        }
        switch await sender(for: base).push(tokenAtSend: { [weak self] in self?.token(reference) }, address: nil, environment: environment) {
        case .done?, .failed(.notOnRecord)?, nil:
            // Off at the service, or no record there, or on this phone, to hold an address.
            return await keep(reference, on: false) ? nil : await recorded(.keychain)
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
    func sentHash(_ address: String) -> String {
        SHA256.hash(data: Data((address + " " + environment).utf8)).map { String(format: "%02x", $0) }.joined()
    }

    /// Records that the service took `address` for `reference`, while its switch is on.
    private func markSent(_ reference: String, address: String) async {
        await gate.enter()
        defer { gate.leave() }
        guard var record = try? store.load() else { return }
        record.markPushSent(reference, hash: sentHash(address))
        try? store.save(record)
    }

    /// Puts the switch back off after a turn-on the service did not take. A Keychain item that
    /// will not take that is recorded too: the switch then stays on (F7b R1-5).
    private func putBack(_ reference: String, after failure: FeedbackPushFailure) async -> FeedbackPushFailure {
        if !(await keep(reference, on: false)) { _ = await recorded(.keychain) }
        return failure
    }

    private func recorded(_ failure: FeedbackPushFailure) async -> FeedbackPushFailure {
        await failureLog.record(push: failure, httpStatus: nil)
        return failure
    }

    /// Keeps the switch in the Keychain item. False when the item would not take it, or, to
    /// turn on, once feedback no longer goes from the app (F7d, R1-7).
    private func keep(_ reference: String, on value: Bool) async -> Bool {
        await gate.enter()
        defer { gate.leave() }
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
    func registerIfOn() {
        reload()
        guard !on.isEmpty, isOffered else { return }
        register()
    }

    /// From the app delegate, once Apple gives the phone its address. The first in a launch,
    /// and any that differs from it, is sent for each request with the switch on.
    func registered(token: Data) {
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
    func registrationFailed(_ reason: String) {
        refusal = reason
    }

    /// Sends `address` for each request with the switch on, but one whose switch is being
    /// changed, which sends its own. Whether a request has the switch on is read again when its
    /// call goes, not from the list read at the start, so a request turned off while earlier
    /// ones were sent is not sent the address (F7b R1-1). One the service no longer knows is
    /// turned off here; any other failure is shown under its switch (F7b R1-6).
    private func resend(_ address: String) async {
        guard address == self.address, case .inApp(let base) = route(), let record = try? store.load() else { return }
        let hash = sentHash(address)
        for request in record.requests where request.push && request.pushSent != hash {
            let key = FeedbackReference.key(request.reference)
            let outcome = await sender(for: base).push(tokenAtSend: { [weak self] in
                self?.tokenToResend(request.reference, address: address)
            }, address: address, environment: environment)
            switch outcome {
            case nil:
                continue
            case .failed(.notOnRecord)?:
                _ = await keep(request.reference, on: false)
            case .failed(let failure)?:
                if changing[key] == nil { failures[key] = failure }
            case .done(on: false)?:
                if changing[key] == nil { failures[key] = await recorded(.service) }
            case .done(on: true)?:
                await markSent(request.reference, address: address)
                if changing[key] == nil {
                    failures[key] = nil
                    unconfirmed.remove(key)
                }
            }
        }
        reload()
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
    func followOrganization() {
        let previous = settling
        settling = Task { [weak self] in
            await previous?.value
            await self?.settleOffs()
        }
    }

    /// Follows the organization's switch now and at each change of the managed configuration
    /// for the rest of the launch.
    func watchOrganization() {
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
        if turnedOff {
            await gate.enter()
            if var record = try? store.load() {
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
        guard let base = serviceBase(), let record = try? store.load() else { return }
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
            await gate.enter()
            if var record = try? store.load() {
                record.settleOwedOff(request.reference, taken: taken)
                try? store.save(record)
            }
            gate.leave()
        }
        reload()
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
nonisolated enum FeedbackReplyNotification {
    static let open = Notification.Name("tenantkeep.openFeedbackThread")

    /// The request a notification is about, or nil when it is not a notification of a reply.
    static func reference(in userInfo: [AnyHashable: Any]) -> String? {
        guard userInfo["e"] == nil, userInfo["module"] == nil, userInfo["link"] == nil,
              let reference = userInfo["reference"] as? String, FeedbackReference.isValid(reference) else { return nil }
        return reference
    }
}

/// A tapped notification of a reply, until a window opens its thread.
@MainActor
enum FeedbackReplyRoute {
    /// Kept as well as posted: a tap that launches the app arrives before any window listens.
    static var pending: String?

    /// Takes a tapped notification. True when it was a reply's, which is then opened.
    static func tapped(_ userInfo: [AnyHashable: Any]) -> Bool {
        guard let reference = FeedbackReplyNotification.reference(in: userInfo) else { return false }
        pending = reference
        NotificationCenter.default.post(name: FeedbackReplyNotification.open, object: reference)
        return true
    }

    /// The reference to open, once: the first window to ask takes it.
    static func take() -> String? {
        defer { pending = nil }
        return pending
    }

    /// The thread a window opens now for a tapped reply: the reference as this phone holds it
    /// (`held`), or nil. In the demo nothing is taken, so the tap waits until the demo ends; a
    /// reference this phone does not hold is taken and opens nothing.
    static func takeToOpen(inDemo: Bool, held: (String) -> String?) -> String? {
        guard !inDemo, let reference = take() else { return nil }
        return held(reference)
    }
}

/// Shows a reply's thread over whatever its window is showing: the app with nothing open, a
/// sheet such as Settings, or a sheet on a sheet (F7b R1-3). A sheet on the root view is not
/// presented while another sheet is up, so the thread is presented by the controller on top,
/// as `LinkNoticePresenter` does for a registration link's notice. A sheet already closing is
/// passed over, and a presentation still moving is waited for. The app lock is a window of its
/// own above this one, so the thread never shows over it.
@MainActor
final class FeedbackThreadPresenter {
    nonisolated deinit {} // DeinitPathTests

    /// The window this presenter shows in: the one `AppRootView` is drawn in.
    weak var window: UIWindow?

    init(window: UIWindow? = nil) { self.window = window }

    /// The controller the thread is presented by now, or nil while the window has none.
    func presenter() -> UIViewController? {
        guard var top = window?.rootViewController else { return nil }
        while let next = top.presentedViewController, !next.isBeingDismissed { top = next }
        return top
    }

    /// Opens the thread of a tapped reply once this window can show it (F7d, R2-2). Until the
    /// window has a controller to present from, the tap is left waiting rather than taken, so
    /// one that arrives before the window is ready opens when it is.
    func openPending(inDemo: Bool, held: (String) -> String?, animated: Bool = true) {
        guard presenter() != nil, let reference = FeedbackReplyRoute.takeToOpen(inDemo: inDemo, held: held) else { return }
        show(reference, animated: animated)
    }

    /// Presents the thread of `reference`, once any presentation under way has finished.
    func show(_ reference: String, animated: Bool = true) {
        guard let top = presenter() else { return }
        if let moving = top.transitionCoordinator ?? top.presentedViewController?.transitionCoordinator {
            moving.animate(alongsideTransition: nil) { [weak self] _ in self?.show(reference, animated: animated) }
            return
        }
        let host = UIHostingController(rootView: FeedbackThreadFromNotification(reference: reference, close: {}))
        host.rootView = FeedbackThreadFromNotification(reference: reference, close: { [weak host] in
            host?.dismiss(animated: true)
        })
        top.present(host, animated: animated)
    }
}

/// The app's notification delegate: a reply's notification is shown and opens its thread;
/// everything else goes to Instant alerts' delegate, unchanged.
final class AppNotificationDelegate: NSObject, UNUserNotificationCenterDelegate {
    nonisolated deinit {} // DeinitPathTests
    static let shared = AppNotificationDelegate()

    func userNotificationCenter(_ center: UNUserNotificationCenter, willPresent notification: UNNotification) async -> UNNotificationPresentationOptions {
        if FeedbackReplyNotification.reference(in: notification.request.content.userInfo) != nil { return [.banner, .list] }
        return await AlertsNotificationDelegate.shared.userNotificationCenter(center, willPresent: notification)
    }

    func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse) async {
        if FeedbackReplyRoute.tapped(response.notification.request.content.userInfo) { return }
        await AlertsNotificationDelegate.shared.userNotificationCenter(center, didReceive: response)
    }
}
