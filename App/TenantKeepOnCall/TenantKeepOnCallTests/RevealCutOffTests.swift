import XCTest
import AuthKit
import CredentialKit
import DiagnosticsKit
import InventoryKit
import LicensingKit
import PlatformSecurity
@testable import TenantKeepOnCall

// Loop task 34: a reveal cut off or dropped. CredentialKit's readers let the URL system's error,
// and a cancelled task, out as they came, so a reveal cut off (as at the Intune App SDK's
// restart) or dropped was recorded as unknown and said "Something went wrong". These run the
// device page's three reveals, the password (Windows and Mac), a BitLocker key and the FileVault
// key, with stand-ins for the readers and for Face ID, and check what is recorded, what the page
// says, and that neither failure costs a reveal or changes the order: the meter before Face ID,
// Face ID before the request, the charge only after a credential comes back.

/// A reveal's answer, changed between taps.
private final class Answer: @unchecked Sendable {
    private let lock = NSLock()
    private var error: Error?
    private var count = 0
    init(_ error: Error?) { self.error = error }
    func set(_ error: Error?) { lock.withLock { self.error = error } }
    var calls: Int { lock.withLock { count } }
    /// Counts the call, which stands for the request, then throws or answers.
    func next() throws {
        let error = lock.withLock { count += 1; return self.error }
        if let error { throw error }
    }
}

private func secret(_ text: String) -> SensitiveValue {
    SensitiveValue(bytes: Array(text.utf8), encoding: .utf8)
}

/// The password reader, Windows or Mac.
private final class StandInPassword: LocalAdminCredentialProviding, @unchecked Sendable {
    let platform: DevicePlatform
    let capabilities = CredentialCapabilities(supportsMetadata: false, supportsReveal: true, usesBetaAPI: false,
                                              offersPortalHandoff: false, unavailabilityReason: nil)
    let metadataScopes = [LapsCredentialScopes.metadataBasic]
    let revealScopes = [LapsCredentialScopes.reveal]
    let answer: Answer
    init(platform: DevicePlatform, answer: Answer) { self.platform = platform; self.answer = answer }

    func metadata(for target: DeviceCredentialTarget) async throws -> CredentialMetadata {
        CredentialMetadata(lastBackupDateTime: nil, lastRotationDateTime: nil)
    }
    func reveal(for target: DeviceCredentialTarget) async throws -> RevealedCredential {
        try answer.next()
        return RevealedCredential(accountName: "admin", backupDateTime: nil, secret: secret("P@ssw0rd-1"))
    }
    func portalURL(for target: DeviceCredentialTarget) -> URL? { nil }
}

/// The BitLocker reader.
private final class StandInBitLocker: BitLockerKeyProviding, @unchecked Sendable {
    let listScopes = [LapsCredentialScopes.bitLockerKeysBasic]
    let revealScopes = [LapsCredentialScopes.bitLockerKeys]
    let answer: Answer
    init(answer: Answer) { self.answer = answer }

    func keys(forEntraDeviceId entraDeviceId: String) async throws -> [BitLockerKeyInfo] { [] }
    func requestListPermission() async throws {}
    func reveal(keyId: String, info: BitLockerKeyInfo) async throws -> RevealedRecoveryKey {
        try answer.next()
        return RevealedRecoveryKey(info: info, secret: secret("111111-222222-333333-444444-555555-666666-777777-888888"))
    }
}

/// The FileVault reader.
private final class StandInFileVaultKey: FileVaultKeyProviding, @unchecked Sendable {
    let revealScopes = [LapsCredentialScopes.fileVaultKey]
    let answer: Answer
    init(answer: Answer) { self.answer = answer }

    func reveal(for target: DeviceCredentialTarget) async throws -> SensitiveValue {
        try answer.next()
        return secret("ABCD-EFGH-JKLM-NPQR-STUV-WXYZ")
    }
}

/// Face ID: answers as told and keeps each prompt.
private final class StandInFaceID: @unchecked Sendable {
    private let lock = NSLock()
    private let answer: BiometricGateOutcome
    private var asked: [BiometricPurpose] = []
    init(_ answer: BiometricGateOutcome = .authenticated) { self.answer = answer }
    var prompts: [BiometricPurpose] { lock.withLock { asked } }
    func authenticate(_ purpose: BiometricPurpose) -> BiometricGateOutcome {
        lock.withLock { asked.append(purpose); return answer }
    }
}

/// A sign-in for the claims challenge to carry. Never asked here.
private final class QuietAuth: AuthManaging, @unchecked Sendable {
    var currentAccount: AdminAccount? { get async { nil } }
    func token(scopes: [String], allowInteractive: Bool) async throws -> String { "token" }
    func token(scopes: [String], claims: String?, allowInteractive: Bool) async throws -> String { "token" }
    func signIn() async throws -> AdminAccount { throw AuthError.interactionRequired }
    func signOut(account: AdminAccount) async throws {}
}

private let claims = #"{"access_token":{"nbf":{"essential":true,"value":"1764032400"}}}"#

private func challenge(_ scopes: [String]) -> CredentialError {
    .signInRenewal(SignInRenewal(challenge: ClaimsChallenge(json: claims)!, scopes: scopes, auth: QuietAuth()))
}

/// The events this process's recorder holds now, by id, to count from.
private func recordedSoFar() async -> Set<UUID> {
    Set(await DiagnosticsRecorder.shared.recentEvents().map(\.id))
}

/// The reveal outcomes recorded after `before`, oldest first.
private func reveals(after before: Set<UUID>) async -> [DiagnosticOutcome] {
    await DiagnosticsRecorder.shared.recentEvents()
        .filter { !before.contains($0.id) && $0.operation == .credentialReveal }.map(\.outcome)
}

private let key = BitLockerKeyInfo(id: "key-1", volumeType: .operatingSystemVolume, createdDateTime: nil, deviceId: "entra-1")

@MainActor
final class RevealCutOffTests: XCTestCase {
    private enum Path: CaseIterable { case windowsPassword, macPassword, bitLocker, fileVault }

    private struct Run {
        let screen: DeviceDetailModel
        let answer: Answer
        let faceID: StandInFaceID
        let meter: RevealMeter
    }

    private func device(_ platform: DevicePlatform) -> ManagedDeviceSummary {
        DemoInventoryProvider.fleet.first { $0.platform == platform && $0.revealBlockedReason == nil }!
    }

    private func screen(_ path: Path, error: Error?, faceID: StandInFaceID = StandInFaceID(), free: Int = 5) -> Run {
        let answer = Answer(error)
        let meter = RevealMeter(policy: RevealAllowancePolicy(freeRevealsPerWindow: free), store: InMemoryRevealLedgerStore())
        let platform: DevicePlatform = (path == .macPassword || path == .fileVault) ? .macOS : .windows
        let screen = DeviceDetailModel(
            device: device(platform),
            provider: StandInPassword(platform: platform, answer: answer),
            bitLocker: StandInBitLocker(answer: answer),
            isDemo: false,
            meter: meter,
            fileVault: StandInFileVaultKey(answer: answer),
            fileVaultRevealEnabled: { true },
            gateAvailability: { .biometricsAvailable(kind: .faceID) },
            authenticate: { faceID.authenticate($0) })
        return Run(screen: screen, answer: answer, faceID: faceID, meter: meter)
    }

    private func tap(_ path: Path, on screen: DeviceDetailModel) async {
        switch path {
        case .windowsPassword, .macPassword: await screen.reveal()
        case .bitLocker: await screen.revealBitLockerKey(key)
        case .fileVault: await screen.revealFileVaultKey()
        }
    }

    /// The line the page shows for `path`, in the section it shows it in.
    private func line(_ path: Path, _ screen: DeviceDetailModel) -> String? {
        path == .fileVault ? screen.fileVaultError : screen.errorMessage
    }

    private func named(_ path: Path) -> String {
        switch path {
        case .windowsPassword, .macPassword: return "the password"
        case .bitLocker: return "the BitLocker recovery key"
        case .fileVault: return "the FileVault recovery key"
        }
    }

    private func nothingHeld(_ screen: DeviceDetailModel, _ path: Path, file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertNil(screen.revealedSecret, "\(path)", file: file, line: line)
        XCTAssertNil(screen.revealedBitLockerSecret, "\(path)", file: file, line: line)
        XCTAssertNil(screen.revealedFileVaultSecret, "\(path)", file: file, line: line)
        XCTAssertNil(screen.revealedAccountName, "\(path)", file: file, line: line)
        XCTAssertEqual(screen.revealedItem, .none, "\(path)", file: file, line: line)
        XCTAssertEqual(screen.confirming, .none, "\(path)", file: file, line: line)
    }

    // MARK: - cut off

    /// A reveal cut off, by the URL system or as a cancelled task: recorded as cancelled, says
    /// it was interrupted, costs no reveal, holds nothing, and is not a missing role.
    func testACutOffRevealRecordsCancelledSaysInterruptedAndCostsNothing() async {
        for path in Path.allCases {
            for error in [URLError(.cancelled) as Error, CancellationError()] {
                let run = screen(path, error: error)
                let before = await recordedSoFar()
                await tap(path, on: run.screen)
                XCTAssertEqual(run.answer.calls, 1, "\(path) \(error)")
                let outcomes = await reveals(after: before)
                XCTAssertEqual(outcomes, [.userCancelled], "\(path) \(error)")
                XCTAssertEqual(line(path, run.screen), "The reveal was interrupted. Try again.", "\(path) \(error)")
                XCTAssertEqual(run.meter.remaining(isPro: false), 5, "\(path) \(error): no reveal charged")
                XCTAssertEqual(run.screen.remainingReveals, 5, "\(path) \(error)")
                XCTAssertFalse(run.screen.lastFailureWasMissingRole, "\(path) \(error)")
                XCTAssertNil(run.screen.credentialSignInLine, "\(path) \(error)")
                XCTAssertFalse(run.screen.fileVaultSignIn.offer.isOffered, "\(path) \(error)")
                nothingHeld(run.screen, path)
            }
        }
    }

    // MARK: - dropped

    /// A dropped connection: recorded as a transport error, says the connection failed naming
    /// what was being revealed, with Try again, costs no reveal and holds nothing.
    func testADroppedConnectionRecordsTransportAndNamesWhatWasRevealed() async {
        for path in Path.allCases {
            for error in [URLError(.networkConnectionLost), URLError(.notConnectedToInternet), URLError(.timedOut)] {
                let run = screen(path, error: error)
                let before = await recordedSoFar()
                await tap(path, on: run.screen)
                let outcomes = await reveals(after: before)
                XCTAssertEqual(outcomes, [.transportError], "\(path) \(error.code)")
                XCTAssertEqual(line(path, run.screen),
                               "The connection failed, so \(named(path)) wasn't revealed. Check your connection and try again.",
                               "\(path) \(error.code)")
                XCTAssertEqual(run.meter.remaining(isPro: false), 5, "\(path) \(error.code): no reveal charged")
                XCTAssertFalse(run.screen.lastFailureWasMissingRole, "\(path) \(error.code)")
                nothingHeld(run.screen, path)
            }
        }
    }

    /// Loop task 36: each reveal records the URL system's code with its outcome, so a report
    /// tells a cut-off from offline, a dropped connection and a timeout. A reader's own error
    /// carries none.
    func testEachRevealRecordsTheURLSystemsCode() async {
        let cases: [(Error, Int?)] = [
            (URLError(.cancelled), -999), (URLError(.networkConnectionLost), -1005),
            (URLError(.notConnectedToInternet), -1009), (URLError(.timedOut), -1001),
            (CancellationError(), nil), (CredentialError.transport(status: 500), nil),
        ]
        for path in Path.allCases {
            for (error, code) in cases {
                let run = screen(path, error: error)
                let before = await recordedSoFar()
                await tap(path, on: run.screen)
                let events = await DiagnosticsRecorder.shared.recentEvents()
                    .filter { !before.contains($0.id) && $0.operation == .credentialReveal }
                XCTAssertEqual(events.map(\.urlErrorCode), [code], "\(path) \(error)")
                if let code {
                    XCTAssertTrue(events.first?.reportLine.contains("  urlError=\(code)  endpoint=") ?? false,
                                  events.first?.reportLine ?? "nothing recorded")
                }
            }
        }
    }

    /// After a missing role, a dropped reveal on the same page is not a missing role.
    func testADroppedRevealAfterAMissingRoleIsNotAMissingRole() async {
        for path in [Path.windowsPassword, .bitLocker] {
            let run = screen(path, error: CredentialError.notAuthorized)
            await tap(path, on: run.screen)
            XCTAssertTrue(run.screen.lastFailureWasMissingRole, "\(path)")
            run.answer.set(URLError(.networkConnectionLost))
            await tap(path, on: run.screen)
            XCTAssertFalse(run.screen.lastFailureWasMissingRole, "\(path)")
        }
    }

    // MARK: - the order, unchanged

    /// Out of reveals: neither Face ID nor the request, whatever the request would have met.
    func testTheMeterIsCheckedBeforeFaceIDAndTheRequest() async {
        for path in Path.allCases {
            let run = screen(path, error: URLError(.networkConnectionLost), free: 0)
            let before = await recordedSoFar()
            await tap(path, on: run.screen)
            XCTAssertTrue(run.faceID.prompts.isEmpty, "\(path)")
            XCTAssertEqual(run.answer.calls, 0, "\(path)")
            XCTAssertTrue(line(path, run.screen)?.hasPrefix("You've used all your free reveals") ?? false, "\(path)")
            let outcomes = await reveals(after: before)
            XCTAssertTrue(outcomes.isEmpty, "\(path)")
        }
    }

    /// Face ID cancelled: no request, no charge, nothing said.
    func testFaceIDComesBeforeTheRequest() async {
        for path in Path.allCases {
            let run = screen(path, error: URLError(.cancelled), faceID: StandInFaceID(.cancelledByUser))
            await tap(path, on: run.screen)
            XCTAssertEqual(run.faceID.prompts.count, 1, "\(path)")
            XCTAssertEqual(run.answer.calls, 0, "\(path)")
            XCTAssertNil(line(path, run.screen), "\(path)")
            XCTAssertEqual(run.meter.remaining(isPro: false), 5, "\(path)")
        }
    }

    /// The charge comes only after a credential: a cut-off, then a dropped, then a good reveal
    /// costs one reveal.
    func testOnlyARevealThatComesBackIsCharged() async {
        for path in Path.allCases {
            let run = screen(path, error: URLError(.cancelled))
            await tap(path, on: run.screen)
            run.answer.set(URLError(.networkConnectionLost))
            await tap(path, on: run.screen)
            XCTAssertEqual(run.meter.remaining(isPro: false), 5, "\(path)")
            run.answer.set(nil)
            await tap(path, on: run.screen)
            XCTAssertEqual(run.answer.calls, 3, "\(path)")
            XCTAssertEqual(run.meter.remaining(isPro: false), 4, "\(path): charged once")
            XCTAssertNil(line(path, run.screen), "\(path)")
        }
    }

    // MARK: - unchanged

    /// A claims challenge still offers Sign in again, says the sign-in needs renewing, records
    /// a claims challenge and costs nothing.
    func testAClaimsChallengeStillOffersSignInAgain() async {
        for path in Path.allCases {
            let run = screen(path, error: challenge([LapsCredentialScopes.reveal]))
            let before = await recordedSoFar()
            await tap(path, on: run.screen)
            let outcomes = await reveals(after: before)
            XCTAssertEqual(outcomes, [.claimsChallenge], "\(path)")
            XCTAssertNil(line(path, run.screen), "\(path): the sign-in line, not the section's error")
            if path == .fileVault {
                XCTAssertTrue(run.screen.fileVaultSignIn.offer.isOffered)
                XCTAssertEqual(run.screen.fileVaultSignIn.offer.line, SignInRenewal.needsRenewingLine)
            } else if path == .bitLocker {
                // A key reveal's is its own, under BitLocker Recovery Keys (I1d).
                XCTAssertTrue(run.screen.keyRevealSignIn.offer.isOffered)
                XCTAssertEqual(run.screen.keyRevealSignInLine, SignInRenewal.needsRenewingLine)
                XCTAssertNil(run.screen.credentialSignInLine)
            } else {
                XCTAssertTrue(run.screen.credentialSignIn.offer.isOffered, "\(path)")
                XCTAssertEqual(run.screen.credentialSignInLine, SignInRenewal.needsRenewingLine, "\(path)")
            }
            XCTAssertEqual(run.meter.remaining(isPro: false), 5, "\(path)")
        }
    }

    /// CredentialKit's own errors keep their lines and outcomes.
    func testACredentialErrorKeepsItsLineAndOutcome() async {
        let cases: [(Path, CredentialError, String, DiagnosticOutcome)] = [
            (.windowsPassword, .notLapsEnabled,
             "No LAPS password is stored for this device. Check that a Windows LAPS policy targets it and that the device has checked in since the policy applied.", .notFound),
            (.windowsPassword, .transport(status: 500), "The request failed (HTTP 500). Check your connection and try again.", .transportError),
            (.macPassword, .notAuthorized,
             "You're signed in, but your account can't view Mac admin passwords. In Intune, a custom role with Enrollment programs, View macOS admin password, is needed; no built-in role includes it.", .notAuthorized),
            (.bitLocker, .notAuthorized, DeviceDetailModel.bitLockerNotAuthorized, .notAuthorized),
            (.bitLocker, .throttled(retryAfter: nil), "Microsoft Graph is rate limiting this tenant. Wait a moment and try again.", .throttled),
            (.fileVault, .notLapsEnabled, DeviceDetailModel.fileVaultNoKey, .notFound),
            (.fileVault, .decodeFailure, "Microsoft returned the FileVault key in a shape TenantKeep couldn't read. The API is in beta; please report this.", .decodeFailure),
        ]
        for (path, error, expected, outcome) in cases {
            let run = screen(path, error: error)
            let before = await recordedSoFar()
            await tap(path, on: run.screen)
            let outcomes = await reveals(after: before)
            XCTAssertEqual(outcomes, [outcome], "\(path) \(error)")
            XCTAssertEqual(line(path, run.screen), expected, "\(path) \(error)")
            XCTAssertEqual(run.meter.remaining(isPro: false), 5, "\(path) \(error)")
        }
    }

    /// The sign-in's own refusals, met before a reveal's request is sent, are recorded by what
    /// they were, as the device list records them, and keep their lines.
    func testASignInRefusalIsRecordedByWhatItWas() async {
        let cases: [(Path, AuthError, DiagnosticOutcome)] = [
            (.windowsPassword, .userCancelled, .userCancelled), (.bitLocker, .consentRequired, .consentRequired),
            (.fileVault, .tenantMismatch, .tenantMismatch), (.bitLocker, .interactionRequired, .notAuthorized),
        ]
        // Outcomes and lines in literals, not from the functions that make them (loop 34's
        // review, R1-2).
        let expected: [String] = [
            "The Microsoft prompt was closed, so the password wasn't shown.",
            "Microsoft didn't grant TenantKeep permission to read recovery keys in this organization, so the key wasn't shown. An administrator may need to approve it.",
            "Microsoft answered for a different organization than this one, so TenantKeep didn't use the answer.",
            "TenantKeep couldn't show Microsoft's sign-in for the recovery key, so the key wasn't shown. Try again.",
        ]
        for ((path, error, outcome), words) in zip(cases, expected) {
            let run = screen(path, error: error)
            let before = await recordedSoFar()
            await tap(path, on: run.screen)
            let outcomes = await reveals(after: before)
            XCTAssertEqual(outcomes, [outcome], "\(path) \(error)")
            XCTAssertNotEqual(outcomes, [.unknown], "\(path) \(error)")
            XCTAssertEqual(line(path, run.screen), words, "\(path) \(error)")
        }
        XCTAssertEqual(DeviceDetailModel.outcome(for: AuthError.userCancelled), .userCancelled)
        XCTAssertEqual(DeviceDetailModel.outcome(for: AuthError.consentRequired), .consentRequired)
        XCTAssertEqual(DeviceDetailModel.outcome(for: AuthError.interactionRequired), .notAuthorized)
        XCTAssertEqual(DeviceDetailModel.outcome(for: AuthError.tenantMismatch), .tenantMismatch)
        XCTAssertEqual(DeviceDetailModel.describeBitLockerReveal(AuthError.userCancelled),
                       "The Microsoft prompt was closed, so the recovery key wasn't shown.", "unchanged")
    }

    // MARK: - the password reveal's sign-in lines (loop task 38, part B)

    private static let endedAtHome = "Microsoft ended your sign-in. An administrator may have revoked your sessions or blocked your account, or your password may have changed. Sign in again, or ask an administrator if Microsoft refuses."
    private static let endedInContoso = "Microsoft ended your sign-in while TenantKeep was working in Contoso. That organization's sign-in policy can do this, and so can an administrator in your own organization. Sign in again: Microsoft asks for your credentials this time."
    private static let otherOrganization = "Microsoft answered for a different organization than this one, so TenantKeep didn't use the answer."

    /// Every refusal the sign-in can give, each with its line on the password reveal.
    private static let passwordSignInLines: [(AuthError, String)] = [
        (.userCancelled, "The Microsoft prompt was closed, so the password wasn't shown."),
        (.consentRequired, "Microsoft didn't grant TenantKeep permission to read local administrator passwords in this organization, so the password wasn't shown. An administrator may need to approve it."),
        (.interactionRequired, "TenantKeep couldn't show Microsoft's sign-in for the password, so the password wasn't shown. Try again."),
        (.sessionEnded(.home), endedAtHome),
        (.sessionEnded(.customer("Contoso")), endedInContoso),
        (.noAccount, "You're signed out, so the password can't be shown."),
        (.tenantMismatch, otherOrganization),
        (.differentAccount, "Microsoft signed in a different account, so TenantKeep did not use it and removed it from this device. The password wasn't shown."),
        (.underlying("MSAL error"), "Microsoft stopped the sign-in for the password with an error, so the password wasn't shown. A diagnostics report from Settings carries Microsoft's error details."),
    ]

    /// The same refusals on a BitLocker or FileVault key reveal, in the words they had before.
    private static let keySignInLines: [(AuthError, String)] = [
        (.userCancelled, "The Microsoft prompt was closed, so the recovery key wasn't shown."),
        (.consentRequired, "Microsoft didn't grant TenantKeep permission to read recovery keys in this organization, so the key wasn't shown. An administrator may need to approve it."),
        (.interactionRequired, "TenantKeep couldn't show Microsoft's sign-in for the recovery key, so the key wasn't shown. Try again."),
        (.sessionEnded(.home), endedAtHome),
        (.sessionEnded(.customer("Contoso")), endedInContoso),
        (.noAccount, "You're signed out, so the recovery key can't be shown."),
        (.tenantMismatch, otherOrganization),
        (.differentAccount, "Microsoft signed in a different account, so TenantKeep did not use it and removed it from this device. The recovery key wasn't shown."),
        (.underlying("MSAL error"), "Microsoft stopped the sign-in for the recovery key with an error, so the key wasn't shown. A diagnostics report from Settings carries Microsoft's error details."),
    ]

    /// The password reveal, Windows and Mac, says each sign-in refusal as the key reveals do,
    /// naming the password, where it said "Something went wrong retrieving the password". The
    /// key reveals keep their words. None of them costs a reveal, holds anything, or is a
    /// missing role, and each passed Face ID first and asked once.
    func testEachSignInRefusalIsSaidOnEveryRevealInItsWords() async {
        for path in Path.allCases {
            let lines = (path == .windowsPassword || path == .macPassword) ? Self.passwordSignInLines : Self.keySignInLines
            for (error, words) in lines {
                let run = screen(path, error: error)
                await tap(path, on: run.screen)
                XCTAssertEqual(line(path, run.screen), words, "\(path) \(error)")
                XCTAssertEqual(run.faceID.prompts.count, 1, "\(path) \(error): Face ID before the request")
                XCTAssertEqual(run.answer.calls, 1, "\(path) \(error)")
                XCTAssertEqual(run.meter.remaining(isPro: false), 5, "\(path) \(error): no reveal charged")
                XCTAssertEqual(run.screen.remainingReveals, 5, "\(path) \(error)")
                XCTAssertFalse(run.screen.lastFailureWasMissingRole, "\(path) \(error)")
                XCTAssertNil(run.screen.credentialSignInLine, "\(path) \(error): not the claims challenge's line")
                nothingHeld(run.screen, path)
            }
        }
    }

    /// Out of reveals, a reveal that would meet a sign-in refusal asks neither Face ID nor the
    /// sign-in: the meter still comes first.
    func testASignInRefusalStillMeetsTheMeterFirst() async {
        for path in Path.allCases {
            let run = screen(path, error: AuthError.userCancelled, free: 0)
            await tap(path, on: run.screen)
            XCTAssertTrue(run.faceID.prompts.isEmpty, "\(path)")
            XCTAssertEqual(run.answer.calls, 0, "\(path)")
            XCTAssertTrue(line(path, run.screen)?.hasPrefix("You've used all your free reveals") ?? false, "\(path)")
        }
    }
}
