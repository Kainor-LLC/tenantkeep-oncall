import XCTest
@testable import AuthKit

/// The session check (LAPSlock-internal CAE-PLAN.md, decisions 2 and 3): what Microsoft's
/// answer to a forced refresh means, and that the sign-in manager asks the way the plan
/// says. The manager's MSAL calls cannot run on a Mac, so its half is read as text.
final class SessionStandingTests: XCTestCase {

    // MARK: - what each answer means

    func testARevokeOrAChangedPasswordEndsTheSession() {
        for code in ["AADSTS50173", "AADSTS50133", "AADSTS50132", "aadsts50173"] {
            XCTAssertEqual(SessionStanding.from(aadCode: code), .ended, code)
        }
    }

    func testADisabledAccountIsErased() {
        XCTAssertEqual(SessionStanding.from(aadCode: "AADSTS50057"), .disabled)
        XCTAssertTrue(SessionStanding.disabled.erases)
    }

    func testAnAccountGoneFromItsOrganizationIsErased() {
        XCTAssertEqual(SessionStanding.from(aadCode: "AADSTS50034"), .removed)
        XCTAssertTrue(SessionStanding.removed.erases)
    }

    /// Ordinary reasons a refresh needs a person change nothing: the next request that
    /// needs a prompt asks for one, as it always did.
    func testEverythingElseChangesNothing() {
        let ordinary = ["AADSTS50078", "AADSTS70043", "AADSTS700082", "AADSTS70008", "AADSTS50089",
                        "AADSTS50076", "AADSTS53003", "AADSTS65001", "AADSTS50158"]
        for code in ordinary {
            XCTAssertEqual(SessionStanding.from(aadCode: code), .unknown, code)
        }
        XCTAssertEqual(SessionStanding.from(aadCode: nil), .unknown, "no code: offline, throttled, cancelled")
        XCTAssertFalse(SessionStanding.unknown.endsTheSession)
        XCTAssertFalse(SessionStanding.current.endsTheSession)
    }

    func testOnlyAnAccountThatIsGoneOrDisabledIsErased() {
        XCTAssertFalse(SessionStanding.ended.erases, "a changed password is ordinary")
        XCTAssertTrue(SessionStanding.ended.endsTheSession)
        XCTAssertFalse(SessionStanding.endedInCustomer.erases, "a customer's answer never erases")
        XCTAssertTrue(SessionStanding.endedInCustomer.endsTheSession)
        XCTAssertFalse(SessionStanding.current.erases)
        XCTAssertFalse(SessionStanding.unknown.erases)
    }

    func testTheSignInScreenSaysWhy() throws {
        for standing in [SessionStanding.ended, .endedInCustomer, .disabled, .removed] {
            let sentence = try XCTUnwrap(standing.sentence)
            XCTAssertFalse(sentence.contains("\u{2014}"))
            XCTAssertFalse(sentence.contains("!"))
            XCTAssertTrue(sentence.hasPrefix("Microsoft"), sentence)
        }
        XCTAssertTrue(try XCTUnwrap(SessionStanding.ended.sentence).contains("Sign in again"))
        XCTAssertNil(SessionStanding.current.sentence)
        XCTAssertNil(SessionStanding.unknown.sentence)
    }

    /// Fix 3: the ended sentence is true for every answer read as ended. Since fix 1, Entra
    /// refusing the refresh token with no code is ended, and step 0 measured exactly that
    /// after a disable as well as after a revoke, so the sentence names a blocked account
    /// beside a revoke and a changed password, and says none of them happened. It said
    /// only "its sessions were revoked or its password changed".
    func testTheEndedSentenceIsTrueForADisabledAccountAsWellAsARevoke() throws {
        let measuredAfterADisable = SessionStanding.from(aadCodes: [], oauthError: "invalid_grant", subError: "bad_token")
        XCTAssertEqual(measuredAfterADisable, .ended)
        let sentence = try XCTUnwrap(measuredAfterADisable.sentence)
        XCTAssertEqual(sentence, SessionStanding.endedSentence)
        XCTAssertTrue(sentence.contains("blocked your account"), sentence)
        XCTAssertTrue(sentence.contains("revoked your sessions"), sentence)
        XCTAssertTrue(sentence.contains("password may have changed"), sentence)
        XCTAssertTrue(sentence.contains("may have"), "it names what may have happened, and asserts none of it: " + sentence)
        for code in ["AADSTS50173", "AADSTS50133", "AADSTS50132"] {
            XCTAssertEqual(SessionStanding.from(aadCode: code).sentence, sentence, code)
        }
    }

    // MARK: - a refused refresh, as MSAL 1.9.0 hands it back

    /// MSAL 1.9.0's domain and key names, as `MSALError.m` defines them. The manager passes
    /// MSAL's constants themselves (`MSALAuthManager.answerKeys`).
    private let msal = SessionStanding.AnswerKeys(
        domain: "MSALErrorDomain", codes: "MSALSTSErrorCodesKey", description: "MSALErrorDescriptionKey",
        oauthError: "MSALOAuthErrorKey", subError: "MSALOAuthSubErrorKey")

    /// A refused forced refresh the way MSAL builds it (`MSIDSilentTokenRequest.m`,
    /// `MSALErrorConverter.m`): its own "User interaction is required" on top, with the
    /// OAuth error and sub-error, and Entra's answer as the underlying error. Entra's
    /// `error_codes` are on both when Entra sent them; its description only underneath.
    private func refused(
        oauth: String? = "invalid_grant",
        subError: String?,
        codes: [Int]? = nil,
        entraDescription: String? = nil,
        code: Int = -50002,
        topDescription: String = "User interaction is required"
    ) -> NSError {
        var server: [String: Any] = [:]
        var top: [String: Any] = ["MSALErrorDescriptionKey": topDescription]
        if let oauth { server["MSALOAuthErrorKey"] = oauth; top["MSALOAuthErrorKey"] = oauth }
        if let subError { server["MSALOAuthSubErrorKey"] = subError; top["MSALOAuthSubErrorKey"] = subError }
        if let codes {
            let numbers = codes.map { NSNumber(value: $0) }
            server["MSALSTSErrorCodesKey"] = numbers
            top["MSALSTSErrorCodesKey"] = numbers
        }
        if let entraDescription { server["MSALErrorDescriptionKey"] = entraDescription }
        top[NSUnderlyingErrorKey] = NSError(domain: "MSALErrorDomain", code: -50000, userInfo: server)
        return NSError(domain: "MSALErrorDomain", code: code, userInfo: top)
    }

    private func standing(_ error: Error?) -> SessionStanding {
        SessionStanding.from(refusal: error, keys: msal)
    }

    /// What step 0 measured after a revoke and after a disable (CAE-PLAN.md, section 6,
    /// findings 1 and 7): -50002, `invalid_grant`, `bad_token`, and no code in MSAL's top
    /// description, which was all that build read. Whether MSAL held a code elsewhere in
    /// those errors was not measured; with none read, this is the answer.
    func testBadTokenWithNoCodeEndsTheSessionAndErasesNothing() {
        let measured = refused(subError: "bad_token")
        XCTAssertEqual(standing(measured), .ended)
        XCTAssertTrue(standing(measured).endsTheSession)
        XCTAssertFalse(standing(measured).erases)

        let worded = refused(subError: "bad_token", entraDescription: "The refresh token is not valid.")
        XCTAssertEqual(standing(worded), .ended, "Entra's words without a code are not a code")
        XCTAssertEqual(SessionStanding.from(aadCodes: [], oauthError: "invalid_grant", subError: "bad_token"), .ended)
    }

    /// An erase needs the disabled or deleted account's code read: the words alone, or
    /// `bad_token` alone, end the session and erase nothing.
    func testBadTokenAloneNeverErases() {
        let words = refused(subError: "bad_token", entraDescription: "UserDisabled - The user account is disabled.")
        XCTAssertEqual(standing(words), .ended)
        XCTAssertFalse(standing(words).erases)
        let junk = NSError(domain: "MSALErrorDomain", code: -50002, userInfo: [
            "MSALOAuthErrorKey": "invalid_grant", "MSALOAuthSubErrorKey": "bad_token",
            "MSALSTSErrorCodesKey": [NSNumber(value: true), NSNumber(value: -50057), "not a code", NSNumber(value: 50057.5)] as [Any]
        ])
        XCTAssertEqual(standing(junk), .ended, "nothing in the list is a code")
    }

    /// The codes MSAL keeps under `MSALSTSErrorCodesKey`, on the error or underneath, and
    /// a code in the underlying error's description, are all read. None of these reach the
    /// description at the top, which is all the check read before.
    func testACodeMSALKeepsInItsDetailsIsUsed() {
        XCTAssertEqual(standing(refused(subError: "bad_token", codes: [50057])), .disabled)
        XCTAssertEqual(standing(refused(subError: "bad_token", codes: [50034])), .removed)
        XCTAssertEqual(standing(refused(subError: "bad_token", codes: [50173])), .ended)
        XCTAssertEqual(standing(refused(subError: nil, codes: [50133])), .ended)

        let underneathOnly = NSError(domain: "MSALErrorDomain", code: -50002, userInfo: [
            "MSALErrorDescriptionKey": "User interaction is required",
            NSUnderlyingErrorKey: NSError(domain: "MSALErrorDomain", code: -50000, userInfo: [
                "MSALSTSErrorCodesKey": [NSNumber(value: 50057)]])
        ])
        XCTAssertEqual(standing(underneathOnly), .disabled)

        let described = refused(subError: "bad_token",
                                entraDescription: "AADSTS50034: The user account does not exist in the directory.")
        XCTAssertEqual(standing(described), .removed)

        let asText = NSError(domain: "MSALErrorDomain", code: -50002, userInfo: ["MSALSTSErrorCodesKey": ["50057"]])
        XCTAssertEqual(standing(asText), .disabled)
    }

    func testTheDisabledAndDeletedCodesStillErase() {
        for error in [refused(subError: "bad_token", codes: [50057]),
                      refused(subError: nil, codes: [50057]),
                      refused(subError: "bad_token", codes: [50078, 50057]),
                      refused(subError: "bad_token", codes: [50173, 50057]),
                      refused(subError: nil, topDescription: "AADSTS50057: The user account is disabled.")] {
            XCTAssertEqual(standing(error), .disabled)
            XCTAssertTrue(standing(error).erases)
        }
        for error in [refused(subError: "bad_token", codes: [50034]),
                      refused(subError: nil, topDescription: "AADSTS50034: The user account does not exist.")] {
            XCTAssertEqual(standing(error), .removed)
            XCTAssertTrue(standing(error).erases)
        }
    }

    // MARK: - ordinary events change nothing

    func testNoNetworkChangesNothing() {
        let offline = NSError(domain: NSURLErrorDomain, code: NSURLErrorNotConnectedToInternet)
        XCTAssertEqual(standing(offline), .unknown)
        let wrapped = NSError(domain: "MSALErrorDomain", code: -50000, userInfo: [
            "MSALErrorDescriptionKey": "The Internet connection appears to be offline.", NSUnderlyingErrorKey: offline])
        XCTAssertEqual(standing(wrapped), .unknown)
        XCTAssertEqual(standing(nil), .unknown)
    }

    func testATimeoutChangesNothing() {
        let timedOut = NSError(domain: NSURLErrorDomain, code: NSURLErrorTimedOut)
        XCTAssertEqual(standing(timedOut), .unknown)
        XCTAssertEqual(standing(NSError(domain: "MSALErrorDomain", code: -50000,
                                        userInfo: [NSUnderlyingErrorKey: timedOut])), .unknown)
        // The check's own deadline: `acquireSilent` gives up with a cancellation.
        XCTAssertEqual(standing(CancellationError()), .unknown)
    }

    func testTheBrokerUnavailableOrCancelledChangesNothing() {
        // MSALInternalErrorBrokerResponseNotReceived, BrokerKeyNotFound and BrokerUnknown
        // come back as MSALErrorInternal with the internal code beside it.
        for internalCode in [-42700, -42709, -42711] {
            let broker = NSError(domain: "MSALErrorDomain", code: -50000, userInfo: [
                "MSALInternalErrorCodeKey": internalCode, "MSALErrorDescriptionKey": "Broker response not received"])
            XCTAssertEqual(standing(broker), .unknown, String(internalCode))
        }
        let cancelled = refused(oauth: "access_denied", subError: nil, code: -50005, topDescription: "User cancelled")
        XCTAssertEqual(standing(cancelled), .unknown)
    }

    func testThrottlingChangesNothing() {
        let throttled = NSError(domain: "MSALErrorDomain", code: -50006, userInfo: [
            "MSALHTTPResponseCodeKey": NSNumber(value: 429), "MSALThrottlingCacheHitKey": NSNumber(value: 1),
            "MSALOAuthErrorKey": "temporarily_unavailable"])
        XCTAssertEqual(standing(throttled), .unknown)
        let serverBusy = NSError(domain: "MSALErrorDomain", code: -50006, userInfo: [
            "MSALHTTPResponseCodeKey": NSNumber(value: 503), "MSALOAuthErrorKey": "server_error"])
        XCTAssertEqual(standing(serverBusy), .unknown)
    }

    /// AADSTS50078. With `bad_token` beside it too: a code read decides.
    func testMultifactorAuthenticationDueAgainChangesNothing() {
        let description = "AADSTS50078: Presented multi-factor authentication has expired due to policies configured by your administrator."
        XCTAssertEqual(standing(refused(subError: "basic_action", codes: [50078], entraDescription: description)), .unknown)
        XCTAssertEqual(standing(refused(subError: "bad_token", codes: [50078])), .unknown)
        XCTAssertEqual(standing(refused(subError: "bad_token", entraDescription: description)), .unknown)
    }

    /// AADSTS70043, a sign-in frequency policy, which refuses the refresh token.
    func testASignInFrequencyPolicyChangesNothing() {
        let description = "AADSTS70043: The refresh token has expired or is invalid due to sign-in frequency checks by conditional access."
        XCTAssertEqual(standing(refused(subError: "bad_token", codes: [70043], entraDescription: description)), .unknown)
        XCTAssertEqual(standing(refused(subError: "bad_token", entraDescription: description)), .unknown)
        XCTAssertEqual(standing(refused(subError: nil, codes: [70043])), .unknown)
    }

    /// AADSTS700082, a refresh token unused for too long.
    func testARefreshTokenUnusedTooLongChangesNothing() {
        let description = "AADSTS700082: The refresh token has expired due to inactivity."
        XCTAssertEqual(standing(refused(subError: "bad_token", codes: [700082], entraDescription: description)), .unknown)
        XCTAssertEqual(standing(refused(subError: "bad_token", entraDescription: description)), .unknown)
        XCTAssertEqual(standing(refused(subError: nil, codes: [700082])), .unknown)
    }

    func testAnInteractionRequiredThatIsNotBadTokenChangesNothing() {
        for subError in [nil, "", "basic_action", "additional_action", "message_only", "token_expired",
                         "client_mismatch", "protection_policy_required", "user_password_expired"] {
            XCTAssertEqual(standing(refused(subError: subError)), .unknown, subError ?? "no sub-error")
        }
        XCTAssertEqual(standing(refused(oauth: "interaction_required", subError: nil)), .unknown)
        // What a second forced refresh finds once MSAL has dropped a refresh token Entra
        // refused: nothing to send, and no answer from Entra.
        let nothingCached = refused(oauth: nil, subError: nil,
                                    topDescription: "No token matching arguments found in the cache, user interaction is required")
        XCTAssertEqual(standing(nothingCached), .unknown)
    }

    /// With no code read, `bad_token` ends the session only under `invalid_grant`, Entra's
    /// refusal of the refresh token. Under another OAuth error, or none, nothing changes.
    func testBadTokenUnderAnotherOAuthErrorChangesNothing() {
        let others: [String?] = [nil, "", "interaction_required", "invalid_request", "invalid_client",
                                 "unauthorized_client", "consent_required", "temporarily_unavailable"]
        for oauth in others {
            XCTAssertEqual(standing(refused(oauth: oauth, subError: "bad_token")), .unknown, oauth ?? "no OAuth error")
        }
        XCTAssertEqual(SessionStanding.from(aadCodes: [], oauthError: "interaction_required", subError: "bad_token"), .unknown)
        XCTAssertEqual(SessionStanding.from(aadCodes: [], oauthError: nil, subError: "bad_token"), .unknown)
        // The same answer under `invalid_grant` still ends it, so the cases above differ by
        // the OAuth error alone.
        XCTAssertEqual(standing(refused(oauth: "invalid_grant", subError: "bad_token")), .ended)
    }

    func testAConsentRequiredChangesNothing() {
        XCTAssertEqual(standing(refused(subError: "consent_required")), .unknown)
        XCTAssertEqual(standing(refused(subError: "consent_required", codes: [65001],
                                        entraDescription: "AADSTS65001: The user or administrator has not consented.")), .unknown)
        XCTAssertEqual(standing(refused(oauth: "consent_required", subError: nil)), .unknown)
    }

    /// Only the sign-in library's own errors are read.
    func testAnErrorFromElsewhereIsNotRead() {
        let elsewhere = NSError(domain: "SomeOtherDomain", code: -50002, userInfo: [
            "MSALOAuthErrorKey": "invalid_grant", "MSALOAuthSubErrorKey": "bad_token",
            "MSALSTSErrorCodesKey": [NSNumber(value: 50057)]])
        XCTAssertEqual(standing(elsewhere), .unknown)
    }

    /// Connor's numbers: every ten minutes in front, about six sign-ins an hour.
    func testHowOftenItAsks() {
        XCTAssertEqual(SessionCheck.interval, 600)
        XCTAssertEqual(SessionCheck.foregroundGap, 120)
    }

    // MARK: - the sign-in manager asks as the plan says

    private func managerSource() throws -> String {
        let root = URL(fileURLWithPath: #filePath)
            .deletingLastPathComponent().deletingLastPathComponent().deletingLastPathComponent()
        return try String(contentsOf: root.appendingPathComponent("Sources/AuthKitMSAL/MSALAuthManager.swift"), encoding: .utf8)
    }

    private func function(_ signature: String, in source: String) throws -> Substring {
        let start = try XCTUnwrap(source.range(of: signature), signature + " not found")
        let rest = source[start.upperBound...]
        let end = rest.range(of: "\n    }\n")?.upperBound ?? rest.endIndex
        return rest[..<end]
    }

    func testTheCheckSkipsTheCachedTokenInThePersonsOwnOrganizationAndNeverPrompts() throws {
        let check = try function("public func checkSession() async -> SessionStanding {", in: try managerSource())
        XCTAssertTrue(check.contains("silent.forceRefresh = true"))
        XCTAssertTrue(check.contains("TenantPin(expected: account.tenantId)"), "the home organization, not the one on screen")
        XCTAssertTrue(check.contains("application(for: primaryRegistration)"), "the registration the session lives on")
        XCTAssertTrue(check.contains("acquireSilent("))
        XCTAssertFalse(check.contains("acquireInteractive"))
        XCTAssertFalse(check.contains("interactiveToken"))
        // Read by `SessionStanding.from(refusal:keys:)` where the request was asked, as every
        // silent request is since fix 5a (`SilentRequest`, run in SessionEndedAnywhereTests).
        XCTAssertTrue(check.contains("standing = failure.standing"))
    }

    /// Text, not proof: the keys the manager passes are MSAL's own constants. What the
    /// reading does with them is run by the tests above.
    func testTheCheckReadsMSALsOwnKeys() throws {
        let keys = try function("private static var answerKeys: SessionStanding.AnswerKeys {", in: try managerSource())
        for constant in ["domain: MSALErrorDomain", "codes: MSALSTSErrorCodesKey", "description: MSALErrorDescriptionKey",
                         "oauthError: MSALOAuthErrorKey", "subError: MSALOAuthSubErrorKey"] {
            XCTAssertTrue(keys.contains(constant), constant)
        }
    }

    /// A session Microsoft has ended must not come back at the next launch on a token
    /// cached before the end.
    func testARestoreAsksMicrosoftBeforeItTrustsTheCachedToken() throws {
        let restore = try function("private func restore(through registration: AppRegistration) async -> AdminAccount? {", in: try managerSource())
        let asked = try XCTUnwrap(restore.range(of: "if await checkSession().endsTheSession {"))
        let cached = try XCTUnwrap(restore.range(of: "_ = try await token(scopes: Self.baseScopes, allowInteractive: false)"))
        XCTAssertLessThan(asked.lowerBound, cached.lowerBound)
    }

    /// A restore that asks Microsoft nothing does not carry an earlier answer.
    func testEveryRestoreStartsWithNoAnswer() throws {
        let restore = try function("public func restoreSession() async -> AdminAccount? {", in: try managerSource())
        XCTAssertTrue(restore.contains("lastSessionStanding = nil"))
        let cleared = try XCTUnwrap(restore.range(of: "lastSessionStanding = nil"))
        let plan = try XCTUnwrap(restore.range(of: "SessionRestore.atLaunch("))
        XCTAssertLessThan(cleared.lowerBound, plan.lowerBound)
    }

    /// Ending the session for Microsoft removes the person's sign-in from every
    /// registration (CAE-PLAN.md, section 1; fix 4) and nothing else: the waiting customers
    /// and the person's set-up stay for their next sign-in. What `AccountSweep.sessionEnded`
    /// removes is run in SignOutClearsEveryRegistrationTests; this holds that the session
    /// ending calls it, for the person signed in.
    func testDroppingTheSessionRemovesThePersonsSignInAndNothingElse() throws {
        let source = try managerSource()
        XCTAssertTrue(try function("public func dropSession() {", in: source).contains("dropSession(person: pinnedAccount?.id)"))
        let drop = try function("private func dropSession(person: String?) {", in: source)
        XCTAssertTrue(drop.contains("AccountSweep.sessionEnded("))
        XCTAssertTrue(drop.contains("person: person,"))
        XCTAssertFalse(drop.contains("readRoutes"))
        XCTAssertFalse(drop.contains("forgetReadRoutes"))
        XCTAssertFalse(drop.contains("clearSession"))
        XCTAssertFalse(drop.contains("emptyCacheGroup"))
        XCTAssertTrue(drop.contains("pinnedAccount = nil"))
    }
}
