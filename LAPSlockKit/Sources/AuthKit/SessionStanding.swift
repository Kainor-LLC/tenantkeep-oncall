import Foundation

// The session check, decided by Connor on 2026-11-24 (LAPSlock-internal CAE-PLAN.md,
// decisions 2 and 3).
//
// Revoking a person's sessions in Entra is the fast control in a breach, but a token the
// phone already holds keeps working until it expires, up to an hour and a half. So the app
// asks Microsoft itself: when it comes to the front, and every ten minutes while it stays
// there, it asks for a fresh token with the cached one skipped, so Entra has to accept the
// refresh token now. A session Microsoft has ended fails that at once.
//
// What was measured (CAE-PLAN.md, section 6, step 0's first run, 2026-11-24: Connor's
// iPhone with Microsoft Authenticator installed, on a build that declared continuous
// access evaluation):
//
// - After an administrator revoked the account's sessions, the forced refresh was refused
//   with MSAL -50002, `invalid_grant`, sub-error `bad_token`. After the account was
//   disabled, the same three. Neither time was there an `AADSTS` code in MSAL's error
//   description, which was all this file read then, so both sessions were kept.
// - Not measured: which codes, if any, MSAL held elsewhere in those errors. The build did
//   not read them.
//
// Why the description had no code, from MSAL 1.9.0's source (`MSIDSilentTokenRequest.m`,
// `MSALErrorConverter.m`): a refused refresh comes back as MSAL's own "User interaction
// is required" error. Entra's description, with its code, is on the underlying error, and
// Entra's `error_codes` are copied to the top under `MSALSTSErrorCodesKey`, as numbers.
//
// So an answer is read in this order. `from(refusal:keys:)` does the reading, here, apart
// from the sign-in library, so it can be tested:
//
// 1. Every `AADSTS` code it carries: `MSALSTSErrorCodesKey` on the error and on its
//    underlying error, and a code in either one's description.
//    - AADSTS50057: "UserDisabled - The user account is disabled." Erased.
//    - AADSTS50034: "UserAccountNotFound". Asked of the person's own organization, the
//      account is gone from it. Erased.
//    - AADSTS50173: "The provided grant has expired due to it being revoked, a fresh auth
//      token is needed. The user might have changed or reset their password." Ended.
//    - AADSTS50133 and AADSTS50132: "The session isn't valid due to password expiration or
//      recent password change." Ended.
//    - Any other code changes nothing, with `bad_token` or without: multifactor
//      authentication due again (50078), a sign-in frequency policy (70043), a refresh
//      token unused for too long (700082). The next request that needs a prompt asks for
//      one, as before.
//    The quotes are Microsoft's error reference, read 2026-11-24.
// 2. With no code read, `invalid_grant` with the sub-error `bad_token`, which is what was
//    measured: ended, never erased. Entra refused the refresh token outright.
// 3. Anything else changes nothing: no network, a timeout, the broker unavailable or
//    cancelled, throttling, an interaction or consent required that is not `bad_token`.
//
// Still to be measured: which codes Entra sends for a revoke, a disabled account and a
// deleted one. The lists change to match what is seen.
//
// On a phone with Microsoft's Enterprise SSO extension (a managed phone), traced in MSAL
// 1.9.0's source by fix 5b and not seen on a phone: MSAL skips its own refresh token and asks
// the extension (`MSIDRequestControllerFactory.m`, `skipLocalRt` with the extension as the
// fallback in `MSIDSilentController.m`). An Entra refusal the extension relays is read as a
// token response with an error (`MSIDOauth2Factory.m`, `verifyResponse`), so it reaches this
// file in MSAL's domain with the same keys, `invalid_grant`, the sub-error and Entra's codes
// as Entra sent them, under MSAL's internal error code rather than "User interaction is
// required"; nothing here reads the code, so it is read by the same rules. The extension's
// own refusals carry no OAuth error and no code ("requires interaction", cancelled, or its
// own error passed through, `MSIDSSOExtensionRequestDelegate.m`) and read `unknown`. So
// through the extension, `bad_token` with no code ends the session and asks for a sign-in,
// whatever event caused it, and only a disabled or deleted code actually read erases. MSAL
// deletes nothing of its own there, so a later request can hear the same answer again.
//
// These rules are for the person's own organization. A customer organization's refusal,
// about the person's guest account there, is read as ended at most (`endedInCustomer`,
// which differs from `ended` only in what the sign-in screen says), and only when MSAL has
// deleted the refresh token (`from(customerRefusal:keys:)`, decided by Connor on
// 2026-11-26). MSAL keeps one refresh token per registration for every organization and
// deletes it on `invalid_grant` with `bad_token` whichever organization was asked and
// whatever code came with it (`MSIDDefaultSilentTokenRequest.m`; the token is found by
// account, environment and client, never tenant, in `MSIDDefaultTokenCacheAccessor.m`), so
// such an answer has ended the person's own sign-in in fact: the session ends with a
// sentence that says it was heard in a customer, and what the person set up stays. That
// holds for a customer's disabled or removed code carrying `bad_token` too (Connor's
// second decision of 2026-11-26): ended, never erased. A customer's refusal without
// `bad_token` leaves the refresh token in place, ends nothing and erases nothing, whatever
// its code; the request fails as one that needs a sign-in in that organization.
// Microsoft's error reference gives AADSTS50057 for an account disabled in the directory
// that refuses it, AADSTS50034 for an account that directory does not hold, and
// AADSTS50020 for an account from another organization that is not a guest there (verify:
// read from the reference, not measured, and a guest disabled or removed in a customer's
// directory may get any of the three, with `bad_token` or not).
//
// The two readings differ on one shape. In the person's own organization a code decides
// before `bad_token` does, so `bad_token` with a code that means nothing here (70043, a
// sign-in frequency policy) reads `unknown`, although MSAL has deleted the refresh token
// on it. From a customer the same answer reads `endedInCustomer`. The home rule is fix
// 1's, as decided; the customer rule is Connor's of 2026-11-26.
//
// Where the check runs, and what is done with its answer. Every caller reads the answer as
// above (fix 1 in CAE-PLAN.md, section 6). What is done with it, wherever it is heard, is
// fix 5a's (`SessionEnds.swift`), as Connor decided on 2026-11-25 (the same section,
// "Added 2026-11-25"), except on the Mac, which is fix 6's:
//
// - The phone app in front (`AppRootModel`): coming to the front, at most once every two
//   minutes, every ten minutes while it stays there, and the restore at launch, which asks
//   before it trusts a cached token. Ended: the person's sign-in is removed from every
//   registration (`AccountSweep.sessionEnded`, fix 4), the sign-in screen says why, and
//   what the person set up stays. Disabled or removed: erased, as for an Intune wipe.
// - The background alerts check and the watch's background launch, when the app is not in
//   memory, restore a session the same way, so the check runs there and reads the same
//   answer. The session ends there and then, its sign-in removed from every registration,
//   and the answer is kept (`SessionEndRecord`). The next time the app is in front it acts
//   on it once: the sentence and, for a disabled or deleted account, the erase. Nothing is
//   erased from a background launch itself.
// - The Mac menu bar app runs the check at its launch, through the same restore, and reads
//   the same answer: a session that has ended starts that launch signed out, its sign-in
//   removed from every registration, with no sentence and nothing erased. No Sign in is
//   offered until that restore has finished. While it runs, its sign-in manager ends the
//   session at any silent request Microsoft refuses, as the phone's does (`SilentRequest`),
//   and from the menu's next check its line says the session ended; the answer is kept,
//   nothing on the Mac acts on it, and nothing is erased. The Mac's own check, and what it
//   does with the answer, is fix 6's.
// - The notification extension, the watch app and its complications never sign in. No
//   check runs there.
//
// What follows the first refusal, read in MSAL 1.9.0's source and its own test. Step 0
// agrees: after the refusal, a relaunch was still signed in on the cached token (findings
// 1 and 5).
//
// - MSAL removes a refresh token Entra refused with `invalid_grant` and `bad_token`, and
//   nothing else (`MSIDDefaultSilentTokenRequest.m`, `MSIDDefaultTokenCacheAccessor.m`).
//   The account, its access token and its signed-in state stay, so MSAL still lists the
//   account (`MSIDDefaultAccessorSSOIntegrationTests.m` asserts it).
// - So only the first request to send the refused refresh token hears Entra's answer. A
//   later check through that registration has nothing to send, gets MSAL's own "No token
//   matching arguments found in the cache", and reads `unknown`. That holds whether the
//   first request was an earlier check, another silent request, or a check cancelled in
//   flight, as when the app goes to the background: a cancelled check's request still runs
//   to the end in MSAL.
// - Left alone, a later launch restores the ended session on the cached access token,
//   with no prompt, while that token lasts: up to an hour and a half without the
//   capability.
//
// Fixes 4 and 5a close all three. Whichever silent request hears the refusal first, the
// session check, a module's read, the background check's, the watch's, waited for or
// cancelled in flight, goes through `SilentRequest` (`SessionEnds.swift`), which reads it
// by these rules where it was asked (`SessionEndRecord.hear`); the session ends there and
// then, the person's sign-in removed from every registration (`AccountSweep.sessionEnded`,
// fix 4), so no launch restores it, and the answer is kept for the app to act on in front
// (fix 5a). A cancelled request's late answer is read when it comes, so it is not lost. A
// customer organization's answer ends the session whenever MSAL deleted the shared refresh
// token, whatever its code, and never erases. Every sign-in manager in the process, each
// iPad window's included, shares one ledger (`SharedSessionLedger`) and acts as nobody
// once any of them ends a session (`SignedInPerson`), so a session ended by one has ended
// for all of them.

/// What Microsoft said when the app checked its own session.
public enum SessionStanding: Sendable, Equatable {
    /// A fresh token came back. Nothing changes.
    case current
    /// Microsoft ended the session: a revoke or a changed password by its code, or, with no
    /// code, Entra refusing the refresh token (`bad_token`), which step 0 also saw after a
    /// disable. The session ends, as a sign-in that has expired ends: what the person set
    /// up stays.
    case ended
    /// Microsoft ended the session, heard through a request to a customer organization: the
    /// sign-in library deleted the one refresh token every organization shares
    /// (`from(customerRefusal:keys:)`). It ends the session as `ended` does and erases
    /// nothing; only what the sign-in screen says differs (third review, W4).
    case endedInCustomer
    /// The account is disabled. Everything the app holds is erased, as for an Intune wipe.
    case disabled
    /// The account no longer exists in its own organization. Erased, likewise.
    case removed
    /// No answer that means anything. Nothing changes.
    case unknown

    static let endedCodes: Set<String> = ["AADSTS50173", "AADSTS50133", "AADSTS50132"]
    static let disabledCodes: Set<String> = ["AADSTS50057"]
    static let removedCodes: Set<String> = ["AADSTS50034"]

    /// Reads a failed refresh by its `AADSTS` code alone.
    public static func from(aadCode: String?) -> SessionStanding {
        from(aadCodes: aadCode.map { [$0] } ?? [], oauthError: nil, subError: nil)
    }

    /// Reads a refused refresh: by the `AADSTS` codes it carries, and only when none is
    /// read, by its OAuth error and sub-error. An erase needs its code read; `bad_token`
    /// alone never erases.
    public static func from(aadCodes: [String], oauthError: String?, subError: String?) -> SessionStanding {
        let read = Set(aadCodes.compactMap { AuthFailureDetail.sanitizedAADCode($0.uppercased()) })
        if !read.isDisjoint(with: disabledCodes) { return .disabled }
        if !read.isDisjoint(with: removedCodes) { return .removed }
        if !read.isDisjoint(with: endedCodes) { return .ended }
        // A code was read and it is none of those: it decides, and it means nothing here.
        if !read.isEmpty { return .unknown }
        if oauthError?.lowercased() == "invalid_grant", subError?.lowercased() == "bad_token" { return .ended }
        return .unknown
    }

    /// Where the sign-in library keeps each part of a refused request, by its own key
    /// names. AuthKitMSAL passes MSAL's; AuthKit never imports MSAL.
    public struct AnswerKeys: Sendable, Equatable {
        /// The library's error domain. An error from any other domain reads as `unknown`.
        public let domain: String
        /// Entra's `error_codes`: a list of numbers.
        public let codes: String
        /// The error's text. Read for an `AADSTS` code by shape, and nothing else kept.
        public let description: String
        public let oauthError: String
        public let subError: String

        public init(domain: String, codes: String, description: String, oauthError: String, subError: String) {
            self.domain = domain
            self.codes = codes
            self.description = description
            self.oauthError = oauthError
            self.subError = subError
        }
    }

    /// Reads a refused refresh as the sign-in library reports it: the codes on the error
    /// and on its underlying error, then its OAuth error and sub-error. Keeps nothing.
    public static func from(refusal error: Error?, keys: AnswerKeys) -> SessionStanding {
        guard let error = error as NSError?, error.domain == keys.domain else { return .unknown }
        let info = error.userInfo
        let underlying = (info[NSUnderlyingErrorKey] as? NSError)?.userInfo ?? [:]
        var codes = aadCodes(fromErrorCodes: info[keys.codes]) + aadCodes(fromErrorCodes: underlying[keys.codes])
        for text in [info[keys.description], underlying[keys.description]] {
            if let code = AuthFailureDetail.extractAADCode(from: text as? String) { codes.append(code) }
        }
        return from(aadCodes: codes,
                    oauthError: info[keys.oauthError] as? String,
                    subError: info[keys.subError] as? String)
    }

    /// A refusal heard through a request to a customer organization, about the person's
    /// guest account there: `endedInCustomer` at most, and only when the sign-in library
    /// has deleted the refresh token. It keeps one refresh token per registration for every
    /// organization, and deletes it when Entra refuses it with `invalid_grant` and
    /// `bad_token`, whichever organization was asked and whatever code came with it, so the
    /// person's own sign-in has then ended in fact. So any customer refusal of that shape
    /// reads `endedInCustomer`, whatever codes it carries, a disabled or removed one
    /// included; it is never `disabled` or `removed`, so it never erases. A customer's
    /// refusal without it leaves the refresh token in place, and ends nothing and erases
    /// nothing, whatever its code (Connor, 2026-11-26, both decisions).
    public static func from(customerRefusal error: Error?, keys: AnswerKeys) -> SessionStanding {
        guard let error = error as NSError?, error.domain == keys.domain,
              (error.userInfo[keys.oauthError] as? String)?.lowercased() == "invalid_grant",
              (error.userInfo[keys.subError] as? String)?.lowercased() == "bad_token" else { return .unknown }
        return .endedInCustomer
    }

    /// Entra's `error_codes` as MSAL keeps them, numbers such as `50173`, written as
    /// `AADSTS50173`. Anything that is not a list of numbers or code-shaped text is dropped.
    static func aadCodes(fromErrorCodes value: Any?) -> [String] {
        guard let list = value as? [Any] else { return [] }
        return list.compactMap { item in
            if let number = item as? Int { return "AADSTS" + String(number) }
            if let text = item as? String {
                return text.uppercased().hasPrefix("AADSTS") ? text : "AADSTS" + text
            }
            return nil
        }
    }

    /// Whether the session ends on this answer.
    public var endsTheSession: Bool {
        switch self {
        case .ended, .endedInCustomer, .disabled, .removed: return true
        case .current, .unknown:          return false
        }
    }

    /// Whether the app erases what it holds, as for an Intune wipe.
    public var erases: Bool { self == .disabled || self == .removed }

    /// What the sign-in screen says afterwards. For `.ended`, true of everything read as
    /// ended: a revoke and a changed password by their codes, and Entra refusing the refresh
    /// token with no code, which step 0 measured after a revoke and after a disable alike
    /// (CAE-PLAN.md, section 6, findings 1 and 7). So it names those as what may have
    /// happened, and asserts none of them.
    public var sentence: String? {
        switch self {
        case .ended:
            return Self.endedSentence
        case .endedInCustomer:
            return Self.endedInCustomerSentence
        case .disabled:
            return "Microsoft says this account is disabled. TenantKeep removed everything it held for it."
        case .removed:
            return "Microsoft says this account no longer exists in its organization. TenantKeep removed everything it held for it."
        case .current, .unknown:
            return nil
        }
    }

    /// The ended sentence, also what a screen says when its own read met a refused refresh
    /// (`AuthError.sessionEnded`).
    public static let endedSentence = "Microsoft ended your sign-in. An administrator may have revoked your sessions or blocked your account, or your password may have changed. Sign in again, or ask an administrator if Microsoft refuses."

    /// What the sign-in screen says when the end was heard through a request to a customer
    /// organization (`endedInCustomer`). That customer's own sign-in policy can end it, as a
    /// sign-in frequency policy that comes with `bad_token` does (third review, W4), and so
    /// can a revoke in the person's own organization, heard first there. The sign-in after
    /// it asks for credentials (`SessionEndRecord.promptAtSignIn`).
    public static let endedInCustomerSentence = endedWhileWorking(in: "a customer organization")

    /// What a screen says when its own read met the end (`AuthError.sessionEnded`), by where
    /// it was heard: at home, the ended sentence exactly; in a customer, the sign-in screen's
    /// sentence, naming the customer when this device has a name for it, and otherwise
    /// word for word what the sign-in screen says (L5).
    public static func endedSentence(heard: SessionEndHeard) -> String {
        switch heard {
        case .home:                 return endedSentence
        case .customer(let name?):  return endedWhileWorking(in: name)
        case .customer(nil):        return endedInCustomerSentence
        }
    }

    /// A name that already ends in a full stop, such as "Contoso Ltd.", ends the sentence
    /// with its own (L5 R1-4): it read "Contoso Ltd.." before.
    private static func endedWhileWorking(in organization: String) -> String {
        let stop = organization.hasSuffix(".") ? "" : "."
        return "Microsoft ended your sign-in while TenantKeep was working in " + organization + stop + " That organization's sign-in policy can do this, and so can an administrator in your own organization. Sign in again: Microsoft asks for your credentials this time."
    }
}

/// When the app asks.
public enum SessionCheck {
    /// Every ten minutes while the app is in front: about six non-interactive sign-ins an
    /// hour in the organization's sign-in log while it is open.
    public static let interval: TimeInterval = 600
    /// Coming back to the front this soon after a check does not ask again.
    public static let foregroundGap: TimeInterval = 120
    /// How long a sign-in that is open holds the check off: one check's interval
    /// (`isDue`).
    public static let signInHold: TimeInterval = interval

    /// Whether the app asks Microsoft now (fix 5b, raised by fix 2's second review).
    ///
    /// Coming back from Microsoft Authenticator or Microsoft's sign-in sheet runs the check.
    /// A forced refresh sends the refresh token MSAL holds, and until a sign-in has answered,
    /// that is still the one it is replacing: Entra refuses it after a revoke, and the check
    /// would end the session the person is renewing. MSAL 1.9.0 saves what a sign-in returns
    /// before it calls back, whichever way it went: `validateAndSaveTokenResponse` and then
    /// the completion in IdentityCore's `MSIDTokenResponseHandler.m` (the sign-in sheet and
    /// the Enterprise SSO extension), and `validateAndSaveBrokerResponse` inside
    /// `handleMSALResponse` before the completion in `MSIDBrokerInteractiveController.m`
    /// (Authenticator), which MSAL expects iOS to call before the app becomes active. So the
    /// refresh token is old only while a sign-in is open.
    ///
    /// So: not while a sign-in opened less than `signInHold` ago is open in the process, and
    /// not within `gap` of the last check or of the last sign-in that finished, which counts
    /// as one. `gap` 0 asks whenever no such sign-in is open.
    ///
    /// The hold has a limit (this fix's second review, R2-1). A sign-in can stay open for as
    /// long as the person likes, in another iPad window or behind a callback that never
    /// comes, and a check held off for that long would leave a revoke unheard. The race it
    /// is held off for lasts as long as the trip back from Authenticator or the sign-in
    /// sheet: seconds.
    ///
    /// `newestOpenSignIn` is when the newest sign-in open now opened, nil when none is.
    public static func isDue(lastCheck: Date?, lastSignIn: Date?, newestOpenSignIn: Date?,
                             gap: TimeInterval, now: Date) -> Bool {
        if let opened = newestOpenSignIn, now.timeIntervalSince(opened) < signInHold { return false }
        for last in [lastCheck, lastSignIn].compactMap({ $0 }) where now.timeIntervalSince(last) < gap {
            return false
        }
        return true
    }
}
