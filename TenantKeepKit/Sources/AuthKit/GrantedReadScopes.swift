import Foundation

// The permissions Microsoft says the read registration holds, kept for the session that
// heard them (V2.1-ITEM9-PLANS.md, part 9b, design step 2).
//
// The sign-in manager hands in what a successful sign-in, and each session check, came back
// with: the answer's `scopes` and the access token. Both are read here and the token is not
// kept. Entra's `scope` field may echo only what was asked for; the token's `scp` claim
// lists every delegated permission granted. So the list kept is `scp` when the token yields
// one, which is the plan's approved fallback, and `scopes` only when it does not: where the
// two agree it makes no difference, and where they differ `scp` is the one that says what
// the organization approved.
//
// Held in memory only, in the sign-in manager, and only for the person and the session it
// was heard in. Nothing here writes to disk, the Keychain, UserDefaults or a log. The
// DEBUG line `GrantedReadScopes.Report.line` carries counts and true or false only.

/// What the read registration's permissions were, for one person's session.
public struct GrantedReadScopes: Sendable {
    private var kept: (person: String, session: Int, scopes: [String])?

    public init() {}

    /// Keeps `scopes` for `session`, the sign-in manager's person and the process ledger's
    /// count read together (`SignedInPerson.currentSession`). Nil keeps nothing and clears
    /// what was kept, so an answer for nobody's session leaves nothing behind.
    public mutating func keep(_ scopes: [String], for session: (account: AdminAccount, session: Int)?) {
        guard let session else { kept = nil; return }
        kept = (session.account.id, session.session, scopes)
    }

    /// Forgets the list, for a sign-out, the session's end, an erase or a restore that
    /// found nobody.
    public mutating func clear() { kept = nil }

    /// The list, while `session` is still the one it was heard in: nil once the session has
    /// ended anywhere in the process, or another person's has begun.
    public func current(for session: (account: AdminAccount, session: Int)?) -> [String]? {
        guard let kept, let session,
              session.account.id == kept.person, session.session == kept.session
        else { return nil }
        return kept.scopes
    }

    /// The permissions in an access token's `scp` claim, split on spaces. The token is
    /// decoded here and nowhere else, not validated, and not kept: it is only read. Nil when
    /// it is not a JWT, its claims cannot be read, or it has no `scp`.
    public static func scp(fromAccessToken token: String) -> [String]? {
        let parts = token.split(separator: ".", omittingEmptySubsequences: false)
        guard parts.count >= 2 else { return nil }
        var payload = parts[1].replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        let remainder = payload.count % 4
        if remainder > 0 { payload += String(repeating: "=", count: 4 - remainder) }
        guard let data = Data(base64Encoded: payload),
              let claims = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              let scp = claims["scp"] as? String
        else { return nil }
        let list = scp.split(whereSeparator: \.isWhitespace).map(String.init)
        return list.isEmpty ? nil : list
    }

    /// Which list to keep from one answer, and what the DEBUG line says about it.
    public static func choose(resultScopes: [String], accessToken: String) -> (scopes: [String], report: Report) {
        let scp = scp(fromAccessToken: accessToken)
        let report = Report(scopesCount: resultScopes.count,
                            scopesHoldBitLocker: holdsBitLocker(resultScopes),
                            scpCount: scp?.count,
                            scpHoldsBitLocker: scp.map(holdsBitLocker),
                            keptFromScp: scp != nil)
        return (scp ?? resultScopes, report)
    }

    /// Whether `granted` holds both of the read list's BitLocker permissions, in any casing,
    /// with or without Graph's address in front.
    static func holdsBitLocker(_ granted: [String]) -> Bool {
        let held = Set(granted.map(ReadPermissionCheck.normalize))
        return ReadPermissionArea.bitLockerKeys.permissions.allSatisfy { held.contains(ReadPermissionCheck.normalize($0)) }
    }

    /// Counts and true or false only: never a token, a permission or an account.
    public struct Report: Sendable, Equatable {
        public let scopesCount: Int
        public let scopesHoldBitLocker: Bool
        /// Nil when the token gave no `scp`.
        public let scpCount: Int?
        public let scpHoldsBitLocker: Bool?
        public let keptFromScp: Bool

        /// The DEBUG line, after `[Granted]` and where it was heard (`signIn` or
        /// `sessionCheck`): for example
        /// `[Granted] signIn scopes=6 scopesBitLocker=false scp=31 scpBitLocker=true kept=scp`.
        public func line(heardAt step: String) -> String {
            let scpPart = scpCount.map { "scp=" + String($0) } ?? "scp=none"
            let scpBitLocker = scpHoldsBitLocker.map { "scpBitLocker=" + String($0) } ?? "scpBitLocker=none"
            return ["[Granted]", step,
                    "scopes=" + String(scopesCount),
                    "scopesBitLocker=" + String(scopesHoldBitLocker),
                    scpPart, scpBitLocker,
                    "kept=" + (keptFromScp ? "scp" : "scopes")].joined(separator: " ")
        }
    }
}
