import XCTest
@testable import AuthKit

// V2.1-ITEM9-PLANS.md, part 9b, design step 2: what the read registration holds, read from a
// sign-in's or a session check's answer, kept for that session only, and the DEBUG line
// that says how the answer's `scopes` and the token's `scp` compare.

final class GrantedReadScopesTests: XCTestCase {

    private let home = "11111111-1111-4111-8111-111111111111"

    /// A stand-in for an access token: a header, the claims and a signature, each base64url,
    /// with the padding taken off as a real token has it. Nothing checks its signature.
    private func token(claims: [String: Any]) -> String {
        func part(_ object: [String: Any]) -> String {
            ((try? JSONSerialization.data(withJSONObject: object)) ?? Data()).base64EncodedString()
                .replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
        }
        return part(["alg": "RS256", "typ": "JWT"]) + "." + part(claims) + "." + part(["stand-in": true])
    }

    private let signInThree = ["User.Read", "DeviceManagementManagedDevices.Read.All", "Device.Read.All"]

    // MARK: - the token's scp

    func testScpIsReadFromTheTokensClaimsAndSplitOnSpaces() {
        let scp = "User.Read Device.Read.All  BitlockerKey.Read.All BitlockerKey.ReadBasic.All"
        XCTAssertEqual(GrantedReadScopes.scp(fromAccessToken: token(claims: ["scp": scp, "tid": home])),
                       ["User.Read", "Device.Read.All", "BitlockerKey.Read.All", "BitlockerKey.ReadBasic.All"])
    }

    /// Base64url without padding, for every length of claims a token can have, and with the
    /// two characters base64url swaps: `?` and `>` in a claim make `/` and `+` in base64.
    func testEveryPaddingLengthAndTheUrlAlphabetDecode() {
        for extra in 0 ..< 4 {
            let filler = String(repeating: "?>", count: extra + 1)
            let parsed = GrantedReadScopes.scp(fromAccessToken: token(claims: ["scp": "User.Read", "x": filler]))
            XCTAssertEqual(parsed, ["User.Read"], "filler " + String(extra))
        }
    }

    func testNoScpOrNotAJwtGivesNil() {
        XCTAssertNil(GrantedReadScopes.scp(fromAccessToken: token(claims: ["tid": home])), "no scp, as an app-only token")
        XCTAssertNil(GrantedReadScopes.scp(fromAccessToken: token(claims: ["scp": "  "])), "an empty scp")
        XCTAssertNil(GrantedReadScopes.scp(fromAccessToken: "opaque-token"), "not a JWT")
        XCTAssertNil(GrantedReadScopes.scp(fromAccessToken: "a.@@@.c"), "claims that are not base64")
        XCTAssertNil(GrantedReadScopes.scp(fromAccessToken: ""), "nothing")
    }

    // MARK: - which list is kept, and the line

    /// `scopes` echoing the request, `scp` listing BitLocker too: the two differ, and `scp`
    /// is kept, the plan's approved fallback.
    func testScpIsKeptWhenTheTokenHasOne() {
        let scp = (signInThree + ["BitlockerKey.Read.All", "BitlockerKey.ReadBasic.All"]).joined(separator: " ")
        let chosen = GrantedReadScopes.choose(resultScopes: signInThree + ["openid", "profile", "offline_access"],
                                              accessToken: token(claims: ["scp": scp]))
        XCTAssertEqual(chosen.scopes, signInThree + ["BitlockerKey.Read.All", "BitlockerKey.ReadBasic.All"])
        XCTAssertEqual(chosen.report, GrantedReadScopes.Report(scopesCount: 6, scopesHoldBitLocker: false,
                                                               scpCount: 5, scpHoldsBitLocker: true, keptFromScp: true))
        XCTAssertEqual(chosen.report.line(heardAt: "signIn"),
                       "[Granted] signIn scopes=6 scopesBitLocker=false scp=5 scpBitLocker=true kept=scp")
    }

    /// A token with no `scp` to read: the answer's `scopes` are kept, and the line says so.
    func testScopesAreKeptWhenTheTokenGivesNoScp() {
        let scopes = signInThree.map { "https://graph.microsoft.com/" + $0 } + ["https://graph.microsoft.com/BitLockerKey.ReadBasic.All"]
        let chosen = GrantedReadScopes.choose(resultScopes: scopes, accessToken: "opaque-token")
        XCTAssertEqual(chosen.scopes, scopes)
        XCTAssertEqual(chosen.report.line(heardAt: "sessionCheck"),
                       "[Granted] sessionCheck scopes=4 scopesBitLocker=false scp=none scpBitLocker=none kept=scopes")
    }

    /// Both BitLocker permissions, in Microsoft's casing and with Graph's address in front,
    /// count; one of the two does not.
    func testBitLockerMeansBothOfTheReadListsPermissions() {
        XCTAssertTrue(GrantedReadScopes.holdsBitLocker(["https://graph.microsoft.com/BitlockerKey.Read.All", "bitlockerkey.readbasic.all"]))
        XCTAssertFalse(GrantedReadScopes.holdsBitLocker(["BitLockerKey.ReadBasic.All"]))
        XCTAssertFalse(GrantedReadScopes.holdsBitLocker([]))
    }

    /// The line never carries a permission, a token or an account: only its fixed words,
    /// numbers and true, false or none.
    func testTheLineHoldsCountsAndTrueOrFalseOnly() {
        let secretish = token(claims: ["scp": "User.Read BitlockerKey.Read.All", "upn": "admin@contoso.com", "tid": home])
        let line = GrantedReadScopes.choose(resultScopes: ["User.Read"], accessToken: secretish).report.line(heardAt: "signIn")
        let allowed = Set(["[Granted]", "signIn", "scopes", "scopesBitLocker", "scp", "scpBitLocker", "kept",
                           "true", "false", "none", "scopes"])
        for word in line.split(separator: " ") {
            for piece in word.split(separator: "=") {
                XCTAssertTrue(allowed.contains(String(piece)) || Int(piece) != nil, "unexpected " + String(piece))
            }
        }
        XCTAssertFalse(line.contains("User.Read"))
        XCTAssertFalse(line.contains("contoso"))
        XCTAssertFalse(line.contains(home))
    }

    // MARK: - kept for one session

    func testTheListIsKeptForTheSessionItWasHeardIn() {
        let ledger = SharedSessionLedger()
        var person = SignedInPerson()
        let account = AdminAccount(id: "a." + home, tenantId: home, username: "admin@contoso.com")
        person.set(account, in: ledger)

        var granted = GrantedReadScopes()
        XCTAssertNil(granted.current(for: person.currentSession(in: ledger)), "nothing before an answer")
        granted.keep(signInThree, for: person.currentSession(in: ledger))
        XCTAssertEqual(granted.current(for: person.currentSession(in: ledger)), signInThree)

        granted.clear()
        XCTAssertNil(granted.current(for: person.currentSession(in: ledger)), "a sign-out or an erase clears it")
    }

    /// Another window's sign-out, or Microsoft's end heard by another manager, ends the
    /// session in the ledger: the list is gone with it, though nothing here cleared it.
    func testAnEndAnywhereInTheProcessTakesTheList() {
        let ledger = SharedSessionLedger()
        var person = SignedInPerson()
        let account = AdminAccount(id: "a." + home, tenantId: home, username: "admin@contoso.com")
        person.set(account, in: ledger)
        var granted = GrantedReadScopes()
        granted.keep(signInThree, for: person.currentSession(in: ledger))

        ledger.endSession()

        XCTAssertNil(granted.current(for: person.currentSession(in: ledger)))
        person.set(account, in: ledger)
        XCTAssertNil(granted.current(for: person.currentSession(in: ledger)), "nor does the same person's next session inherit it")
    }

    /// Another person's session never reads the earlier person's list, and an answer for
    /// nobody's session keeps nothing.
    func testAnotherPersonOrNobodyGetsNothing() {
        let ledger = SharedSessionLedger()
        var person = SignedInPerson()
        let first = AdminAccount(id: "a." + home, tenantId: home, username: "admin@contoso.com")
        let second = AdminAccount(id: "b." + home, tenantId: home, username: "other@contoso.com")
        person.set(first, in: ledger)
        var granted = GrantedReadScopes()
        granted.keep(signInThree, for: person.currentSession(in: ledger))
        XCTAssertNil(granted.current(for: (second, ledger.ended)))

        granted.keep(signInThree, for: nil)
        XCTAssertNil(granted.current(for: person.currentSession(in: ledger)), "kept for nobody clears it")
    }
}
