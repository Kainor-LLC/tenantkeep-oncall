import XCTest
@testable import AuthKit

/// L5: an end heard through a customer says so on the screen whose read heard it, as the
/// sign-in screen does since Q24. Where it was heard rides on `AuthError.sessionEnded`, read
/// from the refusal's reading and the organization asked; the words follow it. The home
/// case reads exactly as before, and the sign-in screen's sentence is unchanged.
final class SessionEndHeardTests: XCTestCase {

    private let contoso = "22222222-2222-4222-8222-222222222222"

    /// The sign-in screen's sentence since Q24, word for word.
    private let q24 = "Microsoft ended your sign-in while TenantKeep was working in a customer organization. That organization's sign-in policy can do this, and so can an administrator in your own organization. Sign in again: Microsoft asks for your credentials this time."

    /// The home sentence as it has read since fix 3, word for word.
    private let home = "Microsoft ended your sign-in. An administrator may have revoked your sessions or blocked your account, or your password may have changed. Sign in again, or ask an administrator if Microsoft refuses."

    // MARK: - where it was heard

    func testOnlyACustomersReadingIsHeardInACustomer() {
        var asked: [String] = []
        let name: (String) -> String? = { asked.append($0); return "contoso.com" }
        XCTAssertEqual(SessionEndHeard.from(.endedInCustomer, askedIn: contoso, name: name), .customer("contoso.com"))
        XCTAssertEqual(asked, [contoso])
        for standing in [SessionStanding.ended, .disabled, .removed, .current, .unknown] {
            XCTAssertEqual(SessionEndHeard.from(standing, askedIn: contoso, name: name), .home, "\(standing)")
        }
        XCTAssertEqual(asked, [contoso], "the name is asked for only for a customer's end")
    }

    func testTheCustomerIsLookedUpByItsLowercasedTenantID() {
        var asked: String?
        _ = SessionEndHeard.from(.endedInCustomer, askedIn: contoso.uppercased(), name: { asked = $0; return nil })
        XCTAssertEqual(asked, contoso)
    }

    func testACustomerWithNoNameOnThisDeviceIsStillACustomer() {
        XCTAssertEqual(SessionEndHeard.from(.endedInCustomer, askedIn: contoso, name: { _ in nil }), .customer(nil))
        XCTAssertEqual(SessionEndHeard.from(.endedInCustomer, askedIn: contoso, name: { _ in "  " }), .customer(nil))
        XCTAssertEqual(SessionEndHeard.from(.endedInCustomer, askedIn: nil, name: { _ in "contoso.com" }), .customer(nil))
        XCTAssertEqual(SessionEndHeard.from(.endedInCustomer, askedIn: contoso, name: { _ in " contoso.com\n" }), .customer("contoso.com"))
    }

    func testTheErrorSaysWhereItWasHeard() {
        XCTAssertEqual(AuthError.sessionEnded(.customer("contoso.com")).sessionEndHeard, .customer("contoso.com"))
        XCTAssertEqual(AuthError.sessionEnded(.home).sessionEndHeard, .home)
        for other in [AuthError.noAccount, .interactionRequired, .consentRequired, .userCancelled, .tenantMismatch,
                      .differentAccount, .underlying("x")] {
            XCTAssertNil(other.sessionEndHeard, "\(other)")
        }
        XCTAssertNotEqual(AuthError.sessionEnded(.home), .sessionEnded(.customer(nil)))
    }

    // MARK: - the words

    func testTheHomeSentenceReadsExactlyAsBefore() {
        XCTAssertEqual(SessionStanding.endedSentence, home)
        XCTAssertEqual(SessionStanding.endedSentence(heard: .home), home)
    }

    func testTheSignInScreensSentenceIsUnchanged() {
        XCTAssertEqual(SessionStanding.endedInCustomerSentence, q24)
        XCTAssertEqual(SessionStanding.endedInCustomer.sentence, q24)
        XCTAssertEqual(SessionStanding.ended.sentence, home)
    }

    func testACustomersEndNamesTheCustomer() {
        let named = SessionStanding.endedSentence(heard: .customer("contoso.com"))
        XCTAssertEqual(named, "Microsoft ended your sign-in while TenantKeep was working in contoso.com. That organization's sign-in policy can do this, and so can an administrator in your own organization. Sign in again: Microsoft asks for your credentials this time.")
        XCTAssertEqual(SessionStanding.endedSentence(heard: .customer(nil)), q24, "no name: the sign-in screen's own words")
        for line in [named, q24, home] {
            XCTAssertFalse(line.contains("\u{2014}"), "no em dash: " + line)
            XCTAssertFalse(line.contains("!"), "no exclamation mark: " + line)
        }
    }

    /// L5 R1-4: a label that ends in a full stop ends the sentence with its own.
    func testALabelEndingInAFullStopDoesNotReadTwoOfThem() {
        let named = SessionStanding.endedSentence(heard: .customer("Contoso Ltd."))
        XCTAssertEqual(named, "Microsoft ended your sign-in while TenantKeep was working in Contoso Ltd. That organization's sign-in policy can do this, and so can an administrator in your own organization. Sign in again: Microsoft asks for your credentials this time.")
        XCTAssertFalse(named.contains(".."), named)
        XCTAssertEqual(SessionStanding.endedSentence(heard: .customer("Contoso Ltd")),
                       "Microsoft ended your sign-in while TenantKeep was working in Contoso Ltd. That organization's sign-in policy can do this, and so can an administrator in your own organization. Sign in again: Microsoft asks for your credentials this time.")
        XCTAssertEqual(SessionStanding.endedInCustomerSentence, q24, "the sign-in screen's sentence is unchanged")
    }

    // MARK: - the name, from the person's list

    func testTheLabelComesFromThePersonsList() {
        let list = [TenantReference(tenantId: contoso.uppercased(), label: "contoso.com"),
                    TenantReference(tenantId: "33333333-3333-4333-8333-333333333333", label: " ")]
        XCTAssertEqual(TenantList.label(of: contoso, in: list), "contoso.com")
        XCTAssertEqual(TenantList.label(of: contoso.uppercased(), in: list), "contoso.com")
        XCTAssertNil(TenantList.label(of: "33333333-3333-4333-8333-333333333333", in: list), "a blank label is no name")
        XCTAssertNil(TenantList.label(of: "44444444-4444-4444-8444-444444444444", in: list))
    }
}
