import XCTest
@testable import AuthKit

// Build Spec §13, consent onboarding tests.
//
// These matter because the failure they guard against is invisible to the person who
// causes it: an admin who consents without ticking the organization checkbox sees a
// working app while their whole team is locked out. The classification below is what
// turns that dead end into a shareable link.

final class AdminConsentLinkTests: XCTestCase {

    private func query(_ url: URL?) -> [String: String] {
        let items = url.flatMap { URLComponents(url: $0, resolvingAgainstBaseURL: false)?.queryItems } ?? []
        return Dictionary(uniqueKeysWithValues: items.map { ($0.name, $0.value ?? "") })
    }

    func test_buildsURLWithTenantGuid() {
        let url = AdminConsentLink.url(registration: .read, tenant: "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", source: .kainor)
        XCTAssertNotNil(url)
        let s = url!.absoluteString
        XCTAssertTrue(s.contains("login.microsoftonline.com/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"))
        XCTAssertTrue(s.contains("/v2.0/adminconsent"))
        XCTAssertEqual(query(url)["client_id"], AppRegistration.read.clientId)
    }

    func test_buildsURLWithDomain() {
        let url = AdminConsentLink.url(registration: .read, tenant: "contoso.com", source: .kainor)
        XCTAssertTrue(url!.absoluteString.contains("login.microsoftonline.com/contoso.com"))
    }

    func test_nilTenantUsesOrganizations() {
        // `organizations` lets the admin sign in and have their tenant resolved, which
        // is the right default when we don't know it yet.
        let url = AdminConsentLink.url(registration: .read, tenant: nil, source: .kainor)
        XCTAssertTrue(url!.absoluteString.contains("/organizations/"))
    }

    func test_emptyTenantTreatedAsNil() {
        let url = AdminConsentLink.url(registration: .read, tenant: "", source: .kainor)
        XCTAssertTrue(url!.absoluteString.contains("/organizations/"))
    }

    /// `.default` on the shared read registration would ask for TenantKeep Posture's
    /// permissions too. Every link names what it asks for.
    func test_namesItsScopesAndNeverUsesDefault() {
        for registration in AppRegistration.allCases {
            let scope = query(AdminConsentLink.url(registration: registration, source: .kainor))["scope"] ?? ""
            XCTAssertFalse(scope.contains(".default"), registration.rawValue)
            XCTAssertEqual(scope.split(separator: " ").map(String.init), registration.qualifiedScopes, registration.rawValue)
        }
    }

    func test_aModuleCanAskForItsShareOfTheReadRegistration() {
        let url = AdminConsentLink.url(registration: .read, scopes: ["AuditLog.Read.All", "Policy.Read.All"], source: .kainor)
        XCTAssertEqual(query(url)["scope"], "https://graph.microsoft.com/AuditLog.Read.All https://graph.microsoft.com/Policy.Read.All")
    }

    func test_returnsToTheConsentPageAndSaysWhichApp() {
        let url = AdminConsentLink.url(registration: .deviceActions, tenant: "contoso.com", source: .kainor)
        XCTAssertEqual(query(url)["redirect_uri"], "https://tenantkeep.app/consent/")
        XCTAssertEqual(query(url)["state"], "oncall.deviceActions")
        XCTAssertEqual(query(url)["client_id"], AppRegistration.deviceActions.clientId)
    }

    func test_theAlertsLinkNamesItsOwnScope() {
        let url = AdminConsentLink.url(registration: .alerts, source: .kainor)
        XCTAssertEqual(query(url)["scope"], "api://" + AppRegistration.alerts.clientId + "/Alerts.Register")
    }

    // MARK: - the forwardable message

    func test_requestMessageExplainsTheOrgCheckboxTrap() {
        let url = AdminConsentLink.url(registration: .read, tenant: "contoso.com", source: .kainor)
        let msg = AdminConsentLink.requestMessage(consentURL: url)
        XCTAssertTrue(msg.contains("on behalf of your organization"),
                      "The message must name the exact checkbox that gets missed.")
        XCTAssertTrue(msg.contains(url!.absoluteString))
    }

    func test_requestMessageStatesDelegatedAndAudited() {
        // An admin deciding whether to approve a password-reading app needs the two
        // facts that make it safe: delegated access, and audit logging.
        let msg = AdminConsentLink.requestMessage(consentURL: nil)
        XCTAssertTrue(msg.lowercased().contains("delegated"))
        XCTAssertTrue(msg.lowercased().contains("audit"))
    }

    /// The message describes the whole read-only app, not only LAPS (issue 2: an organization
    /// approving for passwords alone left BitLocker keys unapproved), in plain words.
    func test_requestMessageDescribesTheWholeReadOnlyApp() {
        let msg = AdminConsentLink.requestMessage(consentURL: AdminConsentLink.url(registration: .read, source: .kainor))
        for words in ["LAPS passwords", "BitLocker recovery keys", "sign-ins", "policies", "service health",
                      "security", "only reads", "cannot change anything", "delegated", "their own directory role",
                      "audit log"] {
            XCTAssertTrue(msg.contains(words), words)
        }
        XCTAssertFalse(msg.contains("every retrieval"))
        XCTAssertFalse(msg.contains("\u{2014}"), "no em dash")
    }

    /// From the sign-in screen and the tour nothing is approved yet, so the message asks for
    /// the whole app and names no area as missing.
    func test_requestMessageWithNothingMissingAsksForTheWholeApp() {
        let msg = AdminConsentLink.requestMessage(consentURL: nil)
        XCTAssertTrue(msg.hasPrefix("TenantKeep On-Call needs one-time approval from a Microsoft Entra administrator before our team can use it."))
        XCTAssertFalse(msg.contains("already uses it"))
    }

    /// From the banner's sheet the app is in use and only some areas are missing, so the
    /// message names them and keeps every fact of the full message.
    func test_requestMessageNamesTheMissingAreas() {
        let url = AdminConsentLink.url(registration: .read, tenant: "contoso.com", source: .kainor)
        let one = AdminConsentLink.requestMessage(consentURL: url, missing: [.bitLockerKeys])
        XCTAssertTrue(one.hasPrefix("TenantKeep On-Call needs a Microsoft Entra administrator to approve its access to BitLocker recovery keys for our organization."), one)
        XCTAssertTrue(one.contains("Our team already uses it, but cannot see this in the app until it is approved."), one)
        XCTAssertFalse(one.contains("these"), one)
        XCTAssertFalse(one.contains("one-time approval"))
        XCTAssertFalse(one.contains("before our team can use it"))
        for words in ["only reads", "cannot change anything", "delegated", "their own directory role",
                      "audit log", "grants access for the whole organization", "on behalf of your organization",
                      url!.absoluteString] {
            XCTAssertTrue(one.contains(words), words)
        }
        XCTAssertFalse(one.contains("\u{2014}"), "no em dash")

        let pulse = AdminConsentLink.requestMessage(consentURL: nil, missing: [.tenantPulse])
        XCTAssertTrue(pulse.hasPrefix("TenantKeep On-Call needs a Microsoft Entra administrator to approve its access to Tenant Pulse for our organization."), pulse)
        XCTAssertTrue(pulse.contains("cannot see this in the app until it is approved."), pulse)

        let people = AdminConsentLink.requestMessage(consentURL: nil, missing: [.people])
        XCTAssertTrue(people.hasPrefix("TenantKeep On-Call needs a Microsoft Entra administrator to approve its access to user accounts for our organization."), people)
        XCTAssertTrue(people.contains("cannot see this in the app until it is approved."), people)

        let three = AdminConsentLink.requestMessage(consentURL: nil, missing: [.lapsPasswords, .bitLockerKeys, .signInLogs])
        XCTAssertTrue(three.hasPrefix("TenantKeep On-Call needs a Microsoft Entra administrator to approve its access to LAPS passwords, BitLocker recovery keys and sign-in logs for our organization."), three)
        XCTAssertTrue(three.contains("Our team already uses it, but cannot see these in the app until they are approved."), three)
        XCTAssertFalse(three.contains("cannot see this in the app"), three)
        XCTAssertFalse(three.contains("Approval link:"))
    }

    func test_requestMessageWorksWithoutURL() {
        let msg = AdminConsentLink.requestMessage(consentURL: nil)
        XCTAssertFalse(msg.isEmpty)
        XCTAssertFalse(msg.contains("Approval link:"))
    }
}

final class ConsentDiagnosticsTests: XCTestCase {

    func test_detectsAADSTS65001() {
        let state = ConsentDiagnostics.state(
            fromErrorDescription: "AADSTS65001: The user or administrator has not consented to use the application."
        )
        XCTAssertEqual(state, .organizationApprovalRequired)
    }

    func test_detectsAdminConsentRequiredCodes() {
        XCTAssertEqual(ConsentDiagnostics.state(fromErrorDescription: "AADSTS90094 blah"),
                       .organizationApprovalRequired)
        XCTAssertEqual(ConsentDiagnostics.state(fromErrorDescription: "error AADSTS900971 here"),
                       .organizationApprovalRequired)
    }

    func test_detectsRoleMissingDistinctFromConsent() {
        // Consent and authorization are different failures with different fixes.
        // Conflating them would send an admin chasing the wrong problem.
        let state = ConsentDiagnostics.state(
            fromErrorDescription: "Authorization_RequestDenied: Insufficient privileges to complete the operation."
        )
        XCTAssertEqual(state, .roleMissing)
    }

    func test_unknownErrorReturnsNil() {
        XCTAssertNil(ConsentDiagnostics.state(fromErrorDescription: "network timed out"))
        XCTAssertNil(ConsentDiagnostics.state(fromErrorDescription: nil))
        XCTAssertNil(ConsentDiagnostics.state(fromErrorDescription: ""))
    }

    func test_mapsAuthErrorConsentRequired() {
        XCTAssertEqual(ConsentDiagnostics.state(from: .consentRequired), .organizationApprovalRequired)
    }

    func test_mapsUnderlyingAuthErrorByCode() {
        XCTAssertEqual(ConsentDiagnostics.state(from: .underlying("AADSTS65001 not consented")),
                       .organizationApprovalRequired)
    }

    func test_unrelatedAuthErrorsHaveNoConsentState() {
        XCTAssertNil(ConsentDiagnostics.state(from: .userCancelled))
        XCTAssertNil(ConsentDiagnostics.state(from: .noAccount))
        XCTAssertNil(ConsentDiagnostics.state(from: .tenantMismatch))
    }

    // MARK: - copy quality

    func test_everyStateHasTitleAndExplanation() {
        let states: [ConsentState] = [
            .granted, .organizationApprovalRequired, .declined, .grantedForThisUserOnly, .roleMissing
        ]
        for state in states {
            XCTAssertFalse(state.title.isEmpty, "\(state) needs a title")
            XCTAssertFalse(state.explanation.isEmpty, "\(state) needs an explanation")
        }
    }

    /// The sign-in banner for an organization that has not approved the app describes the
    /// whole read-only app, in the sign-in screen's and the approval sheet's terms, and the
    /// one-time approval by an Entra administrator, not only local administrator passwords.
    func test_organizationApprovalExplanationDescribesTheWholeReadOnlyApp() {
        let text = ConsentState.organizationApprovalRequired.explanation
        for words in ["devices", "LAPS passwords", "BitLocker keys", "sign-ins", "policies",
                      "service health", "security", "Entra administrator", "once for everyone"] {
            XCTAssertTrue(text.contains(words), words)
        }
        XCTAssertFalse(text.contains("local administrator passwords requires"))
        XCTAssertFalse(text.contains("\u{2014}"), "no em dash")
    }

    func test_grantedStateOffersNoAction() {
        XCTAssertNil(ConsentState.granted.actionLabel)
    }

    /// Narrowed 2026-09-02. It used to assert that `roleMissing` offers an action too, which
    /// encoded a reasonable intent, the state IS recoverable, but the only screen that
    /// renders `actionLabel` is the SIGNED-OUT one, and its button opens the admin-consent
    /// sheet. So the action sent somebody with a role problem to an explanation about
    /// approving the app, and it could not have done better: you cannot activate a role
    /// while signed out, because activation needs a token.
    ///
    /// A missing role is recoverable where the app has a session and knows Graph refused for
    /// want of a role, which is the failed reveal. That is where PIM activation is offered.
    func test_consentStatesOfferAnApprovalAction() {
        XCTAssertNotNil(ConsentState.organizationApprovalRequired.actionLabel)
        XCTAssertNotNil(ConsentState.grantedForThisUserOnly.actionLabel)
    }

    func test_roleMissingExplanationNamesLeastPrivilegedRole() {
        // Telling an admin "you lack permission" is useless; naming the role is not.
        let text = ConsentState.roleMissing.explanation
        XCTAssertTrue(text.contains("Cloud Device Administrator"))
    }
}

// MARK: - roleMissing must not offer a consent action

extension ConsentDiagnosticsTests {

    /// A role problem and a consent problem have different fixes, and the only screen that
    /// renders `actionLabel` opens the admin-consent sheet. Offering an action here sent
    /// somebody who needs a directory role to an explanation about approving the app.
    func test_roleMissingOffersNoAction() {
        XCTAssertNil(ConsentState.roleMissing.actionLabel)
        XCTAssertNil(ConsentState.granted.actionLabel)
        XCTAssertNotNil(ConsentState.organizationApprovalRequired.actionLabel)
        XCTAssertNotNil(ConsentState.grantedForThisUserOnly.actionLabel)
    }

    /// With no button, the explanation has to stand alone, so it names both the
    /// least-privileged role that works and the way to obtain it.
    func test_roleMissingExplainsItselfWithoutAnAction() {
        let explanation = ConsentState.roleMissing.explanation
        XCTAssertTrue(explanation.contains("Privileged Identity Management"))
    }

    /// A missing role is a Graph 403, never a sign-in failure: Entra authenticates you
    /// regardless of which directory roles you hold. So this state cannot be produced from
    /// an AuthError, and anything that tries to detect it at sign-in is looking in the wrong
    /// place.
    func test_aMissingRoleIsNotASignInFailure() {
        for error in [AuthError.noAccount, .interactionRequired, .userCancelled, .tenantMismatch] {
            XCTAssertNotEqual(ConsentDiagnostics.state(from: error), .roleMissing)
        }
        XCTAssertEqual(ConsentDiagnostics.state(from: .consentRequired), .organizationApprovalRequired)
        // It comes from a Graph payload instead.
        XCTAssertEqual(
            ConsentDiagnostics.state(fromErrorDescription: "Authorization_RequestDenied"),
            .roleMissing)
    }
}
