# Setup Scripts

PowerShell scripts that create app registrations and test fixtures in Microsoft Entra and
Intune. Read a script before you run it.

**Every script here creates and changes nothing without `-Apply`.** Without it, a script signs
in to read only and prints in full what it would create or change. Run it again with `-Apply`
to make the changes. `New-TenantKeepCustomApp.ps1` also takes `-WhatIf` and `-Confirm` with
`-Apply`: `-WhatIf` says each step in PowerShell's "What if" form, and `-Confirm` asks before
each app and each consent.

## Your Own App Registrations

`New-TenantKeepCustomApp.ps1` is for an organization that wants TenantKeep On-Call to sign in
through app registrations it creates, owns and can delete, in place of Kainor's. It needs
PowerShell 7.4 or later and the Microsoft Graph PowerShell module
(`Install-Module Microsoft.Graph.Applications`).

```
pwsh ./tools/setup/New-TenantKeepCustomApp.ps1 -WriteApp -MacApp
pwsh ./tools/setup/New-TenantKeepCustomApp.ps1 -WriteApp -MacApp -Apply
```

The first prints what it would create and creates nothing; the second creates. It creates, in
the tenant you sign in to, each one single tenant, a public client with no secret and with
"Allow public client flows" on, holding delegated permissions only, each with its service
principal:

- **The read app**, always. The read permissions listed under `read` in
  `docs/app-registrations.json`, `Application.Read.All` and `Directory.Read.All` (TenantKeep
  uses them at sign-in to check this organization owns the app), `User.Read` (which the
  Entra admin center gives every new registration; TenantKeep never asks for it), and the
  sign-in scopes `openid`, `profile`, `offline_access` and `email`. Nothing that can change your tenant.
  TenantKeep refuses to sign in through a read app that holds anything else.
- **The write app**, with `-WriteApp`. The permissions listed under `actions` in the same file.
- **The app protection app**, with `-AppProtectionApp`. Only the one permission listed under
  `appProtection`, on Microsoft Mobile Application Management, and nothing on Microsoft
  Graph. Only for an organization that applies an Intune app protection policy to TenantKeep:
  enrolment then goes through it, at your tenant, in place of Kainor's TenantKeep App
  Protection.

Each gets the "iOS / macOS" platform for `com.kainor.tenantkeep.oncall`; with `-MacApp` the
read and write apps also get it for `com.kainor.tenantkeep.menubar`. `-GrantConsent` grants
admin consent for the organization; without it, grant consent in the Entra admin center.

The permission lists are read from `docs/app-registrations.json` each time it runs. It refuses
to create an app whose name is already taken, and then creates nothing. Without `-Apply` it
signs in to read only, creates nothing, and says each app it would create and each consent it
would grant. With `-Apply -Confirm`, an app declined at the prompt is not created, and the
closing lines name each app as created or not.

If creating an app or its service principal fails, it stops before the next app, says what was
created and what was not, and still prints the link and configuration when the read app and its
service principal exist. An app left without its service principal is not in the link. For the
read app or the write app, to get a link with it, delete it and any app created before it, then
run the script again. The app protection app is created last, so for it the output says to
create its service principal by hand in the Entra admin center and what to add to the link and
the XML, and if the app itself was not created, how to create it by hand, with `User.Read` on Microsoft Graph removed before consent is granted. A consent request is sent once and never tried again; if it fails, the
apps are kept and the output says which app to grant consent to in the Entra admin center. It
signs out of Microsoft Graph afterwards, which also ends a Graph session already open in that
PowerShell window.

It prints the tenant ID, each client ID, the `tenantkeep-oncall://registration?...` link,
the same link as a QR code for the iPhone's Camera app, and the Intune app configuration XML
with the `signIn.` keys. Both name every app it created: `tenant` and `read` always, `write`
and `protection` (in the XML, `signIn.writeClientId` and `signIn.appProtectionClientId`) when
those apps were made. On a Mac the menu bar app takes the same link pasted into it; it does not
use app protection, so it keeps the app protection app's ID without signing in to it.

**It sends nothing anywhere but Microsoft Graph.** The QR code is drawn by the script in the
console; no web service sees the link, and nothing goes to Kainor.

TenantKeep checks the registrations each time someone signs in interactively, not when an
earlier sign-in is restored.

## Kainor's Registrations

`New-OnCallApps.ps1` creates and updates Kainor's own registrations in Kainor's tenant, and
`Set-OnCallOriginalApp.ps1` prepares the original On-Call registration. Nobody else needs them.

## Test Fixtures

`New-AppProtectionTestPolicy.ps1` makes an Intune app protection policy for a test account,
and `New-CaeTestAccount.ps1` a test account for measuring continuous access evaluation. Each
says in its help what it creates.

## Tests

The Pester tests in `tests/` run each script against stand-ins for the Microsoft Graph
cmdlets; nothing signs in. `tests/fixtures` holds what both the scripts' tests and
TenantKeepKit's `CustomAppScriptFixtureTests` check against.

```
pwsh -Command "Invoke-Pester ./tools/setup/tests"
```
