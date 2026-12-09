# Setup Scripts

PowerShell scripts that create app registrations and test fixtures in Microsoft Entra. Read a
script before you run it. `New-OnCallApps.ps1` changes nothing without `-Apply`.
`New-TenantKeepCustomApp.ps1` previews with `-WhatIf` and creates at once without it.

## Your Own App Registrations

`New-TenantKeepCustomApp.ps1` is for an organization that wants TenantKeep On-Call to sign in
through app registrations it creates, owns and can delete, in place of Kainor's. It needs
PowerShell 7.4 or later and the Microsoft Graph PowerShell module
(`Install-Module Microsoft.Graph.Applications`).

```
pwsh ./tools/setup/New-TenantKeepCustomApp.ps1 -WhatIf
pwsh ./tools/setup/New-TenantKeepCustomApp.ps1 -WriteApp -MacApp
```

It creates, in the tenant you sign in to, each one single tenant, a public client with no
secret, holding delegated permissions only, each with its service principal:

- **The read app**, always. The read permissions listed under `read` in
  `docs/app-registrations.json`, `Application.Read.All` and `Directory.Read.All` (TenantKeep
  uses them at sign-in to check this organization owns the app), `User.Read` (which the
  Entra admin center gives every new registration; TenantKeep never asks for it), and the
  sign-in scopes `openid`, `profile`, `offline_access` and `email`. Nothing that can change your tenant.
  TenantKeep refuses to sign in through a read app that holds anything else.
- **The write app**, with `-WriteApp`. The permissions listed under `actions` in the same file.
- **The app protection app**, with `-AppProtectionApp`. Only the one permission listed under
  `appProtection`, on Microsoft Mobile Application Management. This version of TenantKeep
  does not take its ID yet.

Each gets the "iOS / macOS" platform for `com.kainor.tenantkeep.oncall`; with `-MacApp` the
read and write apps also get it for `com.kainor.tenantkeep.menubar`. `-GrantConsent` grants
admin consent for the organization; without it, grant consent in the Entra admin center.

The permission lists are read from `docs/app-registrations.json` each time it runs. It refuses
to create an app whose name is already taken, and then creates nothing. `-WhatIf` signs in to
read only, creates nothing, and says what it would create and what consent it would grant.

If creating an app or its service principal fails, it stops before the next app, says what was
created and what was not, and still prints the link and configuration when the read app and its
service principal exist. A consent request is sent once and never tried again; if it fails, the
apps are kept and the output says which app to grant consent to in the Entra admin center. It
signs out of Microsoft Graph afterwards, which also ends a Graph session already open in that
PowerShell window.

It prints the tenant ID, each client ID, the `tenantkeep-oncall://registration?...` link,
the same link as a QR code for the iPhone's Camera app, and the Intune app configuration XML
with the `signIn.` keys.

**It sends nothing anywhere but Microsoft Graph.** The QR code is drawn by the script in the
console; no web service sees the link, and nothing goes to Kainor.

TenantKeep checks the registrations each time someone signs in interactively, not when an
earlier sign-in is restored.

## Kainor's Registrations

`New-OnCallApps.ps1` creates and updates Kainor's own registrations in Kainor's tenant.
Nobody else needs it.

## Tests

The Pester tests in `tests/` run each script against stand-ins for the Microsoft Graph
cmdlets; nothing signs in. `tests/fixtures` holds what both the scripts' tests and
TenantKeepKit's `CustomAppScriptFixtureTests` check against.

```
pwsh -Command "Invoke-Pester ./tools/setup/tests"
```
