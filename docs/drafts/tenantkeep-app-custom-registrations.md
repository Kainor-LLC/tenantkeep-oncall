# Draft: The tenantkeep.app Page for Your Own App Registrations

A draft for Connor to carry into the site repository (CUSTOM-APP-PLAN.md, section 4, loop A8b).
It is not linked from any page here. **Leave `docs/drafts/` out when copying `docs/` to the site
repository**, as `CNAME` is left out: this file is a working note, not a page.

Not rendered, not published. Nothing here changes until the release that ships 2.2.

## Where It Goes

- A new page in the site repository's `redesign`-style branch, for example
  `pages/on-call-own-app-registrations.html`, served at
  `https://tenantkeep.app/on-call/own-app-registrations/`. The path is Connor's to choose.
- Linked from the how-it-works section "Your Own App Registrations" (`docs/how-it-works/`,
  anchor `own-app-registrations`) once it is live, and from the app's sign-in entry screen if a
  later loop adds the link there. Neither link exists today.
- No screenshots of a real tenant. Described steps only, or a demo tenant.

## The Generator's Behaviour

The page builds the permission lists, the registration link, its QR code and the Intune XML in the
browser. It sends nothing anywhere.

- **The lists come from `docs/app-registrations.json`** at render time, as the site's
  `render-site.py` already reads On-Call's pages from this repository's working copy (check the
  branch first). So the page cannot drift from the app:
  - Read app: the `read` registration's `scopes`, then `Application.Read.All`,
    `Directory.Read.All`, `User.Read`, `openid`, `profile`, `offline_access` and `email`, each name
    once, compared without case, in that order. That is exactly the app's allow-list
    (`RegistrationChecks.allowedOnReadApp`) and what `tools/setup/New-TenantKeepCustomApp.ps1`
    gives a read app; `tools/setup/tests/fixtures/read-app-allow-list.json` holds the adds.
  - Write app: the `actions` registration's `scopes`.
  - App protection app: the `appProtection` registration's one `serviceScopes` entry, shown as
    `DeviceManagementManagedApps.ReadWrite` on Microsoft Mobile Application Management.
  - Each permission is one line with its own copy button.
- **Inputs:** the tenant (a tenant ID or a domain name), the read app's client ID, and, both
  optional, the write app's and the app protection app's.
- **Checks, the app's own rules** (`OrganizationRegistration`, `RegistrationChecks.atEntry`), each
  shown beside its field in the app's words, before anything is built:
  - Every value trimmed and lowercased.
  - The tenant is a GUID or a domain name (two labels or more, letters, digits and hyphens, no
    hyphen at either end of a label, a last label of letters or an `xn--` one, 253 characters at
    most). `common`, `organizations` and `consumers` are refused.
  - The read app's ID is a GUID and is given. The write app's and the app protection app's, when
    given, are GUIDs.
  - The write app is not the read app. The app protection app is neither of them.
  - None of them is one of TenantKeep's own client IDs (every `clientId` in
    `docs/app-registrations.json`): "That client ID is TenantKeep's own app registration, not your
    organization's. Enter the client IDs of the apps your organization created."
- **The link**, the parts present in this order:
  `tenantkeep-oncall://registration?tenant=<tenant>&read=<read>&write=<write>&protection=<protection>`.
  With all four as GUIDs it is 209 characters.
- **The QR code** of exactly that text, drawn by the page's own code in the browser (byte mode,
  error correction level M, as the script draws it), with no library loaded from another site and
  no image service. Below it: "Scan this with the iPhone's Camera app, or open the link on the
  phone."
- **The XML**, for an Intune app configuration policy for managed devices ("Enter XML data"):

  ```xml
  <dict>
    <key>signIn.tenantId</key>
    <string>TENANT</string>
    <key>signIn.readClientId</key>
    <string>READ</string>
    <key>signIn.writeClientId</key>
    <string>WRITE</string>
    <key>signIn.appProtectionClientId</key>
    <string>PROTECTION</string>
  </dict>
  ```

  With a key left out when its app was not given.
- **Nothing is sent.** No form is submitted, nothing is stored in the browser, and the page makes
  no request after it loads. The page says so beside the inputs: "Everything here is worked out in
  your browser. The IDs you type are not sent anywhere, Kainor included."

## The Page's Text

### Your Own App Registrations

TenantKeep On-Call normally signs in through app registrations Kainor owns, which your organization
approves. If your organization will not approve an app registration a vendor owns, it can create
its own, in its own tenant, and have TenantKeep sign in through those instead. You own them, can
audit them, and can delete them at any time.

Nothing else changes. TenantKeep still uses delegated permissions only, acts as the person signed
in, and sends nothing more to Kainor than it does through Kainor's registrations. It is free.

### What You Create

- **A read app, required.** Every sign-in and every read goes through it. It may hold the
  permissions below and nothing else. TenantKeep checks at each sign-in, and if the read app holds
  anything more it stops and names it, so the sign-in that reads cannot change your tenant. You may
  leave out permissions for parts of TenantKeep you will not use; TenantKeep names what is missing
  after sign-in.
- **A write app, optional.** Each kind of change you turn on in TenantKeep's Settings signs in to
  it, as the person already signed in. Give it the permissions below for the changes you want.
  Without one, changes stay off.
- **An app protection app, optional.** Only if you apply an Intune app protection policy to
  TenantKeep. It holds one permission, on Microsoft Mobile Application Management, and nothing on
  Microsoft Graph. Without one, app protection goes through Kainor's TenantKeep App Protection.

[The three permission lists, generated, each line with a copy button.]

### Create Them With the Script

`New-TenantKeepCustomApp.ps1`, in the TenantKeep On-Call repository under `tools/setup/`, creates
the apps in the tenant you sign in to, with exactly these permissions. Read it before you run it.
It needs PowerShell 7.4 or later and the Microsoft Graph PowerShell module.

```
pwsh ./tools/setup/New-TenantKeepCustomApp.ps1 -WriteApp -AppProtectionApp -MacApp
pwsh ./tools/setup/New-TenantKeepCustomApp.ps1 -WriteApp -AppProtectionApp -MacApp -Apply
```

The first creates nothing: it signs in to read only and prints what it would create. The second
creates the apps, and prints their IDs, the link, its QR code and the Intune XML. Add
`-GrantConsent` to grant admin consent too. It talks to Microsoft Graph and nothing else.

### Or Create Them by Hand

For each app, in the Microsoft Entra admin center:

1. **App registrations, New registration.** A name you will recognize, such as TenantKeep On-Call
   Read. Supported account types: accounts in this organizational directory only. Leave the
   redirect URI empty here, and register.
2. **Authentication, Add a platform, iOS / macOS.** Bundle ID `com.kainor.tenantkeep.oncall`. For
   the Mac menu bar app, add the platform again on the read app and the write app with
   `com.kainor.tenantkeep.menubar`. Under Advanced settings, set Allow public client flows to Yes,
   and save.
3. **API permissions.** Add the delegated permissions in the app's list above: for the read and
   write apps, Microsoft Graph, Delegated permissions; for the app protection app, APIs my
   organization uses, Microsoft Mobile Application Management, Delegated permissions,
   `DeviceManagementManagedApps.ReadWrite`. A new registration starts with `User.Read` on Microsoft
   Graph: the read app may keep it, and the app protection app must not, so remove it there.
4. **Grant admin consent** for your organization, on the same page.
5. **Overview.** Copy the Application (client) ID, and once the Directory (tenant) ID.

If a permission is missing or one too many, TenantKeep says which at the first sign-in.

### Set Up TenantKeep

[The generator.]

Then one of these:

- **Intune.** An app configuration policy for managed devices, iOS/iPadOS, the TenantKeep On-Call
  app, Configuration settings format Enter XML data, with the XML above. It locks the setting on the
  phone. A policy for managed apps works too, with limits the
  [managed configuration reference](https://github.com/Kainor-LLC/TenantKeep-OnCall/blob/main/docs/MANAGED-CONFIG.md)
  sets out; prefer one for managed devices.
- **The phone.** Scan the QR code with the iPhone's Camera app, or open the link on the phone.
  TenantKeep shows the tenant and every ID in full, and uses nothing until you confirm. You can
  also type them on the sign-in screen, under Use your organization's own app registration.
- **The Mac menu bar app.** Choose Use your organization's own app registration in the menu and
  paste the link, or type the IDs.

### What TenantKeep Checks

At every interactive sign-in through your apps, before it reads anything else, TenantKeep checks
that the account is in your tenant, that the read app holds nothing beyond its list, and that your
organization owns each of your apps; for the app protection app, also that its one permission is
the only one granted. Any check that cannot get an answer refuses. A refusal signs the person out
and says why. A sign-in restored when the app opens is restored only if the checks passed at the
last sign-in.

### What Stays the Same

- **Customer organizations** are not available while your own app registrations are in use: they
  sign in to your tenant only.
- **Instant alerts** still use Kainor's TenantKeep Alerts and TenantKeep Watch, which your
  organization approves if it wants them.
- **Going back.** Settings shows whose app registrations are in use. One entered on the phone or
  Mac can be removed there with Use TenantKeep's app registrations; one set by Intune goes when
  the policy's keys are removed.
