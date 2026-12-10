# Managed app configuration

TenantKeep On-Call reads an Intune app configuration policy at launch and whenever Intune
pushes a new one. Every key is optional. Without a policy the app behaves exactly as
described everywhere else on this site, and every default below is the safe one.

A policy can only take things away or ask for more care. It can switch a module off,
require more confirmation, keep the app to your own tenant, and require the app lock. It
cannot turn on a write an administrator has not turned on in the app. The `signIn.` keys
are the one kind that changes something else: they name your own app registrations for the
app to sign in through instead of Kainor's (see Your Own App Registrations, below). They
grant nothing: a write still needs its switch turned on in the app.

A key the app does not recognise, or a value it cannot use, is ignored and listed in the
app under Settings, Managed by Your Organization, so a typo is visible instead of silent.

## Keys

| Key | Type | Values | Default | What it does |
|---|---|---|---|---|
| `modules.disabled` | string array, or a comma-separated string | `credentials`, `privilegedAccess`, `people` (formerly `signInTriage`, still accepted), `groups`, `tenantPulse`, `conditionalAccess`, `security`, `deviceActions`, `destructiveActions`, `userActions`, `groupWrites`, `notifications` | none | Removes the module from the app. `groups` removes the Groups module, its list of groups and each group's page; a person's page in People then opens no group, and their own Groups page stays as `groupWrites` has it. `deviceActions` also hides the Settings switch that would enable them. `destructiveActions` removes retire and wipe only, and leaves the other device actions. `notifications` turns Instant alerts off too, from the next time TenantKeep runs, and keeps them off: they cannot be turned on, Settings says your organization turned them off, and an alert that still arrives shows nothing of what it says. A phone that had them on is removed from Kainor's alert service when TenantKeep can tell the service while someone is signed in, or by the service itself 30 days after the phone last checked in, whichever comes first, and deletes its alert key once either has happened. Until then the phone keeps its key, does not register or check in, tries again to tell the service at the next sign-in or launch, and Settings says the same, with the date by which the service removes it. A registration an earlier version made while working in a customer's organization is not removed this way; the service ends it 30 days after the phone last checked in for that customer |
| `confirmation.level` | string | `standard`, `strict` | `standard` | `strict` moves every write up one tier: sync, which normally runs on a tap, asks first, and restart, lock, locate and key rotation take the full destructive confirmation (the device name typed back, Face ID, ten seconds to undo). Approving a PIM request takes the same: the requester's name typed back (the role's or group's name, or the word approve, when Microsoft sends the request without the requester's name), Face ID, ten seconds to undo. Denying one asks for Face ID. The Apple Watch sends no approval under `strict` and says to approve on the iPhone |
| `tenant.pin` | string | your tenant ID, a GUID | none | The app works only in this tenant. An account from any other tenant is signed straight back out, and the MSP organization switcher is not offered |
| `appLock.required` | boolean, or the strings `true` and `false` | `true`, `false` | `false` | Face ID (or the passcode) to open the app, and the switch in Settings is replaced by "Required" |
| `breakGlass.upns` | string array, or a comma-separated string | sign-in addresses | none | Emergency access accounts watched by the break-glass notification for your own tenant, added to any the user lists, and sent to Instant alerts with them |
| `groupWrite.scope` | string | `tagged`, `all`, `none` | `tagged` | Which groups the helpdesk may change membership of. `tagged`: the administrative unit, the prefix and groups the admin owns, and a group a Conditional Access policy names is left alone. `all`: any group the admin's role covers, and a Conditional Access group needs its name typed back. `none`: group changes off. Role-assignable, dynamic, PIM, synced and mail groups are never changed in any mode. Set here, it replaces the in-app choice. The scope is the same from a person's page and from a group's page in the Groups module, and for a device added to or removed from a group as for a person; with `none`, or with `groupWrites` in `modules.disabled`, the Groups module stays and is read-only: it lists groups, members and owners and offers no change |
| `groupWrite.administrativeUnit` | string | an administrative unit's name | `Helpdesk Managed Groups` | The unit whose groups count as helpdesk-managed under `tagged` |
| `groupWrite.prefix` | string | a short prefix such as `HD-` | none | Groups whose name starts with it count as helpdesk-managed under `tagged` |
| `watch.allowed` | boolean, or the strings `true` and `false` | `true`, `false` | `false` | Only matters under an Intune app protection policy. Such a policy cannot reach the Apple Watch, so while one is in force the phone sends the watch nothing and does nothing it asks. `true` lets the watch work as it does with no policy |
| `signIn.tenantId` | string | your tenant ID (a GUID) or a domain name in your tenant | none | The tenant your own app registrations are in. The app signs in at `https://login.microsoftonline.com/` followed by it. With `tenant.pin` set, it must be that same tenant ID |
| `signIn.readClientId` | string | the read app's Application (client) ID, a GUID | none | Required with the other two. The app registration every sign-in and every read goes through. It holds read permissions only |
| `signIn.writeClientId` | string | the write app's Application (client) ID, a GUID | none | Optional. The app registration each write switch signs into, as the person already signed in. It cannot be the read app. Without it, no write switch can sign in |

## Your Own App Registrations

An organization that will not approve an app registration a vendor owns can have the app
sign in through two of its own: a read app, required, and a write app, optional. The three
`signIn.` keys above name them.

- **Managed wins, and locks the setting.** While any of the three keys is set, the
  configuration someone entered in the app is not used and cannot be changed or cleared there.
  Settings, General, shows the setting as locked, with the reason, and a registration link
  opened on the phone says the configuration is managed and changes nothing. Remove the keys and the app goes back to whatever was entered in it, or to Kainor's
  registrations if nothing was.
- **Signing out first.** MSAL keeps its sign-ins per app registration, so when the keys are
  set, changed or removed, the app signs out whoever is signed in, waits for any request still
  with Microsoft, and empties every sign-in it keeps before it uses the new registrations.
  Until it has, everything goes on through the registrations already in use, so no session is
  moved to another app under it. The change happens as soon as the policy arrives while the
  app is open, and otherwise when it is next opened or someone next signs in. A person signed
  out by it is told so on the sign-in screen.
- **Refused keys use Kainor's.** A key that is missing or malformed (the tenant is neither a
  GUID nor a domain name, a client ID is not a GUID, the read client ID is missing, or the write
  app is the read app) means nothing custom applies: the app signs in through Kainor's
  registrations, and what was entered in the app is still not used while the keys are set.
- **The clash with `tenant.pin`.** A `signIn.tenantId` that is not the tenant ID in
  `tenant.pin` is a clash, and nothing custom applies either. A domain name cannot be compared
  with a tenant ID on the device, so with a pin set, give the tenant as its ID. A `tenant.pin`
  that is not a tenant ID is ignored and listed, as it always is, so it is no clash: it pins
  nothing and leaves the `signIn.` keys to apply.
- **A managed devices policy only.** The three `signIn.` keys are read from a managed devices
  policy, for an enrolled device, and not from a managed apps policy (see A Phone That Is Not
  Enrolled, below). Intune's app channel reaches the app only while someone is signed in to app
  protection, and the sign-out that applies a change ends that, so the keys would be gone before
  they applied. Set in a managed apps policy, each is listed as not used, and nothing changes.
- **No customer organizations.** Your own app registrations work in your own tenant only. While
  they are in use, the organization switcher says customer organizations are not available, a
  saved search runs in your own organization alone, and the background check and Notifications
  leave customers out. Customers saved on the phone stay there, with their notification
  choices, and come back when the app is on Kainor's registrations again.

Each refusal is listed under Settings, Managed by Your Organization, naming the key. The
diagnostic report says whose app registrations are in use, "Kainor's", "the organization's
(managed)" or "the organization's (saved)", and why the managed keys were refused, by kind:
never a tenant ID or a client ID.

## Example policy

In Intune: Apps, App configuration policies, Add, Managed devices, platform iOS/iPadOS,
the TenantKeep On-Call app, then Configuration settings format "Enter XML data":

```xml
<dict>
  <key>tenant.pin</key>
  <string>00000000-0000-0000-0000-000000000000</string>
  <key>appLock.required</key>
  <true/>
  <key>modules.disabled</key>
  <array>
    <string>deviceActions</string>
  </array>
  <key>confirmation.level</key>
  <string>strict</string>
  <key>breakGlass.upns</key>
  <array>
    <string>breakglass1@contoso.onmicrosoft.com</string>
    <string>breakglass2@contoso.onmicrosoft.com</string>
  </array>
</dict>
```

Replace the tenant ID with your own. The configuration designer works too: use the key
names above, type String for every key, and comma-separated values for the lists.

## A Phone That Is Not Enrolled

The keys above reach an enrolled device through iOS. They also reach a phone your
organization does not manage, through Intune's app channel, once an app protection policy
applies to the person (see [APP-PROTECTION.md](APP-PROTECTION.md)). In Intune that is an app
configuration policy for **managed apps**, targeted at the custom app `com.kainor.tenantkeep.oncall`,
with the same key names and values under General configuration settings. The three `signIn.`
keys are the exception: they are read from a managed devices policy only, and listed as not
used when a managed apps policy sets them.

Both channels feed one configuration. Each is read on its own, a key only one of them sets is
used as it is, and where both set a key the stricter value is used, so neither policy can
loosen what the other set: `modules.disabled` turns off every module either lists, `strict`
wins over `standard`, `appLock.required` is on if either says `true`, `watch.allowed` is off
if either says `false`, `groupWrite.scope` is the narrower of the two (`none`, then `tagged`,
then `all`), and `breakGlass.upns` watches every account either lists. A value one policy
gets wrong is listed as a problem and leaves the other policy's value in force.

Three keys cannot be combined that way. Where the two policies set `tenant.pin` to different
tenants, the managed devices policy's pin is used. Where they set `groupWrite.administrativeUnit`
or `groupWrite.prefix` differently, group changes are off. Either clash is listed under
Settings, Managed by Your Organization, naming both policies, and in the diagnostic report,
which names the key and not its values. Every problem the app lists says which of the two
policies it came from.

More than one managed apps policy can reach a person: the default one for the app and any
targeted at them. They combine by the same rules, first with each other and then with the
managed devices policy, so no policy can loosen what another set, whichever Intune lists
last. Where two managed apps policies set `tenant.pin` to different tenants, the default
one's pin is used (or, when the default sets none, the first one Intune lists); where they set
`groupWrite.administrativeUnit` or `groupWrite.prefix` differently, group changes are off.
Each clash is listed and reported the same way, as one between two managed apps policies.

Settings that arrive this way arrive after sign-in, when Intune answers. Most apply at once.
`tenant.pin` is checked when the app opens and at sign-in, so from the app channel it takes
effect the next time the app is opened, not in the session that fetched it.

## The Mac Menu Bar App

TenantKeep's menu bar app for the Mac is a separate app, and it reads six settings, from a
managed preference for `com.kainor.tenantkeep.menubar`. In Intune: Devices,
macOS, Configuration, a Preference file profile with that preference domain and a property
list holding the keys. Only a value the organization manages counts; one of these keys
written by hand with `defaults` is ignored.

| Key | Type | What it does |
|---|---|---|
| `menuBar.disabled` | boolean | The app is turned off on the organization's Macs. It says so, signs out whoever was signed in, and reads nothing |
| `tenant.pin` | string, your tenant ID | The app may be signed in to this organization only. An account from any other is signed straight back out |
| `modules.disabled` | array of strings, or one string with commas | The iPhone app's key. With `privilegedAccess` in it, the Roles view is gone and no role is activated from the Mac. The menu bar app has no other module it names |
| `signIn.tenantId`, `signIn.readClientId`, `signIn.writeClientId` | strings | The iPhone app's keys, read the same way and with the same clash against this Mac's `tenant.pin`. Set, they win over a configuration saved on the Mac and lock it. See Your Own App Registrations on the Mac, below |

```xml
<dict>
  <key>menuBar.disabled</key>
  <true/>
</dict>
```

The other keys on this page apply to the iPhone and iPad app. The menu bar app has no
writes to switch off beyond role activation, which `modules.disabled` turns off and which your
organization also controls by which app it approves.

### Your Own App Registrations on the Mac

- **Saved on the Mac.** Without the `signIn.` keys, someone on the Mac can choose "Use your
  organization's own app registration…" in the menu, type the tenant, the read app's client ID
  and the write app's if there is one, or paste a registration link, and confirm them on a step
  that shows the tenant and both IDs in full. Nothing is kept before that confirm. The menu bar
  app does not open registration links itself: the iPhone and iPad app owns the
  `tenantkeep-oncall` scheme, and it runs on Apple silicon Macs too. The configuration is kept
  in the app's own preferences (`com.kainor.tenantkeep.menubar`), never in the Keychain, and
  "Use TenantKeep's app registrations…" goes back, after its own confirm. Because it is kept
  there, someone who can write that Mac account's preferences can also put one there by hand;
  the menu then shows it as saved on this Mac, with its tenant, and the checks below still run
  at sign-in.
- **Managed wins, and locks the setting.** While any `signIn.` key is forced, what was saved on
  the Mac is not used, and the menu shows the setting as locked, with the reason.
- **When a change is used.** Confirming a change on the Mac signs out whoever is signed in,
  waits for any request still with Microsoft, and empties every sign-in the app keeps before the
  new registrations are used. A change of the managed keys is used when the app next starts or
  someone next signs in, whichever comes first, by the same rule; a session already signed in
  keeps the registrations it signed in through until it ends. At a confirm or a sign-in, if a
  request is still out or the sign-ins cannot all be emptied, nobody is signed in and the menu
  says why. At launch the app does not wait for requests: if the sign-ins cannot all be emptied,
  the earlier registrations stay in use and a sign-in kept under them can be restored. While that
  session is signed in, the menu says nothing about the change; once nobody is signed in, it says
  the change is used at the next sign-in, which then tries again by the rule above.
- **Checked at every sign-in.** Under your own app registrations the menu bar app checks, after
  each sign-in and before it reads anything, the same things the iPhone app checks: that the
  account is in the configured tenant, that the read app holds no permission beyond TenantKeep's
  read permissions and the sign-in ones, and that your organization owns the read app and the
  write app, if there is one.
  A refusal signs the person out, empties every sign-in and says why in the menu. At launch a
  kept sign-in is restored only if those checks passed for the configuration in use at the last
  sign-in; otherwise nobody is restored, the kept sign-in is emptied and the menu asks for a new
  sign-in. The app keeps which configuration passed in its own preferences: the tenant, the two
  client IDs and whether the write app was found, nothing about the person. Under your own app
  registrations that record is removed when a sign-in begins, before Microsoft's sign-in page
  opens, so it never stands for a person the checks have not seen. If the sign-in fails or is
  cancelled, the earlier pass of the configuration in use is put back, unless the sign-in
  library now keeps someone it did not keep when the sign-in began, or the app cannot tell;
  then it stays removed and the next launch asks for a new sign-in. If the app quits or the
  Mac restarts while Microsoft's page is open, it is not put back, and at the next launch a kept
  sign-in is emptied and the menu asks for a new sign-in. Under TenantKeep's app registrations
  the record is replaced only once Microsoft returns an account.
- **A disabled or deleted account.** When Microsoft says the signed-in account is disabled or
  deleted, the menu bar app erases what it holds for the person, as the iPhone app does: every
  sign-in, and every preference the app keeps but the record that Microsoft ended a session,
  which names nobody. That includes a configuration saved on this Mac and the record of which
  configuration passed the checks. The next sign-in then goes through
  TenantKeep's app registrations, or the `signIn.` keys if your organization sets them, until a
  configuration is entered on this Mac again.
- **The redirect.** Each of your apps needs the iOS / macOS platform with the bundle ID
  `com.kainor.tenantkeep.menubar`, which gives the redirect
  `msauth.com.kainor.tenantkeep.menubar://auth`.
- **Role activation.** With no write app, the Roles view says so and sends nothing. With one,
  activation signs in through it, as the same person, once the checks at sign-in found it set
  up in your tenant. If it was not set up yet, activation says so and sends nothing until
  someone signs out and in again after an Entra administrator has added it.
- **No customer organizations.** The menu bar app has none to switch to.

## What the app does with it

The policy is read from `com.apple.configuration.managed`, the dictionary iOS keeps for
managed apps. It never leaves the device and is never sent to Kainor. The source that
parses it is `TenantKeepKit/Sources/ManagedConfigKit/ManagedConfiguration.swift`, with a test
for every key.
