# Intune App Protection

TenantKeep On-Call can be protected by a Microsoft Intune app protection policy, on a phone
your organization does not manage. This page says what makes that possible, what it costs in
what the app can promise, and how to turn it on.

Last checked against the code on 2026-12-10.

## The One Closed-Source Component

App protection is enforced by Microsoft's Intune App SDK, which Microsoft ships as a signed
binary with no source. It is the only part of the app whose source is not in this repository.
Everything Kainor wrote is here to read; this one component is Microsoft's, and you are
trusting Microsoft for it, as you already do for Intune.

- Version 22.2.0, from <https://github.com/microsoftconnect/ms-intune-app-sdk-ios>, pinned to
  that exact version. Signed by Microsoft Corporation, team `UBF8T346G9`.
- Building the app from source downloads it from Microsoft's repository, about 3 GB.
- It is why the app needs iOS 18 or later.

What holds it in place, and what you can check:

- The iPhone and iPad app links it. The package that holds every module does not depend on
  it, so no module can import it: not the one that handles passwords, nor any other. The Mac
  menu bar app, the watch app and the notification extension do not link it.
- One file in the app imports it, `App/TenantKeepOnCall/TenantKeepOnCall/AppProtection.swift`.
- `scripts/isolation-check.sh` fails if any of that stops being true.

What that does not give you. The SDK runs inside the app's process. Once a policy is in
force it places itself between the app and the pasteboard, files, the network and the
Keychain, for the whole app, the screen that shows a password included. That is how a policy
is enforced, and it is what an organization asks for when it targets the app with one. With
no policy in force none of that is installed.

## With No Policy

The app behaves as it does without the SDK, with two exceptions that apply to every
install, protected or not:

- **One request to Microsoft at launch.** The SDK fetches its own settings from
  `config.edge.skype.com`, and again from time to time while the app is used. The request
  carries an identifier the SDK makes up for the install, the SDK's version and the iOS
  version. It carries no account, no tenant and nothing from the app. As seen on
  2026-11-23:
  `https://config.edge.skype.com/config/v1/Intune/1.0?agents=CLI_iOSMAM&SDKBuildType=Dynamic&tenantID=&clientID=<an ID made up for the install>&SDKVersion=22.2.0&Environment=unknown&OSVersion=27.0`
  Microsoft documents no setting that stops it.
- **The SDK's own storage.** It keeps a few items of its own in the Keychain, in the group
  `com.microsoft.intune.mam`, and a folder, `Library/.IntuneMAM`. The app neither reads nor
  writes them.

The SDK's usage reporting to Microsoft is turned off (`MAMTelemetryDisabled`). No reporting
host was contacted in testing.

## Turning It On

1. **Approve TenantKeep App Protection** at <https://tenantkeep.app/consent/>. It is an app
   registration of its own, `eaea8770-7305-4806-ae1c-7a03d2ef28fe`, holding one delegated
   permission, `DeviceManagementManagedApps.ReadWrite`, on Microsoft's Mobile Application
   Management service. That permission lets the SDK read and write the signed-in person's
   own app management record. It is not a Microsoft Graph permission and gives no access to
   your directory. It is separate so that the app you sign in through still holds read
   permissions only, and an organization that does not use app protection never approves it.
   An organization that signs in through its own app registrations can approve its own app
   protection app instead (see Under Your Own App Registrations, below).
2. **Create an iOS app protection policy** in Intune. TenantKeep On-Call is not in
   Microsoft's list of apps, so add it as a custom app by its bundle ID,
   `com.kainor.tenantkeep.oncall`, and assign the policy to a group. Each person needs an Intune
   licence. `tools/setup/New-AppProtectionTestPolicy.ps1` makes a small one to try.
3. **Sign in.** Where the organization approved the registration for everyone, the app signs
   the person in to it and asks Intune by itself. Otherwise the person turns it on once in
   Settings, General, Intune App Protection. The first time a policy arrives, the SDK closes
   the app so it can start again protected.

The SDK never signs in. It asks the app for a token, and the app gets one through TenantKeep
App Protection, or the organization's own app protection app, silently, for the person signed
in, in their own organization. It is given a token for that one service and for nothing else.

## Under Your Own App Registrations

An organization can have TenantKeep sign in through app registrations it creates and owns
(see [MANAGED-CONFIG.md](MANAGED-CONFIG.md), Your Own App Registrations). App protection then
works one of two ways:

- **With your own app protection app.** Name it with `signIn.appProtectionClientId`, the
  `protection=` part of a registration link, or the App Protection App field when the
  configuration is typed in the app. It holds one permission, `DeviceManagementManagedApps.ReadWrite`
  on Microsoft Mobile Application Management, and nothing on Microsoft Graph. Before an
  enrolment the app tells the SDK that app's client ID and your tenant's sign-in address, through
  the SDK's own override settings, and gets the SDK's token through it. The redirect is the one
  every registration has, `msauth.com.kainor.tenantkeep.oncall://auth`.
- **Without one.** App protection goes on through Kainor's TenantKeep App Protection, exactly as
  above, while the read and write apps are your own. Your organization approves TenantKeep App
  Protection for that one purpose; it holds no Microsoft Graph permission.

The read app is never used for app protection: enrolment needs `DeviceManagementManagedApps.ReadWrite`,
which writes, and the read app may hold reads only.

At every interactive sign-in TenantKeep checks your app protection app as it checks the others:
that your organization owns it, and that the only permission granted to it in your tenant is
that one. Anything else granted to it refuses the configuration. The Entra admin center gives
every new registration `User.Read` on Microsoft Graph, so remove it from the app protection
app before you grant consent. `tools/setup/New-TenantKeepCustomApp.ps1 -AppProtectionApp` creates
the app with that one permission and nothing else.

A change of which app enrols, in either direction, unenrols the person first and enrols them
again through the new app, with no wipe. Keys a managed apps policy delivers are kept through
that unenrolment, as MANAGED-CONFIG.md says under Keys From a Managed Apps Policy.

Not yet seen on a device: an enrolment through an organization's own app protection app, and
the configuration Intune sends again after the re-enrolment. Both are written and tested in
code.

## What a Policy Changes

- **The PIN and data transfer.** Enforced by the SDK: a PIN or biometrics to open the app,
  and limits on copying and sharing out of it.
- **Notifications.** If the policy keeps organization data out of notifications, every
  alert says only "You have an alert. Open TenantKeep to read it." If it stops notifications,
  the app posts none and unregisters the phone from Instant alerts, because that is the only
  way to stop a relayed alert from appearing. Threat Digest news is public, and is shown
  unless notifications are stopped altogether.
- **The Apple Watch.** The SDK does not exist on the watch, so a policy cannot protect what
  is sent there. While a policy is in force the phone sends the watch nothing and does
  nothing it asks, unless you set `watch.allowed` (see
  [MANAGED-CONFIG.md](MANAGED-CONFIG.md)).
- **Configuration.** The keys in [MANAGED-CONFIG.md](MANAGED-CONFIG.md) also arrive through
  an app configuration policy for managed apps, so they reach a phone that is not enrolled.
- **Sign-out.** The app tells Intune the person has left before it deletes their sign-in,
  and waits at most ten seconds to do it.
- **A selective wipe.** When Intune orders your data off the device, the app removes more
  than sign-out does: every sign-in, the reveal count, the licence record, the list of
  customer organizations, notification choices and break-glass accounts, the Instant alerts
  key, the shift log, saved searches, your feedback requests on this phone, its files and
  its settings, all but one: a note that Microsoft ended a sign-in on this phone, if it did,
  which names no person and no organization. If a call to Kainor's feedback service was
  under way and the wipe stopped waiting for it after five seconds, a second setting stays
  too: the date from which the feedback requests are owed a second removal, once that call
  is over, which names nobody. After seven days the app no longer acts on it; it is removed
  once that removal is done, at the next sign-in, or when a session kept on the phone is
  restored and goes live at a launch. It tells
  Kainor's alert service the phone has left first, and shows no Microsoft sign-out page. It
  tells Kainor's feedback service nothing, so a request sent before the wipe with Notify me
  of replies on keeps this phone's push address there: a notification that Kainor replied,
  with no content, can still arrive until the service's retention removes the address (see
  the [privacy policy](https://kainor.com/privacy/#feedback)). A wipe that arrives while no
  window is open, as in a launch for the background check, removes the same things; the
  alert service may not be told then, and removes the phone 30 days after it last checked
  in. The settings a wipe removes include the note that the first-launch tour was seen, so a
  wiped app shows the tour again before the sign-in screen: at once in a window that was
  already on the sign-in screen, and after the tour shown again from Settings, if the wipe
  found it open. On iPad it shows in one window at a time. Finished, skipped, or followed by
  a sign-in in any window, it closes in every window; if its window closes first, or has a
  reason to give, another window on the sign-in screen with nothing to say shows it. When
  the sign-in screen has a reason to give, as after Microsoft ended the session or an erase
  for a disabled or deleted account, the sign-in screen shows with its reason instead, and
  the tour waits for a later time the app is signed out with nothing to say, or the next
  launch.

Settings, General shows whether a policy is applied and what it is doing to notifications
and the watch.

## Encrypt Org Data

With "Encrypt org data" set to Required, the SDK encrypts the files the app keeps with iOS
data protection. TenantKeep tells the SDK the strongest level it supports is protection
until the first unlock after a restart (`MaxFileProtectionLevel` set to
`NSFileProtectionCompleteUntilFirstUserAuthentication`), not protection whenever the phone
is locked. So after a restart the files cannot be read until the phone is unlocked once, and
from then on they can be read while the phone is locked.

That is what lets the background work run with the phone in a pocket: the break-glass
check and the other background notifications, the bookkeeping behind Instant alerts, and
requests from the Apple Watch. At the SDK's own default, complete protection, the app loses
its files about ten seconds after the phone locks, and a background launch then fails.
Before the first unlock after a restart, the background check and the watch's requests do not
start: the check waits for its next turn and the watch says the iPhone has not been unlocked
since it restarted.

What this setting covers, and what it does not:

- **Passwords, recovery keys and Temporary Access Passes** are never written to disk, so no
  file protection setting applies to them. They stay in memory for the reveal and are
  overwritten after it.
- **Sign-in tokens** are in the iOS Keychain, in Microsoft's sign-in library's cache. File
  protection does not govern the Keychain, and this setting does not change it.
- **What is on disk**, and so covered by this setting: the app's settings and preferences,
  the background check's bookkeeping (what it has already told you about, and when it last
  checked), the Threat Digest's cache of public feeds, saved searches and the shift log.
  Saved searches are written with complete protection by the app itself, so they cannot be
  read while the phone is locked; the shift log is written at protection until first unlock.

## What It Does Not Do

- **Conditional Access cannot require it yet.** The grant "Require app protection policy"
  works for apps Microsoft has listed, and TenantKeep On-Call is not listed yet. You can
  apply a policy; you cannot yet make sign-in depend on one.
- **The Mac.** The Mac menu bar app has no SDK and no app protection. TenantKeep On-Call
  also runs on Apple silicon Macs as an iPhone and iPad app. If your organization applies an
  Intune app protection policy to it, Microsoft's Intune App SDK blocks it on a Mac ("requires
  this app to run on an iOS model allowed by your organization's support team"); allowing
  the Mac's model in the policy does not change that, because on a Mac the app reports
  itself as an iPad (model iPad8,6). Under app protection, use it on iPhone or iPad. If your
  organization does not use app protection for TenantKeep, it works on a Mac as it does on
  an iPad. Tested in Kainor's tenant on 3 December 2026.
- **Keeping phones protected and allowing company Macs.** Add an assignment filter to the
  app protection policy's assignment, for managed apps on iOS, with the rule
  `(app.deviceModel -eq "iPad8,6")`, set to Exclude. The policy then stays off Macs and on
  phones. This also excludes real iPad Pro 12.9-inch (3rd generation) iPads, which use the
  same identifier, so those iPads do not get the policy. With Conditional Access, a policy
  that requires a compliant device or an app protection policy works alongside it: a Mac
  enrolled in Intune and marked compliant satisfies "Require device to be marked as
  compliant" for TenantKeep, because the Mac's platform single sign-on passes its device
  state. Target the services the app signs in to (Microsoft Graph, which Conditional Access
  does not let you target on its own, so All resources or the set you already use), not
  TenantKeep itself. Until Microsoft lists TenantKeep, "Require app protection policy" does
  not pass for it, so phones need to be enrolled and compliant to pass such a policy. Tested
  in Kainor's tenant on 3 and 4 December 2026.
- **A person can decline.** Without Conditional Access, someone who never signs in to
  TenantKeep App Protection, or to your own app protection app, is not protected. Approving the registration for the whole
  organization makes the app do it without asking.

## What Microsoft Receives

With a policy, the SDK talks to Intune as the signed-in person: it enrols the app, fetches
the policy, and checks in again about every eight hours. Microsoft's handling of that is
described in the [Microsoft Intune Privacy
Statement](https://learn.microsoft.com/legal/intune/microsoft-intune-privacy-statement).
Kainor receives none of it.

The hosts the SDK names for Microsoft's commercial cloud are `config.edge.skype.com`,
`login.microsoftonline.com`, `graph.microsoft.com` and hosts under `manage.microsoft.com`.
The launch request above was observed directly. The requests made once a policy applies
were not captured with a proxy, so this list comes from the binary and not from watching
it; [NETWORK-TRANSPARENCY.md](NETWORK-TRANSPARENCY.md) says how to check.

## What Has Been Seen Working

On 2026-11-23, on an iPhone that Intune does not manage, in one tenant: a policy arrived
through TenantKeep App Protection, the app asked for a PIN, stayed signed in, refused a paste
into Notes, still revealed a password, and a selective wipe from Intune left it signed out.
Notifications without details, the watch and configuration through the app channel are
written and tested in code, and had not been seen under a policy when this was written.
