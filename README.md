# TenantKeep On-Call

TenantKeep On-Call is an iPhone and iPad app for Microsoft Entra ID and Intune administrators
who are on call. It reveals Windows LAPS passwords, BitLocker recovery keys and Mac FileVault
recovery keys, activates PIM roles, and shows why a sign-in failed, what changed and what is
broken, as the person who is signed in and with the permissions their account already holds.

[How it works](https://kainor.com/how-it-works/) ·
[Pricing](https://kainor.com/pricing/) ·
[Privacy](https://kainor.com/privacy/) ·
[Approve the app for an organization](https://tenantkeep.app/consent/)

It replaces LAPSlock, our earlier app, and is a separate app with its own bundle ID,
`com.kainor.tenantkeep.oncall`. The credentials module keeps the LAPSlock name. LAPSlock 1.0's
own source is
[Kainor-LLC/LAPSlock](https://github.com/Kainor-LLC/LAPSlock), tag `v1.0`.

Built by [Kainor LLC](https://kainor.com). Kainor LLC is not affiliated with, endorsed by, or
sponsored by Microsoft Corporation.

## Why the source is published

An app that handles local administrator passwords should not ask for blind trust. The source
is published so that a security team can read what it does before anyone installs it.

The licence is PolyForm Strict 1.0.0 with an additional permission that expressly allows
commercial organisations to copy and read the code for security review. Redistribution,
modification and publishing builds are not permitted. See [LICENSE](LICENSE).

**One component is not ours and has no source: Microsoft's Intune App SDK.** It is what lets
an organization apply an Intune app protection policy to the app on a phone it does not
manage. Microsoft ships it as a signed binary, the app links it and no module does, and with
no policy in force it does two things: it fetches its own settings from Microsoft at launch,
and it keeps a few items of its own on the device. [APP-PROTECTION.md](docs/APP-PROTECTION.md)
says exactly what, and what changes once a policy applies.

## Six claims you can check

1. **No vendor server in the credential path.** Passwords and recovery keys travel from
   Microsoft Graph to the device over TLS and are never written to disk. Kainor has no server
   that could see one. Every host the app contacts, when, and with what, is listed in
   [NETWORK-TRANSPARENCY.md](docs/NETWORK-TRANSPARENCY.md), with a ten-minute proxy recipe to
   check it.
2. **Delegated permissions only, and a sign-in that cannot write.** The app can do only what
   the signed-in account can already do. It signs in through an app registration that holds
   read permissions only; each kind of change goes through a separate registration, or one
   registration for all of them, that an organization approves separately. The list is
   [docs/app-registrations.json](docs/app-registrations.json), and tests hold the code to it.
   An organization can use its own app registrations instead, and a read app of its own that
   holds anything beyond the read list, `User.Read` and the sign-in scopes is refused at sign-in.
   Every reveal and every change appears in the tenant's own Entra audit log.
3. **Changes are off until you turn them on.** Every change to a device, a person, a group or
   someone's role request goes through one gate, `ActionRunner`, and is written to a shift log
   on the device. Apart from asking a device to sync, each is confirmed first; a destructive
   one needs the name typed, the app lock again, and ten seconds in which it can be undone. No
   write is retried automatically. Activating your own role is a PIM request, under your
   organization's policy.
4. **No analytics, no telemetry, no crash reporting, no Kainor account.** Kainor's alert
   service keeps nothing from a phone unless Instant alerts, a paid opt-in, is turned on. What
   it keeps then is in [INSTANT-ALERTS.md](docs/INSTANT-ALERTS.md): the phone's push token,
   public key and last check-in under the organization's tenant ID, the named break-glass
   accounts, and the time, identifiers and severity of the last events seen. Alerts are
   encrypted for one phone before they reach the relay, which keeps none of them, and the
   phone quiets every alert from an organization whose Notify me is off, the kinds turned
   off under Notify me, and medium-severity incidents unless high and medium is chosen,
   without telling the service which.
   (Microsoft's Intune App SDK sends Microsoft an identifier it makes up for the install; its
   usage reporting is turned off.)
5. **Credential handling is isolated by construction.** The module that touches passwords,
   `CredentialKit`, imports Foundation and the auth protocol and nothing else. Adding a
   logging framework, an analytics SDK or the licensing layer to it is a compile error, and
   `scripts/isolation-check.sh` fails if anyone tries. A module that performs a write cannot
   see a credential, and the check holds that too. The same script holds Microsoft's Intune
   App SDK to the app itself and to one file. That SDK does run in the app's process, and
   under an organization's policy it sits between the app and the pasteboard, files, network
   and Keychain: see [APP-PROTECTION.md](docs/APP-PROTECTION.md).
6. **The licence service receives one value.** Only after an organization licence is
   activated: a tenant ID, roughly monthly, and it returns a signed tier. The contract,
   including what is and is not logged, is [ENTITLEMENT-API.md](docs/ENTITLEMENT-API.md).

If you find a way to make the app leak a credential, [SECURITY.md](SECURITY.md) explains how
to report it.

## What it does

- **LAPSlock:** search every managed device; reveal the Windows LAPS password, the earlier ones
  Graph returns with it, and BitLocker recovery keys; on a Mac, the FileVault recovery key and the
  admin password.
- **Privileged Access:** activate an eligible Entra role or PIM for Groups membership under the
  tenant's own policy; approve or deny requests.
- **People:** account state, why a sign-in failed and the policy that blocked it; user actions
  and a leaver checklist once turned on.
- **Groups:** owners, members and what a group grants; membership changes once turned on.
- **Tenant Pulse:** service health, Message Center, expiring secrets and certificates, Secure
  Score.
- **Conditional Access:** every policy, read-only, with names resolved and who changed it.
- **Security:** Defender incidents, fixed email queries and a Threat Digest, all read-only.
- Device actions, notifications, Instant alerts, saved searches, MSP organization switching,
  Intune app configuration and app protection, an Apple Watch app and a Mac menu bar app.

## Passwords and keys

| | Metadata | Reveal |
|---|---|---|
| Windows LAPS | Yes, Graph v1.0 | Yes, Graph v1.0 |
| BitLocker | Yes | Yes |
| macOS LAPS | Rotation date, Graph beta | Yes: Graph beta, off until turned on in Settings, confirmed on a Mac enrolled through Automated Device Enrollment |
| FileVault | No | Yes: Graph beta, behind the same Settings switch as macOS LAPS, confirmed on a Mac enrolled through Automated Device Enrollment |

A Mac's admin password comes from the beta function
`retrieveMacOSManagedDeviceLocalAdminAccountDetail`, for Macs enrolled through Automated Device
Enrollment with a local admin account in the enrollment profile. Microsoft accepts only
`DeviceManagementManagedDevices.PrivilegedOperations.All` for it, the remote-actions permission,
so the switch asks for it and says why. The history is in the header of
`TenantKeepKit/Sources/CredentialKit/MacOSLapsProvider.swift`. A Mac's FileVault recovery key comes
from the beta function `getFileVaultKey`, under the same permission and the same switch, with Face
ID first and the same free reveals (`TenantKeepKit/Sources/CredentialKit/FileVaultKeyService.swift`).
LAPS backed up to on-premises Active Directory is out of scope; Entra-backed LAPS only.

## Architecture

```
App/TenantKeepOnCall      the app, its notification extension, watch app and Mac menu bar app
TenantKeepKit/Sources
  AuthKit                 auth protocol and models, the Graph client, no third-party code
  AuthKitMSAL             the only module that links MSAL
  CredentialKit           LAPS, BitLocker and FileVault  (isolated)
  InventoryKit            device list, search, paging
  PrivilegedAccessKit     PIM activation            ApprovalsKit           PIM approvals
  SignInTriageKit         people and sign-ins       ConditionalAccessKit   policies, read-only
  TenantPulseKit          health and expiries       SecurityKit            Defender, read-only
  ThreatDigestKit         public threat feeds       ActionGateKit          the gate for writes
  DeviceActionsKit, UserActionsKit, GroupWritesKit  the changes themselves
  NotificationsKit, RelayKit, WatchBridgeKit        alerts and the watch
  ManagedConfigKit        Intune app configuration  SavedSearchKit         saved searches
  LicensingKit, SubscriptionKit                     licence verification and StoreKit
  DiagnosticsKit          the support report        PlatformSecurity       biometrics, privacy cover
relay/                    the relay for encrypted alerts, and its tests
watch/                    the alert service, and its tests
```

The app target holds screens and wiring. Which module may import which is enforced by
`scripts/isolation-check.sh`.

## Building and testing

Requires Xcode 27 on macOS. The app's minimum is iOS 18.

```
./scripts/isolation-check.sh
./scripts/test-check.sh
open App/TenantKeepOnCall/TenantKeepOnCall.xcodeproj
```

`test-check.sh` runs `swift test` and fails unless every bundle reports. The package tests run
on macOS without a tenant or a network connection. The MSAL implementation is iOS-only, so
building the app target is the check that covers it:

```
xcodebuild -project App/TenantKeepOnCall/TenantKeepOnCall.xcodeproj -scheme "TenantKeep On-Call" \
  -destination 'generic/platform=iOS' -configuration Debug CODE_SIGNING_ALLOWED=NO build
```

Two PowerShell scripts in `tools/` check the macOS LAPS calls against a live tenant using the
Microsoft Graph PowerShell SDK. They read only and never print a password. The scripts in
`tools/setup/` create Kainor's own app registrations, published so the registrations can be
checked, and an organization's own (`New-TenantKeepCustomApp.ps1`); each creates nothing without
`-Apply`. [tools/setup/README.md](tools/setup/README.md) says what each does.

## Documents

- [SECURITY.md](SECURITY.md): disclosure policy and the testable design claims.
- [docs/NETWORK-TRANSPARENCY.md](docs/NETWORK-TRANSPARENCY.md): every host, and the proxy recipe.
- [docs/INSTANT-ALERTS.md](docs/INSTANT-ALERTS.md) and [docs/RELAY-API.md](docs/RELAY-API.md):
  the alert service and the relay, and what each keeps.
- [docs/APP-PROTECTION.md](docs/APP-PROTECTION.md): Intune app protection, and Microsoft's
  SDK, the one closed-source component.
- [docs/MANAGED-CONFIG.md](docs/MANAGED-CONFIG.md): Intune app configuration, and an
  organization's own app registrations.
- [docs/ENTITLEMENT-API.md](docs/ENTITLEMENT-API.md): the licensing contract.
- [docs/SECURITY-ONE-PAGER.md](docs/SECURITY-ONE-PAGER.md): a one-page summary for a
  security team.
- [docs/BUILD-SPEC.md](docs/BUILD-SPEC.md): the design specification LAPSlock was built from.
- [CONTRIBUTING.md](CONTRIBUTING.md): issues are welcome; pull requests are not accepted,
  and the file explains why.

## Contact

support@kainor.com
