# TenantKeep Instant Alerts, version 1

Instant alerts are the one part of TenantKeep On-Call that runs on a server Kainor operates, and only for an organization that turns them on. This page is the contract: what the service reads, what it keeps, what the phone sends it, and how to stop it. The service's source is in this repository under `watch/`; the alert envelope is the relay's ([RELAY-API.md](RELAY-API.md)).

## 1. What It Does

TenantKeep On-Call's own notifications are made on the phone, when iOS lets the app check, which can take minutes or hours. Instant alerts are for three events where minutes matter:

| Alert | Checked | Opens |
|---|---|---|
| A sign-in by an account the organization names as a break-glass account, interactive or non-interactive (a refresh token used without a prompt, for one) | Every minute | People |
| A Conditional Access policy added, changed or deleted | Every five minutes | Conditional Access |
| A security incident that is new, or rose in severity, at medium or above, and still open | Every five minutes | Security |

Microsoft writes sign-ins and audit entries to its logs a few minutes after they happen, so an alert usually arrives two to six minutes after the event.

Every interactive sign-in by a break-glass account alerts. Non-interactive ones alert once for each account, then at most once an hour for that account while they continue: a refresh token in use signs in again every few minutes, and one alert for each would ring all night for one event. The hour counts only from an alert at least one phone took: when the relay took it for no phone, no hour starts, and the account's next sign-in alerts. The sign-ins held back in that hour are still read and counted, and the next one after the hour is up alerts again.

An alert names the kind of event and the organization, for example "Contoso: interactive break-glass sign-in" or "Contoso: non-interactive break-glass sign-in". It never names a person, a policy or an incident. Tapping it opens the module, where the app reads the detail itself, from Microsoft, as the administrator.

## 2. Turning It On

1. An administrator turns on Instant alerts in TenantKeep On-Call (Settings, Notifications). The switch is offered once notifications (Notify me) are on for the organization Instant alerts act on, since they send the break-glass accounts set there. The app says what follows, and asks to go ahead. If the phone has never been asked, iOS then asks whether TenantKeep may send notifications. It has to be allowed: iOS gives an app no push address until it may show them, and the app says so and offers the way to Settings when they are off.
2. The organization approves the **TenantKeep Watch** application in Microsoft Entra ID, once. Only a Global Administrator or Privileged Role Administrator can. The app shows the approval link and can send it to one.
3. The phone registers with the service (section 4) and starts receiving alerts.

Instant alerts are part of Pro and organization licenses. The app checks the plan: it offers the switch only with one, and a phone whose plan has lapsed stops checking in, so the service removes it 30 days later.

Instant alerts are for the administrator's own organization, the one they sign in to. A provider who works in a customer's organization in the app turns them on and off, taps Update, sets the break-glass accounts they send and clears the list for their own organization only, whichever customer the app is working in at the time. While a customer is being worked in, the Instant Alerts screen says that its settings are for the provider's own organization, and names it. The phone asks Microsoft for its token at the provider's own organization every time, so every request in section 4, the check-in and the removal included, is for that organization. Nothing is sent to the service for a customer's organization; a customer turns Instant alerts on with its own administrators' phones.

## 3. What the Service Reads

TenantKeep Watch is a multi-tenant Entra application, separate from the On-Call app, with these Microsoft Graph **application** permissions and no others:

| Permission | Why |
|---|---|
| `AuditLog.Read.All` | Sign-ins of the named break-glass accounts, interactive and non-interactive; Conditional Access entries in the directory audit log |
| `Directory.Read.All` | Reading sign-ins as an application needs it; resolving the named accounts' object IDs; the organization's name; the registering administrator's active roles |
| `SecurityIncident.Read.All` | Security incidents |

Each sign-in query is limited to the accounts the organization named. Every minute the service makes two: interactive sign-ins from the v1.0 sign-in log (`GET /v1.0/auditLogs/signIns`), and non-interactive ones from the beta sign-in log (`GET /beta/auditLogs/signIns` with `signInEventTypes/any(t: t eq 'nonInteractiveUser')` in its filter), the only version that returns them. Each asks only for an entry's identifier and time; the non-interactive one also asks for the account's object ID (`userId`), which the service already keeps, so its hour is counted for each account. Both need only `AuditLog.Read.All` and `Directory.Read.All`. Microsoft can change a beta endpoint, so a failure of the second read is counted on its own and does not stop the first. The service cannot change anything: it has no write permission. It cannot read local administrator passwords, BitLocker recovery keys, mail, files or messages, because those permissions are never requested. Adding a permission is a published change to this page.

TenantKeep Watch signs in to Microsoft with a federated credential bound to the service's own Azure managed identity. There is no client secret or certificate to steal.

## 4. What the Phone Sends

`POST https://kainor-watch-prod-func.azurewebsites.net/api/v1/devices`, when the administrator turns Instant alerts on, then about once a day and whenever the phone's push address changes:

```json
{
  "deviceToken": "a694...1513",
  "environment": "production",
  "publicKey": "BFYY...0SQ",
  "breakGlass": ["bg-admin@contoso.com"]
}
```

| Field | Meaning |
|---|---|
| `deviceToken` | The phone's Apple push token |
| `environment` | `production`, or `sandbox` for development builds |
| `publicKey` | The phone's public key, made in its Secure Enclave, X9.63, base64url |
| `breakGlass` | The break-glass accounts set for the organization in the app, with any the organization names through Intune (`breakGlass.upns`). Applied only from an active Global Administrator or Security Administrator. Left out when the phone has none, and the service then keeps the organization's list as it is. An empty list clears it, as below |

**Clearing the list.** The organization's break-glass list on the service is the last one sent by an administrator who may change it. A phone with no accounts sends no list, so it changes nothing, and a phone whose list was never filled never clears one. To clear the list, a Global Administrator or Security Administrator removes the organization's last break-glass account in the app while Instant alerts are on. The app asks first, and says that this clears the list for the whole organization on the service, not only on that phone. If they cancel, the account stays. If they confirm, the phone sends `"breakGlass": []` at its next registration (Update, or the daily check-in, whichever organization the app is working in, since every registration is for the administrator's own), and keeps it waiting, across launches, until the service has taken it once. After that its check-ins send no list again.

A clear waits only for the registration it was confirmed under, and is sent only while the person who confirmed it is still the one registered on that phone. It ends unsent if Instant alerts are turned off before it goes, by any route: the switch, signing out, another person signing in on the phone, the organization turning notifications off in TenantKeep, or an Intune wipe. While they are being turned off, removing the last account is not asked about and clears nothing, and no registration made then carries a clear. Turning Instant alerts on again, after a reinstall too, never sends it. While the organization names accounts through Intune, those are sent instead, so removing the last account set in the app clears nothing and the app does not ask; a clear confirmed before the organization named them ends once the service takes a registration that sent them. And a clear goes only with a token Microsoft issued in the organization it was confirmed in, since the service clears the list of the organization the token names: the phone reads that organization from the token (its `tid` claim) before it sends the empty list. A registration whose token is for another organization, or whose organization cannot be read from the token, does not carry the clear, and the clear keeps waiting for a registration in its own organization.

The list stays cleared only until a phone whose administrator may change it sends accounts again. Another phone in the organization, signed in as a Global Administrator or Security Administrator, that still lists accounts does that at its next daily check-in, without anyone acting, and its list becomes the organization's. The app's question says so. The app knows whether its administrator may change the list from the service's answer to its last registration (`canConfigure`). The service checks the role again at every registration, and ignores a list, empty or not, from anyone else. So if the administrator's Global Administrator or Security Administrator role has lapsed by the time the empty list is sent, the list is not cleared, and what happens next depends on the roles still active. With a role that may register still active (Security Operator, Security Reader or Global Reader), the service takes the registration and ignores the list; the app ends the clear and does not send it again, and its Instant Alerts section still counts the accounts the service watches. With none active, the service refuses the registration. Update says the account needs an active role; a refused daily check-in leaves Instant alerts showing On, with a line under the switch that says the same, until the phone would have been removed (below). Either way the clear keeps waiting, and the next registration the service takes sends it, the quiet daily check-in included, however long after it was confirmed. If the administrator holds an active Global Administrator or Security Administrator role then, the list is cleared.

The request carries a Microsoft token issued for the `Alerts.Register` scope of the TenantKeep Alerts app registration, which holds no Microsoft Graph permission. The service checks its signature, lifetime, issuer and scope, and that it was issued to TenantKeep's own app and not another one an administrator approved the scope for; takes the organization from it; and allows registration only for an account with an active Global Administrator, Security Administrator, Security Operator, Security Reader or Global Reader role. That token cannot read anything from Microsoft. No Microsoft Graph token ever reaches the service.

The answer carries the service's public sender key, which the phone keeps for that organization so it can open, and authenticate, what the service sends. `DELETE` on the same address, with the push token, removes the phone.

An organization can have 20 phones registered. A new phone beyond that is answered `429` with `{"error":"limit","limit":20}`, and the app says to turn Instant alerts off on a phone no longer in use. A phone already registered can always check in. The service reads no more than 20 phones for an organization in each run.

**A refused check-in.** The daily check-in is quiet. When the service refuses it because the account has no active role (`403`) or a break-glass account set in the app is not in the organization (`400`), it changes nothing, and the app leaves Instant alerts showing On, with a line under the switch that says why and what to do, until the service takes a registration. That is not so once Apple gives the phone a new push address, until that address is registered: the service holds only the old one, so a refusal of a check-in that would register the new one is shown as Update shows it. A new address Apple gives later in a launch whose check-in was refused is registered then, without waiting for Update, and one Apple gives while a check-in is out is registered once that check-in ends, unless that check-in was refused, in which case the refusal is shown as Update shows it and Update registers the new address. Once 30 days and a day for the cleanup have passed since the last check-in the service took, it has removed the phone, and the app shows the refusal in place of On. A `409` means the service could not confirm the organization's approval of TenantKeep Watch, which a passing error can also cause: within two days of the last check-in taken the app says so under On; after that it shows the approval link, since the service deletes an organization that removed TenantKeep Watch within two days. A `429` goes only to a phone the service does not hold, so the app shows it. Update and turning on show every refusal.

## 5. What the Service Keeps

For each organization: its tenant ID; its name, which alerts carry; the object IDs of the named break-glass accounts; whether the approval is in place; and, for each kind of alert, the time and identifiers of the last events seen, so nothing is announced twice. Interactive and non-interactive sign-ins are kept apart, each with its own. For each named account whose non-interactive sign-ins alerted in the last hour, the time of that alert beside its object ID, so a restart does not alert again inside the hour. An entry is written only once a phone has taken the alert, and is dropped at the first non-interactive read after its hour is up, or at once when its account is no longer named. For a security incident its severity is kept beside its identifier, so a raised severity can be announced.

For each phone: its push token, which of Apple's two push services the token belongs to (`environment`), its public key, and when it last checked in. Not who registered it: the administrator's token is checked at registration, and nothing from it is kept but the organization. The break-glass addresses the phone sends are used once, to find the accounts' object IDs, and are not kept.

It does not keep the sign-ins, audit entries or incidents it reads. Each is examined in memory to decide whether to alert, and discarded. It keeps no names of people, email addresses, IP addresses or locations. Its telemetry records counts, durations and the kind of answer Apple or Microsoft gave, never a tenant ID, push token, object ID or anything read from a tenant.

| Data | Deleted |
|---|---|
| A phone | When Instant alerts are turned off on it or its administrator signs out; when Apple answers that its push token is no longer valid; or 30 days after it last checked in. A registration an earlier build made for a customer's organization (section 2) is not removed by turning off or signing out: it ends 30 days after the phone last checked in for that customer, and from 2.1 the phone never checks in for a customer |
| Everything for an organization | Within two days of the organization removing TenantKeep Watch from Entra ID: once Entra ID has reported the removal for a full day, at the next daily cleanup. And at the first daily cleanup after its last phone is removed, since an organization with no phones is no longer watched |

The service runs in Microsoft Azure, Central US. Its sub-processors are Microsoft (Azure) and Apple (Apple Push Notification service, which sees the push token and an encrypted alert it cannot read).

## 6. The Alert

Each alert is a relay envelope ([RELAY-API.md](RELAY-API.md) section 5): HPKE in authenticated mode, from the service's sender key to the phone's Secure Enclave key, bound to the phone's push token, sent through Kainor's relay to Apple. The service identifies itself to the relay with its own Azure managed identity ([RELAY-API.md](RELAY-API.md) section 15), and what it sends the relay names no organization: a push token, an urgency and the encrypted alert. Kainor's service necessarily knows that an alert of a given kind happened in an organization at a given time, because it creates the alert. Of that it keeps only what section 5 lists: the time and identifiers of the last event of each kind, which for break-glass sign-ins is the time of the last one. Each minute's log line has its time, so with very few organizations a line that counts an alert shows when one was sent.

An alert the relay does not take for a passing reason (no answer, a rate limit, a 5xx other than Apple's refusal) is sent once more a second later, the same sealed alert. If both copies arrive, the phone shows the second as a quiet notification saying the alert arrived twice.

## 7. Stopping It

- **One phone:** turn Instant alerts off in the app, or say so when turning off notifications (Notify me) for that organization, which asks. The phone is removed from the service and its key is deleted. If an earlier build turned them on while the app was working in a customer's organization, that registration is not removed then, since the phone sends nothing for a customer's organization; the service ends it within 30 days, as the phone no longer checks in there. The Turn Off question says so.
- **The whole organization:** delete TenantKeep Watch in Microsoft Entra ID, Enterprise applications. The service can no longer read anything from that moment, and deletes what it holds within two days.

## 8. Verify This Yourself

- The permissions TenantKeep Watch holds are visible in your tenant: Entra ID, Enterprise applications, TenantKeep Watch, Permissions.
- Every read appears in your tenant's logs as TenantKeep Watch, as with any application.
- A proxy on the phone shows the requests in section 4, to the one host, only with Instant alerts on.
- The source is in `watch/` in this repository.

## Change Log

- 2026-11-15: version 1. Break-glass sign-ins, Conditional Access changes and security incidents.
- 2026-11-23: the service sends through the relay as itself, by managed identity, on the relay's own route for it. Until then an organization whose administrators subscribed in the app, with no organization license, was refused by the relay and received nothing. No change to what the service reads or keeps.
- 2026-11-24: section 6 no longer says the service keeps nothing of an alert once it is sent; it keeps the last event's time, as section 5 says. TenantKeep Watch no longer asks for `Policy.Read.All` (section 3). Nothing used it: Conditional Access changes are read from the directory audit log. An organization that approved it before keeps the grant until it removes it. An alert the relay does not take for a passing reason is sent once more (section 6). A phone's token must have been issued to TenantKeep's own app (section 4). An organization can register 20 phones (section 4); there was no limit. An organization with no phones left is deleted at the next daily cleanup, and an organization that names no break-glass accounts is now deleted within two days of removing TenantKeep Watch: before, both could stay for good, though this page said otherwise. No change to what the service reads.
- 2026-11-24, from 2.1: an administrator who may change the break-glass list can clear it from the app (section 4). Removing the organization's last account asks first, then sends an empty list once, only while the person who confirmed it still has Instant alerts on, and only with a token issued in that organization. Before, the app sent no list when it had none, so the service kept the old list and it could not be cleared from the app. No change to what the service does, reads or keeps.
- 2026-11-23: section 5 corrected to what the service stores. It never stored the registering administrator's object ID, though this page said so; it stores which of Apple's push services a token belongs to, and an incident's severity beside its identifier, which this page did not say. An organization that removes TenantKeep Watch is deleted within two days, not one: the service waits a full day so that a passing error deletes nothing. A phone whose push token Apple rejects is deleted at the next alert. No change to what the service reads.
- 2026-11-28, from 2.1: a provider's Instant alerts act on their own organization only (section 2). Before, a provider working in a customer's organization in the app registered the phone, checked in, removed it and sent break-glass accounts for that customer, with a token issued there. A phone registered for a customer that way by an earlier build stays registered there, and keeps receiving that customer's alerts while Instant alerts are on, until the service removes it 30 days after it last checked in for that customer, since the phone no longer sends anything for a customer's organization, turning off included. No change to what the service does, reads or keeps.
- 2026-11-28, from 2.1: the app's Turn Off question, section 5's table and section 7 say that a registration an earlier build made while working in a customer's organization is not removed by turning Instant alerts off, and ends within 30 days. Before, they said the phone was removed, which was not true of those. No change to what the service does, reads or keeps.
- 2026-11-28, from 2.1: a refused daily check-in (section 4) no longer turns Instant alerts from On to an error while the service still holds the phone; the app says why under the switch. Before, a check-in refused for a passing reason showed an error on a phone the service still alerted. And a new push address Apple gives later in a launch whose check-in was refused is registered then, and one Apple gives while a check-in is out is registered once it ends, unless that check-in was refused, in which case the refusal is shown as Update shows it and Update registers the new address; before, the first waited for Update or the next launch, and the second, after an accepted check-in, a day. No change to what the service does, reads or keeps.
- 2026-11-28, not yet published: the security incidents read follows Microsoft's next-page links, up to 200 incidents in a check. Before, it read the first 50 and the rest were never read. And an organization deleted at the daily cleanup while a check was running stays deleted: before, that check could write the organization back, without its name or accounts, to stay until the next cleanup, and still send what it had found to the phones it had read before the cleanup removed them. Only a phone registering adds an organization. No change to what the service reads or keeps.
- 2026-11-28, not yet published: non-interactive break-glass sign-ins alert once for each account, then at most once an hour for that account while they continue (section 1). Before, every new one alerted, and a refresh token in use rang every few minutes. The hour counts only from an alert at least one phone took. To count it, the non-interactive read also asks for each sign-in's account object ID, `userId` (section 3), and the service keeps, beside each named account's object ID, the time of its last non-interactive alert, written only once a phone has taken that alert and dropped after the hour (section 5). What the service reads and keeps changes by that much: one more field in one read, and one time for each named account.
- 2026-11-28, not yet published: a security incident updated long after it was first seen is no longer announced a second time. The service remembers the last 200 incidents it read, and one seen again now counts as the most recent of them; before, it kept its first place and could be forgotten while still in the look-back window. And once a check finds, at its write after a non-interactive alert, that the daily cleanup has deleted the organization since the check's first write, whichever refusal the table gives, the check's remaining alerts are not sent: before, it went on to send them to the phones it had read before the cleanup removed them. Nothing is written back, as before. No change to what the service reads or keeps.
- 2026-12-02: the app offers the Instant alerts switch only once notifications (Notify me) are on for the organization they act on (section 2), since they send that organization's break-glass accounts, which the app shows only then. Before, they could be turned on alone and registered with no break-glass accounts. Turning Notify me off there while they are on asks whether to turn them off too (section 7). A phone that already has them on with Notify me off keeps them on. No change to what the service does, reads or keeps.
