# TenantKeep Watch, Hosted by Kainor

The service behind Instant alerts: it watches an organization that has approved it, with
read-only Microsoft Graph application permissions, and sends encrypted alerts to the phones
its administrators register, through the relay (`relay/`). The plan, the permission list and
what it keeps are in the private repo's `HOSTED-WATCH-PLAN.md`; the privacy terms are in the
privacy policy once it ships.

Status: in service for Kainor's own tenant since 2026-11-15. Its only endpoints are the two a
phone calls, with its administrator's Microsoft token, to register and to unregister
(`/api/v1/devices`). Nothing is reachable with a function key: the four setup endpoints the
first test used were removed on 2026-11-23.

## What It Runs On

`watch/infra/main.bicep`, one resource group in Central US:

| Resource | Why |
|---|---|
| Function app, Flex Consumption, .NET 10 isolated, system identity, HTTPS only | The watcher and the registration API |
| Storage account, identity only (shared keys off) | Tables for organizations, cursors and phones; the deployment package |
| Key Vault, RBAC, purge protection | The alert sender's private key, readable by the function's identity alone |
| Log Analytics capped at 0.1 GB a day, Application Insights | Counts and durations only |
| A $10 monthly budget | Email at 80 percent spent and at a forecast over 100 |

The function's identity holds Storage Blob Data Owner, Queue Data Contributor and Table Data
Contributor on its own storage account, and Key Vault Secrets User on its own vault, and
nothing else. It reads customer tenants as the TenantKeep Watch app, through a federated
credential that trusts this identity, so there is no secret to steal.

Expected cost at a few dozen organizations: a few dollars a month. One timer run a minute
covers every organization, the Flex Consumption free monthly grant covers that many runs
(verify in Cost Management after the first month), storage and Key Vault cost cents, and
logs are capped.

## Setting It Up

In Kainor's tenant, from the repository root. Each step prints what the next one needs.

1. Sign in and pick the subscription.

```
az login --tenant kainor.com
az account set --subscription KainorLLC
```

2. The resources. Note `functionPrincipalId` and `vaultName` from the output. This first deployment is the only one that passes `none`: nothing it names exists yet.

```
az group create --name kainor-watch-prod-rg --location centralus
az deployment group create --resource-group kainor-watch-prod-rg --template-file watch/infra/main.bicep --parameters budgetEmail=connor@kainor.com watchClientId=none alertsApiAudience=none relayServiceAudience=none noLocationRuleId=none
```

3. The Entra app. Read the plan it prints, then run it again with `-Apply`. It prints `watchClientId` and `alertsApiAudience`, which is TenantKeep Alerts' client ID, bare. Phones present tokens for that registration, which `tools/setup/New-OnCallApps.ps1` makes.

```
pwsh ./watch/infra/New-WatchApps.ps1 -FunctionPrincipalId <functionPrincipalId>
pwsh ./watch/infra/New-WatchApps.ps1 -FunctionPrincipalId <functionPrincipalId> -Apply
```

4. The resources again, with the two values.

```
az deployment group create --resource-group kainor-watch-prod-rg --template-file watch/infra/main.bicep --parameters budgetEmail=connor@kainor.com watchClientId=<watchClientId> alertsApiAudience=<alertsApiAudience> relayServiceAudience=none noLocationRuleId=none
```

5. The sender key. Give yourself Key Vault Secrets Officer on the vault for this step only, then take it away.

```
az role assignment create --role "Key Vault Secrets Officer" --assignee connor@kainor.com --scope /subscriptions/<subscription id>/resourceGroups/kainor-watch-prod-rg/providers/Microsoft.KeyVault/vaults/kainor-watch-prod-kv
pwsh ./watch/infra/New-WatchSenderKey.ps1 -VaultName kainor-watch-prod-kv
az role assignment delete --role "Key Vault Secrets Officer" --assignee connor@kainor.com --scope /subscriptions/<subscription id>/resourceGroups/kainor-watch-prod-rg/providers/Microsoft.KeyVault/vaults/kainor-watch-prod-kv
```

6. The relay's trust in this service. Read the plan it prints, then run it again with `-Apply`. It makes the "TenantKeep Relay" registration, gives this function's identity the `Alerts.Send` role on it, and sets the relay's two settings. It uses an existing registration only when its name is exactly "TenantKeep Relay" and its application ID is the one the relay's `SERVICE_CLIENT_ID` names, or the one given with `-RelayClientId`; otherwise it stops and changes nothing, and says what to do. A registration whose name differs only in case is never used, and is named in a warning whenever the run does not stop at choosing the registration. It sets this function's `RELAY_SERVICE_AUDIENCE` only once the relay answers 401 on `/relay/service` and already had its settings when the run began, since a relay without them answers the same 401. So publish the relay, run it again, and once more after the settings are applied. Whether the relay accepts this function's token is not something it can check: a refused alert shows in `Get-WatchRuns.ps1` as `401`. It prints `relayAudience`.

```
pwsh ./watch/infra/New-RelayServiceTrust.ps1
pwsh ./watch/infra/New-RelayServiceTrust.ps1 -Apply
```

Its tests run it against a stand-in Azure CLI and relay, so nothing signs in or calls Azure, Entra or the relay. They need Pester 5 or later:

```
pwsh -Command "Invoke-Pester ./watch/infra/tests"
```

7. The rule that keeps locations out of the log: `pwsh ./watch/infra/Set-LogLocationBlanking.ps1 -ResourceGroup kainor-watch-prod-rg -Workspace kainor-watch-prod-law`. It prints nothing to keep; the rule's ID is read below.

Every later deployment of `main.bicep` passes all four of its app parameters, as they are now. The template writes every setting, and since 2026-11-24 it refuses to run without them: one left out was written empty, which stopped the service, or sent its alerts to a route that refuses them, or dropped the log rule. Read the values first:

```
az functionapp config appsettings list --name kainor-watch-prod-func --resource-group kainor-watch-prod-rg --query "[?name=='WATCH_CLIENT_ID' || name=='ALERTS_API_AUDIENCE' || name=='RELAY_SERVICE_AUDIENCE']" --output table
az monitor log-analytics workspace show --resource-group kainor-watch-prod-rg --workspace-name kainor-watch-prod-law --query defaultDataCollectionRuleResourceId --output tsv
```

`ALERTS_API_AUDIENCE` holds bare client IDs, comma separated. A token's audience is the bare client ID of the registration it was issued for, so an `api://` form there refuses every phone.

## Publishing the Code

From `watch/function`, signed in as above. Publishing replaces every function in the app,
so a function removed from the code is removed from the service.

```
func azure functionapp publish kainor-watch-prod-func --dotnet-isolated
```

## Checking It

The service has no endpoint that reports its state. Its log has one line a minute holding
counts only, and this prints how many runs there were, when the last one was, how many
skipped a read on purpose, each run that sent an alert or had a failure, and each phone
the service refused to register:

```
pwsh ./watch/infra/Get-WatchRuns.ps1
```

`failed=` says which read or step failed in the run, and how, as counts: `signIns timeout x1`
is one read of the sign-in log that got no answer within the client's 20 seconds. The reads
are `signIns` (the break-glass accounts' interactive sign-ins, from `GET /v1.0/auditLogs/signIns`),
`nonInteractiveSignIns` (their non-interactive sign-ins, from `GET /beta/auditLogs/signIns`
filtered by `signInEventTypes/any(t: t eq 'nonInteractiveUser')`, read each minute after the
interactive one, whose failure does not stop it), `directoryAudits` (Conditional Access changes) and
`incidents`. The steps are `store`, the service's own tables, and `send`, an alert that
could not be handed to the relay, such as when there was no token for the relay, or whose
second try failed that way after the relay had answered the first. A `send` failure counts
in `notSent=` and `outcomes=` as `0` too; a relay that did not answer counts there as `0`
and is not listed in `failed=`. A status after `send`, such as `send 403`, is Key Vault's
answer when the service asked for the alert sender's key, never the relay's: the relay's
own answers are in `notSent=`, so a relay that refuses an alert with 403 is `notSent=403x1`
with nothing in `failed=`. Before `RELAY_SERVICE_AUDIENCE` is set, alerts go the earlier
way, with an entitlement from the entitlement service, and an entitlement service that
refuses or does not answer is not listed in `failed=` either: it counts as a `0`, as a
relay that did not answer does. Only an entitlement answer not in the shape expected is
listed, as `send body`. A `store` failure while dropping an
address Apple refused is a failure of its own, and the alert is still counted once, with the
relay's answer and no `0`: a `502 BadDeviceToken` whose address could not be dropped is
`failures=2`, `failed=store 503 x1` and `notSent=502x1`, and a `410` is `failures=1`,
`failed=store 503 x1` and `notSent=none`, because a `410` on its own is neither a failure
nor counted in `notSent=`. The kind is `timeout`; an HTTP status
such as `429` or `503`, or `412` (`409` for a row added meanwhile) when someone else wrote
an organization's row during each of the three tries to save it; `token`, when Microsoft
Entra ID gave no token, so nothing was asked; `notInTenant`, Entra's answer that the
organization has not approved TenantKeep Watch; `network`, no connection; `body`, an answer
not in the shape expected; or `other`. `failures=` counts an organization once however many
of its reads failed, so `failed=` can list more.

`skipped=` says which reads the run skipped on purpose, counted the same way, or `none`.
There are two. `incidents 403` is an incidents read answered 403, as for an
organization without Microsoft Defender XDR, or one that approved less than that read
needs. `incidents 403 x2` is two organizations so answered in one run. `incidents pageLimit`
is an incidents read that stopped at its limit of four pages of 50 with a next page still
to come. The read follows `@odata.nextLink` to that limit, only to a Microsoft Graph v1.0
address (any other link fails the read as `incidents body`), and remembers the 200
incidents the pages hold. Graph cannot sort incidents, so what lay past the limit can be
older or newer than what was read, and an older one may not be announced. A skip is not a
failure: it is not counted in `failures=`, is never listed in `failed=`, and leaves the
organization's state as its other reads leave it. When Entra answers the sign-in read
`notInTenant`, the run does not go on to that organization's other reads, and does not
list them under `skipped=`: `failed=signIns notInTenant` already says why.
`Get-WatchRuns.ps1` does not list a run whose only news is a skip, because an organization
without Defender would add one every fifth minute; it prints how many runs in the window
skipped a read instead. A run from before the service was published with `skipped=` on its
line cannot say whether it skipped one, so the script counts those runs apart, and says
that no run skipped a read only when every run in the window can say.

A run ends without writing its line when it cannot read the list of organizations, and its
exception goes to the host instead, or when the host stops it, at a restart or a publish,
which is not a failure.

`notSent=403x1` on a line means one alert was answered 403 by the relay; `0` is a request
that got no answer. `outcomes=` says what became of every alert in the run:
`202 production x1, 502 BadDeviceToken sandbox x2; newest 202 production` is one alert
Apple took for a production address and two Apple refused, with Apple's own word for why,
for addresses registered as sandbox. `newest` is the outcome for the phone that registered
or checked in last, which answers "it says registered and nothing arrived" for the phone
in your hand. `BadDeviceToken` is an address that is not valid for the service it was
registered for: an old address, or a development build's address registered as production
or the reverse. The service drops such an address after the one refusal, as it does an
address Apple answers 410 for, and a phone still in use registers again at its next
check-in. `DeviceTokenNotForTopic` is an address registered for another app, such as one an
earlier build registered under the bundle ID `com.kainor.lapslock`. The service drops such
an address too, counted the same way, but only at the end of a run in which Apple took at
least one alert (a `202`), for any organization. The relay sends every alert under one APNs
topic. A topic that matches no phone would give every phone this refusal, and one alert Apple
took rules that out, so a run in which Apple took nothing drops none of these addresses. It
does not rule out a topic set to another app's bundle ID, such as the old one, that some
stored phone still matches: that phone's alert would be taken and the current phones in the
same run dropped, each registering again at its next check-in. A `store` failure while
dropping one is counted as for `BadDeviceToken`: `failures=` one more and
`failed=store 503 x1`, with the alert counted once in `notSent=502x1`.

`found=` comes after `outcomes=` and says how many new break-glass sign-ins each read found,
by the read's name, or `none`: `found=nonInteractiveSignIns x2, signIns x1` is two
non-interactive sign-ins and one interactive one, which are two alerts to each phone, one
for each kind. It counts what was found whether or not the alert reached a phone, so a
non-interactive sign-in shows here even when `alerts=` says nothing about its kind. A
read's first run, which only sets its starting point, finds nothing. It and `held=` after
it come last, so they move none of the parts `Get-WatchRuns.ps1` looks for.

`held=` comes after it and counts, in the same words, the found sign-ins that raised no
alert because their account's hour was not up, or `none`. Non-interactive sign-ins alert
once for each account, then at most once an hour for that account while they continue
(decided by Connor, 2026-11-28); interactive ones alert every time, so only
`nonInteractiveSignIns` appears here. `found=nonInteractiveSignIns x3 held=nonInteractiveSignIns x2`
is three found, one alert, two held. The hour is kept on the organization's row as
`NonInteractiveAlerted` (each account's object ID and the time it last alerted), so a
restart or a publish does not alert again inside it. The hour counts only from an alert at
least one phone took, a 202 from the relay: the run's first write, before the sends,
carries none of the hours its read started, and they are written to the row only once that
alert has gone to every phone and one answered 202 (decided 2026-11-28, after the Q19
review). An alert no phone took, a run stopped before that write, or a write the store
refuses leaves no hour, so the account's next sign-in alerts: it fails towards a second
alert, never a lost one. A refused write is counted as `failed=store`. On a row a
registration wrote meanwhile the hour is written only if the accounts are the ones the run
checked. A hold time up to five minutes ahead of the host's clock still holds, so a
restart on a host whose clock is behind errs towards holding. An entry is dropped at the
first non-interactive read after its hour is up, and at once when a registration changes
the accounts and its account is no longer named (`DeviceFunctions.Apply`). While that read
keeps failing, or Entra says the app is not in the tenant, an expired entry stays on the row
until a read succeeds or the nightly cleanup removes the organization. A run whose only news is held sign-ins still says `alerts=0 failures=0`,
so `Get-WatchRuns.ps1` leaves it out of its list, as it does a run whose only news is a skip.

An organization the nightly cleanup deletes while a run is reading it stays deleted. The
run writes its row only if it is still there: when the table refuses the write, `412` for a
row changed since it was read or `404` for a row that is not there (what Azure Tables
answers a conditional update of a deleted row, from its reference; not checked against
Azurite), the row is read again, and if it has gone the run stops for that organization
quietly, with no failure, nothing written back and no alert to its phones. Only a phone
registering adds the organization again. This holds at the run's first write, before any
alert, and at the write of a non-interactive hour after a 202, where the alerts after that
one are not sent and the one that went stays counted. The organization's reads have already
been counted by then, in `found=`, `held=`, `failed=` and `skipped=`. A stop at the run's
first write also leaves the organization out of `organizations=` and `failures=`, so those
can count an organization these two do not. A stop at the hour's write keeps it counted in
`organizations=`, and `failures=` keeps any failed read or unsent alert from before the stop.

`RegisterDevice refused reason=Expired` is a phone whose Microsoft
sign-in the service would not accept, which the phone shows as "answered 401". The reason
is the kind of refusal only (Expired, InvalidAudience, InvalidIssuer, noScope, noToken).
The log keeps no place. Azure Application Insights works out a city and country from the
address each request arrives from and stores them on the log row; nothing in a function
app's settings turns that off. `watch/infra/Set-LogLocationBlanking.ps1` puts a rule on the
log workspace that empties those columns as rows arrive, and `-Check` shows whether any
row of the last hour still carries one. Run it again after anything that redeploys the
workspace, `main.bicep` included, because a redeploy may drop the link to the rule.

To test the whole path, sign in with a break-glass account the organization has named and
expect the alert within about five minutes. The phone has to allow notifications from
TenantKeep: iOS gives an app no push address until it may show them, so turning Instant
alerts on asks first.

## Before Customers See It

- **Publisher verification** for the TenantKeep Watch app, so the approval screen shows Kainor as a verified publisher. It needs a Microsoft AI Cloud Partner Program ID (verify). Organizations that block unverified multi-tenant apps cannot approve it without this.
- The federated credential trusting a managed identity, used to sign in to other tenants: confirm it works against the lab tenant before relying on it (verify).
