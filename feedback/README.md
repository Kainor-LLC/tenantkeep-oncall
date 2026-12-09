# TenantKeep Feedback Service

Feedback from inside the app: a bug, a feature request, a question or a security problem, sent from Send Feedback, kept as an issue in Kainor's private GitHub repository, with Kainor's replies coming back to the app. The plan is `FEEDBACK-PLAN.md` in the private repository; this is loop F2, the service's core, with App Attest from loop F2b and what is deleted when from loop F2c.

It is not published, and nothing here has been run against Azure, GitHub or a real App Attest key. Recovery by email (F5) and push for replies (F7) are later loops, and so is the app's side of App Attest (F3, F6).

## What It Does

An Azure Functions app (.NET 10 isolated, Flex Consumption), in the same shape as `relay/function` and `watch/function`. Five endpoints, and once a day a timer function, Retention, that deletes what the service keeps when its time is up (see How Long It Is Kept):

| Endpoint | What it does |
|---|---|
| `POST /feedback/attest/challenge` | A challenge for App Attest, `{"challenge":"...","expiresIn":300}`. Single use, valid for five minutes. |
| `POST /feedback/attest` | An install's one-time attestation of its App Attest key, `{"keyId":"...","challenge":"...","attestation":"..."}`. Answers `201` `{"attested":true}`. |
| `POST /feedback` | Takes a kind, the text, an optional diagnostic report, an optional reply email and the phone's reply token. Opens an issue in the private repository through the GitHub App, labelled with the kind (`bug`, `feature`, `question`, `security`). Answers `201` with a reference, `{"reference":"TK-142","reportAttached":true}`. |
| `GET /feedback/threads` | For the reply tokens in the `X-Feedback-Tokens` header (1 to 50, separated by commas): each request's status, whether its issue is locked, and its replies, `{"threads":[{"reference":"TK-142","status":"received","locked":false,"replies":[...]}]}`. A token the service does not know is left out of the answer. `locked` is GitHub's `locked` for the issue, and `false` for an issue that is `unavailable`; the app keeps its answer box closed while it is `true`. |
| `POST /feedback/threads/{ref}/reply` | The person's answer, `{"token":"...","replyId":"...","text":"..."}`, posted on the issue as a comment by the GitHub App. A reference and a token that do not belong together are answered `404`, the same as an unknown token. `replyId` is the phone's own random value for this one answer, in the same form as a reply token, and the same on every try of it; an answer already posted with it is answered `409 reply_used` and not posted again, and a try that arrives while another try of the same answer is still under way is answered `503 unavailable` (Threads and Status). |

The body of a send:

```json
{"kind":"bug","text":"...","report":"...","email":"...","token":"..."}
```

`kind` is `bug`, `feature`, `question` or `security`. `report` and `email` may be left out. `token` is the phone's own random value, base64url, 43 to 128 characters (at least 256 bits); the phone keeps it and the reference in its Keychain (loop F3).

The three calls after the attestation each carry an App Attest assertion (see App Attest below). Errors are JSON, `{"error":"code","message":"..."}`: `400 bad_request`, `400 bad_email`, `401 not_genuine`, `401 challenge_refused`, `404 not_found`, `409 token_used`, `409 thread_closed`, `409 reply_used`, `410 thread_gone`, `413 too_large`, `413 text_too_long`, `413 report_too_large`, `429 rate_limited` (with `Retry-After`), `503 unavailable`.

### The Issue

The title is the kind and the text's first line, cut to 80 characters and to 200 UTF-16 units, so it stays inside GitHub's limit of 256 for a title. The body has four sections: Kind, Text, Reply Email and Diagnostic Report. Everything the person wrote sits inside a code fence longer than any run of backticks in it, so it shows exactly as sent and cannot become markup: an `@name` in it notifies nobody, `#12` links nothing, and it cannot add a heading or an image.

GitHub refuses an issue or comment body over 65,536 characters, and a report may be 200 KB. So the report goes in comments below the issue, at most 60,000 characters each (four at most), each starting with the hidden line `<!-- tenantkeep-feedback:report -->`. If they cannot be posted, the send still answers with the reference and `reportAttached: false`.

Once GitHub has the issue, the service stores its record even if the phone has gone away meanwhile. If the record still cannot be stored (the table fails, or another send with the same reply token was stored first), the service says so on the issue in a comment starting with the hidden line `<!-- tenantkeep-feedback:orphan -->`: nobody holds a token for that issue, so replies there reach nobody, and the same report may follow as a new issue. That comment is never shown in the app.

### Threads and Status

The replies a person sees are:

- comments by the organization's owners and members (GitHub's `author_association` of `OWNER` or `MEMBER`), not posted through an app, except one that starts with `/`, which is an instruction to the repository's automation (such as `/public` in F8) and is never shown;
- the person's own replies, which the service posted through the App, each starting with the hidden line `<!-- tenantkeep-feedback:reply -->`.

A reply's comment also carries, on its second line, the hidden line `<!-- tenantkeep-feedback:reply-id ... -->` with the SHA-256 of its `replyId` (never the ID itself). Before it posts an answer, the service reads the issue's comments, and if one it posted through the App carries the same hash, it answers `409 reply_used` and posts nothing: the phone sent the same answer again after losing the service's answer to the first try, and takes `reply_used` as sent. Only the comments the service reads for a thread are checked, the first 300, so on an issue with more than that a second try could be posted again. A comment the service posted before replies carried an ID has no such line and matches nothing.

The phone gives up on a call after 30 seconds, and with GitHub slow a first try may still be on its way to GitHub when the person taps again. So before it reads the comments, a try claims the answer on the request's record (What It Stores), written only if nobody wrote the record since it was read:

- an answer marked posted there is answered `409 reply_used` without asking GitHub;
- an answer another try claimed less than five minutes ago, and not yet marked, is answered `503 unavailable`, and nothing is posted;
- otherwise the try takes the claim, reads the comments as above and posts. It does not start its post more than two minutes after it took the claim (it answers `503` instead), and GitHub's client gives up on a call after 15 seconds, so a claim five minutes old belongs to a try that has finished, and the comments then say whether it posted.

Once the post is answered, the try marks the answer posted, or, when GitHub refused it or it never got as far as the post, lets the claim go so the next try goes at once. When the post's outcome is not known (no answer, a server error, an answer that could not be read), the claim stays and the next try waits for its five minutes. Each answer has a claim of its own, by the hash of its `replyId`, so a different answer on the same request is claimed and posted beside it and never takes over an earlier answer's claim. A claim that ran out without being marked posted is dropped at the next claim on the record, and the record keeps claims for the 20 newest posted answers only; an older answer tried again finds its comment among the comments read, as above.

Nothing else: not the report's comments, not the automation's comments, not a collaborator's or anyone else's. Two things here are from GitHub's documentation and not yet checked against the real repository (verify): that a comment the App posts carries the App's ID in `performed_via_github_app`, and that a member whose membership of Kainor-LLC is private still shows as `MEMBER` to the App.

Status comes from the issue: closed as not planned, or closed with `status:wont-do`, is `wontDo`; closed otherwise is `done`. An open issue is `done`, `wontDo`, `inProgress` or `planned` by the labels `status:done`, `status:wont-do`, `status:in-progress` and `status:planned`, in that order, and `received` with none of them. A deleted issue is `unavailable` until a Retention run deletes its record, normally the next (How Long It Is Kept); after that the token finds nothing. F8's status sync from the public issue sets those labels.

## What It Stores, and What It Does Not

One row per report in the `feedback` table, keyed by the SHA-256 of the reply token:

- the SHA-256 of the reply token (never the token);
- an HMAC-SHA256 of the reply email, trimmed and lowercased, under a key kept in Key Vault (never the email), or nothing when no email was given; F5's recovery finds a person's requests by it;
- the issue number and the reference;
- when it was sent;
- when GitHub first answered `404` or `301` for its issue, while it still does (How Long It Is Kept), and nothing otherwise;
- for each answer from the app being posted, or among the 20 newest posted (Threads and Status): the SHA-256 of its `replyId` (never the ID), a random value naming the try that claimed it, when that try claimed it, and whether it was posted. Never the answer's text.

And one row (partition `retention`) holding the token hash of the last record the Retention run went through, so the next run starts after it.

For each install's App Attest key, a row in the same table (partition `attestkey`), keyed by Apple's key ID:

- the key ID (the SHA-256 of the key's public half, which the phone makes for this app alone);
- the public key, the 65-byte P-256 point;
- the counter of the last assertion taken;
- which app it was attested for (`72C7PQBP52.com.kainor.tenantkeep.oncall` or `72C7PQBP52.com.kainor.tenantkeep.menubar`), whether App Attest's production or development environment, and when.

Not the attestation's certificates and not Apple's receipt. Nothing in the row is a device identifier: App Attest's key is made by the app, is not tied to the phone's identity or to a person, and a new install makes a new one. Nothing joins a key to a report either: a report's row does not name the key that sent it.

And for each challenge that has been used, a row (partition `challenge`) with the challenge's random part and when it expires, so it cannot be used twice. Issuing a challenge stores nothing.

It never stores the text, the report or the email: they live only in the private issue. It never receives or stores a tenant, account or device identifier of its own; anything of that kind is only what a person chose to write or attach, and it goes to the issue and nowhere else.

## How Long It Is Kept

Once a day, at 03:30 UTC, the Retention function (`Retention.cs`) deletes:

- **A report's record, 90 days after its private issue was closed.** The record is the one row above: the token hash, the email HMAC, the issue number and reference, when its issue went missing, the claims on the answers being posted or lately posted, and the push address once F7 adds one. The service asks GitHub for each record's issue through the same GitHub App and interface as everything else, and goes by GitHub's `closed_at`, the last time the issue was closed. A record whose issue is open is never deleted, however old. A reopened issue is open, so it keeps its record, and when it is closed again its 90 days start from that close. A reply from the app is a comment and does not reopen the issue, so only reopening it starts the 90 days again.
- **A report's record whose issue was deleted, at the next run that reaches it.** When GitHub answers `410 Gone` for the issue, the record maps to nothing and is deleted, however recently the issue was closed and even if it never was. A repository with issues turned off also answers 410 for every issue, so the service first asks GitHub, once in that run, whether the repository answers at its configured name with issues turned on, and deletes nothing on a 410 unless it does. If that question fails, it is not asked again in the same run, and every 410 record is kept until the next.
- **A report's record whose issue has answered `404` or `301` for 180 days.** The first such answer is stored with the record, and the 180 days are counted from it. Any other answer from GitHub for the issue (the issue itself, or a 410) clears the date, so a later 404 starts the 180 days again; a read that fails leaves it as it was. The run writes the date only over the record as it last read it: when the record was written since, by an answer's claim for one, it reads the record again and writes the date on that, so a claim taken while the run goes on is never wiped. So a repository moved or renamed for good, or an issue moved to another repository, does not keep its records forever, and a wrong setting has 180 days of warnings, one per record per run, before it deletes anything.
- **A used challenge, a day after it expired.** By then it can no longer be taken anyway, since a challenge is only good for five minutes.
- **An App Attest key that no call has used for 180 days.** Every call that passes App Attest writes the key's counter, and the table stamps the row with the time of that write; a key whose last write is 180 days old is deleted, unless a call writes it while the run is deciding, which keeps it. After that, the install's calls are answered `401 not_genuine` until the app makes a new key and attests it (F3).

A failure deletes nothing. If GitHub cannot be opened, every record is kept. If one issue cannot be read, its record is kept and the run goes on to the next. If GitHub cannot be reached or says it is limiting, that record and every one not yet asked about are kept until the next day's run. A record whose issue GitHub answers `404` or `301` for is kept and logged with its reference every run until its 180 days are up: a wrong `GITHUB_REPOSITORY` or a lost access also answers 404, and a renamed repository also answers 301, so neither deletes before then. Fix such a setting within 180 days of the first warning, or the records it hides are deleted.

The run goes through the records in the order of their token hashes, starting after the one the last run went through and going round once, and stores where it stopped, a cancelled run included. A record left because GitHub was limiting or could not be reached is not gone through, so the next run starts with it. A table larger than one run's share of GitHub's rate limit (at least 5,000 requests an hour for the App's installation by GitHub's documentation, and about one per record) is therefore reached end to end over successive runs, rather than the same first records every day.

The private issue itself, with the text, the report and the email, is not deleted by the service: it stays in the private repository until Connor deletes it.

## What It Logs

Warnings and errors only, and only a failure's kind, GitHub's status and a reference such as TK-142. The one exception is Retention's line once a day, at Information, with counts only: `Retention reports= gone= lost= unread= challenges= keys=` (records deleted 90 days after close, records whose issue was deleted, records whose issue answered 404 or 301 for 180 days, records kept because GitHub could not be asked or did not show the issue, used challenges and unused keys deleted). Never a request body, the text, the report, the email, a token or its hash, and never an exception's message, because client libraries can quote what was sent in theirs. The rate limiter keeps its counters in memory, keyed by an HMAC of the address or the key ID under a key made when the process starts, as the relay does. Run `watch/infra/Set-LogLocationBlanking.ps1` on the service's workspace so Application Insights keeps no city or country.

## Limits

- Text: 5,000 characters as a person counts them (as Swift's `String.count` does), and 20,000 UTF-16 units, so a text always fits in an issue.
- Diagnostic report: 200 KB (204,800 bytes of UTF-8).
- Reply email: 254 characters.
- The whole body: 1 MB.
- Per attested App Attest key over ten minutes: 5 sends, 60 thread reads, 20 replies. A key is counted only once its assertion has been verified, so naming another install's key ID spends nothing of its budget.
- Per address over ten minutes, as a backstop counted before App Attest has looked: 20 sends, 240 thread reads, 80 replies, 20 challenges, 10 attestations. The challenge and attestation endpoints, which come before a key exists, have only this limit.
- For the whole service, per instance: 200 sends, counting only sends within their key's and address's budgets that pass App Attest, so one caller's refused requests cannot use it up; and 1,000 attestations. The attestation ceiling counts every request within its address's budget, before the body is read, so malformed or refused attestations spend it too: about 100 addresses sending junk can use it up, and new installs on that instance then cannot attest until the window turns. Counting later would not cure that, since anyone can have a challenge, so it is a known limit, not a defect.
- The address is the one the worker sees for the connection; whether that is the phone's address or the Functions host's own on Flex Consumption is not yet checked (verify). If it is the host's, every caller shares the address budgets per instance, and the per-key limits are what tell installs apart.

## App Attest

Every request must come from Kainor's apps, the iPhone app `com.kainor.tenantkeep.oncall` or the Mac menu bar app `com.kainor.tenantkeep.menubar`, under Kainor's team ID `72C7PQBP52`. The service checks it with Apple's App Attest (`AppAttest.cs`), following Apple's "Validating apps that connect to your server". No setting turns it off.

**Once per install, the attestation.** The app asks `POST /feedback/attest/challenge`, has `DCAppAttestService.attestKey` attest its key with the SHA-256 of the challenge's UTF-8 as the client data hash, and posts the key ID, the challenge and the attestation object (base64) to `POST /feedback/attest`. The service checks, in order:

1. The challenge is one it issued (an HMAC under the challenge key), has not expired (with 30 seconds' allowance for an issuing instance whose clock is ahead), and has not been used; it is then used, whatever the attestation turns out to be. Otherwise `401 challenge_refused`, and the app asks for a new one.
2. The attestation object, parsed with Microsoft's `System.Formats.Cbor` (part of the ASP.NET Core shared framework the function already runs on; no package is added), is `apple-appattest` with a certificate chain of two to four certificates (Apple's has two). One with more is refused while it is read, before any certificate is loaded or a chain built. If one certificate cannot be loaded, the ones loaded before it are disposed.
3. The chain runs from the credential certificate through Apple's intermediate to Apple's App Attest root, pinned in `AppleAppAttestRoot.cs` with where it came from and its fingerprint, at the service's clock, with no other root trusted. The chain is built only from the attestation's own certificates and the pinned root: certificate downloads are turned off, so an address in a caller's certificate is never fetched.
4. The credential certificate's extension `1.2.840.113635.100.8.2` holds SHA-256(authenticator data, then SHA-256(challenge)).
5. The key ID is the SHA-256 of the certificate's public key, and is the credential ID in the authenticator data.
6. The authenticator data's app ID hash is one of the two app IDs above, its counter is 0, and its AAGUID is App Attest's production one (`appattest` and seven zero bytes) or development one (`appattestdevelop`). The development one, which keys from an Xcode build carry, is refused unless the setting `APP_ATTEST_ALLOW_DEVELOPMENT` is `true`. When that setting is not there, it is allowed only where `AZURE_FUNCTIONS_ENVIRONMENT` is `Development` (the local Functions host), so the service in Azure refuses it. A key attested in development while that was allowed is refused on every call once it is not. Any other value of the setting stops the service starting.

Any other failure is `401 not_genuine`. The key is then stored (see What It Stores). Attesting a key that is already stored again answers `201` and leaves its counter alone.

**On every call after that, an assertion.** The app sends its key ID in `X-Attest-Key-Id` and, in `X-Attest-Assertion`, the assertion `DCAppAttestService.generateAssertion` returns for the SHA-256 of the call's client data, base64. The client data is the method and path, a line feed, then the signed bytes:

| Call | Client data |
|---|---|
| `POST /feedback` | `POST /feedback`, a line feed, the body |
| `GET /feedback/threads` | `GET /feedback/threads`, a line feed, the `X-Feedback-Tokens` header's value exactly as sent |
| `POST /feedback/threads/{ref}/reply` | `POST /feedback/threads/TK-142/reply` (the reference as in the path), a line feed, the body |

The service checks that the key is stored (and is not a development key while those are refused), that the stored public key verifies the assertion's signature (ECDSA P-256 with SHA-256 over SHA-256(authenticator data, then SHA-256(client data))), that the authenticator data's app ID hash is the key's app's, and that the counter is above the stored one. It stores the new counter, written only if no other call wrote the key meanwhile, before the call goes on, so one assertion is taken once. Calls with one key must therefore reach the service in the order their assertions were made: the app should make one call at a time.

**For the app's side (F3).** The table client retries a write whose answer was lost, and the retry can be answered as a conflict. For a challenge, a retried write reads as already used, so a genuine attestation can be answered `401 challenge_refused`: the app asks for a new challenge and attests again. Whether Apple attests the same key a second time is not known (verify); if it does not, the app makes a new key. For a counter, a retried write reads as another call having taken it, and that cannot be told apart from a replay, so the service refuses with `401 not_genuine`. On a call, `not_genuine` therefore means make a new assertion and try once more, not that the key is dead. If the second try is `not_genuine` too, the key may have been deleted after 180 days unused (How Long It Is Kept): make a new key and attest it. A `503` after a challenge was sent means the challenge is spent: ask for a new one.

**The challenge key** is derived with HKDF-SHA256 from the email HMAC's key in Key Vault, under its own label, so any instance of the service can check a challenge another issued, and no new secret or setting is needed.

Not yet checked against a real device (verify): the tests use keys and certificates made by the tests themselves in Apple's formats, so whether a real `generateAssertion` signature verifies as above (the nonce as the signed message, hashed once more by ECDSA with SHA-256, as Apple's step 3 and the published implementations have it), and whether the Mac's App Attest attestations carry the same app ID and AAGUIDs, is first seen in F3 and F6. Apple's fraud metric (the receipt) is not used.

## GitHub

The GitHub App "TenantKeep Feedback", owned by Kainor-LLC, installed on the two feedback repositories only, with Issues read and write and Metadata read. For each request the function reads the App's private key from Key Vault with its managed identity, signs a JWT for at most ten minutes, and asks for an installation token limited to the one configured repository and to Issues. The token is used for that request only and never stored or logged. Every call is behind `IGitHub` and `IGitHubRepository` (`GitHub.cs`); the owner and repository come from the settings, never from a request. A write to GitHub is never retried on its own. The client follows no redirect, so every call stays in the configured repository; an issue GitHub answers `301` for (moved to another repository) is treated as gone by the threads and reply endpoints, while Retention keeps its record (How Long It Is Kept). Retention also reads the repository itself for `has_issues`, which GitHub serves under Metadata read; that an installation token asked for with Issues only still carries Metadata read is not checked against GitHub (verify), and if it does not, a deleted issue's record is kept. A `403` that carries GitHub's rate limit (`Retry-After`, or no requests remaining) is answered `503 unavailable`, not `409 thread_closed`. Only a `403` on the post of an answer itself is `409 thread_closed`; a `403` on any read before it, the comments included, is `503 unavailable`, since GitHub's secondary rate limit can answer `403` without either sign.

## Setup

`infra/New-FeedbackService.ps1` makes the Azure side: the resource group, a storage account reached by identity only and the table, a capped Log Analytics workspace and Application Insights, a Key Vault with the email key (made in memory) and the App's private key (from a file), the Flex Consumption function app with `httpsOnly` set and read back, the identity's four roles, and the app settings. `-WhatIf` reads what exists and changes nothing. It has not been run.

```
pwsh ./feedback/infra/New-FeedbackService.ps1 -GitHubAppId <id> -GitHubInstallationId <number> -WhatIf
pwsh ./feedback/infra/New-FeedbackService.ps1 -GitHubAppId <id> -GitHubInstallationId <number> -GitHubAppKeyPath <downloaded .pem>
pwsh ./watch/infra/Set-LogLocationBlanking.ps1 -ResourceGroup kainor-feedback-prod-rg -Workspace kainor-feedback-prod-law
```

Before it, by hand and on Connor's word: create the GitHub App and the two repositories (plan, "GitHub"), and the labels `bug`, `feature`, `question`, `security` and the four `status:` labels in the private repository. After it, publishing the code is a separate step, on Connor's word.

The app settings, all read by `FeedbackOptions.cs`: `FEEDBACK_STORAGE_ACCOUNT`, `GITHUB_APP_ID`, `GITHUB_INSTALLATION_ID`, `GITHUB_OWNER`, `GITHUB_REPOSITORY`, `GITHUB_KEY_SECRET_URI`, `EMAIL_KEY_SECRET_URI`. One more is optional and the script does not write it: `APP_ATTEST_ALLOW_DEVELOPMENT` (`true` or `false`, see App Attest), left out so the service in Azure refuses development keys. Set it to `true` only for a test against the service from an Xcode build. The Retention timer keeps its schedule's state in the storage account through `AzureWebJobsStorage`, which the script already sets.

## Tests

```
dotnet test feedback/function/tests/TenantKeep.Feedback.Tests
pwsh -NoProfile -Command 'Invoke-Pester ./feedback/infra/tests'
```

The function's tests run every endpoint and the Retention run against stand-ins for GitHub, the table and the email key, with App Attest both as a stand-in and as it runs, over attestations and assertions made by the tests with generated keys and a stand-in for Apple's certificate authority (no real device's data), and the GitHub App client against a stand-in for api.github.com; nothing leaves the machine. The script's tests run it against a fake Azure CLI and a fake Key Vault.
