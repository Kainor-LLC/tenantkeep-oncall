# TenantKeep Feedback Service

Feedback from inside the app: a bug, a feature request, a question or a security problem, sent from Send Feedback, kept as an issue in Kainor's private GitHub repository, with Kainor's replies coming back to the app. The plan is `FEEDBACK-PLAN.md` in the private repository; this is loop F2, the service's core.

It is not published, and nothing here has been run against Azure or GitHub. App Attest (F2b), recovery by email (F5) and push for replies (F7) are later loops.

## What It Does

An Azure Functions app (.NET 10 isolated, Flex Consumption), in the same shape as `relay/function` and `watch/function`. Three endpoints:

| Endpoint | What it does |
|---|---|
| `POST /feedback` | Takes a kind, the text, an optional diagnostic report, an optional reply email and the phone's reply token. Opens an issue in the private repository through the GitHub App, labelled with the kind (`bug`, `feature`, `question`, `security`). Answers `201` with a reference, `{"reference":"TK-142","reportAttached":true}`. |
| `GET /feedback/threads` | For the reply tokens in the `X-Feedback-Tokens` header (1 to 50, separated by commas): each request's status and its replies. A token the service does not know is left out of the answer. |
| `POST /feedback/threads/{ref}/reply` | The person's answer, `{"token":"...","text":"..."}`, posted on the issue as a comment by the GitHub App. A reference and a token that do not belong together are answered `404`, the same as an unknown token. |

The body of a send:

```json
{"kind":"bug","text":"...","report":"...","email":"...","token":"..."}
```

`kind` is `bug`, `feature`, `question` or `security`. `report` and `email` may be left out. `token` is the phone's own random value, base64url, 43 to 128 characters (at least 256 bits); the phone keeps it and the reference in its Keychain (loop F3).

Errors are JSON, `{"error":"code","message":"..."}`: `400 bad_request`, `400 bad_email`, `401 not_genuine`, `404 not_found`, `409 token_used`, `409 thread_closed`, `410 thread_gone`, `413 too_large`, `413 text_too_long`, `413 report_too_large`, `429 rate_limited` (with `Retry-After`), `503 unavailable`.

### The Issue

The title is the kind and the text's first line, cut to 80 characters and to 200 UTF-16 units, so it stays inside GitHub's limit of 256 for a title. The body has four sections: Kind, Text, Reply Email and Diagnostic Report. Everything the person wrote sits inside a code fence longer than any run of backticks in it, so it shows exactly as sent and cannot become markup: an `@name` in it notifies nobody, `#12` links nothing, and it cannot add a heading or an image.

GitHub refuses an issue or comment body over 65,536 characters, and a report may be 200 KB. So the report goes in comments below the issue, at most 60,000 characters each (four at most), each starting with the hidden line `<!-- tenantkeep-feedback:report -->`. If they cannot be posted, the send still answers with the reference and `reportAttached: false`.

Once GitHub has the issue, the service stores its record even if the phone has gone away meanwhile. If the record still cannot be stored (the table fails, or another send with the same reply token was stored first), the service says so on the issue in a comment starting with the hidden line `<!-- tenantkeep-feedback:orphan -->`: nobody holds a token for that issue, so replies there reach nobody, and the same report may follow as a new issue. That comment is never shown in the app.

### Threads and Status

The replies a person sees are:

- comments by the organization's owners and members (GitHub's `author_association` of `OWNER` or `MEMBER`), not posted through an app, except one that starts with `/`, which is an instruction to the repository's automation (such as `/public` in F8) and is never shown;
- the person's own replies, which the service posted through the App, each starting with the hidden line `<!-- tenantkeep-feedback:reply -->`.

Nothing else: not the report's comments, not the automation's comments, not a collaborator's or anyone else's. Two things here are from GitHub's documentation and not yet checked against the real repository (verify): that a comment the App posts carries the App's ID in `performed_via_github_app`, and that a member whose membership of Kainor-LLC is private still shows as `MEMBER` to the App.

Status comes from the issue: closed as not planned, or closed with `status:wont-do`, is `wontDo`; closed otherwise is `done`. An open issue is `done`, `wontDo`, `inProgress` or `planned` by the labels `status:done`, `status:wont-do`, `status:in-progress` and `status:planned`, in that order, and `received` with none of them. A deleted issue is `unavailable`. F8's status sync from the public issue sets those labels.

## What It Stores, and What It Does Not

One row per report in the `feedback` table, keyed by the SHA-256 of the reply token:

- the SHA-256 of the reply token (never the token);
- an HMAC-SHA256 of the reply email, trimmed and lowercased, under a key kept in Key Vault (never the email), or nothing when no email was given; F5's recovery finds a person's requests by it;
- the issue number and the reference;
- when it was sent.

It never stores the text, the report or the email: they live only in the private issue. It never receives or stores a tenant, account or device identifier of its own; anything of that kind is only what a person chose to write or attach, and it goes to the issue and nowhere else.

The 90-day deletion after an issue closes (decision 2 in the plan) is not built yet.

## What It Logs

Warnings and errors only, and only a failure's kind, GitHub's status and a reference such as TK-142. Never a request body, the text, the report, the email, a token or its hash, and never an exception's message, because client libraries can quote what was sent in theirs. The rate limiter keeps its counters in memory, keyed by an HMAC of the caller under a key made when the process starts, as the relay does. Run `watch/infra/Set-LogLocationBlanking.ps1` on the service's workspace so Application Insights keeps no city or country.

## Limits

- Text: 5,000 characters as a person counts them (as Swift's `String.count` does), and 20,000 UTF-16 units, so a text always fits in an issue.
- Diagnostic report: 200 KB (204,800 bytes of UTF-8).
- Reply email: 254 characters.
- The whole body: 1 MB.
- Per caller over ten minutes: 5 sends, 60 thread reads, 20 replies; and 200 sends for the whole service, per instance. The service's 200 counts only sends that are within their caller's 5 and pass App Attest, so one caller's refused requests cannot use it up. The caller is the address the request came from until App Attest (F2b), then the attested key as well. The address is the one the worker sees for the connection; whether that is the phone's address or the Functions host's own on Flex Consumption is not yet checked (verify). If it is the host's, every caller shares one budget of 5 sends per instance.

## App Attest

Every endpoint asks `IAppAttest` (in `AppAttest.cs`) whether the request comes from the genuine app, with the headers `X-Attest-Key-Id` and `X-Attest-Assertion` and the body. Until F2b builds it, the service runs `AppAttestNotBuilt`, which refuses every request with `401 not_genuine`. There is no setting that turns this off; only the tests hand the handler a stand-in that accepts.

## GitHub

The GitHub App "TenantKeep Feedback", owned by Kainor-LLC, installed on the two feedback repositories only, with Issues read and write and Metadata read. For each request the function reads the App's private key from Key Vault with its managed identity, signs a JWT for at most ten minutes, and asks for an installation token limited to the one configured repository and to Issues. The token is used for that request only and never stored or logged. Every call is behind `IGitHub` and `IGitHubRepository` (`GitHub.cs`); the owner and repository come from the settings, never from a request. A write to GitHub is never retried on its own. The client follows no redirect, so every call stays in the configured repository; an issue GitHub answers `301` for (moved to another repository) is treated as gone. A `403` that carries GitHub's rate limit (`Retry-After`, or no requests remaining) is answered `503 unavailable`, not `409 thread_closed`.

## Setup

`infra/New-FeedbackService.ps1` makes the Azure side: the resource group, a storage account reached by identity only and the table, a capped Log Analytics workspace and Application Insights, a Key Vault with the email key (made in memory) and the App's private key (from a file), the Flex Consumption function app with `httpsOnly` set and read back, the identity's four roles, and the app settings. `-WhatIf` reads what exists and changes nothing. It has not been run.

```
pwsh ./feedback/infra/New-FeedbackService.ps1 -GitHubAppId <id> -GitHubInstallationId <number> -WhatIf
pwsh ./feedback/infra/New-FeedbackService.ps1 -GitHubAppId <id> -GitHubInstallationId <number> -GitHubAppKeyPath <downloaded .pem>
pwsh ./watch/infra/Set-LogLocationBlanking.ps1 -ResourceGroup kainor-feedback-prod-rg -Workspace kainor-feedback-prod-law
```

Before it, by hand and on Connor's word: create the GitHub App and the two repositories (plan, "GitHub"), and the labels `bug`, `feature`, `question`, `security` and the four `status:` labels in the private repository. After it, publishing the code is a separate step, on Connor's word.

The app settings, all read by `FeedbackOptions.cs`: `FEEDBACK_STORAGE_ACCOUNT`, `GITHUB_APP_ID`, `GITHUB_INSTALLATION_ID`, `GITHUB_OWNER`, `GITHUB_REPOSITORY`, `GITHUB_KEY_SECRET_URI`, `EMAIL_KEY_SECRET_URI`.

## Tests

```
dotnet test feedback/function/tests/TenantKeep.Feedback.Tests
pwsh -NoProfile -Command 'Invoke-Pester ./feedback/infra/tests'
```

The function's tests run every endpoint against stand-ins for GitHub, the table, the email key and App Attest, and the GitHub App client against a stand-in for api.github.com; nothing leaves the machine. The script's tests run it against a fake Azure CLI and a fake Key Vault.
