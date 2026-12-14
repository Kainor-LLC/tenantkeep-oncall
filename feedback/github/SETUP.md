# Setting Up the Feedback Repositories

Every step here is Connor's, in this order. Nothing in this repository creates a repository, a key, a token or a secret. The commands are PowerShell with the GitHub CLI (`gh`), signed in as an owner of Kainor-LLC.

Where it stands on 13 December 2026: steps 1 to 3 and 10 are done (the private repository and its labels, the public repository, the GitHub App on both). Steps 5 to 9 are not done, and steps 4 and 11 are not checked. Checked with `gh` that day: the private repository has no Actions variables, no Actions secrets and no workflows (it is empty), LAPSlock-internal has no deploy key, and `pre-push-scan.sh` has no `--export-patterns` option. The Project (step 4) and the mail settings (step 11) were not checked, because the session's `gh` lacks the scopes to read them.

What it sets up: the private repository where the feedback service opens an issue for each request, the public repository where what Connor publishes appears, the two workflows in the private repository (`workflows/publish.yml` and `workflows/status-sync.yml` here), and the mail that tells Connor a request has landed.

## Two Choices Taken Here

**The public issue is opened with a fine-grained personal access token, not the GitHub App.** The token is scoped to the public repository alone, with Issues read and write, and Projects read for the organization. The TenantKeep Feedback App can write issues in both repositories, and its private key lives in the feedback service's Key Vault; using it here would put a second copy of that key in the private repository's Actions secrets, where it could write to the private repository too. The token can only open and read public issues. What it costs: the public issue shows Connor's account as its author, and the token expires, so it has to be replaced (step 9).

**Status comes back by a schedule, not an event.** The status sync runs every hour, and on demand. A change of label or Project Status on the public repository cannot start a workflow in the private one without a workflow in the public repository holding a token that can write to the private one, and changes to a Project's fields reach only an organization webhook, not Actions. Every hour is enough: the app asks for status at most daily between launches. Each run costs a minute or two of the organization's Actions minutes for private repositories (about 24 to 48 minutes a day); `workflow_dispatch` runs it at once.

## 1. The Private Repository

```
gh repo create Kainor-LLC/tenantkeep-feedback-private --private --disable-wiki --description "Feedback from the TenantKeep apps. Private."
```

Issues are on by default. Settings, Actions, General: under Actions permissions choose "Allow Kainor-LLC, and select non-Kainor-LLC, actions and reusable workflows", tick "Allow actions created by GitHub" and nothing else (the workflows use `actions/checkout` and `actions/setup-dotnet` only, each pinned by its full commit); under Workflow permissions choose "Read repository contents and packages permissions" (each workflow asks for `issues: write` itself and nothing more).

## 2. Its Labels

```
gh label create bug --repo Kainor-LLC/tenantkeep-feedback-private --color D73A4A --force
gh label create feature --repo Kainor-LLC/tenantkeep-feedback-private --color A2EEEF --force
gh label create question --repo Kainor-LLC/tenantkeep-feedback-private --color D876E3 --force
gh label create security --repo Kainor-LLC/tenantkeep-feedback-private --color B60205 --description "Never published" --force
gh label create publish --repo Kainor-LLC/tenantkeep-feedback-private --color 0E8A16 --description "Run the publish check" --force
gh label create publish-confirm --repo Kainor-LLC/tenantkeep-feedback-private --color 0E8A16 --description "Open the public issue with the checked text" --force
gh label create publish-blocked --repo Kainor-LLC/tenantkeep-feedback-private --color FBCA04 --description "The publish check found something" --force
gh label create published --repo Kainor-LLC/tenantkeep-feedback-private --color 5319E7 --description "Has a public issue" --force
gh label create status:planned --repo Kainor-LLC/tenantkeep-feedback-private --color C5DEF5 --force
gh label create status:in-progress --repo Kainor-LLC/tenantkeep-feedback-private --color 1D76DB --force
gh label create status:done --repo Kainor-LLC/tenantkeep-feedback-private --color 0E8A16 --force
gh label create status:wont-do --repo Kainor-LLC/tenantkeep-feedback-private --color CCCCCC --force
```

The feedback service reads the four `status:` labels for the app: none of them is Received. The status sync sets them on published issues; on an issue that is not published, set them by hand.

## 3. The Public Repository

Creating it is a publish, on Connor's word.

```
gh repo create Kainor-LLC/tenantkeep-feedback --public --disable-wiki --description "Feedback on the TenantKeep apps, published after review."
```

Its README says how reports arrive (from the app, to a private repository first), that each is reviewed and checked before it appears here, and that security reports are never published. Whether people may open issues here is Connor's call; the plan recommends allowing it, with the same issue templates. The same four `status:` labels may be added here if Connor wants to set status by label; the Project's Status is read first.

## 4. The Project

```
gh project create --owner Kainor-LLC --title "TenantKeep Feedback"
gh project list --owner Kainor-LLC
gh project link <project number> --owner Kainor-LLC --repo Kainor-LLC/tenantkeep-feedback
```

In the Project's settings, edit the Status field's options to exactly these five: Backlog, Planned, In progress, Done, Won't do. The status sync maps them to no label (Received), `status:planned`, `status:in-progress`, `status:done` and `status:wont-do`; an option with any other name is left alone and counted as `unknown=` in the run's line. In the Project's Workflows, turn on "Auto-add to project" for `Kainor-LLC/tenantkeep-feedback` if every public issue should land in it. Keep the project number for step 8.

A closed public issue is Done on the private one, or Won't do when it was closed as not planned or has Won't do as its Status; an open one follows its Status, then its `status:` labels, then Received.

## 5. The Scanner's Export (in LAPSlock-internal)

The publish workflow makes the private patterns file by running

```
bash scanner/scripts/pre-push-scan.sh --export-patterns
```

and that option does not exist yet. Before the first publish, `pre-push-scan.sh` needs it: with `--export-patterns` it prints one line per pattern, the label, a tab, the pattern exactly as written for `grep -iE`, and nothing else, scans nothing, and exits 0 (the format is in `feedback/publish-check/README.md`, The Private Patterns). This is a change to the private repository, for a session there. Until it is made the workflow stops at "Export the private patterns", or at the check, which refuses a file that is not in that format; nothing is published either way.

## 6. The Deploy Key

A read-only key on LAPSlock-internal, so the publish workflow can read the scanner. A deploy key reads the whole repository, not one file: the workflow checks out only `scripts/pre-push-scan.sh` and deletes it after the export, but the key itself could read everything there. If that is too broad, move the patterns into a repository of their own and point the key and the workflow at it.

```
ssh-keygen -t ed25519 -C "tenantkeep-feedback-private publish" -f ./scanner-deploy-key
gh repo deploy-key add ./scanner-deploy-key.pub --repo Kainor-LLC/LAPSlock-internal --title "tenantkeep-feedback-private publish, read only"
Get-Content ./scanner-deploy-key -Raw | gh secret set SCANNER_DEPLOY_KEY --repo Kainor-LLC/tenantkeep-feedback-private
Remove-Item ./scanner-deploy-key, ./scanner-deploy-key.pub
```

Press Enter twice at `ssh-keygen` for no passphrase. `gh repo deploy-key add` adds a read-only key unless told otherwise; check under LAPSlock-internal, Settings, Deploy keys, that it says Read-only.

## 7. The Public Token

github.com, Settings, Developer settings, Personal access tokens, Fine-grained tokens, Generate new token:

- Resource owner: Kainor-LLC
- Expiration: the longest the organization allows, at most a year, with a reminder a week before
- Repository access: Only select repositories, `Kainor-LLC/tenantkeep-feedback`
- Repository permissions: Issues, Read and write (Metadata, Read-only, comes with it)
- Organization permissions: Projects, Read-only

If the organization asks for approval of fine-grained tokens, approve it under Kainor-LLC, Settings, Personal access tokens, Pending requests. Then paste it when asked:

```
gh secret set FEEDBACK_PUBLIC_TOKEN --repo Kainor-LLC/tenantkeep-feedback-private
```

The publish workflow passes it to its step only for `publish-confirm`; the `publish` step never has it.

## 8. The Variables

`ONCALL_COMMIT` is the full commit of tenantkeep-oncall whose `feedback/publish-check` and `feedback/github` the workflows build and run. It must be a commit already pushed to `Kainor-LLC/tenantkeep-oncall`. Changing it is how a new version of the check or the workflow tool reaches the private repository, so set it only to a commit whose `feedback/` was reviewed.

```
gh variable set ONCALL_COMMIT --repo Kainor-LLC/tenantkeep-feedback-private --body <full 40-character commit>
gh variable set FEEDBACK_PUBLIC_REPOSITORY --repo Kainor-LLC/tenantkeep-feedback-private --body Kainor-LLC/tenantkeep-feedback
gh variable set FEEDBACK_PROJECT_NUMBER --repo Kainor-LLC/tenantkeep-feedback-private --body <project number from step 4>
```

## 9. The Workflows

Copy `feedback/github/workflows/publish.yml` and `feedback/github/workflows/status-sync.yml` from tenantkeep-oncall into the private repository's `.github/workflows/`, unchanged, and push them there. When the public token is replaced, run `gh secret set FEEDBACK_PUBLIC_TOKEN` again; when it lapses, confirm fails and every status sync run fails, and GitHub mails the failures.

## 10. The GitHub App

The TenantKeep Feedback App (the plan, GitHub; `feedback/README.md`, GitHub) is installed on both feedback repositories only. The workflows do not use it: the service opens the private issues and posts the app's replies through it. Check under Kainor-LLC, Settings, GitHub Apps, TenantKeep Feedback, Configure, that "Only select repositories" lists exactly the two.

**Whoever answers requests must have public membership of Kainor-LLC.** On github.com/orgs/Kainor-LLC/people, set each such person's membership to Public. The feedback service reads a request's comments with the App's token, and the App has no Members permission, so GitHub does not give it a private member's comments as `MEMBER`, and the app does not show them as Kainor's replies. The webhook's payload does say `MEMBER`, so such a reply still sends its notification: the person's phone says Kainor replied, and the reply is not in the app. Seen on 13 December 2026 and cured by making the membership public. Giving the App the Members permission instead is Connor's decision, not taken.

## 11. Mail to Connor

- Each repository, Watch, All Activity.
- github.com, Settings, Notifications: under Subscriptions, Watching, tick Email.
- Under Custom routing, route Kainor-LLC to the address Connor reads.

A new request is an issue opened by the App, so GitHub mails it; so is each workflow comment (a result, a refusal, a published record) and each reply from the app. GitHub never mails a person about their own actions, so Connor's own comments and labels send nothing.

## 12. Trying It

With the service published, send a request from a TestFlight build, then on its private issue:

1. Add `publish`. A comment appears: clean, with the exact title and text, or blocked, with each finding masked and the label `publish-blocked`.
2. To change the text, comment `/public`, the title on the next line, a blank line, then the text; add `publish` again.
3. On a clean result, read the text, then add `publish-confirm`. The public issue opens, and the private one gets a comment naming it and the label `published`.
4. Set its Status in the Project, then `gh workflow run status-sync.yml --repo Kainor-LLC/tenantkeep-feedback-private`, and see the `status:` label change on the private issue.
5. Label a request of kind Security problem `publish`: it is refused with a comment, and nothing is checked.
6. Signed out of GitHub, open the public issue from step 3: nothing on it, its timeline included, names or links to the private repository. The workflow writes the public issue's name on the private one inside a code span, so GitHub should make no link and no cross-reference from it.

An issue opened or edited by hand, not in the shape the feedback service writes, is published only from a `/public` comment: without one, `publish` refuses and says so. It has no reply email for the check, and it is known as a security report only by its `security` label, so label one by hand before anything else.

What has not been seen: any of the publish flow on GitHub. Not checked against GitHub itself (verify): that comments posted with the workflow's token carry `github-actions[bot]` as their author; that a run for another label on the same issue gets a concurrency group of its own, so it cannot replace a waiting publish or confirm; that GitHub keeps a comment's body byte for byte, which confirm compares (a difference refuses as "changed since", and nothing is published); that `actions/checkout` at the pinned commit takes `ssh-key` with a sparse checkout of one file; that the GraphQL `projectItems` and `fieldValueByName` read a Project's Status with a fine-grained token holding Projects read; and that a comment written in the browser comes back with Windows line endings, which the workflow reads as line feeds.

## 13. When Recording Fails

If `publish-confirm` opens the public issue and then cannot write its record on the private one (GitHub failed or refused the comment or the label), the run fails, GitHub mails the failure, and the run's log says:

```
Issue 42: public issue 9 is open but not recorded here. Comment /published 9 on the issue and add the label published.
```

Do exactly that on the private issue: a comment whose first line is `/published`, a space and the public issue's number, then the label `published`. Only a comment by an owner or member of Kainor-LLC, not posted through an app, counts. It starts with a slash, so the app never shows it. Then a second `publish` or `publish-confirm` is refused as already published, and the status sync finds the public issue. Without it, a second `publish-confirm` would open a second public issue. If the comment was written and only the label failed, add the label alone.
