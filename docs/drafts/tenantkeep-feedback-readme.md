# Draft: The README of the Public Feedback Repository

A draft for Connor to put in `Kainor-LLC/tenantkeep-feedback` when he creates it
(`feedback/github/SETUP.md`, step 3; FEEDBACK-PLAN.md, loop F8b). It is not linked from any page
here. **Leave `docs/drafts/` out when copying `docs/` to the site repository**: this file is a
working note, not a page.

Not published. Creating the public repository is a publish, on Connor's word. One thing in it
is his to settle first, and is marked below: whether people may open issues there themselves
(the plan recommends allowing it, with the same issue templates).

Everything between the two lines below is the README's text.

---

# TenantKeep Feedback

Bugs, feature requests and questions about the TenantKeep apps, published after review, so
anyone can follow what happens to them.

## How Requests Arrive

People send feedback from inside TenantKeep On-Call, with Send Feedback in Settings, under
Help. Each request goes first to a private repository at Kainor, with the person's text and,
if they chose to attach it, a diagnostic report. Nothing arrives here directly from the app.

## What Is Published Here

Kainor publishes a request here when others may want to follow it. Before it appears:

- an automated check reads the text for anything that could identify a person, an
  organization or a device: email and sign-in addresses, domain names other than a few
  well-known ones, identifiers such as tenant and device IDs, network addresses, phone
  numbers, device names, serial numbers, keys, passwords and tokens. If it finds anything, nothing is published until the text is
  changed and checked again;
- Kainor reads the exact text the check passed and confirms it.

Only a title and the text are published, as the person wrote them or as Kainor edited them.
Never the diagnostic report, the person's email, or the conversation on the private request.
An issue here does not name or link to the private one.

**Security reports are never published.** A request sent as a security problem stays in the
private repository, and the automation refuses to publish it. To report a vulnerability, see
[SECURITY.md](https://github.com/Kainor-LLC/TenantKeep-OnCall/blob/main/SECURITY.md) in the
app's repository.

## Status

Each issue's status is set in the TenantKeep Feedback project: Backlog, Planned, In progress,
Done or Won't do. Within the hour the same status is set on the private request, and the person
who sent it sees it in the app under My Requests the next time the app checks.

## Opening an Issue Here

<!-- Connor's call: keep one of the two paragraphs below. -->

You can open an issue here yourself. It is public as soon as you open it, so do not include
passwords, keys, or names of people, devices or organizations. To send a diagnostic report or
anything private, use Send Feedback in the app, or email support@kainor.com.

Issues are opened here by Kainor only. To send feedback, use Send Feedback in the app, or
email support@kainor.com.

## Privacy

What the app sends, what Kainor's feedback service keeps and for how long is in the
[privacy policy](https://kainor.com/privacy/#feedback).

---
