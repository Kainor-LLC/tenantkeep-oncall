# The Publish Check

A feedback report can go to the public feedback repository only after this check passes on the
exact text that would go public, and after Connor has seen that text and confirmed it. A clean
result is not permission to publish: it only means the check found nothing. Every finding
blocks.

## What It Checks

The title and the body, each on its own. It looks for:

- email addresses and sign-in names shaped like them (`name@domain`, with or without a
  top-level domain), and `DOMAIN\name` account names in any case
- `*.onmicrosoft.com` tenant names, and any domain that is not on the allow list
  (microsoft.com, apple.com, kainor.com, tenantkeep.app, github.com and their subdomains;
  the list is kept in one place, `Checker.AllowedDomains`). Anything written as
  `label.label` counts as a domain unless its ending is a file extension that is not also a
  domain ending (`swift`, `json`, `plist` and the like, in `Checker.FileExtensions`). So
  `notes.md`, `build.sh` and `Type.member` block too, on purpose
- the reporter's reply email, its domain, every label of the domain but the ending (so
  `contoso` in `mail.contoso.com`; host words such as mail or www are left out), its local
  part, and the parts of the local part that could be a name (role words such as admin or
  support are left out). The reply email must be a plain address: one `@`, no display name
- GUIDs, IPv4 and IPv6 addresses, MAC addresses, phone numbers
- device names, in any case: Windows defaults (`DESKTOP-`, `LAPTOP-`, `WIN-` and similar),
  names ending in `-PC`, prefixed names in the Autopilot style (`CONTOSO-5CG1234XYZ`), and
  names such as "Jane's iPhone", "jane's iphone" and `janes-macbook-pro`
- serial-number shapes (seven to fourteen letters and digits, with at least two of each; in
  lower case the letters and digits must also alternate, so `iPhone16` passes)
- BitLocker recovery keys, with hyphens or spaces, and generated passwords such as a Windows
  LAPS password. One of eight or nine characters is caught only when it holds capitals,
  small letters, digits and a symbol; a shorter one is not looked at
- URLs with a `?` or `=` anywhere after the host, the fragment included, with or without
  `https://`; JWTs; and long base64 and hex runs
- every pattern in the private patterns file, when one is given

It leans towards blocking: a false alarm costs an edit, a miss puts something identifying in
public. What it cannot see:

- a Windows LAPS passphrase is ordinary words, so no shape tells it from a sentence
- a generated password is told from a word by how random its letter pairs look. Measured on
  random 14-character strings, about one in ten made of mixed-case letters only, and about a
  third made of one case only, still pass; with digits or symbols mixed in, a few in a hundred.
  A password of eight or nine characters passes unless it has all four kinds of character,
  and one of seven or fewer always passes
- phone numbers in a national format without `+` (`020 7946 0958`) and seven-digit local
  numbers
- text written in full-width or other look-alike characters: every rule reads ASCII
- names of people or organizations written as plain words, unless they match the
  reporter's address or a private pattern

That is what Connor's read of the text is for.

## The Private Patterns

The private scanner's patterns (employer data, personal details) are never written into this
public repository. The publish workflow passes them at run time with `--patterns`, from the
private repository. The file is UTF-8, one pattern per line:

```
label<TAB>pattern
```

Blank lines and lines starting with `#` are skipped. A pattern is a POSIX extended regular
expression as `grep -E` reads it, matched without regard to case, as the scanner matches it;
bracket classes such as `[[:space:]]` are translated. A finding names the label, never the
pattern. A bad line stops the check with exit 2, and the message gives the line number only.
A file with no pattern in it (empty, or comments only) also stops it with exit 2, so an
export that failed cannot pass for a check with the private list. The result says how many
private patterns were applied.

The publish workflow makes the file from the private scanner, `pre-push-scan.sh`, at run
time and never keeps it. Each of the scanner's `scan "label" "pattern" ...` calls gives one
line per pattern: the label, a tab, the pattern exactly as written for `grep -iE`. The best
way is for the scanner to print that itself when asked (an export option), so the patterns
are not parsed out of a shell script; the workflow then checks the file is not empty before
it runs this check.

## How It Is Run

The input is JSON, from a file or standard input. `replyEmail` is optional.

```
{ "title": "...", "body": "...", "replyEmail": "..." }
```

```
dotnet run --project feedback/publish-check/PublishCheck -- --input candidate.json --patterns patterns.tsv
```

The input must be one JSON object with each key once: the workflow publishes exactly the
strings that were checked, and a key given twice could make those differ.

The result is JSON on standard output: `clean`, `privatePatterns` (how many patterns from
the private file were applied, 0 when none was given), and `findings`, each with its `kind`, the
`label` for a private pattern, the `field` (title or body), its `index` and `length` in
characters, its `line` and `column`, and `masked`. The mask shows at most the first and last
character with five stars between them, and only stars for a match under eight characters,
so a finding never prints what it found.

Exit codes: 0 clean, 1 findings, 2 bad input (the output is then `{ "error": "..." }`).

Tests, with a corpus of invented samples:

```
dotnet test feedback/publish-check/PublishCheck.Tests
```
