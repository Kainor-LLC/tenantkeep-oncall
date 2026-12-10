# The Publish Check

A feedback report can go to the public feedback repository only after this check passes on the
exact text that would go public, and after Connor has seen that text and confirmed it. A clean
result is not permission to publish: it only means the check found nothing. Every finding
blocks.

## What It Checks

The title and the body, each on its own. Full-width characters (`ｊａｎｅ`) are read as the
ASCII they stand for, so a name written in them is caught as if typed plainly. It looks for:

- email addresses and sign-in names shaped like them (`name@domain`, with or without a
  top-level domain), and `DOMAIN\name` account names in any case. Two Windows folder names
  joined by a backslash (`AppData\Local`, `Windows\System32`) are a path, not an account;
  `Users\name` still blocks, and a full stop after the path (`AppData\Local.`) is not
  taken for part of it
- `*.onmicrosoft.com` tenant names, and any domain that is not on the allow list
  (microsoft.com, apple.com, kainor.com, tenantkeep.app, github.com and their subdomains;
  the list is kept in one place, `Checker.AllowedDomains`). Anything written as
  `label.label` counts as a domain unless its ending is a file extension that is not also a
  domain ending (`swift`, `json`, `plist` and the like, in `Checker.FileExtensions`, checked
  against IANA's list of top-level domains on 2026-12-08). So `notes.md`, `build.sh` and
  `Type.member` block too, on purpose. Punycode endings (`xn--p1ai`) count as domain
  endings. A Microsoft Graph permission written as Microsoft writes it (`User.Read.All`,
  `RoleAssignmentSchedule.ReadWrite.Directory`) is not a domain; in lower case it still
  blocks. Of the operation words only `read` is also a top-level domain, so a name at `.read`
  written with both parts capitalized (`Contoso.Read`) passes as a permission, as does any
  capitalized name of that shape (`Contoso.Send`, `Jane.Doe.All`)
- the reporter's reply email, its domain, every label of the domain but the ending (so
  `contoso` in `mail.contoso.com`; host words such as mail or www are left out), its local
  part, and the parts of the local part that could be a name (role words such as admin or
  support are left out). The reply email must be a plain address: one `@`, no display name
- GUIDs, IPv4 and IPv6 addresses, MAC addresses
- phone numbers: with `+`, North American ten-digit numbers, and national numbers that start
  with 0 and have ten or eleven digits, written together or in groups split by spaces,
  hyphens, dots or slashes (`020 7946 0958`, `07700900123`, `030 12345678`,
  `020.7946.0958`, `089/1234567`), or with 00 and eleven to fifteen, where a group may be a
  single digit (`0033 1 23 45 67 89`, `00 31 6 12345678`, `0044 20 7946 0958-9`). A word or a single
  digit after it does not hide it (`020 7946 0958 9am`, `0161 496 0123 3 times`), and two
  of them with only a space between are caught (`020 7946 0958 07700 900123`), and so is one
  followed by more numbers (`020 7946 0958 24 hours a day`, `020 7946 0958 2026-12-08`,
  `0044 20 7946 0958 24 hours a day`)
- Mac home folders, which carry the account's short name: `/Users/<name>/...`, also after a
  volume (`/System/Volumes/Data/Users/<name>`, `Macintosh HD/Users/<name>`), and `~<name>`
  (`/Users/Shared` and `~/` pass). A Microsoft Graph path with its version
  (`/v1.0/users/delta`, `/beta/users/...`) passes; without one (`/users/delta`) it blocks,
  since a home folder can have that name. A volume named beta (`/Volumes/beta/Users/<name>`)
  is still a home folder
- device names, in any case: Windows defaults (`DESKTOP-`, `LAPTOP-`, `WIN-` and similar),
  names ending in `-PC` (`mini-pc` and other words for a kind of computer pass), prefixed
  names in the Autopilot style (`CONTOSO-5CG1234XYZ`), site, type and number
  (`NYC-LT-0042`, `HQ-TABLET-07`, `NYC_LT_0042`), and names such as "Jane's iPhone",
  "jane's macbook pro", `janes iphone` in any case (`janes iPhone`, `Janes iphone`) and
  `janes-macbook-pro`. A role, a common word, an operating system, or a listed verb or
  plural before the device is not a name: "the user's iPhone", "this iphone", "supports
  iPad", "the kids ipad", "the iOS iPhone app"
- serial-number shapes (seven to fourteen letters and digits, with at least two of each; in
  lower case the letters and digits must also alternate, so `iPhone16` passes). Knowledge
  Base and Message Center IDs (`KB5031234`, `MC1234567`) pass
- BitLocker recovery keys: eight groups of six digits, not split at all or split by up to
  eight characters between groups, in any mix, of spaces, tabs, line breaks, hyphens,
  dashes, minus signs, dots, underscores, slashes, colons, commas, pipes or `>` (so a key in
  a table column, an indented or quoted line, or a list with commas is caught)
- generated passwords such as a Windows LAPS password (8 to 64 characters, 14 by default,
  per Microsoft's "Configure policy settings for Windows LAPS"). One of eight or nine
  characters is caught when it holds capitals, small letters, digits and a symbol, or two
  kinds of character or more and looks random; a shorter one is not looked at. At eight or
  nine characters these pass: an Apple hardware identifier (`iPad13,1`, `Mac14,15`), a
  drive path (`C:\Win11`), a name and a version joined by an underscore (`iOS_18.1`), and
  letters and digits split by slashes into parts of five or fewer (`24H2/25H2`, `E3/E5/F3`,
  but also a password written that way, such as `Tz4k/R8mW`)
- URLs with a `?` or `=` anywhere after the host, the fragment included, with or without
  `https://`; JWTs; and long base64 and hex runs
- every pattern in the private patterns file, when one is given

It leans towards blocking: a false alarm costs an edit, a miss puts something identifying in
public. What it cannot see:

- a Windows LAPS passphrase is ordinary words, so no shape tells it from a sentence
- a generated password is told from a word by how random its letter pairs look. Measured on
  random 14-character strings, about one in ten made of mixed-case letters only, and about a
  third made of one case only, still pass; with digits or symbols mixed in, a few in a hundred.
  Measured on 4,000 random 8-character passwords with at least one of each kind (the test
  `RandomEightCharacterPasswordsGetThroughAtTheRateTheReadmeGives` holds these): with
  capitals, small letters, digits and symbols, about 2 in 100 pass (before, about 1 in 5);
  with 9 characters, about 1 in 100; with capitals, small letters and digits, about 1 in 9;
  with capitals and small letters, about 1 in 6. One of eight or nine characters in one case
  only always passes, and so does one of seven or fewer. The cost: about 1 in 200 capitalized
  dictionary words of eight or nine letters, rare ones such as `Alkoxide`, now block as a
  password
- seven-digit local numbers (`555 0147`), national numbers that do not start with 0, and
  national numbers split by anything but a space, hyphen, dot or slash: the first two are
  also a range or a count in ordinary text. A national number with a hyphen and a single
  digit straight after it (`020 7946 0958-9`) is not caught either, nor one straight after a
  short number that starts with 0 and only a space (`desk 01 020 7946 0958`, `at 09:05 020
  7946 0958`; with a colon or a word between, as in `line 01: 020 7946 0958`, it is caught),
  nor one straight after a number that starts with 00 and then a single digit, with only
  spaces, hyphens, dots or slashes between (`row 0001 1 07700900123`, `0007-1 07700900123`).
  After a single 0 a group of one digit ends the number (`0800 1 111 111`, `0 20 7946 0958`),
  and a trunk zero in brackets after 00 does too (`0044 (0)20 7946 0958`; with `+` it is
  caught). When the same text also holds a run of more than 16 digits, the rule looks for a
  number at every 0 and opening bracket, and some of these misses are then caught
  (`desk 01 020 7946 0958` is). Past two seconds in such a text the check stops and says it
  could not finish, which blocks
- a BitLocker key whose groups are split by more than eight characters, or by a character
  not listed above
- look-alike characters other than full-width ones (Cyrillic letters, mathematical letters)
- names of people or organizations written as plain words, unless they match the
  reporter's address or a private pattern, and a name that is also a listed word before a
  device without an apostrophe (`Jane Does iPhone`; "Jane Doe's iPhone" is caught)

That is what Connor's read of the text is for.

Harmless text it blocks, which Connor edits: a word after a tilde (`~half`, `~daily`, but
not `~5`), names of three parts ending in a number (`AES-GCM-256`, `NIST-SP-800`,
`status_code_403`, `IT-Support-01`), runs of numbers that start with 0 and add up to ten or
eleven digits (eleven to fifteen after 00), or whose first groups do (`ids 01 02 03 04 05`, `ticket 0012345678`, `ids 0001 0002 0003 0004`,
`port 0080 8080 0443 4443`,
`01234 56789 01234 56789`, a date with a leading zero and a count after it: `on 07/12/2026
14 devices`, `on 07 12 2026 10 30 devices`), `/users/` anywhere in a path or URL without a
Graph version before it (`learn.microsoft.com/graph/api/resources/users/overview`,
`admins/users/guests`), a short all-capitals code with a symbol at the end of a sentence
(`PKCS#12.`), and any other word ending in s before a product name (`checks iPad`, `TLS
iPhone`). The test `DocumentedFalseAlarmsStillBlock` holds these.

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
strings that were checked, and a key given twice could make those differ. Key names are
case-sensitive and read exactly as written above. A key in another case (`Title`, `Body`)
is not read: on its own, the input is refused for want of `title` or `body`; beside the
right key, it is ignored and not checked. The workflow must read the keys the same way. A key or a value that is not
valid text, such as one holding a lone surrogate escape (`\ud800`), is refused as bad input. Each
option may be given once; `--input` or `--patterns` given twice is refused.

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
