using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;

namespace Kainor.TenantKeep.PublishCheck;

/// <summary>
/// The identification check run on text before it goes public (FEEDBACK-PLAN.md, "The publish
/// check"). Every finding blocks. The checks lean towards blocking: a false alarm costs Connor
/// an edit, a miss puts something identifying in public.
/// </summary>
public static class Checker
{
    /// <summary>
    /// The domains that may appear in public text, with their subdomains. This is the one place
    /// the list is kept. An address at one of them is still an email address and still blocks.
    /// </summary>
    public static readonly IReadOnlyList<string> AllowedDomains =
    [
        "microsoft.com",
        "apple.com",
        "kainor.com",
        "tenantkeep.app",
        "github.com",
    ];

    private static readonly TimeSpan Timeout = TimeSpan.FromSeconds(2);
    private const RegexOptions I = RegexOptions.IgnoreCase | RegexOptions.CultureInvariant;
    private const RegexOptions C = RegexOptions.CultureInvariant;

    private static Regex R(string pattern, RegexOptions options) => new(pattern, options, Timeout);

    private static readonly Regex Email = R(@"[A-Za-z0-9._%+'-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*", I);
    private static readonly Regex DownLevelLogon = R(@"\b[A-Z][A-Z0-9-]{1,14}\\[A-Z][A-Z0-9._-]*", I);
    private static readonly Regex TenantDomain = R(@"\b[a-z0-9-]+\.onmicrosoft\.(?:com|us|de|cn)\b", I);
    /// <summary>A name ending in a top-level domain, punycode endings (xn--) included.</summary>
    private static readonly Regex Domain = R(@"(?<![A-Za-z0-9-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+(?:xn--[A-Za-z0-9-]{1,59}|[A-Za-z]{2,24})(?![A-Za-z0-9-])", I);
    private static readonly Regex Guid = R(@"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", I);
    private static readonly Regex IPv4 = R(@"(?<![0-9.])(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?![0-9]|\.[0-9])", C);
    private static readonly Regex IPv6Candidate = R(@"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{0,4}|(?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9A-Fa-f:])", C);
    private static readonly Regex Mac = R(@"\b[0-9a-f]{2}([:-])[0-9a-f]{2}(?:\1[0-9a-f]{2}){4}\b|\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b", I);
    private static readonly Regex PhoneNorthAmerica = R(@"(?<![\w+])(?:\+?1[\s.-]?)?(?:\([0-9]{3}\)|[0-9]{3})[\s.-]?[0-9]{3}[\s.-]?[0-9]{4}(?!\w)", C);
    private static readonly Regex PhoneInternational = R(@"(?<!\w)\+[0-9][0-9\s().-]{6,18}[0-9](?!\w)", C);
    /// <summary>
    /// A national number without +: a leading 0 (or (0..) area code), then the rest written
    /// together or in groups split by spaces, hyphens, dots or slashes, ten or eleven digits in
    /// all (020 7946 0958, 07700900123, 030 12345678, 020.7946.0958, 089/1234567). A 00
    /// international prefix with eleven to fifteen digits counts too. Kept only by its digit
    /// count, so a date or a version number does not count. A full stop after it ends a
    /// sentence; a colon after it makes it a date and a time (01/12/2026 10:30). A word or a
    /// single digit after a space ends it (020 7946 0958 9am). More groups after it are taken
    /// into the match (020 7946 0958 24 hours), and IsNationalNumber reads the run from its
    /// start. After 00 a group may be one digit when a separator comes before it, as French,
    /// Dutch, Irish or Australian numbers are written (0033 1 23 45 67 89, 0031 6 12345678),
    /// and the run may have up to seven groups (00 33 1 23 45 67 89). After a single 0 a group
    /// is still two digits or more.
    /// </summary>
    private const string PhoneNationalPattern = @"(?<![\w+-]|[0-9][./])(?:(?:\(00[0-9]{0,3}\) ?|00[0-9]{0,3})(?:[ ./-]?[0-9]{2,10}|[ ./-][0-9]){1,7}|(?:\(0[0-9]{1,4}\) ?|0[0-9]{1,4})(?:[ ./-]?[0-9]{2,10}){1,5})(?![\w:-]|[./]?[0-9])";
    private static readonly Regex PhoneNational = R(PhoneNationalPattern, C);
    /// <summary>The same rule, held to start where it is asked to (see NationalPhoneCandidates).</summary>
    private static readonly Regex PhoneNationalAt = R(@"\G" + PhoneNationalPattern, C);
    private static readonly Regex WindowsDefaultName = R(@"\b(?i:DESKTOP|LAPTOP|WORKSTATION|WIN|PC|NB|WS)-(?:[A-Z0-9]{4,15}|(?=[A-Za-z]*[0-9])[A-Za-z0-9]{4,15})\b", C);
    private static readonly Regex PcSuffixName = R(@"\b[A-Z0-9][A-Z0-9-]{0,13}-PC\b", I);
    private static readonly Regex PrefixedName = R(@"\b[A-Z]{2,8}-(?=[A-Z]*[0-9])[A-Z0-9]{6,15}\b", I);
    /// <summary>
    /// Site, type and number, as many organizations name devices: NYC-LT-0042, lon1-ws-012,
    /// HQ-TABLET-07, NYC_LT_0042. The two separators are the same character.
    /// </summary>
    private static readonly Regex SiteTypeNumberName = R(@"\b[A-Z][A-Z0-9]{1,5}([-_])[A-Z]{1,8}\1[0-9]{2,6}\b", I);
    private static readonly Regex PersonalAppleDevice = R(@"\b[A-Z][a-z]+(?:'|’)?s[- ](?:MacBook|iMac|iPhone|iPad|Mac)\b", C);
    /// <summary>
    /// The same in any case, when an apostrophe or a hyphen marks it as somebody's: jane's iphone,
    /// janes-macbook-pro. Contractions such as it's and that's are not names.
    /// </summary>
    private static readonly Regex PersonalAppleDeviceAnyCase = R(@"\b(?!(?:it|that|what|there|here|he|she|who|where|let)['’]s\b)[A-Z]+(?:['’]s[- ]|s-)(?:MacBook|iMac|iPhone|iPad|Mac)\b", I);
    /// <summary>
    /// With a space and no apostrophe, in any case: janes iphone, janes iPhone, Janes iphone,
    /// JANES IPHONE. A verb or a plural before a product name ("supports iPad", "the kids
    /// ipad") is told apart only by the word list in NotNames, so any other word ending in s
    /// blocks.
    /// </summary>
    private static readonly Regex PersonalAppleDeviceLower = R(@"\b[a-z]{2,}s (?:macbook|imac|iphone|ipad|mac)\b", I);
    /// <summary>
    /// A Mac home folder, which carries the account's short name: /Users/jane/Library, and the
    /// same after a volume (/System/Volumes/Data/Users/jane, Macintosh HD/Users/jane). A
    /// Microsoft Graph path written with its version (/v1.0/users/delta, /beta/users/delta)
    /// is not a folder; written without one (/users/delta) it blocks, since a home folder can
    /// have that name too. A volume named beta (/Volumes/beta/Users/jane) is still a folder.
    /// </summary>
    private static readonly Regex MacHomeFolder = R(@"(?<!(?<!/Volumes)/(?:v1\.0|beta))/Users/(?!Shared(?![\w.-]))[A-Za-z0-9._-]+", I);
    private static readonly Regex TildeHome = R(@"(?<![\w~])~[A-Za-z][A-Za-z0-9._-]{0,31}(?![\w~])", C);
    private static readonly Regex SerialCandidate = R(@"\b[A-Z0-9]{7,14}\b", I);
    /// <summary>
    /// Eight groups of six digits, split by up to eight spaces, tabs, line breaks, hyphens,
    /// dashes, minus signs, dots, underscores, slashes, colons, commas, pipes or quote marks
    /// (>) in any mix, or not split at all. So a key in a table, an indented or quoted line,
    /// or a list with commas is caught.
    /// </summary>
    private static readonly Regex BitLockerKey = R(@"(?<![0-9])[0-9]{6}(?:[\s._/:,|>\u2010-\u2015\u2212-]{0,8}[0-9]{6}){7}(?![0-9])", C);
    private static readonly Regex Token = R(@"[^\s]{8,64}", C);
    private static readonly Regex UrlWithQuery = R(@"\bhttps?://[^\s?=]+[?=]\S*", I);
    private static readonly Regex HostPathWithQuery = R(@"(?<![\w.@/:-])(?:[A-Za-z0-9-]+\.)+[A-Za-z]{2,24}/[^\s?=]*[?=]\S*", I);
    private static readonly Regex Jwt = R(@"\beyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}(?:\.[A-Za-z0-9_-]*)?", C);
    private static readonly Regex Base64Run = R(@"[A-Za-z0-9+/_-]{32,}={0,2}", C);
    private static readonly Regex HexRun = R(@"\b[0-9a-f]{32,}\b", I);

    /// <summary>Microsoft error codes and other all-capitals words that have a serial number's shape.</summary>
    private static readonly string[] NotSerialPrefixes = ["AADSTS", "AADB2C", "0X", "HTTP", "SHA", "TLS", "UTF", "ISO", "RFC"];

    /// <summary>
    /// File name extensions that are not top-level domains. Anything written as label.label is
    /// taken for a domain unless its ending is here, so a domain at an ending nobody listed still
    /// blocks. An extension that is also a domain ending (md, sh, py, zip, app, dev and others)
    /// is left out on purpose: notes.md blocks as a domain, and Connor edits it.
    ///
    /// Checked on 2026-12-08 against IANA's list of top-level domains,
    /// https://data.iana.org/TLD/tlds-alpha-by-domain.txt (version 2026120700): no entry here is
    /// on it. If IANA delegates one of these later, a name at that ending is skipped by the
    /// domain rule (the other rules still read it), so check the list again before adding an
    /// entry, and take out any entry that has become a domain ending.
    /// </summary>
    private static readonly HashSet<string> FileExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        "swift", "json", "plist", "txt", "log", "html", "htm", "xml", "yml", "yaml", "csv", "pdf",
        "png", "jpg", "jpeg", "gif", "heic", "svg", "css", "ips", "crash", "xcodeproj",
        "xcworkspace", "xcconfig", "xcstrings", "strings", "storyboard", "entitlements",
        "mobileconfig", "ipa", "dmg", "pkg", "exe", "msi", "dll", "docx", "xlsx", "pptx", "cpp",
        "hpp", "cfg", "conf", "ini", "toml", "csproj", "sln",
    };

    /// <summary>Labels of the reporter's domain that name no organization: hosts and public second levels.</summary>
    private static readonly HashSet<string> NotOrganizationLabels = new(StringComparer.OrdinalIgnoreCase)
    {
        "www", "smtp", "email", "corp", "com", "net", "org", "gov", "edu", "ltd", "plc", "nhs",
    };

    /// <summary>Parts of an address that name a role rather than a person.</summary>
    private static readonly HashSet<string> RoleWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "admin", "administrator", "support", "info", "help", "helpdesk", "contact", "office",
        "mail", "user", "test", "team", "service", "noreply", "it", "ops", "security",
    };

    public static IReadOnlyList<Finding> Check(CheckInput input, IReadOnlyList<PrivatePattern>? privatePatterns = null)
    {
        var findings = new List<Finding>();
        foreach (var (field, text) in new[] { ("title", input.Title), ("body", input.Body) })
        {
            CheckField(field, text, input.ReplyEmail, privatePatterns ?? [], findings);
        }
        return findings
            .DistinctBy(f => (f.Kind, f.Label, f.Field, f.Index, f.Length))
            .OrderBy(f => f.Field == "title" ? 0 : 1)
            .ThenBy(f => f.Index)
            .ThenBy(f => f.Kind, StringComparer.Ordinal)
            .ToList();
    }

    private static void CheckField(string field, string original, string? replyEmail,
        IReadOnlyList<PrivatePattern> privatePatterns, List<Finding> findings)
    {
        // Every rule reads the text with full-width characters folded to ASCII. Folding keeps
        // one character for one, so a finding's place is the same in the text as given.
        var text = FoldWidth(original);

        void Add(string kind, int index, int length, string? label = null)
        {
            var (line, column) = LineAndColumn(original, index);
            findings.Add(new Finding(kind, label, field, index, length, line, column,
                Masking.Mask(original.Substring(index, length))));
        }

        void Each(string kind, Regex regex, Func<Match, bool>? keep = null, string? label = null, Func<IEnumerable<Match>>? matches = null)
        {
            try
            {
                foreach (Match m in matches?.Invoke() ?? regex.Matches(text))
                {
                    if (m.Length > 0 && (keep == null || keep(m)))
                    {
                        Add(kind, m.Index, m.Length, label);
                    }
                }
            }
            catch (RegexMatchTimeoutException)
            {
                // A check that could not finish has not shown the text is clean.
                findings.Add(new Finding("check-timed-out", label ?? kind, field, 0, 0, 1, 1, Masking.Stars));
            }
        }

        Each("email", Email);
        Each("account-name", DownLevelLogon, m => !IsWindowsFolderPath(m.Value));
        Each("tenant-domain", TenantDomain);
        Each("domain", Domain, m => IsDomainNotAllowed(m.Value) && !IsGraphPermission(m.Value));
        Each("guid", Guid);
        Each("ipv4", IPv4);
        Each("ipv6", IPv6Candidate, m => IsIPv6(m.Value));
        Each("mac-address", Mac);
        Each("phone", PhoneNorthAmerica);
        Each("phone", PhoneInternational, m => m.Value.Count(char.IsAsciiDigit) >= 8);
        Each("phone", PhoneNational, m => IsNationalNumber(m.Value), matches: () => NationalPhoneCandidates(text));
        Each("device-name", WindowsDefaultName);
        Each("device-name", PcSuffixName, m => !IsGenericPc(m.Value));
        Each("device-name", PrefixedName);
        Each("device-name", SiteTypeNumberName);
        Each("device-name", PersonalAppleDevice, m => IsSomebodysDevice(m.Value));
        Each("device-name", PersonalAppleDeviceAnyCase, m => IsSomebodysDevice(m.Value));
        Each("device-name", PersonalAppleDeviceLower, m => IsSomebodysDevice(m.Value));
        Each("home-folder", MacHomeFolder);
        Each("home-folder", TildeHome);
        Each("serial-number", SerialCandidate, m => IsSerialShape(m.Value));
        Each("bitlocker-key", BitLockerKey);
        Each("password", Token, m => IsPasswordShape(m.Value));
        Each("url-with-query", UrlWithQuery);
        Each("url-with-query", HostPathWithQuery);
        Each("jwt", Jwt);
        Each("base64-run", Base64Run, m => IsBase64Shape(m.Value));
        Each("hex-run", HexRun);

        if (!string.IsNullOrWhiteSpace(replyEmail))
        {
            foreach (var (kind, value) in ReporterParts(FoldWidth(replyEmail).Trim()))
            {
                var regex = new Regex(@"(?<![A-Za-z0-9])" + Regex.Escape(value) + @"(?![A-Za-z0-9])", I, Timeout);
                Each(kind, regex);
            }
        }

        foreach (var pattern in privatePatterns)
        {
            Each("private-pattern", pattern.Regex, label: pattern.Label);
        }
    }

    /// <summary>The reporter's address, its domain, its local part, and the parts of the local part that could be a name.</summary>
    private static IEnumerable<(string Kind, string Value)> ReporterParts(string email)
    {
        yield return ("reporter-email", email);
        var at = email.LastIndexOf('@');
        if (at <= 0 || at == email.Length - 1)
        {
            yield break;
        }
        var local = email[..at];
        var domain = email[(at + 1)..];
        yield return ("reporter-domain", domain);
        var labels = domain.Split('.');
        foreach (var label in labels[..^1])
        {
            if (label.Length >= 3 && !NotOrganizationLabels.Contains(label) && !RoleWords.Contains(label))
            {
                yield return ("reporter-domain", label);
            }
        }
        if (local.Length >= 2)
        {
            yield return ("reporter-local-part", local);
        }
        foreach (var part in local.Split('.', '_', '-', '+'))
        {
            if (part.Length >= 3 && part != local && !RoleWords.Contains(part))
            {
                yield return ("reporter-local-part", part);
            }
        }
    }

    /// <summary>
    /// Full-width forms (U+FF01 to U+FF5E) to their ASCII letters, digits and symbols, and the
    /// ideographic space to a space. One character for one, so indexes do not move. Other
    /// look-alikes (Cyrillic letters, mathematical letters) are not folded.
    /// </summary>
    public static string FoldWidth(string text)
    {
        if (!text.Any(c => c == '\u3000' || (c >= '\uFF01' && c <= '\uFF5E')))
        {
            return text;
        }
        return string.Create(text.Length, text, (span, source) =>
        {
            for (var i = 0; i < source.Length; i++)
            {
                var c = source[i];
                span[i] = c == '\u3000' ? ' ' : c >= '\uFF01' && c <= '\uFF5E' ? (char)(c - 0xFEE0) : c;
            }
        });
    }

    /// <summary>
    /// The operation part of a Microsoft Graph permission name, as Microsoft writes it
    /// (User.Read.All, Mail.Send, RoleAssignmentSchedule.ReadWrite.Directory).
    /// </summary>
    private static readonly HashSet<string> GraphPermissionOperations = new(StringComparer.Ordinal)
    {
        "Read", "ReadWrite", "ReadBasic", "Write", "Send", "Create", "Manage", "AccessAsUser",
        "PrivilegedOperations", "RevokeSessions", "EnableDisableAccount", "Invite", "Export",
    };

    private static readonly Regex GraphPermissionShape = R(@"^[A-Z][A-Za-z0-9]*(?:\.[A-Z][A-Za-z0-9]*)+$", C);

    /// <summary>
    /// A Graph permission name written as Microsoft writes it: every part capitalized, and its
    /// second part an operation, or three parts or more ending in All. Lower case still blocks.
    /// Of the operation words only read is a top-level domain (on IANA's list, version
    /// 2026120700), so a name at .read written with both parts capitalized (Contoso.Read)
    /// passes this rule as a permission; so does any capitalized name shaped like one
    /// (Contoso.Send, Jane.Doe.All). Connor's read of the text is what catches those.
    /// </summary>
    private static bool IsGraphPermission(string candidate)
    {
        if (!GraphPermissionShape.IsMatch(candidate) || !candidate.Any(char.IsAsciiLetterLower))
        {
            return false;
        }
        var parts = candidate.Split('.');
        return GraphPermissionOperations.Contains(parts[1]) || (parts.Length >= 3 && parts[^1] == "All");
    }

    /// <summary>Windows folders that name nobody, so AppData\Local is a path and not DOMAIN\name.</summary>
    private static readonly HashSet<string> WindowsFolders = new(StringComparer.OrdinalIgnoreCase)
    {
        "AppData", "Local", "LocalLow", "Roaming", "Microsoft", "Windows", "System32", "SysWOW64",
        "ProgramData", "Temp", "Logs", "Packages", "IntuneManagementExtension", "CurrentVersion",
        "Policies", "Software", "drivers", "etc", "Config",
    };

    /// <summary>
    /// Both sides of the backslash are folders in the list. Users\jane still blocks. The match
    /// can take in a full stop that ends the sentence (AppData\Local.), which is not the folder's.
    /// </summary>
    private static bool IsWindowsFolderPath(string candidate)
    {
        var parts = candidate.TrimEnd('.').Split('\\');
        return parts.Length == 2 && WindowsFolders.Contains(parts[0]) && WindowsFolders.Contains(parts[1]);
    }

    /// <summary>Words before -pc that describe a kind of computer, not a name: mini-pc.</summary>
    private static readonly HashSet<string> GenericPcWords = new(StringComparer.OrdinalIgnoreCase)
    {
        "mini", "micro", "tablet", "gaming", "desktop", "laptop", "personal",
    };

    private static bool IsGenericPc(string candidate) => GenericPcWords.Contains(candidate[..^3]);

    /// <summary>
    /// Words that can stand before a device name without naming anybody: a role (the user's
    /// iPhone), a pronoun or a word ending in s (this iPhone, his Mac, is iPad), and verbs and
    /// plurals that take an s or es (supports iPad, crashes iPad, the kids ipad), and the
    /// operating systems (the iOS iPhone app). Any other word ending in s blocks before a
    /// product name: Connor edits it.
    /// </summary>
    private static readonly HashSet<string> NotNames = new(StringComparer.OrdinalIgnoreCase)
    {
        "user", "admin", "administrator", "owner", "person", "someone", "somebody", "anyone",
        "anybody", "everyone", "everybody", "nobody", "one", "employee", "customer", "client",
        "colleague", "manager", "member", "child", "partner", "tester", "staff", "boss",
        "company", "organization", "organisation", "tenant", "team", "family", "other",
        "another", "today", "yesterday", "apple", "microsoft",
        "this", "its", "his", "hers", "yours", "ours", "theirs", "is", "was", "has", "does",
        "as", "us", "yes", "plus", "across", "versus", "vs", "always", "sometimes", "perhaps",
        "unless", "less", "thus", "whereas", "various", "previous", "numerous",
        "kid", "student", "teacher", "parent", "window", "work", "support", "run", "use",
        "need", "require", "include", "open", "show", "sync", "enrol", "enroll", "manage",
        "own", "get", "set", "lock", "unlock", "wipe", "reset", "update", "restart", "reboot",
        "find", "lose", "connect", "pair", "target", "affect", "break", "crash", "fix",
        "match", "reach", "push", "touch", "say", "mean", "want", "like", "make", "take",
        "give", "keep", "let", "put", "see", "seem", "turn", "allow", "block", "stop", "start",
        "load", "send", "read", "write", "call", "ask", "tell", "hit", "fail", "fit", "lack",
        "replace", "become", "remain", "stay", "leave", "hold", "add", "remove",
        "ios", "ipados", "macos", "watchos", "tvos", "visionos", "device", "app", "business",
        "access", "pass", "wireless",
    };

    /// <summary>The word before the device names somebody: not a role, a pronoun or a common word.</summary>
    private static bool IsSomebodysDevice(string match)
    {
        var end = match.IndexOfAny(['\'', '\u2019', ' ', '-']);
        var word = end < 0 ? match : match[..end];
        if (NotNames.Contains(word))
        {
            return false;
        }
        if (!(word.EndsWith('s') || word.EndsWith('S')))
        {
            return true;
        }
        var es = word.EndsWith("es", StringComparison.OrdinalIgnoreCase);
        return !NotNames.Contains(word[..^1]) && !(es && NotNames.Contains(word[..^2]));
    }

    /// <summary>The longest run of digits the national phone rule reads whole.</summary>
    public const int LongestDigitRunForPhone = 16;

    /// <summary>
    /// The text the national phone rule reads when the text has a run of more than 16 digits:
    /// every such run keeps its first 16 and its last digit, and the digits between become
    /// spaces, one character for one, so places stay the same. Without the bound, one unbroken
    /// run of eighty digits starting with 00 took the rule more than a second, near its
    /// timeout, as it tried every way of cutting the run into groups (F1b's review, R6-2). The
    /// last digit is kept so that the rule's check of the two characters before a number reads
    /// what it read before (L2's review, R1-2); a lone digit cannot start a number, which needs
    /// a 0 and another digit, or a bracket. NationalPhoneCandidates says why reading this text
    /// loses no number. A run of 32 digits or more, standing alone, still blocks as a hex run.
    /// </summary>
    public static string BoundDigitRuns(string text)
    {
        char[]? bounded = null;
        var run = 0;
        for (var i = 0; i < text.Length; i++)
        {
            if (char.IsAsciiDigit(text[i]))
            {
                run++;
                if (run > LongestDigitRunForPhone)
                {
                    bounded ??= text.ToCharArray();
                    bounded[i] = ' ';
                }
                continue;
            }
            if (run > LongestDigitRunForPhone)
            {
                bounded![i - 1] = text[i - 1];
            }
            run = 0;
        }
        if (run > LongestDigitRunForPhone)
        {
            bounded![^1] = text[^1];
        }
        return bounded == null ? text : new string(bounded);
    }

    /// <summary>
    /// The national phone rule's candidates. With no run of more than 16 digits this is the
    /// rule's own scan of the text, unchanged. With one, the rule reads BoundDigitRuns(text)
    /// and is asked for its match at every 0 and every opening bracket, not only where the
    /// scan would go on after the match before (L2's review, R2-1). The scan cannot be kept
    /// there: a bounded run changes where an earlier match ends, and so where the scan looks
    /// next, and a number it found before could be passed over.
    ///
    /// Why a number found before is still found at its place: the scan's match at a place is
    /// the rule's first way through from there, so take a kept match M from the unbounded text
    /// at place s. Every way through that reads the same characters in both texts goes the
    /// same way in both. One that reads a changed character has taken in the whole sixteen
    /// digits before it, and so every group of digits from s up to that run; if M reads no
    /// changed character it ends before that run, and a longer match whose groups start with
    /// M's is kept too, since IsNationalNumber looks only at the groups from the start. If M
    /// does read one, it is kept for the groups before its first long run (that run alone is
    /// more than fifteen digits), and the first way through the bounded text either ends
    /// before that run, after all those groups, or takes in its first sixteen digits and ends
    /// at the space after them. Either way the match at s is kept. Matches at places the scan
    /// skipped can add findings, which only blocks more: text with a long run can now block
    /// where it passed before, or give a second finding inside the first. A finding that takes
    /// in a long run ends at its sixteenth digit.
    ///
    /// Each place is a match of its own, and the rule's timeout holds for one match, so the
    /// places share one budget of the same length for the whole text (L2's review, R3-1): once
    /// it is spent, the next place throws the timeout, and the field reports check-timed-out
    /// as for any rule that could not finish. The field's phone rule then stops within that
    /// budget and one more place's own timeout.
    /// </summary>
    private static IEnumerable<Match> NationalPhoneCandidates(string text)
    {
        var bounded = BoundDigitRuns(text);
        if (string.Equals(bounded, text, StringComparison.Ordinal))
        {
            foreach (Match m in PhoneNational.Matches(text))
            {
                yield return m;
            }
            yield break;
        }
        var watch = System.Diagnostics.Stopwatch.StartNew();
        for (var i = 0; i < bounded.Length; i++)
        {
            if (bounded[i] is '0' or '(')
            {
                if (watch.Elapsed >= Timeout)
                {
                    throw new RegexMatchTimeoutException(bounded, PhoneNationalPattern, Timeout);
                }
                var m = PhoneNationalAt.Match(bounded, i);
                if (m.Success)
                {
                    yield return m;
                }
            }
        }
    }

    /// <summary>
    /// Where the national phone rule finds a number, as places and lengths: through
    /// NationalPhoneCandidates, or, with boundRuns false, through the rule's plain scan of the
    /// whole text as it was before any bound. The second is for the tests that compare them.
    /// </summary>
    public static IReadOnlyList<(int Index, int Length)> NationalPhoneNumbers(string text, bool boundRuns = true)
    {
        var candidates = boundRuns ? NationalPhoneCandidates(text) : PhoneNational.Matches(text);
        return candidates
            .Where(m => m.Length > 0 && IsNationalNumber(m.Value))
            .Select(m => (m.Index, m.Length))
            .ToList();
    }

    /// <summary>
    /// Ten or eleven digits after a 0, or eleven to fifteen after 00. A run that goes on past a
    /// number (020 7946 0958 07700 900123, 020 7946 0958 24 hours, 020 7946 0958 2026-12-08,
    /// 0044 20 7946 0958 24 hours) counts when its first groups, whole, add up to that many.
    /// </summary>
    private static bool IsNationalNumber(string candidate)
    {
        var international = candidate.TrimStart('(').StartsWith("00", StringComparison.Ordinal);
        bool InRange(int count) => international ? count is >= 11 and <= 15 : count is 10 or 11;
        if (InRange(candidate.Count(char.IsAsciiDigit)))
        {
            return true;
        }
        var before = 0;
        foreach (Match group in NationalGroup.Matches(candidate))
        {
            before += group.Length;
            if (InRange(before))
            {
                return true;
            }
        }
        return false;
    }

    private static readonly Regex NationalGroup = R(@"[0-9]+", C);

    private static bool IsDomainNotAllowed(string candidate)
    {
        var host = candidate.TrimEnd('.').ToLowerInvariant();
        var tld = host[(host.LastIndexOf('.') + 1)..];
        if (FileExtensions.Contains(tld))
        {
            return false;
        }
        return !AllowedDomains.Any(a => host == a || host.EndsWith("." + a, StringComparison.Ordinal));
    }

    private static bool IsIPv6(string candidate)
    {
        if (!candidate.Any(Uri.IsHexDigit))
        {
            return false;
        }
        return IPAddress.TryParse(candidate, out var address) && address.AddressFamily == AddressFamily.InterNetworkV6;
    }

    private static bool IsSerialShape(string candidate)
    {
        if (NotSerialPrefixes.Any(p => candidate.StartsWith(p, StringComparison.OrdinalIgnoreCase))
            || MicrosoftArticleId.IsMatch(candidate))
        {
            return false;
        }
        if (candidate.Count(char.IsAsciiDigit) < 2 || candidate.Count(char.IsAsciiLetter) < 2)
        {
            return false;
        }
        // In capitals the shape alone is enough. With lower case, words such as iPhone16 or
        // windows11 have it too, so letters and digits must alternate as a serial's do.
        return !candidate.Any(char.IsAsciiLetterLower) || DigitSwitches(candidate) >= 3;
    }

    /// <summary>A Knowledge Base article (KB5031234) or a Message Center post (MC1234567).</summary>
    private static readonly Regex MicrosoftArticleId = R(@"^(?:KB|MC)[0-9]{6,7}$", I);

    private const string UnusualSymbols = "!#$%&*=?^~|<>{}[]();\"'@`";

    /// <summary>
    /// Symbols that count as well in a token of eight or nine characters that already holds
    /// capitals, small letters and digits. Not the full stop, the hyphen or the slash, which
    /// such tokens in prose hold (macOS15.2, Win11-Pro, IPv4/IPv6).
    /// </summary>
    private const string ShortTokenSymbols = "_+\\,:";

    /// <summary>
    /// Short tokens of a password's shape that prose holds: an Apple hardware identifier
    /// (iPad13,1, Mac14,15, Watch6,18), a drive path (C:\Win11), a name and a version joined by
    /// an underscore (iOS_18.1), and a list of short codes split by slashes (24H2/25H2,
    /// E3/E5/F3). Looked at only for tokens of eight or nine characters.
    /// </summary>
    private static readonly Regex ShortProseToken = R(
        @"^(?:[A-Za-z]+[0-9]{1,3},[0-9]{1,3}|[A-Za-z]:\\[A-Za-z0-9._-]*|[A-Za-z]+_[0-9]+(?:\.[0-9]+)*|[A-Za-z0-9]{1,5}(?:/[A-Za-z0-9]{1,5})+)$", C);

    /// <summary>
    /// Letter pairs common in English words, taken from the prose in this project's documents
    /// (the pairs that make up 97 percent of all pairs there). A generated password is mostly
    /// pairs outside the list; a word, a name or an identifier mostly pairs inside it.
    /// </summary>
    private static readonly HashSet<string> CommonPairs = new(
        ("ab ac ad af ag ai ak al am an ap ar as at au av ay ba be bl bo br bu by ca cc ce ch ci ck cl co cr ct cu cy " +
         "da dd de di dm do ds du ea ec ed ee ef eg ei el em en ep eq er es et ev ew ex ey fa fe ff fi fo fr ft fu " +
         "ga ge gh gi gn gr gs ha he hi ho hr ht ia ic id ie if ig il im in io ip ir is it iv ix iz ka ke ki ks " +
         "la ld le li ll lo ls lt lu ly ma md me mi mm mo mp ms na nc nd ne nf ng ni nl nn no ns nt nu ny " +
         "oc od of og ok ol om on oo op or os ot ou ov ow pa pe ph pi pl po pp pr ps pt pu qu ra rc rd re rg ri rk " +
         "rm rn ro rr rs rt ru rv ry sa sc se sh si sk sl so sp ss st su sw ta tc te th ti tk tl to tr ts tt tu tw ty " +
         "ub ue ug ui ul um un up ur us ut va ve vi wa we wh wi wn wo wr ws xt yo ys za").Split(' '),
        StringComparer.Ordinal);

    /// <summary>
    /// A generated password, of whatever character classes. Two classes and a symbol a sentence
    /// rarely holds is enough. Otherwise the token must look random: at least half its letter
    /// pairs uncommon in English, letters and digits switching four times or more, or the case
    /// flipping on half its letter pairs with a third of them uncommon. A token of one class
    /// needs more of its pairs uncommon. Measured on random 14-character strings, about one in
    /// ten of mixed-case letters only, and about a third of one case only, still pass; and a
    /// Windows LAPS passphrase is ordinary words, so no shape tells it from prose. The README
    /// says so.
    ///
    /// A token of eight or nine characters is caught with the full mix of capitals, small
    /// letters, digits and a symbol, or with two kinds or more that look random by the same
    /// measures with lower thresholds. One kind alone is not looked at at that length.
    ///
    /// Windows LAPS, per Microsoft's "Configure policy settings for Windows LAPS"
    /// (https://learn.microsoft.com/windows-server/identity/laps/laps-management-policy-settings,
    /// PasswordLength and PasswordComplexity, read 2026-12-08): a password is 8 to 64 characters,
    /// 14 by default, of capitals (complexity 1), and small letters (2), and digits (3), and
    /// special characters (4, the default, and 5, with look-alike characters left out); 6 to 8
    /// are passphrases of 3 to 10 words. Microsoft does not list which special characters it
    /// uses, so the measurements draw from every ASCII symbol. That is why tokens of eight and
    /// nine characters are looked at here, and seven or fewer are not.
    /// </summary>
    private static bool IsPasswordShape(string token)
    {
        var sentence = token.Trim('.', ',', ';', ':', ')', '(', '"', '\'');
        // The token's own length decides whether it is looked at, so a password that starts
        // or ends with a bracket, a quote or a full stop is not trimmed below eight.
        if (token.Length < 8 || sentence.Contains("://", StringComparison.Ordinal))
        {
            return false;
        }
        // Markdown marks and a possessive are not part of the word.
        var t = sentence.Trim('.', ',', ';', ':', ')', '(', '"', '\'', '`', '*', '_', '[', ']', '<', '>', '!', '?', '~');
        if (t.EndsWith("'s", StringComparison.Ordinal) || t.EndsWith("\u2019s", StringComparison.Ordinal))
        {
            t = t[..^2];
        }
        var kinds = (t.Any(char.IsAsciiLetterUpper) ? 1 : 0) + (t.Any(char.IsAsciiLetterLower) ? 1 : 0)
            + (t.Any(char.IsAsciiDigit) ? 1 : 0);
        var symbol = t.Any(c => UnusualSymbols.Contains(c));
        var shortToken = sentence.Length < 10;
        if (shortToken && ShortProseToken.IsMatch(sentence))
        {
            return false;
        }
        if (shortToken && kinds == 3 && sentence.Any(c => (UnusualSymbols.Contains(c) || ShortTokenSymbols.Contains(c)) && c != '*' && c != '`'))
        {
            // Eight or nine characters with capitals, small letters, digits and a symbol. A
            // bracket at either end can be the password's own, so the symbol is looked for
            // before the Markdown trim; a Markdown emphasis or code mark is not counted.
            return true;
        }
        if (!shortToken && kinds >= 2 && symbol)
        {
            return true;
        }
        int pairs = 0, uncommon = 0, caseFlips = 0;
        for (var i = 1; i < t.Length; i++)
        {
            char a = t[i - 1], b = t[i];
            if (char.IsAsciiLetter(a) && char.IsAsciiLetter(b))
            {
                pairs++;
                if (!CommonPairs.Contains(string.Concat(char.ToLowerInvariant(a), char.ToLowerInvariant(b))))
                {
                    uncommon++;
                }
                if (char.IsAsciiLetterLower(a) != char.IsAsciiLetterLower(b))
                {
                    caseFlips++;
                }
            }
        }
        if (shortToken)
        {
            // Eight or nine characters without the full mix: two kinds of character at least,
            // and random looking by the same measures, with the thresholds set for a token
            // this short. One kind alone is not looked at: too many words have the shape.
            return kinds >= 2
                && ((pairs >= 3 && uncommon * 2 >= pairs + 1)
                    || DigitSwitches(t) >= 3
                    || (pairs >= 3 && caseFlips * 2 >= pairs + 1 && uncommon * 3 >= pairs));
        }
        if (kinds < 2)
        {
            return symbol
                ? pairs >= 4 && uncommon * 2 >= pairs
                : pairs >= 8 && uncommon * 10 >= pairs * 6;
        }
        return (pairs >= 4 && uncommon * 2 >= pairs)
            || DigitSwitches(t) >= 4
            || (pairs >= 6 && caseFlips * 2 >= pairs && uncommon * 3 >= pairs);
    }

    /// <summary>How many times a run of letters and digits switches between a letter and a digit.</summary>
    private static int DigitSwitches(string text)
    {
        var switches = 0;
        for (var i = 1; i < text.Length; i++)
        {
            if (char.IsAsciiLetterOrDigit(text[i]) && char.IsAsciiLetterOrDigit(text[i - 1])
                && char.IsAsciiDigit(text[i]) != char.IsAsciiDigit(text[i - 1]))
            {
                switches++;
            }
        }
        return switches;
    }

    private static bool IsBase64Shape(string run)
    {
        return run.Any(char.IsAsciiDigit) && run.Any(char.IsAsciiLetterUpper) && run.Any(char.IsAsciiLetterLower);
    }

    private static (int Line, int Column) LineAndColumn(string text, int index)
    {
        var line = 1;
        var lineStart = 0;
        for (var i = 0; i < index; i++)
        {
            if (text[i] == '\n')
            {
                line++;
                lineStart = i + 1;
            }
        }
        return (line, index - lineStart + 1);
    }
}
