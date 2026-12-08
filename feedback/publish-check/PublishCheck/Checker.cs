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
    private static readonly Regex Domain = R(@"(?<![A-Za-z0-9-])(?:[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\.)+[A-Za-z]{2,24}(?![A-Za-z0-9-])", I);
    private static readonly Regex Guid = R(@"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b", I);
    private static readonly Regex IPv4 = R(@"(?<![0-9.])(?:(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])\.){3}(?:25[0-5]|2[0-4][0-9]|1[0-9]{2}|[1-9]?[0-9])(?![0-9]|\.[0-9])", C);
    private static readonly Regex IPv6Candidate = R(@"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:[0-9A-Fa-f]{0,4}|(?:[0-9]{1,3}\.){3}[0-9]{1,3})(?![0-9A-Fa-f:])", C);
    private static readonly Regex Mac = R(@"\b[0-9a-f]{2}([:-])[0-9a-f]{2}(?:\1[0-9a-f]{2}){4}\b|\b[0-9a-f]{4}\.[0-9a-f]{4}\.[0-9a-f]{4}\b", I);
    private static readonly Regex PhoneNorthAmerica = R(@"(?<![\w+])(?:\+?1[\s.-]?)?(?:\([0-9]{3}\)|[0-9]{3})[\s.-]?[0-9]{3}[\s.-]?[0-9]{4}(?!\w)", C);
    private static readonly Regex PhoneInternational = R(@"(?<!\w)\+[0-9][0-9\s().-]{6,18}[0-9](?!\w)", C);
    private static readonly Regex WindowsDefaultName = R(@"\b(?i:DESKTOP|LAPTOP|WORKSTATION|WIN|PC|NB|WS)-(?:[A-Z0-9]{4,15}|(?=[A-Za-z]*[0-9])[A-Za-z0-9]{4,15})\b", C);
    private static readonly Regex PcSuffixName = R(@"\b[A-Z0-9][A-Z0-9-]{0,13}-PC\b", I);
    private static readonly Regex PrefixedName = R(@"\b[A-Z]{2,8}-(?=[A-Z]*[0-9])[A-Z0-9]{6,15}\b", I);
    private static readonly Regex PersonalAppleDevice = R(@"\b[A-Z][a-z]+(?:'|’)?s[- ](?:MacBook|iMac|iPhone|iPad|Mac)\b", C);
    /// <summary>
    /// The same in any case, when an apostrophe or a hyphen marks it as somebody's: jane's iphone,
    /// janes-macbook-pro. Contractions such as it's and that's are not names.
    /// </summary>
    private static readonly Regex PersonalAppleDeviceAnyCase = R(@"\b(?!(?:it|that|what|there|here|he|she|who|where|let)['’]s\b)[A-Z]+(?:['’]s[- ]|s-)(?:MacBook|iMac|iPhone|iPad|Mac)\b", I);
    private static readonly Regex SerialCandidate = R(@"\b[A-Z0-9]{7,14}\b", I);
    private static readonly Regex BitLockerKey = R(@"\b[0-9]{6}(?:[- ][0-9]{6}){7}\b", C);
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
    /// blocks. An extension that is also a domain ending (md, sh, py, zip and others) is left
    /// out on purpose: notes.md blocks as a domain, and Connor edits it.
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

    private static void CheckField(string field, string text, string? replyEmail,
        IReadOnlyList<PrivatePattern> privatePatterns, List<Finding> findings)
    {
        void Add(string kind, int index, int length, string? label = null)
        {
            var (line, column) = LineAndColumn(text, index);
            findings.Add(new Finding(kind, label, field, index, length, line, column,
                Masking.Mask(text.Substring(index, length))));
        }

        void Each(string kind, Regex regex, Func<Match, bool>? keep = null, string? label = null)
        {
            try
            {
                foreach (Match m in regex.Matches(text))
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
        Each("account-name", DownLevelLogon);
        Each("tenant-domain", TenantDomain);
        Each("domain", Domain, m => IsDomainNotAllowed(m.Value));
        Each("guid", Guid);
        Each("ipv4", IPv4);
        Each("ipv6", IPv6Candidate, m => IsIPv6(m.Value));
        Each("mac-address", Mac);
        Each("phone", PhoneNorthAmerica);
        Each("phone", PhoneInternational, m => m.Value.Count(char.IsAsciiDigit) >= 8);
        Each("device-name", WindowsDefaultName);
        Each("device-name", PcSuffixName);
        Each("device-name", PrefixedName);
        Each("device-name", PersonalAppleDevice);
        Each("device-name", PersonalAppleDeviceAnyCase);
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
            foreach (var (kind, value) in ReporterParts(replyEmail.Trim()))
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
        if (NotSerialPrefixes.Any(p => candidate.StartsWith(p, StringComparison.OrdinalIgnoreCase)))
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

    private const string UnusualSymbols = "!#$%&*=?^~|<>{}[]();\"'@`";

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
    /// </summary>
    private static bool IsPasswordShape(string token)
    {
        var sentence = token.Trim('.', ',', ';', ':', ')', '(', '"', '\'');
        if (sentence.Length < 8 || sentence.Contains("://", StringComparison.Ordinal))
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
        if (sentence.Length < 10)
        {
            // Eight or nine characters: too short for the letter-pair measures, so only the
            // full mix of capitals, small letters, digits and a symbol counts. A bracket at
            // either end can be the password's own, so the symbol is looked for before the
            // Markdown trim; a Markdown emphasis or code mark is not counted.
            return kinds == 3 && sentence.Any(c => UnusualSymbols.Contains(c) && c != '*' && c != '`');
        }
        if (kinds >= 2 && symbol)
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
