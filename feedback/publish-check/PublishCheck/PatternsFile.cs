using System.Text;
using System.Text.RegularExpressions;

namespace Kainor.TenantKeep.PublishCheck;

/// <summary>One pattern from the private patterns file, with the label it is reported under.</summary>
public sealed record PrivatePattern(string Label, Regex Regex);

/// <summary>
/// Reads the private patterns file. Its patterns are never in this repository: the publish
/// workflow passes the file at run time from the private repository.
///
/// The format, one pattern per line, UTF-8:
///
///     label TAB pattern
///
/// Blank lines and lines starting with # are skipped. A pattern is a POSIX extended regular
/// expression as grep -E reads it, matched without regard to case, as the private scanner
/// matches it (grep -iE). The bracket classes grep knows ([:space:], [:digit:] and the rest)
/// are translated for .NET; anything else is used as written.
/// </summary>
public static class PatternsFile
{
    public static readonly TimeSpan MatchTimeout = TimeSpan.FromSeconds(2);

    private static readonly Dictionary<string, string> PosixClasses = new()
    {
        ["alpha"] = "a-zA-Z",
        ["digit"] = "0-9",
        ["alnum"] = "a-zA-Z0-9",
        ["upper"] = "A-Z",
        ["lower"] = "a-z",
        ["xdigit"] = "0-9A-Fa-f",
        ["space"] = @"\s",
        ["blank"] = @" \t",
        ["punct"] = @"!-/:-@\[-`{-~",
        ["word"] = @"\w",
    };

    private static readonly Regex PosixClass = new(@"\[:([a-z]+):\]", RegexOptions.CultureInvariant);

    /// <summary>Parses the file's text. Throws <see cref="FormatException"/> on a bad line.</summary>
    public static IReadOnlyList<PrivatePattern> Parse(string text)
    {
        var patterns = new List<PrivatePattern>();
        var lines = text.Replace("\r\n", "\n").Split('\n');
        for (var i = 0; i < lines.Length; i++)
        {
            var line = lines[i];
            if (line.Trim().Length == 0 || line.TrimStart().StartsWith('#'))
            {
                continue;
            }
            var tab = line.IndexOf('\t');
            if (tab <= 0 || tab == line.Length - 1)
            {
                throw new FormatException($"Patterns file line {i + 1}: expected a label, a tab and a pattern.");
            }
            var label = line[..tab].Trim();
            var pattern = TranslatePosix(line[(tab + 1)..], i + 1);
            Regex regex;
            try
            {
                regex = new Regex(pattern,
                    RegexOptions.IgnoreCase | RegexOptions.CultureInvariant,
                    MatchTimeout);
            }
            catch (ArgumentException)
            {
                throw new FormatException($"Patterns file line {i + 1}: the pattern is not a valid regular expression.");
            }
            patterns.Add(new PrivatePattern(label, regex));
        }
        return patterns;
    }

    private static string TranslatePosix(string pattern, int lineNumber)
    {
        var result = new StringBuilder();
        var last = 0;
        foreach (Match m in PosixClass.Matches(pattern))
        {
            if (!PosixClasses.TryGetValue(m.Groups[1].Value, out var replacement))
            {
                throw new FormatException($"Patterns file line {lineNumber}: unknown bracket class.");
            }
            result.Append(pattern, last, m.Index - last).Append(replacement);
            last = m.Index + m.Length;
        }
        result.Append(pattern, last, pattern.Length - last);
        return result.ToString();
    }
}
