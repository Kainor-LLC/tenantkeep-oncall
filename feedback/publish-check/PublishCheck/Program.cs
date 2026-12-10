using System.Text.Json;

namespace Kainor.TenantKeep.PublishCheck;

/// <summary>
/// The command line:
///
///     TenantKeep.PublishCheck [--input FILE] [--patterns FILE]
///
/// The input is JSON, from FILE or standard input:
///     { "title": "...", "body": "...", "replyEmail": "..." }
/// replyEmail is optional. The result is JSON on standard output. Exit 0 clean, 1 findings,
/// 2 bad input (the output is then { "error": "..." }, which never quotes the input).
/// </summary>
public static class Program
{
    public const int Clean = 0;
    public const int Blocked = 1;
    public const int BadInput = 2;

    private static readonly JsonSerializerOptions Json = new()
    {
        PropertyNamingPolicy = JsonNamingPolicy.CamelCase,
        DefaultIgnoreCondition = System.Text.Json.Serialization.JsonIgnoreCondition.WhenWritingNull,
    };

    public static int Main(string[] args) => Run(args, Console.In, Console.Out);

    public static int Run(string[] args, TextReader stdin, TextWriter stdout)
    {
        string? inputPath = null;
        string? patternsPath = null;
        for (var i = 0; i < args.Length; i++)
        {
            switch (args[i])
            {
                // Each option once: given twice, only the last was used, so a check could pass
                // with the private patterns of one file and not the other's.
                case "--input" when i + 1 < args.Length:
                    if (inputPath != null)
                    {
                        return Fail(stdout, "--input is given more than once.");
                    }
                    inputPath = args[++i];
                    break;
                case "--patterns" when i + 1 < args.Length:
                    if (patternsPath != null)
                    {
                        return Fail(stdout, "--patterns is given more than once.");
                    }
                    patternsPath = args[++i];
                    break;
                default:
                    return Fail(stdout, "Usage: TenantKeep.PublishCheck [--input FILE] [--patterns FILE]");
            }
        }

        string inputText;
        try
        {
            inputText = inputPath == null ? stdin.ReadToEnd() : File.ReadAllText(inputPath);
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
        {
            return Fail(stdout, "The input file could not be read.");
        }

        CheckInput input;
        try
        {
            input = ParseInput(inputText);
        }
        catch (FormatException e)
        {
            return Fail(stdout, e.Message);
        }

        IReadOnlyList<PrivatePattern> patterns = [];
        if (patternsPath != null)
        {
            try
            {
                patterns = PatternsFile.Parse(File.ReadAllText(patternsPath));
            }
            catch (Exception e) when (e is IOException or UnauthorizedAccessException or ArgumentException)
            {
                return Fail(stdout, "The patterns file could not be read.");
            }
            catch (FormatException e)
            {
                return Fail(stdout, e.Message);
            }
            if (patterns.Count == 0)
            {
                // An export that failed and left an empty file must not pass as a check with the private list.
                return Fail(stdout, "The patterns file holds no pattern.");
            }
        }

        var findings = Checker.Check(input, patterns);
        stdout.WriteLine(JsonSerializer.Serialize(new Result(findings.Count == 0, patterns.Count, findings), Json));
        return findings.Count == 0 ? Clean : Blocked;
    }

    public static CheckInput ParseInput(string json)
    {
        JsonDocument document;
        try
        {
            document = JsonDocument.Parse(json);
        }
        catch (JsonException)
        {
            throw new FormatException("The input is not valid JSON.");
        }
        using (document)
        {
            var root = document.RootElement;
            if (root.ValueKind != JsonValueKind.Object)
            {
                throw new FormatException("The input must be a JSON object.");
            }
            // The workflow publishes the strings it reads; a key given twice could make that a
            // different string from the one checked here.
            var names = new HashSet<string>(StringComparer.Ordinal);
            foreach (var property in root.EnumerateObject())
            {
                string name;
                try
                {
                    name = property.Name;
                }
                catch (InvalidOperationException)
                {
                    throw new FormatException("A key name is not valid text.");
                }
                if (!names.Add(name))
                {
                    throw new FormatException("The input gives a key more than once.");
                }
            }
            var title = RequiredString(root, "title");
            var body = RequiredString(root, "body");
            if (title.Trim().Length == 0)
            {
                throw new FormatException("The title is empty.");
            }
            string? replyEmail = null;
            if (root.TryGetProperty("replyEmail", out var reply) && reply.ValueKind != JsonValueKind.Null)
            {
                if (reply.ValueKind != JsonValueKind.String)
                {
                    throw new FormatException("replyEmail must be a string or null.");
                }
                replyEmail = ReadString(reply, "replyEmail");
                if (!string.IsNullOrWhiteSpace(replyEmail) && !IsPlainAddress(replyEmail.Trim()))
                {
                    throw new FormatException("replyEmail is not an email address.");
                }
            }
            return new CheckInput(title, body, replyEmail);
        }
    }

    /// <summary>One @ with something either side, and no spaces or angle brackets (no display name).</summary>
    private static bool IsPlainAddress(string address)
    {
        var at = address.IndexOf('@');
        return at > 0 && at == address.LastIndexOf('@') && at < address.Length - 1
            && !address.Any(c => char.IsWhiteSpace(c) || c == '<' || c == '>' || c == ',' || c == ';');
    }

    private static string RequiredString(JsonElement root, string name)
    {
        if (!root.TryGetProperty(name, out var value) || value.ValueKind != JsonValueKind.String)
        {
            throw new FormatException($"The input needs \"{name}\" as a string.");
        }
        return ReadString(value, name);
    }

    /// <summary>A string that is not valid UTF-16, such as a lone surrogate, is bad input, not a crash.</summary>
    private static string ReadString(JsonElement value, string name)
    {
        try
        {
            return value.GetString()!;
        }
        catch (InvalidOperationException)
        {
            throw new FormatException($"\"{name}\" is not valid text.");
        }
    }

    private static int Fail(TextWriter stdout, string message)
    {
        stdout.WriteLine(JsonSerializer.Serialize(new { error = message }, Json));
        return BadInput;
    }

    /// <summary>PrivatePatterns is how many patterns from the private file were applied: 0 when none was given.</summary>
    private sealed record Result(bool Clean, int PrivatePatterns, IReadOnlyList<Finding> Findings);
}
