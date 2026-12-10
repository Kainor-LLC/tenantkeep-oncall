using System.Text.Json;
using Kainor.TenantKeep.PublishCheck;

namespace Kainor.TenantKeep.PublishCheck.Tests;

/// <summary>The command line end to end: input, patterns file, output and exit code.</summary>
public sealed class ProgramTests : IDisposable
{
    private readonly string _folder = Path.Combine(Path.GetTempPath(), "publish-check-" + Guid.NewGuid().ToString("N"));

    public ProgramTests() => Directory.CreateDirectory(_folder);

    public void Dispose() => Directory.Delete(_folder, recursive: true);

    private static (int Code, string Output) Run(string stdin, params string[] args)
    {
        var output = new StringWriter();
        var code = Program.Run(args, new StringReader(stdin), output);
        return (code, output.ToString());
    }

    private static string Input(string title, string body, string? replyEmail = null) =>
        JsonSerializer.Serialize(new { title, body, replyEmail });

    private string WriteFile(string name, string content)
    {
        var path = Path.Combine(_folder, name);
        File.WriteAllText(path, content);
        return path;
    }

    [Fact]
    public void CleanTextExitsZero()
    {
        var (code, output) = Run(Input("Pin tenants", "Let me pin the tenants I use most."));
        Assert.Equal(Program.Clean, code);
        using var json = JsonDocument.Parse(output);
        Assert.True(json.RootElement.GetProperty("clean").GetBoolean());
        Assert.Equal(0, json.RootElement.GetProperty("findings").GetArrayLength());
    }

    [Fact]
    public void FindingsExitOneAndTheOutputNeverHoldsTheMatch()
    {
        const string guid = "3f2b8c1e-7d4a-4e91-b6c2-0a9d5e8f1b37";
        const string email = "jordan.pike@northwindtraders.example";
        var (code, output) = Run(Input("Reveal fails", "tenant " + guid + ", reply to " + email, email));
        Assert.Equal(Program.Blocked, code);
        Assert.DoesNotContain(guid, output, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(email, output, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("northwindtraders", output, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("jordan", output, StringComparison.OrdinalIgnoreCase);

        using var json = JsonDocument.Parse(output);
        Assert.False(json.RootElement.GetProperty("clean").GetBoolean());
        var guidFinding = json.RootElement.GetProperty("findings").EnumerateArray()
            .Single(f => f.GetProperty("kind").GetString() == "guid");
        Assert.Equal("body", guidFinding.GetProperty("field").GetString());
        Assert.Equal(7, guidFinding.GetProperty("index").GetInt32());
        Assert.Equal(36, guidFinding.GetProperty("length").GetInt32());
        Assert.Equal("3*****7", guidFinding.GetProperty("masked").GetString());
    }

    [Fact]
    public void TheInputCanComeFromAFile()
    {
        var path = WriteFile("input.json", Input("Reveal fails", "from 192.0.2.44"));
        var (code, _) = Run("", "--input", path);
        Assert.Equal(Program.Blocked, code);
    }

    [Theory]
    [InlineData("not json")]
    [InlineData("[]")]
    [InlineData("{\"body\":\"no title\"}")]
    [InlineData("{\"title\":\"no body\"}")]
    [InlineData("{\"title\":\"  \",\"body\":\"empty title\"}")]
    [InlineData("{\"title\":\"t\",\"body\":\"b\",\"replyEmail\":42}")]
    [InlineData("{\"title\":\"t\",\"body\":\"b\",\"replyEmail\":\"no at sign\"}")]
    [InlineData("{\"title\":\"t\",\"body\":\"b\",\"replyEmail\":\"Jordan Pike <jordan@northwindtraders.example>\"}")]
    [InlineData("{\"title\":\"t\",\"body\":\"b\",\"replyEmail\":\"a@b@northwindtraders.example\"}")]
    [InlineData("{\"title\":\"t\",\"body\":\"from 192.0.2.44\",\"body\":\"fine\"}")]
    public void BadInputExitsTwo(string stdin)
    {
        var (code, output) = Run(stdin);
        Assert.Equal(Program.BadInput, code);
        using var json = JsonDocument.Parse(output);
        Assert.True(json.RootElement.TryGetProperty("error", out _));
    }

    [Fact]
    public void BadArgumentsAndMissingFilesExitTwo()
    {
        Assert.Equal(Program.BadInput, Run(Input("t", "b"), "--unknown").Code);
        Assert.Equal(Program.BadInput, Run(Input("t", "b"), "--patterns").Code);
        Assert.Equal(Program.BadInput, Run("", "--input", Path.Combine(_folder, "missing.json")).Code);
        Assert.Equal(Program.BadInput, Run(Input("t", "b"), "--patterns", Path.Combine(_folder, "missing.txt")).Code);
        Assert.Equal(Program.BadInput, Run("", "--input", "").Code);
        Assert.Equal(Program.BadInput, Run(Input("t", "b"), "--patterns", "").Code);
    }

    /// <summary>
    /// F1's review: with --patterns twice only the last file was used, so a body that only the
    /// first file's pattern matches came back clean. Each option is now refused when repeated.
    /// </summary>
    [Fact]
    public void AnOptionGivenTwiceExitsTwo()
    {
        var first = WriteFile("first.tsv", "Stand-in one\twoodgrove\n");
        var second = WriteFile("second.tsv", "Stand-in two\tnorthwind\n");
        var (code, output) = Run(Input("Pin tenants", "We bank with Woodgrove."), "--patterns", first, "--patterns", second);
        Assert.Equal(Program.BadInput, code);
        using (var json = JsonDocument.Parse(output))
        {
            Assert.True(json.RootElement.TryGetProperty("error", out _));
        }
        var input = WriteFile("input.json", Input("Pin tenants", "Let me pin tenants."));
        Assert.Equal(Program.BadInput, Run("", "--input", input, "--input", input).Code);
    }

    /// <summary>
    /// F1's review: a string holding a lone surrogate escape made the tool crash (exit 134)
    /// with an unhandled exception. It is bad input, exit 2, and the message quotes nothing.
    /// </summary>
    [Theory]
    [InlineData("title")]
    [InlineData("body")]
    [InlineData("replyEmail")]
    public void ALoneSurrogateExitsTwo(string key)
    {
        var lone = "a" + (char)92 + "ud800b";
        var fields = new Dictionary<string, string> { ["title"] = "\"t\"", ["body"] = "\"b\"", ["replyEmail"] = "null" };
        fields[key] = "\"" + lone + "\"";
        var stdin = "{" + string.Join(",", fields.Select(f => "\"" + f.Key + "\":" + f.Value)) + "}";
        var (code, output) = Run(stdin);
        Assert.Equal(Program.BadInput, code);
        using var json = JsonDocument.Parse(output);
        Assert.True(json.RootElement.TryGetProperty("error", out _));
    }

    /// <summary>A lone surrogate in a key name, beside a valid title and body, is bad input too, not a crash.</summary>
    [Fact]
    public void ALoneSurrogateInAKeyNameExitsTwo()
    {
        var lone = "a" + (char)92 + "ud800b";
        var (code, output) = Run("{\"" + lone + "\":\"x\",\"title\":\"t\",\"body\":\"b\"}");
        Assert.Equal(Program.BadInput, code);
        using var json = JsonDocument.Parse(output);
        Assert.True(json.RootElement.TryGetProperty("error", out _));
    }

    /// <summary>The README says key names are matched exactly: a key in another case is not read, so the title and body are missing.</summary>
    [Fact]
    public void KeysAreCaseSensitive()
    {
        Assert.Equal(Program.BadInput, Run("{\"Title\":\"t\",\"Body\":\"b\"}").Code);
    }

    [Theory]
    [InlineData("")]
    [InlineData("# only a comment\n\n   \n")]
    public void APatternsFileWithNoPatternExitsTwo(string content)
    {
        var patterns = WriteFile("empty.tsv", content);
        var (code, output) = Run(Input("About Woodgrove", "Clean otherwise."), "--patterns", patterns);
        Assert.Equal(Program.BadInput, code);
        using var json = JsonDocument.Parse(output);
        Assert.True(json.RootElement.TryGetProperty("error", out _));
    }

    [Fact]
    public void TheResultSaysHowManyPrivatePatternsWereApplied()
    {
        var (_, without) = Run(Input("Pin tenants", "Let me pin tenants."));
        using (var json = JsonDocument.Parse(without))
        {
            Assert.Equal(0, json.RootElement.GetProperty("privatePatterns").GetInt32());
        }
        var patterns = WriteFile("two.tsv", "Stand-in one\twoodgrove\nStand-in two\tnorthwind[[:space:]]+tower\n");
        var (code, with) = Run(Input("Pin tenants", "Let me pin tenants."), "--patterns", patterns);
        Assert.Equal(Program.Clean, code);
        using (var json = JsonDocument.Parse(with))
        {
            Assert.Equal(2, json.RootElement.GetProperty("privatePatterns").GetInt32());
        }
    }

    [Fact]
    public void ANullReplyEmailIsAccepted()
    {
        Assert.Equal(Program.Clean, Run("{\"title\":\"Pin tenants\",\"body\":\"Please.\",\"replyEmail\":null}").Code);
    }

    [Fact]
    public void ThePatternsFileBlocksOnItsPatterns()
    {
        var patterns = WriteFile("patterns.tsv", string.Join("\n",
            "# invented stand-ins for the private list",
            "",
            "Stand-in employer\twoodgrove[-_ ]?bank",
            "Stand-in spacing\twoodgrove[[:space:]]+tower"));

        var (code, output) = Run(Input("About Woodgrove-Bank", "Clean otherwise."), "--patterns", patterns);
        Assert.Equal(Program.Blocked, code);
        using var json = JsonDocument.Parse(output);
        var finding = Assert.Single(json.RootElement.GetProperty("findings").EnumerateArray());
        Assert.Equal("private-pattern", finding.GetProperty("kind").GetString());
        Assert.Equal("Stand-in employer", finding.GetProperty("label").GetString());
        Assert.Equal("title", finding.GetProperty("field").GetString());
        Assert.DoesNotContain("Woodgrove-Bank", output, StringComparison.OrdinalIgnoreCase);

        Assert.Equal(Program.Blocked, Run(Input("Pin tenants", "We met at WOODGROVE \t TOWER."), "--patterns", patterns).Code);
        Assert.Equal(Program.Clean, Run(Input("Pin tenants", "Let me pin tenants."), "--patterns", patterns).Code);
    }

    [Theory]
    [InlineData("no tab on this line")]
    [InlineData("\tpattern without a label")]
    [InlineData("label only\t")]
    [InlineData("bad regex\t(unclosed")]
    [InlineData("unknown class\tx[[:nothing:]]")]
    public void ABadPatternsFileExitsTwoWithoutQuotingIt(string line)
    {
        var patterns = WriteFile("bad.tsv", line);
        var (code, output) = Run(Input("t", "b"), "--patterns", patterns);
        Assert.Equal(Program.BadInput, code);
        var tab = line.IndexOf('\t');
        if (tab >= 0 && tab < line.Length - 1)
        {
            Assert.DoesNotContain(line[(tab + 1)..], output, StringComparison.Ordinal);
        }
    }
}
