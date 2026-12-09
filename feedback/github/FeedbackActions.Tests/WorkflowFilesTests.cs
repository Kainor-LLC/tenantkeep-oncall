using System.Text.RegularExpressions;

namespace Kainor.TenantKeep.FeedbackActions.Tests;

/// <summary>
/// Rules on the workflow files themselves, read as text. These do not run a workflow (nothing
/// here can); they hold the pinning and permission rules so an edit that breaks one fails here.
/// </summary>
public sealed partial class WorkflowFilesTests
{
    static readonly string[] Files = ["publish.yml", "status-sync.yml"];

    static string Read(string name) => File.ReadAllText(Path.Combine(AppContext.BaseDirectory, "Workflows", name));

    [GeneratedRegex(@"^\s*(?:-\s*)?uses:\s*(\S+)", RegexOptions.Multiline)]
    private static partial Regex Uses();

    [Theory]
    [InlineData("publish.yml")]
    [InlineData("status-sync.yml")]
    public void EveryActionIsGitHubsOwnPinnedByFullCommit(string file)
    {
        var uses = Uses().Matches(Read(file)).Select(m => m.Groups[1].Value).ToList();

        Assert.NotEmpty(uses);
        Assert.All(uses, u => Assert.Matches(@"^actions/(checkout|setup-dotnet)@[0-9a-f]{40}$", u));
    }

    [Theory]
    [InlineData("publish.yml")]
    [InlineData("status-sync.yml")]
    public void TheWorkflowGrantsNothingAndTheJobOnlyIssues(string file)
    {
        var text = Read(file);

        Assert.Matches(new Regex(@"^permissions: \{\}$", RegexOptions.Multiline), text);
        var granted = Regex.Matches(text, @"^      ([a-z-]+): (read|write)$", RegexOptions.Multiline).Select(m => m.Value.Trim()).ToList();
        Assert.Equal(["issues: write"], granted);
    }

    [Theory]
    [InlineData("publish.yml")]
    [InlineData("status-sync.yml")]
    public void NoEventValueIsWrittenIntoAShellLine(string file)
    {
        var lines = Read(file).Split('\n');
        var inRun = false;
        foreach (var line in lines)
        {
            if (Regex.IsMatch(line, @"^\s*run: \|")) { inRun = true; continue; }
            if (inRun && Regex.IsMatch(line, @"^\s{0,8}[-a-z]")) inRun = false;
            if (inRun || Regex.IsMatch(line, @"^\s*run: ")) Assert.DoesNotContain("${{", line);
        }
    }

    [Fact]
    public void TheScannerIsCheckedOutWithoutKeepingTheKey()
    {
        var text = Read("publish.yml");
        var scanner = text[text.IndexOf("repository: Kainor-LLC/LAPSlock-internal", StringComparison.Ordinal)..];
        scanner = scanner[..scanner.IndexOf("- name:", StringComparison.Ordinal)];

        Assert.Contains("ssh-key: ${{ secrets.SCANNER_DEPLOY_KEY }}", scanner);
        Assert.Contains("persist-credentials: false", scanner);
        Assert.Contains("sparse-checkout: scripts/pre-push-scan.sh", scanner);
    }
}
