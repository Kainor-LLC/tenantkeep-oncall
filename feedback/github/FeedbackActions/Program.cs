using System.Text.Json;

namespace Kainor.TenantKeep.FeedbackActions;

/// <summary>
/// The command line the two workflows run:
///
///     TenantKeep.FeedbackActions publish --event FILE --patterns FILE
///     TenantKeep.FeedbackActions confirm --event FILE --patterns FILE
///     TenantKeep.FeedbackActions sync
///
/// FILE for --event is GitHub's event payload (GITHUB_EVENT_PATH) for an issue labelled publish
/// or publish-confirm; --patterns is the private patterns file (feedback/publish-check/README.md).
/// From the environment: GITHUB_TOKEN and GITHUB_REPOSITORY (the private repository, the
/// workflow's own token), PUBLIC_TOKEN and PUBLIC_REPOSITORY (for confirm and sync),
/// FEEDBACK_PROJECT_NUMBER (for sync, optional), GITHUB_API_URL (optional).
///
/// Exit 0 when the step did what it should, a refusal or a blocked result included; 1 when it
/// could not (the check could not run, GitHub failed); 2 for a bad command line or setting.
/// Nothing it prints holds a token or any of the issue's text.
/// </summary>
public static class Program
{
    public const int Done = 0;
    public const int Failed = 1;
    public const int BadUsage = 2;

    public static Task<int> Main(string[] args) =>
        RunAsync(args, Environment.GetEnvironmentVariable, new HttpClient(new HttpClientHandler { AllowAutoRedirect = false }), Console.Out);

    public static async Task<int> RunAsync(string[] args, Func<string, string?> env, HttpClient http, TextWriter output)
    {
        if (args.Length == 0)
        {
            output.WriteLine("Usage: TenantKeep.FeedbackActions publish|confirm --event FILE --patterns FILE, or sync");
            return BadUsage;
        }
        var command = args[0];
        string? eventPath = null;
        string? patternsPath = null;
        for (var i = 1; i < args.Length; i++)
        {
            switch (args[i])
            {
                case "--event" when i + 1 < args.Length:
                    eventPath = args[++i];
                    break;
                case "--patterns" when i + 1 < args.Length:
                    patternsPath = args[++i];
                    break;
                default:
                    output.WriteLine("Unknown argument.");
                    return BadUsage;
            }
        }

        var api = new Uri(env("GITHUB_API_URL") is { Length: > 0 } url ? url : "https://api.github.com/");
        var token = env("GITHUB_TOKEN");
        var repository = env("GITHUB_REPOSITORY");
        if (string.IsNullOrEmpty(token) || string.IsNullOrEmpty(repository))
        {
            output.WriteLine("GITHUB_TOKEN and GITHUB_REPOSITORY are needed.");
            return BadUsage;
        }
        IRepository privateRepository;
        IRepository? publicRepository = null;
        try
        {
            privateRepository = new GitHubRepository(http, api, token, repository);
            var publicToken = env("PUBLIC_TOKEN");
            var publicName = env("PUBLIC_REPOSITORY");
            if (command is "confirm" or "sync")
            {
                if (string.IsNullOrEmpty(publicToken) || string.IsNullOrEmpty(publicName))
                {
                    output.WriteLine("PUBLIC_TOKEN and PUBLIC_REPOSITORY are needed.");
                    return BadUsage;
                }
                publicRepository = new GitHubRepository(http, api, publicToken, publicName);
                if (string.Equals(publicRepository.FullName, privateRepository.FullName, StringComparison.OrdinalIgnoreCase))
                {
                    output.WriteLine("PUBLIC_REPOSITORY is the private repository.");
                    return BadUsage;
                }
            }
        }
        catch (ArgumentException)
        {
            output.WriteLine("A repository setting is not owner/name.");
            return BadUsage;
        }

        try
        {
            switch (command)
            {
                case "publish":
                case "confirm":
                {
                    if (eventPath is null || patternsPath is null)
                    {
                        output.WriteLine("publish and confirm need --event and --patterns.");
                        return BadUsage;
                    }
                    var expected = command == "publish" ? Comments.PublishLabel : Comments.ConfirmLabel;
                    var number = ReadEvent(File.ReadAllText(eventPath), expected);
                    if (number is null)
                    {
                        output.WriteLine("The event is not an issue labelled " + expected + ".");
                        return BadUsage;
                    }
                    var flow = new PublishFlow(privateRepository, publicRepository, new PublishCheckRunner(patternsPath), output);
                    if (command == "publish") await flow.PublishAsync(number.Value);
                    else await flow.ConfirmAsync(number.Value);
                    return Done;
                }
                case "sync":
                {
                    int? project = null;
                    if (env("FEEDBACK_PROJECT_NUMBER") is { Length: > 0 } text)
                    {
                        if (!int.TryParse(text, System.Globalization.NumberStyles.None, System.Globalization.CultureInfo.InvariantCulture, out var n) || n <= 0)
                        {
                            output.WriteLine("FEEDBACK_PROJECT_NUMBER is not a number.");
                            return BadUsage;
                        }
                        project = n;
                    }
                    var counts = await new StatusSync(privateRepository, publicRepository!, project, output).RunAsync();
                    return counts.Failed == 0 ? Done : Failed;
                }
                default:
                    output.WriteLine("Unknown command.");
                    return BadUsage;
            }
        }
        catch (GitHubException e)
        {
            output.WriteLine("GitHub failed: " + e.Message);
            return Failed;
        }
        catch (InvalidOperationException e)
        {
            output.WriteLine(e.Message);
            return Failed;
        }
        catch (Exception e) when (e is IOException or UnauthorizedAccessException)
        {
            output.WriteLine("The event file could not be read.");
            return BadUsage;
        }
    }

    /// <summary>The issue number from an issues event whose label is the expected one, or null.</summary>
    public static int? ReadEvent(string json, string expectedLabel)
    {
        try
        {
            using var document = JsonDocument.Parse(json);
            var root = document.RootElement;
            if (!root.TryGetProperty("action", out var action) || action.GetString() != "labeled") return null;
            if (!root.TryGetProperty("label", out var label) || !label.TryGetProperty("name", out var name) || name.GetString() != expectedLabel) return null;
            if (!root.TryGetProperty("issue", out var issue) || issue.TryGetProperty("pull_request", out _)) return null;
            return issue.TryGetProperty("number", out var number) && number.TryGetInt32(out var n) && n > 0 ? n : null;
        }
        catch (JsonException)
        {
            return null;
        }
    }
}
