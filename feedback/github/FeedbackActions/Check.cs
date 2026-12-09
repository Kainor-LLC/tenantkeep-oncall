using System.Text.Json;
using System.Text.Json.Nodes;

namespace Kainor.TenantKeep.FeedbackActions;

/// <summary>One finding as the publish check reports it: where, what kind, and masked. Never the match.</summary>
public sealed record CheckFinding(string Kind, string? Label, string Field, int Line, int Column, string Masked);

/// <summary>The check's answer: clean, or findings, or an error that stopped it (a bad or empty patterns file, bad input).</summary>
public sealed record CheckOutcome(bool Clean, int PrivatePatterns, IReadOnlyList<CheckFinding> Findings, string? Error);

public interface IPublishCheck
{
    CheckOutcome Run(Candidate candidate, string? replyEmail);
}

/// <summary>
/// F1's check (feedback/publish-check), run in this process through its own command line, so
/// every rule of that command applies here unchanged: a patterns file with no pattern, or a bad
/// line, stops it. The private patterns file is required: the workflows never check without it.
/// </summary>
public sealed class PublishCheckRunner(string patternsPath) : IPublishCheck
{
    public CheckOutcome Run(Candidate candidate, string? replyEmail)
    {
        var input = new JsonObject { ["title"] = candidate.Title, ["body"] = candidate.Body };
        if (!string.IsNullOrWhiteSpace(replyEmail)) input["replyEmail"] = replyEmail;
        var output = new StringWriter();
        var code = Kainor.TenantKeep.PublishCheck.Program.Run(["--patterns", patternsPath], new StringReader(input.ToJsonString()), output);
        JsonNode? result;
        try
        {
            result = JsonNode.Parse(output.ToString());
        }
        catch (JsonException)
        {
            return new CheckOutcome(false, 0, [], "The check's answer could not be read.");
        }
        if (code == Kainor.TenantKeep.PublishCheck.Program.BadInput || result?["error"] is not null)
        {
            return new CheckOutcome(false, 0, [], result?["error"]?.GetValue<string>() ?? "The check could not run.");
        }
        var privatePatterns = result?["privatePatterns"]?.GetValue<int>() ?? 0;
        if (privatePatterns == 0)
        {
            return new CheckOutcome(false, 0, [], "The check ran without the private patterns.");
        }
        var findings = (result?["findings"] as JsonArray ?? []).Select(f => new CheckFinding(
            f!["kind"]!.GetValue<string>(),
            f["label"]?.GetValue<string>(),
            f["field"]!.GetValue<string>(),
            f["line"]!.GetValue<int>(),
            f["column"]!.GetValue<int>(),
            f["masked"]!.GetValue<string>())).ToList();
        var clean = code == Kainor.TenantKeep.PublishCheck.Program.Clean && findings.Count == 0 && result?["clean"]?.GetValue<bool>() == true;
        return new CheckOutcome(clean, privatePatterns, findings, null);
    }
}
