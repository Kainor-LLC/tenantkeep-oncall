using System.Reflection;
using System.Runtime.CompilerServices;
using System.Text.Json;
using Microsoft.Azure.Functions.Worker;
using Microsoft.Extensions.Logging;

namespace Kainor.TenantKeep.Feedback.Tests;

/// <summary>
/// What host.json lets through to Application Insights (loop FS4). Without the worker's own
/// Application Insights package, a line the worker logs during a function's run reaches the host
/// under that function's user category, Function.{name}.User, and host.json's filter and
/// sampling decide whether it is kept. A line logged after the run has ended is dropped by the
/// host whatever this file says (feedback/README.md, What It Logs).
/// </summary>
public sealed class HostLoggingTests
{
    static JsonElement Logging([CallerFilePath] string here = "")
    {
        var path = Path.GetFullPath(Path.Combine(Path.GetDirectoryName(here)!, "..", "..", "host.json"));
        using var document = JsonDocument.Parse(File.ReadAllText(path));
        return document.RootElement.GetProperty("logging").Clone();
    }

    static string FunctionName(Type type, string method) =>
        type.GetMethod(method)!.GetCustomAttribute<FunctionAttribute>()!.Name;

    static bool BelowWarning(string level) =>
        level is "Information" or "Debug" or "Trace";

    [Fact]
    public void OnlyRetentionsAndTheWebhooksOwnLinesAreLetThroughAtInformation()
    {
        var levels = Logging().GetProperty("logLevel").EnumerateObject()
            .ToDictionary(p => p.Name, p => p.Value.GetString()!);

        Assert.Equal("Warning", levels["default"]);
        Assert.Equal("Warning", levels["Function"]);

        // The categories are the host's names for the two functions' user logs, read from the
        // functions' own attributes, so renaming a function without host.json fails here.
        var expected = new[]
        {
            "Function." + FunctionName(typeof(RetentionFunction), nameof(RetentionFunction.Run)) + ".User",
            "Function." + FunctionName(typeof(FeedbackFunction), nameof(FeedbackFunction.GitHubWebhook)) + ".User",
        };
        var open = levels.Where(l => BelowWarning(l.Value)).Select(l => l.Key).Order().ToArray();
        Assert.Equal(expected.Order().ToArray(), open);
        Assert.All(expected, category => Assert.Equal("Information", levels[category]));
    }

    /// <summary>Each line that reaches the provider, by its category and level.</summary>
    sealed class Lines : ILoggerProvider
    {
        public List<(string Category, LogLevel Level)> Seen { get; } = [];
        public ILogger CreateLogger(string categoryName) => new Line(this, categoryName);
        public void Dispose() { }

        sealed class Line(Lines lines, string category) : ILogger
        {
            public IDisposable? BeginScope<TState>(TState state) where TState : notnull => null;
            public bool IsEnabled(LogLevel logLevel) => true;
            public void Log<TState>(LogLevel logLevel, EventId eventId, TState state, Exception? exception, Func<TState, Exception?, string> formatter) =>
                lines.Seen.Add((category, logLevel));
        }
    }

    [Fact]
    public void TheWorkerLetsThroughRetentionsAndTheWebhooksInformationLinesAndNoOneElses()
    {
        // Loop FS4c, review note R2-4: Program.cs's filters run here as the worker runs them,
        // through ILogger<T> for each type, so a filter that no longer names its type's category
        // drops that type's count line and fails this test.
        var lines = new Lines();
        using (var factory = LoggerFactory.Create(logging =>
        {
            WorkerLogging.Configure(logging);
            logging.AddProvider(lines);
        }))
        {
            void Both<T>()
            {
                var log = factory.CreateLogger<T>();
                log.LogInformation("count line");
                log.LogWarning("warning");
            }
            Both<Retention>();
            Both<WebhookHandler>();
            Both<RecoveryHandler>();
            Both<FeedbackHandler>();
            Both<PushHandler>();
        }

        string Name<T>() => typeof(T).FullName!;
        Assert.Equal(
            new[]
            {
                (Name<Retention>(), LogLevel.Information), (Name<Retention>(), LogLevel.Warning),
                (Name<WebhookHandler>(), LogLevel.Information), (Name<WebhookHandler>(), LogLevel.Warning),
                (Name<RecoveryHandler>(), LogLevel.Warning),
                (Name<FeedbackHandler>(), LogLevel.Warning),
                (Name<PushHandler>(), LogLevel.Warning),
            },
            lines.Seen);
    }

    [Fact]
    public void SamplingNeverDropsATrace()
    {
        var sampling = Logging().GetProperty("applicationInsights").GetProperty("samplingSettings");

        // Sampling on keeps request volume down; traces (the warnings and the two count lines)
        // are excluded from it, so a once-a-day run line cannot be sampled away.
        if (!sampling.TryGetProperty("isEnabled", out var enabled) || !enabled.GetBoolean()) return;
        Assert.True(sampling.TryGetProperty("excludedTypes", out var excluded), "samplingSettings has no excludedTypes");
        var types = excluded.GetString()!.Split(';', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        Assert.Contains("Trace", types);
    }
}
