using Microsoft.Azure.Functions.Worker;

namespace Kainor.TenantKeep.Feedback;

/// <summary>Once a day at 03:30 UTC, Retention: what the service keeps is deleted when its time is up.</summary>
public sealed class RetentionFunction(Retention retention)
{
    [Function("Retention")]
    public Task Run([TimerTrigger("0 30 3 * * *")] TimerInfo timer, CancellationToken cancel) => retention.RunAsync(cancel);
}
