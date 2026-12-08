namespace Kainor.TenantKeep.PublishCheck;

/// <summary>
/// How a match is shown in a finding. The mask keeps at most the first and last character
/// and always puts a fixed run of five stars between them, so it gives away neither the
/// middle of the match nor its length. A match shorter than eight characters is all stars.
/// </summary>
public static class Masking
{
    public const string Stars = "*****";

    public static string Mask(string match)
    {
        if (match.Length < 8)
        {
            return Stars;
        }
        return match[0] + Stars + match[^1];
    }
}
