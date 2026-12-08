using Kainor.TenantKeep.PublishCheck;

namespace Kainor.TenantKeep.PublishCheck.Tests;

/// <summary>
/// The corpus: invented but real-shaped samples, never real tenant data. Documentation ranges
/// are used where they exist (192.0.2.0/24, 2001:db8::/32, 555-01xx numbers, contoso and
/// fabrikam). Token-shaped samples are built at run time so that no credential-shaped string
/// sits in this public repository's source.
/// </summary>
public class CorpusTests
{
    private static IReadOnlyList<Finding> Body(string body, string? replyEmail = null) =>
        Checker.Check(new CheckInput("Report", body, replyEmail));

    private static string Wrap(string sample) =>
        "The reveal failed on Tuesday after the update. Details: " + sample + " and then the app closed.";

    public static TheoryData<string, string> Blocked()
    {
        var jwtHeader = "ey" + "JhbGciOiJSUzI1NiIsInR5cCI6IkpXVCJ9";
        var jwtPayload = "ey" + "JvaWQiOiJpbnZlbnRlZCIsInRpZCI6ImludmVudGVkIn0";
        var jwt = jwtHeader + "." + jwtPayload + "." + "c2lnbmF0dXJlLWludmVudGVkLWZvci10ZXN0cw";
        var base64 = "Qm9" + "ndXNLZXlNYXRlcmlhbDEyMzQ1Njc4OTBBQkNERUZHSElKSw" + "==";
        var hex = string.Concat(Enumerable.Repeat("9f3a", 10));
        var bitlocker = string.Join("-", Enumerable.Range(0, 8).Select(i => (123450 + i * 1111).ToString()));
        return new TheoryData<string, string>
        {
            { "email", "please write to jane.doe@contoso.com about it" },
            { "email", "signed in as admin@fabrikam" },
            { "account-name", @"the account CONTOSO\jdoe was locked" },
            { "tenant-domain", "our tenant is fabrikamlabs.onmicrosoft.com" },
            { "domain", "the portal at intranet.fabrikam.local would not load" },
            { "domain", "it worked for contoso.co.uk staff" },
            { "guid", "tenant 3f2b8c1e-7d4a-4e91-b6c2-0a9d5e8f1b37 failed" },
            { "ipv4", "from 192.0.2.44 on the guest network" },
            { "ipv6", "from 2001:db8:85a3::8a2e:370:7334 over IPv6" },
            { "ipv6", "address fe80::1ff:fe23:4567:890a" },
            { "mac-address", "adapter 00:00:5e:00:53:af" },
            { "mac-address", "adapter 00-00-5E-00-53-AF" },
            { "mac-address", "adapter 0000.5e00.53af" },
            { "phone", "call me on (212) 555-0147" },
            { "phone", "call me on 212-555-0147" },
            { "phone", "call me on +44 20 7946 0958" },
            { "device-name", "the device DESKTOP-7Q3K9ZT stopped" },
            { "device-name", "the device LAPTOP-AB12CD34 stopped" },
            { "device-name", "the device Jane-PC stopped" },
            { "device-name", "the device CONTOSO-5CG1234XYZ stopped" },
            { "device-name", "the device desktop-7q3k9zt stopped" },
            { "device-name", "the device Desktop-7q3k9zt stopped" },
            { "device-name", "the device contoso-5cg1234xyz stopped" },
            { "device-name", "on Janes-MacBook it stopped" },
            { "device-name", "on Jane's iPhone it stopped" },
            { "device-name", "the device jane-pc stopped" },
            { "device-name", "the device Jane-pc stopped" },
            { "device-name", "the device reception-pc stopped" },
            { "device-name", "on janes-macbook it stopped" },
            { "device-name", "on janes-macbook-pro it stopped" },
            { "device-name", "on jane’s iphone it stopped" },
            { "account-name", @"contoso\jdoe signed in" },
            { "account-name", @"Contoso\jdoe signed in" },
            { "serial-number", "serial C02XG2JHJG5H from the box" },
            { "serial-number", "service tag 5CD12K4 on the sticker" },
            { "serial-number", "serial c02xg2jhjg5h from the box" },
            { "serial-number", "adapter 00005e0053af" },
            { "bitlocker-key", "key " + bitlocker },
            { "bitlocker-key", "key " + bitlocker.Replace('-', ' ') },
            { "password", "the password Vq7#mK2!pL9xR4 did not work" },
            { "password", "the password Tz4kR8mW2qN6vB did not work" },
            { "password", "the password Vq#mK!pLxRjW&t did not work" },
            { "password", "the password Hx7mQpLwRt9ZkB did not work" },
            { "password", "the password Tz4kRmWqNvBxLp did not work" },
            { "password", "the password QwLkPzMvTrXnBd did not work" },
            { "password", "the password tz4kr8mw2qn6vb did not work" },
            { "password", "the password @7dPXYD[ did not work" },
            { "password", "the password K0iVk&?n9 did not work" },
            { "password", "the password Vq7#mK2!p did not work" },
            { "domain", "it worked for staff at northwind.finance" },
            { "domain", "it worked for staff at woodgrove.nyc" },
            { "domain", "it worked for staff at fabrikam.inc" },
            { "domain", "it worked for staff at northwind.legal" },
            { "domain", "it worked for staff at fabrikam.cc" },
            { "domain", "the notes are in notes.md" },
            { "url-with-query", "the link https://portal.example/devices?id=12&tenant=abc" },
            { "url-with-query", "the link https://entra.microsoft.com/#view/Users/UserDetails?source=mail" },
            { "url-with-query", "the link https://portal.microsoft.com/#access_code=abcdef" },
            { "url-with-query", "the link entra.microsoft.com/users?name=janedoe" },
            { "jwt", "token " + jwt },
            { "base64-run", "blob " + base64 },
            { "hex-run", "hash " + hex },
        };
    }

    [Theory]
    [MemberData(nameof(Blocked))]
    public void EachPatternIsCaught(string kind, string sample)
    {
        var findings = Body(Wrap(sample));
        Assert.Contains(findings, f => f.Kind == kind);
    }

    [Theory]
    [MemberData(nameof(Blocked))]
    public void TheMaskNeverHoldsTheMatch(string kind, string sample)
    {
        var text = Wrap(sample);
        foreach (var finding in Body(text).Where(f => f.Kind == kind))
        {
            var match = text.Substring(finding.Index, finding.Length);
            Assert.NotEqual(match, finding.Masked);
            if (match.Length >= 3)
            {
                Assert.DoesNotContain(match, finding.Masked, StringComparison.OrdinalIgnoreCase);
            }
            Assert.Contains(Masking.Stars, finding.Masked);
        }
    }

    public static TheoryData<string> Clean() => new()
    {
        "Feature request: let me pin the tenants I use most at the top of the switcher. Today I scroll past twelve every morning.",
        "Bug: after activating a PIM role, the role list still says Eligible until I pull down to refresh. iOS 27.1, app version 2.1 (20).",
        "Could the menu bar app show how long is left on an active role? A countdown next to the role name would be enough.",
        "The BitLocker reveal asks for Face ID twice when the app was in the background for more than a minute. Expected once.",
        "Sign-in triage shows AADSTS50076 for a user who already did MFA. The glossary line says what it means, but a link to learn.microsoft.com would help.",
        "Dark mode: the Secure Score chart labels are hard to read at the largest Dynamic Type size. See the docs at https://github.com/Kainor-LLC.",
        "Question: does the app support a second organization where I am a guest? I could not find it in Settings, App Lock or Help.",
        "When I open Conditional Access, the policy list loads, but Target Resources stays empty for policies with more than 10 apps. Version 2.0.13 on iPadOS 27.",
        "Please add a Message Center filter for Exchange and Teams only. SettingsView.swift probably needs a new section, happy to test a build.",
        "It works on this iPhone and on my Mac, but it's iPad-only for now and that's MacBook-specific? Shouldn't the iPhone app behave the same? Pro costs $9.99/mo. Windows11 laptops are fine.",
        "The MacBook-Pro and my iPhone16Pro both show it. Microsoft's docs at https://learn.microsoft.com/windows-server/identity/laps#overview say nothing. `retrieveMacOSManagedDeviceLocalAdminAccountDetail` returns 403 on Windows11 devices with a desktop-only policy.",
    };

    /// <summary>
    /// The Windows default-name rule on its own: WIN- with four characters is too short for the
    /// prefixed-name rule, so this fails if the default-name rule is taken out.
    /// </summary>
    [Theory]
    [InlineData("the device WIN-AB12 stopped")]
    [InlineData("the device win-ab12 stopped")]
    [InlineData("the device PC-7Q3K stopped")]
    public void WindowsDefaultNamesAreCaughtByTheirOwnRule(string sample)
    {
        var finding = Assert.Single(Body(sample));
        Assert.Equal("device-name", finding.Kind);
    }

    [Theory]
    [InlineData("a desktop-class app")]
    [InlineData("a laptop-friendly layout")]
    [InlineData("the win-back offer")]
    public void HyphenatedWordsAfterAWindowsPrefixPass(string sample)
    {
        Assert.Empty(Body(sample));
    }

    [Theory]
    [MemberData(nameof(Clean))]
    public void CleanReportsPass(string body)
    {
        var findings = Checker.Check(new CheckInput("Pinned tenants in the switcher", body, null));
        Assert.Empty(findings);
    }

    [Fact]
    public void TheReportersEmailItsDomainAndLocalPartAreCaught()
    {
        const string reply = "jordan.pike@northwindtraders.example";
        Assert.Contains(Body("Thanks, Jordan.Pike here", reply), f => f.Kind == "reporter-local-part");
        Assert.Contains(Body("from the northwindtraders.example team", reply), f => f.Kind == "reporter-domain");
        Assert.Contains(Body("we at Northwindtraders use it", reply), f => f.Kind == "reporter-domain");
        Assert.Contains(Body("regards, pike", reply), f => f.Kind == "reporter-local-part");
        Assert.Contains(Body("write to jordan.pike@northwindtraders.example", reply), f => f.Kind == "reporter-email");
    }

    [Fact]
    public void EveryLabelOfTheReportersDomainIsCaughtButNotTheHostOrEnding()
    {
        const string reply = "jane@mail.contoso.com";
        Assert.Contains(Body("we at contoso use it", reply), f => f.Kind == "reporter-domain");
        Assert.Contains(Body("we at Contoso use it", "jane@eu.mail.contoso.co.uk"), f => f.Kind == "reporter-domain");
        Assert.DoesNotContain(Body("the mail arrived", reply), f => f.Kind.StartsWith("reporter", StringComparison.Ordinal));
        Assert.DoesNotContain(Body("the com port", reply), f => f.Kind.StartsWith("reporter", StringComparison.Ordinal));
    }

    [Fact]
    public void TheReportersRoleWordsAreNotTreatedAsTheirName()
    {
        Assert.DoesNotContain(Body("As an admin I would like a countdown.", "admin.team@northwindtraders.example"),
            f => f.Kind.StartsWith("reporter", StringComparison.Ordinal));
    }

    [Fact]
    public void AllowListedDomainsPassButAddressesAtThemDoNot()
    {
        Assert.Empty(Body("See learn.microsoft.com and support.apple.com and tenantkeep.app and kainor.com."));
        Assert.Contains(Body("mail someone@microsoft.com"), f => f.Kind == "email");
        Assert.Contains(Body("see microsoft.com.contoso.net"), f => f.Kind == "domain");
    }

    [Fact]
    public void TheTitleIsCheckedAsWellAsTheBody()
    {
        var findings = Checker.Check(new CheckInput("Reveal fails on DESKTOP-7Q3K9ZT", "No details.", null));
        Assert.All(findings, f => Assert.Equal("title", f.Field));
        var finding = Assert.Single(findings, f => f.Kind == "device-name");
        Assert.Equal(16, finding.Index);
        Assert.Equal(1, finding.Line);
        Assert.Equal(17, finding.Column);
    }

    [Fact]
    public void PositionsCountLinesAndColumns()
    {
        var finding = Assert.Single(Body("First line.\nSecond line from 192.0.2.44."));
        Assert.Equal(2, finding.Line);
        Assert.Equal(18, finding.Column);
        Assert.Equal(29, finding.Index);
    }

    [Fact]
    public void MaskingShowsAtMostTheEndsAndHidesTheLength()
    {
        Assert.Equal("*****", Masking.Mask("jdoe"));
        Assert.Equal("*****", Masking.Mask("1234567"));
        Assert.Equal("D*****T", Masking.Mask("DESKTOP-7Q3K9ZT"));
        Assert.Equal(Masking.Mask("abcdefgh").Length, Masking.Mask(new string('a', 60)).Length);
    }
}
