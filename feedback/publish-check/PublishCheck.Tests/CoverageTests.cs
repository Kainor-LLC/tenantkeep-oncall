using Kainor.TenantKeep.PublishCheck;

namespace Kainor.TenantKeep.PublishCheck.Tests;

/// <summary>
/// The gaps F1's reviews left (F1b): shapes that got through, and harmless text that was
/// blocked. Invented samples only; random passwords are made at run time from a fixed seed.
/// </summary>
public class CoverageTests
{
    private static IReadOnlyList<Finding> Body(string body, string? replyEmail = null) =>
        Checker.Check(new CheckInput("Report", body, replyEmail));

    private static string Wrap(string sample) =>
        "The reveal failed on Tuesday after the update. Details: " + sample + " and then the app closed.";

    [Theory]
    [InlineData("home-folder", "the log at /Users/jsmith/Library/Logs/TenantKeep/menubar.log")]
    [InlineData("home-folder", "the log at /users/jsmith/Desktop")]
    [InlineData("home-folder", "copied to ~jsmith/Desktop first")]
    [InlineData("home-folder", "the folder ~jsmith on the Mac")]
    [InlineData("device-name", "the device NYC-LT-0042 stopped")]
    [InlineData("device-name", "the device lon1-ws-012 stopped")]
    [InlineData("device-name", "on janes iphone it stopped")]
    [InlineData("device-name", "on jane's macbook pro it stopped")]
    [InlineData("device-name", "on Chris's iPad it stopped")]
    [InlineData("domain", "it worked for staff at contoso.xn--p1ai")]
    [InlineData("domain", "it worked for staff at mail.xn--fiqs8s")]
    [InlineData("phone", "call me on 020 7946 0958")]
    [InlineData("phone", "call me on (020) 7946 0958")]
    [InlineData("phone", "call me on 07700 900123")]
    [InlineData("phone", "call me on 01632 960 001")]
    [InlineData("phone", "call me on 00 44 20 7946 0958")]
    [InlineData("home-folder", "the log at /System/Volumes/Data/Users/jsmith/Library/Logs")]
    [InlineData("home-folder", "the log at /Volumes/Data/Users/jsmith/Library")]
    [InlineData("home-folder", "crash in /Volumes/Macintosh HD/Users/jsmith/Library")]
    [InlineData("home-folder", "crash in Macintosh HD/Users/jsmith/Library")]
    [InlineData("home-folder", "GET /users/delta returned 403")]
    [InlineData("phone", "call me on 07700900123")]
    [InlineData("phone", "call me on 02079460958")]
    [InlineData("phone", "call me on 030 12345678")]
    [InlineData("phone", "call me on 0171 1234567")]
    [InlineData("phone", "call me on 020.7946.0958")]
    [InlineData("phone", "call me on 089/1234567")]
    [InlineData("phone", "call me on 020 7946 0958.")]
    [InlineData("device-name", "on janes iPhone it stopped")]
    [InlineData("device-name", "Janes iphone stopped syncing")]
    [InlineData("device-name", "on JANES IPHONE it stopped")]
    [InlineData("device-name", "the device NYC-KIOSK-01 stopped")]
    [InlineData("device-name", "the device HQ-TABLET-07 stopped")]
    [InlineData("device-name", "the device NYC-LAPTOP-042 stopped")]
    [InlineData("device-name", "the device NYC_LT_0042 stopped")]
    [InlineData("phone", "call me on 020 7946 0958 9am to 5pm")]
    [InlineData("phone", "ring 01632 960001 5pm")]
    [InlineData("phone", "my mobile is 07700 900123 2nd choice")]
    [InlineData("phone", "phone 0161 496 0123 3 times")]
    [InlineData("phone", "call 020 7946 0958 07700 900123")]
    [InlineData("phone", "call 020 7946 0958 0161 496 0123")]
    [InlineData("home-folder", "the log at /Volumes/beta/Users/jsmith/Library")]
    [InlineData("phone", "call me on 020 7946 0958 10am to 4pm")]
    [InlineData("phone", "call me on 020 7946 0958 24 hours a day")]
    [InlineData("phone", "ring 01632 960001 12 noon")]
    [InlineData("phone", "my number is 020 7946 0958 2026-12-08")]
    [InlineData("phone", "call 020 7946 0958 07700 900123 01632 960001")]
    [InlineData("phone", "call 0044 20 7946 0958 24 hours a day")]
    [InlineData("phone", "call 00 44 20 7946 0958 24 hours")]
    [InlineData("phone", "call 0044 7700 900123 24 hours a day")]
    [InlineData("phone", "call 0044 7700 900123 12 noon")]
    [InlineData("phone", "call 00442079460958 24 hours")]
    [InlineData("phone", "call 0044 20 7946 0958 020 7946 0958")]
    [InlineData("phone", "call 0044 20 7946 0958 0044 7700 900123")]
    [InlineData("phone", "call 0033 1 23 45 67 89")]
    [InlineData("phone", "call 00 33 1 23 45 67 89")]
    [InlineData("phone", "call 0033 6 12 34 56 78")]
    [InlineData("phone", "call 0031 6 12345678")]
    [InlineData("phone", "call 00 31 6 12345678")]
    [InlineData("phone", "call 00353 1 234 5678")]
    [InlineData("phone", "call 0032 2 123 45 67")]
    [InlineData("phone", "call 0046 8 123 456 78")]
    [InlineData("phone", "call 0043 1 2345678")]
    [InlineData("phone", "call 0061 2 9374 4000")]
    [InlineData("phone", "call 0061 4 1234 5678")]
    [InlineData("phone", "call 0033 1.23.45.67.89")]
    [InlineData("phone", "call 0033-1-23-45-67-89")]
    [InlineData("phone", "call 0044 20 7946 0958-9")]
    [InlineData("phone", "call (0033) 1 23 45 67 89")]
    public void ShapesThatGotThroughAreCaught(string kind, string sample)
    {
        Assert.Contains(Body(Wrap(sample)), f => f.Kind == kind);
    }

    [Theory]
    [InlineData("  ")]
    [InlineData(" - ")]
    [InlineData(".")]
    [InlineData("")]
    [InlineData("\n")]
    [InlineData("_")]
    [InlineData("\u2013")]
    [InlineData(", ")]
    [InlineData(",")]
    [InlineData("    ")]
    [InlineData("\n    ")]
    [InlineData("\n> ")]
    [InlineData(" | ")]
    [InlineData(" -- ")]
    [InlineData("\u2212")]
    public void BitLockerKeysWithAnySeparatorAreCaught(string separator)
    {
        var groups = Enumerable.Range(0, 8).Select(i => (123450 + i * 1111).ToString()).ToArray();
        Assert.Contains(Body(Wrap(string.Join(separator, groups))), f => f.Kind == "bitlocker-key");
    }

    [Fact]
    public void BitLockerKeysWithMixedSeparatorsAreCaught()
    {
        var groups = Enumerable.Range(0, 8).Select(i => (123450 + i * 1111).ToString()).ToArray();
        var key = groups[0] + "-" + groups[1] + "  " + groups[2] + "." + groups[3] + " - " + groups[4]
            + groups[5] + "\n" + groups[6] + "/" + groups[7];
        Assert.Contains(Body(Wrap(key)), f => f.Kind == "bitlocker-key");
    }

    [Theory]
    [InlineData("the folder /Users/Shared/TenantKeep")]
    [InlineData("the folder ~/Library/Logs")]
    [InlineData("this is ~~struck out~~ text")]
    [InlineData("it took ~5 minutes")]
    [InlineData("it works on this iphone and this mac")]
    [InlineData("it supports iPad and Mac")]
    [InlineData("it was the user's iPhone")]
    [InlineData("User's iPhone was the one")]
    [InlineData("the users iphone was fine")]
    [InlineData("the admin's MacBook was fine")]
    [InlineData("version 2.0.13 build 0 1234")]
    [InlineData("on 07 12 2026 it failed")]
    [InlineData("ids 00 01 02 03 04")]
    [InlineData("time 00 00 00 on 2026 12 08")]
    [InlineData("build 2.0 (13) 0 errors 12 warnings")]
    [InlineData("codes 00 11 22 33")]
    [InlineData("ids 001 002 003")]
    [InlineData("seq 0000000000000001 done")]
    [InlineData("at 2026-12-08 00:15:02 it failed")]
    [InlineData("error 0x80070005 at 00:02:03")]
    public void HarmlessNearMissesPass(string sample)
    {
        Assert.Empty(Body(sample));
    }

    [Theory]
    [InlineData("It needs User.Read.All and nothing else.")]
    [InlineData("It needs DeviceManagementManagedDevices.PrivilegedOperations.All for the Mac.")]
    [InlineData("It needs RoleAssignmentSchedule.ReadWrite.Directory to activate.")]
    [InlineData("It needs Mail.Send and User.ReadBasic.All.")]
    [InlineData("The update KB5031234 broke it, see MC1234567.")]
    [InlineData("It runs on a mini-pc and a Mini-PC.")]
    [InlineData(@"The log is in AppData\Local\Microsoft.")]
    [InlineData(@"It writes to Windows\System32 on the device.")]
    [InlineData("It was the user's iPhone.")]
    [InlineData(@"The log is in AppData\Local.")]
    [InlineData(@"It is under Windows\System32.")]
    [InlineData("Device: iPad13,1")]
    [InlineData("Device: iPad14,3")]
    [InlineData("Device: iPad13,16")]
    [InlineData("Device: iPad16,3 (Simulator)")]
    [InlineData("Device: Mac14,15")]
    [InlineData("Device: Mac16,10")]
    [InlineData("Device: Watch6,18")]
    [InlineData(@"It was on C:\Win11 first.")]
    [InlineData("It was on iOS_18.1 first.")]
    [InlineData("It was on 24H2/25H2 both.")]
    [InlineData("It needs E3/E5/F3 licences.")]
    [InlineData("It needs IPv4/IPv6 both.")]
    [InlineData("It supports iPad and Mac.")]
    [InlineData("It supports ipad and mac.")]
    [InlineData("Supports iPad and Mac.")]
    [InlineData("It works iphone side.")]
    [InlineData("It was the kids ipad.")]
    [InlineData("It crashes iPad apps.")]
    [InlineData("It calls GET https://graph.microsoft.com/v1.0/users/delta first.")]
    [InlineData("It calls GET /v1.0/users/delta and /beta/users/delta first.")]
    [InlineData("It is the iOS iPhone app and the macOS Mac app.")]
    [InlineData("It runs on iPadOS iPad and watchOS Watch.")]
    [InlineData("It is fine on my devices iPhone and iPad, both apps Mac and iPhone.")]
    [InlineData("On 07 12 2026 9 devices failed.")]
    public void HarmlessTextIsNotBlocked(string body)
    {
        Assert.Empty(Body(body));
    }

    [Theory]
    [InlineData("domain", "it needs user.read.all")]
    [InlineData("domain", "staff at Contoso.Directory")]
    [InlineData("account-name", @"the path C:\Users\jsmith\AppData\Local")]
    [InlineData("device-name", "the device reception-pc stopped")]
    [InlineData("serial-number", "serial KB50312XYZ from the box")]
    [InlineData("account-name", @"it signed in as Users\jsmith.")]
    [InlineData("password", "the password iPad13,1x did not work")]
    [InlineData("password", "the password C:Wq7#zP did not work")]
    [InlineData("device-name", "on Jane's iPhone it stopped")]
    public void TheAllowListsStayNarrow(string kind, string sample)
    {
        Assert.Contains(Body(Wrap(sample)), f => f.Kind == kind);
    }

    /// <summary>The harmless text the README says still blocks, so the README stays true.</summary>
    [Theory]
    [InlineData("home-folder", "it does ~half of them")]
    [InlineData("device-name", "it uses AES-GCM-256 for it")]
    [InlineData("device-name", "it returned status_code_403 again")]
    [InlineData("device-name", "it went to IT-Support-01 again")]
    [InlineData("phone", "the ids 01 02 03 04 05 were wrong")]
    [InlineData("phone", "on 07/12/2026 14 devices failed")]
    [InlineData("phone", "the counts 01234 56789 01234 56789 here")]
    [InlineData("phone", "on 07 12 2026 10 30 devices failed")]
    [InlineData("phone", "ticket 0012345678")]
    [InlineData("phone", "ids 0001 0002 0003 0004")]
    [InlineData("phone", "port 0080 8080 0443 4443")]
    [InlineData("home-folder", "see https://learn.microsoft.com/graph/api/resources/users/overview for it")]
    [InlineData("home-folder", "it is for admins/users/guests only")]
    [InlineData("device-name", "it checks iPad first")]
    [InlineData("device-name", "it needs TLS iPhone support")]
    public void DocumentedFalseAlarmsStillBlock(string kind, string sample)
    {
        Assert.Contains(Body(sample), f => f.Kind == kind);
    }

    /// <summary>What the README says still gets through, so the README stays true.</summary>
    [Theory]
    [InlineData("call 020 7946 0958-9 after lunch")]
    [InlineData("desk 01 020 7946 0958 today")]
    [InlineData("at 09:05 020 7946 0958 today")]
    [InlineData("call 0800 1 111 111 today")]
    [InlineData("call 0 20 7946 0958 today")]
    [InlineData("call 0044 (0)20 7946 0958 today")]
    [InlineData("call 0033 (0)1 23 45 67 89 today")]
    [InlineData("row 0001 1 07700900123")]
    public void DocumentedMissesStillPass(string sample)
    {
        Assert.Empty(Body(sample));
    }

    /// <summary>
    /// F1b's review, R6-2: an unbroken run of eighty digits starting with 00 took the national
    /// phone rule more than a second, and twenty of them in one body ran it past its timeout,
    /// so it reported check-timed-out and nothing else for the field. The rule now reads each
    /// run of digits only to its sixteenth digit: a phone number after the runs is still
    /// found, in its place, and nothing times out.
    /// </summary>
    [Fact]
    public void LongRunsOfDigitsDoNotStallThePhoneRule()
    {
        var run = "id 00" + new string('0', 80) + " end. ";
        var body = string.Concat(Enumerable.Repeat(run, 20)) + "call me on 07700 900123";
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var findings = Body(body);
        watch.Stop();

        Assert.DoesNotContain(findings, f => f.Kind == "check-timed-out");
        var phone = Assert.Single(findings, f => f.Kind == "phone");
        Assert.Equal(body.IndexOf("07700", StringComparison.Ordinal), phone.Index);
        Assert.Equal("07700 900123".Length, phone.Length);
        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(1), $"the check took {watch.Elapsed}");
    }

    /// <summary>
    /// L2's review, R3-1: with a run of more than 16 digits the national phone rule is asked
    /// for a match at every 0 and bracket, each with its own timeout. This body, under the
    /// service's 20,000-character limit, kept the rule busy for about twelve seconds and came
    /// back clean. The places now share one budget, so the field finishes near the rule's
    /// timeout and says it could not finish, or finds nothing.
    /// </summary>
    [Fact]
    public void ManyPlacesAfterALongRunShareOneTimeBudget()
    {
        var unit = "(00) " + string.Join("/", Enumerable.Repeat(new string('0', 16), 7)) + ": ";
        var body = "id 123456789012345678 " + string.Concat(Enumerable.Repeat(unit, (19_897 - 22) / unit.Length));
        Assert.True(body.Length <= 20_000);
        var watch = System.Diagnostics.Stopwatch.StartNew();
        var findings = Body(body);
        watch.Stop();

        Assert.True(watch.Elapsed < TimeSpan.FromSeconds(5), $"the check took {watch.Elapsed}");
        Assert.True(
            findings.Any(f => f.Kind == "check-timed-out" && f.Label == "phone")
                || !findings.Any(f => f.Kind == "phone"),
            "a phone finding with no timeout");
    }

    /// <summary>
    /// L2's review, R3-2, and the README's miss list: a number straight after a short number
    /// that starts with 0 is missed, but caught when the text also holds a run of more than
    /// 16 digits.
    /// </summary>
    [Fact]
    public void AListedMissIsCaughtWhenTheTextHasALongRun()
    {
        Assert.DoesNotContain(Body("desk 01 020 7946 0958"), f => f.Kind == "phone");
        Assert.Contains(Body("id 123456789012345678 desk 01 020 7946 0958"), f => f.Kind == "phone");
    }

    /// <summary>
    /// The bound keeps the last digit of a long run, so a number straight after it and a . or
    /// / is not read as starting at its 0, as before the bound (L2's review, R1-2).
    /// </summary>
    [Theory]
    [InlineData("value 12164842865199730.05060470081 seen")]
    [InlineData("value 12164842865199730/05060470081 seen")]
    [InlineData("total 12345678901234567.0012345678901 units")]
    [InlineData("value 12164842865199730.0506 047 0081 seen")]
    public void ANumberStraightAfterALongRunAndADotOrSlashStillPasses(string text)
    {
        Assert.DoesNotContain(Body(text), f => f.Kind == "phone");
    }

    /// <summary>
    /// L2's review, R2-1: a bound that kept the scan let a long run move where an earlier match
    /// ended, and the scan then passed over a number it had caught before the bound. Each of
    /// these blocked before any bound, and blocks again, at the same place.
    /// </summary>
    [Theory]
    [InlineData("ref 012345678901234567.020 7946 0958 07700 900123", "07700 900123")]
    [InlineData("ref 012345678901234567/020 7946 0958 07700 900123", "07700 900123")]
    [InlineData("log 0162300543112010200602.020 7946 0958 07700900123", "07700900123")]
    [InlineData("n 096000743000376205 07300943500900000 05060470081", "05060470081")]
    [InlineData("ref 30227995080790004/0163 07700900123", "07700900123")]
    public void ANumberAfterALongRunAndAnotherNumberIsStillCaught(string text, string number)
    {
        var phone = Assert.Single(Body(text), f => f.Kind == "phone");
        Assert.Equal(text.IndexOf(number, StringComparison.Ordinal), phone.Index);
        Assert.Equal(number.Length, phone.Length);
    }

    /// <summary>
    /// L2's review, R2-1: the national phone rule on bounded text against the same rule's
    /// plain scan of the text as it was, over generated text with runs short enough for the
    /// plain scan to finish. Every number the plain scan keeps is kept at the same place; text
    /// with no run of more than 16 digits gives exactly what it gave.
    /// </summary>
    [Fact]
    public void TheBoundLosesNoNumberThePlainScanFound()
    {
        var random = new Random(20261210);
        string Digits(int count, string start)
        {
            var digits = new System.Text.StringBuilder(start);
            while (digits.Length < count)
            {
                digits.Append((char)('0' + random.Next(10)));
            }
            return digits.ToString();
        }
        string[] planted = ["07700 900123", "020 7946 0958", "07700900123", "0044 20 7946 0958", "(020) 7946 0958", "0033 1 23 45 67 89", "089/1234567"];
        string[] between = [" ", " ", ".", "/", "-", ":", " (", ") ", " x ", ", ", "  "];
        string Piece() => random.Next(8) switch
        {
            0 or 1 => Digits(17 + random.Next(8), random.Next(3) switch { 0 => "00", 1 => "0", _ => "" }),
            2 or 3 => planted[random.Next(planted.Length)],
            4 or 5 => Digits(1 + random.Next(5), random.Next(2) == 0 ? "0" : ""),
            6 => Digits(6 + random.Next(10), "0"),
            _ => random.Next(2) == 0 ? "ref" : "id",
        };

        var withLongRun = 0;
        for (var n = 0; n < 6000; n++)
        {
            var text = new System.Text.StringBuilder(Piece());
            var pieces = 2 + random.Next(6);
            for (var p = 1; p < pieces; p++)
            {
                text.Append(between[random.Next(between.Length)]).Append(Piece());
            }
            var sample = text.ToString();
            var before = Checker.NationalPhoneNumbers(sample, boundRuns: false);
            var now = Checker.NationalPhoneNumbers(sample);
            if (Checker.BoundDigitRuns(sample) == sample)
            {
                Assert.Equal(before, now);
                continue;
            }
            withLongRun++;
            foreach (var (index, _) in before)
            {
                Assert.True(now.Any(f => f.Index == index), $"lost the number at {index} in: {sample}");
            }
        }
        Assert.True(withLongRun > 3000, $"only {withLongRun} samples had a long run");
    }

    [Fact]
    public void DigitRunsAreBoundedForThePhoneRuleOneCharacterForOne()
    {
        var text = "a " + new string('1', 20) + " b 0123456789012345";
        var bounded = Checker.BoundDigitRuns(text);
        Assert.Equal(text.Length, bounded.Length);
        Assert.Equal("a " + new string('1', 16) + "   1 b 0123456789012345", bounded);
        Assert.Equal(new string('2', 16) + "  2", Checker.BoundDigitRuns(new string('2', 19)));
        const string seventeen = "x 12345678901234567.";
        Assert.Equal(seventeen, Checker.BoundDigitRuns(seventeen));
        const string plain = "call 020 7946 0958";
        Assert.Same(plain, Checker.BoundDigitRuns(plain));
    }

    /// <summary>
    /// What the README says of a name at .read, the one operation word that is also a
    /// top-level domain: capitalized, it passes as a permission; in lower case it blocks.
    /// </summary>
    [Fact]
    public void ANameAtReadPassesOnlyWhenWrittenAsAPermission()
    {
        Assert.Empty(Body("staff at Contoso.Read use it"));
        Assert.Contains(Body("staff at contoso.read use it"), f => f.Kind == "domain");
    }

    [Fact]
    public void FullWidthTextIsFoldedBeforeMatchingAndPlacesStayTheSame()
    {
        var device = "ＤＥＳＫＴＯＰ－７Ｑ３Ｋ９ＺＴ";
        var text = "the device " + device + " stopped";
        var finding = Assert.Single(Body(text), f => f.Kind == "device-name");
        Assert.Equal(11, finding.Index);
        Assert.Equal(device.Length, finding.Length);
        Assert.Equal(device[0] + Masking.Stars + device[^1], finding.Masked);

        Assert.Contains(Body("write to ｊａｎｅ＠ｃｏｎｔｏｓｏ．ｃｏｍ please"), f => f.Kind == "email");
        Assert.Contains(Body("from　１９２．０．２．４４　today"), f => f.Kind == "ipv4");
        Assert.Contains(Body("we at ｎｏｒｔｈｗｉｎｄｔｒａｄｅｒｓ use it", "jordan@northwindtraders.example"),
            f => f.Kind == "reporter-domain");
    }

    [Fact]
    public void FoldingKeepsOneCharacterForOne()
    {
        Assert.Equal("Ab1@ x", Checker.FoldWidth("Ａｂ１＠　x"));
        const string plain = "nothing to fold";
        Assert.Same(plain, Checker.FoldWidth(plain));
    }

    [Theory]
    [InlineData("the password Tz4kR8mW did not work")]
    [InlineData("the password -Mi_1r\\T did not work")]
    [InlineData("the password )0>zGsID did not work")]
    [InlineData("the password qZ7xWv3K did not work")]
    public void EightCharacterPasswordsWithoutTheFullMixAreCaught(string sample)
    {
        Assert.Contains(Body(sample), f => f.Kind == "password");
    }

    private const string Upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    private const string Lower = "abcdefghijklmnopqrstuvwxyz";
    private const string Digits = "0123456789";
    private const string Symbols = "!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~";

    /// <summary>
    /// How many random passwords of the given length get through, out of 4000. Each holds at
    /// least one character from each set, as a Windows LAPS password of that complexity does;
    /// the rest are drawn from all the sets together. The seed is fixed, so the count is too.
    /// </summary>
    private static double MissRate(int length, params string[] sets)
    {
        var random = new Random(20261208);
        var all = string.Concat(sets);
        var misses = 0;
        const int samples = 4000;
        for (var n = 0; n < samples; n++)
        {
            var chars = new char[length];
            for (var i = 0; i < length; i++)
            {
                chars[i] = all[random.Next(all.Length)];
            }
            var places = Enumerable.Range(0, length).OrderBy(_ => random.Next()).Take(sets.Length).ToArray();
            for (var s = 0; s < sets.Length; s++)
            {
                chars[places[s]] = sets[s][random.Next(sets[s].Length)];
            }
            if (Body("the password " + new string(chars) + " did not work").Count == 0)
            {
                misses++;
            }
        }
        return misses / (double)samples;
    }

    /// <summary>The rates the README gives. Before F1b about one in five of the first got through.</summary>
    [Fact]
    public void RandomEightCharacterPasswordsGetThroughAtTheRateTheReadmeGives()
    {
        Assert.True(MissRate(8, Upper, Lower, Digits, Symbols) <= 0.03, "capitals, small letters, digits and symbols");
        Assert.True(MissRate(9, Upper, Lower, Digits, Symbols) <= 0.03, "nine characters, all four kinds");
        Assert.True(MissRate(8, Upper, Lower, Digits) <= 0.13, "capitals, small letters and digits");
        Assert.True(MissRate(8, Upper + Lower) <= 0.18, "capitals and small letters");
    }
}
