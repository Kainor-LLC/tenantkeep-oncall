#Requires -Version 7.4
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
    Runs New-FeedbackService.ps1 against a fake Azure CLI and a fake Key Vault, so nothing here
    signs in or calls Azure. The fake answers each az call from the state a test sets up and
    records every call, so a test can say what the script would change.

    Invoke-Pester ./feedback/infra/tests
#>

BeforeAll {
    $script:Setup = Join-Path $PSScriptRoot '..' 'New-FeedbackService.ps1'

    function global:az {
        $line = $args -join ' '
        $state = $global:FakeAz
        $state.Calls.Add($line)
        $global:LASTEXITCODE = 0
        function Exists([string] $Name) { if ($state.Exists.Contains($Name)) { return $true }; $global:LASTEXITCODE = 3; return $false }
        if ($line -like 'account show*') { return (@{ id = 'sub'; tenantId = 'tenant' } | ConvertTo-Json) }
        if ($line -like 'account get-access-token*') { return 'vault-token' }
        if ($line -like 'group show*') { if (Exists 'group') { return '{}' }; return '' }
        if ($line -like 'storage account show*') { if (Exists 'storage') { return (@{ id = '/storage' } | ConvertTo-Json) }; return '' }
        if ($line -like 'storage table exists*') { return (@{ exists = $state.Exists.Contains('table') } | ConvertTo-Json) }
        if ($line -like 'monitor log-analytics workspace show*') { if (Exists 'workspace') { return '{}' }; return '' }
        if ($line -like 'monitor app-insights component show*') { if (Exists 'insights') { return '{}' }; return '' }
        if ($line -like 'keyvault show*') { if (Exists 'vault') { return (@{ id = '/vault' } | ConvertTo-Json) }; return '' }
        if ($line -like 'keyvault secret list*') {
            if ($state.SecretListFails) { $global:LASTEXITCODE = 1; return '' }
            return (ConvertTo-Json -InputObject @($state.Secrets))
        }
        if ($line -like 'functionapp show*') {
            if (Exists 'function') { return (@{ properties = @{ httpsOnly = $state.HttpsOnly } } | ConvertTo-Json -Depth 5) }
            return ''
        }
        if ($line -like 'functionapp identity show*') { return 'principal-id' }
        $all = @($args)
        function Arg([string] $Flag) { $i = [array]::IndexOf($all, $Flag); if ($i -ge 0 -and $i + 1 -lt $all.Count) { $all[$i + 1] } }
        if ($line -like 'role assignment list*') {
            $scope = Arg '--scope'
            $held = @(if ($state.Roles.ContainsKey($scope)) { $state.Roles[$scope] })
            $role = Arg '--role'
            if ($role) { return (ConvertTo-Json -InputObject @($held | Where-Object { $_ -eq $role } | ForEach-Object { @{ roleDefinitionName = $_ } })) }
            if ((Arg '--query') -ne '[].roleDefinitionName') { throw 'The fake Azure CLI lists roles by name only.' }
            return (ConvertTo-Json -InputObject @($held))
        }
        if ($line -like 'role assignment create*') {
            $scope = Arg '--scope'
            if (-not $state.Roles.ContainsKey($scope)) { $state.Roles[$scope] = [System.Collections.Generic.List[string]]::new() }
            $state.Roles[$scope].Add((Arg '--role'))
            return ''
        }
        if ($line -like 'functionapp config appsettings list*') {
            # Only the names: a read without the query would bring every value into the run.
            if ((Arg '--query') -ne '[].name') { throw 'The fake Azure CLI lists app settings by name only.' }
            return (ConvertTo-Json -InputObject @($state.Settings))
        }
        if ($line -like 'functionapp config appsettings delete*') { [void]$state.Settings.Remove((Arg '--setting-names')); return '' }
        if ($line -like 'functionapp config appsettings set*') {
            $i = [array]::IndexOf($all, '--settings')
            for ($j = $i + 1; $j -lt $all.Count -and -not "$($all[$j])".StartsWith('--'); $j++) { [void]$state.Settings.Add("$($all[$j])".Split('=')[0]) }
            return ''
        }
        if ($line -like 'group create*') { [void]$state.Exists.Add('group'); return '' }
        if ($line -like 'storage account create*') { [void]$state.Exists.Add('storage'); return '' }
        if ($line -like 'storage table create*') { [void]$state.Exists.Add('table'); return '' }
        if ($line -like 'monitor log-analytics workspace create*') { [void]$state.Exists.Add('workspace'); return '' }
        if ($line -like 'monitor app-insights component create*') { [void]$state.Exists.Add('insights'); return '' }
        if ($line -like 'keyvault create*') { [void]$state.Exists.Add('vault'); return '' }
        if ($line -like 'functionapp create*') {
            # As the real one does: a key-based AzureWebJobsStorage beside what the script sets.
            [void]$state.Exists.Add('function'); [void]$state.Settings.Add('AzureWebJobsStorage'); return ''
        }
        if ($line -like 'functionapp update*') { $state.HttpsOnly = $state.UpdateTakes; return '' }
        throw "The fake Azure CLI has no answer for: az $line"
    }

    function global:Invoke-RestMethod {
        param($Method, $Uri, $Headers, $ContentType, $Body)
        $global:FakeAz.Vault.Add(@{ Method = $Method; Uri = $Uri; Body = $Body })
    }

    function script:Invoke-Setup {
        & $script:Setup -GitHubAppId 123456 -GitHubInstallationId 777 @args *>&1 | Out-String -Width 400
    }

    function script:Changes {
        @($global:FakeAz.Calls | Where-Object { $_ -match ' create|functionapp update|appsettings set|appsettings delete' })
    }

    # A host that answers -Confirm's question itself: No to the one step whose question names
    # the text it was given, Yes to every other, and keeps each question it was asked. The
    # console's own host would wait for a person (F5b, review note R2-3).
    if (-not ('FeedbackSetupTests.AnsweringHost' -as [type])) {
        Add-Type -TypeDefinition @'
using System;
using System.Collections.Generic;
using System.Collections.ObjectModel;
using System.Globalization;
using System.Management.Automation;
using System.Management.Automation.Host;
using System.Security;

namespace FeedbackSetupTests
{
    public sealed class AnsweringHost : PSHost
    {
        readonly AnsweringUI _ui;
        public AnsweringHost(string refuse) { _ui = new AnsweringUI(refuse); }
        public List<string> Asked { get { return _ui.Asked; } }
        public List<string> Written { get { return _ui.Written; } }
        public override CultureInfo CurrentCulture { get { return CultureInfo.InvariantCulture; } }
        public override CultureInfo CurrentUICulture { get { return CultureInfo.InvariantCulture; } }
        readonly Guid _id = Guid.NewGuid();
        public override Guid InstanceId { get { return _id; } }
        public override string Name { get { return "AnsweringHost"; } }
        public override PSHostUserInterface UI { get { return _ui; } }
        public override Version Version { get { return new Version(1, 0); } }
        public override void EnterNestedPrompt() { throw new NotSupportedException(); }
        public override void ExitNestedPrompt() { throw new NotSupportedException(); }
        public override void NotifyBeginApplication() { }
        public override void NotifyEndApplication() { }
        public override void SetShouldExit(int exitCode) { }
    }

    public sealed class AnsweringUI : PSHostUserInterface
    {
        readonly string _refuse;
        public AnsweringUI(string refuse) { _refuse = refuse; }
        public List<string> Asked = new List<string>();
        public List<string> Written = new List<string>();
        public override PSHostRawUserInterface RawUI { get { return null; } }
        public override int PromptForChoice(string caption, string message, Collection<ChoiceDescription> choices, int defaultChoice)
        {
            Asked.Add(message);
            string want = message.Contains(_refuse) ? "&No" : "&Yes";
            for (int i = 0; i < choices.Count; i++) if (choices[i].Label == want) return i;
            throw new InvalidOperationException("The question offered no " + want + ".");
        }
        public override Dictionary<string, PSObject> Prompt(string caption, string message, Collection<FieldDescription> descriptions) { throw new NotSupportedException(); }
        public override PSCredential PromptForCredential(string caption, string message, string userName, string targetName) { throw new NotSupportedException(); }
        public override PSCredential PromptForCredential(string caption, string message, string userName, string targetName, PSCredentialTypes allowedCredentialTypes, PSCredentialUIOptions options) { throw new NotSupportedException(); }
        public override string ReadLine() { throw new NotSupportedException(); }
        public override SecureString ReadLineAsSecureString() { throw new NotSupportedException(); }
        public override void Write(string value) { }
        public override void Write(ConsoleColor foregroundColor, ConsoleColor backgroundColor, string value) { }
        public override void WriteLine(string value) { Written.Add(value); }
        public override void WriteDebugLine(string message) { }
        public override void WriteErrorLine(string value) { }
        public override void WriteProgress(long sourceId, ProgressRecord record) { }
        public override void WriteVerboseLine(string message) { }
        public override void WriteWarningLine(string message) { }
    }
}
'@
    }

    # Runs the script with -Confirm under the answering host, against the same fake Azure CLI
    # and Key Vault. Returns the questions asked, the warnings written and the lines the host
    # was given. With -WhatIf in place of -Confirm, those lines are its "What if" lines, which
    # go to the host and not to any stream a caller can redirect.
    function script:Invoke-SetupAnswering([string] $No, [hashtable] $Parameters, [switch] $WhatIf) {
        $answering = [FeedbackSetupTests.AnsweringHost]::new($No)
        $runspace = [runspacefactory]::CreateRunspace($answering)
        $runspace.Open()
        try {
            $runspace.SessionStateProxy.SetVariable('FakeAz', $global:FakeAz)
            $ps = [powershell]::Create()
            $ps.Runspace = $runspace
            [void]$ps.AddScript("function global:az { ${function:global:az} }`nfunction global:Invoke-RestMethod { ${function:global:Invoke-RestMethod} }")
            $ps.Invoke() | Out-Null
            $ps.Commands.Clear()
            $asking = if ($WhatIf) { @{ WhatIf = $true } } else { @{ Confirm = $true } }
            [void]$ps.AddCommand($script:Setup).AddParameters(@{ GitHubAppId = '123456'; GitHubInstallationId = '777' } + $asking + $Parameters)
            $ps.Invoke() | Out-Null
            if ($ps.Streams.Error.Count -gt 0) { throw "The setup failed: $($ps.Streams.Error[0])" }
            [pscustomobject]@{ Asked = @($answering.Asked); Warnings = @($ps.Streams.Warning | ForEach-Object { $_.Message }) -join "`n"; Written = @($answering.Written) -join "`n" }
        } finally {
            $runspace.Dispose()
        }
    }
}

AfterAll {
    Remove-Item function:global:az, function:global:Invoke-RestMethod -ErrorAction SilentlyContinue
    Remove-Variable FakeAz -Scope Global -ErrorAction SilentlyContinue
}

Describe 'New-FeedbackService.ps1' {
    BeforeEach {
        $global:FakeAz = @{
            Calls      = [System.Collections.Generic.List[string]]::new()
            Vault      = [System.Collections.Generic.List[hashtable]]::new()
            Exists     = [System.Collections.Generic.HashSet[string]]::new()
            Secrets    = @()
            HttpsOnly  = $false
            UpdateTakes = $true
            SecretListFails = $false
            Settings   = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
            Roles      = @{}
        }
    }

    It 'changes nothing with -WhatIf' {
        Invoke-Setup -WhatIf | Out-Null
        Changes | Should -BeNullOrEmpty
        $global:FakeAz.Vault.Count | Should -Be 0
    }

    It 'makes everything on a first run, sets httpsOnly and reads it back' {
        $out = Invoke-Setup
        $calls = $global:FakeAz.Calls
        ($calls | Where-Object { $_ -like 'storage account create*' }) | Should -Match '--allow-shared-key-access false'
        ($calls | Where-Object { $_ -like 'storage table create*' }) | Should -Match '--name feedback'
        ($calls | Where-Object { $_ -like 'functionapp create*' }) | Should -Match '--flexconsumption-location centralus'
        ($calls | Where-Object { $_ -like 'functionapp update*' }) | Should -Match 'httpsOnly=true'
        $global:FakeAz.HttpsOnly | Should -BeTrue
        $out | Should -Match 'HTTPS only \(read back\)'
        @($calls | Where-Object { $_ -like 'role assignment create*' }).Count | Should -Be 4
        ($calls | Where-Object { $_ -like 'role assignment create*' }) -join "`n" | Should -Match 'Key Vault Secrets User'
    }

    It 'writes every setting the function reads' {
        Invoke-Setup | Out-Null
        $set = $global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings set*' }
        foreach ($name in 'FEEDBACK_STORAGE_ACCOUNT', 'GITHUB_APP_ID=123456', 'GITHUB_INSTALLATION_ID=777', 'GITHUB_OWNER=Kainor-LLC',
            'GITHUB_REPOSITORY=tenantkeep-feedback-private', 'GITHUB_KEY_SECRET_URI=https://kainor-feedback-prod-kv.vault.azure.net/secrets/github-app-key',
            'EMAIL_KEY_SECRET_URI=https://kainor-feedback-prod-kv.vault.azure.net/secrets/feedback-email-key') {
            $set | Should -Match ([regex]::Escape($name))
        }
    }

    It 'stops when httpsOnly does not read back true' {
        $global:FakeAz.UpdateTakes = $false
        { & $script:Setup -GitHubAppId 123456 -GitHubInstallationId 777 *>&1 | Out-Null } | Should -Throw '*httpsOnly*'
        $global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings set*' } | Should -BeNullOrEmpty
    }

    It 'sends the email key to Key Vault directly and never as an az argument' {
        Invoke-Setup | Out-Null
        $put = $global:FakeAz.Vault | Where-Object { $_.Uri -like '*/secrets/feedback-email-key*' }
        $put | Should -Not -BeNullOrEmpty
        $value = ($put.Body | ConvertFrom-Json).value
        [Convert]::FromBase64String($value).Length | Should -Be 32
        ($global:FakeAz.Calls -join "`n") | Should -Not -Match ([regex]::Escape($value))
    }

    It 'never replaces an email key that exists' {
        $global:FakeAz.Secrets = @('feedback-email-key', 'github-app-key')
        Invoke-Setup | Out-Null
        $global:FakeAz.Vault | Where-Object { $_.Uri -like '*feedback-email-key*' } | Should -BeNullOrEmpty
    }

    It 'stops, storing nothing, when the vault exists and its secrets cannot be listed' {
        foreach ($thing in 'group', 'storage', 'table', 'workspace', 'insights', 'vault', 'function') { [void]$global:FakeAz.Exists.Add($thing) }
        $global:FakeAz.Secrets = @('feedback-email-key', 'github-app-key')
        $global:FakeAz.HttpsOnly = $true
        $global:FakeAz.SecretListFails = $true
        { & $script:Setup -GitHubAppId 123456 -GitHubInstallationId 777 *>&1 | Out-Null } | Should -Throw '*feedback-email-key must never replace*'
        $global:FakeAz.Vault.Count | Should -Be 0
    }

    It 'lists no secrets in a vault -WhatIf has not made' {
        Invoke-Setup -WhatIf | Out-Null
        $global:FakeAz.Calls | Where-Object { $_ -like 'keyvault secret list*' } | Should -BeNullOrEmpty
    }

    It "stores the App's key from a file only when one is given" {
        $pem = Join-Path $TestDrive 'app.pem'
        Set-Content -Path $pem -Value 'not a real key'
        Invoke-Setup -GitHubAppKeyPath $pem | Out-Null
        ($global:FakeAz.Vault | Where-Object { $_.Uri -like '*/secrets/github-app-key*' }).Body | Should -Match 'not a real key'
        ($global:FakeAz.Calls -join "`n") | Should -Not -Match 'not a real key'
    }

    It 'makes nothing that is already there' {
        foreach ($thing in 'group', 'storage', 'table', 'workspace', 'insights', 'vault', 'function') { [void]$global:FakeAz.Exists.Add($thing) }
        $global:FakeAz.Secrets = @('feedback-email-key', 'github-app-key')
        $global:FakeAz.HttpsOnly = $true
        Invoke-Setup | Out-Null
        @(Changes | Where-Object { $_ -notlike 'role assignment create*' -and $_ -notlike 'functionapp config appsettings set*' }) | Should -BeNullOrEmpty
    }

    It 'writes no mail settings and stores no mail secret without -MailSender' {
        Invoke-Setup | Out-Null
        $set = $global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings set*' }
        $set | Should -Not -Match 'MAIL_SENDER|MAIL_CONNECTION'
        $global:FakeAz.Vault | Where-Object { $_.Uri -like '*mail-connection*' } | Should -BeNullOrEmpty
    }

    It 'stores the mail connection string from a file and writes both mail settings' {
        $file = Join-Path $TestDrive 'mail.txt'
        Set-Content -Path $file -Value 'endpoint=https://fake.invalid/;accesskey=not-a-real-key'
        Invoke-Setup -MailSender 'DoNotReply@mail.kainor.com' -MailConnectionPath $file | Out-Null
        ($global:FakeAz.Vault | Where-Object { $_.Uri -like '*/secrets/mail-connection*' }).Body | Should -Match 'not-a-real-key'
        ($global:FakeAz.Calls -join "`n") | Should -Not -Match 'not-a-real-key'
        $set = $global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings set*' }
        $set | Should -Match ([regex]::Escape('MAIL_SENDER=DoNotReply@mail.kainor.com'))
        $set | Should -Match ([regex]::Escape('MAIL_CONNECTION_SECRET_URI=https://kainor-feedback-prod-kv.vault.azure.net/secrets/mail-connection'))
    }

    It 'writes the mail settings with -MailSender alone once the secret is in the vault' {
        $global:FakeAz.Secrets = @('feedback-email-key', 'github-app-key', 'mail-connection')
        Invoke-Setup -MailSender 'DoNotReply@mail.kainor.com' | Out-Null
        $global:FakeAz.Vault | Where-Object { $_.Uri -like '*mail-connection*' } | Should -BeNullOrEmpty
        ($global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings set*' }) | Should -Match 'MAIL_SENDER='
    }

    It 'warns and writes no mail settings when -MailSender has no secret to point at' {
        $out = Invoke-Setup -MailSender 'DoNotReply@mail.kainor.com'
        $out | Should -Match 'mail settings were not written'
        ($global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings set*' }) | Should -Not -Match 'MAIL_SENDER|MAIL_CONNECTION'
    }

    It 'refuses a mail connection file without a sender, and a sender that is not an address' {
        $file = Join-Path $TestDrive 'mail.txt'
        Set-Content -Path $file -Value 'x'
        { & $script:Setup -GitHubAppId 123456 -GitHubInstallationId 777 -MailConnectionPath $file *>&1 | Out-Null } | Should -Throw '*goes with -MailSender*'
        { & $script:Setup -GitHubAppId 123456 -GitHubInstallationId 777 -MailSender 'nobody' *>&1 | Out-Null } | Should -Throw '*address codes are sent from*'
        $global:FakeAz.Calls.Count | Should -Be 0
    }

    It 'writes no push settings and stores no APNs key or webhook secret without their parameters' {
        Invoke-Setup | Out-Null
        $set = $global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings set*' }
        $set | Should -Not -Match 'APNS_|GITHUB_WEBHOOK'
        $global:FakeAz.Vault | Where-Object { $_.Uri -like '*apns-key*' -or $_.Uri -like '*github-webhook-secret*' } | Should -BeNullOrEmpty
    }

    It 'stores the APNs key from a file and writes the three APNs settings' {
        $file = Join-Path $TestDrive 'AuthKey.p8'
        Set-Content -Path $file -Value 'not-a-real-apns-key'
        Invoke-Setup -ApnsKeyPath $file -ApnsKeyId 'ABC123DEFG' | Out-Null
        ($global:FakeAz.Vault | Where-Object { $_.Uri -like '*/secrets/apns-key*' }).Body | Should -Match 'not-a-real-apns-key'
        ($global:FakeAz.Calls -join "`n") | Should -Not -Match 'not-a-real-apns-key'
        $set = $global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings set*' }
        $set | Should -Match ([regex]::Escape('APNS_KEY_SECRET_URI=https://kainor-feedback-prod-kv.vault.azure.net/secrets/apns-key'))
        $set | Should -Match ([regex]::Escape('APNS_KEY_ID=ABC123DEFG'))
        $set | Should -Match ([regex]::Escape('APNS_TEAM_ID=72C7PQBP52'))
    }

    It 'writes the APNs settings with -ApnsKeyId alone once the key is in the vault, and warns when it is not' {
        $global:FakeAz.Secrets = @('feedback-email-key', 'github-app-key', 'apns-key')
        Invoke-Setup -ApnsKeyId 'ABC123DEFG' -ApnsTeamId 'TEAM000001' | Out-Null
        $global:FakeAz.Vault | Where-Object { $_.Uri -like '*apns-key*' } | Should -BeNullOrEmpty
        $set = $global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings set*' }
        $set | Should -Match 'APNS_KEY_ID=ABC123DEFG'
        $set | Should -Match 'APNS_TEAM_ID=TEAM000001'

        $global:FakeAz.Calls.Clear()
        $global:FakeAz.Secrets = @('feedback-email-key', 'github-app-key')
        $out = Invoke-Setup -ApnsKeyId 'ABC123DEFG'
        $out | Should -Match 'APNs settings were not written'
        ($global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings set*' }) | Should -Not -Match 'APNS_'
    }

    It 'stores the webhook secret from a file and writes its setting' {
        $file = Join-Path $TestDrive 'webhook.txt'
        Set-Content -Path $file -Value 'not-a-real-webhook-secret'
        Invoke-Setup -WebhookSecretPath $file | Out-Null
        $put = $global:FakeAz.Vault | Where-Object { $_.Uri -like '*/secrets/github-webhook-secret*' }
        ($put.Body | ConvertFrom-Json).value | Should -Be 'not-a-real-webhook-secret'
        ($global:FakeAz.Calls -join "`n") | Should -Not -Match 'not-a-real-webhook-secret'
        ($global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings set*' }) |
            Should -Match ([regex]::Escape('GITHUB_WEBHOOK_SECRET_URI=https://kainor-feedback-prod-kv.vault.azure.net/secrets/github-webhook-secret'))
    }

    It 'writes the webhook setting without -WebhookSecretPath once the secret is in the vault' {
        $global:FakeAz.Secrets = @('feedback-email-key', 'github-app-key', 'github-webhook-secret')
        Invoke-Setup | Out-Null
        $global:FakeAz.Vault | Where-Object { $_.Uri -like '*github-webhook-secret*' } | Should -BeNullOrEmpty
        ($global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings set*' }) | Should -Match 'GITHUB_WEBHOOK_SECRET_URI='
    }

    It 'refuses an APNs key without its ID, a key ID or team ID Apple would not write, and a short webhook secret' {
        $p8 = Join-Path $TestDrive 'AuthKey.p8'
        Set-Content -Path $p8 -Value 'x'
        $short = Join-Path $TestDrive 'short.txt'
        Set-Content -Path $short -Value 'short'
        { & $script:Setup -GitHubAppId 123456 -GitHubInstallationId 777 -ApnsKeyPath $p8 *>&1 | Out-Null } | Should -Throw '*goes with -ApnsKeyId*'
        { & $script:Setup -GitHubAppId 123456 -GitHubInstallationId 777 -ApnsKeyId 'abc123defg' *>&1 | Out-Null } | Should -Throw '*ten-character key ID*'
        { & $script:Setup -GitHubAppId 123456 -GitHubInstallationId 777 -ApnsKeyId 'ABC123DEFG' -ApnsTeamId 'SHORT' *>&1 | Out-Null } | Should -Throw '*ten-character team ID*'
        { & $script:Setup -GitHubAppId 123456 -GitHubInstallationId 777 -WebhookSecretPath $short *>&1 | Out-Null } | Should -Throw '*shorter than 16*'
        $empty = Join-Path $TestDrive 'empty.txt'
        New-Item -Path $empty -ItemType File -Force | Out-Null
        { & $script:Setup -GitHubAppId 123456 -GitHubInstallationId 777 -WebhookSecretPath $empty *>&1 | Out-Null } | Should -Throw '*shorter than 16*'
        $global:FakeAz.Calls.Count | Should -Be 0
    }

    It 'stores no APNs key or webhook secret with -WhatIf' {
        $p8 = Join-Path $TestDrive 'AuthKey.p8'
        Set-Content -Path $p8 -Value 'x'
        $hook = Join-Path $TestDrive 'webhook.txt'
        Set-Content -Path $hook -Value 'not-a-real-webhook-secret'
        Invoke-Setup -WhatIf -ApnsKeyPath $p8 -ApnsKeyId 'ABC123DEFG' -WebhookSecretPath $hook | Out-Null
        $global:FakeAz.Vault.Count | Should -Be 0
        Changes | Should -BeNullOrEmpty
    }

    It 'writes no mail settings when the person answers No to storing the mail secret, and Yes stores it' {
        $file = Join-Path $TestDrive 'mail.txt'
        Set-Content -Path $file -Value 'endpoint=https://fake.invalid/;accesskey=not-a-real-key'
        $mail = @{ MailSender = 'DoNotReply@mail.kainor.com'; MailConnectionPath = $file }

        $answered = Invoke-SetupAnswering -No 'mail-connection' -Parameters $mail

        @($answered.Asked | Where-Object { $_ -like '*kainor-feedback-prod-kv/mail-connection*' }).Count | Should -Be 1
        $answered.Warnings | Should -Match 'mail-connection was not stored, so the mail settings were not written'
        $global:FakeAz.Vault | Where-Object { $_.Uri -like '*mail-connection*' } | Should -BeNullOrEmpty
        # Every other step was answered Yes, so the settings were still written, without the mail ones.
        $set = $global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings set*' }
        $set | Should -Match 'EMAIL_KEY_SECRET_URI='
        $set | Should -Not -Match 'MAIL_SENDER|MAIL_CONNECTION'

        # The same run answered Yes throughout stores the secret and writes both, so the No above is what kept them out.
        $global:FakeAz.Calls.Clear()
        $global:FakeAz.Vault.Clear()
        $yes = Invoke-SetupAnswering -No 'nothing-is-refused' -Parameters $mail
        $yes.Warnings | Should -Not -Match 'mail-connection was not stored'
        ($global:FakeAz.Vault | Where-Object { $_.Uri -like '*/secrets/mail-connection*' }).Body | Should -Match 'not-a-real-key'
        ($global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings set*' }) | Should -Match 'MAIL_SENDER=DoNotReply@mail.kainor.com'
    }

    It 'removes the key-based AzureWebJobsStorage a new function app is created with, after setting the identity one, and says so' {
        $out = Invoke-Setup
        $calls = @($global:FakeAz.Calls)
        $set = [array]::FindIndex([string[]]$calls, [Predicate[string]] { param($c) $c -like 'functionapp config appsettings set*' })
        $delete = [array]::FindIndex([string[]]$calls, [Predicate[string]] { param($c) $c -like 'functionapp config appsettings delete*' })
        $set | Should -BeGreaterOrEqual 0
        $delete | Should -BeGreaterThan $set
        $calls[$delete] | Should -Match '--setting-names AzureWebJobsStorage --output none'
        $global:FakeAz.Settings.Contains('AzureWebJobsStorage') | Should -BeFalse
        $global:FakeAz.Settings.Contains('AzureWebJobsStorage__accountName') | Should -BeTrue
        $out | Should -Match 'Removed the key-based AzureWebJobsStorage setting from kainor-feedback-prod-func'
    }

    It 'removes a key-based AzureWebJobsStorage from a function app that exists, and leaves an app without one alone' {
        foreach ($thing in 'group', 'storage', 'table', 'workspace', 'insights', 'vault', 'function') { [void]$global:FakeAz.Exists.Add($thing) }
        $global:FakeAz.Secrets = @('feedback-email-key', 'github-app-key')
        $global:FakeAz.HttpsOnly = $true
        foreach ($name in 'AzureWebJobsStorage', 'AzureWebJobsStorage__accountName', 'FEEDBACK_STORAGE_ACCOUNT') { [void]$global:FakeAz.Settings.Add($name) }
        $out = Invoke-Setup
        @($global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings delete*' }).Count | Should -Be 1
        $global:FakeAz.Settings.Contains('AzureWebJobsStorage') | Should -BeFalse
        $out | Should -Match 'Removed the key-based AzureWebJobsStorage'

        $global:FakeAz.Calls.Clear()
        $out = Invoke-Setup
        $global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings delete*' } | Should -BeNullOrEmpty
        $out | Should -Not -Match 'Removed the key-based'
        $global:FakeAz.Settings.Contains('AzureWebJobsStorage__accountName') | Should -BeTrue
    }

    It 'shows the removal with -WhatIf and removes nothing, for a function app that exists and one it would create' {
        foreach ($thing in 'group', 'storage', 'table', 'workspace', 'insights', 'vault', 'function') { [void]$global:FakeAz.Exists.Add($thing) }
        $global:FakeAz.Secrets = @('feedback-email-key', 'github-app-key')
        $global:FakeAz.HttpsOnly = $true
        [void]$global:FakeAz.Settings.Add('AzureWebJobsStorage')
        $shown = (Invoke-SetupAnswering -WhatIf -Parameters @{}).Written
        $shown | Should -Match 'What if: .*Remove the key-based AzureWebJobsStorage setting'
        Changes | Should -BeNullOrEmpty
        $global:FakeAz.Settings.Contains('AzureWebJobsStorage') | Should -BeTrue

        # Without the setting there, nothing to show.
        [void]$global:FakeAz.Settings.Remove('AzureWebJobsStorage')
        (Invoke-SetupAnswering -WhatIf -Parameters @{}).Written | Should -Not -Match 'AzureWebJobsStorage setting'

        $global:FakeAz.Calls.Clear()
        $global:FakeAz.Exists.Clear()
        $shown = (Invoke-SetupAnswering -WhatIf -Parameters @{}).Written
        $shown | Should -Match 'What if: .*Remove the key-based AzureWebJobsStorage setting'
        Changes | Should -BeNullOrEmpty
    }

    It 'leaves the key-based AzureWebJobsStorage when the identity one was not set' {
        foreach ($thing in 'group', 'storage', 'table', 'workspace', 'insights', 'vault', 'function') { [void]$global:FakeAz.Exists.Add($thing) }
        $global:FakeAz.Secrets = @('feedback-email-key', 'github-app-key')
        $global:FakeAz.HttpsOnly = $true
        [void]$global:FakeAz.Settings.Add('AzureWebJobsStorage')
        $answered = Invoke-SetupAnswering -No 'Set the app settings' -Parameters @{}
        @($answered.Asked | Where-Object { $_ -like '*Set the app settings*' }).Count | Should -Be 1
        @($answered.Asked | Where-Object { $_ -like '*AzureWebJobsStorage setting*' }).Count | Should -Be 0
        $global:FakeAz.Calls | Where-Object { $_ -like 'functionapp config appsettings delete*' } | Should -BeNullOrEmpty
        $global:FakeAz.Settings.Contains('AzureWebJobsStorage') | Should -BeTrue
    }

    It 'reports a role on the storage account or the vault beyond its list, and removes none' {
        foreach ($thing in 'group', 'storage', 'table', 'workspace', 'insights', 'vault', 'function') { [void]$global:FakeAz.Exists.Add($thing) }
        $global:FakeAz.Secrets = @('feedback-email-key', 'github-app-key')
        $global:FakeAz.HttpsOnly = $true
        $global:FakeAz.Roles['/storage'] = [System.Collections.Generic.List[string]]@('Storage Blob Data Owner', 'Storage Queue Data Contributor', 'Storage Table Data Contributor', 'Storage Blob Data Contributor')
        $global:FakeAz.Roles['/vault'] = [System.Collections.Generic.List[string]]@('Key Vault Secrets User', 'Key Vault Secrets Officer')
        $out = Invoke-Setup
        $out | Should -Match 'also holds Storage Blob Data Contributor on kainorfeedbackprodst, which this script does not grant'
        $out | Should -Match 'also holds Key Vault Secrets Officer on kainor-feedback-prod-kv'
        $out | Should -Not -Match 'also holds Storage Blob Data Owner|also holds Storage Queue|also holds Storage Table|also holds Key Vault Secrets User'
        $global:FakeAz.Calls | Where-Object { $_ -like 'role assignment create*' -or $_ -like 'role assignment delete*' } | Should -BeNullOrEmpty
        $global:FakeAz.Roles['/storage'] | Should -Contain 'Storage Blob Data Contributor'
        $global:FakeAz.Roles['/vault'] | Should -Contain 'Key Vault Secrets Officer'
    }

    It 'reports no extra role when the identity holds exactly its list, and reports with -WhatIf too' {
        $out = Invoke-Setup
        $out | Should -Not -Match 'also holds'

        foreach ($thing in 'group', 'storage', 'table', 'workspace', 'insights', 'vault', 'function') { [void]$global:FakeAz.Exists.Add($thing) }
        $global:FakeAz.Secrets = @('feedback-email-key', 'github-app-key')
        $global:FakeAz.HttpsOnly = $true
        $global:FakeAz.Roles['/storage'].Add('Storage Blob Data Contributor')
        $global:FakeAz.Calls.Clear()
        $out = Invoke-Setup -WhatIf
        $out | Should -Match 'also holds Storage Blob Data Contributor on kainorfeedbackprodst'
        Changes | Should -BeNullOrEmpty
    }

    It 'stores no mail secret with -WhatIf' {
        $file = Join-Path $TestDrive 'mail.txt'
        Set-Content -Path $file -Value 'x'
        Invoke-Setup -WhatIf -MailSender 'DoNotReply@mail.kainor.com' -MailConnectionPath $file | Out-Null
        $global:FakeAz.Vault.Count | Should -Be 0
        Changes | Should -BeNullOrEmpty
    }
}
