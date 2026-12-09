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
        if ($line -like 'role assignment list*') { return '[]' }
        if ($line -like 'group create*') { [void]$state.Exists.Add('group'); return '' }
        if ($line -like 'storage account create*') { [void]$state.Exists.Add('storage'); return '' }
        if ($line -like 'storage table create*') { [void]$state.Exists.Add('table'); return '' }
        if ($line -like 'monitor log-analytics workspace create*') { [void]$state.Exists.Add('workspace'); return '' }
        if ($line -like 'monitor app-insights component create*') { [void]$state.Exists.Add('insights'); return '' }
        if ($line -like 'keyvault create*') { [void]$state.Exists.Add('vault'); return '' }
        if ($line -like 'functionapp create*') { [void]$state.Exists.Add('function'); return '' }
        if ($line -like 'functionapp update*') { $state.HttpsOnly = $state.UpdateTakes; return '' }
        if ($line -like 'role assignment create*' -or $line -like 'functionapp config appsettings set*') { return '' }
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
        @($global:FakeAz.Calls | Where-Object { $_ -match ' create|functionapp update|appsettings set' })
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

    It 'stores no mail secret with -WhatIf' {
        $file = Join-Path $TestDrive 'mail.txt'
        Set-Content -Path $file -Value 'x'
        Invoke-Setup -WhatIf -MailSender 'DoNotReply@mail.kainor.com' -MailConnectionPath $file | Out-Null
        $global:FakeAz.Vault.Count | Should -Be 0
        Changes | Should -BeNullOrEmpty
    }
}
