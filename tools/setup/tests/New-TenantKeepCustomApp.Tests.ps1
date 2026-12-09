#Requires -Version 7.4
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
    Runs New-TenantKeepCustomApp.ps1 against stand-ins for the Microsoft Graph PowerShell
    cmdlets it calls, so nothing here signs in or calls Entra. As in New-OnCallApps.Tests.ps1,
    each stand-in is bound by an alias, which PowerShell finds before the Graph module's
    function, and every run checks that first. The stand-ins record every call that would
    create or grant something, so a test says by value what the script would do.

    The permission lists are held to TenantKeepKit's allow-list through
    fixtures/read-app-allow-list.json, which CustomAppScriptFixtureTests holds the Swift side
    to. The link and its QR code are held to fixtures/registration-link-qr.txt, which the same
    Swift tests decode with CoreImage and parse with the app's RegistrationLink.

    pwsh -Command "Invoke-Pester ./tools/setup/tests"
#>

BeforeAll {
    $script:Script = Join-Path $PSScriptRoot '..' 'New-TenantKeepCustomApp.ps1'
    $script:Fixtures = Join-Path $PSScriptRoot 'fixtures'
    $script:RealList = Join-Path $PSScriptRoot '..' '..' '..' 'docs' 'app-registrations.json'
    $script:SampleList = Join-Path $script:Fixtures 'sample-app-registrations.json'
    $script:Adds = @((Get-Content -Raw (Join-Path $script:Fixtures 'read-app-allow-list.json') | ConvertFrom-Json).addsToTheReadList)
    $qrFixture = @(Get-Content (Join-Path $script:Fixtures 'registration-link-qr.txt'))
    $script:FixtureLink = $qrFixture[0]
    $script:FixtureRows = @($qrFixture | Select-Object -Skip 1)
    $readOnlyFixture = @(Get-Content (Join-Path $script:Fixtures 'registration-link-qr-read-only.txt'))
    $script:ReadOnlyLink = $readOnlyFixture[0]
    $script:ReadOnlyRows = @($readOnlyFixture | Select-Object -Skip 1)
    $script:Tenant = '11111111-1111-1111-1111-111111111111'
    $script:ReadId = '22222222-0000-0000-0000-000000000001'
    $script:WriteId = '22222222-0000-0000-0000-000000000002'
    $script:Ios = 'msauth.com.kainor.tenantkeep.oncall://auth'
    $script:Mac = 'msauth.com.kainor.tenantkeep.menubar://auth'
    $script:GraphId = '00000003-0000-0000-c000-000000000000'
    $script:MamId = '0a5f63c0-b750-4f38-a71c-4fc0d58b89e2'

    function script:Get-List([string] $Path, [string] $Key) {
        @(((Get-Content -Raw $Path | ConvertFrom-Json).registrations | Where-Object key -EQ $Key).scopes)
    }
    # Each name once, ignoring case, as first written.
    function script:Get-Distinct([string[]] $Names) {
        $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
        @($Names | Where-Object { $_ -and $seen.Add($_) })
    }

    # Every delegated permission the stand-in for Microsoft Graph knows: both lists' and the adds.
    $lists = @($script:RealList, $script:SampleList | ForEach-Object { (Get-List $_ 'read') + (Get-List $_ 'actions') })
    $script:GraphScopes = @(Get-Distinct ($lists + $script:Adds))

    $script:StandIns = 'Connect-MgGraph', 'Get-MgContext', 'Disconnect-MgGraph', 'Get-MgApplication',
    'Get-MgServicePrincipal', 'New-MgApplication', 'New-MgServicePrincipal', 'Invoke-MgGraphRequest'

    function script:Assert-StandIns {
        foreach ($name in $script:StandIns) {
            $found = Get-Command $name
            if ($found.CommandType -ne 'Alias' -or $found.Definition -ne "Fake_$name") { throw "$name is not the stand-in, so the script is not run." }
        }
    }

    function script:Invoke-Custom {
        Assert-StandIns
        # Out-String would strip the colour codes the QR code is drawn with, as it does for
        # anything not going to a terminal; the tests read what a terminal is sent.
        $rendering = $PSStyle.OutputRendering
        $PSStyle.OutputRendering = 'Ansi'
        try { & $script:Script @args *>&1 | Out-String -Width 400 } finally { $PSStyle.OutputRendering = $rendering }
    }

    # For a run that ends in an error: everything it printed before the error, and the error.
    function script:Invoke-CustomCaught {
        Assert-StandIns
        $lines = [System.Collections.Generic.List[string]]::new()
        $failed = $null
        $rendering = $PSStyle.OutputRendering
        $PSStyle.OutputRendering = 'Ansi'
        try { & $script:Script @args *>&1 | ForEach-Object { $lines.Add(($_ | Out-String -Width 400).TrimEnd("`r", "`n")) } }
        catch { $failed = $_ }
        finally { $PSStyle.OutputRendering = $rendering }
        [pscustomobject]@{ Out = ($lines -join "`n"); Error = $failed }
    }

    # What -WhatIf shows: PowerShell writes its "What if:" lines to the host, not to a stream,
    # so they are read from a transcript of the run.
    function script:Invoke-CustomWhatIf {
        Assert-StandIns
        $path = Join-Path $TestDrive "whatif-$([guid]::NewGuid()).txt"
        Start-Transcript -Path $path | Out-Null
        try { & $script:Script @args *>&1 | Out-Null } finally { Stop-Transcript | Out-Null }
        $esc = [char]27
        ((Get-Content -Raw $path) -replace "$esc\[[0-9;]*m", '') -replace "\r?\n", ''
    }

    function script:Get-Link([string] $Output) {
        @($Output -split "`n" | ForEach-Object TrimEnd | Where-Object { $_.StartsWith('tenantkeep-oncall://') })
    }

    # The permission names an application was created with, in order, and its resource.
    function script:Get-Made([string] $Name) {
        @($global:FakeGraph.Changes | Where-Object { $_.Kind -eq 'New' -and $_.Name -eq $Name })
    }
    function script:Get-ScopeNames($Change) {
        @($Change.Params.RequiredResourceAccess[0].ResourceAccess | ForEach-Object { $global:FakeGraph.ScopeNames[$_.Id] })
    }

    # The QR code in the script's output, back to rows of '1' and '0', quiet zone removed.
    function script:Get-PrintedQr([string] $Output) {
        $esc = [char]27
        $lines = @($Output -split "`n" | Where-Object { $_.Contains("$esc[30;47m") } |
            ForEach-Object { ($_ -replace "$esc\[[0-9;]*m", '').TrimEnd("`r") })
        $rows = foreach ($line in $lines) {
            $top = -join ($line.ToCharArray() | ForEach-Object { if ($_ -eq [char]0x2588 -or $_ -eq [char]0x2580) { '1' } else { '0' } })
            $bottom = -join ($line.ToCharArray() | ForEach-Object { if ($_ -eq [char]0x2588 -or $_ -eq [char]0x2584) { '1' } else { '0' } })
            $top; $bottom
        }
        $size = $rows[0].Length - 8
        @($rows[4..(3 + $size)] | ForEach-Object { $_.Substring(4, $size) })
    }

    function global:Fake_Connect-MgGraph {
        [CmdletBinding()] param([string[]] $Scopes, [string] $TenantId, [switch] $NoWelcome)
        $global:FakeGraph.Scopes = $Scopes
    }
    function global:Fake_Get-MgContext {
        if ($global:FakeGraph.NoContext) { return $null }
        [pscustomobject]@{ Account = 'admin@example.invalid'; TenantId = $global:FakeGraph.Tenant }
    }
    function global:Fake_Disconnect-MgGraph { [CmdletBinding()] param() }

    function global:Fake_Get-MgApplication {
        [CmdletBinding()] param([string] $Filter)
        if ($Filter -match "^displayName eq '(.+)'$") {
            $n = $Matches[1].Replace("''", "'")
            $global:FakeGraph.Asked.Add($n)
            return @($global:FakeGraph.Apps | Where-Object { $_.DisplayName -eq $n })
        }
        throw "The stand-in has no answer for Get-MgApplication -Filter $Filter"
    }

    function global:Fake_Get-MgServicePrincipal {
        [CmdletBinding()] param([string] $Filter)
        if ($Filter -eq "appId eq '00000003-0000-0000-c000-000000000000'") {
            $names = @($global:FakeGraph.GraphScopes | Where-Object { $_ -ne $global:FakeGraph.Missing })
            return [pscustomobject]@{ Id = 'sp-graph'; AppId = '00000003-0000-0000-c000-000000000000'; DisplayName = 'Microsoft Graph'
                Oauth2PermissionScopes = @($names | ForEach-Object { [pscustomobject]@{ Value = $_; Id = "scope-$_" } }) }
        }
        if ($Filter -eq "appId eq '0a5f63c0-b750-4f38-a71c-4fc0d58b89e2'") {
            if ($global:FakeGraph.NoMam) { return @() }
            return [pscustomobject]@{ Id = 'sp-mam'; AppId = '0a5f63c0-b750-4f38-a71c-4fc0d58b89e2'; DisplayName = 'Microsoft Mobile Application Management'
                Oauth2PermissionScopes = @([pscustomobject]@{ Value = 'DeviceManagementManagedApps.ReadWrite'; Id = 'mam-scope' }) }
        }
        throw "The stand-in has no answer for Get-MgServicePrincipal -Filter $Filter"
    }

    function global:Fake_New-MgApplication {
        [CmdletBinding()] param([string] $DisplayName, $SignInAudience, $PublicClient, $RequiredResourceAccess, $Notes)
        if ($DisplayName -eq $global:FakeGraph.FailApp) { throw 'Stand-in: Request_Throttled' }
        $made =[pscustomobject]@{ Id = "object-$DisplayName"; AppId = ('22222222-0000-0000-0000-{0:D12}' -f ($global:FakeGraph.Apps.Count + 1)); DisplayName = $DisplayName }
        $global:FakeGraph.Apps.Add($made)
        $global:FakeGraph.Changes.Add([pscustomobject]@{ Kind = 'New'; Name = $DisplayName; Params = @{} + $PSBoundParameters })
        $made
    }
    function global:Fake_New-MgServicePrincipal {
        [CmdletBinding()] param([string] $AppId)
        $app = @($global:FakeGraph.Apps | Where-Object AppId -EQ $AppId)[0]
        if ($app.DisplayName -eq $global:FakeGraph.FailPrincipal) { throw 'Stand-in: network drop' }
        $global:FakeGraph.Changes.Add([pscustomobject]@{ Kind = 'Principal'; Name = $AppId; Params = @{} + $PSBoundParameters })
        [pscustomobject]@{ Id = "sp-$AppId"; AppId = $AppId }
    }
    function global:Fake_Invoke-MgGraphRequest {
        [CmdletBinding()] param([string] $Method, [string] $Uri, $Body)
        $global:FakeGraph.Changes.Add([pscustomobject]@{ Kind = 'Request'; Name = "$Method $Uri"; Params = @{} + $PSBoundParameters })
        $failFor = @($global:FakeGraph.Apps | Where-Object DisplayName -EQ $global:FakeGraph.FailConsent | ForEach-Object { "sp-$($_.AppId)" })
        if ($failFor -contains $Body.clientId) { throw 'Stand-in: the service principal does not exist yet' }
    }

    foreach ($name in $script:StandIns) { Set-Alias -Name $name -Value "Fake_$name" -Scope Global -Force }
}

AfterAll {
    foreach ($name in $script:StandIns) {
        Remove-Item "alias:$name" -Force -ErrorAction SilentlyContinue
        Remove-Item "function:global:Fake_$name" -ErrorAction SilentlyContinue
    }
    Remove-Variable FakeGraph -Scope Global -ErrorAction SilentlyContinue
}

Describe 'New-TenantKeepCustomApp.ps1' {
    BeforeEach {
        $global:FakeGraph = @{
            Apps       = [System.Collections.Generic.List[object]]::new()
            Changes    = [System.Collections.Generic.List[object]]::new()
            Asked      = [System.Collections.Generic.List[string]]::new()
            ScopeNames = @{}
            GraphScopes = $script:GraphScopes
            Scopes     = $null
            Tenant     = $script:Tenant
            NoContext  = $false
            NoMam      = $false
            Missing    = $null
            FailApp    = $null
            FailPrincipal = $null
            FailConsent = $null
        }
        foreach ($n in $script:GraphScopes) { $global:FakeGraph.ScopeNames["scope-$n"] = $n }
        $global:FakeGraph.ScopeNames['mam-scope'] = 'DeviceManagementManagedApps.ReadWrite'
    }

    Context '-WhatIf' {
        It 'signs in to read only, checks every name, and creates, grants and prints nothing' {
            $out = Invoke-Custom -WriteApp -AppProtectionApp -MacApp -GrantConsent -WhatIf
            $global:FakeGraph.Changes | Should -BeNullOrEmpty
            $global:FakeGraph.Scopes | Should -Be @('Application.Read.All')
            @($global:FakeGraph.Asked) | Should -Be @('TenantKeep On-Call Read', 'TenantKeep On-Call Write', 'TenantKeep On-Call App Protection')
            $out | Should -Match 'Nothing was created, so there is no link or configuration to print'
            $out | Should -Not -Match 'tenantkeep-oncall://'
            $out | Should -Not -Match 'signIn\.'
        }

        It 'says by value each app it would create and, with -GrantConsent, each consent it would grant' {
            $shown = Invoke-CustomWhatIf -WriteApp -AppProtectionApp -GrantConsent -WhatIf
            $global:FakeGraph.Changes | Should -BeNullOrEmpty
            $readList = (Get-Distinct ((Get-List $script:RealList 'read') + $script:Adds)) -join ', '
            $writeList = (Get-Distinct (Get-List $script:RealList 'actions')) -join ', '
            foreach ($name in 'TenantKeep On-Call Read', 'TenantKeep On-Call Write', 'TenantKeep On-Call App Protection') {
                $shown | Should -BeLike "*Performing the operation ""Create app registration and service principal"" on target ""'$name' in tenant $($script:Tenant) (single tenant, public client, no secret, redirect $($script:Ios), delegated *"
            }
            $shown | Should -BeLike "*Performing the operation ""Grant admin consent for the whole organization to $readList on Microsoft Graph"" on target ""'TenantKeep On-Call Read'""*"
            $shown | Should -BeLike "*Performing the operation ""Grant admin consent for the whole organization to $writeList on Microsoft Graph"" on target ""'TenantKeep On-Call Write'""*"
            $shown | Should -BeLike "*Performing the operation ""Grant admin consent for the whole organization to DeviceManagementManagedApps.ReadWrite on Microsoft Mobile Application Management"" on target ""'TenantKeep On-Call App Protection'""*"
            ([regex]::Matches($shown, 'Grant admin consent for the whole organization')).Count | Should -Be 3
        }

        It 'says no consent without -GrantConsent' {
            $shown = Invoke-CustomWhatIf -WriteApp -WhatIf
            ([regex]::Matches($shown, 'Create app registration and service principal')).Count | Should -Be 2
            $shown | Should -Not -BeLike '*Grant admin consent for the whole organization*'
        }
    }

    Context 'With no switch' {
        It 'creates the read app alone, single tenant, with exactly the read list and the allow-list''s adds, and its service principal' {
            $out = Invoke-Custom
            $global:FakeGraph.Scopes | Should -Be @('Application.ReadWrite.All')
            @($global:FakeGraph.Changes | Where-Object Kind -EQ 'New') | Should -HaveCount 1
            $made = Get-Made 'TenantKeep On-Call Read'
            $made | Should -HaveCount 1
            $made[0].Params.SignInAudience | Should -Be 'AzureADMyOrg'
            @($made[0].Params.PublicClient.RedirectUris) | Should -Be @($script:Ios)
            @($made[0].Params.RequiredResourceAccess) | Should -HaveCount 1
            $made[0].Params.RequiredResourceAccess[0].ResourceAppId | Should -Be $script:GraphId
            @($made[0].Params.RequiredResourceAccess[0].ResourceAccess | ForEach-Object Type | Select-Object -Unique) | Should -Be @('Scope')
            Get-ScopeNames $made[0] | Should -Be (Get-Distinct ((Get-List $script:RealList 'read') + $script:Adds))
            @($global:FakeGraph.Changes | Where-Object Kind -EQ 'Principal' | ForEach-Object Name) | Should -Be @($script:ReadId)
            $out | Should -Match ([regex]::Escape("Tenant ID:              $($script:Tenant)"))
            $out | Should -Match ([regex]::Escape("Read app client ID:     $($script:ReadId)"))
            $out | Should -Not -Match 'Write app client ID'
        }

        It 'holds no write: nothing the read app gets is in the actions list but not the read list' {
            Invoke-Custom | Out-Null
            $read = Get-ScopeNames (Get-Made 'TenantKeep On-Call Read')[0]
            $writesOnly = @(Get-List $script:RealList 'actions' | Where-Object { (Get-List $script:RealList 'read') -notcontains $_ })
            $writesOnly.Count | Should -BeGreaterThan 5
            @($read | Where-Object { $writesOnly -contains $_ }) | Should -BeNullOrEmpty
        }

        It 'grants no consent and says where to grant it' {
            $out = Invoke-Custom
            $global:FakeGraph.Changes | Where-Object Kind -EQ 'Request' | Should -BeNullOrEmpty
            $out | Should -Match 'Admin consent was not granted'
        }

        It 'prints the link, its QR code and the XML without a write app, by value' {
            $out = Invoke-Custom
            $link = "tenantkeep-oncall://registration?tenant=$($script:Tenant)&read=$($script:ReadId)"
            $link | Should -Be $script:ReadOnlyLink
            Get-Link $out | Should -Be @($link)
            Get-PrintedQr $out | Should -Be $script:ReadOnlyRows
            $xml = @('<dict>', '  <key>signIn.tenantId</key>', "  <string>$($script:Tenant)</string>",
                '  <key>signIn.readClientId</key>', "  <string>$($script:ReadId)</string>", '</dict>') -join "`n"
            ($out -replace "`r", '') | Should -BeLike "*$xml*"
        }
    }

    Context '-WriteApp' {
        It 'creates the write app with exactly the actions list, with its service principal' {
            Invoke-Custom -WriteApp | Out-Null
            $made = Get-Made 'TenantKeep On-Call Write'
            $made | Should -HaveCount 1
            $made[0].Params.SignInAudience | Should -Be 'AzureADMyOrg'
            @($made[0].Params.PublicClient.RedirectUris) | Should -Be @($script:Ios)
            $made[0].Params.RequiredResourceAccess[0].ResourceAppId | Should -Be $script:GraphId
            Get-ScopeNames $made[0] | Should -Be (Get-Distinct (Get-List $script:RealList 'actions'))
            @($global:FakeGraph.Changes | Where-Object Kind -EQ 'Principal' | ForEach-Object Name) | Should -Be @($script:ReadId, $script:WriteId)
        }

        It 'prints the fixture''s link, its QR code and the XML with the write app, by value' {
            $out = Invoke-Custom -WriteApp
            ($out -split "`n" | ForEach-Object TrimEnd | Where-Object { $_.StartsWith('tenantkeep-oncall://') }) | Should -Be @($script:FixtureLink)
            Get-PrintedQr $out | Should -Be $script:FixtureRows
            $xml = @('<dict>', '  <key>signIn.tenantId</key>', "  <string>$($script:Tenant)</string>",
                '  <key>signIn.readClientId</key>', "  <string>$($script:ReadId)</string>",
                '  <key>signIn.writeClientId</key>', "  <string>$($script:WriteId)</string>", '</dict>') -join "`n"
            ($out -replace "`r", '') | Should -BeLike "*$xml*"
            $out | Should -Match ([regex]::Escape("Write app client ID:    $($script:WriteId)"))
        }
    }

    Context '-MacApp' {
        It 'puts the Mac app''s redirect beside the iPhone app''s on the read and write apps, and not on the app protection app' {
            Invoke-Custom -WriteApp -AppProtectionApp -MacApp | Out-Null
            @((Get-Made 'TenantKeep On-Call Read')[0].Params.PublicClient.RedirectUris) | Should -Be @($script:Ios, $script:Mac)
            @((Get-Made 'TenantKeep On-Call Write')[0].Params.PublicClient.RedirectUris) | Should -Be @($script:Ios, $script:Mac)
            @((Get-Made 'TenantKeep On-Call App Protection')[0].Params.PublicClient.RedirectUris) | Should -Be @($script:Ios)
        }
    }

    Context '-AppProtectionApp' {
        It 'creates the app protection app with Mobile Application Management''s one permission and nothing on Microsoft Graph' {
            $out = Invoke-Custom -AppProtectionApp
            $made = Get-Made 'TenantKeep On-Call App Protection'
            $made | Should -HaveCount 1
            $made[0].Params.SignInAudience | Should -Be 'AzureADMyOrg'
            @($made[0].Params.RequiredResourceAccess) | Should -HaveCount 1
            $made[0].Params.RequiredResourceAccess[0].ResourceAppId | Should -Be $script:MamId
            Get-ScopeNames $made[0] | Should -Be @('DeviceManagementManagedApps.ReadWrite')
            @($global:FakeGraph.Changes | Where-Object Kind -EQ 'Principal') | Should -HaveCount 2
            $out | Should -Match ([regex]::Escape("App protection app ID:  $($script:WriteId)"))
            $out | Should -Match 'does not take the app protection app''s ID yet'
            ($out -split "`n" | ForEach-Object TrimEnd | Where-Object { $_.StartsWith('tenantkeep-oncall://') }) | Should -Be @("tenantkeep-oncall://registration?tenant=$($script:Tenant)&read=$($script:ReadId)")
        }

        It 'stops before creating anything in a tenant without Intune' {
            $global:FakeGraph.NoMam = $true
            { Invoke-Custom -AppProtectionApp } | Should -Throw "*Microsoft Mobile Application Management (application ID $($script:MamId)) was not found*Nothing was created*"
            $global:FakeGraph.Changes | Should -BeNullOrEmpty
        }
    }

    Context '-GrantConsent' {
        It 'grants tenant-wide consent to each app''s own list, on its own resource, and signs in to grant' {
            Invoke-Custom -WriteApp -AppProtectionApp -GrantConsent | Out-Null
            $global:FakeGraph.Scopes | Should -Be @('Application.ReadWrite.All', 'DelegatedPermissionGrant.ReadWrite.All')
            $grants = @($global:FakeGraph.Changes | Where-Object Kind -EQ 'Request')
            $grants | Should -HaveCount 3
            foreach ($g in $grants) {
                $g.Params.Method | Should -Be 'POST'
                $g.Params.Uri | Should -Be 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants'
                $g.Params.Body.consentType | Should -Be 'AllPrincipals'
            }
            $grants[0].Params.Body.clientId | Should -Be "sp-$($script:ReadId)"
            $grants[0].Params.Body.resourceId | Should -Be 'sp-graph'
            $grants[0].Params.Body.scope | Should -Be ((Get-Distinct ((Get-List $script:RealList 'read') + $script:Adds)) -join ' ')
            $grants[1].Params.Body.clientId | Should -Be "sp-$($script:WriteId)"
            $grants[1].Params.Body.scope | Should -Be ((Get-List $script:RealList 'actions') -join ' ')
            $grants[2].Params.Body.resourceId | Should -Be 'sp-mam'
            $grants[2].Params.Body.scope | Should -Be 'DeviceManagementManagedApps.ReadWrite'
        }
    }

    Context 'When a create fails part way' {
        It 'the second app''s creation fails: stops there, names what exists, prints the read app''s link and XML, and ends in an error' {
            $global:FakeGraph.FailApp = 'TenantKeep On-Call Write'
            $run = Invoke-CustomCaught -WriteApp -AppProtectionApp
            "$($run.Error)" | Should -BeLike "*'TenantKeep On-Call Write' could not be created: Stand-in: Request_Throttled. See above for what was created*"
            @($global:FakeGraph.Changes | Where-Object Kind -EQ 'New' | ForEach-Object Name) | Should -Be @('TenantKeep On-Call Read')
            $run.Out | Should -Match ([regex]::Escape("Stopped. 'TenantKeep On-Call Write' was not created."))
            $run.Out | Should -Match ([regex]::Escape("Created, with its service principal: 'TenantKeep On-Call Read', client ID $($script:ReadId)."))
            $run.Out | Should -Match ([regex]::Escape("Not created: 'TenantKeep On-Call App Protection'."))
            $run.Out | Should -Match 'Running this again refuses names already taken'
            $run.Out | Should -Match 'The write app is not complete, so it is not in the link'
            Get-Link $run.Out | Should -Be @($script:ReadOnlyLink)
            Get-PrintedQr $run.Out | Should -Be $script:ReadOnlyRows
            $xml = @('<dict>', '  <key>signIn.tenantId</key>', "  <string>$($script:Tenant)</string>",
                '  <key>signIn.readClientId</key>', "  <string>$($script:ReadId)</string>", '</dict>') -join "`n"
            ($run.Out -replace "`r", '') | Should -BeLike "*$xml*"
        }

        It 'the read app''s service principal fails: names the app left behind and its client ID, prints no link, creates nothing more' {
            $global:FakeGraph.FailPrincipal = 'TenantKeep On-Call Read'
            $run = Invoke-CustomCaught -WriteApp
            "$($run.Error)" | Should -BeLike "*The service principal for 'TenantKeep On-Call Read' could not be created: Stand-in: network drop. See above*"
            @($global:FakeGraph.Changes | Where-Object Kind -EQ 'New' | ForEach-Object Name) | Should -Be @('TenantKeep On-Call Read')
            @($global:FakeGraph.Changes | Where-Object Kind -EQ 'Principal') | Should -BeNullOrEmpty
            $run.Out | Should -Match ([regex]::Escape("Stopped. 'TenantKeep On-Call Read' was created, client ID $($script:ReadId), but its service principal was not, so TenantKeep cannot use it."))
            $run.Out | Should -Match ([regex]::Escape("Not created: 'TenantKeep On-Call Write'."))
            $run.Out | Should -Match 'The read app has no service principal, so there is no link or configuration to print'
            $run.Out | Should -Match 'Running this again refuses names already taken'
            Get-Link $run.Out | Should -BeNullOrEmpty
            $run.Out | Should -Not -Match 'signIn\.'
        }

        It 'the write app''s service principal fails: names it and its client ID, and the link holds the read app only' {
            $global:FakeGraph.FailPrincipal = 'TenantKeep On-Call Write'
            $run = Invoke-CustomCaught -WriteApp
            "$($run.Error)" | Should -BeLike "*The service principal for 'TenantKeep On-Call Write' could not be created*"
            $run.Out | Should -Match ([regex]::Escape("Stopped. 'TenantKeep On-Call Write' was created, client ID $($script:WriteId), but its service principal was not"))
            $run.Out | Should -Match ([regex]::Escape("Created, with its service principal: 'TenantKeep On-Call Read', client ID $($script:ReadId)."))
            Get-Link $run.Out | Should -Be @($script:ReadOnlyLink)
            $run.Out | Should -Not -Match 'signIn\.writeClientId'
        }

        It 'a consent request fails: it is not sent again, the other apps go on, everything is printed, and the run ends in an error naming the app' {
            $global:FakeGraph.FailConsent = 'TenantKeep On-Call Read'
            $run = Invoke-CustomCaught -WriteApp -GrantConsent
            "$($run.Error)" | Should -BeLike "*Admin consent could not be granted to 'TenantKeep On-Call Read'. The apps were created*"
            $grants = @($global:FakeGraph.Changes | Where-Object Kind -EQ 'Request')
            @($grants | ForEach-Object { $_.Params.Body.clientId }) | Should -Be @("sp-$($script:ReadId)", "sp-$($script:WriteId)")
            $run.Out | Should -Match "Admin consent to 'TenantKeep On-Call Read' failed, and was not tried again: Stand-in: the service principal does not exist yet"
            $run.Out | Should -Match ([regex]::Escape("Granted admin consent to 'TenantKeep On-Call Write'."))
            $run.Out | Should -Match ([regex]::Escape("Admin consent was not granted to 'TenantKeep On-Call Read'. Grant it in the Entra admin center"))
            $run.Out | Should -Not -Match 'Stopped\.'
            Get-Link $run.Out | Should -Be @($script:FixtureLink)
            Get-PrintedQr $run.Out | Should -Be $script:FixtureRows
        }

        It 'a run with nothing failing ends without an error' {
            $run = Invoke-CustomCaught -WriteApp -GrantConsent
            $run.Error | Should -BeNullOrEmpty
            $run.Out | Should -Not -Match 'Stopped\.|was not granted|not complete'
        }
    }

    Context 'Run again' {
        It 'refuses when an app of that name exists, and creates nothing, the read app included' {
            $global:FakeGraph.Apps.Add([pscustomobject]@{ Id = 'object-old'; AppId = '33333333-0000-0000-0000-000000000009'; DisplayName = 'TenantKeep On-Call Write' })
            { Invoke-Custom -WriteApp } | Should -Throw "*An app named 'TenantKeep On-Call Write' already exists*33333333-0000-0000-0000-000000000009*Nothing was created*"
            $global:FakeGraph.Changes | Should -BeNullOrEmpty
        }

        It 'a second run after a first refuses rather than making a second read app' {
            Invoke-Custom | Out-Null
            $global:FakeGraph.Changes.Clear()
            { Invoke-Custom } | Should -Throw "*An app named 'TenantKeep On-Call Read' already exists*"
            $global:FakeGraph.Changes | Should -BeNullOrEmpty
            @($global:FakeGraph.Apps | Where-Object DisplayName -EQ 'TenantKeep On-Call Read') | Should -HaveCount 1
        }
    }

    Context 'The permission lists come from the file' {
        It 'with the sample list, the read app holds the sample''s read list and the adds, each once, and the write app the sample''s actions' {
            Invoke-Custom -WriteApp -RegistrationsPath $script:SampleList | Out-Null
            Get-ScopeNames (Get-Made 'TenantKeep On-Call Read')[0] | Should -Be @(
                'Device.Read.All', 'AuditLog.Read.All', 'Directory.Read.All', 'Application.Read.All',
                'User.Read', 'openid', 'profile', 'offline_access', 'email')
            Get-ScopeNames (Get-Made 'TenantKeep On-Call Write')[0] | Should -Be @('GroupMember.ReadWrite.All', 'User.RevokeSessions.All')
        }

        It 'the read app the script makes is exactly the read list and the fixture''s adds, which the Swift allow-list is held to' {
            Invoke-Custom | Out-Null
            $made = Get-ScopeNames (Get-Made 'TenantKeep On-Call Read')[0]
            $expected = Get-Distinct ((Get-List $script:RealList 'read') + $script:Adds)
            @($made | Sort-Object) | Should -Be @($expected | Sort-Object)
        }

        It 'stops before creating anything when Microsoft Graph has no permission of a listed name' {
            $global:FakeGraph.Missing = 'offline_access'
            { Invoke-Custom -WriteApp } | Should -Throw "*no delegated permission named offline_access*Nothing was created*"
            $global:FakeGraph.Changes | Should -BeNullOrEmpty
        }
    }

    Context 'When Connect-MgGraph leaves nobody signed in' {
        It 'stops with a plain line and creates nothing' {
            $global:FakeGraph.NoContext = $true
            { Invoke-Custom -WriteApp } | Should -Throw '*Not signed in to Microsoft Graph, so nothing was created*'
            $global:FakeGraph.Changes | Should -BeNullOrEmpty
        }
    }

    Context 'The QR code' {
        It 'draws the fixture''s link as the fixture''s rows, which the Swift tests decode with CoreImage' {
            . $script:Script
            New-QrMatrix $script:FixtureLink | Should -Be $script:FixtureRows
        }

        It 'gives no code for text longer than version 10 holds' {
            . $script:Script
            New-QrMatrix ('a' * 214) | Should -BeNullOrEmpty
            @(New-QrMatrix ('a' * 213)).Count | Should -Be 57
        }
    }
}
