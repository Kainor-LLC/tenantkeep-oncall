#Requires -Version 7.4
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
    Runs New-OnCallApps.ps1 against stand-ins for the Microsoft Graph PowerShell cmdlets it
    calls, so nothing here signs in or calls Entra. The Graph module's commands are
    PowerShell functions, and the script's #Requires imports them over any function of the
    same name, so each stand-in is bound by an alias, which PowerShell finds first, and every
    run checks that first. Each answers from the registrations a test sets up and records
    every call that would change something, so a test can say what the script would change.

    The script itself requires the Microsoft.Graph.Applications module to be installed,
    though none of its cmdlets is called here.

    pwsh -Command "Invoke-Pester ./tools/setup/tests"
#>

BeforeAll {
    $script:Script = Join-Path $PSScriptRoot '..' 'New-OnCallApps.ps1'
    $script:New = 'msauth.com.kainor.tenantkeep.oncall://auth'
    $script:Old = 'msauth.com.kainor.lapslock://auth'
    $script:Mac = 'msauth.com.kainor.tenantkeep.menubar://auth'
    $script:OnCallId = '50c9aa83-4f5c-4203-a3c0-adab54a2ba3a'
    $script:ReadId = 'e5b148e7-9689-40b2-9b09-9d0bef133049'
    $script:Owned = @(
        'TenantKeep Role Activation', 'TenantKeep Device Actions', 'TenantKeep User Actions',
        'TenantKeep Account Recovery', 'TenantKeep Group Membership', 'TenantKeep Alerts',
        'TenantKeep App Protection')

    function global:New-FakeRegistration([string] $AppId, [string] $Name, [string[]] $Redirects) {
        [pscustomobject]@{
            Id                = "object-$AppId"
            AppId             = $AppId
            DisplayName       = $Name
            PublicClient      = [pscustomobject]@{ RedirectUris = @($Redirects) }
            Web               = [pscustomobject]@{ RedirectUris = @('https://tenantkeep.app/consent/') }
            VerifiedPublisher = $null
            Api               = $null
        }
    }

    $script:StandIns = 'Connect-MgGraph', 'Get-MgContext', 'Disconnect-MgGraph', 'Get-MgApplication',
    'Get-MgServicePrincipal', 'New-MgApplication', 'Update-MgApplication', 'Set-MgApplicationVerifiedPublisher'

    function script:Invoke-Apps {
        Invoke-AppsAt $script:Script @args
    }

    # Runs a given copy of the script, after checking every stand-in is in place.
    function script:Invoke-AppsAt([string] $Path) {
        foreach ($name in $script:StandIns) {
            $found = Get-Command $name
            if ($found.CommandType -ne 'Alias' -or $found.Definition -ne "Fake_$name") { throw "$name is not the stand-in, so the script is not run." }
        }
        $global:FakeGraph.Changes.Clear()
        & $Path @args *>&1 | Out-String -Width 400
    }

    # What a test reads back: the redirect URIs each change would leave on a registration.
    function script:Get-RedirectsSent([string] $Name) {
        $global:FakeGraph.Changes | Where-Object { $_.Name -eq $Name -and $_.Params.ContainsKey('PublicClient') } |
            ForEach-Object { , @($_.Params.PublicClient.RedirectUris) }
    }

    function global:Fake_Connect-MgGraph {
        [CmdletBinding()] param([string[]] $Scopes, [string] $TenantId, [switch] $NoWelcome)
        $global:FakeGraph.Scopes = $Scopes
    }
    # Nothing, as Get-MgContext answers when Connect-MgGraph left nobody signed in.
    function global:Fake_Get-MgContext {
        if ($global:FakeGraph.NoContext) { return $null }
        [pscustomobject]@{ Account = 'admin@example.invalid'; TenantId = '11111111-1111-1111-1111-111111111111' }
    }

    # The id the stand-in for Microsoft Graph gives a delegated permission.
    function global:Get-FakeScopeId([string] $Name) {
        $graph = Fake_Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"
        ($graph.Oauth2PermissionScopes | Where-Object Value -EQ $Name).Id
    }
    function global:Fake_Disconnect-MgGraph { [CmdletBinding()] param() }

    # A displayName eq filter matches the whole name, ignoring case, as Microsoft Graph does.
    function global:Fake_Get-MgApplication {
        [CmdletBinding()] param([string] $Filter)
        if ($Filter -match "^appId eq '(.+)'$") { $id = $Matches[1]; return @($global:FakeGraph.Apps | Where-Object { $_.AppId -eq $id }) }
        if ($Filter -match "^displayName eq '(.+)'$") { $n = $Matches[1]; return @($global:FakeGraph.Apps | Where-Object { $_.DisplayName -eq $n }) }
        throw "The stand-in has no answer for Get-MgApplication -Filter $Filter"
    }

    function global:Fake_Get-MgServicePrincipal {
        [CmdletBinding()] param([string] $Filter)
        if ($Filter -eq "appId eq '00000003-0000-0000-c000-000000000000'") {
            $names = 'RoleAssignmentSchedule.ReadWrite.Directory', 'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup',
            'DeviceManagementManagedDevices.PrivilegedOperations.All', 'DeviceManagementManagedDevices.ReadWrite.All',
            'User.RevokeSessions.All', 'User.EnableDisableAccount.All', 'User.Read.All', 'IdentityRiskyUser.ReadWrite.All',
            'UserAuthenticationMethod.ReadWrite.All', 'UserAuthMethod-TAP.ReadWrite.All', 'GroupMember.ReadWrite.All',
            'Device.Read.All'
            $i = 0
            return [pscustomobject]@{ Oauth2PermissionScopes = @($names | ForEach-Object { $i++; [pscustomobject]@{ Value = $_; Id = "scope-$i" } }) }
        }
        if ($Filter -eq "displayName eq 'Microsoft Mobile Application Management'") {
            if ($global:FakeGraph.NoMam) { return @() }
            return [pscustomobject]@{ AppId = '0a5f63c0-b750-4f38-a71c-4fc0d58b89e2'; Oauth2PermissionScopes = @([pscustomobject]@{ Value = 'DeviceManagementManagedApps.ReadWrite'; Id = 'mam-scope' }) }
        }
        throw "The stand-in has no answer for Get-MgServicePrincipal -Filter $Filter"
    }

    function global:Fake_New-MgApplication {
        [CmdletBinding()] param([string] $DisplayName, $SignInAudience, $IsFallbackPublicClient, $PublicClient, $Web, $RequiredResourceAccess, $Notes)
        $made = New-FakeRegistration "new-$($global:FakeGraph.Apps.Count)" $DisplayName @($PublicClient.RedirectUris)
        $global:FakeGraph.Apps.Add($made)
        $global:FakeGraph.Changes.Add([pscustomobject]@{ Kind = 'New'; Name = $DisplayName; Params = @{} + $PSBoundParameters })
        $made
    }

    function global:Fake_Update-MgApplication {
        [CmdletBinding()] param([string] $ApplicationId, $DisplayName, $SignInAudience, $IsFallbackPublicClient, $PublicClient, $Web, $RequiredResourceAccess, $Notes, $IdentifierUris, $Api)
        $app = $global:FakeGraph.Apps | Where-Object { $_.Id -eq $ApplicationId } | Select-Object -First 1
        if (-not $app) { throw "The stand-in has no application $ApplicationId" }
        if ($PSBoundParameters.ContainsKey('PublicClient')) { $app.PublicClient = [pscustomobject]@{ RedirectUris = @($PublicClient.RedirectUris) } }
        $global:FakeGraph.Changes.Add([pscustomobject]@{ Kind = 'Update'; Name = $app.DisplayName; Params = @{} + $PSBoundParameters })
    }

    function global:Fake_Set-MgApplicationVerifiedPublisher {
        [CmdletBinding()] param([string] $ApplicationId, [string] $VerifiedPublisherId)
        $global:FakeGraph.Changes.Add([pscustomobject]@{ Kind = 'Publisher'; Name = $ApplicationId; Params = @{} + $PSBoundParameters })
    }

    foreach ($name in $script:StandIns) { Set-Alias -Name $name -Value "Fake_$name" -Scope Global -Force }
}

AfterAll {
    foreach ($name in $script:StandIns) {
        Remove-Item "alias:$name" -Force -ErrorAction SilentlyContinue
        Remove-Item "function:global:Fake_$name" -ErrorAction SilentlyContinue
    }
    Remove-Item function:global:New-FakeRegistration -ErrorAction SilentlyContinue
    Remove-Item function:global:Get-FakeScopeId -ErrorAction SilentlyContinue
    Remove-Variable FakeGraph -Scope Global -ErrorAction SilentlyContinue
}

Describe 'New-OnCallApps.ps1' {
    BeforeEach {
        $global:FakeGraph = @{
            Apps    = [System.Collections.Generic.List[object]]::new()
            Changes = [System.Collections.Generic.List[object]]::new()
            Scopes    = $null
            NoMam     = $false
            NoContext = $false
        }
        # The two registrations the script does not define, as they stand before the move:
        # the old iPhone URI, the Mac app's, and one more the script knows nothing about.
        $global:FakeGraph.Apps.Add((New-FakeRegistration $script:OnCallId 'TenantKeep On-Call' @($script:Old, $script:Mac, 'msauth.example.other://auth')))
        $global:FakeGraph.Apps.Add((New-FakeRegistration $script:ReadId 'TenantKeep' @('http://localhost', $script:Old, $script:Mac)))
    }

    Context 'With all nine registrations in place' {
        BeforeEach {
            $i = 0
            foreach ($name in $script:Owned) {
                $i++
                $app = New-FakeRegistration "aaaaaaaa-0000-0000-0000-00000000000$i" $name @($script:Old)
                if ($name -eq 'TenantKeep Alerts') {
                    $app.Api = [pscustomobject]@{ Oauth2PermissionScopes = @([pscustomobject]@{ Value = 'Alerts.Register'; Id = 'alerts-scope' }) }
                }
                # The Microsoft Graph permissions each write app held before 2026-11-29, when
                # TenantKeep Group Membership gained Device.Read.All.
                $heldBefore = @{
                    'TenantKeep Role Activation'  = @('RoleAssignmentSchedule.ReadWrite.Directory', 'PrivilegedAssignmentSchedule.ReadWrite.AzureADGroup')
                    'TenantKeep Device Actions'   = @('DeviceManagementManagedDevices.PrivilegedOperations.All', 'DeviceManagementManagedDevices.ReadWrite.All')
                    'TenantKeep User Actions'     = @('User.RevokeSessions.All', 'User.EnableDisableAccount.All', 'User.Read.All', 'IdentityRiskyUser.ReadWrite.All')
                    'TenantKeep Account Recovery' = @('UserAuthenticationMethod.ReadWrite.All', 'UserAuthMethod-TAP.ReadWrite.All')
                    'TenantKeep Group Membership' = @('GroupMember.ReadWrite.All')
                }
                if ($heldBefore.ContainsKey($name)) {
                    $access = @($heldBefore[$name] | ForEach-Object { [pscustomobject]@{ Id = (Get-FakeScopeId $_); Type = 'Scope' } })
                    $app | Add-Member -NotePropertyName RequiredResourceAccess -NotePropertyValue @(
                        [pscustomobject]@{ ResourceAppId = '00000003-0000-0000-c000-000000000000'; ResourceAccess = $access })
                }
                $global:FakeGraph.Apps.Add($app)
            }
        }

        It 'gives TenantKeep Group Membership Device.Read.All beside the write, and says admin consent is needed again for that app alone' {
            $plan = Invoke-Apps
            $global:FakeGraph.Changes | Should -BeNullOrEmpty
            $plan | Should -Match ([regex]::Escape("PLAN Set 'TenantKeep Group Membership' (aaaaaaaa-0000-0000-0000-000000000005) to exactly GroupMember.ReadWrite.All, Device.Read.All"))
            $plan | Should -Match ([regex]::Escape("'TenantKeep Group Membership' gains Device.Read.All. Admin consent is needed again"))
            ([regex]::Matches($plan, 'Admin consent is needed again')).Count | Should -Be 1 -Because 'no other app gains a permission'

            $out = Invoke-Apps -Apply
            $out | Should -Match ([regex]::Escape("'TenantKeep Group Membership' gains Device.Read.All. Admin consent is needed again"))
            $update = @($global:FakeGraph.Changes | Where-Object { $_.Kind -eq 'Update' -and $_.Name -eq 'TenantKeep Group Membership' })
            $update | Should -HaveCount 1
            $access = @($update[0].Params.RequiredResourceAccess)
            $access | Should -HaveCount 1
            $access[0].ResourceAppId | Should -Be '00000003-0000-0000-c000-000000000000'
            @($access[0].ResourceAccess | ForEach-Object { $_.Id }) | Should -Be @((Get-FakeScopeId 'GroupMember.ReadWrite.All'), (Get-FakeScopeId 'Device.Read.All'))
            @($access[0].ResourceAccess | ForEach-Object { $_.Type }) | Should -Be @('Scope', 'Scope')
            $out | Should -Not -Match 'Group\.ReadWrite\.All'
        }

        It 'changes nothing without -Apply, signs in to read only, and plans the new URI for all nine' {
            $out = Invoke-Apps
            $global:FakeGraph.Changes | Should -BeNullOrEmpty
            $global:FakeGraph.Scopes | Should -Be @('Application.Read.All')
            foreach ($name in $script:Owned) {
                $out | Should -Match ([regex]::Escape("PLAN Set '$name'"))
            }
            ([regex]::Matches($out, '(redirects: |redirects to exactly )' + [regex]::Escape("$($script:New), $($script:Old)"))).Count | Should -Be 7
            $out | Should -Match ([regex]::Escape("PLAN Add the redirect URI $($script:New) to 'TenantKeep On-Call'"))
            $out | Should -Match ([regex]::Escape("PLAN Add the redirect URI $($script:New) to 'TenantKeep'"))
            $out | Should -Match 'Nothing changed'
        }

        It 'sets each of the seven apps it defines to the new URI with the old one beside it' {
            Invoke-Apps -Apply | Out-Null
            $global:FakeGraph.Scopes | Should -Be @('Application.ReadWrite.All')
            foreach ($name in $script:Owned) {
                $sent = @(Get-RedirectsSent $name)
                $sent | Should -HaveCount 1 -Because "$name is set once"
                $wanted = if ($name -eq 'TenantKeep Role Activation') { @($script:New, $script:Old, $script:Mac) } else { @($script:New, $script:Old) }
                $sent[0] | Should -Be $wanted -Because "$name keeps the old URI beside the new one"
            }
        }

        It 'adds only the new URI to the original On-Call registration and the read app, keeping every URI there and changing nothing else' {
            Invoke-Apps -Apply | Out-Null
            $onCall = @($global:FakeGraph.Changes | Where-Object { $_.Name -eq 'TenantKeep On-Call' })
            $onCall | Should -HaveCount 1
            @($onCall[0].Params.Keys | Sort-Object) | Should -Be @('ApplicationId', 'PublicClient')
            @($onCall[0].Params.PublicClient.RedirectUris) | Should -Be @($script:Old, $script:Mac, 'msauth.example.other://auth', $script:New)

            $read = @($global:FakeGraph.Changes | Where-Object { $_.Name -eq 'TenantKeep' })
            $read | Should -HaveCount 1
            @($read[0].Params.Keys | Sort-Object) | Should -Be @('ApplicationId', 'PublicClient')
            @($read[0].Params.PublicClient.RedirectUris) | Should -Be @('http://localhost', $script:Old, $script:Mac, $script:New)
        }

        It 'says the read app must also gain the URI in Posture''s app.json' {
            $out = Invoke-Apps
            $out | Should -Match ([regex]::Escape("app.json (sharedWith, redirectUris). List $($script:New) there too"))
        }

        It 'run again, adds nothing more to the two registrations it does not define' {
            Invoke-Apps -Apply | Out-Null
            $out = Invoke-Apps -Apply
            $global:FakeGraph.Changes | Where-Object { $_.Name -in 'TenantKeep On-Call', 'TenantKeep' } | Should -BeNullOrEmpty
            $out | Should -Match ([regex]::Escape("'TenantKeep On-Call' ($($script:OnCallId)) already has $($script:New)"))
            $out | Should -Match ([regex]::Escape("'TenantKeep' ($($script:ReadId)) already has $($script:New)"))
            foreach ($name in $script:Owned) {
                (@(Get-RedirectsSent $name))[0] | Should -Contain $script:Old
            }
        }

        It 'with the old URI''s line deleted, as the help says, sets the seven to the new URI alone and still only adds to the other two' {
            $lines = Get-Content $script:Script
            $pattern = '^\s*' + [regex]::Escape("'$($script:Old)'") + '\s*$'
            @($lines | Where-Object { $_ -match $pattern }) | Should -HaveCount 1 -Because 'the help names one line to delete'
            $copy = Join-Path $TestDrive 'New-OnCallApps.ps1'
            Set-Content -Path $copy -Value @($lines | Where-Object { $_ -notmatch $pattern })

            Invoke-AppsAt $copy -Apply | Out-Null
            foreach ($name in $script:Owned) {
                $sent = @(Get-RedirectsSent $name)
                $sent | Should -HaveCount 1 -Because "$name is set once"
                $wanted = if ($name -eq 'TenantKeep Role Activation') { @($script:New, $script:Mac) } else { @($script:New) }
                $sent[0] | Should -Be $wanted -Because "$name no longer carries the old URI"
            }
            @(Get-RedirectsSent 'TenantKeep On-Call')[0] | Should -Be @($script:Old, $script:Mac, 'msauth.example.other://auth', $script:New)
            @(Get-RedirectsSent 'TenantKeep')[0] | Should -Be @('http://localhost', $script:Old, $script:Mac, $script:New)
        }

        It 'adds the new URI to the original and read registrations before it writes any of the seven, so a stop later leaves those two done' {
            $global:FakeGraph.NoMam = $true
            { Invoke-Apps -Apply } | Should -Throw "*Expected one service named 'Microsoft Mobile Application Management'*"
            $names = @($global:FakeGraph.Changes | ForEach-Object Name)
            $names[0..1] | Should -Be @('TenantKeep On-Call', 'TenantKeep')
            @(Get-RedirectsSent 'TenantKeep On-Call')[0] | Should -Contain $script:New
            @(Get-RedirectsSent 'TenantKeep')[0] | Should -Contain $script:New
        }
    }

    Context 'With none of the seven made yet' {
        It 'without -Apply, calls no create or update cmdlet, signs in to read only, and plans each create' {
            $out = Invoke-Apps
            $global:FakeGraph.Changes | Should -BeNullOrEmpty
            $global:FakeGraph.Scopes | Should -Be @('Application.Read.All')
            foreach ($name in $script:Owned) {
                $out | Should -Match ([regex]::Escape("PLAN Create '$name'"))
            }
            $out | Should -Not -Match 'DO  '
            $out | Should -Match 'Nothing changed\. Run again with -Apply\.'
            $global:FakeGraph.Apps | Should -HaveCount 2 -Because 'only the two registrations the script does not define exist'
        }

        It 'creates each with the new URI and the old one' {
            Invoke-Apps -Apply | Out-Null
            foreach ($name in $script:Owned) {
                $made = @($global:FakeGraph.Changes | Where-Object { $_.Kind -eq 'New' -and $_.Name -eq $name })
                $made | Should -HaveCount 1 -Because "$name is created"
                @($made[0].Params.PublicClient.RedirectUris) | Should -Contain $script:New
                @($made[0].Params.PublicClient.RedirectUris) | Should -Contain $script:Old
            }
        }
    }

    Context 'When Connect-MgGraph leaves nobody signed in' {
        It 'stops with a plain line and changes nothing, rather than StrictMode''s missing Account property' {
            $global:FakeGraph.NoContext = $true
            $thrown = $null
            try { Invoke-Apps -Apply | Out-Null } catch { $thrown = $_.Exception.Message }
            $thrown | Should -Not -BeNullOrEmpty
            $thrown | Should -BeLike '*Not signed in to Microsoft Graph*Run Connect-MgGraph first, or pass -TenantId*'
            $thrown | Should -Not -BeLike "*property 'Account'*"
            $global:FakeGraph.Changes | Should -BeNullOrEmpty
        }
    }

    Context 'In the wrong tenant' {
        It 'stops before any change when the read app is not in the tenant' {
            $global:FakeGraph.Apps.RemoveAll({ param($a) $a.AppId -eq $script:ReadId }) | Out-Null
            # Through the stand-in check, as every other run here: a run that reached the real
            # Graph cmdlets would fail for another reason and could still match (N3 review, R2-1).
            { Invoke-Apps -Apply } | Should -Throw "*shared read app ($($script:ReadId))*Nothing was changed*"
            $global:FakeGraph.Changes | Should -BeNullOrEmpty
        }

        It 'stops before any change when the On-Call registration is not in the tenant' {
            $global:FakeGraph.Apps.RemoveAll({ param($a) $a.AppId -eq $script:OnCallId }) | Out-Null
            { Invoke-Apps -Apply } | Should -Throw "*does not own the On-Call registration ($($script:OnCallId))*"
            $global:FakeGraph.Changes | Should -BeNullOrEmpty
        }
    }

    It 'names the same read and original registrations as docs/app-registrations.json' {
        $list = (Get-Content -Raw (Join-Path $PSScriptRoot '..' '..' '..' 'docs' 'app-registrations.json') | ConvertFrom-Json).registrations
        ($list | Where-Object key -EQ 'read').clientId | Should -Be $script:ReadId
        ($list | Where-Object key -EQ 'actions').clientId | Should -Be $script:OnCallId
    }
}
