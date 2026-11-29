#Requires -Version 7.4
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
    Runs New-RelayServiceTrust.ps1 against a fake Azure CLI and a fake relay, so nothing here
    signs in or calls Azure, Entra or the relay. The fake answers each az call from the state
    a test sets up and records every call, so a test can say what the script would change.

    Invoke-Pester ./watch/infra/tests
#>

BeforeAll {
    $script:Trust = Join-Path $PSScriptRoot '..' 'New-RelayServiceTrust.ps1'
    $global:FakeTenant = '11111111-1111-1111-1111-111111111111'
    $global:FakePrincipal = '22222222-2222-2222-2222-222222222222'
    $global:FakeRoleId = '33333333-3333-3333-3333-333333333333'

    function global:New-FakeApp([string] $AppId, [string] $Name) {
        [pscustomobject]@{
            id             = "object-$AppId"
            appId          = $AppId
            displayName    = $Name
            signInAudience = 'AzureADMyOrg'
            identifierUris = @("api://$AppId")
            api            = [pscustomobject]@{ requestedAccessTokenVersion = 2 }
            appRoles       = @([pscustomobject]@{ id = $global:FakeRoleId; value = 'Alerts.Send'; isEnabled = $true })
        }
    }

    function script:Invoke-Trust {
        $global:FakeAz.Calls.Clear()
        & $script:Trust @args *>&1 | Out-String -Width 400
    }

    # The Azure CLI, as far as the script uses it. --display-name matches the start of a name,
    # as the real one does; a displayName eq filter matches the whole name, ignoring case, as
    # Microsoft Graph does.
    function global:az {
        $line = $args -join ' '
        $global:FakeAz.Calls.Add($line)
        $global:LASTEXITCODE = 0
        $state = $global:FakeAz
        $first = $line -match "--query '\[0\]'"
        if ($line -like 'account show*') {
            return (@{ tenantId = $global:FakeTenant; user = @{ name = 'admin@example.invalid' } } | ConvertTo-Json)
        }
        if ($line -like 'ad app list*') {
            $found = @(if ($line -match "--display-name (.+?) --") {
                    $prefix = $Matches[1]; $state.Apps | Where-Object { $_.displayName.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) }
                } elseif ($line -match "--filter displayName eq '(.+?)'") {
                    $whole = $Matches[1]; $state.Apps | Where-Object { $_.displayName -eq $whole }
                } else { $state.Apps })
            if ($first) { if ($found.Count) { return ($found[0] | ConvertTo-Json -Depth 10) } return '' }
            return (ConvertTo-Json -Depth 10 -InputObject $found)
        }
        if ($line -like 'ad app create*') {
            $made = New-FakeApp '44444444-4444-4444-4444-444444444444' 'TenantKeep Relay'
            $state.Apps.Add($made)
            return ($made | ConvertTo-Json -Depth 10)
        }
        if ($line -like 'ad sp list*') {
            return (@{ id = 'sp-object'; appRoleAssignmentRequired = $true } | ConvertTo-Json)
        }
        if ($line -like 'functionapp identity show*') { return $global:FakePrincipal }
        if ($line -like 'rest --method GET*appRoleAssignedTo*') {
            return (@{ value = @(@{ principalId = $global:FakePrincipal; appRoleId = $global:FakeRoleId; principalDisplayName = 'watch' }) } | ConvertTo-Json -Depth 5)
        }
        if ($line -like 'functionapp config appsettings list --name kainor-relay-prod-func*') {
            $rows = @($state.RelaySettings.GetEnumerator() | ForEach-Object { @{ name = $_.Key; value = $_.Value } })
            return (ConvertTo-Json -Depth 5 -InputObject $rows)
        }
        if ($line -like 'functionapp config appsettings list --name kainor-watch-prod-func*') {
            if ($state.WatchAudience) { return (@{ name = 'RELAY_SERVICE_AUDIENCE'; value = $state.WatchAudience } | ConvertTo-Json) }
            return ''
        }
        if ($line -like 'functionapp config appsettings set*' -or $line -like 'rest --method P*' -or $line -like 'ad sp create*') { return '' }
        throw "The fake Azure CLI has no answer for: az $line"
    }

    # The relay's answer to an anonymous POST on /relay/service.
    function global:Invoke-WebRequest {
        [pscustomobject]@{ StatusCode = $global:FakeAz.Status }
    }
}

AfterAll {
    Remove-Item function:global:az -ErrorAction SilentlyContinue
    Remove-Item function:global:Invoke-WebRequest -ErrorAction SilentlyContinue
    Remove-Item function:global:New-FakeApp -ErrorAction SilentlyContinue
    Remove-Variable FakeAz, FakeTenant, FakePrincipal, FakeRoleId -Scope Global -ErrorAction SilentlyContinue
}

Describe 'New-RelayServiceTrust.ps1' {
    BeforeEach {
        $global:FakeAz = @{
            Apps          = [System.Collections.Generic.List[object]]::new()
            RelaySettings = [ordered]@{}
            WatchAudience = $null
            Status        = 401
            Calls         = [System.Collections.Generic.List[string]]::new()
        }
    }

    Describe 'Which registration it adopts' {
        It 'never adopts one whose name only starts with TenantKeep Relay' {
            $global:FakeAz.Apps.Add((New-FakeApp 'aaaaaaaa-0000-0000-0000-000000000001' 'TenantKeep Relay (old)'))
            $out = Invoke-Trust -Apply
            $global:FakeAz.Calls | Where-Object { $_ -like 'ad app create*' } | Should -HaveCount 1
            $out | Should -Not -Match 'aaaaaaaa-0000-0000-0000-000000000001'
        }

        It 'stops, changing nothing, when the exact name has a different application ID from the one the relay names' {
            $global:FakeAz.Apps.Add((New-FakeApp 'bbbbbbbb-0000-0000-0000-000000000002' 'TenantKeep Relay'))
            $global:FakeAz.RelaySettings['SERVICE_TENANT_ID'] = $global:FakeTenant
            $global:FakeAz.RelaySettings['SERVICE_CLIENT_ID'] = 'cccccccc-0000-0000-0000-000000000003'
            $global:FakeAz.RelaySettings['SERVICE_CALLER_ID'] = $global:FakePrincipal
            { & $script:Trust -Apply *>&1 | Out-Null } | Should -Throw '*cccccccc-0000-0000-0000-000000000003*'
            $global:FakeAz.Calls | Where-Object { $_ -like '*appsettings set*' -or $_ -like 'rest --method P*' -or $_ -like 'ad app create*' } | Should -BeNullOrEmpty
        }

        It 'stops, changing nothing, when the relay names none and one of that name exists, and prints its application ID' {
            $global:FakeAz.Apps.Add((New-FakeApp 'dddddddd-0000-0000-0000-000000000004' 'TenantKeep Relay'))
            { & $script:Trust -Apply *>&1 | Out-Null } | Should -Throw '*dddddddd-0000-0000-0000-000000000004*-RelayClientId*'
            $global:FakeAz.Calls | Where-Object { $_ -like '*appsettings set*' -or $_ -like 'rest --method P*' -or $_ -like 'ad app create*' } | Should -BeNullOrEmpty
        }

        It 'stops, changing nothing, when the registration the relay names differs from the name only in case' {
            $global:FakeAz.Apps.Add((New-FakeApp 'abcdabcd-0000-0000-0000-000000000008' 'tenantkeep relay'))
            $global:FakeAz.RelaySettings['SERVICE_TENANT_ID'] = $global:FakeTenant
            $global:FakeAz.RelaySettings['SERVICE_CLIENT_ID'] = 'abcdabcd-0000-0000-0000-000000000008'
            $global:FakeAz.RelaySettings['SERVICE_CALLER_ID'] = $global:FakePrincipal
            { & $script:Trust -Apply *>&1 | Out-Null } | Should -Throw "*named 'tenantkeep relay', not exactly 'TenantKeep Relay'*"
            $global:FakeAz.Calls | Where-Object { $_ -like '*appsettings set*' -or $_ -like 'rest --method P*' -or $_ -like 'ad app create*' -or $_ -like 'ad sp create*' } | Should -BeNullOrEmpty
        }

        It 'warns of a registration differing only in case when the relay names none, and does not use it' {
            $global:FakeAz.Apps.Add((New-FakeApp 'abcdabcd-0000-0000-0000-000000000009' 'tenantkeep relay'))
            $out = Invoke-Trust -Apply
            $out | Should -Match "but for case, and not used: 'tenantkeep relay' abcdabcd-0000-0000-0000-000000000009"
            $out | Should -Match 'relayClientId\s+44444444-4444-4444-4444-444444444444'
        }

        It 'says how to go on when the relay names a registration that no longer exists' {
            $global:FakeAz.RelaySettings['SERVICE_TENANT_ID'] = $global:FakeTenant
            $global:FakeAz.RelaySettings['SERVICE_CLIENT_ID'] = 'deadbeef-0000-0000-0000-00000000000a'
            { & $script:Trust -Apply *>&1 | Out-Null } | Should -Throw '*deadbeef-0000-0000-0000-00000000000a*remove that setting from the relay*SERVICE_CLIENT_ID*'
            $global:FakeAz.Calls | Where-Object { $_ -like '*appsettings set*' -or $_ -like '*appsettings delete*' -or $_ -like 'rest --method P*' -or $_ -like 'ad app create*' } | Should -BeNullOrEmpty
        }

        It 'says the tenant differs, and gives no delete, when the relay names a registration not found in the tenant signed in to' {
            $global:FakeAz.RelaySettings['SERVICE_TENANT_ID'] = '55555555-5555-5555-5555-555555555555'
            $global:FakeAz.RelaySettings['SERVICE_CLIENT_ID'] = 'deadbeef-0000-0000-0000-00000000000a'
            $thrown = $null
            try { & $script:Trust -Apply *>&1 | Out-Null } catch { $thrown = $_.Exception.Message }
            $thrown | Should -BeLike "*SERVICE_TENANT_ID is 55555555-5555-5555-5555-555555555555, a different tenant*az login --tenant 55555555-5555-5555-5555-555555555555*"
            $thrown | Should -BeLike "*this tenant, $($global:FakeTenant)*"
            $thrown | Should -Not -BeLike '*appsettings delete*'
            $global:FakeAz.Calls | Where-Object { $_ -like '*appsettings set*' -or $_ -like '*appsettings delete*' -or $_ -like 'rest --method P*' -or $_ -like 'ad app create*' } | Should -BeNullOrEmpty
        }

        It 'warns of a registration differing only in case beside the one it adopts, and does not use it' {
            $global:FakeAz.Apps.Add((New-FakeApp 'dddddddd-0000-0000-0000-000000000004' 'TenantKeep Relay'))
            $global:FakeAz.Apps.Add((New-FakeApp 'abcdabcd-0000-0000-0000-000000000009' 'tenantkeep relay'))
            $global:FakeAz.RelaySettings['SERVICE_TENANT_ID'] = $global:FakeTenant
            $global:FakeAz.RelaySettings['SERVICE_CLIENT_ID'] = 'dddddddd-0000-0000-0000-000000000004'
            $global:FakeAz.RelaySettings['SERVICE_CALLER_ID'] = $global:FakePrincipal
            $out = Invoke-Trust -Apply
            $out | Should -Match "but for case, and not used: 'tenantkeep relay' abcdabcd-0000-0000-0000-000000000009"
            $out | Should -Match 'relayClientId\s+dddddddd-0000-0000-0000-000000000004'
            $global:FakeAz.Calls | Where-Object { $_ -like 'ad app create*' -or $_ -like '*abcdabcd-0000-0000-0000-000000000009*' } | Should -BeNullOrEmpty
        }

        It 'adopts the one with the exact name and the application ID given' {
            $global:FakeAz.Apps.Add((New-FakeApp 'dddddddd-0000-0000-0000-000000000004' 'TenantKeep Relay'))
            $out = Invoke-Trust -RelayClientId 'dddddddd-0000-0000-0000-000000000004'
            $out | Should -Match 'relayClientId\s+dddddddd-0000-0000-0000-000000000004'
            $global:FakeAz.Calls | Where-Object { $_ -like 'ad app create*' } | Should -BeNullOrEmpty
        }

        It 'uses the one the relay names when two share the exact name, and warns of the other' {
            $global:FakeAz.Apps.Add((New-FakeApp 'eeeeeeee-0000-0000-0000-000000000005' 'TenantKeep Relay'))
            $global:FakeAz.Apps.Add((New-FakeApp 'ffffffff-0000-0000-0000-000000000006' 'TenantKeep Relay'))
            $global:FakeAz.RelaySettings['SERVICE_CLIENT_ID'] = 'ffffffff-0000-0000-0000-000000000006'
            $out = Invoke-Trust
            $out | Should -Match 'relayClientId\s+ffffffff-0000-0000-0000-000000000006'
            $out | Should -Match 'and not used: eeeeeeee-0000-0000-0000-000000000005'
        }

        It 'uses the registration it creates, by the application ID the create returns' {
            $out = Invoke-Trust -Apply
            $out | Should -Match 'relayClientId\s+44444444-4444-4444-4444-444444444444'
            $global:FakeAz.Calls | Where-Object { $_ -like '*appsettings set --name kainor-relay-prod-func*SERVICE_CLIENT_ID=44444444-4444-4444-4444-444444444444*' } | Should -HaveCount 1
        }
    }

    Describe 'When the alert service moves onto the route' {
        BeforeEach {
            $script:Ready = 'abababab-0000-0000-0000-000000000007'
            $global:FakeAz.Apps.Add((New-FakeApp $script:Ready 'TenantKeep Relay'))
        }

        It 'does not move it when the relay answers 401 but had no settings, as a relay that refuses everyone does' {
            $out = Invoke-Trust -Apply -RelayClientId $script:Ready
            $global:FakeAz.Calls | Where-Object { $_ -like '*appsettings set --name kainor-relay-prod-func*' } | Should -HaveCount 1
            $global:FakeAz.Calls | Where-Object { $_ -like '*RELAY_SERVICE_AUDIENCE=*' } | Should -BeNullOrEmpty
            $out | Should -Match 'SKIP The relay answers 401'
        }

        It 'does not move it when the relay names another identity' {
            $global:FakeAz.RelaySettings['SERVICE_TENANT_ID'] = $global:FakeTenant
            $global:FakeAz.RelaySettings['SERVICE_CLIENT_ID'] = $script:Ready
            $global:FakeAz.RelaySettings['SERVICE_CALLER_ID'] = '99999999-9999-9999-9999-999999999999'
            Invoke-Trust -Apply | Out-Null
            $global:FakeAz.Calls | Where-Object { $_ -like '*RELAY_SERVICE_AUDIENCE=*' } | Should -BeNullOrEmpty
        }

        It 'moves it when the relay answers 401 and already had its settings' {
            $global:FakeAz.RelaySettings['SERVICE_TENANT_ID'] = $global:FakeTenant
            $global:FakeAz.RelaySettings['SERVICE_CLIENT_ID'] = $script:Ready
            $global:FakeAz.RelaySettings['SERVICE_CALLER_ID'] = $global:FakePrincipal
            $out = Invoke-Trust -Apply
            $global:FakeAz.Calls | Where-Object { $_ -like "*appsettings set --name kainor-watch-prod-func*RELAY_SERVICE_AUDIENCE=api://$($script:Ready)*" } | Should -HaveCount 1
            $global:FakeAz.Calls | Where-Object { $_ -like '*appsettings set --name kainor-relay-prod-func*' } | Should -BeNullOrEmpty
            $out | Should -Match 'is not checked here'
        }

        It 'does not move it when the relay does not answer 401, whatever its settings' {
            $global:FakeAz.RelaySettings['SERVICE_TENANT_ID'] = $global:FakeTenant
            $global:FakeAz.RelaySettings['SERVICE_CLIENT_ID'] = $script:Ready
            $global:FakeAz.RelaySettings['SERVICE_CALLER_ID'] = $global:FakePrincipal
            $global:FakeAz.Status = 404
            $out = Invoke-Trust -Apply
            $global:FakeAz.Calls | Where-Object { $_ -like '*RELAY_SERVICE_AUDIENCE=*' } | Should -BeNullOrEmpty
            $out | Should -Match 'answered 404'
        }
    }
}
