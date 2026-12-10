#Requires -Version 7.4
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
    Runs New-AppProtectionTestPolicy.ps1 against a stand-in for Invoke-MgGraphRequest, so
    nothing here signs in or calls Intune. The Graph module's commands are PowerShell
    functions that the script's #Requires imports over any function of the same name, so
    each stand-in is bound by an alias, which PowerShell finds first, and every run checks
    that first. The stand-in answers a policy that already exists and records every request
    that would change something.

    The script itself requires the Microsoft.Graph.Authentication module to be installed,
    though none of its commands is called here.

    pwsh -Command "Invoke-Pester ./tools/setup/tests"
#>

BeforeAll {
    $script:Script = Join-Path $PSScriptRoot '..' 'New-AppProtectionTestPolicy.ps1'
    $script:StandIns = 'Connect-MgGraph', 'Get-MgContext', 'Disconnect-MgGraph', 'Invoke-MgGraphRequest'

    function script:Invoke-Policy {
        foreach ($name in $script:StandIns) {
            $found = Get-Command $name
            if ($found.CommandType -ne 'Alias' -or $found.Definition -ne "Fake_$name") { throw "$name is not the stand-in, so the script is not run." }
        }
        $global:FakeIntune.Sent.Clear()
        & $script:Script -User 'someone@example.invalid' @args *>&1 | Out-String -Width 400
    }

    function global:ConvertTo-FakeObject($Value) { $Value | ConvertTo-Json -Depth 10 | ConvertFrom-Json }

    function global:Fake_Connect-MgGraph { [CmdletBinding()] param([string[]] $Scopes, [string] $TenantId, [switch] $NoWelcome) }
    function global:Fake_Get-MgContext {
        if ($global:FakeIntune.NoContext) { return $null }
        [pscustomobject]@{ Account = 'admin@example.invalid'; TenantId = '11111111-1111-1111-1111-111111111111' }
    }
    function global:Fake_Disconnect-MgGraph { [CmdletBinding()] param() }

    function global:Fake_Invoke-MgGraphRequest {
        [CmdletBinding()] param([string] $Method, [string] $Uri, [string] $Body, [string] $ContentType, [string] $OutputType)
        $state = $global:FakeIntune
        $state.Requests.Add("$Method $Uri")
        if ($Method -ne 'GET') {
            $state.Sent.Add([pscustomobject]@{ Method = $Method; Uri = $Uri; Body = if ($Body) { $Body | ConvertFrom-Json } else { $null } })
            if ($Uri -like '*/targetApps') { $state.Targeted = @(($Body | ConvertFrom-Json).apps | ForEach-Object { $_.mobileAppIdentifier.bundleId }) }
            return $null
        }
        if ($Uri -like '*/licenseDetails') {
            return ConvertTo-FakeObject @{ value = @(@{ servicePlans = @($state.Plans) }) }
        }
        if ($Uri -like '/v1.0/users/*') { return ConvertTo-FakeObject @{ id = 'person-1'; userPrincipalName = 'someone@example.invalid'; displayName = 'Someone' } }
        if ($Uri -like '/v1.0/groups/group-1/members*') { return ConvertTo-FakeObject @{ value = @(@{ id = 'person-1' }) } }
        if ($Uri -like '/v1.0/groups?*') { return ConvertTo-FakeObject @{ value = @(@{ id = 'group-1'; displayName = 'TenantKeep App Protection Test'; securityEnabled = $true }) } }
        if ($Uri -like '*/iosManagedAppProtections/policy-1?*') {
            return ConvertTo-FakeObject @{
                apps                                 = @($state.Targeted | ForEach-Object { @{ mobileAppIdentifier = @{ bundleId = $_ } } })
                assignments                          = @(@{ target = @{ groupId = 'group-1' } })
                notificationRestriction              = 'allow'
                pinRequired                          = $true
                allowedOutboundClipboardSharingLevel = 'managedAppsWithPasteIn'
            }
        }
        if ($Uri -like '*/iosManagedAppProtections?*') { return ConvertTo-FakeObject @{ value = @(@{ id = 'policy-1'; displayName = 'TenantKeep On-Call Test' }) } }
        if ($Uri -like '*/targetedManagedAppConfigurations?*') { return ConvertTo-FakeObject @{ value = @() } }
        throw "The stand-in has no answer for $Method $Uri"
    }

    foreach ($name in $script:StandIns) { Set-Alias -Name $name -Value "Fake_$name" -Scope Global -Force }
}

AfterAll {
    foreach ($name in $script:StandIns) {
        Remove-Item "alias:$name" -Force -ErrorAction SilentlyContinue
        Remove-Item "function:global:Fake_$name" -ErrorAction SilentlyContinue
    }
    Remove-Item function:global:ConvertTo-FakeObject -ErrorAction SilentlyContinue
    Remove-Variable FakeIntune -Scope Global -ErrorAction SilentlyContinue
}

Describe 'New-AppProtectionTestPolicy.ps1' {
    BeforeEach {
        $global:FakeIntune = @{
            Sent      = [System.Collections.Generic.List[object]]::new()
            Requests  = [System.Collections.Generic.List[string]]::new()
            Targeted  = @()
            Plans     = @(@{ servicePlanName = 'INTUNE_A'; provisioningStatus = 'Success' })
            NoContext = $false
        }
    }

    It 'plans to target TenantKeep On-Call''s bundle ID, and changes nothing without -Apply' {
        $out = Invoke-Policy
        $out | Should -Match ([regex]::Escape("PLAN Target 'TenantKeep On-Call Test' at the custom app com.kainor.tenantkeep.oncall"))
        $global:FakeIntune.Sent | Should -BeNullOrEmpty
    }

    It 'targets the policy at com.kainor.tenantkeep.oncall and nothing else' {
        Invoke-Policy -Apply | Out-Null
        $target = @($global:FakeIntune.Sent | Where-Object { $_.Uri -like '*/targetApps' })
        $target | Should -HaveCount 1
        @($target[0].Body.apps | ForEach-Object { $_.mobileAppIdentifier.bundleId }) | Should -Be @('com.kainor.tenantkeep.oncall')
    }

    It 'still targets another app when one is given' {
        Invoke-Policy -Apply -BundleId 'com.kainor.lapslock' | Out-Null
        $target = @($global:FakeIntune.Sent | Where-Object { $_.Uri -like '*/targetApps' })
        @($target[0].Body.apps | ForEach-Object { $_.mobileAppIdentifier.bundleId }) | Should -Be @('com.kainor.lapslock')
    }

    It 'sees Intune in Microsoft 365 Business Premium, whose Intune plan is INTUNE_SMBIZ' {
        $global:FakeIntune.Plans = @(
            @{ servicePlanName = 'INTUNE_A'; provisioningStatus = 'Disabled' },
            @{ servicePlanName = 'INTUNE_SMBIZ'; provisioningStatus = 'Success' },
            @{ servicePlanName = 'INTUNE_O365'; provisioningStatus = 'PendingActivation' })
        $out = Invoke-Policy
        $out | Should -Match 'They have an Intune licence'
        $out | Should -Not -Match 'has no Intune licence'
    }

    It 'still warns when no Intune plan is provisioned' {
        $global:FakeIntune.Plans = @(
            @{ servicePlanName = 'INTUNE_SMBIZ'; provisioningStatus = 'Disabled' },
            @{ servicePlanName = 'INTUNE_O365'; provisioningStatus = 'Success' })
        $out = Invoke-Policy
        $out | Should -Match 'has no Intune licence'
        $out | Should -Not -Match 'They have an Intune licence'
    }

    It 'stops with a plain line, before any read or change, when Connect-MgGraph leaves nobody signed in' {
        $global:FakeIntune.NoContext = $true
        { Invoke-Policy -Apply } | Should -Throw '*Not signed in to Microsoft Graph, so nothing was changed*'
        $global:FakeIntune.Requests | Should -BeNullOrEmpty
        $global:FakeIntune.Sent | Should -BeNullOrEmpty
    }
}
