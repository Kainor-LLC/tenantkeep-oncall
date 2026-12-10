#Requires -Version 7.4
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
    Runs New-CaeTestAccount.ps1 against stand-ins for Connect-MgGraph, Get-MgContext and
    Invoke-MgGraphRequest, so nothing here signs in or calls Entra. As in the other tests
    here, each stand-in is bound by an alias, which PowerShell finds before the Graph
    module's function, and every run checks that first. The stand-in for Microsoft Graph
    answers the reads and records every request that would change something.

    The script itself requires the Microsoft.Graph.Authentication module to be installed,
    though none of its commands is called here.

    pwsh -Command "Invoke-Pester ./tools/setup/tests"
#>

BeforeAll {
    $script:Script = Join-Path $PSScriptRoot '..' 'New-CaeTestAccount.ps1'
    $script:StandIns = 'Connect-MgGraph', 'Get-MgContext', 'Invoke-MgGraphRequest'

    function script:Invoke-Cae {
        foreach ($name in $script:StandIns) {
            $found = Get-Command $name
            if ($found.CommandType -ne 'Alias' -or $found.Definition -ne "Fake_$name") { throw "$name is not the stand-in, so the script is not run." }
        }
        & $script:Script -User 'cae-test@example.invalid' @args *>&1 | Out-String -Width 400
    }

    function global:ConvertTo-FakeCae($Value) { $Value | ConvertTo-Json -Depth 10 | ConvertFrom-Json }

    function global:Fake_Connect-MgGraph {
        [CmdletBinding()] param([string[]] $Scopes, [string] $TenantId, [switch] $NoWelcome)
        $global:FakeCae.Scopes = $Scopes
    }
    function global:Fake_Get-MgContext {
        if ($global:FakeCae.NoContext) { return $null }
        [pscustomobject]@{ Account = 'admin@example.invalid'; TenantId = '11111111-1111-1111-1111-111111111111' }
    }

    function global:Fake_Invoke-MgGraphRequest {
        [CmdletBinding()] param([string] $Method, [string] $Uri, [string] $Body, [string] $ContentType, [string] $OutputType)
        $state = $global:FakeCae
        $state.Requests.Add("$Method $Uri")
        if ($Method -ne 'GET') {
            $state.Sent.Add([pscustomobject]@{ Method = $Method; Uri = $Uri })
            return ConvertTo-FakeCae @{ id = 'account-1' }
        }
        if ($Uri -like '/v1.0/users/*') {
            if (-not $state.AccountExists) { throw 'Stand-in: Request_ResourceNotFound 404' }
            return ConvertTo-FakeCae @{ id = 'account-1'; userPrincipalName = 'cae-test@example.invalid'; displayName = 'TenantKeep CAE Test'; accountEnabled = $state.Enabled }
        }
        if ($Uri -like '*/roleDefinitions?*') { return ConvertTo-FakeCae @{ value = @(@{ id = 'role-1'; displayName = 'Reports Reader'; templateId = 'role-1' }) } }
        if ($Uri -like '*/roleAssignments?*') { return ConvertTo-FakeCae @{ value = @($state.Active) } }
        if ($Uri -like '*/roleEligibilitySchedules?*') { return ConvertTo-FakeCae @{ value = @() } }
        throw "The stand-in has no answer for $Method $Uri"
    }

    foreach ($name in $script:StandIns) { Set-Alias -Name $name -Value "Fake_$name" -Scope Global -Force }
}

AfterAll {
    foreach ($name in $script:StandIns) {
        Remove-Item "alias:$name" -Force -ErrorAction SilentlyContinue
        Remove-Item "function:global:Fake_$name" -ErrorAction SilentlyContinue
    }
    Remove-Item function:global:ConvertTo-FakeCae -ErrorAction SilentlyContinue
    Remove-Variable FakeCae -Scope Global -ErrorAction SilentlyContinue
}

Describe 'New-CaeTestAccount.ps1' {
    BeforeEach {
        $global:FakeCae = @{
            Requests      = [System.Collections.Generic.List[string]]::new()
            Sent          = [System.Collections.Generic.List[object]]::new()
            Scopes        = $null
            NoContext     = $false
            AccountExists = $true
            Enabled       = $false
            Active        = @()
        }
    }

    It 'without -Apply signs in to read only, sends nothing and says it changed nothing' {
        $out = Invoke-Cae
        $global:FakeCae.Scopes | Should -Be @('User.Read.All', 'RoleManagement.Read.Directory')
        $global:FakeCae.Sent | Should -BeNullOrEmpty
        $out | Should -Match ([regex]::Escape('PLAN Allow cae-test@example.invalid to sign in again'))
        $out | Should -Match ([regex]::Escape('PLAN Make cae-test@example.invalid eligible for Reports Reader through PIM for P1D'))
        $out | Should -Match 'Dry run: nothing changed\. Run again with -Apply\.'
    }

    It 'without -Apply and with no such account, plans to create it and sends nothing' {
        $global:FakeCae.AccountExists = $false
        $out = Invoke-Cae
        $global:FakeCae.Sent | Should -BeNullOrEmpty
        $out | Should -Match ([regex]::Escape('PLAN Create the member account cae-test@example.invalid'))
        $out | Should -Match 'Dry run: nothing changed'
    }

    It 'with -Apply sends the changes it planned' {
        Invoke-Cae -Apply | Out-Null
        $global:FakeCae.Scopes | Should -Be @('User.ReadWrite.All', 'RoleEligibilitySchedule.ReadWrite.Directory', 'RoleManagement.Read.Directory')
        @($global:FakeCae.Sent | ForEach-Object { "$($_.Method) $($_.Uri)" }) | Should -Be @(
            'PATCH /v1.0/users/account-1',
            'POST /v1.0/roleManagement/directory/roleEligibilityScheduleRequests')
    }

    It 'stops with a plain line, before any read or change, when Connect-MgGraph leaves nobody signed in' {
        $global:FakeCae.NoContext = $true
        { Invoke-Cae -Apply } | Should -Throw '*Not signed in to Microsoft Graph, so nothing was changed*'
        $global:FakeCae.Requests | Should -BeNullOrEmpty
    }

    It 'with -Apply and the role already active, warns and still sends the changes, as its help says' {
        $global:FakeCae.Active = @(@{ id = 'assignment-1' })
        $out = Invoke-Cae -Apply
        $out | Should -Match ([regex]::Escape('cae-test@example.invalid holds Reports Reader actively'))
        @($global:FakeCae.Sent | ForEach-Object { "$($_.Method) $($_.Uri)" }) | Should -Be @(
            'PATCH /v1.0/users/account-1',
            'POST /v1.0/roleManagement/directory/roleEligibilityScheduleRequests')
    }
}
