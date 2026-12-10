#Requires -Version 7.4
#Requires -Modules @{ ModuleName = 'Pester'; ModuleVersion = '5.0' }
<#
    Runs Set-OnCallOriginalApp.ps1 against stand-ins for the Microsoft Graph PowerShell
    cmdlets it calls, so nothing here signs in or calls Entra. As in the other tests here,
    each stand-in is bound by an alias, which PowerShell finds before the Graph module's
    function, and every run checks that first. The stand-in registration lacks the consent
    page and one write permission, so the script has something to change, and the stand-in
    for Update-MgApplication records each change.

    pwsh -Command "Invoke-Pester ./tools/setup/tests"
#>

BeforeAll {
    $script:Script = Join-Path $PSScriptRoot '..' 'Set-OnCallOriginalApp.ps1'
    $script:RealList = Join-Path $PSScriptRoot '..' '..' '..' 'docs' 'app-registrations.json'
    $script:Actions = ((Get-Content -Raw $script:RealList | ConvertFrom-Json).registrations | Where-Object key -EQ 'actions')
    $script:StandIns = 'Connect-MgGraph', 'Get-MgContext', 'Disconnect-MgGraph', 'Get-MgApplication',
    'Get-MgServicePrincipal', 'Update-MgApplication'

    function script:Invoke-Original {
        foreach ($name in $script:StandIns) {
            $found = Get-Command $name
            if ($found.CommandType -ne 'Alias' -or $found.Definition -ne "Fake_$name") { throw "$name is not the stand-in, so the script is not run." }
        }
        & $script:Script @args *>&1 | Out-String -Width 400
    }

    function global:Fake_Connect-MgGraph {
        [CmdletBinding()] param([string[]] $Scopes, [string] $TenantId, [switch] $NoWelcome)
        $global:FakeOriginal.Scopes = $Scopes
    }
    function global:Fake_Get-MgContext {
        if ($global:FakeOriginal.NoContext) { return $null }
        [pscustomobject]@{ Account = 'admin@example.invalid'; TenantId = '11111111-1111-1111-1111-111111111111' }
    }
    function global:Fake_Disconnect-MgGraph { [CmdletBinding()] param() }

    function global:Fake_Get-MgApplication {
        [CmdletBinding()] param([string] $Filter)
        $global:FakeOriginal.Reads.Add("application $Filter")
        # Every write permission listed but the first, and no consent page.
        $listed = @($script:Actions.scopes | Select-Object -Skip 1 | ForEach-Object { [pscustomobject]@{ Id = "scope-$_"; Type = 'Scope' } })
        [pscustomobject]@{
            Id = 'object-original'; AppId = $script:Actions.clientId; DisplayName = 'TenantKeep On-Call'
            Web = [pscustomobject]@{ RedirectUris = @() }
            RequiredResourceAccess = @([pscustomobject]@{ ResourceAppId = '00000003-0000-0000-c000-000000000000'; ResourceAccess = $listed })
        }
    }
    function global:Fake_Get-MgServicePrincipal {
        [CmdletBinding()] param([string] $Filter)
        $global:FakeOriginal.Reads.Add("service principal $Filter")
        [pscustomobject]@{ Id = 'sp-graph'; Oauth2PermissionScopes = @($script:Actions.scopes | ForEach-Object { [pscustomobject]@{ Value = $_; Id = "scope-$_" } }) }
    }
    function global:Fake_Update-MgApplication {
        [CmdletBinding()] param([string] $ApplicationId, $Web, $RequiredResourceAccess, [string] $DisplayName)
        $global:FakeOriginal.Updates.Add(@{} + $PSBoundParameters)
    }

    foreach ($name in $script:StandIns) { Set-Alias -Name $name -Value "Fake_$name" -Scope Global -Force }
}

AfterAll {
    foreach ($name in $script:StandIns) {
        Remove-Item "alias:$name" -Force -ErrorAction SilentlyContinue
        Remove-Item "function:global:Fake_$name" -ErrorAction SilentlyContinue
    }
    Remove-Variable FakeOriginal -Scope Global -ErrorAction SilentlyContinue
}

Describe 'Set-OnCallOriginalApp.ps1' {
    BeforeEach {
        $global:FakeOriginal = @{
            Updates   = [System.Collections.Generic.List[object]]::new()
            Reads     = [System.Collections.Generic.List[string]]::new()
            Scopes    = $null
            NoContext = $false
        }
    }

    It 'without -Apply signs in to read only, changes nothing and prints each change it would make' {
        $out = Invoke-Original -Rename
        $global:FakeOriginal.Scopes | Should -Be @('Application.Read.All')
        $global:FakeOriginal.Updates | Should -BeNullOrEmpty
        $out | Should -Match ([regex]::Escape('PLAN Add the web redirect URI https://tenantkeep.app/consent/'))
        $out | Should -Match ([regex]::Escape("PLAN Add 1 permission(s), keeping the $(@($script:Actions.scopes).Count - 1) Microsoft Graph permission(s) already listed: $(@($script:Actions.scopes)[0])"))
        $out | Should -Match ([regex]::Escape("PLAN Rename 'TenantKeep On-Call' to '$($script:Actions.name)'"))
        $out | Should -Match 'Nothing changed\. Run again with -Apply\.'
    }

    It 'with -Apply makes the three changes it planned' {
        Invoke-Original -Rename -Apply | Out-Null
        $global:FakeOriginal.Scopes | Should -Be @('Application.ReadWrite.All')
        $global:FakeOriginal.Updates | Should -HaveCount 3
        @($global:FakeOriginal.Updates[0].Web.RedirectUris) | Should -Be @('https://tenantkeep.app/consent/')
        $global:FakeOriginal.Updates[2].DisplayName | Should -Be $script:Actions.name
    }

    It 'stops with a plain line, before any read or change, when Connect-MgGraph leaves nobody signed in' {
        $global:FakeOriginal.NoContext = $true
        { Invoke-Original -Rename -Apply } | Should -Throw '*Not signed in to Microsoft Graph, so nothing was changed*'
        $global:FakeOriginal.Reads | Should -BeNullOrEmpty
        $global:FakeOriginal.Updates | Should -BeNullOrEmpty
    }
}
