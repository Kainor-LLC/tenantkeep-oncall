#Requires -Version 7.4
#Requires -Modules Microsoft.Graph.Applications
<#
.SYNOPSIS
    Creates your organization's own app registrations for TenantKeep On-Call, in your own
    tenant, and prints what the app needs to use them.

.DESCRIPTION
    TenantKeep On-Call can sign in through app registrations your organization creates,
    owns and can audit or delete, in place of Kainor's. This script creates them in the
    tenant you sign in to. Read it before you run it.

    Without -Apply it creates nothing: it signs in to read only, checks every name and
    permission, and prints in full what it would create and, with -GrantConsent, what
    consent it would grant. Run it again with -Apply to create.

    What it creates, each one single tenant (this organization only), a public client with
    no secret and no certificate, with "Allow public client flows" on as Kainor's own
    registrations have it, holding delegated permissions only:

      The read app (always). Every sign-in and every read goes through it. It holds exactly
      what TenantKeep allows a read app to hold, and nothing that can change your tenant:
        - the read permissions TenantKeep's own read registration holds, listed under
          "read" in docs/app-registrations.json
        - Application.Read.All and Directory.Read.All, which TenantKeep uses at sign-in to
          check that this organization owns the app it signed in through
        - User.Read, a read of the signed-in person's own profile, which the Entra admin
          center gives every new registration; TenantKeep never asks for it
        - openid, profile, offline_access and email, the sign-in scopes
      TenantKeep refuses to sign in through a read app that holds anything else.

      The write app (with -WriteApp). Each write switch in TenantKeep signs into it, as the
      person already signed in. It holds the permissions listed under "actions" in
      docs/app-registrations.json: every kind of write TenantKeep has.

      The app protection app (with -AppProtectionApp). Only for an organization that
      applies an Intune app protection policy to TenantKeep. It holds one permission, on
      Microsoft Mobile Application Management, not on Microsoft Graph: the one listed under
      "appProtection" in docs/app-registrations.json. Intune app protection then enrols
      through it, at your tenant, in place of Kainor's TenantKeep App Protection. The read
      app is never used for that: enrolment needs this permission, which writes.

    Each app gets the "iOS / macOS" platform for the iPhone and iPad app, bundle ID
    com.kainor.tenantkeep.oncall (redirect URI msauth.com.kainor.tenantkeep.oncall://auth).
    With -MacApp the read and write apps also get it for the Mac menu bar app, bundle ID
    com.kainor.tenantkeep.menubar. Each app gets a service principal (an enterprise
    application) in this tenant, which TenantKeep's ownership check reads.

    The permission lists are read from docs/app-registrations.json each time the script
    runs, so they are always the lists this version of TenantKeep was built with.

    It then prints the tenant ID and each app's client ID, the link that sets TenantKeep up
    (tenantkeep-oncall://registration?...), the same link as a QR code drawn here in the
    console for the iPhone's Camera app, and the Intune app configuration XML with the
    signIn. keys, for a managed devices app configuration policy. The link and the XML name
    each app created: the read app always, the write app and the app protection app when
    they were made (protection= in the link, signIn.appProtectionClientId in the XML).
    Opening the link or
    scanning the code shows a confirmation screen in TenantKeep; nothing is used until the
    person confirms it.

    It talks to Microsoft Graph and nothing else. The QR code is drawn by this script; no
    web service sees the link. Nothing is sent to Kainor.

    Run it again only with new names: it refuses to create an app whose name is already
    taken in the tenant, and creates nothing in that case.

    -WhatIf and -Confirm work with -Apply. -Apply -WhatIf signs in to read only and says
    each create and each consent in PowerShell's "What if" form, creating nothing.
    -Apply -Confirm asks before each app and each consent; an app declined there is not
    created, and the closing lines say which apps were created and which were not.

    If creating an app or its service principal fails, the script stops before the next
    app, says what was created and what was not, still prints the link and configuration
    when the read app and its service principal exist, and ends with an error. An app left
    without its service principal is not in the link. For the read app or the write app, to
    get a link with it, delete it and any app created before it, then run the script again.
    The app protection app is made last, so for it the fix is its service principal, made
    by hand in the Entra admin center; the output then says what to add to the link and the
    XML. If the app protection app itself was not created, the output says how to create it
    by hand, with User.Read on Microsoft Graph removed before consent is granted, and what
    to add.

    It signs out of Microsoft Graph after the create step, which also ends a Microsoft Graph
    session already open in that PowerShell window.

.PARAMETER Apply
    Create the apps. Without it, nothing is created and the script prints what it would do.

.PARAMETER TenantId
    Your tenant, to sign in there directly. Optional.

.PARAMETER WriteApp
    Also create the write app.

.PARAMETER AppProtectionApp
    Also create the app protection app. Your tenant must have Intune.

.PARAMETER MacApp
    Also add the Mac menu bar app's redirect URI to the read and write apps.

.PARAMETER GrantConsent
    Also grant admin consent for the whole organization to each app's permissions. Off by
    default: without it, grant consent in the Entra admin center (Enterprise applications,
    the app, Permissions, Grant admin consent). Needs a role that can grant tenant-wide
    consent, such as Privileged Role Administrator. Each consent request is sent once and
    never tried again. If one fails (for example because Entra has not yet caught up with
    the service principal just created), the apps are kept, the output names the app, and
    you grant consent in the Entra admin center.

.PARAMETER ReadAppName
    The read app's name. Default 'TenantKeep On-Call Read'.

.PARAMETER WriteAppName
    The write app's name. Default 'TenantKeep On-Call Write'.

.PARAMETER AppProtectionAppName
    The app protection app's name. Default 'TenantKeep On-Call App Protection'.

.PARAMETER RegistrationsPath
    Where docs/app-registrations.json is. Default: in this repository, beside this folder.

.EXAMPLE
    pwsh ./tools/setup/New-TenantKeepCustomApp.ps1 -WriteApp -MacApp

    Prints what it would create and creates nothing.

.EXAMPLE
    pwsh ./tools/setup/New-TenantKeepCustomApp.ps1 -WriteApp -MacApp -Apply

    Creates the read app and the write app, with the Mac app's redirect URI on both, and
    prints the IDs, the link, the QR code and the configuration XML. Grant admin consent in
    the Entra admin center afterwards.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [string] $TenantId,
    [switch] $WriteApp,
    [switch] $AppProtectionApp,
    [switch] $MacApp,
    [switch] $GrantConsent,
    [string] $ReadAppName = 'TenantKeep On-Call Read',
    [string] $WriteAppName = 'TenantKeep On-Call Write',
    [string] $AppProtectionAppName = 'TenantKeep On-Call App Protection',
    [string] $RegistrationsPath = (Join-Path $PSScriptRoot '..' '..' 'docs' 'app-registrations.json'),
    [switch] $Apply
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

# ---------------------------------------------------------------------------------------
# The QR code, drawn here. A QR code in byte mode at error correction level M, versions 1
# to 10 (up to 213 bytes), following ISO/IEC 18004. No module and no web service: the link
# never leaves this machine.
# ---------------------------------------------------------------------------------------

# The rows of the code, top to bottom, each a string of '1' (dark) and '0' (light), without
# the quiet zone. $null when the text is too long for version 10.
function New-QrMatrix([string] $Text) {
    $data = [System.Text.Encoding]::UTF8.GetBytes($Text)
    # Level M: error correction codewords in each block, and the number of blocks.
    $eccPerBlock = @(0, 10, 16, 26, 18, 24, 16, 18, 22, 22, 26)
    $blockCount = @(0, 1, 1, 1, 2, 2, 4, 4, 4, 5, 5)
    $alignment = @($null, @(), @(6, 18), @(6, 22), @(6, 26), @(6, 30), @(6, 34),
        @(6, 22, 38), @(6, 24, 42), @(6, 26, 46), @(6, 28, 50))

    $version = 0
    $rawCodewords = 0
    $dataCodewords = 0
    for ($v = 1; $v -le 10; $v++) {
        $rawBits = (16 * $v + 128) * $v + 64
        if ($v -ge 2) {
            $na = [math]::Floor($v / 7) + 2
            $rawBits -= (25 * $na - 10) * $na - 55
            if ($v -ge 7) { $rawBits -= 36 }
        }
        $raw = [math]::Floor($rawBits / 8)
        $capacity = $raw - $eccPerBlock[$v] * $blockCount[$v]
        $countBits = if ($v -le 9) { 8 } else { 16 }
        if (4 + $countBits + 8 * $data.Length -le $capacity * 8) {
            $version = $v; $rawCodewords = $raw; $dataCodewords = $capacity; break
        }
    }
    if ($version -eq 0) { return $null }

    # The data bits: mode, count, bytes, terminator, then pad bytes.
    $bits = [System.Collections.Generic.List[int]]::new()
    $put = { param($value, $length) for ($i = $length - 1; $i -ge 0; $i--) { $bits.Add(($value -shr $i) -band 1) } }
    & $put 4 4
    & $put $data.Length $(if ($version -le 9) { 8 } else { 16 })
    foreach ($b in $data) { & $put ([int]$b) 8 }
    $capacityBits = $dataCodewords * 8
    & $put 0 ([math]::Min(4, $capacityBits - $bits.Count))
    & $put 0 ((8 - $bits.Count % 8) % 8)
    $padByte = 0xEC
    while ($bits.Count -lt $capacityBits) { & $put $padByte 8; $padByte = $padByte -bxor 0xEC -bxor 0x11 }
    $codewords = [int[]]::new($dataCodewords)
    for ($i = 0; $i -lt $bits.Count; $i++) { $codewords[$i -shr 3] = $codewords[$i -shr 3] -bor ($bits[$i] -shl (7 - ($i -band 7))) }

    # Reed-Solomon over GF(256), polynomial 0x11D.
    $exp = [int[]]::new(512); $log = [int[]]::new(256)
    $x = 1
    for ($i = 0; $i -lt 255; $i++) { $exp[$i] = $x; $log[$x] = $i; $x = $x -shl 1; if ($x -band 0x100) { $x = $x -bxor 0x11D } }
    for ($i = 255; $i -lt 512; $i++) { $exp[$i] = $exp[$i - 255] }
    $mul = { param($a, $b) if ($a -eq 0 -or $b -eq 0) { 0 } else { $exp[$log[$a] + $log[$b]] } }
    $eccLength = $eccPerBlock[$version]
    $divisor = [int[]]::new($eccLength); $divisor[$eccLength - 1] = 1
    $root = 1
    for ($i = 0; $i -lt $eccLength; $i++) {
        for ($j = 0; $j -lt $eccLength; $j++) {
            $divisor[$j] = & $mul $divisor[$j] $root
            if ($j + 1 -lt $eccLength) { $divisor[$j] = $divisor[$j] -bxor $divisor[$j + 1] }
        }
        $root = & $mul $root 2
    }

    # Split into blocks, add each block's error correction, and interleave.
    $numBlocks = $blockCount[$version]
    $numShort = $numBlocks - $rawCodewords % $numBlocks
    $shortLength = [math]::Floor($rawCodewords / $numBlocks)
    $blocks = @()
    $k = 0
    for ($i = 0; $i -lt $numBlocks; $i++) {
        $length = $shortLength - $eccLength + $(if ($i -lt $numShort) { 0 } else { 1 })
        $dat = @($codewords[$k..($k + $length - 1)])
        $k += $length
        $rem = [int[]]::new($eccLength)
        foreach ($b in $dat) {
            $factor = $b -bxor $rem[0]
            for ($j = 0; $j -lt $eccLength - 1; $j++) { $rem[$j] = $rem[$j + 1] }
            $rem[$eccLength - 1] = 0
            for ($j = 0; $j -lt $eccLength; $j++) { $rem[$j] = $rem[$j] -bxor (& $mul $divisor[$j] $factor) }
        }
        if ($i -lt $numShort) { $dat += 0 }
        $blocks += , @($dat + $rem)
    }
    $final = [System.Collections.Generic.List[int]]::new()
    for ($i = 0; $i -lt $blocks[0].Count; $i++) {
        for ($j = 0; $j -lt $numBlocks; $j++) {
            if ($i -ne $shortLength - $eccLength -or $j -ge $numShort) { $final.Add($blocks[$j][$i]) }
        }
    }

    # The function patterns.
    $size = $version * 4 + 17
    $dark = New-Object 'bool[,]' $size, $size
    $fixed = New-Object 'bool[,]' $size, $size
    $set = { param($col, $row, $isDark) $dark[$row, $col] = $isDark; $fixed[$row, $col] = $true }
    for ($i = 0; $i -lt $size; $i++) { & $set 6 $i ($i % 2 -eq 0); & $set $i 6 ($i % 2 -eq 0) }
    foreach ($centre in @(@(3, 3), @(($size - 4), 3), @(3, ($size - 4)))) {
        for ($dy = -4; $dy -le 4; $dy++) {
            for ($dx = -4; $dx -le 4; $dx++) {
                $c = $centre[0] + $dx; $r = $centre[1] + $dy
                if ($c -ge 0 -and $c -lt $size -and $r -ge 0 -and $r -lt $size) {
                    $distance = [math]::Max([math]::Abs($dx), [math]::Abs($dy))
                    & $set $c $r ($distance -ne 2 -and $distance -ne 4)
                }
            }
        }
    }
    $positions = $alignment[$version]
    $last = $positions.Count - 1
    for ($i = 0; $i -le $last; $i++) {
        for ($j = 0; $j -le $last; $j++) {
            if (($i -eq 0 -and $j -eq 0) -or ($i -eq 0 -and $j -eq $last) -or ($i -eq $last -and $j -eq 0)) { continue }
            for ($dy = -2; $dy -le 2; $dy++) {
                for ($dx = -2; $dx -le 2; $dx++) {
                    & $set ($positions[$i] + $dx) ($positions[$j] + $dy) ([math]::Max([math]::Abs($dx), [math]::Abs($dy)) -ne 1)
                }
            }
        }
    }
    # Level M's format bits are 00, then the mask.
    $drawFormat = {
        param($mask)
        $value = $mask
        $remainder = $value
        for ($i = 0; $i -lt 10; $i++) { $remainder = ($remainder -shl 1) -bxor (($remainder -shr 9) * 0x537) }
        $format = (($value -shl 10) -bor $remainder) -bxor 0x5412
        $bit = { param($n) (($format -shr $n) -band 1) -ne 0 }
        for ($i = 0; $i -le 5; $i++) { & $set 8 $i (& $bit $i) }
        & $set 8 7 (& $bit 6)
        & $set 8 8 (& $bit 7)
        & $set 7 8 (& $bit 8)
        for ($i = 9; $i -lt 15; $i++) { & $set (14 - $i) 8 (& $bit $i) }
        for ($i = 0; $i -lt 8; $i++) { & $set ($size - 1 - $i) 8 (& $bit $i) }
        for ($i = 8; $i -lt 15; $i++) { & $set 8 ($size - 15 + $i) (& $bit $i) }
        & $set 8 ($size - 8) $true
    }
    & $drawFormat 0
    if ($version -ge 7) {
        $remainder = $version
        for ($i = 0; $i -lt 12; $i++) { $remainder = ($remainder -shl 1) -bxor (($remainder -shr 11) * 0x1F25) }
        $versionBits = ($version -shl 12) -bor $remainder
        for ($i = 0; $i -lt 18; $i++) {
            $isDark = (($versionBits -shr $i) -band 1) -ne 0
            $a = $size - 11 + $i % 3
            $b = [math]::Floor($i / 3)
            & $set $a $b $isDark
            & $set $b $a $isDark
        }
    }

    # The codewords, in the zigzag from the bottom right.
    $index = 0
    $total = $final.Count * 8
    for ($right = $size - 1; $right -ge 1; $right -= 2) {
        if ($right -eq 6) { $right = 5 }
        for ($vert = 0; $vert -lt $size; $vert++) {
            for ($j = 0; $j -lt 2; $j++) {
                $col = $right - $j
                $upward = (($right + 1) -band 2) -eq 0
                $row = if ($upward) { $size - 1 - $vert } else { $vert }
                if (-not $fixed[$row, $col] -and $index -lt $total) {
                    $dark[$row, $col] = (($final[$index -shr 3] -shr (7 - ($index -band 7))) -band 1) -ne 0
                    $index++
                }
            }
        }
    }

    # Each mask is tried, and the one with the lowest penalty kept.
    $applyMask = {
        param($mask)
        for ($row = 0; $row -lt $size; $row++) {
            for ($col = 0; $col -lt $size; $col++) {
                if ($fixed[$row, $col]) { continue }
                $flip = switch ($mask) {
                    0 { ($col + $row) % 2 -eq 0 }
                    1 { $row % 2 -eq 0 }
                    2 { $col % 3 -eq 0 }
                    3 { ($col + $row) % 3 -eq 0 }
                    4 { ([math]::Floor($col / 3) + [math]::Floor($row / 2)) % 2 -eq 0 }
                    5 { ($col * $row % 2 + $col * $row % 3) -eq 0 }
                    6 { (($col * $row % 2 + $col * $row % 3) % 2) -eq 0 }
                    7 { ((($col + $row) % 2 + $col * $row % 3) % 2) -eq 0 }
                }
                if ($flip) { $dark[$row, $col] = -not $dark[$row, $col] }
            }
        }
    }
    $penalty = {
        $score = 0
        $lines = [System.Collections.Generic.List[string]]::new()
        for ($r = 0; $r -lt $size; $r++) { $lines.Add((-join (0..($size - 1) | ForEach-Object { if ($dark[$r, $_]) { '1' } else { '0' } }))) }
        for ($c = 0; $c -lt $size; $c++) { $lines.Add((-join (0..($size - 1) | ForEach-Object { if ($dark[$_, $c]) { '1' } else { '0' } }))) }
        foreach ($line in $lines) {
            foreach ($run in [regex]::Matches($line, '0{5,}|1{5,}')) { $score += 3 + $run.Length - 5 }
            $score += 40 * ([regex]::Matches($line, '(?=10111010000)').Count + [regex]::Matches($line, '(?=00001011101)').Count)
        }
        $darkCount = 0
        for ($r = 0; $r -lt $size; $r++) {
            for ($c = 0; $c -lt $size; $c++) {
                if ($dark[$r, $c]) { $darkCount++ }
                if ($r -lt $size - 1 -and $c -lt $size - 1 -and $dark[$r, $c] -eq $dark[$r, ($c + 1)] -and
                    $dark[$r, $c] -eq $dark[($r + 1), $c] -and $dark[$r, $c] -eq $dark[($r + 1), ($c + 1)]) { $score += 3 }
            }
        }
        $all = $size * $size
        $score += 10 * ([math]::Floor(([math]::Abs($darkCount * 20 - $all * 10) + $all - 1) / $all) - 1)
        $score
    }
    $best = 0; $bestScore = [int]::MaxValue
    for ($mask = 0; $mask -lt 8; $mask++) {
        & $applyMask $mask
        & $drawFormat $mask
        $score = & $penalty
        if ($score -lt $bestScore) { $best = $mask; $bestScore = $score }
        & $applyMask $mask
    }
    & $applyMask $best
    & $drawFormat $best

    for ($r = 0; $r -lt $size; $r++) { -join (0..($size - 1) | ForEach-Object { if ($dark[$r, $_]) { '1' } else { '0' } }) }
}

# The code as console lines: black on white whatever the terminal's colours, two rows of
# modules to a line with half blocks, and a quiet zone of four modules all round.
function Format-QrConsole([string[]] $Rows) {
    $quiet = 4
    $width = $Rows[0].Length + 2 * $quiet
    $blank = '0' * $width
    $padded = @(@($blank) * $quiet) + @($Rows | ForEach-Object { ('0' * $quiet) + $_ + ('0' * $quiet) }) + @(@($blank) * $quiet)
    if ($padded.Count % 2 -ne 0) { $padded += $blank }
    $esc = [char]27
    for ($r = 0; $r -lt $padded.Count; $r += 2) {
        $top = $padded[$r]; $bottom = $padded[$r + 1]
        $cells = for ($c = 0; $c -lt $width; $c++) {
            switch ("$($top[$c])$($bottom[$c])") {
                '11' { [char]0x2588 }
                '10' { [char]0x2580 }
                '01' { [char]0x2584 }
                default { ' ' }
            }
        }
        "$esc[30;47m" + (-join $cells) + "$esc[0m"
    }
}

# Dot-sourced (by the tests), the script stops here, having defined the functions above.
if ($MyInvocation.InvocationName -eq '.') { return }

# ---------------------------------------------------------------------------------------
# What the apps hold, from docs/app-registrations.json.
# ---------------------------------------------------------------------------------------

$graphAppId = '00000003-0000-0000-c000-000000000000'
$iosRedirect = 'msauth.com.kainor.tenantkeep.oncall://auth'
$macRedirect = 'msauth.com.kainor.tenantkeep.menubar://auth'
# What TenantKeep allows on a read app beside the read registration's list
# (RegistrationChecks.allowedOnReadApp in TenantKeepKit; the fixture in tests/fixtures holds
# both sides to the same list): the two directory reads the ownership check uses, User.Read
# (which the Entra portal gives every new registration), and the sign-in scopes.
$readAppAdds = @('Application.Read.All', 'Directory.Read.All', 'User.Read', 'openid', 'profile', 'offline_access', 'email')
$protectionResource = 'https://msmamservice.api.application'
$protectionService = 'Microsoft Mobile Application Management'
$protectionAppId = '0a5f63c0-b750-4f38-a71c-4fc0d58b89e2'

if (-not (Test-Path $RegistrationsPath)) { throw "No permission list at $RegistrationsPath. Nothing was created." }
$registrations = @((Get-Content -Raw $RegistrationsPath | ConvertFrom-Json).registrations)
function Get-Registration([string] $Key) {
    $found = @($registrations | Where-Object { $_.key -eq $Key })
    if ($found.Count -ne 1) { throw "docs/app-registrations.json has no single registration '$Key'. Nothing was created." }
    $found[0]
}

# Each name once, as first written, compared without case as Microsoft compares them.
function Get-Distinct([string[]] $Names) {
    $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
    @($Names | Where-Object { $_ -and $seen.Add($_) })
}

$readScopes = @(Get-Distinct (@((Get-Registration 'read').scopes) + $readAppAdds))
$writeScopes = @(Get-Distinct @((Get-Registration 'actions').scopes))
$protectionScope = $null
if ($AppProtectionApp) {
    $service = @((Get-Registration 'appProtection').serviceScopes)
    if ($service.Count -ne 1 -or -not $service[0].StartsWith("$protectionResource/")) {
        throw "docs/app-registrations.json lists app protection as $($service -join ', '), not one permission on $protectionResource. Nothing was created."
    }
    $protectionScope = $service[0].Substring($protectionResource.Length + 1)
}

$redirects = @($iosRedirect) + $(if ($MacApp) { @($macRedirect) } else { @() })
$planned = @(
    @{ Name = $ReadAppName; Kind = 'read'; Scopes = $readScopes; Redirects = $redirects
        Notes = 'TenantKeep On-Call read app: every sign-in and read. Read permissions only, delegated, no secret.' }
)
if ($WriteApp) {
    $planned += @{ Name = $WriteAppName; Kind = 'write'; Scopes = $writeScopes; Redirects = $redirects
        Notes = 'TenantKeep On-Call write app: the write switches, as the person signed in. Delegated, no secret.' }
}
if ($AppProtectionApp) {
    $planned += @{ Name = $AppProtectionAppName; Kind = 'appProtection'; Scopes = @($protectionScope); Redirects = @($iosRedirect)
        Notes = 'TenantKeep On-Call app protection enrolment. One delegated permission on Mobile Application Management, none on Microsoft Graph, no secret.' }
}
$names = @($planned | ForEach-Object { $_.Name })
if (@(Get-Distinct $names).Count -ne $names.Count) { throw "Two of the apps have the same name ($($names -join ', ')). Nothing was created." }

# ---------------------------------------------------------------------------------------
# Sign in. Without -Apply, and with -WhatIf, it only reads.
# ---------------------------------------------------------------------------------------

$connectScopes = if (-not $Apply -or $WhatIfPreference) { @('Application.Read.All') }
elseif ($GrantConsent) { @('Application.ReadWrite.All', 'DelegatedPermissionGrant.ReadWrite.All') }
else { @('Application.ReadWrite.All') }
$connect = @{ Scopes = $connectScopes; NoWelcome = $true }
if ($TenantId) { $connect.TenantId = $TenantId }
Connect-MgGraph @connect
$context = Get-MgContext
if (-not $context) {
    throw 'Not signed in to Microsoft Graph, so nothing was created. Run Connect-MgGraph first, or pass -TenantId to sign in to that tenant.'
}
$tenant = "$($context.TenantId)"
Write-Information "Signed in as $($context.Account) in tenant $tenant" -InformationAction Continue

# A name already taken is refused before anything is created, so a second run never makes a
# second set.
foreach ($name in $names) {
    $quoted = $name.Replace("'", "''")
    $existing = @(Get-MgApplication -Filter "displayName eq '$quoted'")
    if ($existing.Count -gt 0) {
        throw "An app named '$name' already exists in this tenant ($($existing[0].AppId)). Nothing was created. Delete it, or give the new app another name with -ReadAppName, -WriteAppName or -AppProtectionAppName."
    }
}

# Every permission is looked up by name before anything is created.
$graph = @(Get-MgServicePrincipal -Filter "appId eq '$graphAppId'")
if ($graph.Count -ne 1) { throw "Microsoft Graph's service principal was not found in this tenant. Nothing was created." }
$mam = $null
if ($AppProtectionApp) {
    $found = @(Get-MgServicePrincipal -Filter "appId eq '$protectionAppId'")
    if ($found.Count -ne 1) {
        throw "$protectionService (application ID $protectionAppId) was not found in this tenant. It exists only where Intune is licensed. Nothing was created."
    }
    $mam = $found[0]
}
foreach ($app in $planned) {
    $resource = if ($app.Kind -eq 'appProtection') { $mam } else { $graph[0] }
    $app.Resource = $resource
    $app.ScopeIds = @(foreach ($scopeName in $app.Scopes) {
            $scope = @($resource.Oauth2PermissionScopes) | Where-Object { $_.Value -eq $scopeName } | Select-Object -First 1
            if (-not $scope) { throw "$($resource.DisplayName) has no delegated permission named $scopeName (wanted by '$($app.Name)'). Nothing was created." }
            $scope.Id
        })
    $app.What = "single tenant, public client with public client flows allowed, no secret, redirect $($app.Redirects -join ', '), delegated $($app.Scopes -join ', ')"
    $app.Consent = "Grant admin consent for the whole organization to $($app.Scopes -join ', ') on $($resource.DisplayName)"
}

# ---------------------------------------------------------------------------------------
# Without -Apply: the whole plan, and nothing created.
# ---------------------------------------------------------------------------------------

if (-not $Apply) {
    try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch { }
    $out = [System.Collections.Generic.List[string]]::new()
    $out.Add('')
    foreach ($app in $planned) {
        $out.Add("PLAN Create '$($app.Name)' in tenant $tenant ($($app.What)) on $($app.Resource.DisplayName), with its service principal.")
        if ($GrantConsent) { $out.Add("PLAN $($app.Consent), for '$($app.Name)'.") }
    }
    if (-not $GrantConsent) { $out.Add('PLAN Grant no admin consent. Grant it afterwards in the Entra admin center, or run with -GrantConsent.') }
    $out.Add('PLAN Print the tenant ID, each client ID, the link that sets TenantKeep up, its QR code and the Intune configuration XML.')
    $out.Add('')
    $out.Add('Nothing was created. Run again with -Apply to create these.')
    foreach ($line in $out) { Write-Information $line -InformationAction Continue }
    return
}

# ---------------------------------------------------------------------------------------
# Create each app, its service principal and, with -GrantConsent, the admin consent.
# A failure to create an app or its principal stops the run before the next app; what was
# made is still reported, and the link and configuration are still printed when the read
# app and its principal exist. A consent request is a write and is never retried: if it
# fails, the apps are kept and the output says where to grant consent by hand.
# ---------------------------------------------------------------------------------------

$made = [ordered]@{}
$declined = [System.Collections.Generic.List[string]]::new()
$consentFailed = [System.Collections.Generic.List[string]]::new()
$consentDeclined = [System.Collections.Generic.List[string]]::new()
$failure = $null
foreach ($app in $planned) {
    $settings = @{
        DisplayName            = $app.Name
        SignInAudience         = 'AzureADMyOrg'
        # "Allow public client flows", as New-OnCallApps.ps1 sets it on Kainor's registrations.
        IsFallbackPublicClient = $true
        PublicClient           = @{ RedirectUris = @($app.Redirects) }
        RequiredResourceAccess = @(@{
                ResourceAppId  = "$($app.Resource.AppId)"
                ResourceAccess = @($app.ScopeIds | ForEach-Object { @{ Id = "$_"; Type = 'Scope' } })
            })
        Notes                  = $app.Notes
    }
    $consentTarget = "'$($app.Name)'"
    $consentAction = $app.Consent
    if (-not $PSCmdlet.ShouldProcess("'$($app.Name)' in tenant $tenant ($($app.What))", 'Create app registration and service principal')) {
        # A dry run also says what consent it would grant. Outside a dry run, the app was
        # declined at a -Confirm prompt, and the closing lines say so.
        if ($WhatIfPreference) {
            if ($GrantConsent) { $null = $PSCmdlet.ShouldProcess($consentTarget, $consentAction) }
        }
        else { $declined.Add($app.Kind) }
        continue
    }
    $application = $null
    try {
        $application = New-MgApplication @settings
        $principal = New-MgServicePrincipal -AppId $application.AppId
    }
    catch {
        $failure = [pscustomobject]@{ App = $app; Application = $application; Message = $_.Exception.Message }
        break
    }
    $made[$app.Kind] = $application.AppId
    Write-Information "Created '$($app.Name)': client ID $($application.AppId), with its service principal." -InformationAction Continue

    if ($GrantConsent -and -not $PSCmdlet.ShouldProcess($consentTarget, $consentAction)) {
        $consentDeclined.Add($app.Name)
    }
    elseif ($GrantConsent) {
        $grant = @{
            clientId    = "$($principal.Id)"
            consentType = 'AllPrincipals'
            resourceId  = "$($app.Resource.Id)"
            scope       = ($app.Scopes -join ' ')
        }
        try {
            Invoke-MgGraphRequest -Method POST -Uri 'https://graph.microsoft.com/v1.0/oauth2PermissionGrants' -Body $grant | Out-Null
            Write-Information "Granted admin consent to '$($app.Name)'." -InformationAction Continue
        }
        catch {
            $consentFailed.Add($app.Name)
            Write-Information "Admin consent to '$($app.Name)' failed, and was not tried again: $($_.Exception.Message)" -InformationAction Continue
        }
    }
}

try { Disconnect-MgGraph -ErrorAction SilentlyContinue | Out-Null } catch { }

# What admin consent still needs doing, for the apps that were created.
function Get-ConsentLines {
    if (-not $GrantConsent) {
        'Admin consent was not granted. Grant it in the Entra admin center: Enterprise applications, each app, Permissions, Grant admin consent.'
        return
    }
    if ($consentFailed.Count -gt 0) {
        "Admin consent was not granted to $(($consentFailed | ForEach-Object { "'$_'" }) -join ', '). Grant it in the Entra admin center: Enterprise applications, the app, Permissions, Grant admin consent."
    }
    if ($consentDeclined.Count -gt 0) {
        "Admin consent was declined at the prompt for $(($consentDeclined | ForEach-Object { "'$_'" }) -join ', '), and not granted. Grant it in the Entra admin center: Enterprise applications, the app, Permissions, Grant admin consent."
    }
}

# A run that did not do all it was asked ends as an error, after printing what it made. A
# prompt answered no is the person's choice, not an error.
function Stop-IfIncomplete {
    if ($stopped) { throw "$($stopped.TrimEnd('.')). See above for what was created." }
    if ($consentFailed.Count -gt 0) {
        throw "Admin consent could not be granted to $(($consentFailed | ForEach-Object { "'$_'" }) -join ', '). The apps were created; grant consent in the Entra admin center."
    }
}

# What a failed run, or one with an app declined at a -Confirm prompt, left behind, said
# plainly before anything else is printed.
$stopped = $null
if ($failure -or $declined.Count -gt 0) {
    $out = [System.Collections.Generic.List[string]]::new()
    $out.Add('')
    if ($failure -and $failure.Application -and $failure.App.Kind -eq 'appProtection') {
        # The app protection app is made last, so deleting it and running again would also
        # mean deleting the read and write apps. Its principal made by hand is the whole fix.
        $protectionId = $failure.Application.AppId
        $stopped = "The service principal for '$($failure.App.Name)' could not be created: $($failure.Message)"
        $out.Add("Stopped. '$($failure.App.Name)' was created, client ID $protectionId, but its service principal was not, so TenantKeep cannot use it yet. It is not in the link or configuration below. Create its service principal by hand (Entra admin center, App registrations, the app, Overview, Create Service Principal) and grant it admin consent, then add &protection=$protectionId to the end of the link, and the key signIn.appProtectionClientId with the string $protectionId to the configuration.")
    }
    elseif ($failure -and $failure.Application) {
        $stopped = "The service principal for '$($failure.App.Name)' could not be created: $($failure.Message)"
        $out.Add("Stopped. '$($failure.App.Name)' was created, client ID $($failure.Application.AppId), but its service principal was not, so TenantKeep cannot use it. It is not in the link or configuration below. To get the link with it, delete '$($failure.App.Name)' and any app listed below as created (Entra admin center, App registrations), then run this script again. Creating the principal by hand (App registrations, the app, Overview, Create Service Principal) also makes the app usable, but this script then prints no link for it.")
    }
    elseif ($failure) {
        $stopped = "'$($failure.App.Name)' could not be created: $($failure.Message)"
        $out.Add("Stopped. '$($failure.App.Name)' was not created.")
        if ($failure.App.Kind -eq 'appProtection') {
            # Made last, so running again would mean deleting the read and write apps first.
            $out.Add("To add it without deleting the apps created before it and running this script again, create it by hand in the Entra admin center: App registrations, New registration, single tenant; Authentication, Add a platform, iOS / macOS, bundle ID com.kainor.tenantkeep.oncall, which gives the redirect $iosRedirect, and Allow public client flows; API permissions, remove User.Read on Microsoft Graph, which the Entra admin center gives every new registration and TenantKeep refuses on this app, add Microsoft Mobile Application Management, delegated DeviceManagementManagedApps.ReadWrite, and only then Grant admin consent. Then add &protection= and its client ID to the end of the link, and the key signIn.appProtectionClientId with its client ID as a string to the configuration.")
        }
    }
    if ($failure) { $out.Add("Microsoft Graph said: $($failure.Message)") }
    foreach ($app in $planned) {
        if ($made.Contains($app.Kind)) { $out.Add("Created, with its service principal: '$($app.Name)', client ID $($made[$app.Kind]).") }
        elseif ($declined.Contains($app.Kind)) { $out.Add("Not created, declined at the prompt: '$($app.Name)'.") }
        elseif (-not $failure -or $app -ne $failure.App) { $out.Add("Not created: '$($app.Name)'.") }
    }
    if ($made.Count -gt 0 -or ($failure -and $failure.Application)) {
        $out.Add('Running this again refuses names already taken: delete what was created first, or finish in the Entra admin center.')
    }
    foreach ($line in $out) { Write-Information $line -InformationAction Continue }
}

if (-not $made.Contains('read')) {
    $none = if ($failure -and $failure.Application -and $failure.App.Kind -eq 'read') { 'The read app has no service principal' }
    elseif ($declined.Contains('read')) { 'The read app was declined at the prompt and not created' }
    elseif ($made.Count -gt 0 -or ($failure -and $failure.Application)) { 'The read app was not created' }
    else { 'Nothing was created' }
    Write-Information "$none, so there is no link or configuration to print." -InformationAction Continue
    if ($made.Count -gt 0) { foreach ($line in @(Get-ConsentLines)) { Write-Information $line -InformationAction Continue } }
    Stop-IfIncomplete
    return
}

# ---------------------------------------------------------------------------------------
# What TenantKeep needs: the IDs, the link, its QR code and the configuration XML.
# ---------------------------------------------------------------------------------------

$link = "tenantkeep-oncall://registration?tenant=$tenant&read=$($made['read'])"
if ($made.Contains('write')) { $link += "&write=$($made['write'])" }
# The app protection app (signIn.appProtectionClientId, the link's protection=, A6b).
if ($made.Contains('appProtection')) { $link += "&protection=$($made['appProtection'])" }

$out = [System.Collections.Generic.List[string]]::new()
$out.Add('')
$out.Add("Tenant ID:              $tenant")
$out.Add("Read app client ID:     $($made['read'])")
if ($made.Contains('write')) { $out.Add("Write app client ID:    $($made['write'])") }
if ($made.Contains('appProtection')) { $out.Add("App protection app ID:  $($made['appProtection'])") }
if ($WriteApp -and $declined.Contains('write')) {
    $out.Add('The write app was declined at the prompt and not created, so it is not in the link or the configuration below.')
}
elseif ($WriteApp -and -not $made.Contains('write')) {
    $out.Add('The write app is not complete, so it is not in the link or the configuration below.')
}
if ($AppProtectionApp -and $declined.Contains('appProtection')) {
    $out.Add('The app protection app was declined at the prompt and not created, so it is not in the link or the configuration below.')
}
elseif ($AppProtectionApp -and -not $made.Contains('appProtection')) {
    $out.Add('The app protection app is not complete, so it is not in the link or the configuration below.')
}
foreach ($line in @(Get-ConsentLines)) { $out.Add($line) }
$out.Add('')
$out.Add('Open this link on the phone, or scan the code below with its Camera app:')
$out.Add($link)
$out.Add('')
$qr = New-QrMatrix $link
if ($qr) { foreach ($line in (Format-QrConsole $qr)) { $out.Add($line) } }
else { $out.Add('The link is too long for a QR code here. Send the link itself.') }
$out.Add('')
$out.Add('Or, for a managed devices app configuration policy in Intune ("Enter XML data"):')
$out.Add('<dict>')
$out.Add('  <key>signIn.tenantId</key>')
$out.Add("  <string>$tenant</string>")
$out.Add('  <key>signIn.readClientId</key>')
$out.Add("  <string>$($made['read'])</string>")
if ($made.Contains('write')) {
    $out.Add('  <key>signIn.writeClientId</key>')
    $out.Add("  <string>$($made['write'])</string>")
}
if ($made.Contains('appProtection')) {
    $out.Add('  <key>signIn.appProtectionClientId</key>')
    $out.Add("  <string>$($made['appProtection'])</string>")
}
$out.Add('</dict>')
foreach ($line in $out) { Write-Information $line -InformationAction Continue }
Stop-IfIncomplete
