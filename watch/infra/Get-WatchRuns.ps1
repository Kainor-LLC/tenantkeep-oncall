#Requires -Version 7.4
<#
.SYNOPSIS
    Says whether the alert service is running, lists its runs that sent an alert or had a
    failure, counts its runs that skipped a read on purpose, and lists the phones it refused
    to register.

.DESCRIPTION
    Run in Kainor's tenant, signed in with the Azure CLI (az login --tenant kainor.com). It
    changes nothing. It reads the service's own log through Azure Resource Manager, so it
    works from a network that blocks the log query hosts.

    The service writes one line a minute, and that line holds counts only: organizations
    watched, alerts the relay accepted, failures, which read or step failed and how
    ("failed=signIns timeout x1" is one read of the sign-in log that got no answer in time),
    which reads it skipped on purpose ("skipped=incidents 403 x1" is one organization whose
    incidents read was answered 403, as for one without Microsoft Defender XDR, which is not
    a failure), and the relay's answers to the alerts that did not go ("403x1" is one alert
    answered 403; status 0 is no answer at all). It names no organization, account, policy
    or phone, so neither does this. A run is printed as its whole line, so every part of it
    shows.

    A phone whose sign-in the service refuses sees only "401". The service logs the kind of
    refusal (Expired, InvalidAudience, InvalidIssuer, noScope, noToken), and nothing from
    the token.

    This is the only readout there is. The service has no endpoint that reports its state.

.PARAMETER Hours
    How far back to look. A day by default.
#>
[CmdletBinding()]
param(
    [string] $ResourceGroup = 'kainor-watch-prod-rg',
    [ValidateRange(1, 720)] [int] $Hours = 24
)

$ErrorActionPreference = 'Stop'

# The sign-in first: under Kainor's sign-in frequency policy the Azure CLI's expires, and every
# call after it fails, which used to read as no Application Insights resource at all.
az account get-access-token --resource https://management.azure.com/ --query expiresOn --output tsv 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { throw 'The Azure CLI is not signed in, or its sign-in has expired. Run: az login --tenant kainor.com' }

$insights = az resource list --resource-group $ResourceGroup --resource-type microsoft.insights/components --query '[0].id' --output tsv
if ($LASTEXITCODE -ne 0 -or -not $insights) { throw "No Application Insights resource was found in $ResourceGroup." }
$url = "https://management.azure.com$insights/query?api-version=2018-04-20"

function Read-Log([string] $Query) {
    # The query goes in a file: a body with quotes in it does not survive every shell.
    $file = Join-Path ([IO.Path]::GetTempPath()) "watch-runs-$([Guid]::NewGuid().ToString('N')).json"
    try {
        @{ query = $Query } | ConvertTo-Json | Set-Content -Path $file -Encoding utf8
        $answer = az rest --method post --url $url --body "@$file" --output json
        if ($LASTEXITCODE -ne 0) { throw 'The log could not be read.' }
        # The comma keeps a single row from being unrolled into its cells.
        return , @(($answer | ConvertFrom-Json).tables[0].rows)
    }
    finally {
        Remove-Item $file -ErrorAction SilentlyContinue
    }
}

$runs = "traces | where timestamp > ago($($Hours)h) | where message startswith 'TenantWatch organizations'"

function Format-Time($Value) {
    if ($Value -is [datetime]) { return $Value.ToUniversalTime().ToString('yyyy-MM-dd HH:mm:ss') }
    return "$Value"
}

# A run that skipped a read says what in " skipped="; one that skipped nothing says
# " skipped=none". A run from before the service was published with that part has none, so
# it cannot say either way: `saying` counts the runs that can, and the all-clear is printed
# only when every run in the window is one of them.
$summary = Read-Log "$runs | summarize runs = count(), latest = max(timestamp), skipping = countif(message contains ' skipped=' and message !contains ' skipped=none'), saying = countif(message contains ' skipped=')"
if ($summary.Count -eq 0 -or $summary[0][0] -eq 0) {
    Write-Host "No run in the last $Hours hours. The service runs every minute, so it is stopped or its log is not arriving."
    return
}
$total = $summary[0][0]
$skipping = $summary[0][2]
$saying = $summary[0][3]
$older = $total - $saying
Write-Host "Runs in the last $Hours hours: $total. Last run: $(Format-Time $summary[0][1]) UTC."
if ($skipping -gt 0) {
    Write-Host "Runs that skipped a read on purpose: $skipping. A skip is not a failure, so a run whose only news is a skip is not listed below."
}
elseif ($older -eq 0) {
    Write-Host 'No run skipped a read.'
}
elseif ($saying -gt 0) {
    Write-Host "None of the $saying runs whose line has a skipped= part skipped a read."
}
if ($older -eq $total) {
    Write-Host "No run in the last $Hours hours says whether it skipped a read: all $total are from before the service was published with skipped= on its line."
}
elseif ($older -gt 0) {
    Write-Host "$older of the $total runs are from before the service was published with skipped= on its line, so they cannot say whether they skipped a read."
}

# A run whose only news is a skip still says "alerts=0 failures=0", so it is left out here:
# an organization without Microsoft Defender XDR would otherwise add a line every fifth minute.
$notable = Read-Log "$runs | where message !contains 'alerts=0 failures=0' | project timestamp, message | order by timestamp asc"
if ($notable.Count -eq 0) {
    Write-Host 'No run sent an alert or had a failure.'
}
else {
    Write-Host 'Runs that sent an alert or had a failure (UTC):'
    foreach ($row in $notable) { Write-Host "  $(Format-Time $row[0])  $($row[1])" }
}

$refused = Read-Log "traces | where timestamp > ago($($Hours)h) | where message contains ' refused reason=' | project timestamp, message | order by timestamp asc"
if ($refused.Count -eq 0) {
    Write-Host 'No phone was refused.'
}
else {
    Write-Host 'Phones refused (UTC):'
    foreach ($row in $refused) { Write-Host "  $(Format-Time $row[0])  $($row[1])" }
}
