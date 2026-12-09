#Requires -Version 7.4
<#
.SYNOPSIS
    Sets up the feedback service's Azure side (FEEDBACK-PLAN.md, loop F2). Not run yet.

.DESCRIPTION
    Run in Kainor's subscription, signed in with the Azure CLI (az login --tenant kainor.com),
    by an account that can create resources and assign roles in the resource group, and that
    holds Key Vault Secrets Officer on the vault for this run (remove it afterwards). With
    -WhatIf it reads what exists and prints what it would do, and changes nothing. Safe to run
    again: it finds what exists and makes only what is missing.

    1. The resource group, in Central US with the relay and the watcher.
    2. A storage account reached by identity only (no shared keys, TLS 1.2, no public blobs),
       and the feedback table in it.
    3. A Log Analytics workspace capped at 0.1 GB a day and Application Insights on it. Run
       watch/infra/Set-LogLocationBlanking.ps1 against the workspace afterwards, so its log
       keeps no city or country.
    4. A Key Vault with role-based access and purge protection, holding two secrets, and a
       third once recovery by email is set up:
       feedback-email-key, 32 random bytes made in memory here when it does not exist (the key
       of the reply email's HMAC; it must never change, so an existing one is never
       replaced), and github-app-key, the GitHub App's private key, from -GitHubAppKeyPath
       when given; and mail-connection, the connection string of the Azure Communication
       Services Email resource that sends recovery codes (loop F5), from -MailConnectionPath
       when given. Each goes straight to Key Vault's REST API from this process, never as an
       argument to az, so none shows in the process list.
    5. A Flex Consumption function app, .NET 10 isolated, with a system-assigned identity.
       httpsOnly is false when such an app is created, so it is set and then read back; the
       script stops if it is not true.
    6. The identity's roles, and nothing more: Storage Blob Data Owner and Storage Queue Data
       Contributor (the Functions host's own storage), Storage Table Data Contributor (the
       feedback table), Key Vault Secrets User (the vault's secrets: the email key, the App's
       private key and, once stored, the mail connection string).
    7. The app settings the function reads (feedback/function/FeedbackOptions.cs). MAIL_SENDER
       and MAIL_CONNECTION_SECRET_URI only with -MailSender, and only once mail-connection is
       in the vault; until then recovery by email answers 503 recovery_unavailable.

    The mail resource, its Kainor domain and the domain's DNS records are not made here: they
    are Connor's, by hand (feedback/README.md). The identity needs no further role for mail:
    it reads the connection string with Key Vault Secrets User.

    Nothing is published: the code goes up separately, on Connor's word, with
    func azure functionapp publish. The GitHub App and the repositories are made by hand
    (feedback/README.md).

.PARAMETER GitHubAppId
    The TenantKeep Feedback App's numeric ID, from its settings page on GitHub.

.PARAMETER GitHubInstallationId
    Its installation on Kainor-LLC, the number at the end of the installation's settings address.

.PARAMETER GitHubAppKeyPath
    A private key downloaded from the App's settings page, PEM. Stored as github-app-key,
    replacing what is there. Delete the downloaded file afterwards.

.PARAMETER MailSender
    The verified sender recovery codes come from, an address on the mail resource's Kainor
    domain, for example DoNotReply@mail.kainor.com. Leave it out and recovery by email stays
    unavailable.

.PARAMETER MailConnectionPath
    A file holding the mail resource's connection string (its Keys page), one line. Stored as
    mail-connection, replacing what is there. Only with -MailSender. Delete the file afterwards.
#>
[CmdletBinding(SupportsShouldProcess)]
param(
    [Parameter(Mandatory)] [string] $GitHubAppId,
    [Parameter(Mandatory)] [string] $GitHubInstallationId,
    [string] $GitHubOwner = 'Kainor-LLC',
    [string] $GitHubRepository = 'tenantkeep-feedback-private',
    [string] $GitHubAppKeyPath,
    [string] $MailSender,
    [string] $MailConnectionPath,
    [string] $Prefix = 'kainor-feedback-prod',
    [string] $Location = 'centralus'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if ($GitHubAppId -notmatch '^[0-9]+$') { throw "-GitHubAppId is the App's numeric ID." }
if ($GitHubInstallationId -notmatch '^[0-9]+$') { throw "-GitHubInstallationId is the installation's number." }
if ($GitHubAppKeyPath -and -not (Test-Path -LiteralPath $GitHubAppKeyPath -PathType Leaf)) { throw "No file at $GitHubAppKeyPath." }
if ($MailSender -and $MailSender -notmatch '^[^@\s]+@[^@\s]+\.[^@\s]+$') { throw '-MailSender is the address codes are sent from.' }
if ($MailConnectionPath -and -not $MailSender) { throw '-MailConnectionPath goes with -MailSender.' }
if ($MailConnectionPath -and -not (Test-Path -LiteralPath $MailConnectionPath -PathType Leaf)) { throw "No file at $MailConnectionPath." }

$group = "$Prefix-rg"
$storage = ($Prefix -replace '-', '') + 'st'
$workspace = "$Prefix-law"
$insights = "$Prefix-ai"
$vault = "$Prefix-kv"
$function = "$Prefix-func"
$table = 'feedback'
$emailSecret = 'feedback-email-key'
$githubSecret = 'github-app-key'
$mailSecret = 'mail-connection'

function Invoke-Az {
    $out = & az @args --only-show-errors
    if ($LASTEXITCODE -ne 0) { throw "az $($args[0..2] -join ' ') failed." }
    $out
}

function Read-Az {
    $text = Invoke-Az @args --output json
    if ($text) { ($text -join "`n") | ConvertFrom-Json -Depth 20 }
}

# A read that answers nothing when the thing is not there, instead of failing.
function Find-Az {
    $text = & az @args --only-show-errors --output json 2>$null
    if ($LASTEXITCODE -ne 0 -or -not $text) { return $null }
    ($text -join "`n") | ConvertFrom-Json -Depth 20
}

function Set-VaultSecret([string] $Name, [string] $Value, [string] $ContentType) {
    $token = Invoke-Az account get-access-token --resource 'https://vault.azure.net' --query accessToken --output tsv
    $body = @{ value = $Value; contentType = $ContentType } | ConvertTo-Json
    Invoke-RestMethod -Method Put -Uri "https://$vault.vault.azure.net/secrets/$($Name)?api-version=7.4" `
        -Headers @{ Authorization = "Bearer $token" } -ContentType 'application/json' -Body $body | Out-Null
}

$account = Read-Az account show
Write-Information "Subscription $($account.id), tenant $($account.tenantId)" -InformationAction Continue

# 1. The resource group
if (-not (Find-Az group show --name $group)) {
    if ($PSCmdlet.ShouldProcess($group, "Create the resource group in $Location")) {
        Invoke-Az group create --name $group --location $Location --output none
    }
}

# 2. Storage, by identity only, and the table
if (-not (Find-Az storage account show --name $storage --resource-group $group)) {
    if ($PSCmdlet.ShouldProcess($storage, 'Create the storage account, no shared keys')) {
        Invoke-Az storage account create --name $storage --resource-group $group --location $Location --sku Standard_LRS --kind StorageV2 `
            --min-tls-version TLS1_2 --allow-blob-public-access false --allow-shared-key-access false --https-only true --output none
    }
}
$tableThere = Find-Az storage table exists --name $table --account-name $storage --auth-mode login
if (-not ($tableThere -and $tableThere.exists)) {
    if ($PSCmdlet.ShouldProcess("$storage/$table", 'Create the feedback table')) {
        Invoke-Az storage table create --name $table --account-name $storage --auth-mode login --output none
    }
}

# 3. The log
if (-not (Find-Az monitor log-analytics workspace show --workspace-name $workspace --resource-group $group)) {
    if ($PSCmdlet.ShouldProcess($workspace, 'Create the Log Analytics workspace, 0.1 GB a day, 30 days')) {
        Invoke-Az monitor log-analytics workspace create --workspace-name $workspace --resource-group $group --location $Location `
            --retention-time 30 --quota 0.1 --output none
    }
}
if (-not (Find-Az monitor app-insights component show --app $insights --resource-group $group)) {
    if ($PSCmdlet.ShouldProcess($insights, 'Create Application Insights on the workspace')) {
        Invoke-Az monitor app-insights component create --app $insights --resource-group $group --location $Location --kind web `
            --workspace $workspace --output none
    }
}

# 4. The vault and its two secrets
$vaultThere = [bool](Find-Az keyvault show --name $vault --resource-group $group)
if (-not $vaultThere) {
    if ($PSCmdlet.ShouldProcess($vault, 'Create the Key Vault, role-based access, purge protection')) {
        Invoke-Az keyvault create --name $vault --resource-group $group --location $Location --enable-rbac-authorization true `
            --enable-purge-protection true --retention-days 90 --output none
        $vaultThere = $true
    }
}
# Once the vault exists, a list that fails stops the script: read as "no secrets", it would
# store a new feedback-email-key over the one every stored email HMAC was made with.
$secrets = @()
if ($vaultThere) {
    $text = & az keyvault secret list --vault-name $vault --query '[].name' --only-show-errors --output json
    if ($LASTEXITCODE -ne 0) {
        throw "Could not list the secrets in $vault, so nothing was stored there: a new $emailSecret must never replace one that exists. Check this account holds Key Vault Secrets Officer on the vault (a new role can take a few minutes to apply) and run this again."
    }
    if ($text) { $secrets = @(($text -join "`n") | ConvertFrom-Json -Depth 20) }
}
if ($secrets -notcontains $emailSecret) {
    if ($PSCmdlet.ShouldProcess("$vault/$emailSecret", 'Store a new email HMAC key, 32 random bytes')) {
        Set-VaultSecret $emailSecret ([Convert]::ToBase64String([System.Security.Cryptography.RandomNumberGenerator]::GetBytes(32))) 'application/octet-stream;base64'
    }
}
if ($GitHubAppKeyPath) {
    if ($PSCmdlet.ShouldProcess("$vault/$githubSecret", "Store the GitHub App's private key from $GitHubAppKeyPath")) {
        Set-VaultSecret $githubSecret (Get-Content -LiteralPath $GitHubAppKeyPath -Raw) 'application/x-pem-file'
    }
} elseif ($secrets -notcontains $githubSecret) {
    Write-Warning "$vault has no $githubSecret yet. Run this again with -GitHubAppKeyPath; until then every send fails."
}
# Recovery by email: the mail settings are written only once their secret is there, so the
# service never points at a connection string the vault does not hold.
$mailReady = $false
if ($MailConnectionPath) {
    if ($PSCmdlet.ShouldProcess("$vault/$mailSecret", "Store the mail resource's connection string from $MailConnectionPath")) {
        Set-VaultSecret $mailSecret (Get-Content -LiteralPath $MailConnectionPath -Raw).Trim() 'text/plain'
        $mailReady = $true
    } elseif ($WhatIfPreference -or $secrets -contains $mailSecret) {
        $mailReady = $true
    } else {
        Write-Warning "$mailSecret was not stored, so the mail settings were not written."
    }
} elseif ($MailSender) {
    if ($secrets -contains $mailSecret) { $mailReady = $true }
    else { Write-Warning "$vault has no $mailSecret yet, so the mail settings were not written. Run this again with -MailSender and -MailConnectionPath; until then recovery by email is unavailable." }
}

# 5. The function app, and httpsOnly read back
$site = Find-Az functionapp show --name $function --resource-group $group
if (-not $site) {
    if ($PSCmdlet.ShouldProcess($function, 'Create the Flex Consumption function app, .NET 10 isolated, system-assigned identity')) {
        Invoke-Az functionapp create --name $function --resource-group $group --storage-account $storage --flexconsumption-location $Location `
            --runtime dotnet-isolated --runtime-version 10.0 --app-insights $insights --assign-identity '[system]' `
            --deployment-storage-auth-type SystemAssignedIdentity --instance-memory 512 --maximum-instance-count 10 --output none
        $site = Find-Az functionapp show --name $function --resource-group $group
    }
}
# functionapp show nests the setting under properties; list flattens it. Either is read.
function Get-HttpsOnly($app) {
    if ($null -eq $app) { return $null }
    if ($app.PSObject.Properties['properties'] -and $app.properties -and $app.properties.PSObject.Properties['httpsOnly']) { return $app.properties.httpsOnly }
    if ($app.PSObject.Properties['httpsOnly']) { return $app.httpsOnly }
    $null
}
if ($site -and (Get-HttpsOnly $site) -ne $true) {
    if ($PSCmdlet.ShouldProcess($function, 'Set httpsOnly')) {
        Invoke-Az functionapp update --name $function --resource-group $group --set httpsOnly=true --output none
        $site = Find-Az functionapp show --name $function --resource-group $group
        if ((Get-HttpsOnly $site) -ne $true) { throw "$function still does not report httpsOnly true. Set it in the portal (Settings, Configuration, HTTPS Only) and run this again." }
        Write-Information "$function answers on HTTPS only (read back)." -InformationAction Continue
    }
} elseif ($site) {
    Write-Information "$function answers on HTTPS only (read back)." -InformationAction Continue
}

# 6. The identity's roles
$principal = if ($site) { Invoke-Az functionapp identity show --name $function --resource-group $group --query principalId --output tsv }
if ($site -and -not $principal) { throw "$function has no system-assigned identity." }
if ($principal) {
    $storageId = (Read-Az storage account show --name $storage --resource-group $group).id
    $vaultId = (Read-Az keyvault show --name $vault --resource-group $group).id
    $wanted = @(
        @{ Role = 'Storage Blob Data Owner'; Scope = $storageId }
        @{ Role = 'Storage Queue Data Contributor'; Scope = $storageId }
        @{ Role = 'Storage Table Data Contributor'; Scope = $storageId }
        @{ Role = 'Key Vault Secrets User'; Scope = $vaultId }
    )
    foreach ($w in $wanted) {
        $held = @(Read-Az role assignment list --assignee $principal --role $w.Role --scope $w.Scope)
        if ($held.Count -eq 0 -and $PSCmdlet.ShouldProcess($function, "Give the identity $($w.Role)")) {
            Invoke-Az role assignment create --assignee-object-id $principal --assignee-principal-type ServicePrincipal --role $w.Role --scope $w.Scope --output none
        }
    }
}

# 7. The app settings
$settings = [ordered]@{
    AzureWebJobsStorage__accountName = $storage
    FEEDBACK_STORAGE_ACCOUNT         = $storage
    GITHUB_APP_ID                    = $GitHubAppId
    GITHUB_INSTALLATION_ID           = $GitHubInstallationId
    GITHUB_OWNER                     = $GitHubOwner
    GITHUB_REPOSITORY                = $GitHubRepository
    GITHUB_KEY_SECRET_URI            = "https://$vault.vault.azure.net/secrets/$githubSecret"
    EMAIL_KEY_SECRET_URI             = "https://$vault.vault.azure.net/secrets/$emailSecret"
}
if ($mailReady) {
    $settings['MAIL_SENDER'] = $MailSender
    $settings['MAIL_CONNECTION_SECRET_URI'] = "https://$vault.vault.azure.net/secrets/$mailSecret"
}
if ($site -or $WhatIfPreference) {
    if ($PSCmdlet.ShouldProcess($function, "Set the app settings: $($settings.Keys -join ', ')")) {
        $pairs = @($settings.GetEnumerator() | ForEach-Object { "$($_.Key)=$($_.Value)" })
        Invoke-Az functionapp config appsettings set --name $function --resource-group $group --settings @pairs --output none
    }
}

Write-Information "Next: watch/infra/Set-LogLocationBlanking.ps1 -ResourceGroup $group -Workspace $workspace, then publish the code on Connor's word." -InformationAction Continue
