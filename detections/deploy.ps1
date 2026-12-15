<#
.SYNOPSIS
    Deploys the six Operation IRONSPINE analytics rules to a Microsoft Sentinel
    workspace.

.DESCRIPTION
    Wraps New-AzResourceGroupDeployment around
    arm/ironspine-analytics-rules.json. Takes the subscription, resource group
    and workspace as parameters: no tenant, subscription or workspace
    identifier is stored in this repository.

    The template deploys into an EMPTY workspace. It creates the three custom
    tables the rules read (DeviceProcessEvents_CL, DeviceFileEvents_CL,
    DeviceNetworkEvents_CL) and each rule depends on the tables it reads, so
    ordering is handled for you.

    Two things the template cannot do. It creates table SCHEMAS only: no data
    flows into them without a data collection rule. And rule D6 reads the
    built-in Syslog table, which is not a custom table and cannot be created
    here; it needs the Syslog or AMA connector configured on the workspace.

    STATUS: deployed to a live Sentinel workspace on 15 December 2026. The
    template created all three custom tables and all six rules, with the rules
    disabled. The tables are empty and no rule has fired in that workspace, so
    this proves the deployment path, not the detection logic. Everything else
    is offline validation, by the checks in .github/workflows/validate.yml.
    Run it with -WhatIf first.

    That deployment found a bug. The first run used alert-rule API version
    2023-02-01, which accepts the subTechniques field and drops it with no
    error, so the rules arrived without sub-techniques. The six alertRules
    resources now use 2025-10-01-preview, which keeps them; redeploying with
    -SkipTables is enough to apply the fix. The table resources stay on
    2022-10-01.

    Before running, read detections/README.md. The rule queries reference the
    custom table names used during the hunt (DeviceProcessEvents_CL, Syslog and
    others), which need to be adjusted for your environment. The six production
    rules are behavioural and contain no indicator literals at all.

.PARAMETER SubscriptionId
    The subscription holding the Log Analytics workspace.

.PARAMETER ResourceGroupName
    The resource group holding the workspace.

.PARAMETER WorkspaceName
    The Log Analytics workspace that Microsoft Sentinel is enabled on.

.PARAMETER TemplateFile
    Path to the ARM template. Defaults to the copy beside this script.

.PARAMETER EnableRules
    Create the rules enabled. Defaults to $false, so rules arrive disabled and
    can be reviewed before they start alerting.

.PARAMETER SkipTables
    Do not create the custom tables. Use this when they already exist in the
    workspace, for example on a redeploy of the rules alone.

.PARAMETER RetentionInDays
    Retention for the custom tables this template creates. Defaults to 30.

.EXAMPLE
    ./deploy.ps1 -SubscriptionId <guid> -ResourceGroupName rg-soc `
        -WorkspaceName law-soc -WhatIf

    Shows what would be deployed, changing nothing.

.EXAMPLE
    ./deploy.ps1 -SubscriptionId <guid> -ResourceGroupName rg-soc `
        -WorkspaceName law-soc

    Creates the three custom tables and deploys all six rules, disabled.

.EXAMPLE
    ./deploy.ps1 -SubscriptionId <guid> -ResourceGroupName rg-soc `
        -WorkspaceName law-soc -SkipTables

    Deploys the rules only, for a workspace that already has the tables.

.NOTES
    Author : Jenna Frank
    Requires: Az.Accounts, Az.Resources, Az.OperationalInsights
#>

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
param(
    [Parameter(Mandatory = $true)]
    [ValidatePattern('^[0-9a-fA-F]{8}-([0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}$')]
    [string]$SubscriptionId,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$ResourceGroupName,

    [Parameter(Mandatory = $true)]
    [ValidateNotNullOrEmpty()]
    [string]$WorkspaceName,

    [Parameter(Mandatory = $false)]
    [string]$TemplateFile = (Join-Path $PSScriptRoot 'arm/ironspine-analytics-rules.json'),

    [Parameter(Mandatory = $false)]
    [switch]$EnableRules,

    [Parameter(Mandatory = $false)]
    [switch]$SkipTables,

    [Parameter(Mandatory = $false)]
    [ValidateRange(4, 730)]
    [int]$RetentionInDays = 30
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Write-Step {
    param([string]$Message)
    Write-Host "==> $Message" -ForegroundColor Cyan
}

# ---------------------------------------------------------------------------
# Preflight
# ---------------------------------------------------------------------------

Write-Step 'Checking required Az modules'
foreach ($module in @('Az.Accounts', 'Az.Resources', 'Az.OperationalInsights')) {
    if (-not (Get-Module -ListAvailable -Name $module)) {
        throw "Module $module is not installed. Run: Install-Module $module -Scope CurrentUser"
    }
}

if (-not (Test-Path -LiteralPath $TemplateFile)) {
    throw "Template not found: $TemplateFile"
}
Write-Host "    Template: $TemplateFile"

Write-Step 'Checking Azure sign in'
$context = Get-AzContext
if (-not $context) {
    throw 'Not signed in. Run Connect-AzAccount first.'
}

if ($context.Subscription.Id -ne $SubscriptionId) {
    Write-Step "Selecting subscription $SubscriptionId"
    $null = Set-AzContext -SubscriptionId $SubscriptionId
}

Write-Step "Confirming workspace $WorkspaceName exists"
$workspace = Get-AzOperationalInsightsWorkspace `
    -ResourceGroupName $ResourceGroupName `
    -Name $WorkspaceName `
    -ErrorAction SilentlyContinue

if (-not $workspace) {
    throw "Workspace '$WorkspaceName' not found in resource group '$ResourceGroupName'."
}
Write-Host "    Found workspace in $($workspace.Location)"

# ---------------------------------------------------------------------------
# Validate the template against Azure before deploying
# ---------------------------------------------------------------------------

$templateParameters = @{
    workspaceName   = $WorkspaceName
    enableRules     = [bool]$EnableRules
    deployTables    = -not [bool]$SkipTables
    retentionInDays = $RetentionInDays
}

if ($SkipTables) {
    Write-Host '    Custom tables will NOT be created (-SkipTables).'
}
else {
    Write-Host '    Custom tables will be created if absent: DeviceProcessEvents_CL,'
    Write-Host '    DeviceFileEvents_CL, DeviceNetworkEvents_CL.'
}

Write-Step 'Validating template against Azure'
$validation = Test-AzResourceGroupDeployment `
    -ResourceGroupName $ResourceGroupName `
    -TemplateFile $TemplateFile `
    -TemplateParameterObject $templateParameters

if ($validation) {
    $validation | ForEach-Object { Write-Error "$($_.Code): $($_.Message)" }
    throw 'Template validation failed. Nothing has been deployed.'
}
Write-Host '    Template is valid.'

# ---------------------------------------------------------------------------
# Deploy
# ---------------------------------------------------------------------------

$deploymentName = "ironspine-analytics-{0}" -f (Get-Date -Format 'yyyyMMdd-HHmmss')
$target = "$ResourceGroupName/$WorkspaceName"
$action = "Deploy six IRONSPINE analytics rules (enabled: $([bool]$EnableRules))"

if ($PSCmdlet.ShouldProcess($target, $action)) {
    Write-Step "Deploying as $deploymentName"
    $deployment = New-AzResourceGroupDeployment `
        -Name $deploymentName `
        -ResourceGroupName $ResourceGroupName `
        -TemplateFile $TemplateFile `
        -TemplateParameterObject $templateParameters `
        -Verbose

    Write-Host ''
    Write-Step "Deployment state: $($deployment.ProvisioningState)"

    foreach ($outputName in @('deployedTables', 'deployedRules')) {
        if ($deployment.Outputs -and $deployment.Outputs.ContainsKey($outputName)) {
            Write-Host "    $($outputName):"
            $deployment.Outputs[$outputName].Value | ForEach-Object {
                Write-Host "      - $_"
            }
        }
    }

    Write-Host ''
    Write-Host '    Table SCHEMAS were created, not data. Nothing lands in them' -ForegroundColor Yellow
    Write-Host '    without a data collection rule. Rule D6 reads the built-in' -ForegroundColor Yellow
    Write-Host '    Syslog table, which needs the Syslog or AMA connector.' -ForegroundColor Yellow

    if (-not $EnableRules) {
        Write-Host ''
        Write-Host '    Rules were created DISABLED. Review each one in Sentinel,' -ForegroundColor Yellow
        Write-Host '    map the _CL table names to your own tables, then enable.' -ForegroundColor Yellow
    }
}
else {
    Write-Step 'WhatIf: no changes made'
    Write-Host "    Would deploy $TemplateFile to $target"
}
