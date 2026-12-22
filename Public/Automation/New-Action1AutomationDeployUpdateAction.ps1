# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function New-Action1AutomationDeployUpdateAction {
    [CmdletBinding(DefaultParameterSetName = 'DeployUpdate', PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'DeployUpdate')]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Name,

        [Parameter()]
        [AllowEmptyString()]
        [ValidateNotNull()]
        [string]$DisplaySummary,

        [Parameter(Mandatory = $true, ParameterSetName = 'DeployUpdate')]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Scope,

        [Parameter()]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [PSCustomObject[]]$Filters,

        [Parameter()]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [PSCustomObject[]]$ExcludedUpdates,

        [Parameter()]
        [bool]$RequireUpdateApproval,

        [Parameter()]
        [bool]$AutomaticApproveUpdates,

        [Parameter()]
        [ValidateRange(0, [int]::MaxValue)]
        [int]$AutomaticInstallDelayDays,

        [Parameter()]
        [ValidateNotNull()]
        [PSCustomObject]$RebootOptions,

        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$ActionId = (New-Guid).Guid
    )

    try {
        New-Action1AutomationActionObject -ActionType 'DeployUpdate' -Name $Name `
            -ActionId $ActionId -BoundParameters $PSBoundParameters -ErrorAction Stop
    }
    catch {
        Write-Action1Debug $_.Exception.Message
        Write-Error "Invalid DeployUpdate automation action: $($_.Exception.Message)" `
            -ErrorAction $ErrorActionPreference
        return
    }
}
