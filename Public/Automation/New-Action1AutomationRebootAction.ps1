# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function New-Action1AutomationRebootAction {
    [CmdletBinding(DefaultParameterSetName = 'Reboot', PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'Reboot')]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Name,

        [Parameter()]
        [AllowEmptyString()]
        [ValidateNotNull()]
        [string]$DisplaySummary,

        [Parameter(Mandatory = $true, ParameterSetName = 'Reboot')]
        [ValidateNotNull()]
        [PSCustomObject]$RebootOptions,

        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$ActionId = (New-Guid).Guid
    )

    try {
        New-Action1AutomationActionObject -ActionType 'Reboot' -Name $Name `
            -ActionId $ActionId -BoundParameters $PSBoundParameters -ErrorAction Stop
    }
    catch {
        Write-Action1Debug $_.Exception.Message
        Write-Error "Invalid Reboot automation action: $($_.Exception.Message)" `
            -ErrorAction $ErrorActionPreference
        return
    }
}
