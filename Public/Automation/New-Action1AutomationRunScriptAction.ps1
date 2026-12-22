# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function New-Action1AutomationRunScriptAction {
    [CmdletBinding(DefaultParameterSetName = 'RunScript', PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Name,

        [Parameter()]
        [AllowEmptyString()]
        [ValidateNotNull()]
        [string]$DisplaySummary,

        [Parameter(Mandatory = $true, ParameterSetName = 'RunScript')]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$ScriptId,

        [Parameter(Mandatory = $true, ParameterSetName = 'InlineScript')]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$ScriptText,

        [Parameter(ParameterSetName = 'InlineScript')]
        [AllowEmptyString()]
        [ValidateNotNull()]
        [string]$ScriptFileName,

        [Parameter(Mandatory = $true, ParameterSetName = 'InlineScript')]
        [ValidateSet('PowerShell', 'Command', 'Bash')]
        [string]$ScriptLanguage,

        [Parameter(Mandatory = $true, ParameterSetName = 'InlineScript')]
        [ValidateSet('Windows', 'Mac', 'Linux')]
        [string]$Platform,

        [Parameter()]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [PSCustomObject[]]$ScriptParameters,

        [Parameter()]
        [AllowEmptyString()]
        [ValidateNotNull()]
        [string]$ConditionScriptText,

        [Parameter()]
        [AllowEmptyString()]
        [ValidateNotNull()]
        [string]$ConditionScriptFileName,

        [Parameter()]
        [ValidateSet('PowerShell', 'Command', 'Bash')]
        [string]$ConditionScriptLanguage,

        [Parameter()]
        [AllowEmptyString()]
        [ValidateNotNull()]
        [string]$RebootExitCodes,

        [Parameter()]
        [ValidateNotNull()]
        [PSCustomObject]$RebootOptions,

        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$ActionId = (New-Guid).Guid
    )

    try {
        New-Action1AutomationActionObject -ActionType 'RunScript' -Name $Name `
            -ActionId $ActionId -BoundParameters $PSBoundParameters -ErrorAction Stop
    }
    catch {
        Write-Action1Debug $_.Exception.Message
        Write-Error "Invalid RunScript automation action: $($_.Exception.Message)" `
            -ErrorAction $ErrorActionPreference
        return
    }
}
