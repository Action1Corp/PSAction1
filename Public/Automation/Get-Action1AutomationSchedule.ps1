# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Get-Action1AutomationSchedule {
    [CmdletBinding(DefaultParameterSetName = 'ByAutomation', PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true,
            ParameterSetName = 'ByAutomation')]
        [ValidateNotNull()]
        [PSCustomObject]$Automation,

        [Parameter(Mandatory = $true, ParameterSetName = 'ById')]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$AutomationId
    )

    process {
        $configuration = if ($PSCmdlet.ParameterSetName -eq 'ById') {
            Get-Action1AutomationConfiguration -AutomationId $AutomationId -ErrorAction Stop
        }
        else {
            Get-Action1AutomationConfiguration -Automation $Automation -ErrorAction Stop
        }
        $schedule = [pscustomobject][ordered]@{
            retry_minutes     = $configuration.retry_minutes
            settings          = $configuration.settings
            settings_timezone = $configuration.settings_timezone
        }
        $null = Test-Action1AutomationSchedule -Schedule $schedule -Operation Schedule -ErrorAction Stop
        Write-Action1Debug 'Extracted automation schedule settings.'
        $schedule
    }
}
