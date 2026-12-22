# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Test-Action1AutomationConfiguration {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNull()]
        [object]$Configuration,

        [Parameter(Mandatory = $true)]
        [ValidateSet('RunNow', 'Schedule')]
        [string]$Operation
    )

    $null = Assert-Action1AutomationSchema -InputObject $Configuration -SchemaName Configuration -ErrorAction Stop
    if (
        $Configuration -isnot [System.Collections.IDictionary] -and
        $Configuration -isnot [System.Management.Automation.PSCustomObject]
    ) {
        throw 'Configuration must be a dictionary or PSCustomObject.'
    }
    $config = [pscustomobject]$Configuration
    if ($config.name -isnot [string] -or [string]::IsNullOrWhiteSpace($config.name)) {
        throw 'The automation name must be a nonempty string.'
    }

    if ($config.actions -isnot [array] -or $config.actions.Count -eq 0) {
        throw 'Actions must be a nonempty array of automation action objects.'
    }

    foreach ($action in $config.actions) {
        if ($null -eq $action) {
            throw 'Actions cannot contain null entries.'
        }
        $null = Test-Action1AutomationAction -Action $action -ErrorAction Stop
    }

    $null = Test-Action1AutomationSchedule -Schedule $config -Operation $Operation -ErrorAction Stop

    return $true
}
