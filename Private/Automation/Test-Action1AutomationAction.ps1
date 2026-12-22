# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Test-Action1AutomationAction {
    [CmdletBinding()]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNull()]
        [PSCustomObject]$Action
    )

    $null = Assert-Action1AutomationSchema -InputObject $Action -SchemaName Action -ErrorAction Stop
    foreach ($propertyName in @('name', 'template_id')) {
        if (
            $Action.$propertyName -isnot [string] -or
            [string]::IsNullOrWhiteSpace($Action.$propertyName)
        ) {
            throw "Each action must have a nonempty $propertyName string."
        }
    }
    if ($Action.PSObject.Properties.Name -contains 'id') {
        if ($Action.id -isnot [string] -or [string]::IsNullOrWhiteSpace($Action.id)) {
            throw 'An action ID, when supplied, must be a nonempty string.'
        }
    }
    if (
        $Action.params -isnot [System.Collections.IDictionary] -and
        $Action.params -isnot [System.Management.Automation.PSCustomObject]
    ) {
        throw 'Each action must have a params object.'
    }
    $parameterObject = [pscustomobject]$Action.params
    if ($parameterObject.PSObject.Properties.Name -contains 'filters') {
        if ($parameterObject.filters -isnot [array]) {
            throw 'Action filters must be an array.'
        }
        foreach ($filter in $parameterObject.filters) {
            $null = Test-Action1AutomationActionFilter -Filter $filter -ErrorAction Stop
        }
    }
    return $true
}
