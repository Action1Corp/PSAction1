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
        [object]$Action
    )

    $null = Assert-Action1AutomationSchema -InputObject $Action -SchemaName Action -ErrorAction Stop
    if (
        $Action -isnot [System.Collections.IDictionary] -and
        $Action -isnot [PSCustomObject]
    ) {
        throw 'Each action must be a dictionary or PSCustomObject.'
    }
    $actionObject = [pscustomobject]$Action
    foreach ($propertyName in @('name', 'template_id')) {
        if (
            $actionObject.$propertyName -isnot [string] -or
            [string]::IsNullOrWhiteSpace($actionObject.$propertyName)
        ) {
            throw "Each action must have a nonempty $propertyName string."
        }
    }
    if ($actionObject.PSObject.Properties.Name -contains 'id') {
        if ($actionObject.id -isnot [string] -or [string]::IsNullOrWhiteSpace($actionObject.id)) {
            throw 'An action ID, when supplied, must be a nonempty string.'
        }
    }
    if (
        $actionObject.params -isnot [System.Collections.IDictionary] -and
        $actionObject.params -isnot [PSCustomObject]
    ) {
        throw 'Each action must have a params object.'
    }
    $parameterObject = [pscustomobject]$actionObject.params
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
