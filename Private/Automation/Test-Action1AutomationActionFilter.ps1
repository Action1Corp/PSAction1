# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Test-Action1AutomationActionFilter {
    [CmdletBinding()]
    [OutputType([bool])]
    [OutputType([bool])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNull()]
        [object]$Filter
    )

    $null = Assert-Action1AutomationSchema -InputObject $Filter -SchemaName Filter -ErrorAction Stop
    if (
        $Filter -isnot [System.Collections.IDictionary] -and
        $Filter -isnot [System.Management.Automation.PSCustomObject]
    ) {
        throw 'Each filter must be an object.'
    }
    $filterObject = [pscustomobject]$Filter
    if (
        $filterObject.name -isnot [string] -or
        [string]::IsNullOrWhiteSpace($filterObject.name)
    ) {
        throw 'Each filter must have a nonempty name string.'
    }
    if (
        $filterObject.operator -isnot [string] -or
        $filterObject.operator -notin @('include', 'exclude')
    ) {
        throw 'Filter operator must be include or exclude.'
    }
    if ($filterObject.values -isnot [array] -or $filterObject.values.Count -eq 0) {
        throw 'Filter values must be a nonempty array.'
    }
    foreach ($value in $filterObject.values) {
        if ($value -isnot [string] -or [string]::IsNullOrWhiteSpace($value)) {
            throw 'Filter values must contain only nonempty, non-whitespace strings.'
        }
    }

    $definitions = Get-Action1AutomationTemplate -Name FilterDefinitions -ErrorAction Stop
    $definitionProperty = $definitions.PSObject.Properties[$filterObject.name]
    # Unknown names retain structural validation for future API extensions.
    if ($null -ne $definitionProperty -and $definitionProperty.Value.value_mode -eq 'Choice') {
        $allowedValues = $definitionProperty.Value.allowed_values
        foreach ($value in $filterObject.values) {
            if ($value -notin $allowedValues) {
                throw (
                    "Filter '$($filterObject.name)' value '$value' is not supported. " +
                    "Allowed values: $($allowedValues -join ', ')."
                )
            }
        }
    }
    return $true
}
