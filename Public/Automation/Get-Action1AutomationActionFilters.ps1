# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Get-Action1AutomationActionFilters {
    [CmdletBinding(PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true)]
        [ValidateNotNull()]
        [PSCustomObject]$AutomationAction
    )

    process {
        if (
            $AutomationAction -isnot [System.Collections.IDictionary] -and
            $AutomationAction -isnot [System.Management.Automation.PSCustomObject]
        ) {
            throw 'AutomationAction must be one automation action object.'
        }
        $actionObject = [pscustomobject]$AutomationAction
        if (
            $actionObject.params -isnot [System.Collections.IDictionary] -and
            $actionObject.params -isnot [System.Management.Automation.PSCustomObject]
        ) {
            throw 'The automation action must have a params object.'
        }
        $parameterObject = [pscustomobject]$actionObject.params
        $automationActionFilters = @()
        if ($parameterObject.PSObject.Properties.Name -contains 'filters') {
            if ($parameterObject.filters -isnot [array]) {
                throw 'The automation action filters must be an array.'
            }
            $automationActionFilters = @(foreach ($filter in $parameterObject.filters) {
                $null = Test-Action1AutomationActionFilter -Filter $filter -ErrorAction Stop
                $filterObject = [pscustomobject]$filter
                $properties = [ordered]@{}
                foreach ($property in $filterObject.PSObject.Properties) {
                    $properties[$property.Name] = $property.Value
                }
                $properties['values'] = $filterObject.values.Clone()
                [pscustomobject]$properties
            })
        }
        Write-Action1Debug 'Extracted automation action filters.'
        $automationActionFilters
    }
}
