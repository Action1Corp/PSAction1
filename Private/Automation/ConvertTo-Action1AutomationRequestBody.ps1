# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function ConvertTo-Action1AutomationRequestBody {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNull()]
        [object]$Configuration,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [object[]]$Endpoints,

        [Parameter(Mandatory = $true)]
        [ValidateSet('RunNow', 'Schedule')]
        [string]$Operation
    )

    $apiVersion = Get-Action1ApiVersion -ErrorAction Stop
    if (
        $Configuration -isnot [System.Collections.IDictionary] -and
        $Configuration -isnot [System.Management.Automation.PSCustomObject]
    ) {
        throw 'AutomationConfiguration must be a dictionary or PSCustomObject.'
    }
    $config = [pscustomobject]$Configuration
    foreach ($propertyName in @('configuration', 'endpoints', 'signatures')) {
        if ($config.PSObject.Properties.Name -contains $propertyName) {
            throw 'Supply only configuration fields as AutomationConfiguration and pass Endpoints separately.'
        }
    }
    if ($Endpoints.Count -eq 0) {
        if ($Operation -ne 'Schedule' -or ([string]$config.settings).Trim() -cne 'DISABLED') {
            throw 'Empty Endpoints are supported only for a DISABLED schedule.'
        }
    }
    foreach ($endpoint in $Endpoints) {
        if ($null -eq $endpoint) {
            throw 'Endpoints cannot contain null entries.'
        }
        if (
            $endpoint -isnot [System.Collections.IDictionary] -and
            $endpoint -isnot [System.Management.Automation.PSCustomObject]
        ) {
            throw 'Each endpoint reference must be a dictionary or PSCustomObject.'
        }
        $target = [pscustomobject]$endpoint
        if ($target.id -isnot [string] -or $target.type -isnot [string]) {
            throw 'Each endpoint reference must have id and type strings.'
        }
        $validatedTarget = New-Action1AutomationEndpoint `
            -Id $target.id -Type $target.type -ErrorAction Stop
        if ($null -eq $validatedTarget) {
            throw 'Endpoint reference validation did not return an object.'
        }
    }

    # Own the request's top level; signing must not modify the supplied configuration.
    $configurationProperties = [ordered]@{}
    foreach ($property in $config.PSObject.Properties) {
        $configurationProperties[$property.Name] = $property.Value
    }
    $bodyProperties = $configurationProperties
    if ($apiVersion -eq $Script:Action1_ApiVersionETP) {
        $bodyProperties = [ordered]@{ configuration = [pscustomobject]$configurationProperties }
    }
    $bodyProperties['endpoints'] = @($Endpoints)
    Write-Action1Debug "Built unsigned API $apiVersion $Operation automation body."
    [pscustomobject]$bodyProperties
}
