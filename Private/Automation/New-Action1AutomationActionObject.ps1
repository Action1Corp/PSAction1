# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function New-Action1AutomationActionObject {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateScript({ $Script:Action1_AutomationActionTypes.ContainsKey($_) })]
        [string]$ActionType,

        [Parameter(Mandatory = $true)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$ActionId,

        [Parameter(Mandatory = $true)]
        [ValidateNotNull()]
        [System.Collections.IDictionary]$BoundParameters
    )

    $parameters = ConvertTo-Action1AutomationActionParameters `
        -ActionType $ActionType -BoundParameters $BoundParameters -ErrorAction Stop
    if ($null -eq $parameters) {
        throw 'Action parameter conversion did not return an object.'
    }
    $definition = $Script:Action1_AutomationActionTypes[$ActionType]
    $action = Get-Action1AutomationTemplate -Name $definition.TemplateName -ErrorAction Stop
    if ($null -eq $action) {
        throw 'Action template loading did not return an object.'
    }
    foreach ($property in $parameters.PSObject.Properties) {
        $action.params | Add-Member -NotePropertyName $property.Name `
            -NotePropertyValue $property.Value -Force
    }
    $action.name = $Name
    $action | Add-Member -NotePropertyName 'id' -NotePropertyValue $ActionId
    $null = Test-Action1AutomationAction -Action $action -ErrorAction Stop
    Write-Action1Debug "Built $ActionType automation action for template '$($action.template_id)'."
    return $action
}
