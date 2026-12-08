# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function New-Action1AutomationEndpoints {
    [CmdletBinding(PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string[]]$Id,

        [Parameter(Mandatory = $true)]
        [ValidateSet('Endpoint', 'EndpointGroup')]
        [string]$Type
    )

    $targetType = 'Endpoint'
    if ($Type -eq 'EndpointGroup') {
        $targetType = 'EndpointGroup'
    }
    if ($targetType -eq 'Endpoint') {
        foreach ($endpointId in $Id) {
            $null = Test-Guid -Guid $endpointId -Label 'Endpoint ID'
        }
    }

    foreach ($endpointId in $Id) {
        [pscustomobject][ordered]@{
            id   = $endpointId
            type = $targetType
        }
    }
}
