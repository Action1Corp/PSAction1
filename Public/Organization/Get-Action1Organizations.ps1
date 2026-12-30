# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Get-Action1Organizations {
    [CmdletBinding(DefaultParameterSetName = 'AllOrganizations')]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $false, ParameterSetName = 'AsPage')]
        [switch]$AsPages,

        [Parameter(Mandatory = $false)]
        [ValidateScript({
            Test-Action1PageSize `
                -Value $_ `
                -Maximum $Script:Action1_PagedGetRequestDefaultLimit `
                -ParameterName 'Limit'
        })]
        [int]$Limit = $Script:Action1_PagedGetRequestDefaultLimit
    )

    Write-Action1Debug 'Getting Action1 organizations.'

    $uriPathBuilder = Get-UriMapValue -Key 'G_Organizations'

    $uri = & $uriPathBuilder
    $path = "$Script:Action1_BaseURI{0}" -f $uri
    $requestParams = @{
        Path              = $path
        Label             = 'Organizations'
        Limit             = $Limit
        OmitInitialOffset = $true
    }

    if ($AsPages.IsPresent) {
        $requestParams.AsPages = $true
    }

    Invoke-Action1PagedGetRequest @requestParams
}
