# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Get-Action1Scripts {
    [CmdletBinding(DefaultParameterSetName = 'AllScripts')]
    param(
        [Parameter(Mandatory = $false, ParameterSetName = 'AsPage')]
        [Alias('AsPage')]
        [switch]$AsPages,

        [Parameter(Mandatory = $false)]
        [ValidateScript({
            Test-Action1PageSize `
                -Value $_ `
                -Maximum $Script:Action1_PagedGetRequestDefaultLimit `
                -ParameterName 'Limit'
        })]
        [int]$Limit = $Script:Action1_PagedGetRequestDefaultLimit,

        [Parameter(Mandatory = $false)]
        [ValidateSet('Builtin', 'Custom')]
        [string]$Type,

        [Parameter(Mandatory = $false)]
        [ValidateSet('Windows', 'Mac', 'Linux')]
        [string]$Platform
    )

    Write-Action1Debug 'Listing Action1 scripts.'

    $uriPathBuilder = Get-UriMapValue -Key 'G_Scripts'

    $uri = & $uriPathBuilder
    $path = "$Script:Action1_BaseURI{0}" -f $uri
    $requestParams = @{
        Path  = $path
        Label = 'Scripts'
        Limit = $Limit
    }

    if ($Type) {
        $builtin = 'no'

        if ($Type -eq 'Builtin') {
            $builtin = 'yes'
        }

        $requestParams.AddArgs = Join-QueryString `
            -QueryString $requestParams.AddArgs `
            -Argument "builtin=$builtin"
    }

    if ($Platform) {
        $requestParams.AddArgs = Join-QueryString `
            -QueryString $requestParams.AddArgs `
            -Argument "platform=$Platform"
    }

    if ($AsPages.IsPresent) {
        $requestParams.AsPages = $true
    }

    Invoke-Action1PagedGetRequest @requestParams
}
