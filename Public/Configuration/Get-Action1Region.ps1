# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Get-Action1Region {
    [CmdletBinding()]
    param()

    Write-Action1Debug 'Getting configured Action1 region.'

    if (-not [string]::IsNullOrWhiteSpace($Script:Action1_Region)) {
        return $Script:Action1_Region
    }

    if ([string]::IsNullOrWhiteSpace($Script:Action1_BaseURI)) {
        return
    }

    $baseUri = $Script:Action1_BaseURI
    if (
        $baseUri -match '/(?<version>[^/]+)/?$' -and
        $Matches.version -in @($Script:Action1_ApiVersionDefault, $Script:Action1_ApiVersionETP)
    ) {
        $baseUri = $baseUri -replace '/[^/]+/?$', ''
    }
    foreach ($region in $Script:Action1_Hosts.GetEnumerator()) {
        if ($region.Value -eq $baseUri) {
            return $region.Key
        }
    }
}
