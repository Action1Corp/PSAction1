# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Get-Action1ApiVersion {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    if ($Script:Action1_BaseURI -notmatch '^https?://[^/\s]+/api/(?<version>[^/\s]+)/?$') {
        throw 'The configured Action1 base URI is missing or invalid. Call Set-Action1Region.'
    }

    $version = $Matches.version
    if ($version -notin @($Script:Action1_ApiVersionDefault, $Script:Action1_ApiVersionETP)) {
        throw 'The configured API version is unsupported. Call Set-Action1Region.'
    }

    return $version
}
