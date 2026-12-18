# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Get-Action1BaseUri {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Write-Action1Debug 'Getting configured Action1 API base URI.'

    if (-not [string]::IsNullOrWhiteSpace($Script:Action1_BaseURI)) {
        return $Script:Action1_BaseURI
    }
}
