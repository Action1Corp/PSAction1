# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Test-Action1Credentials {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    if (
        $Script:Action1_APIKey -isnot [string] -or
        $Script:Action1_APIKey.Length -eq 0 -or
        $Script:Action1_Secret -isnot [System.Security.SecureString] -or
        $Script:Action1_Secret.Length -eq 0
    ) {
        return $false
    }

    return $true
}
