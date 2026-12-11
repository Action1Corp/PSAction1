# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Get-Action1ScriptTemplate {
    [CmdletBinding()]
    [OutputType([PSCustomObject])]
    param()

    $apiVersion = Get-Action1ApiVersion
    $relativePath = "Private\Templates\Script\Api$($apiVersion[0])\ScriptConfiguration.json"
    $path = Join-Path $Script:ModuleRoot $relativePath
    Get-Content -LiteralPath $path -Raw -Encoding UTF8 -ErrorAction Stop |
        ConvertFrom-Json -ErrorAction Stop
}
