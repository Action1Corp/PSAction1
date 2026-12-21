# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Adapt real native stdin to the existing synthetic signing fixture.
# Strict UTF-8 decoding and the fixture's Unicode comparison detect data loss.
$ErrorActionPreference = 'Stop'
$utf8 = New-Object Text.UTF8Encoding($false, $true)
$reader = New-Object IO.StreamReader -ArgumentList ([Console]::OpenStandardInput()), $utf8, $false
try {
    $stdinValue = $reader.ReadToEnd()
}
finally {
    $reader.Dispose()
}
if (-not $stdinValue.EndsWith("`r`n", [StringComparison]::Ordinal)) {
    exit 46
}
$stdinValue = $stdinValue.Substring(0, $stdinValue.Length - 2)
$global:OutputEncoding = $utf8
[Console]::OutputEncoding = $utf8
$fixturePath = Join-Path $PSScriptRoot 'SigningTool.ps1'
$stdinValue | & $fixturePath @args
exit $LASTEXITCODE
