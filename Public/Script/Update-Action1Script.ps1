# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Update-Action1Script {
    [CmdletBinding(SupportsShouldProcess = $true)]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$ScriptId,

        [ValidateNotNullOrEmpty()]
        [object]$ScriptConfiguration,

        [switch]$Force
    )

    if ($Force) {
        $ConfirmPreference = 'None'
    }

    $scriptLabel = "script '$ScriptId'"

    if (-not $PSCmdlet.ShouldProcess($scriptLabel, 'Update script')) {
        Write-Action1Debug "Skipped updating $scriptLabel."
        return
    }

    if ($null -eq $ScriptConfiguration) {
        Write-Error 'Specify ScriptConfiguration to update a script.'
        return
    }

    $requestBody = $ScriptConfiguration
    $apiVersion = Get-Action1ApiVersion
    if ($apiVersion -eq $Script:Action1_ApiVersionETP) {
        $requestBody = Add-Action1Signature -InputObject $requestBody -ErrorAction Stop
        if ($null -eq $requestBody -or -not (Test-Action1Signature -InputObject $requestBody)) {
            Write-Error 'The signed script definition has invalid or missing signatures.'
            return
        }
    }

    $uriPathBuilder = Get-UriMapValue -Key 'U_Script'
    $uri = & $uriPathBuilder $ScriptId
    $path = "$Script:Action1_BaseURI{0}" -f $uri

    Write-Action1Debug "Updating $scriptLabel."

    $response = Invoke-Action1ApiRequest `
        -Method PATCH `
        -Path $path `
        -Label "Update $scriptLabel" `
        -Body $requestBody

    if ($null -eq $response) {
        Write-Error "Failed to update $scriptLabel."
        return
    }

    Write-Action1Debug "Updated $scriptLabel."

    $response
}
