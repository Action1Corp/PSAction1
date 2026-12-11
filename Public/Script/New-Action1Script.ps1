# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function New-Action1Script {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [object]$ScriptConfiguration,

        [switch]$Force
    )

    if ($Force) {
        $ConfirmPreference = 'None'
    }

    $scriptLabel = 'script'

    if (-not $PSCmdlet.ShouldProcess($scriptLabel, 'Create script')) {
        Write-Action1Debug "Skipped creating $scriptLabel."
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

    $uriPathBuilder = Get-UriMapValue -Key 'N_Script'
    $uri = & $uriPathBuilder
    $path = "$Script:Action1_BaseURI{0}" -f $uri

    Write-Action1Debug "Creating $scriptLabel."

    $response = Invoke-Action1ApiRequest `
        -Method POST `
        -Path $path `
        -Label "Create $scriptLabel" `
        -Body $requestBody

    if ($null -eq $response) {
        Write-Error "Failed to create $scriptLabel."
        return
    }

    Write-Action1Debug "Created $scriptLabel."

    $response
}
