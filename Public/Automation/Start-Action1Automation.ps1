# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Start-Action1Automation {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [object]$AutomationConfiguration,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [object[]]$Endpoints,

        [switch]$Force
    )

    if ($Force) {
        $ConfirmPreference = 'None'
    }

    $automationLabel = 'automation'

    if (-not $PSCmdlet.ShouldProcess($automationLabel, 'Start automation')) {
        Write-Action1Debug "Skipped starting $automationLabel."
        return
    }

    try {
        $null = Test-Action1AutomationConfiguration `
            -Configuration $AutomationConfiguration -Operation RunNow
    }
    catch {
        Write-Error "RunNow automation configuration is expected to start automation: $($_.Exception.Message)"
        return
    }

    $requestBody = ConvertTo-Action1AutomationRequestBody `
        -Configuration $AutomationConfiguration -Endpoints $Endpoints -Operation RunNow
    $apiVersion = Get-Action1ApiVersion
    if ($apiVersion -eq $Script:Action1_ApiVersionETP) {
        $requestBody = Add-Action1Signature -InputObject $requestBody -ErrorAction Stop
        if ($null -eq $requestBody -or -not (Test-Action1Signature -InputObject $requestBody)) {
            Write-Error 'The signed automation configuration has invalid or missing signatures.'
            return
        }
    }

    if (Initialize-Action1DefaultOrg) {
        $orgId = Get-Action1DefaultOrgId
    }

    $uriPathBuilder = Get-UriMapValue -Key 'N_AutomationInstance'

    $uri = & $uriPathBuilder $orgId
    $path = "$Script:Action1_BaseURI{0}" -f $uri

    Write-Action1Debug "Starting $automationLabel."

    $response = Invoke-Action1ApiRequest `
        -Method POST `
        -Path $path `
        -Label "Start $automationLabel" `
        -Body $requestBody

    if ($null -eq $response) {
        Write-Error "Failed to start $automationLabel."
        return
    }

    Write-Action1Debug "Started $automationLabel."

    $response
}
