# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Update-Action1Automation {
    [CmdletBinding(SupportsShouldProcess = $true)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$AutomationInstanceId,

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

    $scheduleLabel = "automation schedule '$AutomationInstanceId'"

    if (-not $PSCmdlet.ShouldProcess($scheduleLabel, 'Update automation schedule')) {
        Write-Action1Debug "Skipped updating $scheduleLabel."
        return
    }

    if ($null -eq $AutomationConfiguration) {
        Write-Error 'Specify AutomationConfiguration to update an automation schedule.'
        return
    }

    try {
        $null = Test-Action1AutomationConfiguration `
            -Configuration $AutomationConfiguration -Operation Schedule
    }
    catch {
        Write-Error "Invalid automation schedule configuration: $($_.Exception.Message)"
        return
    }

    $requestBody = ConvertTo-Action1AutomationRequestBody `
        -Configuration $AutomationConfiguration -Endpoints $Endpoints -Operation Schedule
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

    $uriPathBuilder = Get-UriMapValue -Key 'U_AutomationSchedule'

    $uri = & $uriPathBuilder $orgId $AutomationInstanceId
    $path = "$Script:Action1_BaseURI{0}" -f $uri

    Write-Action1Debug "Updating $scheduleLabel."

    $response = Invoke-Action1ApiRequest `
        -Method PATCH `
        -Path $path `
        -Label "Update $scheduleLabel" `
        -Body $requestBody

    if ($null -eq $response) {
        Write-Error "Failed to update $scheduleLabel."
        return
    }

    Write-Action1Debug "Updated $scheduleLabel."

    $response
}
