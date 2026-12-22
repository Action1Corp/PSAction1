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
        [string]$AutomationId,

        [ValidateNotNullOrEmpty()]
        [PSCustomObject]$AutomationConfiguration,

        [Parameter(Mandatory = $true)]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [PSCustomObject[]]$Endpoints,

        [switch]$Force
    )

    if ($Force) {
        $ConfirmPreference = 'None'
    }

    $scheduleLabel = "automation schedule '$AutomationId'"

    if (-not $PSCmdlet.ShouldProcess($scheduleLabel, 'Update automation schedule')) {
        Write-Action1Debug "Skipped updating $scheduleLabel."
        return
    }

    if ($null -eq $AutomationConfiguration) {
        Write-Error 'Specify AutomationConfiguration to update an automation schedule.' -ErrorAction $ErrorActionPreference
        return
    }

    try {
        $null = Test-Action1AutomationConfiguration `
                -Configuration $AutomationConfiguration -Operation Schedule -ErrorAction Stop
    }
    catch {
        Write-Action1Debug $_.Exception.Message
        Write-Error "Invalid automation schedule configuration: $($_.Exception.Message)" `
            -ErrorAction $ErrorActionPreference
        return
    }

    try {
        $requestBody = ConvertTo-Action1AutomationRequestBody `
            -Configuration $AutomationConfiguration -Endpoints $Endpoints -Operation Schedule -ErrorAction Stop
    }
    catch {
        Write-Error -ErrorRecord $_ -ErrorAction $ErrorActionPreference
        return
    }
    if ($null -eq $requestBody) {
        return
    }
    try {
        $apiVersion = Get-Action1ApiVersion -ErrorAction Stop
    }
    catch {
        Write-Error -ErrorRecord $_ -ErrorAction $ErrorActionPreference
        return
    }
    if ($apiVersion -eq $Script:Action1_ApiVersionETP) {
        try {
            $requestBody = Add-Action1Signature -InputObject $requestBody -ErrorAction Stop
        }
        catch {
            Write-Error -ErrorRecord $_ -ErrorAction $ErrorActionPreference
            return
        }
        if ($null -eq $requestBody -or -not (Test-Action1Signature -InputObject $requestBody)) {
            Write-Error 'The signed automation configuration has invalid or missing signatures.' -ErrorAction $ErrorActionPreference
            return
        }
    }

    if (Initialize-Action1DefaultOrg) {
        $orgId = Get-Action1DefaultOrgId
    }

    $uriPathBuilder = Get-UriMapValue -Key 'U_AutomationSchedule'

    $uri = & $uriPathBuilder $orgId $AutomationId
    $path = "$Script:Action1_BaseURI{0}" -f $uri

    Write-Action1Debug "Updating $scheduleLabel."

    $response = Invoke-Action1ApiRequest `
        -Method PATCH `
        -Path $path `
        -Label "Update $scheduleLabel" `
        -Body $requestBody

    if ($null -eq $response) {
        Write-Error "Failed to update $scheduleLabel." -ErrorAction $ErrorActionPreference
        return
    }

    Write-Action1Debug "Updated $scheduleLabel."

    $response
}
