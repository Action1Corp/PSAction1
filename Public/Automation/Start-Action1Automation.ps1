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

    $automationLabel = 'automation'

    if (-not $PSCmdlet.ShouldProcess($automationLabel, 'Start automation')) {
        Write-Action1Debug "Skipped starting $automationLabel."
        return
    }

    try {
        if (
            $AutomationConfiguration -isnot [System.Collections.IDictionary] -and
            $AutomationConfiguration -isnot [System.Management.Automation.PSCustomObject]
        ) {
            Write-Error 'Configuration must be a dictionary or PSCustomObject.' -ErrorAction $ErrorActionPreference
            return
        }
        $config = [pscustomobject]$AutomationConfiguration
        $runNowProperties = [ordered]@{}
        foreach ($property in $config.PSObject.Properties) {
            if ($property.Name -notin @('settings', 'settings_timezone', 'start_time')) {
                $runNowProperties[$property.Name] = $property.Value
            }
        }
        $startTime = [datetime]::UtcNow.ToString(
            $Script:Action1_ApiTimestampTemplate, [cultureinfo]::InvariantCulture
        )
        $apiVersion = Get-Action1ApiVersion
        if ($apiVersion -eq $Script:Action1_ApiVersionETP) {
            $runNowProperties['start_time'] = $startTime
        }
        # Validate retry_minutes as a string even when the default API omits start_time.
        $runNowConfiguration = [pscustomobject]$runNowProperties
    }
    catch {
        Write-Error "RunNow automation configuration is expected to start automation: $($_.Exception.Message)" -ErrorAction $ErrorActionPreference
        return
    }

    try {
        $null = Test-Action1AutomationConfiguration `
                -Configuration $runNowConfiguration -Operation RunNow -ErrorAction Stop
    }
    catch {
        Write-Action1Debug $_.Exception.Message
        Write-Error "Invalid RunNow automation configuration: $($_.Exception.Message)" `
            -ErrorAction $ErrorActionPreference
        return
    }

    $runNowConfiguration | Add-Member -NotePropertyName start_time -NotePropertyValue $startTime -Force
    Write-Action1Debug 'Converted automation configuration to RunNow with the current UTC start time.'
    try {
        $requestBody = ConvertTo-Action1AutomationRequestBody `
            -Configuration $runNowConfiguration -Endpoints $Endpoints -Operation RunNow -ErrorAction Stop
    }
    catch {
        Write-Error -ErrorRecord $_ -ErrorAction $ErrorActionPreference
        return
    }
    if ($null -eq $requestBody) {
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
        Write-Error "Failed to start $automationLabel." -ErrorAction $ErrorActionPreference
        return
    }

    Write-Action1Debug "Started $automationLabel."

    $response
}
