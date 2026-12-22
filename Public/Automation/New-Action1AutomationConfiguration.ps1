# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function New-Action1AutomationConfiguration {
    [CmdletBinding(DefaultParameterSetName = 'CreateSchedule', PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'CreateSchedule')]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Name,

        [Parameter(Mandatory = $true, ParameterSetName = 'CreateSchedule')]
        [ValidateNotNullOrEmpty()]
        [PSCustomObject[]]$Actions,

        [Parameter(Mandatory = $true, ParameterSetName = 'CreateSchedule')]
        [ValidateNotNull()]
        [ValidateScript({ Test-Action1AutomationSchedule -Schedule $_ -ErrorAction Stop })]
        [PSCustomObject]$Schedule
    )

    # ValidateScript validates collection elements; also reject the collection itself.
    try {
        $null = Test-Action1AutomationSchedule -Schedule $Schedule -ErrorAction Stop
    }
    catch {
        Write-Action1Debug $_.Exception.Message
        Write-Error "Invalid automation schedule settings: $($_.Exception.Message)" `
            -ErrorAction $ErrorActionPreference
        return
    }
    try {
        $version = Get-Action1ApiVersion -ErrorAction Stop
    }
    catch {
        Write-Error -ErrorRecord $_ -ErrorAction $ErrorActionPreference
        return
    }
    $scheduleObject = [pscustomobject]$Schedule
    $operation = 'Schedule'
    if ($scheduleObject.PSObject.Properties.Name -contains 'start_time') {
        $operation = 'RunNow'
    }
    try {
        $template = Get-Action1AutomationTemplate -Name $operation -ErrorAction Stop
    }
    catch {
        Write-Error -ErrorRecord $_ -ErrorAction $ErrorActionPreference
        return
    }
    if ($null -eq $template) {
        return
    }
    $config = $template
    if ($version -eq $Script:Action1_ApiVersionETP) {
        $config = $template.configuration
        $organizationId = Get-Action1DefaultOrgId
        if (-not (Test-Guid -Guid $organizationId)) {
            Write-Error 'OrganizationId must be in the standard GUID format.' -ErrorAction $ErrorActionPreference
            return
        }
        $config.id = (New-Guid).Guid
        $config.organization_id = $organizationId
    }
    else {
        $config.PSObject.Properties.Remove('endpoints')
    }

    $propertyMap = [ordered]@{
        Name    = 'name'
        Actions = 'actions'
    }
    $timingProperties = @('retry_minutes', 'settings', 'settings_timezone')
    if ($operation -eq 'RunNow') {
        $timingProperties = @('retry_minutes')
        if ($version -eq $Script:Action1_ApiVersionETP) {
            $timingProperties += 'start_time'
        }
    }
    foreach ($propertyName in $timingProperties) {
        $config | Add-Member -NotePropertyName $propertyName `
            -NotePropertyValue $scheduleObject.$propertyName -Force
    }
    foreach ($parameterName in $propertyMap.Keys) {
        if ($PSBoundParameters.ContainsKey($parameterName)) {
            $value = $PSBoundParameters[$parameterName]
            $config | Add-Member -NotePropertyName $propertyMap[$parameterName] `
                -NotePropertyValue $value -Force
        }
    }

    try {
        $null = Test-Action1AutomationConfiguration -Configuration $config `
                -Operation $operation -ErrorAction Stop
    }
    catch {
        Write-Action1Debug $_.Exception.Message
        Write-Error "Invalid automation configuration: $($_.Exception.Message)" `
            -ErrorAction $ErrorActionPreference
        return
    }
    $config.retry_minutes = [string]$config.retry_minutes
    if ($version -eq $Script:Action1_ApiVersionETP) {
        if (-not (Test-Guid -Guid $config.id)) {
            Write-Error 'ConfigurationId must be in the standard GUID format.' -ErrorAction $ErrorActionPreference
            return
        }
        if (-not (Test-Guid -Guid $config.organization_id)) {
            Write-Error 'OrganizationId must be in the standard GUID format.' -ErrorAction $ErrorActionPreference
            return
        }
        if ($config.type -cne 'AutomationScheduleConfiguration') {
            Write-Error 'Configuration type must be AutomationScheduleConfiguration.' -ErrorAction $ErrorActionPreference
            return
        }
        $config.actions = [PSCustomObject[]]@(foreach ($action in $config.actions) {
            $actionObject = [pscustomobject]$action
            if ($actionObject.PSObject.Properties.Name -contains 'id') {
                $action
            }
            else {
                $actionProperties = [ordered]@{}
                foreach ($property in $actionObject.PSObject.Properties) {
                    $actionProperties[$property.Name] = $property.Value
                }
                $actionProperties['id'] = (New-Guid).Guid
                [pscustomobject]$actionProperties
            }
        })
    }
    Write-Action1Debug "Built unsigned API $version $operation automation configuration."
    $config
}
