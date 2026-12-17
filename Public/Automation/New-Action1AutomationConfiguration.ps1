# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function New-Action1AutomationConfiguration {
    [CmdletBinding(DefaultParameterSetName = 'Create', PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'Create')]
        [Parameter(Mandatory = $true, ParameterSetName = 'CreateSchedule')]
        [Parameter(ParameterSetName = 'FromAutomation')]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Name,

        [Parameter(Mandatory = $true, ParameterSetName = 'Create')]
        [Parameter(Mandatory = $true, ParameterSetName = 'CreateSchedule')]
        [Parameter(ParameterSetName = 'FromAutomation')]
        [ValidateNotNullOrEmpty()]
        [object[]]$Actions,

        [Parameter(Mandatory = $true, ParameterSetName = 'Create')]
        [Parameter(ParameterSetName = 'FromAutomation')]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$RetryMinutes,

        [Parameter(Mandatory = $true, ParameterSetName = 'CreateSchedule')]
        [Parameter(ParameterSetName = 'FromAutomation')]
        [ValidateNotNull()]
        [ValidateScript({ Test-Action1AutomationSchedule -Schedule $_ })]
        [object]$Schedule,

        [ValidateScript({ Test-Guid -Guid $_ -Label 'OrganizationId' })]
        [string]$OrganizationId,

        [ValidateScript({ Test-Guid -Guid $_ -Label 'ConfigurationId' })]
        [string]$ConfigurationId,

        [Parameter(ParameterSetName = 'Create')]
        [Parameter(ParameterSetName = 'FromAutomation')]
        [DateTimeOffset]$StartTime = [DateTimeOffset]::UtcNow,

        [Parameter(Mandatory = $true, ParameterSetName = 'FromAutomation')]
        [ValidateNotNull()]
        [object]$ExistingAutomation
    )

    if ($PSBoundParameters.ContainsKey('Schedule')) {
        # ValidateScript validates collection elements; also reject the collection itself.
        $null = Test-Action1AutomationSchedule -Schedule $Schedule
    }
    $version = Get-Action1ApiVersion
    if ($version -eq $Script:Action1_ApiVersionDefault) {
        foreach ($parameterName in @('OrganizationId', 'ConfigurationId', 'StartTime')) {
            if ($PSBoundParameters.ContainsKey($parameterName)) {
                throw "$parameterName applies only to API $Script:Action1_ApiVersionETP automation configurations."
            }
        }
    }

    $fromExisting = $PSCmdlet.ParameterSetName -eq 'FromAutomation'
    if ($fromExisting) {
        $existing = ConvertFrom-Action1AutomationConfiguration -InputObject $ExistingAutomation
        $config = $existing
    }
    else {
        $operation = 'RunNow'
        if ($PSBoundParameters.ContainsKey('Schedule')) {
            $operation = 'Schedule'
        }
        $template = Get-Action1AutomationTemplate -Name $operation
        $config = $template
        if ($version -eq $Script:Action1_ApiVersionETP) {
            $config = $template.configuration
            if (-not $PSBoundParameters.ContainsKey('OrganizationId')) {
                $OrganizationId = Get-Action1DefaultOrgId
            }
            $null = Test-Guid -Guid $OrganizationId -Label 'OrganizationId'
            if (-not $PSBoundParameters.ContainsKey('ConfigurationId')) {
                $ConfigurationId = (New-Guid).Guid
            }
            $config.id = $ConfigurationId
            $config.organization_id = $OrganizationId
            if ($operation -eq 'RunNow') {
                $config.start_time = $StartTime.UtcDateTime.ToString(
                    $Script:Action1_ApiTimestampTemplate, [cultureinfo]::InvariantCulture
                )
            }
        }
        else {
            $config.PSObject.Properties.Remove('endpoints')
        }
    }

    $propertyMap = [ordered]@{
        Name            = 'name'
        Actions         = 'actions'
        RetryMinutes    = 'retry_minutes'
        OrganizationId  = 'organization_id'
        ConfigurationId = 'id'
        StartTime       = 'start_time'
    }
    if ($PSBoundParameters.ContainsKey('Schedule')) {
        $scheduleObject = [pscustomobject]$Schedule
        foreach ($propertyName in @('retry_minutes', 'settings', 'settings_timezone')) {
            $config | Add-Member -NotePropertyName $propertyName `
                -NotePropertyValue $scheduleObject.$propertyName -Force
        }
        # A schedule uses its expression's clock time, not a run-now start time.
        $config.PSObject.Properties.Remove('start_time')
    }
    foreach ($parameterName in $propertyMap.Keys) {
        if ($PSBoundParameters.ContainsKey($parameterName)) {
            $value = $PSBoundParameters[$parameterName]
            if ($parameterName -eq 'RetryMinutes') {
                $value = [string]$value
            }
            elseif ($parameterName -eq 'StartTime') {
                $value = $StartTime.UtcDateTime.ToString(
                    $Script:Action1_ApiTimestampTemplate, [cultureinfo]::InvariantCulture
                )
            }
            $config | Add-Member -NotePropertyName $propertyMap[$parameterName] `
                -NotePropertyValue $value -Force
        }
    }
    if ($fromExisting -and ($null -eq $config.actions -or @($config.actions).Count -eq 0)) {
        throw 'The existing automation has no usable actions. Specify Actions explicitly.'
    }

    $operation = 'RunNow'
    if ($config.PSObject.Properties.Name -contains 'settings') {
        $operation = 'Schedule'
        foreach ($parameterName in @('RetryMinutes', 'StartTime')) {
            if ($PSBoundParameters.ContainsKey($parameterName)) {
                throw "$parameterName applies only to run-now configurations. Supply schedule timing through Schedule."
            }
        }
    }

    $null = Test-Action1AutomationConfiguration -Configuration $config -Operation $operation
    $config.retry_minutes = [string]$config.retry_minutes
    if ($version -eq $Script:Action1_ApiVersionETP) {
        $null = Test-Guid -Guid $config.id -Label 'ConfigurationId'
        $null = Test-Guid -Guid $config.organization_id -Label 'OrganizationId'
        if ($config.type -cne 'AutomationScheduleConfiguration') {
            throw 'Configuration type must be AutomationScheduleConfiguration.'
        }
        if (-not $fromExisting) {
            $config.actions = @(foreach ($action in $config.actions) {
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
        if ($config.PSObject.Properties.Name -contains 'start_time') {
            $parsedStartTime = [datetime]::MinValue
            $validTime = [datetime]::TryParseExact(
                [string]$config.start_time, $Script:Action1_ApiTimestampTemplate,
                [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]::None,
                [ref]$parsedStartTime
            )
            if (-not $validTime) {
                throw 'StartTime must use yyyy-MM-dd_HH-mm-ss format.'
            }
        }
    }
    Write-Action1Debug "Built unsigned API $version $operation automation configuration."
    $config
}
