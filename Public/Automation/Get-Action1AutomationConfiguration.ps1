# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Get-Action1AutomationConfiguration {
    [CmdletBinding(DefaultParameterSetName = 'ByAutomation', PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true,
            ParameterSetName = 'ByAutomation')]
        [ValidateNotNull()]
        [PSCustomObject]$Automation,

        [Parameter(Mandatory = $true, ParameterSetName = 'ById')]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$AutomationId
    )

    process {
        $automationObject = $Automation
        if ($PSCmdlet.ParameterSetName -eq 'ById') {
            $automationObject = Get-Action1Automation -AutomationId $AutomationId -ErrorAction Stop
        }
        if (
            $automationObject -isnot [System.Collections.IDictionary] -and
            $automationObject -isnot [System.Management.Automation.PSCustomObject]
        ) {
            throw 'Automation must be one automation object returned by Get-Action1Automation.'
        }
        $source = [pscustomobject]$automationObject
        if ($source.type -ne 'AutomationSchedule' -or
            $source.PSObject.Properties.Name -contains 'items') {
            throw 'Supply one AutomationSchedule object returned by Get-Action1Automation.'
        }

        $configuration = $source
        $nested = $source.PSObject.Properties.Name -contains 'configuration'
        if ($nested) {
            if (
                $source.configuration -isnot [System.Collections.IDictionary] -and
                $source.configuration -isnot [System.Management.Automation.PSCustomObject]
            ) {
                throw 'The automation configuration must be a dictionary or PSCustomObject.'
            }
            $configuration = [pscustomobject]$source.configuration
            if ($configuration.type -ne 'AutomationScheduleConfiguration') {
                throw 'The configuration type must be AutomationScheduleConfiguration.'
            }
        }
        if ($configuration.name -isnot [string] -or
            [string]::IsNullOrWhiteSpace($configuration.name)) {
            throw 'The automation configuration must have a nonempty name.'
        }

        $properties = [ordered]@{}
        if ($nested) {
            # Copy the top level and retain configuration extensions and nested values.
            $excludedProperties = @(
                'configuration', 'endpoints', 'signatures', 'self', 'last_run', 'next_run',
                'status', 'percent_completed', 'endpoint_results', 'end_time', 'schedule',
                'total_items', 'limit', 'from', 'next_page', 'prev_page'
            )
            foreach ($property in $configuration.PSObject.Properties) {
                if ($property.Name -notin $excludedProperties) {
                    $properties[$property.Name] = $property.Value
                }
            }
        }
        else {
            $organizationId = [string]$source.organization_id
            if ([string]::IsNullOrWhiteSpace($organizationId)) {
                if ([string]$source.self -match '/automations/schedules/([^/?#]+)/') {
                    $organizationId = $Matches[1]
                }
                else {
                    $organizationId = Get-Action1DefaultOrgId
                }
            }
            $null = Test-Guid -Guid $organizationId -Label 'OrganizationId'
            $properties = [ordered]@{
                id                = $source.id
                type              = 'AutomationScheduleConfiguration'
                name              = $source.name
                organization_id   = $organizationId
                retry_minutes     = $source.retry_minutes
                actions           = $source.actions
                settings          = $source.settings
                settings_timezone = $source.settings_timezone
            }
        }
        Write-Action1Debug 'Extracted automation configuration.'
        [pscustomobject]$properties
    }
}
