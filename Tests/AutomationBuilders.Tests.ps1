# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. All fixtures are synthetic.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

InModuleScope PSAction1 {
    Describe 'Automation object builders' {
        BeforeEach {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $script:Action1_Default_Org_Id = '11111111-1111-1111-1111-111111111111'
            $script:Action1_DebugEnabled = $false
            $script:builderAction = New-Action1AutomationAction -Name 'Run script' `
                -TemplateId run_script -Parameters @{ run_script_id = 'synthetic_script' } `
                -ActionId 'existing_action'
            $script:builderTarget = New-Action1AutomationEndpoint -Id 'synthetic_group' `
                -Type EndpointGroup
            $script:builderParams = @{
                Name         = 'Synthetic automation'
                Actions      = @($script:builderAction)
                RetryMinutes = 60
            }
            $script:builderSchedule = New-Action1AutomationSchedule -Disabled -RetryMinutes 60
            $script:scheduledBuilderParams = $script:builderParams.Clone()
            $script:scheduledBuilderParams.Remove('RetryMinutes')
            $script:existingFlat = [pscustomobject]@{
                id                = 'synthetic_schedule'
                type              = 'AutomationSchedule'
                self              = 'https://example.invalid/schedule'
                last_run          = '2026-01-01_12-00-00'
                next_run          = '2026-02-01_12-00-00'
                name              = 'Existing schedule'
                actions           = @($script:builderAction)
                endpoints         = @($script:builderTarget)
                retry_minutes     = '240'
                settings          = 'ENABLED MONTHLY:1 AT:12-00-00'
                settings_timezone = 'UTC'
                randomize_start   = '0'
            }
            $script:existingNested = [pscustomobject]@{
                id            = '22222222-2222-2222-2222-222222222222'
                type          = 'AutomationSchedule'
                configuration = [pscustomobject]@{
                    id                = '22222222-2222-2222-2222-222222222222'
                    type              = 'AutomationScheduleConfiguration'
                    organization_id   = $script:Action1_Default_Org_Id
                    name              = 'Existing schedule'
                    actions           = @($script:builderAction)
                    retry_minutes     = '240'
                    settings          = 'ENABLED MONTHLY:1 AT:12-00-00'
                    settings_timezone = 'UTC'
                    extension         = [pscustomobject]@{ values = @('preserve') }
                }
                endpoints     = @($script:builderTarget)
                signatures    = @(@{ object_signature = @{ value = 'stale' } })
            }
            Mock Invoke-Action1ApiRequest { throw 'Builders must not call the API.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        It 'builds both request formats using shared version constants for <Version>' -TestCases @(
            @{ Version = '3.7'; IsETP = $false }
            @{ Version = '4.9'; IsETP = $true }
        ) {
            param($Version, $IsETP)
            $originalDefault = $script:Action1_ApiVersionDefault
            $originalEtp = $script:Action1_ApiVersionETP
            try {
                $script:Action1_ApiVersionDefault = '3.7'
                $script:Action1_ApiVersionETP = '4.9'
                $script:Action1_BaseURI = "https://example.invalid/api/$Version"
                $runNow = New-Action1AutomationConfiguration @builderParams
                $schedule = New-Action1AutomationConfiguration @scheduledBuilderParams `
                    -Schedule $builderSchedule
                foreach ($body in @($runNow, $schedule)) {
                    if ($IsETP) {
                        $body.name | Should Be 'Synthetic automation'
                        (Test-Guid $body.id) | Should Be $true
                    }
                    else {
                        $body.name | Should Be 'Synthetic automation'
                        $body.configuration | Should BeNullOrEmpty
                    }
                }
                if (-not $IsETP) {
                    {
                        New-Action1AutomationConfiguration @builderParams `
                            -OrganizationId $script:Action1_Default_Org_Id
                    } | Should Throw 'OrganizationId applies only to API 4.9'
                    {
                        New-Action1AutomationConfiguration @scheduledBuilderParams `
                            -Schedule $builderSchedule -OrganizationId $script:Action1_Default_Org_Id
                    } | Should Throw 'OrganizationId applies only to API 4.9'
                }
                Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            }
            finally {
                $script:Action1_ApiVersionDefault = $originalDefault
                $script:Action1_ApiVersionETP = $originalEtp
            }
        }

        It 'converts flat definitions and rejects nested sources without ETP' {
            $converted = ConvertFrom-Action1AutomationConfiguration -InputObject $existingFlat
            $converted.name | Should Be 'Existing schedule'
            {
                ConvertFrom-Action1AutomationConfiguration -InputObject $existingNested
            } | Should Throw 'requires an existing flat definition'
        }

        It 'uses the ETP session to unwrap configuration and restore a missing type' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            {
                ConvertFrom-Action1AutomationConfiguration -InputObject $existingFlat
            } | Should Throw 'requires a nested configuration'
            $existingNested.configuration.PSObject.Properties.Remove('type')
            $converted = ConvertFrom-Action1AutomationConfiguration -InputObject $existingNested
            $converted.type | Should Be 'AutomationScheduleConfiguration'
        }

        It 'gets the version from the session without exposing an override parameter' {
            foreach ($commandName in @(
                'New-Action1AutomationConfiguration',
                'ConvertFrom-Action1AutomationConfiguration', 'ConvertTo-Action1AutomationRequestBody',
                'Get-Action1AutomationTemplate', 'Get-Action1ApiVersion'
            )) {
                (Get-Command $commandName).Parameters.ContainsKey('ApiVersion') |
                    Should Be $false
            }
        }

        It 'builds a flat API 3 run-now body with singleton arrays and string minutes' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $body = New-Action1AutomationConfiguration @builderParams
            $body.name | Should Be 'Synthetic automation'
            ($body.retry_minutes -is [string]) | Should Be $true
            ($body.actions -is [array]) | Should Be $true
            ($body.PSObject.Properties.Name -contains 'endpoints') | Should Be $false
            $body.configuration | Should BeNullOrEmpty
            $body.signatures | Should BeNullOrEmpty
            $body.start_time | Should BeNullOrEmpty
            $body.endpoints | Should BeNullOrEmpty
        }

        It 'builds API 4 run-now identity and converts an explicit time to UTC' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $body = New-Action1AutomationConfiguration @builderParams `
                -ConfigurationId '33333333-3333-3333-3333-333333333333' `
                -StartTime ([DateTimeOffset]'2026-11-25T15:00:00+01:00')
            $body.id | Should Be '33333333-3333-3333-3333-333333333333'
            $body.type | Should Be 'AutomationScheduleConfiguration'
            $body.organization_id | Should Be $script:Action1_Default_Org_Id
            $body.start_time | Should Be '2026-11-25_14-00-00'
            $body.actions[0].id | Should Be 'existing_action'
            $body.configuration | Should BeNullOrEmpty
            $body.signatures | Should BeNullOrEmpty
        }

        It 'generates independent configuration IDs for new API 4 requests' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $first = New-Action1AutomationConfiguration @builderParams
            $second = New-Action1AutomationConfiguration @builderParams
            (Test-Guid $first.id) | Should Be $true
            ($first.id -ne $second.id) | Should Be $true
        }

        It 'uses each supported session URI for run-now and scheduled configurations' {
            foreach ($version in @('3.0', '4.0')) {
                $script:Action1_BaseURI = "https://example.invalid/api/$version"
                $body = New-Action1AutomationConfiguration @builderParams
                $schedule = New-Action1AutomationConfiguration @scheduledBuilderParams `
                    -Schedule $builderSchedule
                if ($version -eq '4.0') {
                    $schedule.name | Should Be 'Synthetic automation'
                    $body.name | Should Be 'Synthetic automation'
                }
                else {
                    $body.name | Should Be 'Synthetic automation'
                    $schedule.name | Should Be 'Synthetic automation'
                }
            }
        }

        It 'rejects construction without a configured supported API version' {
            $script:Action1_BaseURI = ''
            { New-Action1AutomationConfiguration @builderParams } | Should Throw
            { New-Action1AutomationConfiguration @scheduledBuilderParams -Schedule $builderSchedule } |
                Should Throw
            $script:Action1_BaseURI = 'https://example.invalid/api/5.0'
            { New-Action1AutomationConfiguration @builderParams } | Should Throw
            { New-Action1AutomationConfiguration @scheduledBuilderParams -Schedule $builderSchedule } |
                Should Throw
        }

        It 'does not change a constructed body when the active API changes' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $body = New-Action1AutomationConfiguration @builderParams
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $body.name | Should Be 'Synthetic automation'
            $body.configuration | Should BeNullOrEmpty
        }

        It 'rejects explicit API 4 fields on API 3' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            {
                New-Action1AutomationConfiguration @builderParams `
                    -StartTime ([DateTimeOffset]::UtcNow)
            } | Should Throw
            {
                New-Action1AutomationConfiguration @builderParams `
                    -OrganizationId $script:Action1_Default_Org_Id
            } | Should Throw
            {
                New-Action1AutomationConfiguration @builderParams `
                    -ConfigurationId '33333333-3333-3333-3333-333333333333'
            } | Should Throw
        }

        It 'requires an organization for API 4 but supports an explicit offline value' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:Action1_Default_Org_Id = ''
            { New-Action1AutomationConfiguration @builderParams } |
                Should Throw
            $body = New-Action1AutomationConfiguration @builderParams `
                -OrganizationId '11111111-1111-1111-1111-111111111111'
            $body.organization_id |
                Should Be '11111111-1111-1111-1111-111111111111'
        }

        It 'reuses supplied nested actions while returning configuration only' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $body = New-Action1AutomationConfiguration @builderParams
            [object]::ReferenceEquals($body.actions[0], $builderAction) | Should Be $true
            $body.endpoints | Should BeNullOrEmpty
        }

        It 'rejects missing action structure, null members, and invalid retry values' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $builderParams.Actions = @(@{ name = 'Incomplete' })
            { New-Action1AutomationConfiguration @builderParams } |
                Should Throw
            $builderParams.Actions = @($builderAction, $null)
            { New-Action1AutomationConfiguration @builderParams } |
                Should Throw
            $builderParams.Actions = @($builderAction)
            $builderParams.RetryMinutes = 0
            { New-Action1AutomationConfiguration @builderParams } |
                Should Throw
        }

        It 'rejects whitespace names without requiring endpoint references' {
            $builderParams.Name = '  '
            { New-Action1AutomationConfiguration @builderParams } | Should Throw
        }

        It 'retains nested parameter references and types without JSON conversion' {
            $parameters = @{
                nested = @{ values = @('one') }
                Count  = 'custom'
                token  = [guid]'44444444-4444-4444-4444-444444444444'
            }
            $action = New-Action1AutomationAction -Name Custom -TemplateId custom_template `
                -Parameters $parameters
            (Test-Guid $action.id) | Should Be $true
            $action.template_id | Should Be 'custom_template'
            $action.params.Count | Should Be 'custom'
            [object]::ReferenceEquals($action.params.nested, $parameters.nested) |
                Should Be $true
            ($action.params.token -is [guid]) | Should Be $true
        }

        It 'accepts dictionary actions and filters without overwriting existing IDs' {
            $filter = @{ name = 'update_types'; values = @('Security Updates'); operator = 'include' }
            $builderParams.Actions = @(@{
                id          = 'existing_dictionary_action'
                name        = 'Deploy updates'
                template_id = 'deploy_update'
                params      = @{ scope = 'MatchingFilters'; filters = @($filter) }
            })
            foreach ($version in @('3.0', '4.0')) {
                $script:Action1_BaseURI = "https://example.invalid/api/$version"
                $body = New-Action1AutomationConfiguration @builderParams
                $config = $body
                $config.actions[0].id | Should Be 'existing_dictionary_action'
                $config.actions[0].params.filters[0].values[0] | Should Be 'Security Updates'
            }
        }

        It 'supports dictionary schedule configurations and preserves scalar source fields' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $source = @{
                type = 'AutomationSchedule'
                configuration = [ordered]@{
                    id = '22222222-2222-2222-2222-222222222222'
                    type = 'AutomationScheduleConfiguration'
                    organization_id = $script:Action1_Default_Org_Id
                    name = 'Existing dictionary schedule'
                    actions = @($builderAction)
                    retry_minutes = '240'
                    settings = 'DISABLED'
                    settings_timezone = 'UTC'
                    extension = @{ values = @('preserve') }
                }
                endpoints = @()
            }
            $body = New-Action1AutomationConfiguration -ExistingAutomation $source `
                -Name Renamed
            $body.name | Should Be 'Renamed'
            $source.configuration.name | Should Be 'Existing dictionary schedule'
            [object]::ReferenceEquals(
                $body.extension, $source.configuration.extension
            ) | Should Be $true
        }

        It 'rejects raw JSON or scalar action parameters' {
            {
                New-Action1AutomationAction -Name Test -TemplateId run_script `
                    -Parameters '{"run_script_id":"script"}'
            } | Should Throw
            {
                New-Action1AutomationAction -Name Test -TemplateId run_script -Parameters 42
            } | Should Throw
        }

        It 'constructs shared action templates without a configured region or extra defaults' {
            $script:Action1_BaseURI = ''
            foreach ($templateId in @('run_script', 'deploy_update', 'deploy_package')) {
                $action = New-Action1AutomationAction -Name Test -TemplateId $templateId `
                    -Parameters @{}
                $action.template_id | Should Be $templateId
                $action.params.reboot_options | Should BeNullOrEmpty
                $action.params.automatic_approve_updates | Should BeNullOrEmpty
            }
        }

        It 'keeps filter values as an array and accepts future filter names' {
            $filter = New-Action1AutomationActionFilter -Name future_filter `
                -Values 'one' -Operator INCLUDE
            ($filter.values -is [array]) | Should Be $true
            $filter.operator | Should Be 'include'
            $filter.name | Should Be 'future_filter'
        }

        It 'rejects malformed filter values and operators' {
            { New-Action1AutomationActionFilter -Name test -Values @('') -Operator include } |
                Should Throw
            { New-Action1AutomationActionFilter -Name test -Values @() -Operator include } |
                Should Throw
            { New-Action1AutomationActionFilter -Name test -Values one -Operator equals } |
                Should Throw
            {
                New-Action1AutomationAction -Name Test -TemplateId deploy_update `
                    -Parameters @{ filters = @(@{name='test';values=@(42);operator='include'}) }
            } | Should Throw
        }

        It 'accepts group IDs and ALL but requires GUIDs for individual endpoints' {
            (New-Action1AutomationEndpoint -Id ALL -Type EndpointGroup).id | Should Be 'ALL'
            (New-Action1AutomationEndpoint -Id named_group -Type endpointgroup).type |
                Should Be 'EndpointGroup'
            { New-Action1AutomationEndpoint -Id ALL -Type Endpoint } | Should Throw
            { New-Action1AutomationEndpoint -Id ' ' -Type EndpointGroup } | Should Throw
        }

        It 'supports an explicitly empty disabled schedule in both versions' {
            foreach ($version in @('3.0', '4.0')) {
                $script:Action1_BaseURI = "https://example.invalid/api/$version"
                $body = New-Action1AutomationConfiguration @scheduledBuilderParams `
                    -Schedule $builderSchedule
                ($body.PSObject.Properties.Name -contains 'endpoints') | Should Be $false
                $body.endpoints | Should BeNullOrEmpty
                $body.signatures | Should BeNullOrEmpty
                if ($version -eq '4.0') {
                    $body.settings_timezone | Should Be 'UTC'
                    $body.start_time | Should BeNullOrEmpty
                }
                else {
                    $body.settings_timezone | Should Be 'UTC'
                }
            }
        }

        It 'builds enabled schedule configuration without endpoint references' {
            $schedule = New-Action1AutomationSchedule -Once -Date '2026-01-01' `
                -At '12:00:00' -RetryMinutes 60
            $body = New-Action1AutomationConfiguration @scheduledBuilderParams -Schedule $schedule
            $body.settings | Should Be $schedule.settings
            $body.endpoints | Should BeNullOrEmpty
        }

        It 'preserves unmodified v3 fields and excludes response metadata on update' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $body = New-Action1AutomationConfiguration -ExistingAutomation $existingFlat `
                -Schedule ([pscustomobject]@{
                    retry_minutes = '120'; settings = $existingFlat.settings
                    settings_timezone = $existingFlat.settings_timezone
                })
            $body.retry_minutes | Should Be '120'
            $body.settings | Should Be $existingFlat.settings
            $body.name | Should Be $existingFlat.name
            $body.randomize_start | Should Be '0'
            $body.id | Should Be $existingFlat.id
            $body.type | Should BeNullOrEmpty
            $body.self | Should BeNullOrEmpty
            $body.last_run | Should BeNullOrEmpty
            $body.next_run | Should BeNullOrEmpty
            $existingFlat.retry_minutes | Should Be '240'
        }

        It 'preserves v4 identity, action IDs and extension fields but omits signatures' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $body = New-Action1AutomationConfiguration -ExistingAutomation $existingNested `
                -Name Renamed
            $body.id | Should Be $existingNested.configuration.id
            $body.actions[0].id | Should Be 'existing_action'
            $body.retry_minutes | Should Be '240'
            $body.extension.values[0] | Should Be 'preserve'
            $body.name | Should Be 'Renamed'
            $body.signatures | Should BeNullOrEmpty
            $existingNested.signatures[0].object_signature.value | Should Be 'stale'
            $existingNested.configuration.name | Should Be 'Existing schedule'
        }

        It 'retains a nondefault timezone unless explicitly overridden on update' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $existingNested.configuration.settings_timezone = 'LOCALTIME'
            $body = New-Action1AutomationConfiguration -ExistingAutomation $existingNested `
                -Name Renamed
            $body.settings_timezone | Should Be 'LOCALTIME'
            $body = New-Action1AutomationConfiguration -ExistingAutomation $existingNested `
                -Schedule $builderSchedule
            $body.settings_timezone | Should Be 'UTC'
        }

        It 'ignores absent source endpoints when rebuilding configuration' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $existingNested.PSObject.Properties.Remove('endpoints')
            $body = New-Action1AutomationConfiguration -ExistingAutomation $existingNested
            $body.id | Should Be $existingNested.configuration.id
            $body.endpoints | Should BeNullOrEmpty
        }

        It 'rejects null overrides and cross-version updates' {
            {
                $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
                New-Action1AutomationConfiguration -ExistingAutomation $existingNested `
                    -Endpoints $null
            } | Should Throw
            {
                $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
                New-Action1AutomationConfiguration -ExistingAutomation $existingFlat `
                    -Actions $null
            } | Should Throw
            {
                $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
                New-Action1AutomationConfiguration -ExistingAutomation $existingFlat
            } | Should Throw
            {
                $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
                New-Action1AutomationConfiguration -ExistingAutomation $existingNested
            } | Should Throw
        }

        It 'rejects incomplete identities and result pages as existing sources' {
            $existingFlat.type = 'ResultPage'
            {
                $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
                New-Action1AutomationConfiguration -ExistingAutomation $existingFlat
            } | Should Throw
            $existingNested.configuration.PSObject.Properties.Remove('id')
            {
                $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
                New-Action1AutomationConfiguration -ExistingAutomation $existingNested
            } | Should Throw
        }

        It 'assigns IDs to raw new v4 actions without mutating the caller' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $builderAction.PSObject.Properties.Remove('id')
            $body = New-Action1AutomationConfiguration @builderParams
            (Test-Guid $body.actions[0].id) | Should Be $true
            $builderAction.id | Should BeNullOrEmpty
        }

        It 'reparses both request formats without losing nested arrays or quoted script text' {
            $builderAction.params | Add-Member -NotePropertyName condition_script_text `
                -NotePropertyValue 'Write-Output "a\b"'
            foreach ($version in @('3.0', '4.0')) {
                $script:Action1_BaseURI = "https://example.invalid/api/$version"
                $body = New-Action1AutomationConfiguration @builderParams
                $json = ConvertTo-Json -InputObject $body `
                    -Depth $script:Action1_JsonObjectConversionDepth -Compress
                $parsed = ConvertFrom-Json -InputObject $json
                $config = $parsed
                ($config.actions -is [array]) | Should Be $true
                ($config.actions[0].params.run_script_params -is [array]) | Should Be $true
                $config.actions[0].params.condition_script_text | Should Be 'Write-Output "a\b"'
            }
        }

        It 'inherits nested definitions and applies only explicit overrides' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $body = New-Action1AutomationConfiguration -ExistingAutomation $existingNested `
                -Name Renamed
            $body.name | Should Be 'Renamed'
            $body.id | Should Be $existingNested.configuration.id
            $body.organization_id |
                Should Be $existingNested.configuration.organization_id
            $body.retry_minutes | Should Be '240'
            $body.settings | Should Be $existingNested.configuration.settings
            $body.settings_timezone | Should Be 'UTC'
            $body.start_time | Should BeNullOrEmpty
            $body.extension.values[0] | Should Be 'preserve'
            $body.endpoints | Should BeNullOrEmpty
            $body.signatures | Should BeNullOrEmpty
            $existingNested.configuration.name | Should Be 'Existing schedule'
            $existingNested.signatures[0].object_signature.value | Should Be 'stale'
        }

        It 'preserves existing start time and IDs unless explicitly overridden' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $existingNested.configuration.PSObject.Properties.Remove('settings')
            $existingNested.configuration.PSObject.Properties.Remove('settings_timezone')
            $existingNested.configuration | Add-Member -NotePropertyName start_time `
                -NotePropertyValue '2026-01-01_12-00-00'
            $body = New-Action1AutomationConfiguration -ExistingAutomation $existingNested
            $body.start_time | Should Be '2026-01-01_12-00-00'
            $body.id | Should Be $existingNested.configuration.id
            $body = New-Action1AutomationConfiguration -ExistingAutomation $existingNested `
                -ConfigurationId '33333333-3333-3333-3333-333333333333' `
                -OrganizationId '44444444-4444-4444-4444-444444444444' `
                -StartTime ([DateTimeOffset]'2026-11-25T15:00:00+01:00') `
                -RetryMinutes 120
            $body.id | Should Be '33333333-3333-3333-3333-333333333333'
            $body.organization_id |
                Should Be '44444444-4444-4444-4444-444444444444'
            $body.start_time | Should Be '2026-11-25_14-00-00'
            $body.retry_minutes | Should Be '120'
            $existingNested.configuration.start_time | Should Be '2026-01-01_12-00-00'
        }

        It 'reuses flat instance fields while excluding known execution metadata' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $instance = @{
                id = 'synthetic_instance'
                type = 'AutomationInstance'
                self = 'https://example.invalid/api/3.0/automations/instances/example'
                name = 'Previous run'
                actions = @($builderAction)
                endpoints = @($builderTarget)
                retry_minutes = '120'
                start_time = '2026-01-01_12-00-00'
                status = 'Success'
                percent_completed = '100'
                endpoint_results = 'https://example.invalid/results'
                end_time = '2026-01-01_12-01-00'
                custom_option = @{ values = @('retain') }
            }
            $body = New-Action1AutomationConfiguration -ExistingAutomation $instance `
                -Name Reused
            $body.id | Should Be 'synthetic_instance'
            $body.name | Should Be 'Reused'
            $body.start_time | Should Be '2026-01-01_12-00-00'
            $body.custom_option.values[0] | Should Be 'retain'
            foreach ($propertyName in @(
                'type', 'self', 'status', 'percent_completed', 'endpoint_results', 'end_time'
            )) {
                ($body.PSObject.Properties.Name -contains $propertyName) | Should Be $false
            }
            $instance.name | Should Be 'Previous run'
        }

        It 'accepts a flat API 4 instance when the caller supplies configuration identity' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $instance = @{
                id = '22222222-2222-2222-2222-222222222222_2026-01-01_12-00-00'
                type = 'AutomationInstance'
                name = 'Previous run'
                actions = @($builderAction)
                endpoints = @($builderTarget)
                retry_minutes = '120'
                start_time = '2026-01-01_12-00-00'
            }
            { New-Action1AutomationConfiguration -ExistingAutomation $instance } |
                Should Throw
            $body = New-Action1AutomationConfiguration -ExistingAutomation $instance `
                -ConfigurationId '22222222-2222-2222-2222-222222222222' `
                -OrganizationId $script:Action1_Default_Org_Id
            $body.id | Should Be '22222222-2222-2222-2222-222222222222'
            $body.start_time | Should Be '2026-01-01_12-00-00'
            $instance.id |
                Should Be '22222222-2222-2222-2222-222222222222_2026-01-01_12-00-00'
        }

        It 'requires explicit actions when an instance response contains an empty array' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $instance = @{
                type='AutomationInstance';name='Previous run';actions=@()
                endpoints=@($builderTarget);retry_minutes='60'
            }
            {
                New-Action1AutomationConfiguration -ExistingAutomation $instance
            } | Should Throw 'The existing automation has no usable actions. Specify Actions explicitly.'
            $body = New-Action1AutomationConfiguration -ExistingAutomation $instance `
                -Actions @($builderAction)
            $body.actions.Count | Should Be 1
            $instance.actions.Count | Should Be 0
        }

        It 'does not fill missing source identities or start times from creation defaults' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $existingNested.configuration.PSObject.Properties.Remove('id')
            {
                New-Action1AutomationConfiguration -ExistingAutomation $existingNested
            } | Should Throw
            $existingNested.configuration.PSObject.Properties.Remove('organization_id')
            {
                New-Action1AutomationConfiguration -ExistingAutomation $existingNested `
                    -ConfigurationId '33333333-3333-3333-3333-333333333333'
            } | Should Throw
            $body = New-Action1AutomationConfiguration -ExistingAutomation $existingNested `
                -ConfigurationId '33333333-3333-3333-3333-333333333333' `
                -OrganizationId $script:Action1_Default_Org_Id
            $body.start_time | Should BeNullOrEmpty
        }

        It 'does not generate missing action IDs for an existing definition' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $builderAction.PSObject.Properties.Remove('id')
            $body = New-Action1AutomationConfiguration -ExistingAutomation $existingNested
            ($body.actions[0].PSObject.Properties.Name -contains 'id') |
                Should Be $false
        }

        It 'preserves existing disabled schedules without requiring targets' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $existingNested.configuration.settings = 'DISABLED'
            $existingNested.endpoints = @()
            $body = New-Action1AutomationConfiguration -ExistingAutomation $existingNested
            $body.endpoints | Should BeNullOrEmpty
            $body.id | Should Be $existingNested.configuration.id
        }

        It 'accepts ExistingAutomation as the schedule source and allows explicit ID overrides' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $body = New-Action1AutomationConfiguration -ExistingAutomation $existingNested `
                -ConfigurationId '33333333-3333-3333-3333-333333333333' `
                -OrganizationId '44444444-4444-4444-4444-444444444444'
            $body.id | Should Be '33333333-3333-3333-3333-333333333333'
            $body.organization_id |
                Should Be '44444444-4444-4444-4444-444444444444'
            $existingNested.configuration.id | Should Be '22222222-2222-2222-2222-222222222222'
        }

        It 'builds a schedule from an instance using explicit missing schedule properties' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $instance = @{
                type='AutomationInstance';name='Previous run';actions=@($builderAction)
                endpoints=@($builderTarget);retry_minutes='60'
            }
            $body = New-Action1AutomationConfiguration -ExistingAutomation $instance `
                -Schedule $builderSchedule
            $body.settings | Should Be 'DISABLED'
            $body.settings_timezone | Should Be 'UTC'
            $body.name | Should Be 'Previous run'
        }

        It 'accepts explicit overrides for missing source fields without mutating the source' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $source = @{ extension = @{ values = @('retain') } }
            $body = New-Action1AutomationConfiguration -ExistingAutomation $source `
                @builderParams
            $body.name | Should Be 'Synthetic automation'
            $body.extension.values[0] | Should Be 'retain'
            $source.ContainsKey('name') | Should Be $false
            { New-Action1AutomationConfiguration -ExistingAutomation $source } |
                Should Throw 'The existing automation has no usable actions. Specify Actions explicitly.'
        }

        It 'rejects null, JSON text, and result pages as existing automation inputs' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            {
                New-Action1AutomationConfiguration -ExistingAutomation $null
            } | Should Throw
            {
                New-Action1AutomationConfiguration -ExistingAutomation '{}'
            } | Should Throw
            {
                New-Action1AutomationConfiguration -ExistingAutomation @{ items=@($existingFlat) }
            } | Should Throw
        }

        It 'never calls the request helper while constructing objects' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $null = New-Action1AutomationConfiguration @builderParams
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $null = New-Action1AutomationConfiguration -ExistingAutomation $existingFlat
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $null = New-Action1AutomationConfiguration -ExistingAutomation $existingNested
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'exports one configuration builder in place of the two definition builders' {
            $exports = (Get-Module PSAction1).ExportedFunctions
            $exports.ContainsKey('New-Action1AutomationConfiguration') | Should Be $true
            $exports.ContainsKey('New-Action1AutomationDefinition') | Should Be $false
            $exports.ContainsKey('New-Action1AutomationScheduleDefinition') | Should Be $false
            $command = Get-Command New-Action1AutomationConfiguration
            $command.ParameterSets.Count | Should Be 3
            $command.Parameters['ExistingAutomation'].Aliases.Count | Should Be 0
        }

        It 'rejects the removed ExistingSchedule alias' {
            { New-Action1AutomationConfiguration -ExistingSchedule $existingFlat } |
                Should Throw 'A parameter cannot be found that matches parameter name'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'returns one fresh PSCustomObject for each configuration format' {
            foreach ($version in @('3.0', '4.0')) {
                $script:Action1_BaseURI = "https://example.invalid/api/$version"
                foreach ($options in @(@{ RetryMinutes = 60 }, @{ Schedule = $builderSchedule })) {
                    $output = @(New-Action1AutomationConfiguration @scheduledBuilderParams @options)
                    $output.Count | Should Be 1
                    ($output[0] -is [PSCustomObject]) | Should Be $true
                    $config = $output[0]
                    $config.name = 'Changed locally'
                    $next = New-Action1AutomationConfiguration @scheduledBuilderParams @options
                    $next.name | Should Be 'Synthetic automation'
                }
            }
        }

        It 'uses explicit schedule settings and timezone without adding a default start time' {
            $schedule = New-Action1AutomationSchedule -Monthly -DayOfMonth 4 `
                -At '11:17:00' -RetryMinutes 60 -Timezone LOCALTIME
            foreach ($version in @('3.0', '4.0')) {
                $script:Action1_BaseURI = "https://example.invalid/api/$version"
                $body = New-Action1AutomationConfiguration @scheduledBuilderParams `
                    -Schedule $schedule
                $config = $body
                $config.settings | Should Be 'ENABLED MONTHLY:4 AT:11-17-00'
                $config.settings_timezone | Should Be 'LOCALTIME'
                $config.start_time | Should BeNullOrEmpty
            }
        }

        It 'rejects the removed raw settings and timezone parameters' {
            { New-Action1AutomationConfiguration @builderParams -Settings DISABLED } |
                Should Throw
            { New-Action1AutomationConfiguration @builderParams -SettingsTimezone UTC } |
                Should Throw
        }

        It 'uses all three schedule fields when converting an existing run to a schedule' {
            $source = New-Action1AutomationConfiguration @builderParams
            $body = New-Action1AutomationConfiguration -ExistingAutomation $source `
                -Schedule $builderSchedule
            $body.settings | Should Be 'DISABLED'
            $body.settings_timezone | Should Be 'UTC'
            $body.retry_minutes | Should Be '60'
            $source.settings | Should BeNullOrEmpty
        }

        It 'rejects null and whitespace schedule overrides' {
            { New-Action1AutomationConfiguration @scheduledBuilderParams -Schedule $null } |
                Should Throw
            { New-Action1AutomationConfiguration @scheduledBuilderParams -Schedule ' ' } |
                Should Throw
        }
    }

    Describe 'Automation builders through the existing request boundary' {
        BeforeEach {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:Action1_Default_Org_Id = '11111111-1111-1111-1111-111111111111'
            $script:Action1_DebugEnabled = $false
            $script:Action1_Token = @{ access_token = 'synthetic-token' }
            $script:capturedAutomationRequest = $null
            Mock Initialize-Action1DefaultOrg { $true }
            Mock Initialize-Action1Token { $true }
            Mock New-Action1Signature {
                [pscustomobject]@{
                    alg = 'EdDSA'
                    iat = 1795614034
                    kid = 'synthetic-key'
                    value = 'synthetic-signature'
                }
            }
            Mock Invoke-WebRequest {
                $script:capturedAutomationRequest = @{
                    Method = $Method
                    Uri    = $Uri
                    Body   = ConvertFrom-Json -InputObject $Body
                }
                [pscustomobject]@{ StatusCode = 200; Content = '{"id":"synthetic-result"}' }
            }
        }

        It 'serializes API 3 unchanged and signs API 4 for run-now POST and schedule POST/PATCH' {
            foreach ($version in @('3.0', '4.0')) {
                $script:Action1_BaseURI = "https://example.invalid/api/$version"
                $action = New-Action1AutomationAction -Name Test -TemplateId run_script `
                    -Parameters @{ run_script_id = 'synthetic_script' }
                $target = New-Action1AutomationEndpoint -Id synthetic_group -Type EndpointGroup
                $common = @{Name='Test';Actions=@($action);RetryMinutes=60}
                $body = New-Action1AutomationConfiguration @common
                (Start-Action1Automation -AutomationConfiguration $body -Endpoints @($target) -Force).id |
                    Should Be 'synthetic-result'
                $capturedAutomationRequest.Method | Should Be 'POST'
                $capturedAutomationRequest.Uri | Should Match '/automations/instances/'
                $common.Remove('RetryMinutes')
                $scheduleBody = New-Action1AutomationConfiguration @common `
                    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 60)
                $null = New-Action1Automation `
                    -AutomationConfiguration $scheduleBody -Endpoints @($target) -Force
                $capturedAutomationRequest.Method | Should Be 'POST'
                $capturedAutomationRequest.Uri | Should Match '/automations/schedules/'
                $null = Update-Action1Automation -AutomationInstanceId synthetic_schedule `
                    -AutomationConfiguration $scheduleBody -Endpoints @($target) -Force
                $capturedAutomationRequest.Method | Should Be 'PATCH'
                $capturedAutomationRequest.Uri | Should Match '/synthetic_schedule$'
                if ($version -eq '4.0') {
                    $capturedAutomationRequest.Body.configuration.settings | Should Be 'DISABLED'
                    Test-Action1Signature -InputObject $capturedAutomationRequest.Body |
                        Should Be $true
                }
                else {
                    $capturedAutomationRequest.Body.settings | Should Be 'DISABLED'
                }
            }
            Assert-MockCalled Invoke-WebRequest -Times 6 -Exactly -Scope It
            Assert-MockCalled New-Action1Signature -Times 3 -Exactly -Scope It
        }

        It 'still honors WhatIf with Force for all three submission commands' {
            $body = @{ configuration = @{ name = 'Test' }; endpoints = @() }
            $null = Start-Action1Automation -AutomationConfiguration $body -Endpoints @() -Force -WhatIf
            $null = New-Action1Automation -AutomationConfiguration $body -Endpoints @() `
                -Force -WhatIf
            $null = Update-Action1Automation -AutomationInstanceId synthetic_schedule `
                -AutomationConfiguration $body -Endpoints @() -Force -WhatIf
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
        }
    }
}
