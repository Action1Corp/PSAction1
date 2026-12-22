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
                Schedule     = New-Action1AutomationSchedule -RunNow -RetryMinutes 60
            }
            $script:builderSchedule = New-Action1AutomationSchedule -Disabled -RetryMinutes 60
            $script:scheduledBuilderParams = $script:builderParams.Clone()
            $script:scheduledBuilderParams.Remove('Schedule')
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
                Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            }
            finally {
                $script:Action1_ApiVersionDefault = $originalDefault
                $script:Action1_ApiVersionETP = $originalEtp
            }
        }

        It 'gets the version from the session without exposing an override parameter' {
            foreach ($commandName in @(
                'New-Action1AutomationConfiguration', 'ConvertTo-Action1AutomationRequestBody',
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

        It 'builds API 4 run-now identity and copies the supplied timestamp' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $builderParams.Schedule.start_time = '2026-11-25_14-00-00'
            $body = New-Action1AutomationConfiguration @builderParams
            (Test-Guid $body.id) | Should Be $true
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
            { New-Action1AutomationConfiguration @builderParams -ErrorAction Stop } | Should Throw
            { New-Action1AutomationConfiguration @scheduledBuilderParams -Schedule $builderSchedule -ErrorAction Stop } |
                Should Throw
            $script:Action1_BaseURI = 'https://example.invalid/api/5.0'
            { New-Action1AutomationConfiguration @builderParams -ErrorAction Stop } | Should Throw
            { New-Action1AutomationConfiguration @scheduledBuilderParams -Schedule $builderSchedule -ErrorAction Stop } |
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
                    -StartTime ([DateTimeOffset]::UtcNow) -ErrorAction Stop
            } | Should Throw
            {
                New-Action1AutomationConfiguration @builderParams `
                    -OrganizationId $script:Action1_Default_Org_Id -ErrorAction Stop
            } | Should Throw
            {
                New-Action1AutomationConfiguration @builderParams `
                    -ConfigurationId '33333333-3333-3333-3333-333333333333' -ErrorAction Stop
            } | Should Throw
        }

        It 'requires a valid configured default organization for API 4' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            foreach ($organizationId in @($null, '', 'not-a-guid')) {
                $script:Action1_Default_Org_Id = $organizationId
                { New-Action1AutomationConfiguration @builderParams -ErrorAction Stop } | Should Throw
                { New-Action1AutomationConfiguration @scheduledBuilderParams `
                        -Schedule $builderSchedule -ErrorAction Stop } | Should Throw
            }
            $script:Action1_Default_Org_Id = '44444444-4444-4444-4444-444444444444'
            $body = New-Action1AutomationConfiguration @builderParams
            $body.organization_id | Should Be $script:Action1_Default_Org_Id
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
            { New-Action1AutomationConfiguration @builderParams -ErrorAction Stop } |
                Should Throw
            $builderParams.Actions = @($builderAction, $null)
            { New-Action1AutomationConfiguration @builderParams -ErrorAction Stop } |
                Should Throw
            $builderParams.Actions = @($builderAction)
            $builderParams.Schedule.retry_minutes = '0'
            { New-Action1AutomationConfiguration @builderParams -ErrorAction Stop } |
                Should Throw
        }

        It 'rejects whitespace names without requiring endpoint references' {
            $builderParams.Name = '  '
            { New-Action1AutomationConfiguration @builderParams -ErrorAction Stop } | Should Throw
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

        It 'rejects raw JSON or scalar action parameters' {
            {
                New-Action1AutomationAction -Name Test -TemplateId run_script `
                    -Parameters '{"run_script_id":"script"}' -ErrorAction Stop
            } | Should Throw
            {
                New-Action1AutomationAction -Name Test -TemplateId run_script -Parameters 42 -ErrorAction Stop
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
            { New-Action1AutomationActionFilter -Name test -Values @('') -Operator include -ErrorAction Stop } |
                Should Throw
            { New-Action1AutomationActionFilter -Name test -Values @() -Operator include -ErrorAction Stop } |
                Should Throw
            { New-Action1AutomationActionFilter -Name test -Values one -Operator equals -ErrorAction Stop } |
                Should Throw
            {
                New-Action1AutomationAction -Name Test -TemplateId deploy_update `
                    -Parameters @{ filters = @(@{name='test';values=@(42);operator='include'}) } -ErrorAction Stop
            } | Should Throw
        }

        It 'accepts group IDs and ALL but requires GUIDs for individual endpoints' {
            (New-Action1AutomationEndpoint -Id ALL -Type EndpointGroup).id | Should Be 'ALL'
            (New-Action1AutomationEndpoint -Id named_group -Type endpointgroup).type |
                Should Be 'EndpointGroup'
            { New-Action1AutomationEndpoint -Id ALL -Type Endpoint -ErrorAction Stop } | Should Throw
            { New-Action1AutomationEndpoint -Id ' ' -Type EndpointGroup -ErrorAction Stop } | Should Throw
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

        It 'exports one configuration builder in place of the two definition builders' {
            $exports = (Get-Module PSAction1).ExportedFunctions
            $exports.ContainsKey('New-Action1AutomationConfiguration') | Should Be $true
            $exports.ContainsKey('New-Action1AutomationDefinition') | Should Be $false
            $exports.ContainsKey('New-Action1AutomationScheduleDefinition') | Should Be $false
            $command = Get-Command New-Action1AutomationConfiguration
            $command.ParameterSets.Count | Should Be 1
            $command.DefaultParameterSet | Should Be 'CreateSchedule'
            $command.Parameters.ContainsKey('StartTime') | Should Be $false
            $command.Parameters.ContainsKey('RetryMinutes') | Should Be $false
            $command.ParameterSets[0].Parameters.Where({ $_.Name -eq 'Schedule' }).IsMandatory |
                Should Be $true
            $command.Parameters.ContainsKey('ExistingAutomation') | Should Be $false
        }

        It 'rejects the removed ExistingSchedule alias' {
            { New-Action1AutomationConfiguration -ExistingSchedule @{} -ErrorAction Stop } |
                Should Throw 'A parameter cannot be found that matches parameter name'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'returns one fresh PSCustomObject for each configuration format' {
            foreach ($version in @('3.0', '4.0')) {
                $script:Action1_BaseURI = "https://example.invalid/api/$version"
                foreach ($options in @(
                    @{ Schedule = New-Action1AutomationSchedule -RunNow -RetryMinutes 60 }
                    @{ Schedule = $builderSchedule }
                )) {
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
            { New-Action1AutomationConfiguration @builderParams -Settings DISABLED -ErrorAction Stop } |
                Should Throw
            { New-Action1AutomationConfiguration @builderParams -SettingsTimezone UTC -ErrorAction Stop } |
                Should Throw
        }

        It 'requires explicit schedule timing and rejects direct timing parameters in API <Version>' -TestCases @(
            @{ Version = '3.0' }
            @{ Version = '4.0' }
        ) {
            param($Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $command = Get-Command New-Action1AutomationConfiguration
            $missingSchedule = @($command.ParameterSets | Where-Object {
                -not ($_.Parameters | Where-Object { $_.Name -eq 'Schedule' -and $_.IsMandatory })
            })
            $missingSchedule.Count | Should Be 0
            { New-Action1AutomationConfiguration @builderParams -RetryMinutes 60 -ErrorAction Stop } |
                Should Throw 'A parameter cannot be found that matches parameter name'
            { New-Action1AutomationConfiguration @builderParams `
                    -StartTime ([DateTimeOffset]::UtcNow) -ErrorAction Stop } |
                Should Throw 'A parameter cannot be found that matches parameter name'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'rejects null and whitespace schedule overrides' {
            { New-Action1AutomationConfiguration @scheduledBuilderParams -Schedule $null -ErrorAction Stop } |
                Should Throw
            { New-Action1AutomationConfiguration @scheduledBuilderParams -Schedule ' ' -ErrorAction Stop } |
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
                $body = New-Action1AutomationConfiguration -Name $common.Name `
                    -Actions $common.Actions `
                    -Schedule (New-Action1AutomationSchedule -RunNow -RetryMinutes 60)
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
                $null = Update-Action1Automation -AutomationId synthetic_schedule `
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
            $null = Update-Action1Automation -AutomationId synthetic_schedule `
                -AutomationConfiguration $body -Endpoints @() -Force -WhatIf
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
        }
    }
}
