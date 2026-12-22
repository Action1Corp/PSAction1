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
    Describe 'Get-Action1AutomationConfiguration' {
        BeforeEach {
            $script:Action1_DebugEnabled = $false
            $script:Action1_Default_Org_Id = '11111111-1111-1111-1111-111111111111'
            $script:configurationSource = [pscustomobject]@{
                id = 'synthetic_schedule'
                type = 'AutomationSchedule'
                self = 'https://example.invalid/api/3.0/automations/schedules/22222222-2222-2222-2222-222222222222/synthetic_schedule'
                last_run = '2026-01-01_12-00-00'
                next_run = '2026-02-01_12-00-00'
                name = 'Stored schedule'
                actions = @(@{ id = 'existing_action'; params = @{ values = @('one') } })
                retry_minutes = '60'
                settings = 'DISABLED'
                settings_timezone = 'LOCALTIME'
                extension = @{ values = @('preserve') }
                endpoints = @(@{ id = 'ALL'; type = 'EndpointGroup' })
                signatures = @(@{ value = 'stale' })
            }
            Mock Get-Action1ApiVersion { throw 'Extraction must not resolve the API version.' }
            Mock Get-Action1DefaultOrgId { $script:Action1_Default_Org_Id }
            Mock Get-Action1Automation { throw 'Object extraction must not fetch an automation.' }
            Mock Invoke-Action1ApiRequest { throw 'Extraction must not call the API directly.' }
            Mock New-Action1Signature { throw 'Extraction must not sign.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            Assert-MockCalled Get-Action1ApiVersion -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'normalizes flat configuration into the eight configuration properties' {
            $before = ConvertTo-Json $configurationSource -Depth 10 -Compress
            $output = @(Get-Action1AutomationConfiguration -Automation $configurationSource)
            $output.Count | Should Be 1
            $configuration = $output[0]
            ($configuration -is [PSCustomObject]) | Should Be $true
            ($configuration.PSObject.Properties.Name -join ',') | Should Be (
                'id,type,name,organization_id,retry_minutes,actions,settings,settings_timezone'
            )
            $configuration.id | Should Be 'synthetic_schedule'
            $configuration.type | Should Be 'AutomationScheduleConfiguration'
            $configuration.organization_id | Should Be '22222222-2222-2222-2222-222222222222'
            $configuration.name | Should Be 'Stored schedule'
            $configuration.retry_minutes | Should Be '60'
            $configuration.settings | Should Be 'DISABLED'
            $configuration.settings_timezone | Should Be 'LOCALTIME'
            ($configuration.actions -is [array]) | Should Be $true
            $configuration.actions[0].id | Should Be 'existing_action'
            foreach ($propertyName in @(
                'self', 'last_run', 'next_run', 'endpoints', 'signatures', 'extension', 'configuration'
            )) {
                $configuration.PSObject.Properties.Name -contains $propertyName | Should Be $false
            }
            $configuration.name = 'Changed locally'
            ConvertTo-Json $configurationSource -Depth 10 -Compress | Should Be $before
            [object]::ReferenceEquals($configuration.actions, $configurationSource.actions) |
                Should Be $true
            Assert-MockCalled Get-Action1Automation -Times 0 -Exactly -Scope It
        }

        It 'prefers the flat source organization and otherwise uses its self URL or local default' {
            $configurationSource | Add-Member -NotePropertyName organization_id `
                -NotePropertyValue '33333333-3333-3333-3333-333333333333'
            $configuration = Get-Action1AutomationConfiguration $configurationSource
            $configuration.organization_id | Should Be '33333333-3333-3333-3333-333333333333'
            $configurationSource.PSObject.Properties.Remove('organization_id')
            $configuration = Get-Action1AutomationConfiguration $configurationSource
            $configuration.organization_id | Should Be '22222222-2222-2222-2222-222222222222'
            $configurationSource.PSObject.Properties.Remove('self')
            $configuration = Get-Action1AutomationConfiguration $configurationSource
            $configuration.organization_id | Should Be $script:Action1_Default_Org_Id
            $script:Action1_Default_Org_Id = ''
            { Get-Action1AutomationConfiguration $configurationSource } |
                Should Throw 'OrganizationId must be in the standard GUID format.'
        }

        It 'extracts a complete flat source without session state or action validation' {
            $script:Action1_Default_Org_Id = ''
            Mock Get-Action1DefaultOrgId { throw 'The owning organization is in the source URL.' }
            $configurationSource.actions[0].params.values = @('future value', 'quoted "text"')
            $configuration = Get-Action1AutomationConfiguration $configurationSource
            $configuration.organization_id | Should Be '22222222-2222-2222-2222-222222222222'
            $parsed = $configuration | ConvertTo-Json -Depth 10 | ConvertFrom-Json
            ($parsed.actions -is [array]) | Should Be $true
            ($parsed.actions[0].params.values -is [array]) | Should Be $true
            $parsed.actions[0].params.values[1] | Should Be 'quoted "text"'
            Assert-MockCalled Get-Action1DefaultOrgId -Times 0 -Exactly -Scope It
        }

        It 'copies nested configuration identity and extensions from a dictionary schedule' {
            $nested = [ordered]@{
                id = '22222222-2222-2222-2222-222222222222'
                type = 'AutomationScheduleConfiguration'
                organization_id = '11111111-1111-1111-1111-111111111111'
                name = 'Nested schedule'
                actions = @()
                extension = @{ values = @('preserve') }
            }
            $source = @{ type = 'AutomationSchedule'; configuration = $nested; endpoints = @() }
            $configuration = Get-Action1AutomationConfiguration $source
            $configuration.id | Should Be $nested.id
            $configuration.type | Should Be 'AutomationScheduleConfiguration'
            $configuration.organization_id | Should Be $nested.organization_id
            $configuration.actions.Count | Should Be 0
            $configuration.name = 'Updated locally'
            $nested.name | Should Be 'Nested schedule'
            [object]::ReferenceEquals($configuration.extension, $nested.extension) | Should Be $true
        }

        It 'processes each piped schedule once and performs no lookup' {
            $other = @{ type = 'AutomationSchedule'; name = 'Other schedule'; actions = @() }
            $configurations = @(@($configurationSource, $other) | Get-Action1AutomationConfiguration)
            $configurations.Count | Should Be 2
            $configurations[1].name | Should Be 'Other schedule'
            Assert-MockCalled Get-Action1Automation -Times 0 -Exactly -Scope It
        }

        It 'fetches by ID once and extracts the same configuration' {
            Mock Get-Action1Automation { $script:configurationSource }
            $expected = Get-Action1AutomationConfiguration $configurationSource
            $actual = Get-Action1AutomationConfiguration -AutomationId synthetic_schedule
            ConvertTo-Json $actual -Depth 10 -Compress |
                Should Be (ConvertTo-Json $expected -Depth 10 -Compress)
            Assert-MockCalled Get-Action1Automation -Times 1 -Exactly -Scope It `
                -ParameterFilter { $AutomationId -eq 'synthetic_schedule' }
        }

        It 'rejects conflicting parameters and empty IDs before lookup' {
            { Get-Action1AutomationConfiguration $configurationSource -AutomationId synthetic_schedule } |
                Should Throw
            foreach ($id in @($null, '', ' ')) {
                { Get-Action1AutomationConfiguration -AutomationId $id } | Should Throw
            }
            Assert-MockCalled Get-Action1Automation -Times 0 -Exactly -Scope It
        }

        It 'propagates terminating and nonterminating lookup errors' {
            Mock Get-Action1Automation { throw 'Synthetic lookup failure.' }
            { Get-Action1AutomationConfiguration -AutomationId synthetic_schedule } |
                Should Throw 'Synthetic lookup failure.'
            Mock Get-Action1Automation { Write-Error 'Synthetic lookup error.' }
            { Get-Action1AutomationConfiguration -AutomationId synthetic_schedule } |
                Should Throw 'Synthetic lookup error.'
        }

        It 'rejects null, scalar, array, page, unrelated, and malformed inputs' {
            foreach ($source in @(
                $null, '{}', 42, @($configurationSource),
                @($configurationSource, $configurationSource),
                @{ type = 'ResultPage'; items = @($configurationSource) },
                @{ type = 'AutomationSchedule'; items = @($configurationSource) },
                @{ type = 'AutomationInstance'; name = 'Run' },
                @{ name = 'Missing resource type' },
                @{ type = 'AutomationSchedule' },
                @{ type = 'AutomationSchedule'; name = ' ' },
                @{ type = 'AutomationSchedule'; configuration = $null },
                @{ type = 'AutomationSchedule'; configuration = '{}' },
                @{ type = 'AutomationSchedule'; configuration = @(@{}, @{}) },
                @{ type = 'AutomationSchedule'; configuration = @{} },
                @{ type = 'AutomationSchedule'; configuration = @{ type = 'ScriptConfiguration' } }
            )) {
                { Get-Action1AutomationConfiguration -Automation $source } | Should Throw
                if ($source -isnot [array] -or $source.Count -ne 1) {
                    $script:configurationLookup = $source
                    Mock Get-Action1Automation { $script:configurationLookup }
                    { Get-Action1AutomationConfiguration -AutomationId synthetic_schedule } | Should Throw
                }
            }
        }

        It 'exports the getter with the endpoint getter binding contract' {
            $command = Get-Command Get-Action1AutomationConfiguration -Module PSAction1
            $command.ParameterSets.Count | Should Be 2
            $command.OutputType[0].Type | Should Be ([PSCustomObject])
            $command.Parameters.ContainsKey('WhatIf') | Should Be $false
            (Get-Module PSAction1).ExportedFunctions.ContainsKey(
                'ConvertFrom-Action1AutomationConfiguration'
            ) | Should Be $false
        }
    }

    Describe 'New configuration identity and explicit reuse' {
        BeforeEach {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:Action1_DebugEnabled = $false
            $script:Action1_Default_Org_Id = '11111111-1111-1111-1111-111111111111'
            Mock Invoke-Action1ApiRequest { throw 'Builders must not call Action1.' }
            Mock New-Action1Signature { throw 'Builders must not sign.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        It 'rejects the removed <ParameterName> parameter' -TestCases @(
            @{ ParameterName = 'OrganizationId'; Value = '11111111-1111-1111-1111-111111111111' }
            @{ ParameterName = 'ConfigurationId'; Value = '22222222-2222-2222-2222-222222222222' }
            @{ ParameterName = 'ExistingAutomation'; Value = @{ type = 'AutomationSchedule' } }
        ) {
            param($ParameterName, $Value)
            $arguments = @{}
            $arguments[$ParameterName] = $Value
            { New-Action1AutomationConfiguration @arguments } |
                Should Throw 'A parameter cannot be found that matches parameter name'
        }

        It 'builds new run and schedule identities from explicitly selected stored fields' {
            $action = New-Action1AutomationRebootAction -Name Reboot -RebootOptions @{ auto_reboot = 'yes' }
            $original = New-Action1AutomationConfiguration -Name Original -Actions @($action) `
                -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 60)
            $source = @{ type = 'AutomationSchedule'; configuration = $original; endpoints = @() }
            $stored = Get-Action1AutomationConfiguration $source
            $script:Action1_Default_Org_Id = '33333333-3333-3333-3333-333333333333'
            $run = New-Action1AutomationConfiguration -Name 'New run' -Actions $stored.actions `
                -Schedule (New-Action1AutomationSchedule -RunNow -RetryMinutes 120)
            $schedule = New-Action1AutomationConfiguration -Name 'New schedule' `
                -Actions $stored.actions `
                -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 480)
            @($original.id, $run.id, $schedule.id | Select-Object -Unique).Count | Should Be 3
            foreach ($configuration in @($run, $schedule)) {
                (Test-Guid $configuration.id) | Should Be $true
                $configuration.organization_id | Should Be $script:Action1_Default_Org_Id
                $configuration.actions[0].id | Should Be $action.id
            }
            $original.name | Should Be 'Original'
            $original.retry_minutes | Should Be '60'
            $original.organization_id | Should Be '11111111-1111-1111-1111-111111111111'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }
    }
}
