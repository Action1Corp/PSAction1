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
    Describe 'Automation schedules' {
        BeforeEach {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:Action1_Default_Org_Id = '11111111-1111-1111-1111-111111111111'
            $script:Action1_DebugEnabled = $false
            $script:scheduleParams = @{
                Name = 'Synthetic automation'
                Actions = @(New-Action1AutomationAction -Name Reboot -TemplateId reboot `
                    -Parameters @{})
                Endpoints = @(New-Action1AutomationEndpoints -Id synthetic_group `
                    -Type EndpointGroup)
            }
            $script:validSchedule = [pscustomobject]@{
                retry_minutes = '1500'
                settings = 'ENABLED WEEKLY:Sat,Sun AT:01-00-00'
                settings_timezone = 'LOCALTIME'
            }
            Mock Invoke-Action1ApiRequest { throw 'Builders must not call Action1.' }
            Mock Invoke-WebRequest { throw 'Builders must not call the network.' }
            Mock New-Action1Signature { throw 'Builders must not sign requests.' }
        }

        It 'builds the captured <Label> schedule expression' -TestCases @(
            @{ Label = 'disabled'; Arguments = @{ Disabled = $true; RetryMinutes = 1500 }
                Expected = 'DISABLED'; Zone = 'UTC'; Retry = '1500' }
            @{ Label = 'once'; Arguments = @{ Once = $true; Date = '2026-12-08'
                    At = '19:47:00'; RetryMinutes = 2820; Timezone = 'LOCALTIME' }
                Expected = 'ENABLED ONCE AT:19-47-00 DATE:2026-12-08'
                Zone = 'LOCALTIME'; Retry = '2820' }
            @{ Label = 'weekdays'; Arguments = @{ Weekly = $true
                    DaysOfWeek = @('Mon', 'Tue', 'Wed', 'Thu', 'Fri')
                    At = '18:59:00'; RetryMinutes = 1380 }
                Expected = 'ENABLED WEEKLY:Mon,Tue,Wed,Thu,Fri AT:18-59-00'
                Zone = 'UTC'; Retry = '1380' }
            @{ Label = 'weekends'; Arguments = @{ Weekly = $true
                    DaysOfWeek = @('sat', 'sun'); At = '01:00:00'
                    RetryMinutes = 1500; Timezone = 'localtime' }
                Expected = 'ENABLED WEEKLY:Sat,Sun AT:01-00-00'
                Zone = 'LOCALTIME'; Retry = '1500' }
            @{ Label = 'monthly'; Arguments = @{ Monthly = $true; DayOfMonth = 3
                    At = '20:03:00'; RetryMinutes = 11520; Timezone = 'LOCALTIME' }
                Expected = 'ENABLED MONTHLY:3 AT:20-03-00'; Zone = 'LOCALTIME'; Retry = '11520' }
            @{ Label = 'every'; Arguments = @{ EveryMinutes = 360; Date = '2026-12-08'
                    At = '19:55:00'; RetryMinutes = 1500; Timezone = 'LOCALTIME' }
                Expected = 'ENABLED EVERY:360 AT:19-55-00 DATE:2026-12-08'
                Zone = 'LOCALTIME'; Retry = '1500' }
        ) {
            param($Arguments, $Expected, $Zone, $Retry)
            $output = @(New-Action1AutomationSchedule @Arguments)
            $output.Count | Should Be 1
            ($output[0] -is [PSCustomObject]) | Should Be $true
            ($output[0].PSObject.Properties.Name -join ',') |
                Should Be 'retry_minutes,settings,settings_timezone'
            $output[0].retry_minutes | Should BeExactly $Retry
            ($output[0].retry_minutes -is [string]) | Should Be $true
            $output[0].settings | Should BeExactly $Expected
            $output[0].settings_timezone | Should BeExactly $Zone
            Test-Action1AutomationSchedule -Schedule $output[0] | Should Be $true
        }

        It 'builds locally without region, signing or network access and returns fresh objects' {
            $script:Action1_BaseURI = ''
            $script:Action1_DebugEnabled = $true
            $first = @(New-Action1AutomationSchedule -Disabled -RetryMinutes 480)
            $first.Count | Should Be 1
            $first[0].settings = 'Changed locally'
            $second = New-Action1AutomationSchedule -Disabled -RetryMinutes 480
            $second.settings | Should Be 'DISABLED'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
        }

        It 'preserves calendar and clock components for UTC and endpoint local time' {
            $originalCulture = [threading.thread]::CurrentThread.CurrentCulture
            try {
                [threading.thread]::CurrentThread.CurrentCulture = [cultureinfo]'pl-PL'
                foreach ($zone in @('UTC', 'LOCALTIME')) {
                    $date = [datetime]::SpecifyKind([datetime]'2028-02-29', 'Local')
                    $schedule = New-Action1AutomationSchedule -Once -Date $date `
                        -At '23:59:59' -RetryMinutes 480 -Timezone $zone
                    $schedule.settings | Should Be 'ENABLED ONCE AT:23-59-59 DATE:2028-02-29'
                    $schedule.settings_timezone | Should Be $zone
                }
            }
            finally {
                [threading.thread]::CurrentThread.CurrentCulture = $originalCulture
            }
        }

        It 'supports day 31 and independent maintenance and recurrence boundaries' {
            $schedule = New-Action1AutomationSchedule -Monthly -DayOfMonth 31 `
                -At '00:00:00' -RetryMinutes ([int]::MaxValue)
            $schedule.settings | Should Be 'ENABLED MONTHLY:31 AT:00-00-00'
            $schedule.retry_minutes | Should Be '2147483647'
            foreach ($retry in @(1, 1500)) {
                $schedule = New-Action1AutomationSchedule -EveryMinutes 360 `
                    -Date '2026-12-08' -At '19:55:00' -RetryMinutes $retry
                $schedule.retry_minutes | Should Be ([string]$retry)
                $schedule.settings | Should Be 'ENABLED EVERY:360 AT:19-55-00 DATE:2026-12-08'
            }
        }

        It 'rejects invalid builder arguments: <Label>' -TestCases @(
            @{ Label = 'duplicate days'; Arguments = @{ Weekly = $true
                    DaysOfWeek = @('Mon', 'mon'); At = '12:00:00'; RetryMinutes = 60 } }
            @{ Label = 'empty days'; Arguments = @{ Weekly = $true
                    DaysOfWeek = @(); At = '12:00:00'; RetryMinutes = 60 } }
            @{ Label = 'unknown day'; Arguments = @{ Weekly = $true
                    DaysOfWeek = 'Monday'; At = '12:00:00'; RetryMinutes = 60 } }
            @{ Label = 'negative time'; Arguments = @{ Monthly = $true; DayOfMonth = 1
                    At = '-01:00:00'; RetryMinutes = 60 } }
            @{ Label = 'next day'; Arguments = @{ Monthly = $true; DayOfMonth = 1
                    At = '1.00:00:00'; RetryMinutes = 60 } }
            @{ Label = 'fractional second'; Arguments = @{ Monthly = $true; DayOfMonth = 1
                    At = '00:00:00.1'; RetryMinutes = 60 } }
            @{ Label = 'day zero'; Arguments = @{ Monthly = $true; DayOfMonth = 0
                    At = '12:00:00'; RetryMinutes = 60 } }
            @{ Label = 'day 32'; Arguments = @{ Monthly = $true; DayOfMonth = 32
                    At = '12:00:00'; RetryMinutes = 60 } }
            @{ Label = 'zero recurrence'; Arguments = @{ EveryMinutes = 0
                    Date = '2026-12-08'; At = '12:00:00'; RetryMinutes = 60 } }
            @{ Label = 'zero window'; Arguments = @{ Disabled = $true; RetryMinutes = 0 } }
            @{ Label = 'unknown timezone'; Arguments = @{ Disabled = $true
                    RetryMinutes = 60; Timezone = 'Europe/Warsaw' } }
            @{ Label = 'false switch'; Arguments = @{ Disabled = $false; RetryMinutes = 60 } }
            @{ Label = 'mixed modes'; Arguments = @{ Disabled = $true; Once = $true
                    Date = '2026-12-08'; At = '12:00:00'; RetryMinutes = 60 } }
            @{ Label = 'weekly date'; Arguments = @{ Weekly = $true; DaysOfWeek = 'Mon'
                    Date = '2026-12-08'; At = '12:00:00'; RetryMinutes = 60 } }
            @{ Label = 'invalid date'; Arguments = @{ Once = $true; Date = '2026-02-30'
                    At = '12:00:00'; RetryMinutes = 60 } }
        ) {
            param($Arguments)
            $invalidArguments = $Arguments
            { New-Action1AutomationSchedule @invalidArguments } | Should Throw
        }

        It 'rejects malformed manual schedule fields: <Field> = <Value>' -TestCases @(
            @{ Field = 'retry_minutes'; Value = 1500 }
            @{ Field = 'retry_minutes'; Value = '0' }
            @{ Field = 'retry_minutes'; Value = '-1' }
            @{ Field = 'retry_minutes'; Value = '1.5' }
            @{ Field = 'retry_minutes'; Value = '2147483648' }
            @{ Field = 'retry_minutes'; Value = ' 1500 ' }
            @{ Field = 'settings_timezone'; Value = 'Europe/Warsaw' }
            @{ Field = 'settings_timezone'; Value = 'utc' }
            @{ Field = 'settings'; Value = 'DISABLED ' }
            @{ Field = 'settings'; Value = "DISABLED`n" }
            @{ Field = 'settings'; Value = 'ENABLED WEEKLY:Mon,Mon AT:12-00-00' }
            @{ Field = 'settings'; Value = 'ENABLED WEEKLY:Banana AT:12-00-00' }
            @{ Field = 'settings'; Value = 'ENABLED WEEKLY:Mon AT:24-00-00' }
            @{ Field = 'settings'; Value = 'ENABLED MONTHLY:0 AT:12-00-00' }
            @{ Field = 'settings'; Value = 'ENABLED MONTHLY:32 AT:12-00-00' }
            @{ Field = 'settings'; Value = 'ENABLED ONCE AT:12-00-00 DATE:2026-02-30' }
            @{ Field = 'settings'; Value = 'ENABLED ONCE AT:12-00-00' }
            @{ Field = 'settings'; Value = 'ENABLED EVERY:0 AT:12-00-00 DATE:2026-12-08' }
            @{ Field = 'settings'; Value = 'ENABLED EVERY:2147483648 AT:12-00-00 DATE:2026-12-08' }
            @{ Field = 'settings'; Value = 'ENABLED EVERY:360 AT:12-00-00' }
            @{ Field = 'settings'; Value = 'ENABLED MONTHLY:1 AT:12-00-00 DATE:2026-12-08' }
            @{ Field = 'settings'; Value = 'ENABLED WEEKLY:Mon AT:12-00-00 DATE:2026-12-08' }
        ) {
            param($Field, $Value)
            $validSchedule.$Field = $Value
            { Test-Action1AutomationSchedule -Schedule $validSchedule } | Should Throw
            { New-Action1AutomationConfiguration @scheduleParams -Schedule $validSchedule } |
                Should Throw
        }

        It 'rejects missing, null and empty fields and unsupported schedule inputs' {
            foreach ($field in @('retry_minutes', 'settings', 'settings_timezone')) {
                $manual = @{
                    retry_minutes = '1500'; settings = 'DISABLED'; settings_timezone = 'UTC'
                }
                foreach ($value in @($null, '', ' ')) {
                    $manual[$field] = $value
                    { Test-Action1AutomationSchedule -Schedule $manual } | Should Throw
                }
                $manual.Remove($field)
                { Test-Action1AutomationSchedule -Schedule $manual } | Should Throw
            }
            foreach ($invalid in @($null, 'DISABLED', '{}', 42, @($validSchedule), @())) {
                { Test-Action1AutomationSchedule -Schedule $invalid } | Should Throw
                { New-Action1AutomationConfiguration @scheduleParams -Schedule $invalid } |
                    Should Throw
            }
        }

        It 'accepts dictionaries and copies only timing fields without retaining the source' {
            $manual = @{
                retry_minutes = '1500'; settings = 'DISABLED'; settings_timezone = 'UTC'
                extra = 'ignored'
            }
            $body = New-Action1AutomationConfiguration @scheduleParams -Schedule $manual
            $body.configuration.retry_minutes | Should Be '1500'
            $body.configuration.extra | Should BeNullOrEmpty
            $body.configuration.PSObject.Properties.Name -contains 'schedule' | Should Be $false
            $manual.settings = 'Changed locally'
            $body.configuration.settings | Should Be 'DISABLED'
            $body.configuration.settings_timezone = 'LOCALTIME'
            $manual.settings_timezone | Should Be 'UTC'
        }

        It 'supports all six action types with every schedule in both API formats' {
            $schedules = @(
                New-Action1AutomationSchedule -Disabled -RetryMinutes 1500
                New-Action1AutomationSchedule -Once -Date '2026-12-08' `
                    -At '19:47:00' -RetryMinutes 2820 -Timezone LOCALTIME
                New-Action1AutomationSchedule -Weekly -DaysOfWeek Mon,Tue,Wed,Thu,Fri `
                    -At '18:59:00' -RetryMinutes 1380
                New-Action1AutomationSchedule -Weekly -DaysOfWeek Sat,Sun `
                    -At '01:00:00' -RetryMinutes 1500 -Timezone LOCALTIME
                New-Action1AutomationSchedule -Monthly -DayOfMonth 3 `
                    -At '20:03:00' -RetryMinutes 11520 -Timezone LOCALTIME
                New-Action1AutomationSchedule -EveryMinutes 360 -Date '2026-12-08' `
                    -At '19:55:00' -RetryMinutes 1500 -Timezone LOCALTIME
            )
            foreach ($version in @('3.0', '4.0')) {
                $script:Action1_BaseURI = "https://example.invalid/api/$version"
                foreach ($templateId in @(
                    'deploy_package', 'deploy_update', 'reboot', 'run_script',
                    'uninstall_program', 'update_ring'
                )) {
                    $scheduleParams.Actions = @(New-Action1AutomationAction -Name Test `
                        -TemplateId $templateId -Parameters @{})
                    foreach ($schedule in $schedules) {
                        $body = New-Action1AutomationConfiguration @scheduleParams `
                            -Schedule $schedule
                        $parsed = $body | ConvertTo-Json -Depth 100 | ConvertFrom-Json
                        $config = $parsed
                        if ($version -eq '4.0') { $config = $parsed.configuration }
                        $config.settings | Should Be $schedule.settings
                        $config.settings_timezone | Should Be $schedule.settings_timezone
                        $config.retry_minutes | Should Be $schedule.retry_minutes
                        ($config.retry_minutes -is [string]) | Should Be $true
                        $config.actions[0].template_id | Should Be $templateId
                        ($config.actions -is [array]) | Should Be $true
                        ($parsed.endpoints -is [array]) | Should Be $true
                        $config.start_time | Should BeNullOrEmpty
                        $parsed.signatures | Should BeNullOrEmpty
                    }
                }
            }
        }

        It 'rejects conflicting timing arguments and validates inherited schedules' {
            $body = New-Action1AutomationConfiguration @scheduleParams -Schedule $validSchedule
            { New-Action1AutomationConfiguration @scheduleParams -Schedule $validSchedule `
                    -RetryMinutes 60 } | Should Throw
            { New-Action1AutomationConfiguration @scheduleParams -Schedule $validSchedule `
                    -StartTime ([DateTimeOffset]::UtcNow) } | Should Throw
            { New-Action1AutomationConfiguration -ExistingAutomation $body `
                    -RetryMinutes 60 } | Should Throw 'applies only to run-now'
            { New-Action1AutomationConfiguration -ExistingAutomation $body `
                    -StartTime ([DateTimeOffset]::UtcNow) } | Should Throw 'applies only to run-now'
            $body.configuration.settings = 'ENABLED MONTHLY:32 AT:12-00-00'
            { New-Action1AutomationConfiguration -ExistingAutomation $body } | Should Throw
            $replacement = New-Action1AutomationSchedule -Disabled -RetryMinutes 480
            $repaired = New-Action1AutomationConfiguration -ExistingAutomation $body `
                -Schedule $replacement
            $repaired.configuration.retry_minutes | Should Be '480'
            $repaired.configuration.settings | Should Be 'DISABLED'
            $repaired.configuration.settings_timezone | Should Be 'UTC'
        }

        It 'converts an existing run to a schedule without retaining start_time or changing the source' {
            $source = New-Action1AutomationConfiguration @scheduleParams -RetryMinutes 60
            $body = New-Action1AutomationConfiguration -ExistingAutomation $source `
                -Schedule $validSchedule
            $body.configuration.start_time | Should BeNullOrEmpty
            $body.configuration.settings | Should Be $validSchedule.settings
            $body.configuration.retry_minutes | Should Be '1500'
            $body.configuration.id | Should Be $source.configuration.id
            $source.configuration.start_time | Should Not BeNullOrEmpty
            $source.configuration.settings | Should BeNullOrEmpty
            $source.configuration.retry_minutes | Should Be '60'
        }

        It 'exports the local builder with five parameter sets and keeps validation private' {
            $command = Get-Command New-Action1AutomationSchedule -Module PSAction1
            $command.ParameterSets.Count | Should Be 5
            $command.OutputType[0].Type | Should Be ([PSCustomObject])
            $command.Parameters.ContainsKey('WhatIf') | Should Be $false
            (Get-Module PSAction1).ExportedFunctions.ContainsKey(
                'Test-Action1AutomationSchedule'
            ) | Should Be $false
            $configuration = Get-Command New-Action1AutomationConfiguration
            $configuration.Parameters['Schedule'].ParameterType | Should Be ([object])
            $configuration.Parameters.ContainsKey('Settings') | Should Be $false
            $configuration.Parameters.ContainsKey('SettingsTimezone') | Should Be $false
            foreach ($set in $command.ParameterSets) {
                $set.Parameters.Where({ $_.Name -eq 'RetryMinutes' }).IsMandatory |
                    Should Be $true
            }
        }
    }
}
