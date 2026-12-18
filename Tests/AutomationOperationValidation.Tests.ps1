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
    Describe 'Explicit RunNow timing and operation validation' {
        BeforeEach {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:Action1_Default_Org_Id = '11111111-1111-1111-1111-111111111111'
            $script:Action1_DebugEnabled = $false
            $script:operationAction = New-Action1AutomationAction -Name Reboot `
                -TemplateId reboot -Parameters @{}
            $script:operationTargets = @(New-Action1AutomationEndpoint -Id ALL -Type EndpointGroup)
            Mock Initialize-Action1DefaultOrg { $true }
            Mock Add-Action1Signature { throw 'Invalid configurations must not reach signing.' }
            Mock Invoke-Action1ApiRequest { throw 'Invalid configurations must not reach the API.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        It 'builds one fresh RunNow schedule with the current UTC timestamp locally' {
            $script:Action1_BaseURI = ''
            $script:Action1_DebugEnabled = $true
            $before = [datetime]::UtcNow.AddSeconds(-1)
            $output = @(New-Action1AutomationSchedule -RunNow -RetryMinutes 60)
            $after = [datetime]::UtcNow
            $output.Count | Should Be 1
            ($output[0] -is [PSCustomObject]) | Should Be $true
            ($output[0].PSObject.Properties.Name -join ',') |
                Should Be 'retry_minutes,start_time'
            $output[0].retry_minutes | Should BeExactly '60'
            $start = [datetime]::ParseExact(
                $output[0].start_time, 'yyyy-MM-dd_HH-mm-ss', [cultureinfo]::InvariantCulture
            )
            ($start -ge $before -and $start -le $after) | Should Be $true
            $output[0].start_time = 'changed'
            $next = New-Action1AutomationSchedule -RunNow -RetryMinutes 60
            $next.start_time | Should Not Be 'changed'
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'rejects false RunNow and scheduled-only arguments' {
            { New-Action1AutomationSchedule -RunNow:$false -RetryMinutes 60 } | Should Throw
            { New-Action1AutomationSchedule -RunNow -Disabled -RetryMinutes 60 } | Should Throw
            { New-Action1AutomationSchedule -RunNow -At '12:00:00' -RetryMinutes 60 } | Should Throw
            { New-Action1AutomationSchedule -RunNow -Timezone UTC -RetryMinutes 60 } | Should Throw
            { New-Action1AutomationSchedule -RunNow -RetryMinutes 0 } | Should Throw
        }

        It 'validates <Kind> timing with <Selection> operation selection locally' -TestCases @(
            @{ Kind = 'RunNow'; Selection = 'inferred'; Accepted = $true }
            @{ Kind = 'RunNow'; Selection = 'RunNow'; Accepted = $true }
            @{ Kind = 'RunNow'; Selection = 'Schedule'; Accepted = $false }
            @{ Kind = 'Schedule'; Selection = 'inferred'; Accepted = $true }
            @{ Kind = 'Schedule'; Selection = 'Schedule'; Accepted = $true }
            @{ Kind = 'Schedule'; Selection = 'RunNow'; Accepted = $false }
        ) {
            param($Kind, $Selection, $Accepted)
            $script:Action1_BaseURI = ''
            $schedule = New-Action1AutomationSchedule -RunNow -RetryMinutes 60
            if ($Kind -eq 'Schedule') {
                $schedule = New-Action1AutomationSchedule -Disabled -RetryMinutes 60
            }
            $parameters = @{ Schedule = $schedule }
            if ($Selection -ne 'inferred') {
                $parameters.Operation = $Selection
            }
            if ($Accepted) {
                Test-Action1AutomationSchedule @parameters | Should Be $true
            }
            else {
                { Test-Action1AutomationSchedule @parameters } | Should Throw
            }
        }

        It 'rejects mixed timing for inferred and explicit operations including null fields' {
            foreach ($field in @('settings', 'settings_timezone')) {
                foreach ($value in @($null, '')) {
                    $schedule = @{ retry_minutes = '60'; start_time = '2026-11-25_13-49-58' }
                    $schedule[$field] = $value
                    foreach ($options in @(@{}, @{ Operation = 'RunNow' }, @{ Operation = 'Schedule' })) {
                        { Test-Action1AutomationSchedule -Schedule $schedule @options } | Should Throw
                    }
                }
            }
        }

        It 'rejects ambiguous timing and incomplete scheduled timing during inference' {
            $script:Action1_BaseURI = ''
            foreach ($schedule in @(
                @{}, @{ retry_minutes = '60' },
                @{ retry_minutes = '60'; settings = 'DISABLED' },
                @{ retry_minutes = '60'; settings_timezone = 'UTC' }
            )) {
                { Test-Action1AutomationSchedule -Schedule $schedule } | Should Throw
                { New-Action1AutomationConfiguration -Name Invalid `
                        -Actions @($operationAction) -Schedule $schedule } | Should Throw
            }
        }

        It 'rejects null, empty and unknown explicit operations' {
            $schedule = New-Action1AutomationSchedule -RunNow -RetryMinutes 60
            foreach ($operation in @($null, '', 'Auto', 'Unknown')) {
                { Test-Action1AutomationSchedule -Schedule $schedule -Operation $operation } |
                    Should Throw
            }
        }

        It 'preserves the default API RunNow format only when the operation is explicit' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            foreach ($retry in @('60', 60)) {
                $schedule = @{ retry_minutes = $retry }
                Test-Action1AutomationSchedule -Schedule $schedule -Operation RunNow | Should Be $true
                { Test-Action1AutomationSchedule -Schedule $schedule } | Should Throw
                { Test-Action1AutomationSchedule -Schedule $schedule -Operation Schedule } | Should Throw
            }
            foreach ($retry in @($null, '', '0', -1, '2147483648')) {
                { Test-Action1AutomationSchedule -Schedule @{ retry_minutes = $retry } `
                        -Operation RunNow } | Should Throw
            }
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            { Test-Action1AutomationSchedule -Schedule @{ retry_minutes = '60' } `
                    -Operation RunNow } | Should Throw 'start_time'
        }

        It 'executes the documented local builder workflow in <Page> for API <Version>' -TestCases @(
            foreach ($version in @('3.0', '4.0')) {
                @{
                    Page = 'New-Action1AutomationSchedule'; Example = 5
                    Version = $version; Operation = 'RunNow'
                }
                @{
                    Page = 'New-Action1AutomationConfiguration'; Example = 1
                    Version = $version; Operation = 'Schedule'
                }
            }
        ) {
            param($Page, $Example, $Version, $Operation)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            Mock Read-Host { '33333333-3333-3333-3333-333333333333' }
            $path = Join-Path $script:ModuleRoot "docs\help\automation\$Page.md"
            $content = Get-Content -LiteralPath $path -Raw -Encoding UTF8
            $pattern = '(?s)### Example ' + $Example + ':.*?```powershell\r?\n(.*?)```'
            $match = [regex]::Match($content, $pattern)
            $match.Success | Should Be $true
            . ([scriptblock]::Create($match.Groups[1].Value))
            Test-Action1AutomationConfiguration -Configuration $configuration `
                -Operation $Operation | Should Be $true
            $targets.Count | Should Be 1
            $targets[0].id | Should Be '33333333-3333-3333-3333-333333333333'
            Assert-MockCalled Read-Host -Times 1 -Exactly -Scope It
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'builds and validates explicit RunNow timing for API <Version>' -TestCases @(
            @{ Version = '3.0' }
            @{ Version = '4.0' }
        ) {
            param($Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $schedule = New-Action1AutomationSchedule -RunNow -RetryMinutes 60
            $before = $schedule | ConvertTo-Json -Compress
            $configuration = New-Action1AutomationConfiguration -Name 'Explicit run' `
                -Actions @($operationAction) -Schedule $schedule
            $configuration.retry_minutes | Should BeExactly '60'
            $configuration.PSObject.Properties.Name -contains 'settings' | Should Be $false
            $configuration.PSObject.Properties.Name -contains 'settings_timezone' | Should Be $false
            if ($Version -eq '4.0') {
                $configuration.start_time | Should BeExactly $schedule.start_time
            }
            else {
                $configuration.PSObject.Properties.Name -contains 'start_time' | Should Be $false
            }
            Test-Action1AutomationConfiguration -Configuration $configuration -Operation RunNow |
                Should Be $true
            { Test-Action1AutomationConfiguration -Configuration $configuration `
                    -Operation Schedule } | Should Throw
            $schedule | ConvertTo-Json -Compress | Should Be $before
            $schedule.start_time = 'changed'
            $configuration.start_time | Should Not Be 'changed'
        }

        It 'rejects malformed RunNow timestamps: <Value>' -TestCases @(
            @{ Value = $null }
            @{ Value = '' }
            @{ Value = ' ' }
            @{ Value = 42 }
            @{ Value = '2026-02-30_13-49-58' }
            @{ Value = '2026-11-25_24-49-58' }
            @{ Value = '2026-11-25T13:49:58Z' }
            @{ Value = "2026-11-25_13-49-58`n" }
        ) {
            param($Value)
            $schedule = @{ retry_minutes = '60'; start_time = $Value }
            { Test-Action1AutomationSchedule -Schedule $schedule } | Should Throw
            { New-Action1AutomationConfiguration -Name Invalid `
                    -Actions @($operationAction) -Schedule $schedule } | Should Throw
            $configuration = @{
                name = 'Invalid'; actions = @($operationAction)
                retry_minutes = '60'; start_time = $Value
            }
            { Start-Action1Automation -AutomationConfiguration $configuration `
                    -Endpoints $operationTargets -Force -ErrorAction Stop } | Should Throw 'start_time'
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'requires an ETP start_time and rejects even empty scheduled fields in RunNow' {
            $configuration = New-Action1AutomationConfiguration -Name Test `
                -Actions @($operationAction) -RetryMinutes 60
            $configuration.PSObject.Properties.Remove('start_time')
            { Start-Action1Automation -AutomationConfiguration $configuration `
                    -Endpoints $operationTargets -Force -ErrorAction Stop } | Should Throw 'start_time'
            foreach ($propertyName in @('settings', 'settings_timezone')) {
                $configuration = New-Action1AutomationConfiguration -Name Test `
                    -Actions @($operationAction) -RetryMinutes 60
                foreach ($value in @($null, '', 'DISABLED')) {
                    $configuration | Add-Member -NotePropertyName $propertyName `
                        -NotePropertyValue $value -Force
                    { Start-Action1Automation -AutomationConfiguration $configuration `
                            -Endpoints $operationTargets -Force -ErrorAction Stop } | Should Throw $propertyName
                }
            }
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It '<CommandName> writes one error and stops for the wrong configuration in API <Version>' `
            -TestCases @(
                foreach ($version in @('3.0', '4.0')) {
                    foreach ($commandName in @(
                        'Start-Action1Automation', 'New-Action1Automation', 'Update-Action1Automation'
                    )) {
                        @{ CommandName = $commandName; Version = $version }
                    }
                }
            ) {
            param($CommandName, $Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $schedule = New-Action1AutomationSchedule -RunNow -RetryMinutes 60
            if ($CommandName -eq 'Start-Action1Automation') {
                $schedule = New-Action1AutomationSchedule -Monthly -DayOfMonth 4 `
                    -At '11:17:00' -RetryMinutes 60
            }
            $configuration = New-Action1AutomationConfiguration -Name 'Wrong operation' `
                -Actions @($operationAction) -Schedule $schedule
            $before = $configuration | ConvertTo-Json -Depth 20 -Compress
            $parameters = @{
                AutomationConfiguration = $configuration; Endpoints = $operationTargets
                Force = $true; ErrorAction = 'Continue'
            }
            if ($CommandName -eq 'Update-Action1Automation') {
                $parameters.AutomationInstanceId = 'synthetic_schedule'
            }
            $output = @(& $CommandName @parameters 2>&1)
            $output.Count | Should Be 1
            ($output[0] -is [Management.Automation.ErrorRecord]) | Should Be $true
            $output[0].Exception.Message | Should Match 'Invalid .*configuration'
            $configuration | ConvertTo-Json -Depth 20 -Compress | Should Be $before
            $parameters.ErrorAction = 'SilentlyContinue'
            @(& $CommandName @parameters).Count | Should Be 0
            $parameters.ErrorAction = 'Stop'
            { & $CommandName @parameters } | Should Throw 'Invalid'
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'rejects mixed RunNow and scheduled timing in builders and schedule submissions' {
            $schedule = New-Action1AutomationSchedule -RunNow -RetryMinutes 60
            $schedule | Add-Member -NotePropertyName settings -NotePropertyValue DISABLED
            { New-Action1AutomationConfiguration -Name Invalid `
                    -Actions @($operationAction) -Schedule $schedule } | Should Throw
            $configuration = New-Action1AutomationConfiguration -Name Invalid `
                -Actions @($operationAction) `
                -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 60)
            $configuration | Add-Member -NotePropertyName start_time -NotePropertyValue $null
            { New-Action1Automation -AutomationConfiguration $configuration `
                    -Endpoints @() -Force -ErrorAction Stop } | Should Throw 'start_time'
            { Update-Action1Automation -AutomationInstanceId synthetic_schedule `
                    -AutomationConfiguration $configuration -Endpoints @() `
                    -Force -ErrorAction Stop } | Should Throw 'start_time'
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }
    }
}
