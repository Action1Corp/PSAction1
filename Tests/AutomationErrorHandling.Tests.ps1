# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Test uncaught failures in child processes: an enclosing Pester try/catch changes
# Windows PowerShell 5.1 handling of suppressed throw statements.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

InModuleScope PSAction1 {
    Describe 'Automation errors stop construction under every error action' {
        It 'stops <Scenario> with <Mode> without an enclosing catch' -TestCases @(
            foreach ($scenario in @(
                'Filter', 'RebootAction', 'UpdateAction', 'Configuration', 'Schedule',
                'Endpoint', 'MissingTemplate', 'NestedActionType', 'DuplicateWeekdays'
            )) {
                foreach ($mode in @('Continue', 'SilentlyContinue', 'Ignore', 'Stop')) {
                    @{ Scenario = $scenario; Mode = $mode }
                }
            }
        ) {
            param($Scenario, $Mode)
            $childPath = Join-Path $TestDrive 'automation-error-child.ps1'
            $childScript = @'
param([string]$ModulePath, [string]$Scenario, [string]$Mode)
Import-Module $ModulePath -Force -ErrorAction Stop
& (Get-Module PSAction1) {
    $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
    $script:Action1_Default_Org_Id = '11111111-1111-1111-1111-111111111111'
    $script:Action1_DebugEnabled = $false
}
$options = @{ ErrorAction = $Mode }
switch ($Scenario) {
    'Filter' {
        $result = New-Action1AutomationActionFilter -Name update_types -Values invalid -Operator include @options
    }
    'RebootAction' {
        $result = New-Action1AutomationRebootAction -Name Invalid -RebootOptions 42 @options
    }
    'UpdateAction' {
        $result = New-Action1AutomationDeployUpdateAction -Name Invalid -Scope MatchingFilters @options
    }
    'Configuration' {
        $actions = @(@{ name = 'Invalid'; template_id = 'reboot'; params = 42 })
        $schedule = New-Action1AutomationSchedule -RunNow -RetryMinutes 60
        $result = New-Action1AutomationConfiguration -Name Invalid -Actions $actions -Schedule $schedule @options
    }
    'Schedule' {
        $result = New-Action1AutomationSchedule -Disabled:$false -RetryMinutes 60 @options
    }
    'Endpoint' {
        $result = New-Action1AutomationEndpoint -Id invalid -Type Endpoint @options
    }
    'MissingTemplate' {
        & (Get-Module PSAction1) { $script:ModuleRoot = [IO.Path]::GetTempPath() }
        $result = New-Action1AutomationRebootAction -Name Invalid -RebootOptions @{ auto_reboot = 'yes' } @options
    }
    'NestedActionType' {
        $result = New-Action1AutomationRunScriptAction -Name Invalid -ScriptId synthetic -ScriptParameters @(@{ name = 'Value'; type = 'String'; value = 42 }) @options
    }
    'DuplicateWeekdays' {
        $result = New-Action1AutomationSchedule -Weekly -DaysOfWeek Mon,Mon -At '12:00:00' -RetryMinutes 60 @options
    }
}
if ($null -ne $result) { Write-Output 'UNEXPECTED-OBJECT' }
Write-Output 'AFTER-CALL'
'@
            $encoding = New-Object System.Text.UTF8Encoding($false)
            [IO.File]::WriteAllText($childPath, $childScript, $encoding)
            $powerShellPath = Join-Path $PSHOME 'powershell.exe'
            $manifestPath = Join-Path $script:ModuleRoot 'PSAction1.psd1'
            $output = @(& $powerShellPath -NoProfile -NonInteractive -File $childPath `
                    -ModulePath $manifestPath -Scenario $Scenario -Mode $Mode 2>&1 |
                ForEach-Object { $_.ToString() })
            $childExitCode = $LASTEXITCODE
            ($output -contains 'UNEXPECTED-OBJECT') | Should Be $false
            if ($Mode -eq 'Stop') {
                ($output -contains 'AFTER-CALL') | Should Be $false
                ($childExitCode -ne 0) | Should Be $true
            }
            else {
                ($output -contains 'AFTER-CALL') | Should Be $true
                $childExitCode | Should Be 0
                if ($Mode -in @('SilentlyContinue', 'Ignore')) {
                    ($output -join "`n").Trim() | Should BeExactly 'AFTER-CALL'
                }
                else {
                    ($output.Count -gt 1) | Should Be $true
                }
            }
        }
    }

    Describe 'Private Automation converters throw on invalid input' {
        BeforeEach {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:Action1_DebugEnabled = $false
            Mock Invoke-Action1ApiRequest { throw 'Converters must not call the API.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        It 'throws from <Command> without requiring ErrorAction Stop: <Message>' -TestCases @(
            @{
                Command = 'ConvertTo-Action1AutomationActionParameters'
                Arguments = @{ ActionType = 'RunScript'; BoundParameters = @{} }
                Message = 'RunScript'
            }
            @{
                Command = 'ConvertTo-Action1AutomationActionParameters'
                Arguments = @{
                    ActionType = 'Reboot'
                    BoundParameters = @{ RebootOptions = @{ auto_reboot = 'yes'; timeout = '240' } }
                }
                Message = 'timeout'
            }
            @{
                Command = 'ConvertTo-Action1AutomationRequestBody'
                Arguments = @{
                    Configuration = 42; Operation = 'Schedule'
                    Endpoints = @(@{ id = 'ALL'; type = 'EndpointGroup' })
                }
                Message = 'dictionary or PSCustomObject'
            }
            @{
                Command = 'ConvertTo-Action1AutomationRequestBody'
                Arguments = @{
                    Configuration = @{ name = 'Synthetic'; settings = 'DISABLED' }
                    Operation = 'Schedule'
                    Endpoints = @(@{ id = 'invalid'; type = 'Endpoint' })
                }
                Message = 'standard GUID format'
            }
        ) {
            param($Command, $Arguments, $Message)
            $converterCommand = $Command
            $converterArguments = $Arguments
            { & $converterCommand @converterArguments } | Should Throw $Message
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'throws when endpoint validation returns no object without reporting an error' {
            Mock New-Action1AutomationEndpoint { return } `
                -ParameterFilter { $Id -eq 'empty_validation_result' }
            {
                ConvertTo-Action1AutomationRequestBody `
                    -Configuration @{ name = 'Synthetic'; settings = 'DISABLED' } `
                    -Endpoints @(@{ id = 'empty_validation_result'; type = 'EndpointGroup' }) -Operation Schedule
            } | Should Throw 'validation did not return an object'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }
    }

    Describe 'Automation submissions reject invalid fields and targets under every error action' {
        BeforeEach {
            $script:Action1_DebugEnabled = $false
            $script:Action1_Default_Org_Id = '11111111-1111-1111-1111-111111111111'
            Mock Add-Action1Signature { throw 'Invalid targets must not reach signing.' }
            Mock Invoke-Action1ApiRequest { throw 'Invalid targets must not reach the API.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        It 'stops <Command> for <Target> in API <Version> with <Mode>' -TestCases @(
            foreach ($version in @('3.0', '4.0')) {
                foreach ($command in @('New-Action1Automation', 'Update-Action1Automation', 'Start-Action1Automation')) {
                    foreach ($mode in @('Continue', 'SilentlyContinue', 'Ignore', 'Stop')) {
                        foreach ($target in @('InvalidGuid', 'InvalidType', 'Null', 'InvalidField')) {
                            @{ Version = $version; Command = $command; Mode = $mode; Target = $target }
                        }
                    }
                }
            }
        ) {
            param($Version, $Command, $Mode, $Target)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $configuration = @{
                name = 'Synthetic automation'; retry_minutes = '60'
                settings = 'DISABLED'; settings_timezone = 'UTC'
                actions = @(@{ name = 'Reboot'; template_id = 'reboot'; params = @{} })
            }
            $targetObject = @{ id = 'invalid'; type = 'Endpoint' }
            if ($Target -eq 'InvalidType') { $targetObject = @{ id = 'ALL'; type = 'Invalid' } }
            if ($Target -eq 'Null') { $targetObject = $null }
            if ($Target -eq 'InvalidField') {
                $targetObject = @{ id = 'ALL'; type = 'EndpointGroup' }
                $configuration.actions = @(@{
                    name = 'Script'; template_id = 'run_script'
                    params = @{ run_script_id = 42 }
                })
            }
            $arguments = @{
                AutomationConfiguration = $configuration
                Endpoints = @(@{ id = 'ALL'; type = 'EndpointGroup' }, $targetObject)
                Force = $true; ErrorAction = $Mode
            }
            if ($Command -eq 'Update-Action1Automation') { $arguments.AutomationId = 'synthetic_schedule' }
            # Parameter validation rejects null entries before the command body runs.
            if ($Mode -eq 'Stop' -or $Target -eq 'Null') {
                { & $Command @arguments } | Should Throw
            }
            else {
                $output = @(& $Command @arguments 2>&1)
                @($output | Where-Object { $_ -isnot [Management.Automation.ErrorRecord] }).Count | Should Be 0
                if ($Mode -eq 'Continue') {
                    @($output | Where-Object { $_ -is [Management.Automation.ErrorRecord] }).Count | Should Be 1
                }
                else { $output.Count | Should Be 0 }
            }
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }
    }
}
