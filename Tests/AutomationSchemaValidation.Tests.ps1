# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4. Synthetic API 3/API 4 request fields.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

InModuleScope PSAction1 {
    Describe 'Automation schema field types and throwing validation' {
        BeforeEach {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:Action1_Default_Org_Id = '22222222-2222-2222-2222-222222222222'
            $script:Action1_DebugEnabled = $false
            $script:forcedInvalidValidator = ''
            $script:validationFailureFilters = @{
                'Test-Action1AutomationAction' = {
                    $script:forcedInvalidValidator -eq 'Test-Action1AutomationAction'
                }
                'Test-Action1AutomationActionFilter' = {
                    $script:forcedInvalidValidator -eq 'Test-Action1AutomationActionFilter'
                }
                'Test-Action1AutomationSchedule' = {
                    $script:forcedInvalidValidator -eq 'Test-Action1AutomationSchedule'
                }
                'Test-Action1AutomationConfiguration' = {
                    $script:forcedInvalidValidator -eq 'Test-Action1AutomationConfiguration'
                }
            }
            $script:validationConfig = @'
{
  "id": "11111111-1111-1111-1111-111111111111",
  "type": "AutomationScheduleConfiguration",
  "organization_id": "22222222-2222-2222-2222-222222222222",
  "name": "Synthetic automation",
  "retry_minutes": "60",
  "settings": "DISABLED",
  "settings_timezone": "UTC",
  "actions": [{
    "id": "synthetic_action",
    "name": "Synthetic action",
    "template_id": "run_script",
    "params": {
      "display_summary": "",
      "scope": "MatchingFilters",
      "require_update_approval": "no",
      "automatic_approve_updates": "yes",
      "automatic_install_delay_days": 0,
      "run_script_id": "synthetic_script",
      "run_script_text": "example",
      "run_script_file_name": "",
      "run_script_language": "PowerShell",
      "platform": "Windows",
      "condition_script_text": "",
      "condition_script_file_name": "",
      "condition_script_language": "PowerShell",
      "reboot_exit_codes": "",
      "reboot_options": {
        "auto_reboot": "no", "show_message": "no", "message_text": "", "timeout": 240
      },
      "packages": [{ "synthetic_package": "1.2.3" }],
      "excluded_updates": [{ "synthetic_update": "Latest" }],
      "run_script_params": [{ "name": "Count", "type": "Int", "value": "0" }],
      "filters": [{ "name": "update_sources", "operator": "include", "values": ["Applications"] }]
    }
  }]
}
'@ | ConvertFrom-Json
            Mock Add-Action1Signature { throw 'Invalid fields must not reach signing.' }
            Mock Invoke-Action1ApiRequest { throw 'Validation must not call the API.' }
            Mock Invoke-WebRequest { throw 'Validation must not call the network.' }
        }

        It 'returns true for valid input and throws by default for invalid <Command> fields' -TestCases @(
            @{ Command = 'Test-Action1AutomationConfiguration'; Parameter = 'Configuration'; Field = 'name' }
            @{ Command = 'Test-Action1AutomationSchedule'; Parameter = 'Schedule'; Field = 'retry_minutes' }
            @{ Command = 'Test-Action1AutomationAction'; Parameter = 'Action'; Field = 'name' }
            @{ Command = 'Test-Action1AutomationActionFilter'; Parameter = 'Filter'; Field = 'name' }
        ) {
            param($Command, $Parameter, $Field)
            $inputObject = $validationConfig
            if ($Parameter -eq 'Action') { $inputObject = $validationConfig.actions[0] }
            if ($Parameter -eq 'Filter') { $inputObject = $validationConfig.actions[0].params.filters[0] }
            $arguments = @{ $Parameter = $inputObject }
            if ($Parameter -in @('Configuration', 'Schedule')) { $arguments.Operation = 'Schedule' }
            $result = @(& $Command @arguments)
            $result.Count | Should Be 1
            ($result[0] -is [bool]) | Should Be $true
            $result[0] | Should Be $true
            $inputObject.$Field = 42
            { & $Command @arguments } | Should Throw 'JSON type string'
        }

        It 'returns exactly one Boolean for all four validators with API <Version> objects' -TestCases @(
            @{ Version = '3.0' }
            @{ Version = '4.0' }
        ) {
            param($Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            if ($Version -eq '3.0') {
                foreach ($name in @('id', 'type', 'organization_id')) {
                    $validationConfig.PSObject.Properties.Remove($name)
                }
            }
            foreach ($asDictionary in @($false, $true)) {
                $config = $validationConfig
                if ($asDictionary) {
                    $config = @{}
                    foreach ($property in $validationConfig.PSObject.Properties) {
                        $config[$property.Name] = $property.Value
                    }
                }
                $action = $config.actions[0]
                $results = @(
                    Test-Action1AutomationConfiguration -Configuration $config -Operation Schedule -ErrorAction SilentlyContinue
                    Test-Action1AutomationSchedule -Schedule $config -Operation Schedule -ErrorAction SilentlyContinue
                    Test-Action1AutomationAction -Action $action -ErrorAction SilentlyContinue
                    Test-Action1AutomationActionFilter -Filter $action.params.filters[0] -ErrorAction SilentlyContinue
                )
                $results.Count | Should Be 4
                foreach ($result in $results) {
                    ($result -is [bool]) | Should Be $true
                    $result | Should Be $true
                }
            }
        }

        It 'rejects non-string action field <FieldPath> and propagates failure to the configuration' -TestCases @(
            foreach ($fieldPath in @(
                'id', 'name', 'template_id', 'params.display_summary', 'params.scope',
                'params.require_update_approval', 'params.automatic_approve_updates',
                'params.run_script_id', 'params.run_script_text', 'params.run_script_file_name',
                'params.run_script_language', 'params.platform', 'params.condition_script_text',
                'params.condition_script_file_name', 'params.condition_script_language',
                'params.reboot_exit_codes', 'params.reboot_options.auto_reboot',
                'params.reboot_options.show_message', 'params.reboot_options.message_text'
            )) { @{ FieldPath = $fieldPath } }
        ) {
            param($FieldPath)
            $action = $validationConfig.actions[0]
            $parts = $FieldPath.Split('.')
            $parent = $action
            for ($index = 0; $index -lt ($parts.Count - 1); $index++) {
                $parent = $parent.($parts[$index])
            }
            foreach ($wrongValue in @($null, 42, [long]42, 4.2, $true, @('text'), @{ key = 'text' })) {
                $parent.($parts[-1]) = $wrongValue
                $before = $validationConfig | ConvertTo-Json -Depth 20 -Compress
                { Test-Action1AutomationAction -Action $action -ErrorAction Stop } | Should Throw
                { Test-Action1AutomationConfiguration -Configuration $validationConfig `
                    -Operation Schedule -ErrorAction Stop } | Should Throw
                $validationConfig | ConvertTo-Json -Depth 20 -Compress | Should BeExactly $before
            }
        }

        It 'rejects non-string configuration field <Field>' -TestCases @(
            @{ Field = 'id' }
            @{ Field = 'type' }
            @{ Field = 'organization_id' }
            @{ Field = 'name' }
            @{ Field = 'retry_minutes' }
            @{ Field = 'settings' }
            @{ Field = 'settings_timezone' }
        ) {
            param($Field)
            foreach ($wrongValue in @($null, 42, $true, @('text'), @{ key = 'text' })) {
                $validationConfig.$Field = $wrongValue
                { Test-Action1AutomationConfiguration -Configuration $validationConfig `
                    -Operation Schedule -ErrorAction Stop } | Should Throw
            }
        }

        It 'requires integer JSON values for <FieldPath>' -TestCases @(
            @{ FieldPath = 'automatic_install_delay_days' }
            @{ FieldPath = 'reboot_options.timeout' }
        ) {
            param($FieldPath)
            $parent = $validationConfig.actions[0].params
            $field = $FieldPath
            if ($FieldPath -eq 'reboot_options.timeout') {
                $parent = $parent.reboot_options
                $field = 'timeout'
            }
            foreach ($wrongValue in @($null, '240', 2.4, $false, @(240), @{ value = 240 })) {
                $parent.$field = $wrongValue
                { Test-Action1AutomationAction -Action $validationConfig.actions[0] -ErrorAction Stop } | Should Throw
            }
            foreach ($integer in @(0, [long]240)) {
                $parent.$field = $integer
                Test-Action1AutomationAction -Action $validationConfig.actions[0] -ErrorAction SilentlyContinue | Should Be $true
            }
        }

        It 'requires arrays of correctly typed nested objects in <Field>' -TestCases @(
            @{ Field = 'filters' }
            @{ Field = 'packages' }
            @{ Field = 'excluded_updates' }
            @{ Field = 'run_script_params' }
        ) {
            param($Field)
            $action = $validationConfig.actions[0]
            foreach ($wrongValue in @($null, 'text', 42, @{}, @($null), @(42), @('text'))) {
                $action.params.$Field = $wrongValue
                { Test-Action1AutomationAction -Action $action -ErrorAction Stop } | Should Throw
            }
            $action.params.$Field = @()
            Test-Action1AutomationAction -Action $action -ErrorAction SilentlyContinue | Should Be $true
        }

        It 'requires string package versions and script argument name/type/value fields' {
            $action = $validationConfig.actions[0]
            foreach ($selection in @($action.params.packages[0], $action.params.excluded_updates[0])) {
                $property = @($selection.PSObject.Properties)[0]
                $original = $property.Value
                foreach ($wrongValue in @($null, 42, $false, @('text'), @{})) {
                    $property.Value = $wrongValue
                    { Test-Action1AutomationAction -Action $action -ErrorAction Stop } | Should Throw
                }
                $property.Value = $original
            }
            $argument = $action.params.run_script_params[0]
            foreach ($field in @('name', 'type', 'value')) {
                $original = $argument.$field
                foreach ($wrongValue in @($null, 0, $false, @('text'), @{})) {
                    $argument.$field = $wrongValue
                    { Test-Action1AutomationAction -Action $action -ErrorAction Stop } | Should Throw
                    { New-Action1AutomationRunScriptAction -Name Invalid  `
                            -ScriptId synthetic_script -ScriptParameters @($argument) -ErrorAction Stop } | Should Throw
                }
                $argument.PSObject.Properties.Remove($field)
                { Test-Action1AutomationAction -Action $action -ErrorAction Stop } | Should Throw
                $argument | Add-Member -NotePropertyName $field -NotePropertyValue $original
            }
        }

        It 'rejects malformed filters directly and through action/configuration validation' {
            $filter = $validationConfig.actions[0].params.filters[0]
            foreach ($field in @('name', 'operator', 'values')) {
                $original = $filter.$field
                foreach ($wrongValue in @($null, 42, $false, @{})) {
                    $filter.$field = $wrongValue
                    { Test-Action1AutomationActionFilter -Filter $filter -ErrorAction Stop } | Should Throw
                    { Test-Action1AutomationAction -Action $validationConfig.actions[0] -ErrorAction Stop } | Should Throw
                    { Test-Action1AutomationConfiguration -Configuration $validationConfig `
                        -Operation Schedule -ErrorAction Stop } | Should Throw
                }
                $filter.$field = $original
            }
            foreach ($wrongValue in @(@(42), @($false), @($null), 'Applications', @())) {
                $filter.values = $wrongValue
                { Test-Action1AutomationActionFilter -Filter $filter -ErrorAction Stop } | Should Throw
            }
        }

        It 'throws for null, scalar, array, and incomplete object input to <Command>' -TestCases @(
            @{ Command = 'Test-Action1AutomationConfiguration'; Parameter = 'Configuration' }
            @{ Command = 'Test-Action1AutomationSchedule'; Parameter = 'Schedule' }
            @{ Command = 'Test-Action1AutomationAction'; Parameter = 'Action' }
            @{ Command = 'Test-Action1AutomationActionFilter'; Parameter = 'Filter' }
        ) {
            param($Command, $Parameter)
            (Get-Command $Command).Parameters.ContainsKey('ThrowOnInvalid') | Should Be $false
            foreach ($inputValue in @($null, '', 'text', 42, @(), @(@{}), @{}, [pscustomobject]@{})) {
                $arguments = @{ $Parameter = $inputValue; ErrorAction = 'Stop' }
                if ($Parameter -in @('Configuration', 'Schedule')) { $arguments.Operation = 'Schedule' }
                { & $Command @arguments } | Should Throw
            }
        }

        It 'propagates an exception from <Child> through <Parent>' -TestCases @(
            @{ Parent = 'Test-Action1AutomationConfiguration'; Child = 'Test-Action1AutomationAction' }
            @{ Parent = 'Test-Action1AutomationConfiguration'; Child = 'Test-Action1AutomationSchedule' }
            @{ Parent = 'Test-Action1AutomationAction'; Child = 'Test-Action1AutomationActionFilter' }
        ) {
            param($Parent, $Child)
            $script:forcedInvalidValidator = $Child
            Mock -CommandName $Child -MockWith { throw 'Synthetic validation failure.' } `
                -ParameterFilter $script:validationFailureFilters[$Child]
            $arguments = @{ Action = $validationConfig.actions[0] }
            if ($Parent -eq 'Test-Action1AutomationConfiguration') {
                $arguments = @{ Configuration = $validationConfig; Operation = 'Schedule' }
            }
            { & $Parent @arguments -ErrorAction Stop } | Should Throw 'Synthetic validation failure.'
            Assert-MockCalled -CommandName $Child -Times 1 -Exactly -Scope It
        }

        It 'stops <Command> when its validator throws' -TestCases @(
            @{
                Command = 'New-Action1AutomationRebootAction'; Validator = 'Test-Action1AutomationAction'
                Arguments = @{ Name = 'Invalid'; RebootOptions = @{ auto_reboot = 'yes' } }
            }
            @{
                Command = 'New-Action1AutomationActionFilter'; Validator = 'Test-Action1AutomationActionFilter'
                Arguments = @{ Name = 'update_names'; Values = @('example'); Operator = 'include' }
            }
            @{
                Command = 'New-Action1AutomationConfiguration'; Validator = 'Test-Action1AutomationConfiguration'
                Arguments = @{
                    Name = 'Invalid'
                    Schedule = [pscustomobject]@{
                        retry_minutes = '60'; settings = 'DISABLED'; settings_timezone = 'UTC'
                    }
                }
            }
            @{
                Command = 'New-Action1AutomationSchedule'; Validator = 'Test-Action1AutomationSchedule'
                Arguments = @{ Disabled = $true; RetryMinutes = 60 }
            }
            @{
                Command = 'New-Action1AutomationSchedule'; Validator = 'Test-Action1AutomationSchedule'
                Arguments = @{ RunNow = $true; RetryMinutes = 60 }
            }
        ) {
            param($Command, $Validator, $Arguments)
            $script:forcedInvalidValidator = $Validator
            Mock -CommandName $Validator -MockWith { throw 'Synthetic validation failure.' } `
                -ParameterFilter $script:validationFailureFilters[$Validator]
            $builderArguments = $Arguments.Clone()
            if ($Command -eq 'New-Action1AutomationConfiguration') {
                $builderArguments.Actions = @($validationConfig.actions[0])
            }
            { & $Command @builderArguments -ErrorAction Stop } | Should Throw 'Invalid'
            Assert-MockCalled -CommandName $Validator -Times 1 -Exactly -Scope It
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'enforces RunNow string types including retry_minutes for API <Version>' -TestCases @(
            @{ Version = '3.0' }
            @{ Version = '4.0' }
        ) {
            param($Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $schedule = @{ retry_minutes = '60' }
            if ($Version -eq '4.0') { $schedule.start_time = '2026-12-21_12-00-00' }
            Test-Action1AutomationSchedule -Schedule $schedule -Operation RunNow -ErrorAction SilentlyContinue | Should Be $true
            foreach ($wrongValue in @($null, 60, [long]60, 6.0, $true, @('60'), @{})) {
                $schedule.retry_minutes = $wrongValue
                { Test-Action1AutomationSchedule -Schedule $schedule -Operation RunNow -ErrorAction Stop } | Should Throw
            }
            if ($Version -eq '4.0') {
                $schedule.retry_minutes = '60'
                $schedule.start_time = 20261221
                { Test-Action1AutomationSchedule -Schedule $schedule -Operation RunNow -ErrorAction Stop } | Should Throw
            }
        }

        It 'retains unknown extensions while checking known fields without input mutation' {
            $action = $validationConfig.actions[0]
            $action.params | Add-Member -NotePropertyName future_option -NotePropertyValue @{ flag = 1 }
            $action.params.reboot_options | Add-Member -NotePropertyName future_option -NotePropertyValue 1
            $before = $validationConfig | ConvertTo-Json -Depth 20 -Compress
            Test-Action1AutomationConfiguration -Configuration $validationConfig `
                -Operation Schedule -ErrorAction SilentlyContinue | Should Be $true
            $validationConfig | ConvertTo-Json -Depth 20 -Compress | Should BeExactly $before
        }

        It 'stops <Command> before signing or network requests on nested type errors in API <Version>' `
            -TestCases @(
                foreach ($version in @('3.0', '4.0')) {
                    foreach ($command in @('Start-Action1Automation', 'New-Action1Automation', 'Update-Action1Automation')) {
                        @{ Command = $command; Version = $version }
                    }
                }
            ) {
            param($Command, $Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $validationConfig.actions[0].params.run_script_id = 42
            $arguments = @{
                AutomationConfiguration = $validationConfig; Endpoints = @()
                Force = $true; ErrorAction = 'Stop'
            }
            if ($Command -eq 'Update-Action1Automation') { $arguments.AutomationId = 'synthetic_schedule' }
            { & $Command @arguments } | Should Throw 'configuration'
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }
    }
}
