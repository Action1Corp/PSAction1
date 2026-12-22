# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4. All selections and identities are synthetic.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

InModuleScope PSAction1 {
    Describe 'Dedicated automation action builders' {
        BeforeEach {
            $script:Action1_BaseURI = ''
            $script:Action1_Default_Org_Id = '11111111-1111-1111-1111-111111111111'
            $script:Action1_DebugEnabled = $false
            Mock Invoke-Action1ApiRequest { throw 'Action builders must not call the API.' }
            Mock Invoke-WebRequest { throw 'Action builders must not call the network.' }
            Mock New-Action1Signature { throw 'Action builders must not sign requests.' }
        }

        It 'maps <ActionType> to <TemplateId> without a configured region' -TestCases @(
            @{
                ActionType = 'DeploySoftware'; TemplateId = 'deploy_package'
                Arguments = @{ Packages = @(@{ synthetic_package = '1.2.3' }) }
            }
            @{
                ActionType = 'DeployUpdate'; TemplateId = 'deploy_update'
                Arguments = @{
                    Scope = 'MatchingFilters'
                    Filters = @(@{ name = 'update_sources'; values = @('Applications'); operator = 'include' })
                }
            }
            @{
                ActionType = 'RunScript'; TemplateId = 'run_script'
                Arguments = @{ ScriptId = 'synthetic_script' }
            }
            @{
                ActionType = 'Reboot'; TemplateId = 'reboot'
                Arguments = @{ RebootOptions = @{ auto_reboot = 'yes' } }
            }
            @{
                ActionType = 'UninstallSoftware'; TemplateId = 'uninstall_program'
                Arguments = @{ Packages = @(@{ synthetic_package = '*' }) }
            }
            @{
                ActionType = 'UpdateRing'; TemplateId = 'update_ring'
                Arguments = @{
                    Scope = 'MatchingFilters'
                    Filters = @(@{ name = 'update_types'; values = @('Security Updates'); operator = 'include' })
                }
            }
        ) {
            param($ActionType, $TemplateId, $Arguments)
            $actions = @(& "New-Action1Automation${ActionType}Action" -Name 'Synthetic action' `
                -ActionId 'existing_action' @Arguments)
            $actions.Count | Should Be 1
            $action = $actions[0]
            ($action -is [PSCustomObject]) | Should Be $true
            $action.name | Should Be 'Synthetic action'
            $action.template_id | Should Be $TemplateId
            $action.id | Should Be 'existing_action'
            ($action.PSObject.Properties.Name | Sort-Object) -join ',' |
                Should Be 'id,name,params,template_id'
            $action.params.automatic_approve_updates | Should BeNullOrEmpty
            $action.params.display_summary | Should BeNullOrEmpty
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
        }

        It 'preserves single and multiple package selections as JSON arrays' {
            foreach ($actionType in @('DeploySoftware', 'UninstallSoftware')) {
                foreach ($count in @(1, 2)) {
                    $packages = @(@{ synthetic_package = '*' })
                    if ($count -eq 2) { $packages += [pscustomobject]@{ other_package = 'Latest' } }
                    $action = & "New-Action1Automation${actionType}Action" -Name Packages `
                         -Packages $packages
                    $json = $action | ConvertTo-Json -Depth 20 | ConvertFrom-Json
                    ($json.params.packages -is [array]) | Should Be $true
                    $json.params.packages.Count | Should Be $count
                    $json.params.packages[0].synthetic_package | Should Be '*'
                    if ($count -eq 2) {
                        $json.params.packages[1].other_package | Should Be 'Latest'
                    }
                    $packages[0].synthetic_package | Should Be '*'
                }
            }
        }

        It 'serializes update settings and filters for <ActionType>' -TestCases @(
            @{ ActionType = 'DeployUpdate' }
            @{ ActionType = 'UpdateRing' }
        ) {
            param($ActionType)
            $filter = New-Action1AutomationActionFilter -Name update_names `
                -Values '*synthetic*' -Operator include
            $action = & "New-Action1Automation${ActionType}Action" -Name Updates `
                -Scope matchingfilters -Filters @($filter) `
                -ExcludedUpdates @(@{ synthetic_package = 'Latest' }) `
                -RequireUpdateApproval $false -AutomaticApproveUpdates $true `
                -AutomaticInstallDelayDays 0 -DisplaySummary '' `
                -RebootOptions @{ auto_reboot = 'no' }
            $json = $action | ConvertTo-Json -Depth 20 | ConvertFrom-Json
            $json.params.scope | Should Be 'MatchingFilters'
            ($json.params.filters -is [array]) | Should Be $true
            ($json.params.filters[0].values -is [array]) | Should Be $true
            $json.params.filters[0].values[0] | Should Be '*synthetic*'
            $json.params.filters[0].operator | Should Be 'include'
            ($json.params.excluded_updates -is [array]) | Should Be $true
            $json.params.excluded_updates[0].synthetic_package | Should Be 'Latest'
            $json.params.require_update_approval | Should Be 'no'
            $json.params.automatic_approve_updates | Should Be 'yes'
            ($json.params.automatic_install_delay_days -is [int]) | Should Be $true
            $json.params.automatic_install_delay_days | Should Be 0
            $json.params.PSObject.Properties.Name -contains 'display_summary' | Should Be $true
            $json.params.reboot_options.auto_reboot | Should Be 'no'

            $action = & "New-Action1Automation${ActionType}Action" -Name Updates `
                -Scope MatchingFilters -Filters @($filter) `
                -RequireUpdateApproval $true -AutomaticApproveUpdates $false `
                -ExcludedUpdates @()
            $action.params.require_update_approval | Should Be 'yes'
            $action.params.automatic_approve_updates | Should Be 'no'
            ($action.params.excluded_updates -is [array]) | Should Be $true
            $action.params.excluded_updates.Count | Should Be 0
            $action.params.PSObject.Properties.Name -contains 'automatic_install_delay_days' |
                Should Be $false
            $action.params.PSObject.Properties.Name -contains 'reboot_options' | Should Be $false
        }

        It 'builds a library script with invocation values and a condition script' {
            $arguments = @(@{ name = 'Force'; type = 'String'; value = 'No' })
            $action = New-Action1AutomationRunScriptAction -Name 'Library script' `
                 -ScriptId synthetic_script `
                -ScriptParameters $arguments -ConditionScriptText 'exit 0' `
                -ConditionScriptFileName '' -ConditionScriptLanguage powershell `
                -RebootExitCodes '' -DisplaySummary 'Synthetic summary' `
                -RebootOptions @{ auto_reboot = 'no' }
            $json = $action | ConvertTo-Json -Depth 20 | ConvertFrom-Json
            $json.template_id | Should Be 'run_script'
            $json.params.run_script_id | Should Be 'synthetic_script'
            ($json.params.run_script_params -is [array]) | Should Be $true
            $json.params.run_script_params[0].name | Should Be 'Force'
            $json.params.run_script_params[0].type | Should Be 'String'
            $json.params.run_script_params[0].value | Should Be 'No'
            $json.params.condition_script_text | Should Be 'exit 0'
            $json.params.condition_script_language | Should BeExactly 'PowerShell'
            $json.params.condition_script_file_name | Should Be ''
            $json.params.display_summary | Should Be 'Synthetic summary'
            $json.params.reboot_exit_codes | Should Be ''
            $json.params.PSObject.Properties.Name -contains 'run_script_text' | Should Be $false
            $arguments[0].value | Should Be 'No'
        }

        It 'builds inline <Platform> scripts with <Language>' -TestCases @(
            @{ Platform = 'windows'; Language = 'powershell'; ExpectedLanguage = 'PowerShell' }
            @{ Platform = 'Windows'; Language = 'Command'; ExpectedLanguage = 'Command' }
            @{ Platform = 'linux'; Language = 'bash'; ExpectedLanguage = 'Bash' }
            @{ Platform = 'Mac'; Language = 'Bash'; ExpectedLanguage = 'Bash' }
        ) {
            param($Platform, $Language, $ExpectedLanguage)
            $action = New-Action1AutomationRunScriptAction -Name Inline `
                -ScriptText 'synthetic script text' -ScriptFileName '' `
                -ScriptLanguage $Language -Platform $Platform -ScriptParameters @()
            $action.params.run_script_text | Should Be 'synthetic script text'
            $action.params.run_script_file_name | Should Be ''
            $action.params.run_script_language | Should BeExactly $ExpectedLanguage
            $action.params.platform | Should BeExactly @{
                windows = 'Windows'; linux = 'Linux'; Mac = 'Mac'
            }[$Platform]
            ($action.params.run_script_params -is [array]) | Should Be $true
            $action.params.run_script_params.Count | Should Be 0
            $action.params.PSObject.Properties.Name -contains 'run_script_id' | Should Be $false
        }

        It 'preserves empty and numeric text script argument values as strings' {
            $action = New-Action1AutomationRunScriptAction -Name Arguments `
                -ScriptId synthetic_script -ScriptParameters @(
                    @{ name = 'Empty'; type = 'String'; value = '' }
                    @{ name = 'Zero'; type = 'Int'; value = '0' }
                    @{ name = 'False'; type = 'String'; value = 'false' }
                )
            $json = $action | ConvertTo-Json -Depth 20 | ConvertFrom-Json
            $json.params.run_script_params.Count | Should Be 3
            $json.params.run_script_params[0].value | Should Be ''
            $json.params.run_script_params[1].value | Should BeExactly '0'
            ($json.params.run_script_params[1].value -is [string]) | Should Be $true
            $json.params.run_script_params[2].value | Should BeExactly 'false'
            ($json.params.run_script_params[2].value -is [string]) | Should Be $true
        }

        It 'supplies fresh empty script arguments and action identities on each build' {
            Push-Location $TestDrive
            try {
                $first = New-Action1AutomationRunScriptAction -Name Script `
                     -ScriptId synthetic_script
                $first.params.run_script_params += @{ name = 'First'; type = 'String'; value = '' }
                $second = New-Action1AutomationRunScriptAction -Name Script `
                     -ScriptId synthetic_script
                $second.params.run_script_params.Count | Should Be 0
                (Test-Guid $first.id) | Should Be $true
                (Test-Guid $second.id) | Should Be $true
                $first.id | Should Not Be $second.id
            }
            finally { Pop-Location }
        }

        It 'copies and normalizes reboot options without mutating caller data' {
            foreach ($options in @(
                @{ auto_reboot = 'YES'; show_message = 'YES'; message_text = 'Save work.'; timeout = 240 }
                [pscustomobject]@{
                    auto_reboot = 'YES'; show_message = 'YES'; message_text = 'Save work.'; timeout = 240
                }
            )) {
                $action = New-Action1AutomationRebootAction -Name Reboot `
                     -RebootOptions $options -DisplaySummary 'Maintenance'
                $action.params.reboot_options.auto_reboot | Should BeExactly 'yes'
                $action.params.reboot_options.show_message | Should BeExactly 'yes'
                $action.params.reboot_options.message_text | Should Be 'Save work.'
                $action.params.reboot_options.timeout | Should Be 240
                $options.auto_reboot | Should BeExactly 'YES'
                $action.params.reboot_options.message_text = 'Changed output'
                $options.message_text | Should Be 'Save work.'
            }
        }

        It 'rejects invalid typed arguments: <Label>' -TestCases @(
            @{ Label = 'empty package list'; Arguments = @{ ActionType = 'DeploySoftware'; Packages = @() } }
            @{ Label = 'null package'; Arguments = @{ ActionType = 'DeploySoftware'; Packages = @($null) } }
            @{ Label = 'scalar package'; Arguments = @{ ActionType = 'DeploySoftware'; Packages = @('id') } }
            @{ Label = 'empty package object'; Arguments = @{ ActionType = 'DeploySoftware'; Packages = @(@{}) } }
            @{ Label = 'multiple IDs per entry'; Arguments = @{ ActionType = 'DeploySoftware'; Packages = @(@{ one = '1'; two = '2' }) } }
            @{ Label = 'empty package ID'; Arguments = @{ ActionType = 'DeploySoftware'; Packages = @(@{ ' ' = '1' }) } }
            @{ Label = 'empty version'; Arguments = @{ ActionType = 'DeploySoftware'; Packages = @(@{ id = '' }) } }
            @{ Label = 'numeric version'; Arguments = @{ ActionType = 'DeploySoftware'; Packages = @(@{ id = 1 }) } }
            @{ Label = 'wrong-type parameter'; Arguments = @{ ActionType = 'Reboot'; RebootOptions = @{ auto_reboot = 'yes' }; Packages = @(@{ id = '1' }) } }
            @{ Label = 'explicit false still invalid'; Arguments = @{ ActionType = 'RunScript'; ScriptId = 'id'; AutomaticApproveUpdates = $false } }
            @{ Label = 'missing filters'; Arguments = @{ ActionType = 'UpdateRing'; Scope = 'MatchingFilters' } }
            @{ Label = 'empty filters'; Arguments = @{ ActionType = 'DeployUpdate'; Scope = 'MatchingFilters'; Filters = @() } }
            @{ Label = 'malformed filter'; Arguments = @{ ActionType = 'UpdateRing'; Scope = 'MatchingFilters'; Filters = @(@{ name = 'update_types'; values = @('Security Updates'); operator = 'equals' }) } }
            @{ Label = 'invalid excluded update'; Arguments = @{ ActionType = 'UpdateRing'; Scope = 'MatchingFilters'; Filters = @(@{ name = 'update_types'; values = @('Security Updates'); operator = 'include' }); ExcludedUpdates = @(@{ id = $null }) } }
            @{ Label = 'negative installation delay'; Arguments = @{ ActionType = 'UpdateRing'; Scope = 'All'; AutomaticInstallDelayDays = -1 } }
            @{ Label = 'both script sources'; Arguments = @{ ActionType = 'RunScript'; ScriptId = 'id'; ScriptText = 'exit 0' } }
            @{ Label = 'blank script ID'; Arguments = @{ ActionType = 'RunScript'; ScriptId = ' ' } }
            @{ Label = 'blank script text'; Arguments = @{ ActionType = 'RunScript'; ScriptText = ' ' } }
            @{ Label = 'inline metadata with library ID'; Arguments = @{ ActionType = 'RunScript'; ScriptId = 'id'; ScriptFileName = '' } }
            @{ Label = 'Windows with Bash'; Arguments = @{ ActionType = 'RunScript'; ScriptText = 'exit 0'; ScriptLanguage = 'Bash'; Platform = 'Windows' } }
            @{ Label = 'Linux with PowerShell'; Arguments = @{ ActionType = 'RunScript'; ScriptText = 'exit 0'; ScriptLanguage = 'PowerShell'; Platform = 'Linux' } }
            @{ Label = 'missing condition language'; Arguments = @{ ActionType = 'RunScript'; ScriptId = 'id'; ConditionScriptText = 'exit 0' } }
            @{ Label = 'null script argument'; Arguments = @{ ActionType = 'RunScript'; ScriptId = 'id'; ScriptParameters = @($null) } }
            @{ Label = 'missing argument name'; Arguments = @{ ActionType = 'RunScript'; ScriptId = 'id'; ScriptParameters = @(@{ type = 'String'; value = '' }) } }
            @{ Label = 'missing argument type'; Arguments = @{ ActionType = 'RunScript'; ScriptId = 'id'; ScriptParameters = @(@{ name = 'a'; value = '' }) } }
            @{ Label = 'definition instead of invocation'; Arguments = @{ ActionType = 'RunScript'; ScriptId = 'id'; ScriptParameters = @(@{ name = 'a'; type = 'String'; default = '' }) } }
            @{ Label = 'null argument value'; Arguments = @{ ActionType = 'RunScript'; ScriptId = 'id'; ScriptParameters = @(@{ name = 'a'; type = 'String'; value = $null }) } }
            @{ Label = 'object argument value'; Arguments = @{ ActionType = 'RunScript'; ScriptId = 'id'; ScriptParameters = @(@{ name = 'a'; type = 'String'; value = @{} }) } }
            @{ Label = 'JSON reboot options'; Arguments = @{ ActionType = 'Reboot'; RebootOptions = '{"auto_reboot":"yes"}' } }
            @{ Label = 'missing auto reboot'; Arguments = @{ ActionType = 'Reboot'; RebootOptions = @{} } }
            @{ Label = 'boolean auto reboot'; Arguments = @{ ActionType = 'Reboot'; RebootOptions = @{ auto_reboot = $true } } }
            @{ Label = 'invalid show message'; Arguments = @{ ActionType = 'Reboot'; RebootOptions = @{ auto_reboot = 'yes'; show_message = 'maybe' } } }
            @{ Label = 'missing message text'; Arguments = @{ ActionType = 'Reboot'; RebootOptions = @{ auto_reboot = 'yes'; show_message = 'yes'; timeout = 240 } } }
            @{ Label = 'missing message timeout'; Arguments = @{ ActionType = 'Reboot'; RebootOptions = @{ auto_reboot = 'yes'; show_message = 'yes'; message_text = 'Save.' } } }
            @{ Label = 'negative timeout'; Arguments = @{ ActionType = 'Reboot'; RebootOptions = @{ auto_reboot = 'yes'; timeout = -1 } } }
            @{ Label = 'string timeout'; Arguments = @{ ActionType = 'Reboot'; RebootOptions = @{ auto_reboot = 'yes'; timeout = '240' } } }
            @{ Label = 'mixed construction paths'; Arguments = @{ ActionType = 'RunScript'; ScriptId = 'id'; TemplateId = 'run_script'; Parameters = @{} } }
        ) {
            param($Label, $Arguments)
            $invalidArguments = $Arguments.Clone()
            $invalidArguments['Name'] = "Invalid: $Label"
            $commandName = "New-Action1Automation$($invalidArguments.ActionType)Action"
            $invalidArguments.Remove('ActionType')
            { & $commandName @invalidArguments -ErrorAction Stop } | Should Throw
        }

        It 'declares PSCustomObject action types in the configuration builder and private validator' {
            $builder = Get-Command New-Action1AutomationConfiguration -Module PSAction1
            $validator = Get-Command Test-Action1AutomationAction
            $builder.Parameters['Actions'].ParameterType | Should Be ([PSCustomObject[]])
            $validator.Parameters['Action'].ParameterType | Should Be ([PSCustomObject])
        }

        It 'preserves one PSCustomObject action and its nested data in API <Version>' -TestCases @(
            @{ Version = '3.0' }
            @{ Version = '4.0' }
        ) {
            param($Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $filter = New-Action1AutomationActionFilter -Name update_types `
                -Values 'Security Updates' -Operator include
            $action = New-Action1AutomationDeployUpdateAction -Name 'Synthetic updates' `
                -Scope MatchingFilters -Filters @($filter) `
                -RebootOptions @{ auto_reboot = 'no' }
            $sourceJson = $action | ConvertTo-Json -Depth 20 -Compress
            $configuration = New-Action1AutomationConfiguration -Name 'Synthetic configuration' `
                -Actions $action -Schedule (New-Action1AutomationSchedule -RunNow -RetryMinutes 60)
            ($configuration.actions -is [PSCustomObject[]]) | Should Be $true
            $configuration.actions.Count | Should Be 1
            [object]::ReferenceEquals($configuration.actions[0], $action) | Should Be $true
            ($action | ConvertTo-Json -Depth 20 -Compress) | Should BeExactly $sourceJson
            $json = $configuration | ConvertTo-Json -Depth 20 | ConvertFrom-Json
            ($json.actions -is [array]) | Should Be $true
            $json.actions.Count | Should Be 1
            $json.actions[0].params.filters[0].values[0] | Should Be 'Security Updates'
            $json.actions[0].params.reboot_options.auto_reboot | Should Be 'no'
            $validation = @(Test-Action1AutomationAction -Action $action)
            $validation.Count | Should Be 1
            $validation[0] | Should Be $true
        }

        It 'uses mixed PSCustomObject actions in ordered run-now and scheduled configurations for <Version>' -TestCases @(
            @{ Version = '3.0' }
            @{ Version = '4.0' }
        ) {
            param($Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            [PSCustomObject[]]$actions = @(
                New-Action1AutomationRunScriptAction -Name Prepare -ScriptId synthetic_script
                New-Action1AutomationUpdateRingAction -Name Ring `
                    -Scope MatchingFilters -Filters @(@{
                        name = 'update_sources'; values = @('Applications'); operator = 'include'
                    }) -RequireUpdateApproval $true -AutomaticApproveUpdates $false
                New-Action1AutomationDeploySoftwareAction -Name Deploy `
                    -Packages @(@{ synthetic_package = '1' })
                New-Action1AutomationDeployUpdateAction -Name Update `
                    -Scope MatchingFilters -Filters @(@{
                        name = 'update_types'; values = @('Security Updates'); operator = 'include'
                    })
                New-Action1AutomationUninstallSoftwareAction -Name Uninstall `
                    -Packages @(@{ other_package = '*' })
                New-Action1AutomationRebootAction -Name Reboot `
                    -RebootOptions @{ auto_reboot = 'yes' }
            )
            $common = @{
                Name = 'Synthetic configuration'
                Actions = $actions
            }
            $runNow = New-Action1AutomationConfiguration @common `
                -Schedule (New-Action1AutomationSchedule -RunNow -RetryMinutes 60)
            $scheduled = New-Action1AutomationConfiguration @common `
                -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 60)
            foreach ($body in @($runNow, $scheduled)) {
                ($body.actions -is [PSCustomObject[]]) | Should Be $true
                $json = $body | ConvertTo-Json -Depth 30 | ConvertFrom-Json
                $config = $json
                ($config.actions -is [array]) | Should Be $true
                $config.actions.Count | Should Be 6
                ($config.actions.template_id -join ',') | Should Be (
                    'run_script,update_ring,deploy_package,deploy_update,uninstall_program,reboot'
                )
                $config.actions[1].params.automatic_approve_updates | Should Be 'no'
                $config.PSObject.Properties.Name -contains 'template_id' | Should Be $false
                $config.PSObject.Properties.Name -contains 'action_type' | Should Be $false
                $json.PSObject.Properties.Name -contains 'signatures' | Should Be $false
            }
        }

        It 'exports <ActionType> with only its relevant parameters and mandatory inputs' -TestCases @(
            @{ ActionType = 'DeploySoftware'; Required = @('Name', 'Packages'); Dedicated = @('Packages') }
            @{ ActionType = 'DeployUpdate'; Required = @('Name', 'Scope'); Dedicated = @('Scope', 'Filters', 'ExcludedUpdates', 'RequireUpdateApproval', 'AutomaticApproveUpdates', 'AutomaticInstallDelayDays') }
            @{ ActionType = 'RunScript'; Required = @('Name', 'ScriptId'); Dedicated = @('ScriptId', 'ScriptText', 'ScriptFileName', 'ScriptLanguage', 'Platform', 'ScriptParameters', 'ConditionScriptText', 'ConditionScriptFileName', 'ConditionScriptLanguage', 'RebootExitCodes') }
            @{ ActionType = 'Reboot'; Required = @('Name', 'RebootOptions'); Dedicated = @() }
            @{ ActionType = 'UninstallSoftware'; Required = @('Name', 'Packages'); Dedicated = @('Packages') }
            @{ ActionType = 'UpdateRing'; Required = @('Name', 'Scope'); Dedicated = @('Scope', 'Filters', 'ExcludedUpdates', 'RequireUpdateApproval', 'AutomaticApproveUpdates', 'AutomaticInstallDelayDays') }
        ) {
            param($ActionType, $Required, $Dedicated)
            $command = Get-Command "New-Action1Automation${ActionType}Action" -Module PSAction1
            $command.DefaultParameterSet | Should Be $ActionType
            ($command.OutputType.Type -contains [PSCustomObject]) | Should Be $true
            $expected = @('Name', 'DisplaySummary', 'RebootOptions', 'ActionId') + $Dedicated
            foreach ($parameter in $command.Parameters.Values) {
                if ($parameter.Name -in @('ActionType', 'TemplateId', 'Parameters')) {
                    throw "Unexpected obsolete parameter: $($parameter.Name)"
                }
                foreach ($metadata in $parameter.ParameterSets.Values) {
                    $metadata.ValueFromPipeline | Should Be $false
                    $metadata.ValueFromPipelineByPropertyName | Should Be $false
                }
            }
            $actual = @($command.ParameterSets.Parameters | Where-Object {
                -not [Management.Automation.PSCmdlet]::CommonParameters.Contains($_.Name) -and
                -not [Management.Automation.PSCmdlet]::OptionalCommonParameters.Contains($_.Name)
            } | Select-Object -ExpandProperty Name -Unique)
            ($actual | Sort-Object) -join ',' | Should Be (($expected | Sort-Object) -join ',')
            foreach ($parameterName in $Required) {
                $set = $command.ParameterSets | Where-Object { $_.Name -eq $ActionType }
                ($set.Parameters | Where-Object { $_.Name -eq $parameterName }).IsMandatory | Should Be $true
            }
            if ($ActionType -eq 'RunScript') {
                ($command.ParameterSets.Name | Sort-Object) -join ',' | Should Be 'InlineScript,RunScript'
                foreach ($parameterName in @('ScriptText', 'ScriptLanguage', 'Platform')) {
                    $command.Parameters[$parameterName].ParameterSets['InlineScript'].IsMandatory | Should Be $true
                }
                $command.Parameters['ScriptId'].ParameterSets.ContainsKey('InlineScript') | Should Be $false
                $command.Parameters['ScriptText'].ParameterSets.ContainsKey('RunScript') | Should Be $false
            }
            else {
                $command.ParameterSets.Count | Should Be 1
            }
        }

        It 'retires the generic builder and keeps construction helpers private' {
            $exports = (Get-Module PSAction1).ExportedCommands
            $exports.ContainsKey('New-Action1AutomationAction') | Should Be $false
            $exports.ContainsKey('New-Action1AutomationActionObject') | Should Be $false
            $exports.ContainsKey('ConvertTo-Action1AutomationActionParameters') | Should Be $false
        }

        It 'executes every dedicated action help example with synthetic sources and mocked getters' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:Action1_Default_Org_Id = '11111111-1111-1111-1111-111111111111'
            $script:helpActions = @(
                New-Action1AutomationDeploySoftwareAction -Name Deploy -Packages @(@{ synthetic_package = '1.0' })
                New-Action1AutomationDeployUpdateAction -Name Update -Scope All
                New-Action1AutomationRunScriptAction -Name Script -ScriptId synthetic_script
                New-Action1AutomationRebootAction -Name Reboot -RebootOptions @{ auto_reboot = 'yes' }
                New-Action1AutomationUninstallSoftwareAction -Name Uninstall -Packages @(@{ synthetic_package = '*' })
                New-Action1AutomationUpdateRingAction -Name Ring -Scope All
            )
            Mock Read-Host { 'synthetic_schedule' }
            Mock Get-Action1Automations { [pscustomobject]@{ id = 'synthetic_schedule' } }
            Mock Get-Action1Automation {
                [pscustomobject]@{
                    id = 'synthetic_schedule'; type = 'AutomationSchedule'
                    configuration = [pscustomobject]@{
                        id = '22222222-2222-2222-2222-222222222222'
                        type = 'AutomationScheduleConfiguration'
                        organization_id = $script:Action1_Default_Org_Id
                        name = 'Synthetic source'; retry_minutes = '60'
                        settings = 'DISABLED'; settings_timezone = 'UTC'; actions = $script:helpActions
                    }
                }
            }
            foreach ($actionType in @('DeploySoftware', 'DeployUpdate', 'RunScript', 'Reboot', 'UninstallSoftware', 'UpdateRing')) {
                $helpPath = Join-Path $script:ModuleRoot "docs\help\automation\New-Action1Automation${actionType}Action.md"
                $help = Get-Content -LiteralPath $helpPath -Raw -Encoding UTF8
                $examples = (($help -split '## EXAMPLES', 2)[1] -split '## PARAMETERS', 2)[0]
                $blocks = [regex]::Matches($examples, '(?ms)^```powershell\r?\n(.*?)^```')
                ($blocks.Count -ge 3) | Should Be $true
                foreach ($block in $blocks) {
                    . ([scriptblock]::Create($block.Groups[1].Value))
                }
                $rebuiltAction.template_id | Should Be ($script:Action1_AutomationActionTypes[$actionType].TemplateId)
                $rebuiltAction.id | Should Not Be $sourceAction.id
                $configuration.actions.Count | Should Be 2
                $configuration.signatures | Should BeNullOrEmpty
            }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
        }
    }
}
