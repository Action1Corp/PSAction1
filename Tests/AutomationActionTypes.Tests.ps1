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
    Describe 'Typed automation actions' {
        BeforeEach {
            $script:Action1_BaseURI = ''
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
            $actions = @(New-Action1AutomationAction -Name 'Synthetic action' `
                -ActionType $ActionType -ActionId 'existing_action' @Arguments)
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
                    $action = New-Action1AutomationAction -Name Packages `
                        -ActionType $actionType -Packages $packages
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
            $action = New-Action1AutomationAction -Name Updates -ActionType $ActionType `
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

            $action = New-Action1AutomationAction -Name Updates -ActionType $ActionType `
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
            $action = New-Action1AutomationAction -Name 'Library script' `
                -ActionType runscript -ScriptId synthetic_script `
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
            $action = New-Action1AutomationAction -Name Inline -ActionType RunScript `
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

        It 'preserves empty, zero, and false scalar script argument values' {
            $action = New-Action1AutomationAction -Name Arguments -ActionType RunScript `
                -ScriptId synthetic_script -ScriptParameters @(
                    @{ name = 'Empty'; type = 'String'; value = '' }
                    @{ name = 'Zero'; type = 'Int'; value = 0 }
                    @{ name = 'False'; type = 'String'; value = $false }
                )
            $json = $action | ConvertTo-Json -Depth 20 | ConvertFrom-Json
            $json.params.run_script_params.Count | Should Be 3
            $json.params.run_script_params[0].value | Should Be ''
            $json.params.run_script_params[1].value | Should Be 0
            ($json.params.run_script_params[2].value -is [bool]) | Should Be $true
            $json.params.run_script_params[2].value | Should Be $false
        }

        It 'supplies fresh empty script arguments and action identities on each build' {
            Push-Location $TestDrive
            try {
                $first = New-Action1AutomationAction -Name Script `
                    -ActionType RunScript -ScriptId synthetic_script
                $first.params.run_script_params += @{ name = 'First'; type = 'String'; value = '' }
                $second = New-Action1AutomationAction -Name Script `
                    -ActionType RunScript -ScriptId synthetic_script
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
                $action = New-Action1AutomationAction -Name Reboot `
                    -ActionType Reboot -RebootOptions $options -DisplaySummary 'Maintenance'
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
            @{ Label = 'unknown type'; Arguments = @{ ActionType = 'Unknown' } }
            @{ Label = 'null type'; Arguments = @{ ActionType = $null } }
            @{ Label = 'missing packages'; Arguments = @{ ActionType = 'DeploySoftware' } }
            @{ Label = 'missing uninstall selection'; Arguments = @{ ActionType = 'UninstallSoftware' } }
            @{ Label = 'missing update scope'; Arguments = @{ ActionType = 'DeployUpdate' } }
            @{ Label = 'missing ring scope'; Arguments = @{ ActionType = 'UpdateRing' } }
            @{ Label = 'missing reboot options'; Arguments = @{ ActionType = 'Reboot' } }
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
            @{ Label = 'negative installation delay'; Arguments = @{ ActionType = 'UpdateRing'; AutomaticInstallDelayDays = -1 } }
            @{ Label = 'missing script source'; Arguments = @{ ActionType = 'RunScript' } }
            @{ Label = 'both script sources'; Arguments = @{ ActionType = 'RunScript'; ScriptId = 'id'; ScriptText = 'exit 0' } }
            @{ Label = 'blank script ID'; Arguments = @{ ActionType = 'RunScript'; ScriptId = ' ' } }
            @{ Label = 'blank script text'; Arguments = @{ ActionType = 'RunScript'; ScriptText = ' ' } }
            @{ Label = 'inline metadata with library ID'; Arguments = @{ ActionType = 'RunScript'; ScriptId = 'id'; ScriptFileName = '' } }
            @{ Label = 'missing inline language'; Arguments = @{ ActionType = 'RunScript'; ScriptText = 'exit 0'; Platform = 'Windows' } }
            @{ Label = 'missing inline platform'; Arguments = @{ ActionType = 'RunScript'; ScriptText = 'exit 0'; ScriptLanguage = 'PowerShell' } }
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
            { New-Action1AutomationAction @invalidArguments } | Should Throw
        }

        It 'keeps the existing raw interface permissive for known and future templates' {
            foreach ($templateId in @(
                'deploy_package', 'deploy_update', 'run_script', 'reboot',
                'uninstall_program', 'update_ring', 'future_template'
            )) {
                $action = New-Action1AutomationAction -Name Raw `
                    -TemplateId $templateId -Parameters @{} -ActionId 'legacy_action'
                $action.template_id | Should Be $templateId
                $action.id | Should Be 'legacy_action'
                $action.params.reboot_options | Should BeNullOrEmpty
            }
            $options = @{ custom = @('preserve') }
            $action = New-Action1AutomationAction -Name Raw -TemplateId future_template `
                -Parameters @{ extension = $options }
            [object]::ReferenceEquals($action.params.extension, $options) | Should Be $true
        }

        It 'uses typed actions in ordered run-now and scheduled configurations for <Version>' -TestCases @(
            @{ Version = '3.0' }
            @{ Version = '4.0' }
        ) {
            param($Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $actions = @(
                New-Action1AutomationAction -Name Prepare -ActionType RunScript -ScriptId synthetic_script
                New-Action1AutomationAction -Name Ring -ActionType UpdateRing `
                    -Scope MatchingFilters -Filters @(@{
                        name = 'update_sources'; values = @('Applications'); operator = 'include'
                    }) -RequireUpdateApproval $true -AutomaticApproveUpdates $false
                New-Action1AutomationAction -Name Deploy -ActionType DeploySoftware `
                    -Packages @(@{ synthetic_package = '1' })
                New-Action1AutomationAction -Name Update -ActionType DeployUpdate `
                    -Scope MatchingFilters -Filters @(@{
                        name = 'update_types'; values = @('Security Updates'); operator = 'include'
                    })
                New-Action1AutomationAction -Name Uninstall -ActionType UninstallSoftware `
                    -Packages @(@{ other_package = '*' })
                New-Action1AutomationAction -Name Reboot -ActionType Reboot `
                    -RebootOptions @{ auto_reboot = 'yes' }
            )
            $common = @{
                Name = 'Synthetic configuration'
                Actions = $actions
                Endpoints = @(New-Action1AutomationEndpoints -Id synthetic_group -Type EndpointGroup)
            }
            if ($Version -eq '4.0') {
                $common.OrganizationId = '11111111-1111-1111-1111-111111111111'
            }
            $runNow = New-Action1AutomationConfiguration @common -RetryMinutes 60
            $scheduled = New-Action1AutomationConfiguration @common `
                -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 60)
            foreach ($body in @($runNow, $scheduled)) {
                $json = $body | ConvertTo-Json -Depth 30 | ConvertFrom-Json
                $config = $json
                if ($Version -eq '4.0') { $config = $json.configuration }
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

        It 'exports the existing command with Raw and Typed binding and no pipeline input' {
            $command = Get-Command New-Action1AutomationAction -Module PSAction1
            $command.DefaultParameterSet | Should Be 'Raw'
            ($command.ParameterSets.Name | Sort-Object) -join ',' | Should Be 'Raw,Typed'
            $command.Parameters['ActionType'].ParameterSets['Typed'].IsMandatory | Should Be $true
            $command.Parameters['TemplateId'].ParameterSets['Raw'].IsMandatory | Should Be $true
            $command.Parameters['Parameters'].ParameterSets['Raw'].IsMandatory | Should Be $true
            foreach ($parameterName in @('Name', 'ActionId', 'TemplateId', 'Parameters', 'ActionType')) {
                foreach ($metadata in $command.Parameters[$parameterName].ParameterSets.Values) {
                    $metadata.ValueFromPipeline | Should Be $false
                    $metadata.ValueFromPipelineByPropertyName | Should Be $false
                }
            }
            $exports = (Get-Module PSAction1).ExportedCommands
            $exports.ContainsKey('ConvertTo-Action1AutomationActionParameters') | Should Be $false
        }

        It 'executes all action help examples with synthetic sources and mocked getters' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:Action1_Default_Org_Id = '11111111-1111-1111-1111-111111111111'
            $script:helpSource = [pscustomobject]@{
                id = 'synthetic_schedule'
                type = 'AutomationSchedule'
                configuration = [pscustomobject]@{
                    id = '22222222-2222-2222-2222-222222222222'
                    type = 'AutomationScheduleConfiguration'
                    organization_id = $script:Action1_Default_Org_Id
                    name = 'Synthetic source'
                    retry_minutes = '60'
                    settings = 'DISABLED'
                    settings_timezone = 'UTC'
                    actions = @(
                        New-Action1AutomationAction -Name Source -ActionType RunScript `
                            -ScriptId synthetic_script
                        New-Action1AutomationAction -Name Software -ActionType DeploySoftware `
                            -Packages @(@{ synthetic_package = '1.0' })
                    )
                }
                endpoints = @(New-Action1AutomationEndpoints -Id synthetic_group -Type EndpointGroup)
            }
            Mock Get-Action1Endpoints {
                [pscustomobject]@{ id = '33333333-3333-3333-3333-333333333333' }
            }
            Mock Get-Action1Automations { [pscustomobject]@{ id = 'synthetic_schedule' } }
            Mock Get-Action1Automation { $script:helpSource }
            $helpPath = Join-Path $script:ModuleRoot `
                'docs\help\automation\New-Action1AutomationAction.md'
            $help = Get-Content -LiteralPath $helpPath -Raw -Encoding UTF8
            $examples = (($help -split '## EXAMPLES', 2)[1] -split '## PARAMETERS', 2)[0]
            $blocks = [regex]::Matches($examples, '(?ms)^```powershell\r?\n(.*?)^```')
            $blocks.Count | Should Be 6
            foreach ($block in $blocks) {
                . ([scriptblock]::Create($block.Groups[1].Value))
            }
            $deployAction.params.packages[0].synthetic_package | Should Be '1.0'
            $uninstallAction.params.packages[0].synthetic_package | Should Be '*'
            $rebootAction.template_id | Should Be 'reboot'
            $ringConfiguration.configuration.actions.Count | Should Be 2
            $ringConfiguration.configuration.actions[0].template_id | Should Be 'run_script'
            $ringConfiguration.configuration.actions[1].template_id | Should Be 'update_ring'
            $ringConfiguration.configuration.actions[1].params.automatic_install_delay_days |
                Should Be 0
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
        }
    }
}
