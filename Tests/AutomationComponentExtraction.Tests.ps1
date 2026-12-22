# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. Synthetic objects only.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

InModuleScope PSAction1 {
    $componentCommands = @(
        @{ CommandName = 'Get-Action1AutomationActions' }
        @{ CommandName = 'Get-Action1AutomationSchedule' }
    )

    Describe 'Automation component extraction' {
        BeforeEach {
            $script:Action1_BaseURI = ''
            $script:Action1_DebugEnabled = $false
            $script:componentSource = [pscustomobject]@{
                id = 'synthetic_schedule'
                type = 'AutomationSchedule'
                name = 'Stored automation'
                organization_id = '11111111-1111-1111-1111-111111111111'
                actions = @(
                    [pscustomobject]@{
                        id = 'first_action'; name = 'First'; template_id = 'future_template'
                        params = @{ values = @('first', 'second') }
                        extension = @{ enabled = $true }
                    }
                    @{
                        id = 'second_action'; name = 'Second'; template_id = 'future_template'
                        params = @{ value = 'stored' }
                    }
                )
                retry_minutes = '60'
                settings = 'DISABLED'
                settings_timezone = 'LOCALTIME'
                endpoints = @(@{ id = 'ALL'; type = 'EndpointGroup' })
                signatures = @(@{ value = 'response metadata' })
            }
            Mock Get-Action1ApiVersion { throw 'Extraction must not resolve the API version.' }
            Mock Get-Action1DefaultOrgId { throw 'The source already includes its organization.' }
            Mock Get-Action1Automation { throw 'Object extraction must not fetch an automation.' }
            Mock Invoke-Action1ApiRequest { throw 'Extraction must not call the API directly.' }
            Mock Add-Action1Signature { throw 'Extraction must not sign.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            Assert-MockCalled Get-Action1ApiVersion -Times 0 -Exactly -Scope It
            Assert-MockCalled Get-Action1DefaultOrgId -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It '<CommandName> exports the configuration getter signature' -TestCases $componentCommands {
            param($CommandName)

            $command = Get-Command $CommandName -Module PSAction1 -ErrorAction Stop
            $reference = Get-Command Get-Action1AutomationConfiguration -Module PSAction1
            $command.DefaultParameterSet | Should Be $reference.DefaultParameterSet
            ($command.ParameterSets.Name | Sort-Object) -join ',' | Should Be 'ByAutomation,ById'
            ($command.Parameters.Keys | Sort-Object) -join ',' |
                Should Be (($reference.Parameters.Keys | Sort-Object) -join ',')
            $command.OutputType[0].Type | Should Be ([PSCustomObject])
            foreach ($parameterName in @('Automation', 'AutomationId')) {
                $parameter = $command.Parameters[$parameterName]
                $expected = $reference.Parameters[$parameterName]
                $parameter.ParameterType | Should Be $expected.ParameterType
                $parameter.Aliases.Count | Should Be 0
                foreach ($setName in $expected.ParameterSets.Keys) {
                    $actualSet = $parameter.ParameterSets[$setName]
                    $expectedSet = $expected.ParameterSets[$setName]
                    $actualSet.IsMandatory | Should Be $expectedSet.IsMandatory
                    $actualSet.Position | Should Be $expectedSet.Position
                    $actualSet.ValueFromPipeline | Should Be $expectedSet.ValueFromPipeline
                    $actualSet.ValueFromPipelineByPropertyName |
                        Should Be $expectedSet.ValueFromPipelineByPropertyName
                }
            }
        }

        It '<CommandName> handles both response layouts without modifying the source' -TestCases $componentCommands {
            param($CommandName)

            foreach ($nested in @($false, $true)) {
                $source = $componentSource
                if ($nested) {
                    $configuration = Get-Action1AutomationConfiguration $componentSource
                    $source = @{
                        type = 'AutomationSchedule'; configuration = $configuration
                        actions = @(@{ id = 'wrong_root_action' })
                        retry_minutes = 'invalid_root_value'; endpoints = @()
                    }
                }
                $before = ConvertTo-Json $source -Depth 20 -Compress
                $output = @(& $CommandName -Automation $source)
                if ($CommandName -eq 'Get-Action1AutomationActions') {
                    $output.Count | Should Be 2
                    $output[0].id | Should Be 'first_action'
                    $output[1].id | Should Be 'second_action'
                    $output[0].template_id | Should Be 'future_template'
                    $output[0].extension.enabled | Should Be $true
                    ($output[0] -is [PSCustomObject]) | Should Be $true
                    ($output[1] -is [PSCustomObject]) | Should Be $true
                    ($output[0].params.values -is [array]) | Should Be $true
                    [object]::ReferenceEquals($output[0].params, $componentSource.actions[0].params) |
                        Should Be $true
                }
                else {
                    $output.Count | Should Be 1
                    ($output[0].PSObject.Properties.Name -join ',') |
                        Should Be 'retry_minutes,settings,settings_timezone'
                    $output[0].retry_minutes | Should Be '60'
                    $output[0].settings | Should Be 'DISABLED'
                    $output[0].settings_timezone | Should Be 'LOCALTIME'
                    $output[0].settings = 'Changed locally'
                }
                ConvertTo-Json $source -Depth 20 -Compress | Should Be $before
            }
            Assert-MockCalled Get-Action1Automation -Times 0 -Exactly -Scope It
        }

        It '<CommandName> processes multiple piped automations without lookups' -TestCases $componentCommands {
            param($CommandName)

            $output = @(@($componentSource, $componentSource) | & $CommandName)
            if ($CommandName -eq 'Get-Action1AutomationActions') {
                $output.Count | Should Be 4
                ($output.id -join ',') |
                    Should Be 'first_action,second_action,first_action,second_action'
            }
            else {
                $output.Count | Should Be 2
            }
            Assert-MockCalled Get-Action1Automation -Times 0 -Exactly -Scope It
        }

        It '<CommandName> fetches by ID exactly once' -TestCases $componentCommands {
            param($CommandName)

            Mock Get-Action1Automation { $script:componentSource }
            $expected = @(& $CommandName $componentSource)
            $actual = @(& $CommandName -AutomationId synthetic_schedule)
            ConvertTo-Json $actual -Depth 20 -Compress |
                Should Be (ConvertTo-Json $expected -Depth 20 -Compress)
            Assert-MockCalled Get-Action1Automation -Times 1 -Exactly -Scope It `
                -ParameterFilter { $AutomationId -eq 'synthetic_schedule' }
        }

        It '<CommandName> rejects conflicting parameters and invalid IDs before lookup' -TestCases $componentCommands {
            param($CommandName)

            Write-Action1Debug "Checking invalid arguments for $CommandName."
            { & $CommandName $componentSource -AutomationId synthetic_schedule } | Should Throw
            foreach ($id in @($null, '', ' ')) {
                { & $CommandName -AutomationId $id } | Should Throw
            }
            Assert-MockCalled Get-Action1Automation -Times 0 -Exactly -Scope It
        }

        It '<CommandName> propagates lookup errors and rejects malformed responses' -TestCases $componentCommands {
            param($CommandName)

            Write-Action1Debug "Checking lookup failures for $CommandName."
            Mock Get-Action1Automation { throw 'Synthetic lookup failure.' }
            { & $CommandName -AutomationId synthetic_schedule } |
                Should Throw 'Synthetic lookup failure.'
            Mock Get-Action1Automation { Write-Error 'Synthetic lookup error.' }
            { & $CommandName -AutomationId synthetic_schedule } |
                Should Throw 'Synthetic lookup error.'
            foreach ($response in @(
                $null, @($componentSource, $componentSource),
                @{ type = 'ResultPage'; items = @($componentSource) },
                @{ type = 'AutomationInstance'; name = 'Wrong type' },
                @{ type = 'AutomationSchedule'; configuration = $null },
                @{ type = 'AutomationSchedule'; configuration = @{ type = 'ScriptConfiguration' } }
            )) {
                $script:componentLookup = $response
                Mock Get-Action1Automation { $script:componentLookup }
                { & $CommandName -AutomationId synthetic_schedule } | Should Throw
            }
        }

        It '<CommandName> rejects null, text, collections, pages, and malformed objects' -TestCases $componentCommands {
            param($CommandName)

            Write-Action1Debug "Checking invalid automation objects for $CommandName."
            foreach ($source in @(
                $null, '{}', 42, @($componentSource), @($componentSource, $componentSource),
                @{ type = 'ResultPage'; items = @($componentSource) },
                @{ type = 'AutomationSchedule'; items = @($componentSource) },
                @{ type = 'AutomationInstance'; name = 'Wrong type' },
                @{ type = 'AutomationSchedule'; name = ' ' },
                @{ type = 'AutomationSchedule'; configuration = '{}' },
                @{ type = 'AutomationSchedule'; configuration = @(@{}, @{}) }
            )) {
                { & $CommandName -Automation $source } | Should Throw
            }
            Assert-MockCalled Get-Action1Automation -Times 0 -Exactly -Scope It
        }

        It 'emits zero, one, or multiple actions without nesting collections' {
            foreach ($count in @(0, 1, 2)) {
                $componentSource.actions = @(
                    for ($index = 0; $index -lt $count; $index++) {
                        @{
                            id = "action_$index"; name = "Action $index"
                            template_id = 'future_template'; params = @{ values = @('one') }
                        }
                    }
                )
                $output = @(Get-Action1AutomationActions $componentSource)
                $output.Count | Should Be $count
                if ($count -gt 0) {
                    $output[0].id | Should Be 'action_0'
                    ($output[0].params.values -is [array]) | Should Be $true
                }
            }
        }

        It 'rejects missing, null, scalar, and malformed action collections without partial output' {
            $validAction = $componentSource.actions[0]
            $componentSource.PSObject.Properties.Remove('actions')
            { Get-Action1AutomationActions $componentSource } | Should Throw
            $componentSource | Add-Member -NotePropertyName actions -NotePropertyValue $null
            foreach ($actions in @(
                $null, '[]', @{}, @($null), @(42), @($validAction, 'invalid')
            )) {
                $componentSource.actions = $actions
                $script:componentOutput = @()
                {
                    Get-Action1AutomationActions $componentSource |
                        ForEach-Object { $script:componentOutput += $_ }
                } | Should Throw
                $script:componentOutput.Count | Should Be 0
            }
        }

        It 'rejects invalid action fields without partial output for <Layout> input' -TestCases @(
            @{ Layout = 'flat' }
            @{ Layout = 'nested' }
        ) {
            param($Layout)

            $validAction = $componentSource.actions[0]
            foreach ($invalidAction in @(
                @{ template_id = 'future_template'; params = @{} },
                @{ name = ' '; template_id = 'future_template'; params = @{} },
                @{ name = 'Invalid'; params = @{} },
                @{ name = 'Invalid'; template_id = 'future_template'; params = $null },
                @{ name = 42; template_id = 'future_template'; params = @{} },
                @{ id = ' '; name = 'Invalid'; template_id = 'future_template'; params = @{} },
                @{
                    name = 'Invalid'; template_id = 'future_template'
                    params = @{ reboot_options = @{ timeout = '60' } }
                },
                @{
                    name = 'Invalid'; template_id = 'future_template'
                    params = @{ filters = @(@{ name = 'update_types'; values = @(); operator = 'include' }) }
                }
            )) {
                $componentSource.actions = @($validAction, $invalidAction)
                $source = $componentSource
                if ($Layout -eq 'nested') {
                    $source = @{
                        type = 'AutomationSchedule'
                        configuration = Get-Action1AutomationConfiguration $componentSource
                    }
                }
                $before = ConvertTo-Json $source -Depth 20 -Compress
                foreach ($errorAction in @('Stop', 'SilentlyContinue')) {
                    $script:componentOutput = @()
                    {
                        Get-Action1AutomationActions $source -ErrorAction $errorAction |
                            ForEach-Object { $script:componentOutput += $_ }
                    } | Should Throw
                    $script:componentOutput.Count | Should Be 0
                }
                ConvertTo-Json $source -Depth 20 -Compress | Should Be $before
            }
        }

        It 'preserves every supported saved timing kind' {
            foreach ($settings in @(
                'DISABLED',
                'ENABLED ONCE AT:02-00-00 DATE:2030-01-02',
                'ENABLED EVERY:30 AT:02-00-00 DATE:2030-01-02',
                'ENABLED WEEKLY:Sat,Sun AT:02-00-00',
                'ENABLED MONTHLY:15 AT:02-00-00'
            )) {
                $componentSource.settings = $settings
                $schedule = Get-Action1AutomationSchedule $componentSource
                $schedule.settings | Should Be $settings
                ($schedule.retry_minutes -is [string]) | Should Be $true
            }
        }

        It 'rejects missing and incorrectly typed timing rather than coercing it' {
            foreach ($propertyName in @('retry_minutes', 'settings', 'settings_timezone')) {
                $original = $componentSource.$propertyName
                foreach ($value in @($null, '', 60, $true, @('value'))) {
                    $componentSource.$propertyName = $value
                    { Get-Action1AutomationSchedule $componentSource } | Should Throw
                }
                $componentSource.PSObject.Properties.Remove($propertyName)
                { Get-Action1AutomationSchedule $componentSource } | Should Throw
                $componentSource | Add-Member -NotePropertyName $propertyName -NotePropertyValue $original
            }
        }

        It 'rejects invalid retry windows, timezones, and schedule expressions' {
            foreach ($retryMinutes in @('0', '-1', '1.5', '2147483648')) {
                $componentSource.retry_minutes = $retryMinutes
                { Get-Action1AutomationSchedule $componentSource } | Should Throw
            }
            $componentSource.retry_minutes = '60'
            $componentSource.settings_timezone = 'Invalid'
            { Get-Action1AutomationSchedule $componentSource } | Should Throw
            $componentSource.settings_timezone = 'UTC'
            foreach ($settings in @('RunNow', 'ENABLED WEEKLY:Mon AT:25-00-00')) {
                $componentSource.settings = $settings
                { Get-Action1AutomationSchedule $componentSource } | Should Throw
            }
        }
    }

    $exampleCases = @(foreach ($pageName in @(
        'Get-Action1AutomationActions', 'Get-Action1AutomationSchedule',
        'New-Action1AutomationConfiguration', 'New-Action1Automation'
    )) {
        $pagePath = Join-Path $script:ModuleRoot "docs\help\automation\$pageName.md"
        $markdown = Get-Content -LiteralPath $pagePath -Raw -Encoding UTF8
        $examples = [regex]::Matches($markdown, '(?ms)^```powershell\r?\n(.*?)^```')
        for ($index = 0; $index -lt $examples.Count; $index++) {
            $snippet = $examples[$index].Groups[1].Value
            if ($snippet -notmatch 'Get-Action1Automation(?:Actions|Schedule)\b') {
                continue
            }
            foreach ($version in @('3.0', '4.0')) {
                @{
                    Page = $pageName; Example = $index + 1
                    Version = $version; Snippet = $snippet
                }
            }
        }
    })

    Describe 'Automation component reuse help examples' {
        BeforeEach {
            $script:Action1_DebugEnabled = $false
            $script:Action1_Default_Org_Id = '11111111-1111-1111-1111-111111111111'
            Mock Read-Host { 'synthetic_schedule' }
            Mock Get-Action1Automation { $script:componentHelpSource }
            Mock Get-Action1Automations { $script:componentHelpSource }
            Mock Invoke-Action1ApiRequest { throw 'Examples must not submit requests.' }
            Mock Add-Action1Signature { throw 'Examples must not sign.' }
            Mock Invoke-WebRequest { throw 'Examples must not call the network.' }
        }

        It 'runs <Page> example <Example> using API <Version>' -TestCases $exampleCases {
            param($Page, $Example, $Version, $Snippet)

            Write-Action1Debug "Validating $Page example $Example with API $Version."
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $action = New-Action1AutomationRebootAction -Name 'Stored reboot' `
                -RebootOptions @{ auto_reboot = 'yes' } -ErrorAction Stop
            $configuration = New-Action1AutomationConfiguration -Name 'Stored automation' `
                -Actions @($action) `
                -Schedule (New-Action1AutomationSchedule -Weekly -DaysOfWeek Mon `
                    -At '02:00:00' -Timezone UTC -RetryMinutes 60) -ErrorAction Stop
            if ($Version -eq '4.0') {
                $script:componentHelpSource = [pscustomobject]@{
                    id = 'synthetic_schedule'; type = 'AutomationSchedule'
                    configuration = $configuration; endpoints = @()
                }
            }
            else {
                $configuration | Add-Member -NotePropertyName id -NotePropertyValue 'synthetic_schedule'
                $configuration | Add-Member -NotePropertyName type -NotePropertyValue 'AutomationSchedule'
                $configuration | Add-Member -NotePropertyName organization_id `
                    -NotePropertyValue $script:Action1_Default_Org_Id
                $configuration | Add-Member -NotePropertyName endpoints -NotePropertyValue @()
                $script:componentHelpSource = $configuration
            }
            $before = ConvertTo-Json $script:componentHelpSource -Depth 20 -Compress
            $ErrorActionPreference = 'Stop'
            $null = & ([scriptblock]::Create($Snippet))
            ConvertTo-Json $script:componentHelpSource -Depth 20 -Compress | Should Be $before
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }
    }
}
