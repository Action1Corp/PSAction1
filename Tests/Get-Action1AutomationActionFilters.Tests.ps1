# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4. Synthetic objects and mocked service calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

InModuleScope PSAction1 {
    $filterBuilderCases = @(
        @{ ActionType = 'DeployUpdate'; Arguments = @{ Scope = 'All' } }
        @{ ActionType = 'UpdateRing'; Arguments = @{ Scope = 'All' } }
    )
    $nonFilterBuilderCases = @(
        @{ ActionType = 'DeploySoftware'; Arguments = @{ Packages = @(@{ synthetic_package = '1.0' }) } }
        @{ ActionType = 'RunScript'; Arguments = @{ ScriptId = 'synthetic_script' } }
        @{ ActionType = 'Reboot'; Arguments = @{ RebootOptions = @{ auto_reboot = 'yes' } } }
        @{ ActionType = 'UninstallSoftware'; Arguments = @{ Packages = @(@{ synthetic_package = '*' }) } }
    )

    Describe 'Get-Action1AutomationActionFilters' {
        BeforeEach {
            $script:Action1_BaseURI = ''
            $script:Action1_DebugEnabled = $false
            $script:filterActionSource = [pscustomobject]@{
                id = 'stored_action'; name = 'Stored action'; template_id = 'deploy_update'
                params = [pscustomobject]@{
                    scope = 'MatchingFilters'
                    filters = @(
                        [pscustomobject][ordered]@{
                            name = 'update_names'; values = @('first', 'second'); operator = 'include'
                            extension = @{ values = @('retained') }
                        }
                        @{ name = 'future_filter'; values = @('future value'); operator = 'exclude' }
                    )
                }
            }
            Mock Get-Action1ApiVersion { throw 'Filter extraction must not resolve the API version.' }
            Mock Get-Action1Automation { throw 'Filter extraction must not fetch an automation.' }
            Mock Invoke-Action1ApiRequest { throw 'Filter extraction must not call the API.' }
            Mock Add-Action1Signature { throw 'Filter extraction must not sign.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            Assert-MockCalled Get-Action1ApiVersion -Times 0 -Exactly -Scope It
            Assert-MockCalled Get-Action1Automation -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'exports one mandatory positional action parameter with pipeline binding by value' {
            $command = Get-Command Get-Action1AutomationActionFilters -Module PSAction1
            $parameter = $command.Parameters['AutomationAction']
            $command.ParameterSets.Count | Should Be 1
            $command.OutputType[0].Type | Should Be ([PSCustomObject])
            $parameter.ParameterType | Should Be ([PSCustomObject])
            $parameter.Aliases.Count | Should Be 0
            $metadata = $parameter.ParameterSets.Values | Select-Object -First 1
            $metadata.IsMandatory | Should Be $true
            $metadata.Position | Should Be 0
            $metadata.ValueFromPipeline | Should Be $true
            $metadata.ValueFromPipelineByPropertyName | Should Be $false
            $command.Parameters.ContainsKey('AutomationId') | Should Be $false
            $command.Parameters.ContainsKey('WhatIf') | Should Be $false
        }

        It 'copies ordered filters and values for edits while retaining extensions' {
            $before = ConvertTo-Json $filterActionSource -Depth 20 -Compress
            $filters = @(Get-Action1AutomationActionFilters -AutomationAction $filterActionSource)
            $filters.Count | Should Be 2
            ($filters.name -join ',') | Should Be 'update_names,future_filter'
            ($filters[0].PSObject.Properties.Name -join ',') | Should Be 'name,values,operator,extension'
            foreach ($filter in $filters) {
                ($filter -is [PSCustomObject]) | Should Be $true
                ($filter.values -is [array]) | Should Be $true
            }
            [object]::ReferenceEquals($filters[0], $filterActionSource.params.filters[0]) |
                Should Be $false
            [object]::ReferenceEquals($filters[0].values, $filterActionSource.params.filters[0].values) |
                Should Be $false
            [object]::ReferenceEquals($filters[0].extension, $filterActionSource.params.filters[0].extension) |
                Should Be $true
            $filters[0].name = 'update_vendors'
            $filters[0].operator = 'exclude'
            $filters[0].values[0] = 'Changed locally'
            $filters[1].values[0] = 'Changed dictionary value'
            ConvertTo-Json $filterActionSource -Depth 20 -Compress | Should Be $before
        }

        It 'streams filters from each piped action, including dictionary input' {
            $dictionaryAction = @{ params = @{ filters = @($filterActionSource.params.filters[0]) } }
            $filters = @(@($filterActionSource, $dictionaryAction) | Get-Action1AutomationActionFilters)
            $filters.Count | Should Be 3
            ($filters.name -join ',') | Should Be 'update_names,future_filter,update_names'
        }

        It 'emits zero, one, or multiple filters without emitting validator results' {
            $sourceFilters = $filterActionSource.params.filters
            foreach ($count in @(0, 1, 2)) {
                $filterActionSource.params.filters = @($sourceFilters | Select-Object -First $count)
                $filters = @($filterActionSource | Get-Action1AutomationActionFilters)
                $filters.Count | Should Be $count
                if ($count -gt 0) {
                    $filters[0].name | Should Be 'update_names'
                }
            }
            @(Get-Action1AutomationActionFilters @{ params = @{} }).Count | Should Be 0
        }

        It 'rejects null, scalar, array, wrapper, and malformed action inputs' {
            foreach ($action in @(
                $null, '', '{}', 42, @($filterActionSource), @($filterActionSource, $filterActionSource),
                @{ type = 'AutomationSchedule'; configuration = @{} },
                @{ type = 'ResultPage'; items = @($filterActionSource) },
                @{}, @{ params = $null }, @{ params = '{}' }, @{ params = @(@{}, @{}) }
            )) {
                { Get-Action1AutomationActionFilters -AutomationAction $action } | Should Throw
            }
            foreach ($filters in @($null, '[]', @{})) {
                $filterActionSource.params.filters = $filters
                { Get-Action1AutomationActionFilters $filterActionSource } | Should Throw
            }
        }

        It 'validates every filter and emits none from an action with an invalid filter' {
            $validFilter = $filterActionSource.params.filters[0]
            foreach ($invalidFilter in @(
                $null, '{}', 42, @($validFilter),
                @{ values = @('value'); operator = 'include' },
                @{ name = ' '; values = @('value'); operator = 'include' },
                @{ name = 42; values = @('value'); operator = 'include' },
                @{ name = 'future_filter'; values = @('value'); operator = 'equals' },
                @{ name = 'future_filter'; values = 'value'; operator = 'include' },
                @{ name = 'future_filter'; values = @(); operator = 'include' },
                @{ name = 'future_filter'; values = @('value', $null); operator = 'include' },
                @{ name = 'future_filter'; values = @(42); operator = 'include' },
                @{ name = 'update_security_severities'; values = @('Critcal'); operator = 'include' }
            )) {
                $filterActionSource.params.filters = @($validFilter, $invalidFilter)
                $before = ConvertTo-Json $filterActionSource -Depth 20 -Compress
                foreach ($errorAction in @('Stop', 'SilentlyContinue')) {
                    $script:extractedFilters = @()
                    {
                        Get-Action1AutomationActionFilters $filterActionSource -ErrorAction $errorAction |
                            ForEach-Object { $script:extractedFilters += $_ }
                    } | Should Throw
                    $script:extractedFilters.Count | Should Be 0
                }
                ConvertTo-Json $filterActionSource -Depth 20 -Compress | Should Be $before
            }
        }
    }

    Describe 'Action-specific filter support' {
        BeforeEach {
            $script:Action1_BaseURI = ''
            $script:Action1_DebugEnabled = $false
            Mock Invoke-Action1ApiRequest { throw 'Builders must not call the API.' }
            Mock Add-Action1Signature { throw 'Builders must not sign.' }
            Mock Invoke-WebRequest { throw 'Builders must not call the network.' }
        }

        AfterEach {
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It '<ActionType> accepts an edited filter collection and preserves collection shapes' -TestCases $filterBuilderCases {
            param($ActionType, $Arguments)

            $commandName = "New-Action1Automation${ActionType}Action"
            $builderArguments = $Arguments.Clone()
            $builderArguments.Scope = 'MatchingFilters'
            $source = & $commandName -Name Original @builderArguments -Filters @(
                @{ name = 'update_names'; values = @('original'); operator = 'include' }
            ) -ErrorAction Stop
            $before = ConvertTo-Json $source -Depth 20 -Compress
            $filters = @($source | Get-Action1AutomationActionFilters | ForEach-Object {
                $_.values[0] = 'Edited'
                $_
            })
            $filters += New-Action1AutomationActionFilter -Name update_types -Values Drivers -Operator exclude
            $rebuilt = & $commandName -Name Copy @builderArguments -Filters $filters -ErrorAction Stop
            $json = $rebuilt | ConvertTo-Json -Depth 20 | ConvertFrom-Json
            $json.params.filters.Count | Should Be 2
            ($json.params.filters -is [array]) | Should Be $true
            ($json.params.filters[0].values -is [array]) | Should Be $true
            $json.params.filters[0].values[0] | Should Be 'Edited'
            $json.params.filters[1].values[0] | Should Be 'Drivers'
            ConvertTo-Json $source -Depth 20 -Compress | Should Be $before
            $rebuilt.id | Should Not Be $source.id
        }

        It '<ActionType> keeps omission distinct from an explicitly empty filter array' -TestCases $filterBuilderCases {
            param($ActionType, $Arguments)

            $commandName = "New-Action1Automation${ActionType}Action"
            $without = & $commandName -Name Omitted @Arguments -ErrorAction Stop
            $without.params.PSObject.Properties.Name -contains 'filters' | Should Be $false
            $empty = & $commandName -Name Empty @Arguments -Filters @() -ErrorAction Stop
            $empty.params.PSObject.Properties.Name -contains 'filters' | Should Be $true
            ($empty.params.filters -is [array]) | Should Be $true
            $empty.params.filters.Count | Should Be 0
            $parameter = (Get-Command $commandName -Module PSAction1).Parameters['Filters']
            $parameter.ParameterType | Should Be ([PSCustomObject[]])
            foreach ($metadata in $parameter.ParameterSets.Values) {
                $metadata.IsMandatory | Should Be $false
                $metadata.ValueFromPipeline | Should Be $false
            }
        }

        It '<ActionType> rejects null collections and invalid edited filters' -TestCases $filterBuilderCases {
            param($ActionType, $Arguments)

            $commandName = "New-Action1Automation${ActionType}Action"
            { & $commandName -Name Invalid @Arguments -Filters $null -ErrorAction Stop } | Should Throw
            { & $commandName -Name Invalid @Arguments -Filters @($null) -ErrorAction Stop } | Should Throw
            foreach ($filters in @(
                @(@{ name = 'future_filter'; values = @(42); operator = 'include' }),
                @(@{ name = 'update_types'; values = @('Invalid'); operator = 'include' })
            )) {
                { & $commandName -Name Invalid @Arguments -Filters $filters -ErrorAction Stop } | Should Throw
                $output = @(& $commandName -Name Invalid @Arguments -Filters $filters -ErrorAction SilentlyContinue)
                $output.Count | Should Be 0
            }
        }

        It '<ActionType> rejects Filters publicly and in the shared parameter converter' -TestCases $nonFilterBuilderCases {
            param($ActionType, $Arguments)

            $commandName = "New-Action1Automation${ActionType}Action"
            $command = Get-Command $commandName -Module PSAction1
            $command.Parameters.ContainsKey('Filters') | Should Be $false
            $filters = @(@{ name = 'update_names'; values = @('value'); operator = 'include' })
            { & $commandName -Name Invalid @Arguments -Filters $filters -ErrorAction Stop } |
                Should Throw 'A parameter cannot be found that matches parameter name'
            $invalidArguments = $Arguments.Clone()
            $invalidArguments.Filters = $filters
            {
                ConvertTo-Action1AutomationActionParameters -ActionType $ActionType `
                    -BoundParameters $invalidArguments -ErrorAction Stop
            } | Should Throw "Filters is not supported for ActionType $ActionType."
            $action = & $commandName -Name Original @Arguments -ErrorAction Stop
            $action.params.PSObject.Properties.Name -contains 'filters' | Should Be $false
            @($action | Get-Action1AutomationActionFilters).Count | Should Be 0
        }
    }

    $exampleCases = @(foreach ($pageName in @(
        'Get-Action1AutomationActionFilters',
        'New-Action1AutomationDeployUpdateAction', 'New-Action1AutomationUpdateRingAction'
    )) {
        $pagePath = Join-Path $script:ModuleRoot "docs\help\automation\$pageName.md"
        $markdown = Get-Content -LiteralPath $pagePath -Raw -Encoding UTF8
        $examples = [regex]::Matches($markdown, '(?ms)^```powershell\r?\n(.*?)^```')
        for ($index = 0; $index -lt $examples.Count; $index++) {
            $snippet = $examples[$index].Groups[1].Value
            if ($snippet -notmatch 'Get-Action1AutomationActionFilters\b') { continue }
            foreach ($version in @('3.0', '4.0')) {
                @{
                    Page = $pageName; Example = $index + 1; Snippet = $snippet
                    Version = $version
                }
            }
        }
    })

    Describe 'Action filter extraction help examples' {
        BeforeEach {
            $script:Action1_DebugEnabled = $false
            $script:Action1_Default_Org_Id = '11111111-1111-1111-1111-111111111111'
            Mock Read-Host { 'synthetic_schedule' }
            Mock Get-Action1Automation { $script:filterHelpSource }
            Mock Invoke-Action1ApiRequest { throw 'Help examples must not call the API.' }
            Mock Add-Action1Signature { throw 'Help examples must not sign.' }
            Mock Invoke-WebRequest { throw 'Help examples must not call the network.' }
        }

        It 'runs <Page> example <Example> with API <Version> and preserves the source' -TestCases $exampleCases {
            param($Page, $Example, $Version, $Snippet)

            Write-Action1Debug "Validating $Page example $Example with API $Version."
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $actions = @(foreach ($builderCase in $filterBuilderCases) {
                $arguments = $builderCase.Arguments.Clone()
                $arguments.Scope = 'MatchingFilters'
                & "New-Action1Automation$($builderCase.ActionType)Action" -Name $builderCase.ActionType `
                    @arguments -Filters @(
                        @{ name = 'update_names'; values = @('original'); operator = 'include' }
                        @{ name = 'update_vendors'; values = @('original vendor'); operator = 'include' }
                    ) -ErrorAction Stop
            })
            $configuration = New-Action1AutomationConfiguration -Name 'Synthetic source' -Actions $actions `
                -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 60) -ErrorAction Stop
            $script:filterHelpSource = [pscustomobject]@{
                id = 'synthetic_schedule'; type = 'AutomationSchedule'; configuration = $configuration
            }
            if ($Version -eq '3.0') {
                $configuration | Add-Member -NotePropertyName id -NotePropertyValue 'synthetic_schedule'
                $configuration | Add-Member -NotePropertyName type -NotePropertyValue 'AutomationSchedule'
                $configuration | Add-Member -NotePropertyName organization_id `
                    -NotePropertyValue $script:Action1_Default_Org_Id
                $script:filterHelpSource = $configuration
            }
            $before = ConvertTo-Json $script:filterHelpSource -Depth 30 -Compress
            $ErrorActionPreference = 'Stop'
            $rebuiltAction = $null
            $null = . ([scriptblock]::Create($Snippet))
            ConvertTo-Json $script:filterHelpSource -Depth 30 -Compress | Should Be $before
            if ($Page -like 'New-*') {
                $rebuiltAction.params.filters.Count | Should Be 2
                $rebuiltAction.params.filters[0].values[0] | Should Be '*maintenance*'
                $rebuiltAction.params.filters[1].values[0] | Should Be '*Example*'
                $rebuiltAction.id | Should Not Be $sourceAction.id
            }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }
    }
}
