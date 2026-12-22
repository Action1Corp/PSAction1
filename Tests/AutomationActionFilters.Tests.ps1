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
    Describe 'Automation action filter definitions' {
        BeforeEach {
            $script:Action1_BaseURI = ''
            $script:Action1_Default_Org_Id = '11111111-1111-1111-1111-111111111111'
            $script:Action1_DebugEnabled = $false
            Mock Invoke-Action1ApiRequest { throw 'Filter builders must not call the API.' }
            Mock Invoke-WebRequest { throw 'Filter builders must not call the network.' }
            Mock New-Action1Signature { throw 'Filter builders must not sign requests.' }
        }

        It 'accepts every supported choice for <FilterName>' -TestCases @(
            @{
                FilterName = 'update_security_severities'
                Choices = @('Critical', 'Important', 'Low', 'Moderate', 'Unspecified')
            }
            @{
                FilterName = 'update_sources'
                Choices = @('OS - Mandatory', 'OS - Optional', 'Applications')
            }
            @{
                FilterName = 'update_types'
                Choices = @(
                    'Security Updates', 'Definition Updates', 'Regular Updates',
                    'Drivers', 'Other Updates', 'Update Rollups', 'Critical - Non-Security'
                )
            }
        ) {
            param($FilterName, $Choices)
            foreach ($operator in @('include', 'exclude')) {
                foreach ($choice in $Choices) {
                    $filter = New-Action1AutomationActionFilter -Name $FilterName `
                        -Values $choice -Operator $operator
                    ($filter.values -is [array]) | Should Be $true
                    $filter.values.Count | Should Be 1
                    $filter.values[0] | Should BeExactly $choice
                }
                $filter = New-Action1AutomationActionFilter -Name $FilterName `
                    -Values $Choices -Operator $operator
                ($filter.values -join '|') | Should BeExactly ($Choices -join '|')
            }
        }

        It 'rejects unsupported choices for <FilterName>' -TestCases @(
            @{
                FilterName = 'update_security_severities'; ValidValue = 'Critical'
                InvalidValues = @('Critcal', '*', 'Crit*', ' Critical', 'Critical ')
            }
            @{
                FilterName = 'update_sources'; ValidValue = 'Applications'
                InvalidValues = @('Unknown source', '*', 'OS*', ' Applications')
            }
            @{
                FilterName = 'update_types'; ValidValue = 'Security Updates'
                InvalidValues = @('Unknown type', '*', '*Updates', 'Security Updates ')
            }
        ) {
            param($FilterName, $ValidValue, $InvalidValues)
            foreach ($operator in @('include', 'exclude')) {
                foreach ($invalidValue in $InvalidValues) {
                    $arguments = @{
                        Name = $FilterName; Values = @($ValidValue, $invalidValue)
                        Operator = $operator
                    }
                    {
                        New-Action1AutomationActionFilter @arguments -ErrorAction Stop
                    } | Should Throw
                }
            }
        }

        It 'matches choices and names without changing caller casing' {
            $filter = New-Action1AutomationActionFilter -Name UPDATE_SOURCES `
                -Values applications -Operator EXCLUDE
            $filter.name | Should BeExactly 'UPDATE_SOURCES'
            $filter.values[0] | Should BeExactly 'applications'
            $filter.operator | Should BeExactly 'exclude'
            {
                New-Action1AutomationActionFilter -Name UPDATE_SOURCES `
                    -Values Unknown -Operator include -ErrorAction Stop
            } | Should Throw
        }

        It 'preserves free text for <FilterName>' -TestCases @(
            @{ FilterName = 'update_names' }
            @{ FilterName = 'update_vendors' }
            @{ FilterName = 'future_filter' }
        ) {
            param($FilterName)
            $values = @('*zip*', 'A&B/Tools, Inc.', ' [a-z]? + $x / "quoted" ', 'one', 'one')
            $results = @(New-Action1AutomationActionFilter -Name $FilterName `
                -Values $values -Operator INCLUDE)
            $results.Count | Should Be 1
            $filter = $results[0]
            ($filter -is [PSCustomObject]) | Should Be $true
            ($filter.PSObject.Properties.Name -join ',') | Should Be 'name,values,operator'
            $filter.name | Should BeExactly $FilterName
            $roundTrip = $filter | ConvertTo-Json -Depth 10 | ConvertFrom-Json
            ($roundTrip.values -is [array]) | Should Be $true
            ($roundTrip.values | ConvertTo-Json -Compress) |
                Should BeExactly ($values | ConvertTo-Json -Compress)
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
        }

        It 'reports an invalid filter and logs its rejected value and supported choices' {
            $script:filterValidationMessages = @()
            Mock Write-Action1Debug { $script:filterValidationMessages += $Message }
            $errorMessage = $null
            try {
                $null = New-Action1AutomationActionFilter -Name update_security_severities `
                    -Values Critcal -Operator include -ErrorAction Stop
            }
            catch {
                $errorMessage = $_.Exception.Message
            }
            $errorMessage | Should Match 'update_security_severities'
            $errorMessage | Should Match 'Invalid'
            $debugMessage = $script:filterValidationMessages -join ' '
            $debugMessage | Should Match 'update_security_severities'
            $debugMessage | Should Match 'Critcal'
            foreach ($choice in @('Critical', 'Important', 'Low', 'Moderate', 'Unspecified')) {
                $debugMessage | Should Match $choice
            }
        }

        It 'rejects malformed raw filters: <Label>' -TestCases @(
            @{ Label = 'null filter'; Filter = $null }
            @{ Label = 'scalar filter'; Filter = 'update_sources' }
            @{ Label = 'array filter'; Filter = @(@{ name = 'future_filter'; values = @('one'); operator = 'include' }) }
            @{ Label = 'missing name'; Filter = @{ values = @('one'); operator = 'include' } }
            @{ Label = 'blank name'; Filter = @{ name = ' '; values = @('one'); operator = 'include' } }
            @{ Label = 'numeric name'; Filter = @{ name = 42; values = @('one'); operator = 'include' } }
            @{ Label = 'missing operator'; Filter = @{ name = 'future_filter'; values = @('one') } }
            @{ Label = 'wrong operator'; Filter = @{ name = 'future_filter'; values = @('one'); operator = 'equals' } }
            @{ Label = 'missing values'; Filter = @{ name = 'future_filter'; operator = 'include' } }
            @{ Label = 'null values'; Filter = @{ name = 'future_filter'; values = $null; operator = 'include' } }
            @{ Label = 'scalar values'; Filter = @{ name = 'future_filter'; values = 'one'; operator = 'include' } }
            @{ Label = 'empty values'; Filter = @{ name = 'future_filter'; values = @(); operator = 'include' } }
            @{ Label = 'null entry'; Filter = @{ name = 'future_filter'; values = @('one', $null); operator = 'include' } }
            @{ Label = 'empty entry'; Filter = @{ name = 'future_filter'; values = @(''); operator = 'include' } }
            @{ Label = 'blank entry'; Filter = @{ name = 'future_filter'; values = @(' '); operator = 'include' } }
            @{ Label = 'numeric entry'; Filter = @{ name = 'future_filter'; values = @(42); operator = 'include' } }
        ) {
            param($Label, $Filter)
            $arguments = @{
                Name = "Invalid: $Label"; TemplateId = 'deploy_update'
                Parameters = @{ filters = ,$Filter }
            }
            {
                New-Action1AutomationAction @arguments -ErrorAction Stop
            } | Should Throw
        }

        It 'keeps public validation for blank and null values' {
            foreach ($values in @(@(''), @(' '), @('one', $null), @())) {
                {
                    New-Action1AutomationActionFilter -Name future_filter `
                        -Values $values -Operator include -ErrorAction Stop
                } | Should Throw
            }
            {
                New-Action1AutomationActionFilter -Name ' ' -Values one -Operator include -ErrorAction Stop
            } | Should Throw
            {
                New-Action1AutomationActionFilter -Name future_filter -Values $null -Operator include -ErrorAction Stop
            } | Should Throw
        }

        It 'rejects invalid filters throughout <ActionType> construction for API <Version>' -TestCases @(
            @{ ActionType = 'DeployUpdate'; TemplateId = 'deploy_update'; Version = '3.0' }
            @{ ActionType = 'UpdateRing'; TemplateId = 'update_ring'; Version = '3.0' }
            @{ ActionType = 'DeployUpdate'; TemplateId = 'deploy_update'; Version = '4.0' }
            @{ ActionType = 'UpdateRing'; TemplateId = 'update_ring'; Version = '4.0' }
        ) {
            param($ActionType, $TemplateId, $Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $filter = @{ name = 'update_security_severities'; values = @('Critical'); operator = 'include' }
            $action = @{
                name = 'Updates'; template_id = $TemplateId
                params = @{ scope = 'MatchingFilters'; filters = @($filter) }
            }
            $arguments = @{
                Name = 'Offline review'; Actions = @($action)
            }
            $source = New-Action1AutomationConfiguration @arguments `
                -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 60)
            $filter.values = @('Critcal')
            $sourceJson = $source | ConvertTo-Json -Depth 30 -Compress
            $typedArguments = @{
                Name = 'Invalid'; ActionType = $ActionType
                Scope = 'MatchingFilters'; Filters = @($filter)
            }

            {
                New-Action1AutomationAction @typedArguments -ErrorAction Stop
            } | Should Throw
            {
                New-Action1AutomationAction -Name Invalid -TemplateId $TemplateId `
                    -Parameters $action.params -ErrorAction Stop
            } | Should Throw
            { New-Action1AutomationConfiguration @arguments `
                    -Schedule (New-Action1AutomationSchedule -RunNow -RetryMinutes 60) -ErrorAction Stop } |
                Should Throw
            {
                New-Action1AutomationConfiguration @arguments `
                    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 60 -ErrorAction Stop) -ErrorAction Stop
            } | Should Throw
            { New-Action1AutomationConfiguration -Name $source.name -Actions $source.actions `
                    -Schedule (New-Action1AutomationSchedule -RunNow -RetryMinutes 60) -ErrorAction Stop } |
                Should Throw
            ($source | ConvertTo-Json -Depth 30 -Compress) | Should BeExactly $sourceJson
        }

        It 'preserves ordered raw filters when building and rebuilding API <Version>' -TestCases @(
            @{ Version = '3.0' }
            @{ Version = '4.0' }
        ) {
            param($Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $filters = @(
                @{ name = 'update_sources'; values = @('Applications', 'OS - Optional'); operator = 'EXCLUDE' }
                @{ name = 'update_names'; values = @('*zip*', ' [x]? $y '); operator = 'include' }
                @{ name = 'update_types'; values = @('Drivers'); operator = 'include' }
                @{ name = 'update_security_severities'; values = @('Low', 'Critical'); operator = 'include' }
                @{ name = 'update_vendors'; values = @('*Oracle*'); operator = 'exclude' }
                @{ name = 'future_filter'; values = @('any', '*value*'); operator = 'include' }
            )
            $filtersJson = $filters | ConvertTo-Json -Depth 10 -Compress
            $action = New-Action1AutomationAction -Name Updates -TemplateId update_ring `
                -Parameters @{ scope = 'MatchingFilters'; filters = $filters }
            $arguments = @{
                Name = 'Ordered filters'; Actions = @($action)
                Schedule = New-Action1AutomationSchedule -RunNow -RetryMinutes 60
            }
            $body = New-Action1AutomationConfiguration @arguments
            $rebuilt = New-Action1AutomationConfiguration -Name Rebuilt -Actions $body.actions `
                -Schedule (New-Action1AutomationSchedule -RunNow -RetryMinutes 60)
            foreach ($result in @($body, $rebuilt)) {
                $roundTrip = $result | ConvertTo-Json -Depth 30 | ConvertFrom-Json
                $config = $roundTrip
                ($config.actions[0].params.filters | ConvertTo-Json -Depth 10 -Compress) |
                    Should BeExactly $filtersJson
                foreach ($filter in $config.actions[0].params.filters) {
                    ($filter.values -is [array]) | Should Be $true
                }
            }
            ($filters | ConvertTo-Json -Depth 10 -Compress) | Should BeExactly $filtersJson
        }

        It 'loads fresh definitions from the module directory without session configuration' {
            $originalLocation = Get-Location
            try {
                Set-Location -LiteralPath $env:TEMP
                $definitions = Get-Action1AutomationTemplate -Name FilterDefinitions
                $definitions.update_sources.allowed_values[0] = 'Changed locally'
                $filter = New-Action1AutomationActionFilter -Name update_sources `
                    -Values 'OS - Mandatory' -Operator include
                $filter.values[0] | Should BeExactly 'OS - Mandatory'
                {
                    New-Action1AutomationActionFilter -Name update_sources `
                        -Values 'Changed locally' -Operator include -ErrorAction Stop
                } | Should Throw
            }
            finally {
                Set-Location -LiteralPath $originalLocation.Path
            }
        }

        It 'preserves public parameter metadata and keeps the validator private' {
            $command = Get-Command New-Action1AutomationActionFilter -Module PSAction1
            $command.Parameters['Name'].ParameterType | Should Be ([string])
            $command.Parameters['Values'].ParameterType | Should Be ([string[]])
            $command.Parameters['Operator'].ParameterType | Should Be ([string])
            $command.OutputType[0].Type | Should Be ([PSCustomObject])
            foreach ($parameterName in @('Name', 'Values', 'Operator')) {
                $parameter = $command.ParameterSets[0].Parameters |
                    Where-Object { $_.Name -eq $parameterName }
                $parameter.IsMandatory | Should Be $true
                $parameter.ValueFromPipeline | Should Be $false
            }
            (Get-Module PSAction1).ExportedFunctions.ContainsKey(
                'Test-Action1AutomationActionFilter'
            ) | Should Be $false
        }
    }
}
