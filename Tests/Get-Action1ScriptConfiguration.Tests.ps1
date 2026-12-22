# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4. Synthetic responses; no production requests.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Get-Action1ScriptConfiguration public contract' {
    It 'exports object and ID parameter sets with pipeline input only for objects' {
        $command = Get-Command Get-Action1ScriptConfiguration -Module PSAction1
        $command.OutputType.Type | Should Be ([PSCustomObject])
        $command.Parameters['Script'].ParameterType | Should Be ([object])
        $command.Parameters['ScriptId'].ParameterType | Should Be ([string])
        @($command.ParameterSets).Count | Should Be 2
        $objectSet = $command.ParameterSets | Where-Object { $_.Name -eq 'ByScript' }
        $parameter = $objectSet.Parameters | Where-Object { $_.Name -eq 'Script' }
        $parameter.IsMandatory | Should Be $true
        $parameter.Position | Should Be 0
        $parameter.ValueFromPipeline | Should Be $true
        $idSet = $command.ParameterSets | Where-Object { $_.Name -eq 'ById' }
        $parameter = $idSet.Parameters | Where-Object { $_.Name -eq 'ScriptId' }
        $parameter.IsMandatory | Should Be $true
        $parameter.Position | Should BeLessThan 0
        $parameter.ValueFromPipeline | Should Be $false
        $command.Parameters.ContainsKey('WhatIf') | Should Be $false
    }
}

InModuleScope PSAction1 {
    Describe 'Get-Action1ScriptConfiguration' {
        BeforeEach {
            $script:configurationSavedBaseUri = $script:Action1_BaseURI
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:configurationFlatScript = [pscustomobject]@{
                id = 'resource_id'; type = 'Script'; name = 'Existing script'
                description = 'Original description'; platform = 'Windows'; language = 'PowerShell'
                script_text = 'Write-Output $Value'; reboot_exit_codes = '2,3010'
                params = @([pscustomobject]@{
                    name = 'Value'; type = 'String'; default = 'old'; response_only = 'omit'
                })
                builtin = 'yes'; status = 'Published'; file_name = 'script.ps1'
                self = 'https://example.invalid/script'; enterprise_id = 'response-only'
                success_codes = '0'; unknown = 'omit'
            }
            $script:configurationNestedScript = [pscustomobject]@{
                id = 'resource_id'; type = 'Script'; configuration = [pscustomobject]@{
                    id = 'configuration_id'; type = 'ScriptConfiguration'; name = 'Existing script'
                    description = 'Original description'; platform = 'Windows'; language = 'PowerShell'
                    script_text = 'Write-Output $Value'
                    params = @([pscustomobject]@{ name = 'Value'; type = 'String'; default = 'old' })
                    builtin = 'yes'; unknown = 'omit'; signatures = @('stale nested signature')
                }
                signatures = @('stale root signature'); self = 'https://example.invalid/script'
            }
            Mock Get-Action1Script { $script:configurationNestedScript }
            Mock Invoke-Action1ApiRequest { throw 'Extraction must not submit requests.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
            Mock Add-Action1Signature { throw 'Extraction must not sign.' }
            Mock Get-Action1DefaultOrgId { throw 'Scripts must not resolve default organizations.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $script:configurationSavedBaseUri
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Get-Action1DefaultOrgId -Times 0 -Exactly -Scope It
        }

        It 'extracts the API 4 response as a complete unsigned submission body' {
            $result = Get-Action1ScriptConfiguration -Script $script:configurationNestedScript
            ($result.PSObject.Properties.Name -join ',') | Should Be 'configuration'
            $config = $result.configuration
            $config.id | Should BeExactly 'configuration_id'
            $config.type | Should BeExactly 'ScriptConfiguration'
            $config.script_text | Should BeExactly 'Write-Output $Value'
            $config.reboot_exit_codes | Should BeExactly ''
            $config.params.GetType().IsArray | Should Be $true
            $config.params.Count | Should Be 1
            foreach ($field in @('builtin', 'status', 'file_name', 'signatures', 'unknown', 'self')) {
                ($config.PSObject.Properties.Name -contains $field) | Should Be $false
            }
            ($config.PSObject.Properties.Name -contains 'organization_id') | Should Be $false
            Assert-MockCalled Get-Action1Script -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
        }

        It 'extracts API 3 request fields and removes response metadata' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $result = Get-Action1ScriptConfiguration $script:configurationFlatScript
            (($result.PSObject.Properties.Name | Sort-Object) -join ',') | Should Be (
                'builtin,description,file_name,language,name,params,platform,reboot_exit_codes,script_text,status'
            )
            $result.builtin | Should BeExactly 'yes'
            $result.status | Should BeExactly 'Published'
            $result.file_name | Should BeExactly 'script.ps1'
            $result.reboot_exit_codes | Should BeExactly '2,3010'
            ($result.params[0].PSObject.Properties.Name -join ',') | Should Be 'name,type,default'
        }

        It 'preserves and normalizes an existing API 3 builtin flag <Value>' -TestCases @(
            @{ Value = 'yes' }; @{ Value = 'no' }; @{ Value = 'YES' }; @{ Value = 'No' }
        ) {
            param($Value)
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $script:configurationFlatScript.builtin = $Value
            $result = Get-Action1ScriptConfiguration $script:configurationFlatScript
            $result.builtin | Should BeExactly $Value.ToLowerInvariant()
            $script:configurationFlatScript.builtin | Should BeExactly $Value
        }

        It 'rejects an invalid existing API 3 builtin flag <Value>' -TestCases @(
            @{ Value = $null }; @{ Value = '' }; @{ Value = 'true' }; @{ Value = 42 }
            @{ Value = @('yes', 'no') }
        ) {
            param($Value)
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $script:configurationFlatScript.builtin = $Value
            { Get-Action1ScriptConfiguration $script:configurationFlatScript } |
                Should Throw 'builtin must be yes or no.'
        }

        It 'fetches by ID using the existing getter for API <Version>' -TestCases @(
            @{ Version = '3.0' }; @{ Version = '4.0' }
        ) {
            param($Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            if ($Version -eq '3.0') { Mock Get-Action1Script { $script:configurationFlatScript } }
            $result = Get-Action1ScriptConfiguration -ScriptId 'resource_id'
            ($null -ne $result) | Should Be $true
            Assert-MockCalled Get-Action1Script -Times 1 -Exactly -Scope It -ParameterFilter {
                $ScriptId -eq 'resource_id'
            }
        }

        It 'processes a pipeline of script objects independently' {
            $output = @($script:configurationNestedScript, $script:configurationNestedScript |
                Get-Action1ScriptConfiguration)
            $output.Count | Should Be 2
            $output[0].configuration.params[0].default = 'changed'
            $output[1].configuration.params[0].default | Should BeExactly 'old'
            Assert-MockCalled Get-Action1Script -Times 0 -Exactly -Scope It
        }

        It 'allows editing extracted fields and parameters without mutating API <Version> sources' -TestCases @(
            @{ Version = '3.0' }; @{ Version = '4.0' }
        ) {
            param($Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $source = $script:configurationFlatScript
            if ($Version -eq '4.0') { $source = $script:configurationNestedScript }
            $before = $source | ConvertTo-Json -Depth 20 -Compress
            $body = Get-Action1ScriptConfiguration -Script $source
            $config = $body
            if ($Version -eq '4.0') { $config = $body.configuration }
            $config.params[0].default = 'changed'
            $config.description = 'Updated description'
            $config.script_text = 'Write-Output "Changed"'
            ($source | ConvertTo-Json -Depth 20 -Compress) | Should BeExactly $before
        }

        It 'accepts dictionaries and preserves explicit scope <Scope>' -TestCases @(
            @{ Scope = 'all' }; @{ Scope = '11111111-1111-1111-1111-111111111111' }
        ) {
            param($Scope)
            $body = Get-Action1ScriptConfiguration -Script @{
                type = 'Script'; id = 'resource_id'; configuration = @{
                    type = 'ScriptConfiguration'; id = 'config_id'; organization_id = $Scope
                    name = 'Existing'; platform = 'Linux'; language = 'Bash'; script_text = 'echo test'
                    params = @(@{ name = 'Value'; type = 'String'; default = 'old' })
                }
            }
            $body.configuration.organization_id | Should BeExactly $Scope
            $body.configuration.params[0].default | Should BeExactly 'old'
        }

        It 'uses defaults for absent optional fields and retains empty JSON arrays for API <Version>' -TestCases @(
            @{ Version = '3.0' }; @{ Version = '4.0' }
        ) {
            param($Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $source = [pscustomobject]@{
                type = 'Script'; name = 'Minimal'; platform = 'Windows'; language = 'PowerShell'
                script_text = 'Write-Output 1'
            }
            if ($Version -eq '4.0') {
                $source.type = 'ScriptConfiguration'
                $source | Add-Member -NotePropertyName id -NotePropertyValue 'config_id'
                $source = [pscustomobject]@{ type = 'Script'; configuration = $source }
            }
            $body = Get-Action1ScriptConfiguration $source
            $config = $body
            if ($Version -eq '4.0') { $config = $body.configuration }
            $config.description | Should BeExactly ''
            $config.reboot_exit_codes | Should BeExactly ''
            $config.params.GetType().IsArray | Should Be $true
            ($body | ConvertTo-Json -Depth 20 -Compress) | Should Match '"params":\[\]'
            if ($Version -eq '3.0') {
                $config.builtin | Should BeExactly 'no'
                $config.status | Should BeExactly 'Published'
                $config.file_name | Should BeExactly ''
            }
        }

        It 'rejects invalid inputs and parameter combinations before fetching' {
            { Get-Action1ScriptConfiguration -Script $null } | Should Throw
            { Get-Action1ScriptConfiguration -Script '{}' } | Should Throw
            { Get-Action1ScriptConfiguration -Script @() } | Should Throw
            { Get-Action1ScriptConfiguration -Script @{} } | Should Throw
            { Get-Action1ScriptConfiguration -Script @{ type = 'Script'; items = @() } } | Should Throw
            { Get-Action1ScriptConfiguration -Script @{ type = 'AutomationSchedule' } } | Should Throw
            { Get-Action1ScriptConfiguration -ScriptId $null } | Should Throw
            { Get-Action1ScriptConfiguration -ScriptId '' } | Should Throw
            { Get-Action1ScriptConfiguration -ScriptId ' ' } | Should Throw
            { Get-Action1ScriptConfiguration -Script $script:configurationNestedScript `
                -ScriptId resource_id } | Should Throw
            Assert-MockCalled Get-Action1Script -Times 0 -Exactly -Scope It
        }

        It 'rejects a malformed nested configuration' -TestCases @(
            @{ Configuration = $null }; @{ Configuration = '{}' }; @{ Configuration = @() }
            @{ Configuration = @{ type = 'AutomationScheduleConfiguration' } }
            @{ Configuration = @{ type = 'ScriptConfiguration'; id = '' } }
        ) {
            param($Configuration)
            $source = @{
                type = 'Script'; configuration = $Configuration
            }
            { Get-Action1ScriptConfiguration -Script $source } | Should Throw
        }

        It 'rejects malformed fields rather than silently replacing them' -TestCases @(
            @{ Property = 'name'; Value = ' ' }
            @{ Property = 'script_text'; Value = $null }
            @{ Property = 'platform'; Value = 'Unknown' }
            @{ Property = 'language'; Value = 'Bash' }
            @{ Property = 'params'; Value = @($null) }
            @{ Property = 'params'; Value = @(@{ name = 'Invalid'; type = 'Boolean' }) }
            @{ Property = 'reboot_exit_codes'; Value = '-1' }
        ) {
            param($Property, $Value)
            $script:configurationNestedScript.configuration |
                Add-Member -NotePropertyName $Property -NotePropertyValue $Value -Force
            { Get-Action1ScriptConfiguration $script:configurationNestedScript } | Should Throw
        }

        It 'rejects response formats that do not match the session' {
            { Get-Action1ScriptConfiguration $script:configurationFlatScript } | Should Throw
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            { Get-Action1ScriptConfiguration $script:configurationNestedScript } | Should Throw
        }

        It 'propagates fetch errors and rejects an empty fetch result' {
            Mock Get-Action1Script { throw 'Synthetic fetch failure.' }
            { Get-Action1ScriptConfiguration -ScriptId resource_id } |
                Should Throw 'Synthetic fetch failure.'
            Mock Get-Action1Script { $null }
            { Get-Action1ScriptConfiguration -ScriptId resource_id } | Should Throw
        }
    }
}
