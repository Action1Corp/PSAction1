# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. Synthetic fixtures; no network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Script builder public contracts' {
    It 'exports both builders with the supplied parameter types and sets' {
        $command = Get-Command New-Action1ScriptConfiguration -Module PSAction1
        $command.OutputType.Type | Should Be ([PSCustomObject])
        $command.Parameters['ScriptParams'].ParameterType | Should Be ([PSCustomObject[]])
        $command.Parameters['RebootExitCodes'].ParameterType | Should Be ([int[]])
        $command.Parameters['ExistingScript'].ParameterType | Should Be ([object])
        $command.Parameters.ContainsKey('ApiVersion') | Should Be $false
        $command.Parameters.ContainsKey('WhatIf') | Should Be $false
        $command.Parameters['Builtin'].ParameterType | Should Be ([string])
        foreach ($parameterSet in $command.ParameterSets) {
            ($parameterSet.Parameters | Where-Object { $_.Name -eq 'ScriptText' }).IsMandatory |
                Should Be $true
        }
        @($command.ParameterSets | Where-Object { $_.Name -eq 'FromAutomation' }).Count | Should Be 0
        @($command.ParameterSets | Where-Object { $_.Name -eq 'Create' }).Count | Should Be 1
        $existingSet = $command.ParameterSets | Where-Object { $_.Name -eq 'FromExistingScript' }
        ($existingSet.Parameters | Where-Object { $_.Name -eq 'Name' }).IsMandatory | Should Be $false
        ($command.ParameterSets | Where-Object { $_.Name -eq 'Create' }).Parameters |
            Where-Object { $_.Name -eq 'Name' } | ForEach-Object { $_.IsMandatory | Should Be $true }
        (Get-Command New-Action1ScriptParam -Module PSAction1).OutputType.Type |
            Should Be ([PSCustomObject])
        (Get-Module PSAction1).ExportedFunctions.ContainsKey('Get-Action1ScriptTemplate') |
            Should Be $false
    }
}

Describe 'New-Action1ScriptParam' {
    It 'normalizes the type and keeps defaults as strings for <Type>' -TestCases @(
        @{ Type = 'int'; Expected = 'Int' }
        @{ Type = 'string'; Expected = 'String' }
        @{ Type = 'float'; Expected = 'Float' }
        @{ Type = 'datetimestring'; Expected = 'DateTimeString' }
    ) {
        param($Type, $Expected)
        $result = New-Action1ScriptParam -Name 'Host Name' -Type $Type -DefaultValue '42'
        $result.name | Should Be 'Host Name'
        $result.type | Should BeExactly $Expected
        $result.default | Should BeExactly '42'
        $result.default.GetType() | Should Be ([string])
        ($result.PSObject.Properties.Name -join ',') | Should Be 'name,type,default'
    }

    It 'uses an empty default when omitted or explicitly empty' {
        (New-Action1ScriptParam -Name Test -Type String).default | Should BeExactly ''
        (New-Action1ScriptParam -Name Test -Type String -DefaultValue '').default |
            Should BeExactly ''
    }

    It 'rejects invalid names and types' {
        { New-Action1ScriptParam -Name ' ' -Type Int } | Should Throw
        { New-Action1ScriptParam -Name '' -Type Int } | Should Throw
        { New-Action1ScriptParam -Name $null -Type Int } | Should Throw
        { New-Action1ScriptParam -Name Test -Type Boolean } | Should Throw
    }
}

InModuleScope PSAction1 {
    Describe 'New-Action1ScriptConfiguration' {
        BeforeEach {
            $script:builderSavedBaseUri = $script:Action1_BaseURI
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:builderFlatScript = [pscustomobject]@{
                id = 'existing_script_123'; type = 'Script'; name = 'Existing script'
                description = 'Original description'; platform = 'Windows'; language = 'PowerShell'
                script_text = 'Write-Output $Value'; reboot_exit_codes = '2,3010'
                params = @([pscustomobject]@{ name = 'Value'; type = 'String'; default = 'old' })
                builtin = 'no'; status = 'Published'
                self = 'https://example.invalid/script'; enterprise_id = 'response-only'
                success_codes = '0'
            }
            $script:builderNestedScript = [pscustomobject]@{
                id = 'resource_id'; type = 'Script'; configuration = [pscustomobject]@{
                    id = 'configuration_id'; type = 'ScriptConfiguration'; name = 'Existing script'
                    description = 'Original description'; platform = 'Linux'; language = 'Bash'
                    script_text = 'echo "$Value"'; reboot_exit_codes = '2,3010'
                    params = @([pscustomobject]@{ name = 'Value'; type = 'String'; default = 'old' })
                    builtin = 'yes'
                }
                signatures = @([pscustomobject]@{ object_signature = @{ value = 'stale' } })
            }
            Mock Invoke-Action1ApiRequest { throw 'Builders must not call the API.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
            Mock Add-Action1Signature { throw 'Builders must not sign.' }
            Mock Get-Action1DefaultOrgId { throw 'Script builders must not resolve an organization.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $script:builderSavedBaseUri
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Get-Action1DefaultOrgId -Times 0 -Exactly -Scope It
        }

        It 'builds the schema for API <Version> and serializes arrays and strings' -TestCases @(
            @{ Version = '3.0' }; @{ Version = '4.0' }
        ) {
            param($Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $result = New-Action1ScriptConfiguration -Name 'Test script' -Description 'Test' `
                -Platform Windows -Language Powershell -ScriptText 'Write-Output $Value' `
                -ScriptParams @(New-Action1ScriptParam -Name Value -Type Int -DefaultValue '1') `
                -RebootExitCodes 0,3010
            $config = $result
            if ($Version -eq '4.0') {
                $config = $result.configuration
                $config.id | Should Match '^test_script_[0-9]+$'
                $config.type | Should BeExactly 'ScriptConfiguration'
                ($result.PSObject.Properties.Name -join ',') | Should Be 'configuration'
                ($config.PSObject.Properties.Name -contains 'builtin') | Should Be $false
                ($config.PSObject.Properties.Name -contains 'organization_id') | Should Be $false
            }
            else {
                $config.builtin | Should Be 'no'
                $config.status | Should Be 'Published'
                $config.file_name | Should BeExactly ''
                ($config.PSObject.Properties.Name -contains 'id') | Should Be $false
                ($config.PSObject.Properties.Name -contains 'type') | Should Be $false
            }
            $config.name | Should Be 'Test script'
            $config.description | Should Be 'Test'
            $config.language | Should BeExactly 'PowerShell'
            $config.reboot_exit_codes | Should BeExactly '0,3010'
            $config.script_text | Should Be 'Write-Output $Value'
            $config.params.GetType().IsArray | Should Be $true
            $config.params.Count | Should Be 1
            $config.params[0].default | Should BeExactly '1'
            ($result | ConvertTo-Json -Depth 20 -Compress) | Should Match '"params":\[\{'
        }

        It 'uses the configured shared version constants instead of numeric literals' {
            $savedDefault = $script:Action1_ApiVersionDefault
            $savedEtp = $script:Action1_ApiVersionETP
            try {
                $script:Action1_ApiVersionDefault = '3.7'
                $script:Action1_ApiVersionETP = '4.9'
                $script:Action1_BaseURI = 'https://example.invalid/api/4.9'
                (New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test).configuration.type |
                    Should Be 'ScriptConfiguration'
                $script:Action1_BaseURI = 'https://example.invalid/api/3.7'
                (New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test).status | Should Be 'Published'
            }
            finally {
                $script:Action1_ApiVersionDefault = $savedDefault
                $script:Action1_ApiVersionETP = $savedEtp
            }
        }

        It 'loads fresh templates from the module directory for API <Version>' -TestCases @(
            @{ Version = '3.0' }; @{ Version = '4.0' }
        ) {
            param($Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            Push-Location ([IO.Path]::GetTempPath())
            try {
                $first = New-Action1ScriptConfiguration -Name First -ScriptText 'Write-Output 1'
                $firstConfig = $first
                if ($Version -eq '4.0') { $firstConfig = $first.configuration }
                $firstConfig.params += New-Action1ScriptParam -Name Changed -Type String
                $firstConfig.description = 'Changed locally'

                $second = New-Action1ScriptConfiguration -Name Second -ScriptText 'Write-Output 2'
                $secondConfig = $second
                if ($Version -eq '4.0') { $secondConfig = $second.configuration }
                $secondConfig.params.Count | Should Be 0
                $secondConfig.description | Should BeExactly ''
                $secondConfig.name | Should Be 'Second'

                $template = Get-Action1ScriptTemplate
                $templateConfig = $template
                if ($Version -eq '4.0') { $templateConfig = $template.configuration }
                $templateConfig.name | Should BeExactly ''
                $templateConfig.script_text | Should BeExactly ''
                $templateConfig.params.Count | Should Be 0
                ($template.PSObject.Properties.Name -contains 'signatures') | Should Be $false
            }
            finally {
                Pop-Location
            }
        }

        It 'defaults platform and language and retains empty collections' {
            $config = (New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test).configuration
            $config.platform | Should Be 'Windows'
            $config.language | Should BeExactly 'PowerShell'
            $config.script_text | Should BeExactly 'Write-Output 1'
            $config.description | Should BeExactly ''
            $config.params.Count | Should Be 0
            ($config | ConvertTo-Json -Compress) | Should Match '"params":\[\]'
        }

        It 'defaults to Bash for <Platform>' -TestCases @(
            @{ Platform = 'Mac' }; @{ Platform = 'Linux' }
        ) {
            param($Platform)
            $config = (New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test -Platform $Platform).configuration
            $config.platform | Should Be $Platform
            $config.language | Should Be 'Bash'
        }

        It 'accepts Windows Command and canonicalizes platform casing' {
            $config = (New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test `
                -Platform windows -Language command).configuration
            $config.platform | Should BeExactly 'Windows'
            $config.language | Should BeExactly 'Command'
        }

        It 'rejects incompatible platform and language for <Platform>/<Language>' -TestCases @(
            @{ Platform = 'Windows'; Language = 'Bash' }
            @{ Platform = 'Mac'; Language = 'Powershell' }
            @{ Platform = 'Linux'; Language = 'Command' }
        ) {
            param($Platform, $Language)
            $arguments = @{ Platform = $Platform; Language = $Language }
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test @arguments } | Should Throw
        }

        It 'preserves explicit IDs and does not change an ID when renaming an existing script' {
            (New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test -Id supplied_id).configuration.id |
                Should Be 'supplied_id'
            $result = New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript $script:builderNestedScript `
                -Name 'Renamed script'
            $result.configuration.id | Should Be 'configuration_id'
            $result.configuration.name | Should Be 'Renamed script'
            (New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript $script:builderNestedScript `
                -Id replacement).configuration.id | Should Be 'replacement'
        }

        It 'rebuilds a flat API 3 script and excludes response fields and Id' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $result = New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript $script:builderFlatScript `
                -Id ignored_for_flat_body -Description 'Updated description'
            $result.name | Should Be 'Existing script'
            $result.description | Should Be 'Updated description'
            $result.status | Should Be 'Published'
            ($result.PSObject.Properties.Name | Sort-Object) -join ',' | Should Be (
                'builtin,description,file_name,language,name,params,platform,reboot_exit_codes,script_text,status'
            )
            $script:builderFlatScript.description | Should Be 'Original description'
        }

        It 'accepts the API 3 Get-Action1Script response and preserves builtin yes' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $script:builderFlatScript.builtin = 'yes'
            $result = New-Action1ScriptConfiguration -ExistingScript $script:builderFlatScript `
                -ScriptText $script:builderFlatScript.script_text
            $result.builtin | Should BeExactly 'yes'
            $result.script_text | Should BeExactly $script:builderFlatScript.script_text
            $result.file_name | Should BeExactly ''
            foreach ($field in @('id', 'type', 'self', 'enterprise_id', 'success_codes')) {
                ($result.PSObject.Properties.Name -contains $field) | Should Be $false
            }
        }

        It 'accepts the API 4 Get-Action1Script response without reboot codes' {
            $script:builderNestedScript.configuration.PSObject.Properties.Remove('reboot_exit_codes')
            $script:builderNestedScript.PSObject.Properties.Remove('signatures')
            $result = New-Action1ScriptConfiguration -ExistingScript $script:builderNestedScript `
                -ScriptText $script:builderNestedScript.configuration.script_text
            $result.configuration.id | Should Be 'configuration_id'
            $result.configuration.script_text |
                Should BeExactly $script:builderNestedScript.configuration.script_text
            $result.configuration.reboot_exit_codes | Should BeExactly ''
            ($result.configuration.PSObject.Properties.Name -contains 'builtin') | Should Be $false
        }

        It 'sets builtin <Builtin> for new non-ETP objects' -TestCases @(
            @{ Builtin = 'yes' }; @{ Builtin = 'no' }; @{ Builtin = 'YES' }
        ) {
            param($Builtin)
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $result = New-Action1ScriptConfiguration -Name Test -ScriptText 'Write-Output 1' `
                -Builtin $Builtin
            $result.builtin | Should BeExactly $Builtin.ToLowerInvariant()
        }

        It 'overrides inherited builtin without changing the existing script' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $script:builderFlatScript.builtin = 'yes'
            $result = New-Action1ScriptConfiguration -ExistingScript $script:builderFlatScript `
                -ScriptText 'Write-Output 2' -Builtin no
            $result.builtin | Should BeExactly 'no'
            $result.script_text | Should BeExactly 'Write-Output 2'
            $script:builderFlatScript.builtin | Should BeExactly 'yes'
            $script:builderFlatScript.script_text | Should BeExactly 'Write-Output $Value'
        }

        It 'omits builtin for ETP even when explicitly supplied' {
            $result = New-Action1ScriptConfiguration -Name Test -ScriptText 'Write-Output 1' `
                -Builtin yes
            ($result.PSObject.Properties.Name -contains 'builtin') | Should Be $false
            ($result.configuration.PSObject.Properties.Name -contains 'builtin') | Should Be $false
        }

        It 'rejects invalid builtin values and permits correcting inherited values' {
            { New-Action1ScriptConfiguration -Name Test -ScriptText 'Write-Output 1' `
                -Builtin invalid } | Should Throw
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $script:builderFlatScript.builtin = 'invalid'
            { New-Action1ScriptConfiguration -ExistingScript $script:builderFlatScript `
                -ScriptText 'Write-Output 1' } | Should Throw
            (New-Action1ScriptConfiguration -ExistingScript $script:builderFlatScript `
                -ScriptText 'Write-Output 1' -Builtin no).builtin | Should BeExactly 'no'
        }

        It 'rejects null and empty ScriptText in both parameter sets' {
            { New-Action1ScriptConfiguration -Name Test -ScriptText $null } | Should Throw
            { New-Action1ScriptConfiguration -Name Test -ScriptText '' } | Should Throw
            { New-Action1ScriptConfiguration -ExistingScript $script:builderNestedScript `
                -ScriptText $null } | Should Throw
            { New-Action1ScriptConfiguration -ExistingScript $script:builderNestedScript `
                -ScriptText '' } | Should Throw
        }

        It 'rebuilds nested objects without mutating source arrays or keeping signatures' {
            $before = $script:builderNestedScript | ConvertTo-Json -Depth 20 -Compress
            $result = New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript $script:builderNestedScript
            $result.configuration.params[0].default = 'changed'
            $result.configuration.description = 'changed'
            ($script:builderNestedScript | ConvertTo-Json -Depth 20 -Compress) |
                Should BeExactly $before
            ($result.PSObject.Properties.Name -contains 'signatures') | Should Be $false
            ($result.configuration.PSObject.Properties.Name -contains 'builtin') | Should Be $false
            $result.configuration.reboot_exit_codes | Should BeExactly '2,3010'
        }

        It 'accepts dictionaries and preserves explicit organization scope <Scope>' -TestCases @(
            @{ Scope = 'all' }; @{ Scope = '11111111-1111-1111-1111-111111111111' }
        ) {
            param($Scope)
            $result = New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript @{
                configuration = @{
                    id = 'existing'; name = 'Existing'; organization_id = $Scope
                }
                signatures = @(@{ value = 'stale' })
            }
            $result.configuration.organization_id | Should BeExactly $Scope
            $result.configuration.id | Should Be 'existing'
        }

        It 'replaces complete arrays and permits clearing optional fields' {
            $result = New-Action1ScriptConfiguration -ExistingScript $script:builderNestedScript `
                -ScriptParams @() -RebootExitCodes @() -Description '' -ScriptText 'echo updated'
            $result.configuration.params.Count | Should Be 0
            $result.configuration.reboot_exit_codes | Should BeExactly ''
            $result.configuration.description | Should BeExactly ''
            $result.configuration.script_text | Should BeExactly 'echo updated'
            $result = New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript $script:builderNestedScript `
                -ScriptParams @(New-Action1ScriptParam -Name Replacement -Type Float) `
                -RebootExitCodes 5
            $result.configuration.params.Count | Should Be 1
            $result.configuration.params[0].name | Should Be 'Replacement'
            $result.configuration.reboot_exit_codes | Should BeExactly '5'
        }

        It 'accepts a flat script in ETP and preserves its existing ID' {
            $result = New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript $script:builderFlatScript
            $result.configuration.id | Should Be 'existing_script_123'
            $result.configuration.type | Should BeExactly 'ScriptConfiguration'
        }

        It 'requires an explicit ID if the existing ETP configuration lacks one' {
            $source = @{ name = 'Existing' }
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript $source } | Should Throw
            (New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript $source -Id repaired).configuration.id |
                Should Be 'repaired'
        }

        It 'rejects null, empty, whitespace, and invalid explicit values' {
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name ' ' } | Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name '' } | Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name $null } | Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test -Id ' ' } | Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test -Platform Unknown } | Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test -Language Python } | Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test -RebootExitCodes 0,-1 } | Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test -RebootExitCodes $null } | Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test -ScriptParams $null } | Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test -ScriptParams @($null) } | Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test -ScriptParams @([pscustomobject]@{}) } |
                Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test -ScriptParams @(
                [pscustomobject]@{ name = 'Test'; type = 'Boolean' }
            ) } | Should Throw
        }

        It 'rejects malformed or unrelated existing objects' {
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript $null } | Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript '{}' } | Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript @() } | Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript @{} -Id existing } | Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript @{ items = @() } } | Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript @{ type = 'AutomationInstance' } } |
                Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript @{ configuration = $null } } |
                Should Throw
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript @{
                configuration = @{ type = 'AutomationScheduleConfiguration' }
            } } | Should Throw
        }

        It 'rejects invalid inherited language and exit codes unless explicitly corrected' {
            $script:builderNestedScript.configuration.language = 'Command'
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript $script:builderNestedScript } |
                Should Throw
            $script:builderNestedScript.configuration.reboot_exit_codes = '-1'
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript $script:builderNestedScript `
                -Language Bash } | Should Throw
            (New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript $script:builderNestedScript `
                -Language Bash -RebootExitCodes 0).configuration.reboot_exit_codes |
                Should BeExactly '0'
        }

        It 'rejects a nested existing body in an API 3 session' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -ExistingScript $script:builderNestedScript } |
                Should Throw
        }

        It 'rejects an unsupported or unconfigured session' {
            $script:Action1_BaseURI = 'https://example.invalid/api/9.9'
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test } | Should Throw
            $script:Action1_BaseURI = $null
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test } | Should Throw
        }
    }
}
