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
    It 'exports creation-only configuration and parameter builders' {
        $command = Get-Command New-Action1ScriptConfiguration -Module PSAction1
        $command.OutputType.Type | Should Be ([PSCustomObject])
        $command.Parameters['ScriptParams'].ParameterType | Should Be ([PSCustomObject[]])
        $command.Parameters['RebootExitCodes'].ParameterType | Should Be ([int[]])
        $command.Parameters.ContainsKey('Builtin') | Should Be $false
        $command.Parameters.ContainsKey('ExistingScript') | Should Be $false
        $command.Parameters.ContainsKey('ApiVersion') | Should Be $false
        $command.Parameters.ContainsKey('WhatIf') | Should Be $false
        @($command.ParameterSets).Count | Should Be 1
        foreach ($name in @('Name', 'ScriptText')) {
            ($command.ParameterSets[0].Parameters | Where-Object { $_.Name -eq $name }).IsMandatory |
                Should Be $true
        }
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

        It 'rejects the removed ExistingScript parameter' {
            { New-Action1ScriptConfiguration -Name Test -ScriptText 'Write-Output 1' `
                -ExistingScript ([pscustomobject]@{ type = 'Script' }) } | Should Throw
        }

        It 'preserves an explicit ETP ID and omits it from API 3 bodies' {
            (New-Action1ScriptConfiguration -Name Test -ScriptText 'Write-Output 1' `
                -Id supplied_id).configuration.id | Should BeExactly 'supplied_id'
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $result = New-Action1ScriptConfiguration -Name Test -ScriptText 'Write-Output 1' `
                -Id ignored
            ($result.PSObject.Properties.Name -contains 'id') | Should Be $false
        }

        It 'rejects null or empty ScriptText' {
            { New-Action1ScriptConfiguration -Name Test -ScriptText $null } | Should Throw
            { New-Action1ScriptConfiguration -Name Test -ScriptText '' } | Should Throw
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

        It 'rejects the removed Builtin parameter for API <Version> with value <Value>' -TestCases @(
            foreach ($version in @('3.0', '4.0')) {
                foreach ($value in @('yes', 'no', 'YES', 'invalid')) {
                    @{ Version = $version; Value = $value }
                }
            }
        ) {
            param($Version, $Value)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $arguments = @{
                Name = 'Test'; ScriptText = 'Write-Output 1'; Builtin = $Value; ErrorAction = 'Stop'
            }
            { New-Action1ScriptConfiguration @arguments } |
                Should Throw 'A parameter cannot be found that matches parameter name'
        }

        It 'omits builtin for new ETP scripts' {
            $result = New-Action1ScriptConfiguration -Name Test -ScriptText 'Write-Output 1'
            ($result.PSObject.Properties.Name -contains 'builtin') | Should Be $false
            ($result.configuration.PSObject.Properties.Name -contains 'builtin') | Should Be $false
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

        It 'rejects an unsupported or unconfigured session' {
            $script:Action1_BaseURI = 'https://example.invalid/api/9.9'
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test } | Should Throw
            $script:Action1_BaseURI = $null
            { New-Action1ScriptConfiguration -ScriptText 'Write-Output 1' -Name Test } | Should Throw
        }
    }
}
