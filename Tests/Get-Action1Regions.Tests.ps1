# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Get-Action1Regions public contract' {
    It 'exports a parameterless getter from the module manifest' {
        $command = Get-Command Get-Action1Regions -Module PSAction1
        $command.Name | Should Be 'Get-Action1Regions'
        $command.Parameters.ContainsKey('Region') | Should Be $false
        $command.OutputType[0].Type | Should Be ([string])
    }
}

InModuleScope PSAction1 {
    Describe 'Get-Action1Regions local region list' {
        BeforeEach {
            $script:savedRegionsState = @{
                BaseUri = $script:Action1_BaseURI
                Region = $script:Action1_Region
                Token = $script:Action1_Token
                APIKey = $script:Action1_APIKey
                Secret = $script:Action1_Secret
                DebugEnabled = $script:Action1_DebugEnabled
                LegacyRegions = $script:Action1_LegacyRegions
            }
            $script:Action1_LegacyRegions = $script:Action1_LegacyRegions.Clone()
            $script:Action1_DebugEnabled = $false
            $script:regionsInformation = New-Object 'System.Collections.Generic.List[string]'

            Mock Invoke-Action1ApiRequest { throw 'Unexpected API request.' }
            Mock Invoke-Action1PagedGetRequest { throw 'Unexpected paged API request.' }
            Mock Test-Action1Credentials { throw 'Unexpected credential check.' }
            Mock Read-Host { throw 'Unexpected region prompt.' }
            Mock Write-Information { $script:regionsInformation.Add([string]$MessageData) }
        }

        AfterEach {
            $script:Action1_BaseURI = $savedRegionsState.BaseUri
            $script:Action1_Region = $savedRegionsState.Region
            $script:Action1_Token = $savedRegionsState.Token
            $script:Action1_APIKey = $savedRegionsState.APIKey
            $script:Action1_Secret = $savedRegionsState.Secret
            $script:Action1_DebugEnabled = $savedRegionsState.DebugEnabled
            $script:Action1_LegacyRegions = $savedRegionsState.LegacyRegions
        }

        It 'returns region strings in configuration order with inline legacy notes' {
            $output = @(Get-Action1Regions)
            $expectedRegions = @(
                'NorthAmerica', 'NA', 'NorthAmerica2', 'NA2',
                'NorthAmerica-2 (legacy - use NorthAmerica2)', 'NA-2 (legacy - use NA2)',
                'NorthAmerica3', 'NA3', 'Europe', 'EU', 'Europe2', 'EU2',
                'Australia', 'AU', 'UnitedKingdom', 'UK'
            )

            $output.Count | Should Be $expectedRegions.Count
            ($output -join ',') | Should BeExactly ($expectedRegions -join ',')
            foreach ($entry in $output) {
                ($entry -is [string]) | Should Be $true
            }
        }

        It 'marks legacy <Region> and recommends <Replacement>' -TestCases @(
            @{ Region = 'NA-2'; Replacement = 'NA2' }
            @{ Region = 'NorthAmerica-2'; Replacement = 'NorthAmerica2' }
        ) {
            param($Region, $Replacement)
            $output = @(Get-Action1Regions)

            ($output -ccontains "$Region (legacy - use $Replacement)") | Should Be $true
            ($output -contains $Region) | Should Be $false
        }

        It 'returns current names without annotations' {
            $currentRegions = @(Get-Action1Regions | Where-Object {
                $_ -notmatch '\(legacy - use '
            })

            $currentRegions.Count | Should Be 14
            foreach ($entry in $currentRegions) {
                Test-Action1Region -Region $entry | Should Be $true
            }
        }

        It 'lists regions without credentials, configuration, warnings, requests, or prompts' {
            $script:Action1_BaseURI = ''
            $script:Action1_Region = ''
            $script:Action1_Token = $null
            $script:Action1_APIKey = $null
            $script:Action1_Secret = $null

            $output = @(Get-Action1Regions -WarningAction Stop -WarningVariable regionWarnings)

            $output.Count | Should Be 16
            $regionWarnings.Count | Should Be 0
            $regionsInformation.Count | Should Be 0
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1PagedGetRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Test-Action1Credentials -Times 0 -Exactly -Scope It
            Assert-MockCalled Read-Host -Times 0 -Exactly -Scope It
        }

        It 'preserves the configured region, base URI, and cached token' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $script:Action1_Region = 'synthetic-region'
            $script:Action1_Token = [pscustomobject]@{ access_token = 'synthetic-token' }
            $previousToken = $script:Action1_Token

            $null = Get-Action1Regions

            $script:Action1_BaseURI | Should BeExactly 'https://example.invalid/api/3.0'
            $script:Action1_Region | Should BeExactly 'synthetic-region'
            [object]::ReferenceEquals($script:Action1_Token, $previousToken) | Should Be $true
        }

        It 'shares legacy metadata with prompt filtering and replacement warnings' {
            $script:Action1_LegacyRegions['EU2'] = 'Europe2'
            $output = @(Get-Action1Regions)
            ($output -ccontains 'EU2 (legacy - use Europe2)') | Should Be $true
            Mock Read-Host { 'EU2' }

            $region = Test-Action1Region -PassThru `
                -WarningVariable regionWarnings -WarningAction SilentlyContinue

            $region | Should BeExactly 'EU2'
            $regionsInformation[0] | Should Not Match '\bEU2\b'
            $regionWarnings.Count | Should Be 1
            [string]$regionWarnings[0] |
                Should BeExactly "'EU2' is a temporary region name. Please use 'Europe2' instead."
        }

        It 'keeps diagnostics out of the success stream when debug logging is enabled' {
            $script:Action1_DebugEnabled = $true
            Mock Write-Host {}

            $output = @(Get-Action1Regions)

            $output.Count | Should Be 16
            Assert-MockCalled Write-Host -Times 1 -Exactly -Scope It
            foreach ($entry in $output) {
                ($entry -is [string]) | Should Be $true
            }
        }
    }
}
