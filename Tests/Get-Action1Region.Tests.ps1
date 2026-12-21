# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

InModuleScope PSAction1 {
    Describe 'Get-Action1Region configured values and guidance' {
        BeforeEach {
            $script:savedCurrentRegionState = @{
                Region = $script:Action1_Region
                BaseUri = $script:Action1_BaseURI
                Token = $script:Action1_Token
            }
            $script:Action1_Region = ''
            $script:Action1_BaseURI = ''
            $script:currentRegionMessages = New-Object 'System.Collections.Generic.List[string]'

            Mock Write-Information {
                $script:currentRegionMessages.Add([string]$MessageData)
            }
            Mock Invoke-Action1ApiRequest { throw 'Unexpected API request.' }
            Mock Read-Host { throw 'Unexpected region prompt.' }
            Mock Set-Action1Region { throw 'Unexpected region selection.' }
            Mock Get-Action1Regions { throw 'Unexpected region list retrieval.' }
        }

        AfterEach {
            $script:Action1_Region = $savedCurrentRegionState.Region
            $script:Action1_BaseURI = $savedCurrentRegionState.BaseUri
            $script:Action1_Token = $savedCurrentRegionState.Token
        }

        It 'returns the configured <Region> without an informational message' -TestCases @(
            @{ Region = 'EU2' }
            @{ Region = 'eu2' }
            @{ Region = 'NA-2' }
        ) {
            param($Region)
            $script:Action1_Region = $Region

            $output = @(Get-Action1Region)

            $output.Count | Should Be 1
            $output[0] | Should BeExactly $Region
            $currentRegionMessages.Count | Should Be 0
        }

        It 'resolves a recognized base URI without an informational message' {
            $script:Action1_BaseURI = 'https://app.eu-2.action1.com/api/{0}/' -f
                $script:Action1_ApiVersionDefault

            $output = @(Get-Action1Region)

            $output.Count | Should Be 1
            $output[0] | Should BeExactly 'Europe2'
            $currentRegionMessages.Count | Should Be 0
        }

        It 'shows guidance when the region cannot be determined from <BaseUri>' -TestCases @(
            @{ Region = ''; BaseUri = $null }
            @{ Region = $null; BaseUri = '' }
            @{ Region = ' '; BaseUri = ' ' }
            @{ Region = ''; BaseUri = 'https://example.invalid/api/3.0' }
            @{ Region = ''; BaseUri = 'https://app.eu.action1.com/api/5.0' }
        ) {
            param($Region, $BaseUri)
            $script:Action1_Region = $Region
            $script:Action1_BaseURI = $BaseUri
            $previousToken = $script:Action1_Token

            $output = @(Get-Action1Region)

            $output.Count | Should Be 0
            $currentRegionMessages.Count | Should Be 1
            $currentRegionMessages[0] | Should BeExactly (
                'Action1 region is not yet configured. Call Set-Action1Region to set it, ' +
                'or Get-Action1Regions to see the list of supported regions.'
            )
            [object]::Equals($script:Action1_Region, $Region) | Should Be $true
            [object]::Equals($script:Action1_BaseURI, $BaseUri) | Should Be $true
            [object]::ReferenceEquals($script:Action1_Token, $previousToken) | Should Be $true
            Assert-MockCalled Write-Information -Times 1 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Read-Host -Times 0 -Exactly -Scope It
            Assert-MockCalled Set-Action1Region -Times 0 -Exactly -Scope It
            Assert-MockCalled Get-Action1Regions -Times 0 -Exactly -Scope It
        }
    }
}
