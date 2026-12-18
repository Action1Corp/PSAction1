# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. All URIs are synthetic.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

InModuleScope PSAction1 {
    Describe 'Get-Action1ApiVersion' {
        BeforeEach {
            $script:savedApiVersionBaseUri = $script:Action1_BaseURI
            Mock Invoke-Action1ApiRequest { throw 'Version detection must not call the API.' }
            Mock Test-Action1ETP { throw 'Version detection must not query enterprise settings.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $script:savedApiVersionBaseUri
        }

        It 'reads <Version> from the configured URI with suffix <Suffix>' -TestCases @(
            @{ Version = '3.0'; Suffix = '' }
            @{ Version = '3.0'; Suffix = '/' }
            @{ Version = '4.0'; Suffix = '' }
            @{ Version = '4.0'; Suffix = '/' }
        ) {
            param($Version, $Suffix)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version$Suffix"
            $result = @(Get-Action1ApiVersion)
            $result.Count | Should Be 1
            $result[0] | Should Be $Version
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Test-Action1ETP -Times 0 -Exactly -Scope It
        }

        It 'requires region configuration for empty URI state <Value>' -TestCases @(
            @{ Value = $null }
            @{ Value = '' }
            @{ Value = '   ' }
        ) {
            param($Value)
            $script:Action1_BaseURI = $Value
            { Get-Action1ApiVersion } | Should Throw 'Call Set-Action1Region'
        }

        It 'rejects malformed or unsupported URI <Value>' -TestCases @(
            @{ Value = '/api/4.0' }
            @{ Value = 'not a URI/api/4.0' }
            @{ Value = 'ftp://example.invalid/api/4.0' }
            @{ Value = 'https://example.invalid/api' }
            @{ Value = 'https://example.invalid/api/5.0' }
            @{ Value = 'https://example.invalid/api/4.0/enterprise' }
            @{ Value = 'https://example.invalid/api/4.0?query=value' }
            @{ Value = 'https://example.invalid/api/4.0#fragment' }
        ) {
            param($Value)
            $script:Action1_BaseURI = $Value
            { Get-Action1ApiVersion } | Should Throw 'Call Set-Action1Region'
        }

        It 'validates against the shared supported-version constants' {
            $originalDefault = $script:Action1_ApiVersionDefault
            $originalEtp = $script:Action1_ApiVersionETP
            try {
                $script:Action1_ApiVersionDefault = '3.7'
                $script:Action1_ApiVersionETP = '4.9'
                foreach ($version in @('3.7', '4.9')) {
                    $script:Action1_BaseURI = "https://example.invalid/api/$version"
                    Get-Action1ApiVersion | Should Be $version
                }
                $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
                { Get-Action1ApiVersion } | Should Throw 'unsupported'
            }
            finally {
                $script:Action1_ApiVersionDefault = $originalDefault
                $script:Action1_ApiVersionETP = $originalEtp
            }
        }

        It 'reflects region changes without retaining a cached version' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            Get-Action1ApiVersion | Should Be '3.0'
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            Get-Action1ApiVersion | Should Be '4.0'
        }
    }
}
