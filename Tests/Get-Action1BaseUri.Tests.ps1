# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Get-Action1BaseUri export' {
    It 'exports the command from the module manifest' {
        $command = Get-Command Get-Action1BaseUri -Module PSAction1
        $command.Name | Should Be 'Get-Action1BaseUri'
    }
}

InModuleScope PSAction1 {
    Describe 'Get-Action1BaseUri' {
        BeforeEach {
            $script:savedBaseUri = $script:Action1_BaseURI
        }

        AfterEach {
            $script:Action1_BaseURI = $script:savedBaseUri
        }

        It 'returns the configured <BaseUri> unchanged' -TestCases @(
            @{ BaseUri = 'https://example.invalid/api/3.0' }
            @{ BaseUri = 'https://example.invalid/api/4.0/' }
        ) {
            param($BaseUri)

            $script:Action1_BaseURI = $BaseUri
            $output = @(Get-Action1BaseUri)

            $output.Count | Should Be 1
            $output[0] | Should Be $BaseUri
            ($output[0] -is [string]) | Should Be $true
        }

        It 'produces no output for an unset base URI (<BaseUri>)' -TestCases @(
            @{ BaseUri = $null }
            @{ BaseUri = '' }
            @{ BaseUri = '   ' }
        ) {
            param($BaseUri)

            $script:Action1_BaseURI = $BaseUri

            @(Get-Action1BaseUri).Count | Should Be 0
        }
    }
}
