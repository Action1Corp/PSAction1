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
    Describe 'Set-Action1Debug state and parameter binding' {
        BeforeEach {
            $script:savedDebugEnabled = $script:Action1_DebugEnabled
            $script:Action1_DebugEnabled = $false
            Mock Write-Host {}
        }

        AfterEach {
            $script:Action1_DebugEnabled = $script:savedDebugEnabled
        }

        It 'enables debug mode when called without parameters' {
            $output = @(Set-Action1Debug)

            $output.Count | Should Be 0
            Get-Action1Debug | Should Be $true
        }

        It 'accepts an explicit named value of <Enabled>' -TestCases @(
            @{ Enabled = $true }
            @{ Enabled = $false }
        ) {
            param($Enabled)
            $script:Action1_DebugEnabled = -not $Enabled

            $output = @(Set-Action1Debug -Enabled $Enabled)

            $output.Count | Should Be 0
            Get-Action1Debug | Should Be $Enabled
        }

        It 'accepts an explicit positional value of <Enabled>' -TestCases @(
            @{ Enabled = $true }
            @{ Enabled = $false }
        ) {
            param($Enabled)
            $script:Action1_DebugEnabled = -not $Enabled

            $output = @(Set-Action1Debug $Enabled)

            $output.Count | Should Be 0
            Get-Action1Debug | Should Be $Enabled
        }
    }
}
