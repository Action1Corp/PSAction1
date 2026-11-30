# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Test-Action1ETP export' {
    It 'exports the command from the module manifest' {
        $command = Get-Command Test-Action1ETP -Module PSAction1
        $command.Name | Should Be 'Test-Action1ETP'
        $command.OutputType.Type | Should Be ([bool])
    }
}

InModuleScope PSAction1 {
    Describe 'Test-Action1ETP' {
        BeforeEach {
            $script:etpEnterprise = [pscustomobject]@{
                type = 'Enterprise'
                name = 'Synthetic enterprise'
                etp_enabled = 'yes'
            }
            Mock Get-Action1Enterprise { $script:etpEnterprise }
            Mock Write-Action1Debug {}
            Mock Invoke-Action1ApiRequest { throw 'Tests must not call the API.' }
        }

        It 'returns one true Boolean for an enterprise with ETP enabled and logs it' {
            $output = @(Test-Action1ETP)
            $output.Count | Should Be 1
            ($output[0] -is [bool]) | Should Be $true
            $output[0] | Should Be $true
            Assert-MockCalled Get-Action1Enterprise -Times 1 -Exactly -Scope It
            Assert-MockCalled Write-Action1Debug -Times 1 -Exactly -Scope It
            Assert-MockCalled Write-Action1Debug -Times 1 -Exactly -Scope It `
                -ParameterFilter { $Message -like "*Enterprise 'Synthetic enterprise'*" }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'compares yes case-insensitively' {
            $script:etpEnterprise.etp_enabled = 'YES'
            Test-Action1ETP | Should Be $true
        }

        It 'still returns true when the enterprise name is missing' {
            $script:etpEnterprise = [pscustomobject]@{ etp_enabled = 'yes' }
            Test-Action1ETP | Should Be $true
            Assert-MockCalled Write-Action1Debug -Times 1 -Exactly -Scope It
        }

        It 'returns false and logs when etp_enabled is <Label>' -TestCases @(
            @{ Label = 'no'; Value = 'no' }
            @{ Label = 'empty'; Value = '' }
            @{ Label = 'null'; Value = $null }
            @{ Label = 'whitespace padded'; Value = ' yes ' }
            @{ Label = 'a Boolean'; Value = $true }
            @{ Label = 'an array'; Value = @('yes', 'no') }
        ) {
            param($Value)
            $script:etpEnterprise.etp_enabled = $Value
            $output = @(Test-Action1ETP)
            $output.Count | Should Be 1
            ($output[0] -is [bool]) | Should Be $true
            $output[0] | Should Be $false
            Assert-MockCalled Write-Action1Debug -Times 1 -Exactly -Scope It
            Assert-MockCalled Write-Action1Debug -Times 1 -Exactly -Scope It `
                -ParameterFilter { $Message -like "*Enterprise 'Synthetic enterprise'*" }
        }

        It 'returns false and logs when the property is missing' {
            $script:etpEnterprise = [pscustomobject]@{ type = 'Enterprise' }
            Test-Action1ETP | Should Be $false
            Assert-MockCalled Write-Action1Debug -Times 1 -Exactly -Scope It
        }

        It 'returns false and logs when no enterprise is returned' {
            Mock Get-Action1Enterprise { $null }
            Test-Action1ETP | Should Be $false
            Assert-MockCalled Write-Action1Debug -Times 1 -Exactly -Scope It
        }

        It 'returns false and logs when the enterprise lookup throws' {
            Mock Get-Action1Enterprise { throw 'Synthetic enterprise lookup failure.' }
            Test-Action1ETP | Should Be $false
            Assert-MockCalled Write-Action1Debug -Times 1 -Exactly -Scope It
        }

        It 'returns false and logs when the enterprise lookup writes an error' {
            Mock Get-Action1Enterprise { Write-Error 'Synthetic enterprise lookup error.' }
            Test-Action1ETP | Should Be $false
            Assert-MockCalled Write-Action1Debug -Times 1 -Exactly -Scope It
        }
    }
}
