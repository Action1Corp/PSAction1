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
    Describe 'Resolve-Action1Organization parameter validation' {
        BeforeEach {
            Mock Get-Action1Organizations { throw 'Validation must precede lookup.' }
            Mock Invoke-Action1ApiRequest { throw 'Tests must not call the API.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            Assert-MockCalled Get-Action1Organizations -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'declares separate mandatory ByName and ById parameter sets' {
            $command = Get-Command Resolve-Action1Organization

            ($command.ParameterSets.Name | Sort-Object) -join ',' |
                Should Be 'ById,ByName'
            $command.Parameters['OrgName'].ParameterSets.Count | Should Be 1
            $command.Parameters['OrgName'].ParameterSets['ByName'].IsMandatory |
                Should Be $true
            $command.Parameters['OrgId'].ParameterSets.Count | Should Be 1
            $command.Parameters['OrgId'].ParameterSets['ById'].IsMandatory |
                Should Be $true
        }

        It 'rejects simultaneous name and ID arguments' {
            $bindingError = $null
            try {
                Resolve-Action1Organization -OrgName 'Accounting' `
                    -OrgId '11111111-1111-1111-1111-111111111111'
            }
            catch {
                $bindingError = $_
            }

            $bindingError.FullyQualifiedErrorId | Should Match '^AmbiguousParameterSet'
        }

        It 'rejects <Label> before retrieving organizations' -TestCases @(
            @{ Label = 'null name'; ParameterName = 'OrgName'; Value = $null }
            @{ Label = 'empty name'; ParameterName = 'OrgName'; Value = '' }
            @{ Label = 'blank name'; ParameterName = 'OrgName'; Value = " `t`r`n" }
            @{ Label = 'null ID'; ParameterName = 'OrgId'; Value = $null }
            @{ Label = 'empty ID'; ParameterName = 'OrgId'; Value = '' }
            @{ Label = 'blank ID'; ParameterName = 'OrgId'; Value = ' ' }
            @{ Label = 'malformed ID'; ParameterName = 'OrgId'; Value = 'invalid' }
            @{
                Label = 'ID without GUID separators'
                ParameterName = 'OrgId'
                Value = '11111111111111111111111111111111'
            }
            @{
                Label = 'ID with GUID braces'
                ParameterName = 'OrgId'
                Value = '{11111111-1111-1111-1111-111111111111}'
            }
        ) {
            param($ParameterName, $Value)

            $arguments = @{}
            $arguments[$ParameterName] = $Value

            { Resolve-Action1Organization @arguments } | Should Throw
        }
    }
}
