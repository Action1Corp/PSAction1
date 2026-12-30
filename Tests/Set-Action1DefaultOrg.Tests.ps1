# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Set-Action1DefaultOrg parameter binding' {
    It 'exports OrgId and OrgName with underscore aliases' {
        $command = Get-Command Set-Action1DefaultOrg -Module PSAction1

        $command.Parameters.ContainsKey('OrgId') | Should Be $true
        $command.Parameters.ContainsKey('OrgName') | Should Be $true
        $command.Parameters.ContainsKey('Org_ID') | Should Be $false
        $command.Parameters.ContainsKey('Org_Name') | Should Be $false
        $command.Parameters['OrgId'].Aliases -join ',' | Should Be 'Org_ID'
        $command.Parameters['OrgName'].Aliases -join ',' | Should Be 'Org_Name'
    }

    It 'requires the organization name when invoked without arguments' {
        # A runspace without an interactive host reports the requested parameter.
        $powerShell = [powershell]::Create()
        try {
            [void]$powerShell.AddCommand('Import-Module').AddParameter('Name', $modulePath)
            [void]$powerShell.Invoke()
            $powerShell.HadErrors | Should Be $false
            $powerShell.Commands.Clear()

            [void]$powerShell.AddScript('Set-Action1DefaultOrg')
            $output = @($powerShell.Invoke())

            $output.Count | Should Be 0
            $powerShell.Streams.Error.Count | Should Be 1
            $bindingError = $powerShell.Streams.Error[0]
            $bindingError.FullyQualifiedErrorId |
                Should Be 'MissingMandatoryParameter,Set-Action1DefaultOrg'
            $bindingError.Exception.Message | Should Match '\bOrgName\b'
            $bindingError.Exception.Message | Should Not Match '\bOrg_?ID\b'
        }
        finally {
            $powerShell.Dispose()
        }
    }
}

InModuleScope PSAction1 {
    Describe 'Set-Action1DefaultOrg organization selection' {
        BeforeEach {
            $script:savedDefaultOrgId = $script:Action1_Default_Org_Id
            $script:savedDefaultOrgName = $script:Action1_Default_Org_Name
            Mock Get-Action1Organizations {
                [pscustomobject]@{
                    id = '11111111-1111-1111-1111-111111111111'
                    name = 'Synthetic Organization'
                }
            }
            Mock Invoke-Action1ApiRequest { throw 'Tests must not call the API.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            $script:Action1_Default_Org_Id = $script:savedDefaultOrgId
            $script:Action1_Default_Org_Name = $script:savedDefaultOrgName
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'binds the first unnamed argument to the organization name' {
            $output = @(Set-Action1DefaultOrg 'Synthetic Organization')

            $output.Count | Should Be 0
            Get-Action1DefaultOrgId | Should Be '11111111-1111-1111-1111-111111111111'
            Get-Action1DefaultOrgName | Should Be 'Synthetic Organization'
            Assert-MockCalled Get-Action1Organizations -Times 1 -Exactly -Scope It

            $command = Get-Command Set-Action1DefaultOrg -Module PSAction1
            $command.Parameters['OrgName'].ParameterSets['ByName'].Position | Should Be 0
            $command.Parameters['OrgId'].ParameterSets['ById'].Position |
                Should Be ([int]::MinValue)
        }

        It 'accepts the explicit <ParameterName> parameter' -TestCases @(
            @{ ParameterName = 'Org_ID'; Value = '11111111-1111-1111-1111-111111111111' }
            @{ ParameterName = 'OrgId'; Value = '11111111-1111-1111-1111-111111111111' }
            @{ ParameterName = 'Org_Name'; Value = 'Synthetic Organization' }
            @{ ParameterName = 'OrgName'; Value = 'Synthetic Organization' }
        ) {
            param($ParameterName, $Value)
            $arguments = @{}
            $arguments[$ParameterName] = $Value

            $output = @(Set-Action1DefaultOrg @arguments)

            $output.Count | Should Be 0
            Get-Action1DefaultOrgId | Should Be '11111111-1111-1111-1111-111111111111'
            Get-Action1DefaultOrgName | Should Be 'Synthetic Organization'
            Assert-MockCalled Get-Action1Organizations -Times 1 -Exactly -Scope It
        }

        It 'rejects invalid -<ParameterName> before retrieving organizations' -TestCases @(
            @{ ParameterName = 'OrgId'; Value = 'invalid' }
            @{ ParameterName = 'Org_ID'; Value = 'invalid' }
            @{ ParameterName = 'OrgName'; Value = ' ' }
            @{ ParameterName = 'Org_Name'; Value = ' ' }
        ) {
            param($ParameterName, $Value)

            $arguments = @{}
            $arguments[$ParameterName] = $Value

            { Set-Action1DefaultOrg @arguments } | Should Throw
            Assert-MockCalled Get-Action1Organizations -Times 0 -Exactly -Scope It
        }
    }
}
