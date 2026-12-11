# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Remove-Action1Automation public contract' {
    It 'exports AutomationId with a compatible alias and existing confirmation metadata' {
        $command = Get-Command Remove-Action1Automation -Module PSAction1
        $command.Parameters['AutomationId'].ParameterType | Should Be ([string])
        $command.Parameters['AutomationId'].Aliases -contains 'AutomationInstanceId' |
            Should Be $true
        $command.Parameters.ContainsKey('AutomationInstanceId') | Should Be $false
        $command.Parameters.ContainsKey('Force') | Should Be $true
        $command.Parameters.ContainsKey('WhatIf') | Should Be $true
        $command.Parameters.ContainsKey('Confirm') | Should Be $true
        $command.ScriptBlock.Attributes[0].ConfirmImpact | Should Be 'High'
        $command.OutputType[0].Type | Should Be ([PSCustomObject])
        (Get-Module PSAction1).ExportedFunctions.ContainsKey(
            'Remove-Action1AutomationSchedule'
        ) | Should Be $false
    }
}

InModuleScope PSAction1 {
    Describe 'Remove-Action1Automation' {
        BeforeEach {
            $script:savedRemoveAutomationBaseUri = $script:Action1_BaseURI
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            Mock Initialize-Action1DefaultOrg { $true }
            Mock Get-Action1DefaultOrgId { '22222222-2222-2222-2222-222222222222' }
            Mock Invoke-Action1ApiRequest { '' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $savedRemoveAutomationBaseUri
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'deletes through the existing schedule route for API <Version>' -TestCases @(
            @{ Version = '3.0' }
            @{ Version = '4.0' }
        ) {
            param($Version)

            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $output = Remove-Action1Automation -AutomationId synthetic_schedule -Force
            $output.AutomationInstanceId | Should Be 'synthetic_schedule'
            $output.Status | Should Be 'Removed'
            $output.Response | Should Be ''
            ($output.PSObject.Properties.Name -join ',') |
                Should Be 'AutomationInstanceId,Status,Response'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'DELETE' -and $RawResponse -and
                    $Path -eq ($script:Action1_BaseURI + '/automations/schedules/' +
                        '22222222-2222-2222-2222-222222222222/synthetic_schedule') -and
                    $Label -eq "Delete automation schedule 'synthetic_schedule'" -and
                    $null -eq $Body
                }
        }

        It 'still accepts AutomationInstanceId as an alias' {
            $output = Remove-Action1Automation -AutomationInstanceId synthetic_schedule -Force
            $output.AutomationInstanceId | Should Be 'synthetic_schedule'
            $output.Status | Should Be 'Removed'
            $output.Response | Should Be ''
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'DELETE' -and $RawResponse -and
                    $Path -eq ($script:Action1_BaseURI + '/automations/schedules/' +
                        '22222222-2222-2222-2222-222222222222/synthetic_schedule')
                }
        }

        It 'still accepts the automation ID positionally' {
            $output = Remove-Action1Automation synthetic_schedule -Force
            $output.AutomationInstanceId | Should Be 'synthetic_schedule'
            $output.Status | Should Be 'Removed'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }

        It 'allows confirmation to be suppressed without Force' {
            $output = Remove-Action1Automation -AutomationId synthetic_schedule -Confirm:$false
            $output.AutomationInstanceId | Should Be 'synthetic_schedule'
            $output.Status | Should Be 'Removed'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }

        It 'honors WhatIf with Force and returns the existing skipped result' {
            $output = Remove-Action1Automation -AutomationId synthetic_schedule `
                -Force -WhatIf
            $output.AutomationInstanceId | Should Be 'synthetic_schedule'
            $output.Status | Should Be 'Skipped'
            $output.Response | Should BeNullOrEmpty
            Assert-MockCalled Initialize-Action1DefaultOrg -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'preserves the error and failed result for a null response' {
            Mock Invoke-Action1ApiRequest { $null }
            $removeErrors = @()
            $output = Remove-Action1Automation -AutomationId synthetic_schedule `
                -Force -ErrorAction SilentlyContinue -ErrorVariable removeErrors
            $output.AutomationInstanceId | Should Be 'synthetic_schedule'
            $output.Status | Should Be 'Failed'
            $output.Response | Should BeNullOrEmpty
            $removeErrors.Count | Should Be 1
        }

        It 'rejects null and empty IDs before making a request' {
            { Remove-Action1Automation -AutomationId $null -Force } | Should Throw
            { Remove-Action1Automation -AutomationId '' -Force } | Should Throw
            { Remove-Action1Automation -AutomationInstanceId $null -Force } | Should Throw
            { Remove-Action1Automation -AutomationInstanceId '' -Force } | Should Throw
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }
    }
}
