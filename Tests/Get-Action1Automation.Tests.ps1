# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Get-Action1Automation public contract' {
    It 'exports AutomationId with a compatible alias and existing output metadata' {
        $command = Get-Command Get-Action1Automation -Module PSAction1
        $command.Parameters['AutomationId'].ParameterType | Should Be ([string])
        $command.Parameters['AutomationId'].Aliases -contains 'AutomationInstanceId' |
            Should Be $true
        $command.Parameters.ContainsKey('AutomationInstanceId') | Should Be $false
        $command.OutputType[0].Type | Should Be ([PSCustomObject])
        (Get-Module PSAction1).ExportedFunctions.ContainsKey(
            'Get-Action1AutomationSchedule'
        ) | Should Be $false
    }
}

InModuleScope PSAction1 {
    Describe 'Get-Action1Automation' {
        BeforeEach {
            $script:savedAutomationBaseUri = $script:Action1_BaseURI
            $script:automationResponse = [pscustomobject]@{
                id = 'synthetic_schedule'
                type = 'AutomationSchedule'
            }
            Mock Initialize-Action1DefaultOrg { $true }
            Mock Get-Action1DefaultOrgId { '22222222-2222-2222-2222-222222222222' }
            Mock Invoke-Action1ApiRequest { $script:automationResponse }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $savedAutomationBaseUri
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'gets a schedule using AutomationId for API <Version>' -TestCases @(
            @{ Version = '3.0' }
            @{ Version = '4.0' }
        ) {
            param($Version)

            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $output = Get-Action1Automation -AutomationId synthetic_schedule
            [object]::ReferenceEquals($output, $automationResponse) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'GET' -and
                    $Path -eq ($script:Action1_BaseURI + '/automations/schedules/' +
                        '22222222-2222-2222-2222-222222222222/synthetic_schedule') -and
                    $Label -eq "Automation schedule 'synthetic_schedule'" -and
                    $null -eq $Body -and [string]::IsNullOrEmpty($AddArgs)
                }
        }

        It 'still accepts the AutomationInstanceId alias' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $output = Get-Action1Automation -AutomationInstanceId synthetic_schedule
            [object]::ReferenceEquals($output, $automationResponse) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'GET' -and
                    $Path -eq ($script:Action1_BaseURI + '/automations/schedules/' +
                        '22222222-2222-2222-2222-222222222222/synthetic_schedule') -and
                    $Label -eq "Automation schedule 'synthetic_schedule'"
                }
        }

        It 'still accepts an ID positionally' {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $output = Get-Action1Automation synthetic_schedule
            $output.id | Should Be 'synthetic_schedule'
        }

        It 'rejects null and empty IDs before making a request' {
            { Get-Action1Automation -AutomationId $null } | Should Throw
            { Get-Action1Automation -AutomationId '' } | Should Throw
            { Get-Action1Automation -AutomationInstanceId $null } | Should Throw
            { Get-Action1Automation -AutomationInstanceId '' } | Should Throw
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }
    }
}
