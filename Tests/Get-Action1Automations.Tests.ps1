# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Get-Action1Automations public contract' {
    It 'exports the renamed command with the existing paging parameter sets' {
        $command = Get-Command Get-Action1Automations -Module PSAction1
        $command.ParameterSets.Name -contains 'AllAutomationSchedules' | Should Be $true
        $command.ParameterSets.Name -contains 'AsPage' | Should Be $true
        $command.Parameters['AsPages'].Aliases -contains 'AsPage' | Should Be $true
        $command.OutputType[0].Type | Should Be ([PSCustomObject])
        (Get-Module PSAction1).ExportedFunctions.ContainsKey(
            'Get-Action1AutomationSchedules'
        ) | Should Be $false
    }
}

InModuleScope PSAction1 {
    Describe 'Get-Action1Automations' {
        BeforeEach {
            $script:savedAutomationsBaseUri = $script:Action1_BaseURI
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:automationItem = [pscustomobject]@{ id = 'synthetic_schedule' }
            $script:automationPage = [pscustomobject]@{
                items = @($script:automationItem)
                total_items = '1'
                from = '0'
                limit = '200'
                next_page = ''
            }
            Mock Initialize-Action1DefaultOrg { $true }
            Mock Get-Action1DefaultOrgId { '22222222-2222-2222-2222-222222222222' }
            Mock Invoke-Action1ApiRequest { $script:automationPage }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $savedAutomationsBaseUri
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'streams schedule items from the existing route for API <Version>' -TestCases @(
            @{ Version = '3.0' }
            @{ Version = '4.0' }
        ) {
            param($Version)

            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $output = @(Get-Action1Automations)
            $output.Count | Should Be 1
            [object]::ReferenceEquals($output[0], $automationItem) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'GET' -and
                    $Path -eq ($script:Action1_BaseURI + '/automations/schedules/' +
                        '22222222-2222-2222-2222-222222222222') -and
                    $AddArgs -eq 'from=0&limit=200'
                }
        }

        It 'returns page envelopes through the existing AsPage alias' {
            $script:automationPage.limit = '50'
            $output = @(Get-Action1Automations -AsPage -Limit 50)
            $output.Count | Should Be 1
            $output[0].PageNumber | Should Be 1
            [object]::ReferenceEquals($output[0].Items[0], $automationItem) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter { $AddArgs -eq 'from=0&limit=50' }
        }

        It 'rejects an invalid page size before requesting schedules' {
            { Get-Action1Automations -Limit 0 } | Should Throw
            { Get-Action1Automations -Limit 201 } | Should Throw
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }
    }
}
