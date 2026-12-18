# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Get-Action1AutomationInstanceEndpointsResults public contract' {
    It 'exports the renamed command with its existing parameters and output type' {
        $command = Get-Command Get-Action1AutomationInstanceEndpointsResults -Module PSAction1
        $command.Parameters['AutomationInstanceId'].ParameterType | Should Be ([string])
        $command.Parameters['AsPages'].ParameterType | Should Be ([switch])
        $command.Parameters['Limit'].ParameterType | Should Be ([int])
        $command.DefaultParameterSet | Should Be 'AllEndpoints'
        $command.OutputType[0].Type | Should Be ([PSCustomObject])
        (Get-Module PSAction1).ExportedCommands.ContainsKey(
            'Get-Action1AutomationInstanceEndpoints'
        ) | Should Be $false
    }
}

InModuleScope PSAction1 {
    Describe 'Get-Action1AutomationInstanceEndpointsResults' {
        BeforeEach {
            $script:savedEndpointResultsBaseUri = $script:Action1_BaseURI
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:endpointResult = [pscustomobject]@{ id = 'synthetic_endpoint'; status = 'Success' }
            $script:endpointResultsPage = [pscustomobject]@{
                items = @($script:endpointResult)
                total_items = '1'
                from = '0'
                limit = '200'
                next_page = ''
            }
            Mock Initialize-Action1DefaultOrg { $true }
            Mock Get-Action1DefaultOrgId { 'synthetic_org' }
            Mock Invoke-Action1ApiRequest { $script:endpointResultsPage }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $savedEndpointResultsBaseUri
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'streams unchanged endpoint results through the existing route with default paging' {
            $output = Get-Action1AutomationInstanceEndpointsResults `
                -AutomationInstanceId synthetic_instance
            [object]::ReferenceEquals($output, $endpointResult) | Should Be $true
            Assert-MockCalled Initialize-Action1DefaultOrg -Times 1 -Exactly -Scope It
            Assert-MockCalled Get-Action1DefaultOrgId -Times 1 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'GET' -and
                    $Path -eq ('https://example.invalid/api/4.0/automations/instances/' +
                        'synthetic_org/synthetic_instance/endpoint-results') -and
                    $AddArgs -eq 'from=0&limit=200'
                }
        }

        It 'accepts a positional instance ID and returns page envelopes with a custom limit' {
            $script:endpointResultsPage.limit = '50'
            $output = Get-Action1AutomationInstanceEndpointsResults synthetic_instance `
                -AsPages -Limit 50
            $output.PageNumber | Should Be 1
            $output.Items.Count | Should Be 1
            [object]::ReferenceEquals($output.Items[0], $endpointResult) | Should Be $true
            $output.Limit | Should Be '50'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter { $AddArgs -eq 'from=0&limit=50' }
        }

        It 'rejects null or empty instance IDs before requesting data' {
            { Get-Action1AutomationInstanceEndpointsResults -AutomationInstanceId $null } |
                Should Throw
            { Get-Action1AutomationInstanceEndpointsResults -AutomationInstanceId '' } |
                Should Throw
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'rejects invalid page sizes before requesting data' {
            { Get-Action1AutomationInstanceEndpointsResults synthetic_instance -Limit 0 } |
                Should Throw
            { Get-Action1AutomationInstanceEndpointsResults synthetic_instance -Limit 201 } |
                Should Throw
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }
    }
}
