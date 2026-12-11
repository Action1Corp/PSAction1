# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Stop-Action1AutomationInstance public contract' {
    It 'exports the renamed command with its existing parameters and confirmation metadata' {
        $command = Get-Command Stop-Action1AutomationInstance -Module PSAction1
        $command.Parameters['AutomationInstanceId'].ParameterType | Should Be ([string])
        $command.Parameters.ContainsKey('Force') | Should Be $true
        $command.Parameters.ContainsKey('WhatIf') | Should Be $true
        $command.Parameters.ContainsKey('Confirm') | Should Be $true
        $command.ScriptBlock.Attributes[0].SupportsShouldProcess | Should Be $true
        $command.ScriptBlock.Attributes[0].ConfirmImpact | Should Be 'High'
        $command.OutputType[0].Type | Should Be ([PSCustomObject])
        (Get-Module PSAction1).ExportedCommands.ContainsKey(
            'Stop-Action1Automation'
        ) | Should Be $false
    }
}

InModuleScope PSAction1 {
    Describe 'Stop-Action1AutomationInstance' {
        BeforeEach {
            $script:savedStopAutomationBaseUri = $script:Action1_BaseURI
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:stopAutomationResponse = [pscustomobject]@{
                id = '0'
                type = 'Success'
                status = 200
                developer_message = 'Success'
                user_message = 'Success'
            }
            Mock Initialize-Action1DefaultOrg { $true }
            Mock Get-Action1DefaultOrgId { '22222222-2222-2222-2222-222222222222' }
            Mock Invoke-Action1ApiRequest { $script:stopAutomationResponse }
            Mock Add-Action1Signature { throw 'Stopping an instance must not sign a body.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $savedStopAutomationBaseUri
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'stops an instance through the existing route for API <Version>' -TestCases @(
            @{ Version = '3.0' }
            @{ Version = '4.0' }
        ) {
            param($Version)

            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $output = @(Stop-Action1AutomationInstance `
                -AutomationInstanceId synthetic_instance -Force)
            $output.Count | Should Be 1
            [object]::ReferenceEquals($output[0], $stopAutomationResponse) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'POST' -and
                    $Path -eq ($script:Action1_BaseURI + '/automations/instances/' +
                        '22222222-2222-2222-2222-222222222222/synthetic_instance/stop') -and
                    $Label -eq "Stop automation instance 'synthetic_instance'" -and
                    $null -eq $Body -and [string]::IsNullOrEmpty($AddArgs)
                }
        }

        It 'still accepts an instance ID positionally' {
            $output = Stop-Action1AutomationInstance synthetic_instance -Force
            [object]::ReferenceEquals($output, $stopAutomationResponse) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }

        It 'honors WhatIf with Force set to <UseForce>' -TestCases @(
            @{ UseForce = $false }
            @{ UseForce = $true }
        ) {
            param($UseForce)

            $output = @(Stop-Action1AutomationInstance `
                -AutomationInstanceId synthetic_instance -Force:$UseForce -WhatIf)
            $output.Count | Should Be 0
            Assert-MockCalled Initialize-Action1DefaultOrg -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'allows confirmation to be suppressed without Force' {
            $output = Stop-Action1AutomationInstance `
                -AutomationInstanceId synthetic_instance -Confirm:$false
            [object]::ReferenceEquals($output, $stopAutomationResponse) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }

        It 'preserves the error and empty output for a null response' {
            Mock Invoke-Action1ApiRequest { $null }
            $stopErrors = @()
            $output = @(Stop-Action1AutomationInstance `
                -AutomationInstanceId synthetic_instance -Force `
                -ErrorAction SilentlyContinue -ErrorVariable stopErrors)
            $output.Count | Should Be 0
            $stopErrors.Count | Should Be 1
            $stopErrors[0].Exception.Message |
                Should Be "Failed to stop automation instance 'synthetic_instance'."
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }

        It 'honors ErrorAction Stop for a null response' {
            Mock Invoke-Action1ApiRequest { $null }
            { Stop-Action1AutomationInstance -AutomationInstanceId synthetic_instance `
                -Force -ErrorAction Stop } | Should Throw 'Failed to stop automation instance'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }

        It 'rejects null and empty IDs before initializing or sending a request' {
            { Stop-Action1AutomationInstance -AutomationInstanceId $null -Force } | Should Throw
            { Stop-Action1AutomationInstance -AutomationInstanceId '' -Force } | Should Throw
            Assert-MockCalled Initialize-Action1DefaultOrg -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }
    }
}
