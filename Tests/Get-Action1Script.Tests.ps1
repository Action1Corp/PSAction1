# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Get-Action1Script public contract' {
    It 'exports the command with a mandatory positional string ID and no pipeline input' {
        $command = Get-Command Get-Action1Script -Module PSAction1
        $command.Name | Should Be 'Get-Action1Script'
        $parameter = $command.Parameters['ScriptId']
        $parameter.ParameterType | Should Be ([string])
        $binding = @($parameter.Attributes | Where-Object {
            $_ -is [System.Management.Automation.ParameterAttribute]
        })[0]
        $binding.Mandatory | Should Be $true
        $binding.Position | Should Be 0
        $binding.ValueFromPipeline | Should Be $false
        $binding.ValueFromPipelineByPropertyName | Should Be $false
    }
}

InModuleScope PSAction1 {
    Describe 'Get-Action1Script' {
        BeforeEach {
            $script:savedScriptBaseUri = $script:Action1_BaseURI
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:scriptItem = [pscustomobject]@{
                id = 'synthetic_script'
                name = 'Test script'
                content = 'Write-Output "Test"'
            }
            Mock Initialize-Action1DefaultOrg { throw 'Scripts do not require an organization.' }
            Mock Get-Action1DefaultOrgId { throw 'Scripts do not require an organization.' }
            Mock Invoke-Action1ApiRequest { $script:scriptItem }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $savedScriptBaseUri
        }

        It 'requests one script with no organization, query, or body and returns it unchanged' {
            $output = Get-Action1Script -ScriptId 'synthetic_script'
            [object]::ReferenceEquals($output, $scriptItem) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'GET' -and
                    $Path -eq 'https://example.invalid/api/4.0/scripts/all/synthetic_script' -and
                    $Label -eq "Script 'synthetic_script'" -and
                    $null -eq $Body -and [string]::IsNullOrEmpty($AddArgs)
                }
            Assert-MockCalled Initialize-Action1DefaultOrg -Times 0 -Exactly -Scope It
            Assert-MockCalled Get-Action1DefaultOrgId -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'accepts a positional ID and uses the configured base URI' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $output = Get-Action1Script 'another_script'
            [object]::ReferenceEquals($output, $scriptItem) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'GET' -and
                    $Path -eq 'https://example.invalid/api/3.0/scripts/all/another_script'
                }
        }

        It 'rejects null and empty IDs before requesting data' {
            { Get-Action1Script -ScriptId $null } | Should Throw
            { Get-Action1Script -ScriptId '' } | Should Throw
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'returns null when the request helper returns null' {
            Mock Invoke-Action1ApiRequest { $null }
            $output = Get-Action1Script 'synthetic_script'
            ($null -eq $output) | Should Be $true
        }

        It 'propagates terminating request errors' {
            Mock Invoke-Action1ApiRequest { throw 'Synthetic request failure.' }
            { Get-Action1Script 'synthetic_script' } | Should Throw 'Synthetic request failure.'
        }
    }
}
