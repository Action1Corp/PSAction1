# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Remove-Action1Script public contract' {
    It 'exports the requested ID, Force, and confirmation parameters' {
        $command = Get-Command Remove-Action1Script -Module PSAction1
        $parameter = $command.Parameters['ScriptId']
        $parameter.ParameterType | Should Be ([string])
        $binding = @($parameter.Attributes | Where-Object {
            $_ -is [System.Management.Automation.ParameterAttribute]
        })[0]
        $binding.Mandatory | Should Be $true
        $binding.Position | Should Be 0
        $binding.ValueFromPipeline | Should Be $false
        $binding.ValueFromPipelineByPropertyName | Should Be $false
        $command.Parameters['Force'].ParameterType | Should Be ([switch])
        $command.Parameters.ContainsKey('WhatIf') | Should Be $true
        $command.Parameters.ContainsKey('Confirm') | Should Be $true
        $command.CmdletBinding | Should Be $true
        $command.ScriptBlock.Attributes[0].ConfirmImpact | Should Be 'High'
    }
}

InModuleScope PSAction1 {
    Describe 'Remove-Action1Script' {
        BeforeEach {
            $script:savedScriptBaseUri = $script:Action1_BaseURI
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            Mock Initialize-Action1DefaultOrg { throw 'Scripts do not require an organization.' }
            Mock Get-Action1DefaultOrgId { throw 'Scripts do not require an organization.' }
            Mock Invoke-Action1ApiRequest { '' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $savedScriptBaseUri
            Assert-MockCalled Initialize-Action1DefaultOrg -Times 0 -Exactly -Scope It
            Assert-MockCalled Get-Action1DefaultOrgId -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'deletes the script with no organization, query, or body and accepts empty success' {
            $output = Remove-Action1Script -ScriptId 'synthetic_script' -Force
            $output.ScriptId | Should Be 'synthetic_script'
            $output.Status | Should Be 'Removed'
            ($null -ne $output.Response) | Should Be $true
            $output.Response | Should Be ''
            ($output.PSObject.Properties.Name -join ',') | Should Be 'ScriptId,Status,Response'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'DELETE' -and
                    $Path -eq 'https://example.invalid/api/4.0/scripts/all/synthetic_script' -and
                    $Label -eq "Delete script 'synthetic_script'" -and
                    $RawResponse -and $null -eq $Body -and
                    [string]::IsNullOrEmpty($AddArgs)
                }
        }

        It 'accepts a positional ID and uses the configured base URI' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $output = Remove-Action1Script 'another_script' -Confirm:$false
            $output.Status | Should Be 'Removed'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'DELETE' -and
                    $Path -eq 'https://example.invalid/api/3.0/scripts/all/another_script'
                }
        }

        It 'preserves nonempty raw response content' {
            Mock Invoke-Action1ApiRequest { '{"status":"success"}' }
            $output = Remove-Action1Script 'synthetic_script' -Force
            $output.Status | Should Be 'Removed'
            $output.Response | Should Be '{"status":"success"}'
        }

        It 'skips requests with WhatIf' {
            $output = Remove-Action1Script 'synthetic_script' -WhatIf
            $output.ScriptId | Should Be 'synthetic_script'
            $output.Status | Should Be 'Skipped'
            ($null -eq $output.Response) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'honors WhatIf even with Force' {
            $output = Remove-Action1Script 'synthetic_script' -Force -WhatIf
            $output.Status | Should Be 'Skipped'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'rejects null and empty IDs before requesting deletion' {
            { Remove-Action1Script -ScriptId $null -Force } | Should Throw
            { Remove-Action1Script -ScriptId '' -Force } | Should Throw
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'reports an error and a failed result when the request helper returns null' {
            Mock Invoke-Action1ApiRequest { $null }
            $removeErrors = @()
            $output = Remove-Action1Script 'synthetic_script' -Force `
                -ErrorAction SilentlyContinue -ErrorVariable removeErrors
            $output.ScriptId | Should Be 'synthetic_script'
            $output.Status | Should Be 'Failed'
            ($null -eq $output.Response) | Should Be $true
            $removeErrors.Count | Should Be 1
            $removeErrors[0].Exception.Message | Should Be "Failed to delete script 'synthetic_script'."
        }

        It 'terminates on a null response with ErrorAction Stop' {
            Mock Invoke-Action1ApiRequest { $null }
            { Remove-Action1Script 'synthetic_script' -Force -ErrorAction Stop } |
                Should Throw "Failed to delete script 'synthetic_script'."
        }

        It 'propagates terminating request errors' {
            Mock Invoke-Action1ApiRequest { throw 'Synthetic request failure.' }
            { Remove-Action1Script 'synthetic_script' -Force } |
                Should Throw 'Synthetic request failure.'
        }
    }
}
