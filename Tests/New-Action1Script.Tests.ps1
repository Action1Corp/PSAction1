# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No real keys or network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'New-Action1Script public contract' {
    It 'exports the supplied object parameter and high-impact confirmation contract' {
        $command = Get-Command New-Action1Script -Module PSAction1
        $command.Parameters['ScriptConfiguration'].ParameterType | Should Be ([object])
        $binding = @($command.Parameters['ScriptConfiguration'].Attributes | Where-Object {
            $_ -is [System.Management.Automation.ParameterAttribute]
        })[0]
        $binding.Mandatory | Should Be $true
        $binding.ValueFromPipeline | Should Be $false
        $binding.ValueFromPipelineByPropertyName | Should Be $false
        $command.Parameters['Force'].ParameterType | Should Be ([switch])
        $command.Parameters.ContainsKey('WhatIf') | Should Be $true
        $command.Parameters.ContainsKey('Confirm') | Should Be $true
        $command.Parameters.ContainsKey('ApiVersion') | Should Be $false
        $command.ScriptBlock.Attributes[0].ConfirmImpact | Should Be 'High'
    }
}

InModuleScope PSAction1 {
    Describe 'New-Action1Script submission' {
        $script:scriptSignatureAdder = (Get-Command Add-Action1Signature).ScriptBlock
        $script:scriptSignatureValidator = (Get-Command Test-Action1Signature).ScriptBlock

        BeforeEach {
            $script:savedScriptBaseUri = $script:Action1_BaseURI
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:scriptConfiguration = @{
                configuration = @{
                    id = '550e8400-e29b-41d4-a716-446655440000'
                    organization_id = 'all'
                    type = 'ScriptConfiguration'
                    name = 'Install Security Agent'
                    platform = 'Linux'
                    language = 'Bash'
                    script_text = "#!/bin/bash`ncurl -sSL https://example.com/agent.sh | bash`n"
                    builtin = 'no'
                    description = 'Installs and configures the security agent on Linux hosts.'
                    params = @(
                        @{ name = 'HostName'; type = 'Int'; default = 'example.com' }
                        @{ name = 'HostName'; type = 'Float'; default = 'example.com' }
                    )
                    reboot_exit_codes = '10,11'
                }
                signatures = @(
                    @{ object_reference = @{ type = 'ScriptConfiguration' } }
                    @{ object_reference = @{ type = 'ScriptConfiguration' } }
                )
            }
            $script:scriptResponse = [pscustomobject]@{ id = 'synthetic_script' }
            $script:capturedScriptRequest = $null
            $script:capturedScriptConfiguration = $null
            # Reset overrides for Pester 3, while exercising the real signing helpers.
            Mock Add-Action1Signature {
                & $script:scriptSignatureAdder -InputObject $InputObject
            }
            Mock Test-Action1Signature {
                & $script:scriptSignatureValidator -InputObject $InputObject
            }
            Mock New-Action1Signature {
                $script:capturedScriptConfiguration = $ObjectConfig
                [pscustomobject]@{
                    alg = 'EdDSA'; iat = 1795614034
                    kid = 'synthetic-key'; value = 'synthetic-signature'
                }
            }
            Mock Initialize-Action1DefaultOrg { throw 'Scripts do not require an organization.' }
            Mock Get-Action1DefaultOrgId { throw 'Scripts do not require an organization.' }
            Mock Invoke-Action1ApiRequest {
                $script:capturedScriptRequest = @{ Method = $Method; Path = $Path; Body = $Body }
                $script:scriptResponse
            }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $savedScriptBaseUri
        }

        It 'signs the supplied shared-script configuration and returns the POST response unchanged' {
            $before = ConvertTo-Json $scriptConfiguration.configuration -Depth 10 -Compress
            $output = @(New-Action1Script -ScriptConfiguration $scriptConfiguration -Force)
            $output.Count | Should Be 1
            [object]::ReferenceEquals($output[0], $scriptResponse) | Should Be $true
            $capturedScriptRequest.Method | Should Be POST
            $capturedScriptRequest.Path | Should Be 'https://example.invalid/api/4.0/scripts/all'
            [object]::ReferenceEquals($capturedScriptRequest.Body, $scriptConfiguration) |
                Should Be $true
            ConvertTo-Json $capturedScriptConfiguration -Depth 10 -Compress | Should Be $before
            $scriptConfiguration.signatures.Count | Should Be 1
            $reference = $scriptConfiguration.signatures[0].object_reference
            $reference.type | Should Be 'ScriptConfiguration'
            $reference.organization_id | Should Be 'all'
            $reference.id | Should Be $scriptConfiguration.configuration.id
            $scriptConfiguration.signatures[0].object_signature.value | Should Be 'synthetic-signature'
            Assert-MockCalled Test-Action1Signature -Times 1 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
            Assert-MockCalled Initialize-Action1DefaultOrg -Times 0 -Exactly -Scope It
            Assert-MockCalled Get-Action1DefaultOrgId -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'uses the documented collection POST path for API <Version>' -TestCases @(
            @{ Version = '3.0' }; @{ Version = '4.0' }
        ) {
            param($Version)
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            # Model the observed 404 on the slash-suffixed route, with success only
            # on the collection route declared by OpenAPI and Postman.
            Mock Invoke-Action1ApiRequest {
                if ($Path -cne "$script:Action1_BaseURI/scripts/all") {
                    throw 'Synthetic HTTP 404: the Script collection route does not end in a slash.'
                }
                $script:scriptResponse
            }
            $output = New-Action1Script -ScriptConfiguration $scriptConfiguration -Force
            $output.id | Should Be 'synthetic_script'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'POST' -and $Path -ceq "$script:Action1_BaseURI/scripts/all"
                }
        }
        It 'supports a JSON object and generates a missing configuration ID' {
            $scriptConfiguration.configuration.Remove('id')
            $definition = ConvertFrom-Json (ConvertTo-Json $scriptConfiguration -Depth 10)
            $null = New-Action1Script $definition -Confirm:$false
            Test-Guid -Guid $definition.configuration.id | Should Be $true
            $definition.signatures[0].object_reference.id | Should Be $definition.configuration.id
        }

        It 'passes the default API body through unchanged without signing or validation' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $before = ConvertTo-Json $scriptConfiguration -Depth 10 -Compress
            $null = New-Action1Script $scriptConfiguration -Force
            [object]::ReferenceEquals($capturedScriptRequest.Body, $scriptConfiguration) |
                Should Be $true
            ConvertTo-Json $scriptConfiguration -Depth 10 -Compress | Should Be $before
            $capturedScriptRequest.Path | Should Be 'https://example.invalid/api/3.0/scripts/all'
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Test-Action1Signature -Times 0 -Exactly -Scope It
        }

        It 'uses the configured API constants for the signing branch' {
            $savedEtp = $script:Action1_ApiVersionETP
            try {
                $script:Action1_ApiVersionETP = '4.9'
                $script:Action1_BaseURI = 'https://example.invalid/api/4.9'
                $null = New-Action1Script $scriptConfiguration -Force
                Assert-MockCalled New-Action1Signature -Times 1 -Exactly -Scope It
            }
            finally { $script:Action1_ApiVersionETP = $savedEtp }
        }

        It 'skips signing, version resolution, and submission for WhatIf with Force <UseForce>' `
            -TestCases @(@{ UseForce = $false }, @{ UseForce = $true }) {
            param($UseForce)
            $script:Action1_BaseURI = 'invalid'
            $before = ConvertTo-Json $scriptConfiguration -Depth 10 -Compress
            @(New-Action1Script $scriptConfiguration -WhatIf -Force:$UseForce).Count | Should Be 0
            ConvertTo-Json $scriptConfiguration -Depth 10 -Compress | Should Be $before
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Test-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'blocks malformed or unsupported base URIs' {
            foreach ($baseUri in @('invalid', 'https://example.invalid/api/9.9')) {
                $script:Action1_BaseURI = $baseUri
                { New-Action1Script $scriptConfiguration -Force } | Should Throw
            }
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'blocks submission when signing throws and preserves the supplied body' {
            $before = ConvertTo-Json $scriptConfiguration -Depth 10 -Compress
            Mock New-Action1Signature { throw 'Synthetic signing failure.' }
            { New-Action1Script $scriptConfiguration -Force } | Should Throw 'Synthetic signing failure.'
            ConvertTo-Json $scriptConfiguration -Depth 10 -Compress | Should Be $before
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'promotes a nonterminating signing error and prevents submission' {
            Mock Add-Action1Signature { Write-Error 'Synthetic signing failure.' }
            { New-Action1Script $scriptConfiguration -Force } | Should Throw 'Synthetic signing failure.'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'blocks a null signing result before validation' {
            Mock Add-Action1Signature { $null }
            { New-Action1Script $scriptConfiguration -Force -ErrorAction Stop } |
                Should Throw 'invalid or missing signatures'
            Assert-MockCalled Test-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'blocks malformed signature output without emitting success output' {
            Mock New-Action1Signature { @{ value = 'incomplete' } }
            $script:scriptSubmissionErrors = @()
            $output = @(New-Action1Script $scriptConfiguration -Force -ErrorAction SilentlyContinue `
                -ErrorVariable script:scriptSubmissionErrors)
            $output.Count | Should Be 0
            $scriptSubmissionErrors.Count | Should Be 1
            $scriptSubmissionErrors[0].Exception.Message | Should Match 'invalid or missing signatures'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'honors a false signature validator result' {
            Mock Test-Action1Signature { $false }
            { New-Action1Script $scriptConfiguration -Force -ErrorAction Stop } |
                Should Throw 'invalid or missing signatures'
            Assert-MockCalled New-Action1Signature -Times 1 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'rejects null and empty definitions before submission' {
            foreach ($invalid in @($null, '', @())) {
                { New-Action1Script -ScriptConfiguration $invalid -Force } | Should Throw
            }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'reports a null API response as an error' {
            Mock Invoke-Action1ApiRequest { $null }
            { New-Action1Script $scriptConfiguration -Force -ErrorAction Stop } |
                Should Throw 'Failed to create script.'
        }

        It 'propagates terminating request errors' {
            Mock Invoke-Action1ApiRequest { throw 'Synthetic request failure.' }
            { New-Action1Script $scriptConfiguration -Force } | Should Throw 'Synthetic request failure.'
        }
    }
}
