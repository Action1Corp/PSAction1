# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No real keys or network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Update-Action1Script public contract' {
    It 'exports the supplied object parameter and update confirmation contract' {
        $command = Get-Command Update-Action1Script -Module PSAction1
        $command.Parameters['ScriptId'].ParameterType | Should Be ([string])
        $idBinding = @($command.Parameters['ScriptId'].Attributes | Where-Object {
            $_ -is [System.Management.Automation.ParameterAttribute]
        })[0]
        $idBinding.Mandatory | Should Be $true
        $idBinding.ValueFromPipeline | Should Be $false
        $idBinding.ValueFromPipelineByPropertyName | Should Be $false
        $command.Parameters['ScriptConfiguration'].ParameterType | Should Be ([object])
        $binding = @($command.Parameters['ScriptConfiguration'].Attributes | Where-Object {
            $_ -is [System.Management.Automation.ParameterAttribute]
        })[0]
        $binding.Mandatory | Should Be $false
        $binding.ValueFromPipeline | Should Be $false
        $binding.ValueFromPipelineByPropertyName | Should Be $false
        $command.Parameters['Force'].ParameterType | Should Be ([switch])
        $command.Parameters.ContainsKey('WhatIf') | Should Be $true
        $command.Parameters.ContainsKey('Confirm') | Should Be $true
        $command.Parameters.ContainsKey('ApiVersion') | Should Be $false
        $command.ScriptBlock.Attributes[0].ConfirmImpact | Should Be 'Medium'
    }
}

InModuleScope PSAction1 {
    Describe 'Update-Action1Script submission' {
        $script:scriptSignatureAdder = (Get-Command Add-Action1Signature).ScriptBlock
        $script:scriptSignatureValidator = (Get-Command Test-Action1Signature).ScriptBlock

        BeforeEach {
            $script:savedScriptBaseUri = $script:Action1_BaseURI
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:scriptConfiguration = @{
                configuration = @{
                    id = 'synthetic_script_configuration'
                    type = 'ScriptConfiguration'
                    name = 'Synthetic script'
                    platform = 'Windows'
                    language = 'PowerShell'
                    script_text = 'Write-Output $TestString'
                    description = 'Updated synthetic script description.'
                    params = @(
                        @{ name = 'TestString'; type = 'String'; default = '' }
                        @{ name = 'TestInt'; type = 'Int'; default = '' }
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

        It 'signs the supplied shared-script configuration and returns the PATCH response unchanged' {
            $before = ConvertTo-Json $scriptConfiguration.configuration -Depth 10 -Compress
            $output = @(Update-Action1Script -ScriptId synthetic_script -ScriptConfiguration $scriptConfiguration -Force)
            $output.Count | Should Be 1
            [object]::ReferenceEquals($output[0], $scriptResponse) | Should Be $true
            $capturedScriptRequest.Method | Should Be PATCH
            $capturedScriptRequest.Path | Should Be 'https://example.invalid/api/4.0/scripts/all/synthetic_script'
            [object]::ReferenceEquals($capturedScriptRequest.Body, $scriptConfiguration) |
                Should Be $true
            ConvertTo-Json $capturedScriptConfiguration -Depth 10 -Compress | Should Be $before
            $scriptConfiguration.signatures.Count | Should Be 1
            $reference = $scriptConfiguration.signatures[0].object_reference
            $reference.type | Should Be 'ScriptConfiguration'
            $reference.organization_id | Should Be 'all'
            $scriptConfiguration.configuration.PSObject.Properties.Name -contains 'organization_id' |
                Should Be $false
            $reference.id | Should Be $scriptConfiguration.configuration.id
            $scriptConfiguration.signatures[0].object_signature.value | Should Be 'synthetic-signature'
            Assert-MockCalled Test-Action1Signature -Times 1 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
            Assert-MockCalled Initialize-Action1DefaultOrg -Times 0 -Exactly -Scope It
            Assert-MockCalled Get-Action1DefaultOrgId -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'preserves explicit script scope <OrganizationId> in configuration and signature' `
            -TestCases @(
                @{ OrganizationId = 'all' }
                @{ OrganizationId = '22222222-2222-2222-2222-222222222222' }
            ) {
            param($OrganizationId)

            $scriptConfiguration.configuration.organization_id = $OrganizationId
            $before = ConvertTo-Json $scriptConfiguration.configuration -Depth 10 -Compress
            $null = Update-Action1Script -ScriptId synthetic_script `
                -ScriptConfiguration $scriptConfiguration -Force
            ConvertTo-Json $capturedScriptConfiguration -Depth 10 -Compress | Should Be $before
            $capturedScriptRequest.Body.configuration.organization_id | Should Be $OrganizationId
            $capturedScriptRequest.Body.signatures[0].object_reference.organization_id |
                Should Be $OrganizationId
            $capturedScriptRequest.Path |
                Should Be 'https://example.invalid/api/4.0/scripts/all/synthetic_script'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }

        It 'supports a JSON object and generates a missing configuration ID' {
            $scriptConfiguration.configuration.Remove('id')
            $definition = ConvertFrom-Json (ConvertTo-Json $scriptConfiguration -Depth 10)
            $null = Update-Action1Script -ScriptId synthetic_script $definition -Confirm:$false
            Test-Guid -Guid $definition.configuration.id | Should Be $true
            $definition.signatures[0].object_reference.id | Should Be $definition.configuration.id
        }

        It 'passes the default API body through unchanged without signing or validation' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $script:scriptConfiguration = @{
                name = 'Synthetic updated script'
                description = 'Updated description'
                reboot_exit_codes = ''
                platform = 'Windows'
                language = 'PowerShell'
                builtin = 'no'
                status = 'Published'
                params = @(@{ name = 'TestString'; default = 'Value'; type = 'String' })
                file_name = ''
                script_text = 'Write-Output $TestString'
            }
            $before = ConvertTo-Json $scriptConfiguration -Depth 10 -Compress
            $null = Update-Action1Script -ScriptId synthetic_script $scriptConfiguration -Force
            [object]::ReferenceEquals($capturedScriptRequest.Body, $scriptConfiguration) |
                Should Be $true
            ConvertTo-Json $scriptConfiguration -Depth 10 -Compress | Should Be $before
            $capturedScriptRequest.Path | Should Be 'https://example.invalid/api/3.0/scripts/all/synthetic_script'
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Test-Action1Signature -Times 0 -Exactly -Scope It
        }

        It 'uses the configured API constants for the signing branch' {
            $savedEtp = $script:Action1_ApiVersionETP
            try {
                $script:Action1_ApiVersionETP = '4.9'
                $script:Action1_BaseURI = 'https://example.invalid/api/4.9'
                $null = Update-Action1Script -ScriptId synthetic_script $scriptConfiguration -Force
                Assert-MockCalled New-Action1Signature -Times 1 -Exactly -Scope It
            }
            finally { $script:Action1_ApiVersionETP = $savedEtp }
        }

        It 'skips signing, version resolution, and submission for WhatIf with Force <UseForce>' `
            -TestCases @(@{ UseForce = $false }, @{ UseForce = $true }) {
            param($UseForce)
            $script:Action1_BaseURI = 'invalid'
            $before = ConvertTo-Json $scriptConfiguration -Depth 10 -Compress
            @(Update-Action1Script -ScriptId synthetic_script $scriptConfiguration -WhatIf -Force:$UseForce).Count | Should Be 0
            ConvertTo-Json $scriptConfiguration -Depth 10 -Compress | Should Be $before
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Test-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'blocks malformed or unsupported base URIs' {
            foreach ($baseUri in @('invalid', 'https://example.invalid/api/9.9')) {
                $script:Action1_BaseURI = $baseUri
                { Update-Action1Script -ScriptId synthetic_script $scriptConfiguration -Force } | Should Throw
            }
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'blocks submission when signing throws and preserves the supplied body' {
            $before = ConvertTo-Json $scriptConfiguration -Depth 10 -Compress
            Mock New-Action1Signature { throw 'Synthetic signing failure.' }
            { Update-Action1Script -ScriptId synthetic_script $scriptConfiguration -Force } | Should Throw 'Synthetic signing failure.'
            ConvertTo-Json $scriptConfiguration -Depth 10 -Compress | Should Be $before
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'promotes a nonterminating signing error and prevents submission' {
            Mock Add-Action1Signature { Write-Error 'Synthetic signing failure.' }
            { Update-Action1Script -ScriptId synthetic_script $scriptConfiguration -Force } | Should Throw 'Synthetic signing failure.'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'blocks a null signing result before validation' {
            Mock Add-Action1Signature { $null }
            { Update-Action1Script -ScriptId synthetic_script $scriptConfiguration -Force -ErrorAction Stop } |
                Should Throw 'invalid or missing signatures'
            Assert-MockCalled Test-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'blocks malformed signature output without emitting success output' {
            Mock New-Action1Signature { @{ value = 'incomplete' } }
            $script:scriptSubmissionErrors = @()
            $output = @(Update-Action1Script -ScriptId synthetic_script $scriptConfiguration -Force -ErrorAction SilentlyContinue `
                -ErrorVariable script:scriptSubmissionErrors)
            $output.Count | Should Be 0
            $scriptSubmissionErrors.Count | Should Be 1
            $scriptSubmissionErrors[0].Exception.Message | Should Match 'invalid or missing signatures'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'honors a false signature validator result' {
            Mock Test-Action1Signature { $false }
            { Update-Action1Script -ScriptId synthetic_script $scriptConfiguration -Force -ErrorAction Stop } |
                Should Throw 'invalid or missing signatures'
            Assert-MockCalled New-Action1Signature -Times 1 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'rejects null and empty definitions before submission' {
            foreach ($invalid in @($null, '', @())) {
                { Update-Action1Script -ScriptId synthetic_script -ScriptConfiguration $invalid -Force } | Should Throw
            }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'requires a definition before resolving the version or submitting an update' {
            $script:Action1_BaseURI = 'invalid'
            { Update-Action1Script -ScriptId synthetic_script -Force -ErrorAction Stop } |
                Should Throw 'Specify ScriptConfiguration'
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'can preview an update without a definition' {
            $script:Action1_BaseURI = 'invalid'
            @(Update-Action1Script -ScriptId synthetic_script -Force -WhatIf).Count | Should Be 0
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'rejects null and empty script IDs before submission' {
            foreach ($invalid in @($null, '')) {
                { Update-Action1Script -ScriptId $invalid -ScriptConfiguration $scriptConfiguration -Force } |
                    Should Throw
            }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'uses the returned signed body for validation and submission' {
            $script:replacementScriptBody = & $script:scriptSignatureAdder `
                -InputObject (ConvertFrom-Json (ConvertTo-Json $scriptConfiguration -Depth 10))
            Mock Add-Action1Signature { $script:replacementScriptBody }
            $null = Update-Action1Script -ScriptId synthetic_script `
                -ScriptConfiguration $scriptConfiguration -Force
            [object]::ReferenceEquals($capturedScriptRequest.Body, $replacementScriptBody) |
                Should Be $true
            Assert-MockCalled Test-Action1Signature -Times 1 -Exactly -Scope It -ParameterFilter {
                [object]::ReferenceEquals($InputObject, $script:replacementScriptBody)
            }
        }

        It 'supports positional ID and definition binding with confirmation disabled' {
            $null = Update-Action1Script synthetic_script $scriptConfiguration -Confirm:$false
            $capturedScriptRequest.Path |
                Should Be 'https://example.invalid/api/4.0/scripts/all/synthetic_script'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }

        It 'reports a null API response as an error' {
            Mock Invoke-Action1ApiRequest { $null }
            { Update-Action1Script -ScriptId synthetic_script $scriptConfiguration -Force -ErrorAction Stop } |
                Should Throw "Failed to update script 'synthetic_script'."
        }

        It 'propagates terminating request errors' {
            Mock Invoke-Action1ApiRequest { throw 'Synthetic request failure.' }
            { Update-Action1Script -ScriptId synthetic_script $scriptConfiguration -Force } | Should Throw 'Synthetic request failure.'
        }
    }
}
