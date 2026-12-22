# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No real keys or network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'New-Action1Automation and Update-Action1Automation public names' {
    It 'exports <CommandName> in place of <PreviousName>' -TestCases @(
        @{
            CommandName = 'New-Action1Automation'
            PreviousName = 'New-Action1AutomationScheduleDefinition'
        }
        @{
            CommandName = 'Update-Action1Automation'
            PreviousName = 'Update-Action1AutomationSchedule'
        }
    ) {
        param($CommandName, $PreviousName)

        $command = Get-Command $CommandName -Module PSAction1
        $command.Parameters.ContainsKey('AutomationConfiguration') | Should Be $true
        $command.OutputType[0].Type | Should Be ([PSCustomObject])
        (Get-Module PSAction1).ExportedFunctions.ContainsKey($PreviousName) | Should Be $false
    }
}

InModuleScope PSAction1 {
    Describe 'Automation submission signing' {
        $script:submissionSignatureValidator = (Get-Command Test-Action1Signature).ScriptBlock
        $script:submissionSignatureAdder = (Get-Command Add-Action1Signature).ScriptBlock
        $script:submissionVersionGetter = (Get-Command Get-Action1ApiVersion).ScriptBlock
        $submissionCases = @(
            @{
                CommandName = 'New-Action1Automation'
                Method = 'POST'
                Route = '/automations/schedules/22222222-2222-2222-2222-222222222222'
            }
            @{
                CommandName = 'Update-Action1Automation'
                Method = 'PATCH'
                Route = '/automations/schedules/22222222-2222-2222-2222-222222222222/synthetic_schedule'
            }
            @{
                CommandName = 'Start-Action1Automation'
                Method = 'POST'
                Route = '/automations/instances/22222222-2222-2222-2222-222222222222'
            }
        )

        BeforeEach {
            $script:savedSubmissionBaseUri = $script:Action1_BaseURI
            $script:savedSubmissionOrgId = $script:Action1_Default_Org_Id
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:Action1_Default_Org_Id = '22222222-2222-2222-2222-222222222222'
            $script:submissionBody = [pscustomobject]@{
                configuration = [pscustomobject]@{
                    type = 'AutomationScheduleConfiguration'
                    organization_id = '22222222-2222-2222-2222-222222222222'
                    name = 'Synthetic automation'
                    actions = @(@{
                        id = 'synthetic-action'; name = 'Reboot'
                        template_id = 'reboot'; params = @{}
                    })
                    retry_minutes = '60'
                }
                endpoints = @(@{ id = 'ALL'; type = 'EndpointGroup' })
                signatures = @(@{ stale = $true })
            }
            $script:submissionResponse = [pscustomobject]@{ id = 'synthetic-result' }
            $script:capturedSubmission = $null
            $script:submitAutomation = {
                param($commandName, $definition, $options = @{})

                $submissionParams = @{
                    Force = $true
                    ErrorAction = 'Stop'
                    AutomationConfiguration = $definition
                    Endpoints = $script:submissionBody.endpoints
                }
                if ($definition.PSObject.Properties.Name -contains 'configuration') {
                    $submissionParams.AutomationConfiguration = $definition.configuration
                }
                if ([object]::ReferenceEquals(
                    $submissionParams.AutomationConfiguration, $script:submissionBody.configuration
                )) {
                    $configuration = [ordered]@{}
                    foreach ($property in $script:submissionBody.configuration.PSObject.Properties) {
                        $configuration[$property.Name] = $property.Value
                    }
                    if ($commandName -eq 'Start-Action1Automation') {
                        if ($script:Action1_BaseURI.TrimEnd('/').EndsWith(
                            "/api/$script:Action1_ApiVersionETP"
                        )) {
                            $configuration['start_time'] = '2026-11-25_13-49-58'
                        }
                    }
                    else {
                        $configuration['settings'] = 'DISABLED'
                        $configuration['settings_timezone'] = 'UTC'
                    }
                    $submissionParams.AutomationConfiguration = [pscustomobject]$configuration
                }
                if ($commandName -eq 'Update-Action1Automation') {
                    $submissionParams.AutomationId = 'synthetic_schedule'
                }
                foreach ($key in $options.Keys) {
                    $submissionParams[$key] = $options[$key]
                }
                & $commandName @submissionParams
            }
            Mock Initialize-Action1DefaultOrg { $true }
            # Pester 3 keeps mock implementations between cases; reset every override.
            Mock Get-Action1ApiVersion { & $script:submissionVersionGetter }
            Mock Add-Action1Signature {
                & $script:submissionSignatureAdder -InputObject $InputObject
            }
            Mock Test-Action1Signature {
                & $script:submissionSignatureValidator -InputObject $InputObject
            }
            Mock New-Action1Signature {
                [pscustomobject]@{
                    alg = 'EdDSA'
                    iat = 1795614034
                    kid = 'synthetic-key'
                    value = 'synthetic-signature'
                }
            }
            Mock Invoke-Action1ApiRequest {
                $script:capturedSubmission = @{
                    Method = $Method
                    Path = $Path
                    Body = $Body
                }
                $script:submissionResponse
            }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $savedSubmissionBaseUri
            $script:Action1_Default_Org_Id = $savedSubmissionOrgId
        }

        It 'rejects the previous update ID parameter before signing or submission' {
            { Update-Action1Automation -AutomationInstanceId synthetic_schedule `
                    -AutomationConfiguration $submissionBody.configuration `
                    -Endpoints $submissionBody.endpoints -Force -ErrorAction Stop } |
                Should Throw 'A parameter cannot be found that matches parameter name'
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It '<CommandName> requires separate endpoints with the requested array type' `
            -TestCases $submissionCases {
            param($CommandName)

            $command = Get-Command $CommandName
            $command.Parameters['AutomationConfiguration'].ParameterType | Should Be ([PSCustomObject])
            $command.Parameters['Endpoints'].ParameterType | Should Be ([PSCustomObject[]])
            $command.Parameters['Endpoints'].ParameterSets.Values.IsMandatory | Should Be $true
            (Get-Command New-Action1AutomationConfiguration).Parameters.ContainsKey('Endpoints') |
                Should Be $false
        }

        It '<CommandName> preserves inputs and signs configuration independently of endpoints' `
            -TestCases $submissionCases {
            param($CommandName)

            $before = ConvertTo-Json $submissionBody -Depth 10 -Compress
            $script:configurationSentToSigner = $null
            Mock New-Action1Signature {
                $script:configurationSentToSigner = $ObjectConfig
                [pscustomobject]@{
                    alg = 'EdDSA'; iat = 1795614034
                    kid = 'synthetic-key'; value = 'synthetic-signature'
                }
            }
            $null = & $submitAutomation $CommandName $submissionBody.configuration
            ConvertTo-Json $submissionBody -Depth 10 -Compress | Should Be $before
            $capturedSubmission.Body.configuration.name | Should Be 'Synthetic automation'
            (Test-Guid $capturedSubmission.Body.configuration.id) | Should Be $true
            $configurationSentToSigner.endpoints | Should BeNullOrEmpty
            $configurationSentToSigner.signatures | Should BeNullOrEmpty
            $capturedSubmission.Body.endpoints[0].id | Should Be 'ALL'
            [object]::ReferenceEquals(
                $capturedSubmission.Body.configuration, $submissionBody.configuration
            ) | Should Be $false
        }

        It '<CommandName> keeps endpoint arrays in serialized default and ETP bodies' `
            -TestCases $submissionCases {
            param($CommandName)

            foreach ($version in @('3.0', '4.0')) {
                $script:Action1_BaseURI = "https://example.invalid/api/$version"
                foreach ($targets in @(
                    ,@(@{ id = 'ALL'; type = 'EndpointGroup' })
                    ,@(@{ id = 'ALL'; type = 'EndpointGroup' }, @{
                        id = '11111111-1111-1111-1111-111111111111'; type = 'Endpoint'
                    })
                )) {
                    $null = & $submitAutomation $CommandName $submissionBody.configuration @{
                        Endpoints = $targets
                    }
                    $body = $capturedSubmission.Body | ConvertTo-Json -Depth 20 | ConvertFrom-Json
                    ($body.endpoints -is [array]) | Should Be $true
                    $body.endpoints.Count | Should Be $targets.Count
                    if ($version -eq '4.0') {
                        $body.configuration.endpoints | Should BeNullOrEmpty
                        $body.signatures.Count | Should Be 1
                    }
                    else {
                        $body.configuration | Should BeNullOrEmpty
                        $body.name | Should Be 'Synthetic automation'
                        $body.signatures | Should BeNullOrEmpty
                    }
                }
            }
        }

        It '<CommandName> accepts empty targets only for disabled schedule submission' `
            -TestCases $submissionCases {
            param($CommandName)

            foreach ($version in @('3.0', '4.0')) {
                $script:Action1_BaseURI = "https://example.invalid/api/$version"
                $configuration = @{
                    name = 'Disabled'; settings = 'DISABLED'
                    retry_minutes = '60'; settings_timezone = 'UTC'
                    actions = $submissionBody.configuration.actions
                    type = 'AutomationScheduleConfiguration'
                    organization_id = $script:Action1_Default_Org_Id
                }
                if ($CommandName -eq 'Start-Action1Automation') {
                    { & $submitAutomation $CommandName $submissionBody @{ Endpoints = @() } } |
                        Should Throw 'Empty Endpoints'
                    continue
                }
                $null = & $submitAutomation $CommandName $configuration @{ Endpoints = @() }
                $body = $capturedSubmission.Body | ConvertTo-Json -Depth 20 | ConvertFrom-Json
                ($body.endpoints -is [array]) | Should Be $true
                $body.endpoints.Count | Should Be 0
                $configuration.settings = 'ENABLED WEEKLY:Mon AT:12-00-00'
                { & $submitAutomation $CommandName $configuration @{ Endpoints = @() } } |
                    Should Throw 'Empty Endpoints'
                $configuration.Remove('settings')
                { & $submitAutomation $CommandName $configuration @{ Endpoints = @() } } |
                    Should Throw 'configuration'
            }
        }

        It '<CommandName> rejects old combined bodies and malformed targets before signing' `
            -TestCases $submissionCases {
            param($CommandName)

            foreach ($version in @('3.0', '4.0')) {
                $script:Action1_BaseURI = "https://example.invalid/api/$version"
                foreach ($body in @(
                    @{ configuration = $submissionBody.configuration },
                    @{ name = 'Old'; endpoints = @() }, @{ name = 'Old'; signatures = @() },
                    'JSON text', 42, @($submissionBody.configuration)
                )) {
                    $parameters = @{
                        AutomationConfiguration = $body
                        Endpoints = $submissionBody.endpoints
                        Force = $true
                        ErrorAction = 'Stop'
                    }
                    if ($CommandName -eq 'Update-Action1Automation') {
                        $parameters.AutomationId = 'synthetic_schedule'
                    }
                    { & $CommandName @parameters } | Should Throw
                }
                foreach ($target in @(
                    $null, 'ALL', @{ id = 'ALL' }, @{ id = 42; type = 'EndpointGroup' },
                    @{ id = ' '; type = 'EndpointGroup' }, @{ id = 'ALL'; type = 'Endpoint' },
                    @{ id = 'ALL'; type = 'Unknown' }
                )) {
                    { & $submitAutomation $CommandName $submissionBody.configuration @{
                            Endpoints = @($target)
                        }
                    } | Should Throw
                }
                { & $submitAutomation $CommandName $submissionBody.configuration @{
                        Endpoints = $null
                    }
                } | Should Throw
            }
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It '<CommandName> honors WhatIf without Force and leaves inputs unchanged on signing failure' `
            -TestCases $submissionCases {
            param($CommandName)

            $before = ConvertTo-Json $submissionBody -Depth 10 -Compress
            $null = & $submitAutomation $CommandName $submissionBody.configuration @{
                WhatIf = $true; Force = $false
            }
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Mock New-Action1Signature { throw 'Synthetic signing failure.' }
            { & $submitAutomation $CommandName $submissionBody.configuration } |
                Should Throw 'Synthetic signing failure.'
            ConvertTo-Json $submissionBody -Depth 10 -Compress | Should Be $before
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It '<CommandName> rejects the removed parameter alias before submission' -TestCases @(
            @{
                CommandName = 'Start-Action1Automation'
                LegacyParameter = 'AutomationDefinition'
            }
            @{
                CommandName = 'New-Action1Automation'
                LegacyParameter = 'AutomationScheduleDefinition'
            }
            @{
                CommandName = 'Update-Action1Automation'
                LegacyParameter = 'AutomationScheduleDefinition'
            }
        ) {
            param($CommandName, $LegacyParameter)

            $command = Get-Command $CommandName
            $command.Parameters.ContainsKey('AutomationConfiguration') | Should Be $true
            $command.Parameters['AutomationConfiguration'].Aliases.Count | Should Be 0
            $parameters = @{ Force = $true }
            $parameters[$LegacyParameter] = $submissionBody
            if ($CommandName -eq 'Update-Action1Automation') {
                $parameters.AutomationId = 'synthetic_schedule'
            }
            { & $CommandName @parameters } |
                Should Throw 'A parameter cannot be found that matches parameter name'
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It '<CommandName> follows the configured version constants with ETP <IsETP>' -TestCases @(
            foreach ($case in $submissionCases) {
                foreach ($etp in @($true, $false)) {
                    @{ CommandName = $case.CommandName; IsETP = $etp }
                }
            }
        ) {
            param($CommandName, $IsETP)
            $originalDefault = $script:Action1_ApiVersionDefault
            $originalEtp = $script:Action1_ApiVersionETP
            try {
                $script:Action1_ApiVersionDefault = '3.7'
                $script:Action1_ApiVersionETP = '4.9'
                $version = if ($IsETP) { '4.9' } else { '3.7' }
                $script:Action1_BaseURI = "https://example.invalid/api/$version"
                $null = & $submitAutomation $CommandName $submissionBody
                ($capturedSubmission.Body.endpoints[0].id -eq $submissionBody.endpoints[0].id) |
                    Should Be $true
                $signCount = if ($IsETP) { 1 } else { 0 }
                Assert-MockCalled New-Action1Signature -Times $signCount -Exactly -Scope It
                Assert-MockCalled Test-Action1Signature -Times $signCount -Exactly -Scope It
                Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
                if ($IsETP) {
                    $capturedSubmission.Body.signatures[0].object_signature.value |
                        Should Be 'synthetic-signature'
                }
            }
            finally {
                $script:Action1_ApiVersionDefault = $originalDefault
                $script:Action1_ApiVersionETP = $originalEtp
            }
        }

        It '<CommandName> signs API 4 definitions before sending the expected request' `
            -TestCases $submissionCases {
            param($CommandName, $Method, $Route)

            $output = @(& $submitAutomation $CommandName $submissionBody)
            $output.Count | Should Be 1
            [object]::ReferenceEquals($output[0], $submissionResponse) | Should Be $true
            $capturedSubmission.Method | Should Be $Method
            $capturedSubmission.Path | Should Be ($script:Action1_BaseURI + $Route)
            Test-Action1Signature -InputObject $capturedSubmission.Body | Should Be $true
            $capturedSubmission.Body.signatures.Count | Should Be 1
            $capturedSubmission.Body.signatures[0].object_signature.value |
                Should Be 'synthetic-signature'
            $capturedSubmission.Body.signatures[0].object_reference.id |
                Should Be $capturedSubmission.Body.configuration.id
            Assert-MockCalled New-Action1Signature -Times 1 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }

        It '<CommandName> combines API 3 configuration with targets without signing or signature checks' `
            -TestCases $submissionCases {
            param($CommandName)

            $script:Action1_BaseURI = 'https://example.invalid/api/3.0/'
            $options = @{ Schedule = New-Action1AutomationSchedule -RunNow -RetryMinutes 60 }
            if ($CommandName -ne 'Start-Action1Automation') {
                $options = @{
                    Schedule = New-Action1AutomationSchedule -Disabled -RetryMinutes 60
                }
            }
            $body = New-Action1AutomationConfiguration -Name 'Synthetic automation' `
                -Actions $submissionBody.configuration.actions @options
            Mock Test-Action1Signature { throw 'API 3 must not validate signatures.' }
            $null = & $submitAutomation $CommandName $body
            ($capturedSubmission.Body.name -eq $body.name) | Should Be $true
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Test-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }

        It '<CommandName> blocks the request when signature fields are incomplete' `
            -TestCases $submissionCases {
            param($CommandName)

            Mock New-Action1Signature { [pscustomobject]@{ value = 'incomplete' } }
            $script:submissionErrors = @()
            $output = @(& $submitAutomation $CommandName $submissionBody @{
                ErrorAction = 'SilentlyContinue'; ErrorVariable = 'script:submissionErrors'
            })
            $output.Count | Should Be 0
            $submissionErrors.Count | Should Be 1
            $submissionErrors[0].Exception.Message | Should Match 'invalid or missing signatures'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It '<CommandName> gates the request on the signature validator result' `
            -TestCases $submissionCases {
            param($CommandName)

            $commandToSubmit = $CommandName
            Mock Test-Action1Signature { $false }
            { & $submitAutomation $commandToSubmit $submissionBody @{ ErrorAction = 'Stop' } } |
                Should Throw
            Assert-MockCalled Test-Action1Signature -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $InputObject.signatures[0].object_signature.value -eq 'synthetic-signature'
                }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It '<CommandName> stops when signing throws' -TestCases $submissionCases {
            param($CommandName)

            $commandToSubmit = $CommandName
            Mock New-Action1Signature { throw 'Synthetic signing failure.' }
            { & $submitAutomation $commandToSubmit $submissionBody } |
                Should Throw 'Synthetic signing failure.'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It '<CommandName> stops when the signing helper reports a nonterminating error' `
            -TestCases $submissionCases {
            param($CommandName)

            $commandToSubmit = $CommandName
            Mock Add-Action1Signature { Write-Error 'Synthetic signing failure.' }
            { & $submitAutomation $commandToSubmit $submissionBody } |
                Should Throw 'Synthetic signing failure.'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It '<CommandName> blocks the request if signing returns nothing' `
            -TestCases $submissionCases {
            param($CommandName)

            $commandToSubmit = $CommandName
            Mock Add-Action1Signature { $null }
            { & $submitAutomation $commandToSubmit $submissionBody @{ ErrorAction = 'Stop' } } |
                Should Throw 'invalid or missing signatures'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It '<CommandName> skips version resolution, signing, and requests for WhatIf with Force' `
            -TestCases $submissionCases {
            param($CommandName)

            Mock Get-Action1ApiVersion { throw 'WhatIf must skip resolution.' }
            Mock Test-Action1Signature { throw 'WhatIf must skip validation.' }
            $before = ConvertTo-Json $submissionBody -Depth 10 -Compress
            $output = @(& $submitAutomation $CommandName $submissionBody @{ WhatIf = $true })
            $output.Count | Should Be 0
            ConvertTo-Json $submissionBody -Depth 10 -Compress | Should Be $before
            Assert-MockCalled Get-Action1ApiVersion -Times 0 -Exactly -Scope It
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Test-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It '<CommandName> blocks requests when the API version cannot be resolved' `
            -TestCases $submissionCases {
            param($CommandName)

            $commandToSubmit = $CommandName
            $script:Action1_BaseURI = 'https://example.invalid'
            { & $submitAutomation $commandToSubmit $submissionBody } | Should Throw
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It '<CommandName> preserves null-response error handling' -TestCases $submissionCases {
            param($CommandName)

            $commandToSubmit = $CommandName
            Mock Invoke-Action1ApiRequest { $null }
            { & $submitAutomation $commandToSubmit $submissionBody @{ ErrorAction = 'Stop' } } |
                Should Throw 'Failed to'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }
    }
}
