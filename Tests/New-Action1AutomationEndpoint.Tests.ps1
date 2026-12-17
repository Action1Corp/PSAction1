# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'New-Action1AutomationEndpoint public contract' {
    It 'exports only the singular builder with one string ID and one reference output' {
        $command = Get-Command New-Action1AutomationEndpoint -Module PSAction1
        $command.Parameters['Id'].ParameterType | Should Be ([string])
        $command.Parameters['Type'].ParameterType | Should Be ([string])
        $command.OutputType[0].Type | Should Be ([PSCustomObject])
        $exports = (Get-Module PSAction1).ExportedFunctions
        $exports.ContainsKey('New-Action1AutomationTarget') | Should Be $false
        $exports.ContainsKey('New-Action1AutomationEndpoints') | Should Be $false
        (Get-Module PSAction1).ExportedAliases.ContainsKey('New-Action1AutomationEndpoints') |
            Should Be $false
    }
}

InModuleScope PSAction1 {
    Describe 'New-Action1AutomationEndpoint' {
        BeforeEach {
            $script:savedEndpointsBaseUri = $script:Action1_BaseURI
            $script:Action1_BaseURI = ''
            $script:endpointIds = @(
                '11111111-1111-1111-1111-111111111111'
                '22222222-2222-2222-2222-222222222222'
            )
            Mock Invoke-Action1ApiRequest { throw 'Builders must not call the API.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
            Mock Add-Action1Signature { throw 'Builders must not sign objects.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $savedEndpointsBaseUri
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
        }

        It 'builds one endpoint reference without a configured session' {
            $output = @(New-Action1AutomationEndpoint -Id $endpointIds[0] -Type endpoint)
            $output.Count | Should Be 1
            ($output[0] -is [PSCustomObject]) | Should Be $true
            $output[0].id | Should Be $endpointIds[0]
            $output[0].type | Should Be 'Endpoint'
            ($output[0].PSObject.Properties.Name -join ',') | Should Be 'id,type'
        }

        It 'builds one endpoint-group reference including an explicit ALL group' {
            foreach ($id in @('named_group', 'ALL')) {
                $output = @(New-Action1AutomationEndpoint -Id $id -Type endpointgroup)
                $output.Count | Should Be 1
                $output[0].id | Should Be $id
                $output[0].type | Should Be 'EndpointGroup'
            }
        }

        It 'preserves single-ID calls and per-record pipeline output' {
            $output = New-Action1AutomationEndpoint -Id named_group -Type EndpointGroup
            ($output -is [PSCustomObject]) | Should Be $true
            $output.id | Should Be 'named_group'
            $output.type | Should Be 'EndpointGroup'
        }

        It 'rejects <Case> ID input' -TestCases @(
            @{ Case = 'null'; Ids = $null }
            @{ Case = 'empty collection'; Ids = @() }
            @{ Case = 'empty string'; Ids = @('') }
            @{ Case = 'whitespace'; Ids = @(' ') }
            @{ Case = 'null member'; Ids = @('valid_group', $null) }
            @{ Case = 'empty member'; Ids = @('valid_group', '') }
            @{ Case = 'whitespace member'; Ids = @('valid_group', ' ') }
        ) {
            param($Ids)

            $invalidIds = $Ids
            { New-Action1AutomationEndpoint -Id $invalidIds -Type EndpointGroup } | Should Throw
        }

        It 'rejects multiple IDs and invalid endpoint GUIDs without emitting a reference' {
            $script:emittedEndpointReferences = @()
            {
                New-Action1AutomationEndpoint -Id $endpointIds `
                    -Type Endpoint | ForEach-Object { $script:emittedEndpointReferences += $_ }
            } | Should Throw
            $emittedEndpointReferences.Count | Should Be 0
            { New-Action1AutomationEndpoint -Id invalid_endpoint -Type Endpoint } | Should Throw
        }

        It 'rejects an unsupported type' {
            { New-Action1AutomationEndpoint -Id group -Type Unknown } | Should Throw
        }

        It 'combines endpoint and group collections with API <Version> configuration' -TestCases @(
            @{ Version = '3.0' }
            @{ Version = '4.0' }
        ) {
            param($Version)

            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $references = @(
                foreach ($id in $endpointIds) {
                    New-Action1AutomationEndpoint -Id $id -Type Endpoint
                }
                New-Action1AutomationEndpoint -Id named_group -Type EndpointGroup
                New-Action1AutomationEndpoint -Id ALL -Type EndpointGroup
            )
            $action = New-Action1AutomationAction -Name Test -TemplateId run_script `
                -Parameters @{ run_script_id = 'synthetic_script' }
            $options = @{}
            if ($Version -eq '4.0') { $options.OrganizationId = $endpointIds[0] }
            $configuration = New-Action1AutomationConfiguration -Name Test -Actions @($action) `
                -RetryMinutes 60 @options
            $body = ConvertTo-Action1AutomationRequestBody -Configuration $configuration `
                -Endpoints $references -Operation RunNow
            $body.endpoints.Count | Should Be 4
            $body.endpoints[0].id | Should Be $endpointIds[0]
            $body.endpoints[1].id | Should Be $endpointIds[1]
            $body.endpoints[2].id | Should Be 'named_group'
            $body.endpoints[3].id | Should Be 'ALL'
            foreach ($reference in $body.endpoints) {
                ($reference.id -is [string]) | Should Be $true
            }
        }

        It 'preserves separate <TargetMode> targets with new and cloned API <Version> configurations' -TestCases @(
            @{ Version = '3.0'; TargetMode = 'EndpointOnly' }
            @{ Version = '3.0'; TargetMode = 'EndpointGroupOnly' }
            @{ Version = '3.0'; TargetMode = 'Mixed' }
            @{ Version = '4.0'; TargetMode = 'EndpointOnly' }
            @{ Version = '4.0'; TargetMode = 'EndpointGroupOnly' }
            @{ Version = '4.0'; TargetMode = 'Mixed' }
        ) {
            param($Version, $TargetMode)

            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $endpoint = New-Action1AutomationEndpoint -Id $endpointIds[0] -Type Endpoint
            $group = New-Action1AutomationEndpoint -Id 'LVDefaultGroup_synthetic' -Type EndpointGroup
            $references = switch ($TargetMode) {
                EndpointOnly { @($endpoint) }
                EndpointGroupOnly { @($group) }
                Mixed { @($endpoint, $group) }
            }
            $references = @($references)
            $action = New-Action1AutomationAction -Name Test -TemplateId reboot -Parameters @{}
            foreach ($scheduled in @($false, $true)) {
                $options = @{ RetryMinutes = 60 }
                if ($scheduled) {
                    $options = @{
                        Schedule = New-Action1AutomationSchedule -Weekly -DaysOfWeek Mon,Wed `
                            -At '18:59:00' -RetryMinutes 1500 -Timezone LOCALTIME
                    }
                }
                if ($Version -eq '4.0') { $options.OrganizationId = $endpointIds[0] }
                $created = New-Action1AutomationConfiguration -Name Created -Actions @($action) `
                    @options
                $inherited = New-Action1AutomationConfiguration -ExistingAutomation $created `
                    -Name Inherited
                $source = New-Action1AutomationConfiguration -Name Source -Actions @($action) `
                    @options
                $overridden = New-Action1AutomationConfiguration -ExistingAutomation $source `
                    -Name Overridden
                $operation = 'RunNow'
                if ($scheduled) { $operation = 'Schedule' }
                foreach ($configuration in @($created, $inherited, $overridden)) {
                    $body = ConvertTo-Action1AutomationRequestBody -Configuration $configuration `
                        -Endpoints $references -Operation $operation
                    $parsed = $body | ConvertTo-Json -Depth 100 | ConvertFrom-Json
                    foreach ($candidate in @($body, $parsed)) {
                        ($candidate.endpoints -is [array]) | Should Be $true
                        $candidate.endpoints.Count | Should Be $references.Count
                        for ($index = 0; $index -lt $references.Count; $index++) {
                            $candidate.endpoints[$index].id | Should BeExactly $references[$index].id
                            $candidate.endpoints[$index].type | Should BeExactly $references[$index].type
                        }
                    }
                }
                $source.endpoints | Should BeNullOrEmpty
                $source.name | Should Be 'Source'
            }
        }
    }
}
