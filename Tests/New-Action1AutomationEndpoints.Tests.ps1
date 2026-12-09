# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'New-Action1AutomationEndpoints public contract' {
    It 'exports the renamed command with a collection of IDs and per-record output metadata' {
        $command = Get-Command New-Action1AutomationEndpoints -Module PSAction1
        $command.Parameters['Id'].ParameterType | Should Be ([string[]])
        $command.OutputType[0].Type | Should Be ([PSCustomObject])
        $exports = (Get-Module PSAction1).ExportedFunctions
        $exports.ContainsKey('New-Action1AutomationTarget') | Should Be $false
    }
}

InModuleScope PSAction1 {
    Describe 'New-Action1AutomationEndpoints' {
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

        It 'builds ordered references for multiple endpoints without a configured session' {
            $output = @(New-Action1AutomationEndpoints -Id $endpointIds -Type endpoint)
            $output.Count | Should Be 2
            for ($index = 0; $index -lt $output.Count; $index++) {
                ($output[$index] -is [PSCustomObject]) | Should Be $true
                $output[$index].id | Should Be $endpointIds[$index]
                $output[$index].type | Should Be 'Endpoint'
                ($output[$index].PSObject.Properties.Name -join ',') | Should Be 'id,type'
            }
        }

        It 'builds multiple endpoint-group references including an explicit ALL group' {
            $output = @(New-Action1AutomationEndpoints -Id named_group,ALL -Type endpointgroup)
            $output.Count | Should Be 2
            $output[0].id | Should Be 'named_group'
            $output[1].id | Should Be 'ALL'
            @($output | Where-Object { $_.type -ne 'EndpointGroup' }).Count | Should Be 0
        }

        It 'preserves single-ID calls and per-record pipeline output' {
            $output = New-Action1AutomationEndpoints -Id named_group -Type EndpointGroup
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
            { New-Action1AutomationEndpoints -Id $invalidIds -Type EndpointGroup } | Should Throw
        }

        It 'validates every endpoint GUID before emitting any references' {
            $script:emittedEndpointReferences = @()
            {
                New-Action1AutomationEndpoints -Id @($endpointIds[0], 'invalid_endpoint') `
                    -Type Endpoint | ForEach-Object { $script:emittedEndpointReferences += $_ }
            } | Should Throw
            $emittedEndpointReferences.Count | Should Be 0
        }

        It 'rejects an unsupported type' {
            { New-Action1AutomationEndpoints -Id group -Type Unknown } | Should Throw
        }

        It 'supplies endpoint and group collections to an API <Version> configuration' -TestCases @(
            @{ Version = '3.0' }
            @{ Version = '4.0' }
        ) {
            param($Version)

            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $references = @(
                New-Action1AutomationEndpoints -Id $endpointIds -Type Endpoint
                New-Action1AutomationEndpoints -Id named_group,ALL -Type EndpointGroup
            )
            $action = New-Action1AutomationAction -Name Test -TemplateId run_script `
                -Parameters @{ run_script_id = 'synthetic_script' }
            $options = @{}
            if ($Version -eq '4.0') { $options.OrganizationId = $endpointIds[0] }
            $body = New-Action1AutomationConfiguration -Name Test -Actions @($action) `
                -Endpoints $references -RetryMinutes 60 @options
            $body.endpoints.Count | Should Be 4
            $body.endpoints[0].id | Should Be $endpointIds[0]
            $body.endpoints[1].id | Should Be $endpointIds[1]
            $body.endpoints[2].id | Should Be 'named_group'
            $body.endpoints[3].id | Should Be 'ALL'
            foreach ($reference in $body.endpoints) {
                ($reference.id -is [string]) | Should Be $true
            }
        }

        It 'preserves <TargetMode> targets in new and cloned API <Version> configurations' -TestCases @(
            @{ Version = '3.0'; TargetMode = 'EndpointOnly' }
            @{ Version = '3.0'; TargetMode = 'EndpointGroupOnly' }
            @{ Version = '3.0'; TargetMode = 'Mixed' }
            @{ Version = '4.0'; TargetMode = 'EndpointOnly' }
            @{ Version = '4.0'; TargetMode = 'EndpointGroupOnly' }
            @{ Version = '4.0'; TargetMode = 'Mixed' }
        ) {
            param($Version, $TargetMode)

            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $endpoint = New-Action1AutomationEndpoints -Id $endpointIds[0] -Type Endpoint
            $group = New-Action1AutomationEndpoints -Id 'LVDefaultGroup_synthetic' -Type EndpointGroup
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
                    -Endpoints $references @options
                $inherited = New-Action1AutomationConfiguration -ExistingAutomation $created `
                    -Name Inherited
                $source = New-Action1AutomationConfiguration -Name Source -Actions @($action) `
                    -Endpoints @($endpoint) @options
                $overridden = New-Action1AutomationConfiguration -ExistingAutomation $source `
                    -Name Overridden -Endpoints $references
                foreach ($body in @($created, $inherited, $overridden)) {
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
                $source.endpoints.Count | Should Be 1
                $source.endpoints[0].id | Should Be $endpoint.id
                $source.endpoints[0].type | Should Be 'Endpoint'
            }
        }
    }
}
