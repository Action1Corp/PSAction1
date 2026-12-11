# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

InModuleScope PSAction1 {
    Describe 'Test-Action1ObjectId' {
        It 'accepts the existing ID format <Value> without changing it' -TestCases @(
            @{ Value = '11111111-1111-1111-1111-111111111111' }
            @{ Value = '12345' }
            @{ Value = 'synthetic_schedule' }
            @{ Value = 'synthetic_script' }
            @{ Value = 'Service_1696554367754' }
            @{ Value = 'LVDefaultGroup_synthetic' }
            @{ Value = 'ALL' }
            @{ Value = 'remediation-123' }
            @{ Value = 'object.v1~backup' }
        ) {
            param($Value)

            $output = @(Test-Action1ObjectId -ObjectId $Value)
            $output.Count | Should Be 1
            $output[0] | Should Be $true
        }

        It 'rejects <Label>' -TestCases @(
            @{ Label = 'null'; Value = $null }
            @{ Label = 'empty input'; Value = '' }
            @{ Label = 'whitespace'; Value = ' ' }
            @{ Label = 'leading whitespace'; Value = ' object' }
            @{ Label = 'trailing whitespace'; Value = 'object ' }
            @{ Label = 'a dot segment'; Value = '.' }
            @{ Label = 'a parent segment'; Value = '..' }
            @{ Label = 'forward traversal'; Value = '../../../endpoints/managed/org/id' }
            @{ Label = 'backward traversal'; Value = '..\..\endpoints\managed\org\id' }
            @{ Label = 'a relative path'; Value = './object' }
            @{ Label = 'an absolute path'; Value = '/endpoints/managed/org/id' }
            @{ Label = 'a URL'; Value = 'https://example.invalid/endpoints/managed/org/id' }
            @{ Label = 'an authority'; Value = '//example.invalid/object' }
            @{ Label = 'a query'; Value = 'object?force=true' }
            @{ Label = 'a fragment'; Value = 'object#fragment' }
            @{ Label = 'a path parameter'; Value = 'object;parameter' }
            @{ Label = 'encoded dots'; Value = '%2e%2E' }
            @{ Label = 'encoded traversal'; Value = '%2e%2e%2fendpoints%2fmanaged' }
            @{ Label = 'encoded backslashes'; Value = '..%5C..%5cendpoints' }
            @{ Label = 'double encoding'; Value = '%252e%252e%252fendpoints' }
            @{ Label = 'encoded query'; Value = 'object%3fquery' }
            @{ Label = 'encoded fragment'; Value = 'object%23fragment' }
            @{ Label = 'malformed encoding'; Value = 'object%2' }
            @{ Label = 'a newline'; Value = "object`n" }
            @{ Label = 'a carriage return'; Value = "object`r" }
            @{ Label = 'a tab'; Value = "object`t" }
            @{ Label = 'a null character'; Value = "object`0" }
        ) {
            param($Label, $Value)

            $invalidId = $Value
            $parameterLabel = 'TestId ({0})' -f $Label
            { Test-Action1ObjectId -ObjectId $invalidId -ParameterName $parameterLabel } |
                Should Throw "$parameterLabel must be a single object ID"
        }
    }

    Describe 'Remove-Action1 ID validation' {
        BeforeEach {
            $script:savedRemoveIdBaseUri = $script:Action1_BaseURI
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            Mock Initialize-Action1DefaultOrg { $true }
            Mock Get-Action1DefaultOrgId { '22222222-2222-2222-2222-222222222222' }
            Mock Get-Action1EndpointGroups {
                [pscustomobject]@{ id = 'Service_123'; name = 'Department/Operations' }
            }
            Mock Invoke-Action1ApiRequest { '' }
            Mock Initialize-Action1Token { throw 'Tests must not authenticate.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $savedRemoveIdBaseUri
            Assert-MockCalled Initialize-Action1Token -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'rejects automation traversal before it can delete a managed endpoint' {
            $automationId = '../../../endpoints/managed/' +
                '22222222-2222-2222-2222-222222222222/' +
                '33333333-3333-3333-3333-333333333333'

            # .NET resolves this input to a different API resource without validation.
            $unsafeUri = [uri](
                $script:Action1_BaseURI + '/automations/schedules/' +
                '22222222-2222-2222-2222-222222222222/' + $automationId
            )
            $unsafeUri.AbsolutePath | Should Match '/api/4.0/endpoints/managed/'

            { Remove-Action1Automation -AutomationId $automationId -Force } |
                Should Throw

            Assert-MockCalled Initialize-Action1DefaultOrg -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'validates <CommandName> -<IdParameter> before executing the command' -TestCases @(
            @{ CommandName = 'Remove-Action1Automation'; IdParameter = 'AutomationId' }
            @{ CommandName = 'Remove-Action1Automation'; IdParameter = 'AutomationInstanceId' }
            @{ CommandName = 'Remove-Action1Script'; IdParameter = 'ScriptId' }
            @{ CommandName = 'Remove-Action1EndpointGroup'; IdParameter = 'GroupId' }
            @{
                CommandName = 'Remove-Action1EndpointGroupMembers'
                IdParameter = 'GroupId'
                OtherParameters = @{ EndpointIds = '33333333-3333-3333-3333-333333333333' }
            }
            @{
                CommandName = 'Remove-Action1EndpointGroupMembers'
                IdParameter = 'EndpointIds'
                OtherParameters = @{ GroupId = 'Service_123' }
            }
            @{
                CommandName = 'Remove-Action1CompensatingControlRemediation'
                IdParameter = 'RemediationId'
                OtherParameters = @{ CVEId = 'CVE-2024-12345' }
            }
            @{
                CommandName = 'Remove-Action1CompensatingControlRemediation'
                IdParameter = 'CVEId'
                OtherParameters = @{ RemediationId = 'remediation-123' }
            }
            @{ CommandName = 'Remove-Action1User'; IdParameter = 'UserId' }
            @{ CommandName = 'Remove-Action1Organization'; IdParameter = 'OrgID' }
            @{ CommandName = 'Remove-Action1Organization'; IdParameter = 'Org_ID' }
        ) {
            param($CommandName, $IdParameter, $OtherParameters)

            $removeCommand = $CommandName
            $invalidIds = @(
                $null, '', ' ', '.', '..', './object', 'object/child', 'object\child',
                '../../../endpoints/managed/org/id', '..\..\endpoints\managed\org\id',
                '/endpoints/managed/org/id', 'https://example.invalid/object',
                '//example.invalid/object', 'object?query', 'object#fragment',
                '%2e%2e%2fendpoints', '%2E%2E%2Fendpoints', '..%5cendpoints',
                '%252e%252e%252fendpoints', 'object%3fquery', 'object%23fragment',
                "object`n", "object`r", "object`t", "object`0"
            )

            foreach ($invalidId in $invalidIds) {
                $parameters = @{ Force = $true }
                if ($null -ne $OtherParameters) {
                    foreach ($key in $OtherParameters.Keys) {
                        $parameters[$key] = $OtherParameters[$key]
                    }
                }
                $parameters[$IdParameter] = $invalidId

                { & $removeCommand @parameters } | Should Throw
            }

            Assert-MockCalled Initialize-Action1DefaultOrg -Times 0 -Exactly -Scope It
            Assert-MockCalled Get-Action1EndpointGroups -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'validates unsafe IDs even with Force and WhatIf' {
            { Remove-Action1Automation -AutomationId '../endpoints' -Force -WhatIf } |
                Should Throw 'AutomationId must be a single object ID'
            { Remove-Action1Script -ScriptId 'object#fragment' -Force -WhatIf } |
                Should Throw 'ScriptId must be a single object ID'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'validates IDs resolved by group name in <CommandName>' -TestCases @(
            @{ CommandName = 'Remove-Action1EndpointGroup' }
            @{
                CommandName = 'Remove-Action1EndpointGroupMembers'
                Members = $true
            }
        ) {
            param($CommandName, $Members)

            $removeCommand = $CommandName
            $invalidIds = @($null, '', ' ', '.', '..', '../other', '%2e%2e%2fother')
            foreach ($invalidId in $invalidIds) {
                $script:resolvedUnsafeGroupId = $invalidId
                Mock Get-Action1EndpointGroups {
                    [pscustomobject]@{
                        id = $script:resolvedUnsafeGroupId
                        name = 'Department/Operations'
                    }
                }
                $parameters = @{ GroupName = 'Department/Operations'; Force = $true }
                if ($Members) {
                    $parameters.EndpointIds = '33333333-3333-3333-3333-333333333333'
                }

                { & $removeCommand @parameters } |
                    Should Throw 'GroupId must be a single object ID'
            }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'preserves valid group deletion by <IdParameter> and permits slashes in names' -TestCases @(
            @{ IdParameter = 'GroupId'; Value = 'Service_123' }
            @{ IdParameter = 'GroupName'; Value = 'Department/Operations' }
        ) {
            param($IdParameter, $Value)

            $parameters = @{ Force = $true }
            $parameters[$IdParameter] = $Value
            $output = Remove-Action1EndpointGroup @parameters
            $output.Status | Should Be 'Removed'
            $output.GroupId | Should Be 'Service_123'
            ($output.PSObject.Properties.Name -join ',') |
                Should Be 'GroupId,GroupName,Status,Response'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'DELETE' -and $RawResponse -and
                    $Path -eq ($script:Action1_BaseURI + '/endpoints/groups/' +
                        '22222222-2222-2222-2222-222222222222/Service_123')
                }
        }

        It 'preserves the group member removal route and body for IDs and piped objects' {
            $endpointIds = @(
                '33333333-3333-3333-3333-333333333333'
                '44444444-4444-4444-4444-444444444444'
            )
            $null = Remove-Action1EndpointGroupMembers -GroupId Service_123 `
                -EndpointIds $endpointIds -Force
            $endpointIds | ForEach-Object { [pscustomobject]@{ id = $_ } } |
                Remove-Action1EndpointGroupMembers `
                    -GroupName 'Department/Operations' -Force | Out-Null

            Assert-MockCalled Invoke-Action1ApiRequest -Times 2 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'POST' -and
                    $Path -eq ($script:Action1_BaseURI + '/endpoints/groups/' +
                        '22222222-2222-2222-2222-222222222222/Service_123/contents') -and
                    $Body.Count -eq 2 -and
                    $Body[0].method -eq 'DELETE' -and
                    $Body[1].method -eq 'DELETE' -and
                    $Body[0].endpoint_id -eq '33333333-3333-3333-3333-333333333333' -and
                    $Body[1].endpoint_id -eq '44444444-4444-4444-4444-444444444444'
                }
        }

        It 'preserves valid remediation deletion and its result shape' {
            $output = Remove-Action1CompensatingControlRemediation `
                -CVEId 'CVE-2024-12345' -RemediationId 'remediation-123' -Force

            $output.Status | Should Be 'Removed'
            ($output.PSObject.Properties.Name -join ',') |
                Should Be 'CVEId,RemediationId,Status,Response'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'DELETE' -and
                    $Path -eq ($script:Action1_BaseURI + '/vulnerabilities/' +
                        '22222222-2222-2222-2222-222222222222/' +
                        'CVE-2024-12345/remediations/remediation-123')
                }
        }

        It 'honors WhatIf for the remaining commands with shared validation' {
            $null = Remove-Action1EndpointGroup -GroupId Service_123 -Force -WhatIf
            $null = Remove-Action1EndpointGroupMembers -GroupId Service_123 `
                -EndpointIds '33333333-3333-3333-3333-333333333333' -Force -WhatIf
            $null = Remove-Action1CompensatingControlRemediation `
                -CVEId 'CVE-2024-12345' -RemediationId 'remediation-123' -Force -WhatIf

            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'preserves invalid results for unsafe endpoint IDs and piped objects' {
            $unsafeId = '../../../endpoints/managed/org/id'
            $output = Remove-Action1Endpoint -EndpointId $unsafeId -Force `
                -ErrorAction SilentlyContinue
            $output.Status | Should Be 'Invalid'
            $output = [pscustomobject]@{ id = $unsafeId; name = 'Synthetic endpoint' } |
                Remove-Action1Endpoint -Force -ErrorAction SilentlyContinue
            $output.Status | Should Be 'Invalid'

            Assert-MockCalled Initialize-Action1DefaultOrg -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'preserves invalid results for unsafe piped organization objects' {
            $output = [pscustomobject]@{ id = '../users/id'; name = 'Synthetic org' } |
                Remove-Action1Organization -Force -ErrorAction SilentlyContinue
            $output.Status | Should Be 'Invalid'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'keeps bulk endpoint validation and counts for <ParameterName>' -TestCases @(
            @{ ParameterName = 'EndpointIds' }
            @{ ParameterName = 'EndpointObjects' }
        ) {
            param($ParameterName)

            $unsafeId = '../../../endpoints/managed/org/id'
            $parameters = @{ Force = $true; ErrorAction = 'SilentlyContinue' }
            if ($ParameterName -eq 'EndpointIds') {
                $parameters.EndpointIds = @(
                    $unsafeId, '33333333-3333-3333-3333-333333333333'
                )
            }
            else {
                $parameters.EndpointObjects = @(
                    [pscustomobject]@{ id = $unsafeId }
                    [pscustomobject]@{ id = '33333333-3333-3333-3333-333333333333' }
                )
            }
            $output = Remove-Action1Endpoints @parameters
            $output.EndpointsRequested | Should Be 2
            $output.EndpointsInvalid | Should Be 1
            $output.EndpointsRemoved | Should Be 1
            $output.Succeeded | Should Be $false
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'DELETE' -and
                    $Path -eq ($script:Action1_BaseURI + '/endpoints/managed/' +
                        '22222222-2222-2222-2222-222222222222/' +
                        '33333333-3333-3333-3333-333333333333')
                }
        }

        It 'rejects an unsafe endpoint ID returned by disconnected endpoint discovery' {
            Mock Get-Action1Endpoints {
                [pscustomobject]@{
                    id = '../../../endpoints/managed/org/id'
                    name = 'Synthetic endpoint'
                    last_seen = '2020-01-01_00-00-00'
                }
            }
            $output = Remove-Action1DisconnectedEndpoints -ErrorAction SilentlyContinue
            $output.EndpointsRemoved | Should Be 0
            $output.EndpointsRemovalSucceeded | Should Be $false
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'rejects an unsafe endpoint ID returned by duplicate endpoint discovery' {
            Mock Get-Action1Endpoints {
                [pscustomobject]@{
                    id = '33333333-3333-3333-3333-333333333333'
                    name = 'Synthetic current endpoint'
                    MAC = '00:11:22:33:44:55'
                    last_seen = '2021-01-01_00-00-00'
                }
                [pscustomobject]@{
                    id = '../../../endpoints/managed/org/id'
                    name = 'Synthetic old endpoint'
                    MAC = '00:11:22:33:44:55'
                    last_seen = '2020-01-01_00-00-00'
                }
            }
            $output = Remove-Action1DuplicateEndpoints -ErrorAction SilentlyContinue
            $output.EndpointsRemoved | Should Be 0
            $output.EndpointsRemovalSucceeded | Should Be $false
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'rejects unsafe remediation IDs returned by bulk remediation discovery' {
            Mock Get-Action1Vulnerabilities {
                [pscustomobject]@{ cve_id = 'CVE-2024-12345' }
            }
            Mock Get-Action1VulnerabilityRemediations {
                [pscustomobject]@{ remediation_id = '../../../endpoints/managed/org/id' }
            }

            { Remove-Action1CompensatingControlRemediations -Force } |
                Should Throw 'RemediationId must be a single object ID'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }
    }

    Describe 'Remove-Action1 validation visibility' {
        It 'keeps the shared API validation helper private' {
            (Get-Module PSAction1).ExportedFunctions.ContainsKey('Test-Action1ObjectId') |
                Should Be $false
        }
    }
}
