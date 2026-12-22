# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. Synthetic objects only.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Get-Action1AutomationEndpoints public contract' {
    It 'exports mutually exclusive object and ID parameter sets with object pipeline binding' {
        $command = Get-Command Get-Action1AutomationEndpoints -Module PSAction1
        $command.DefaultParameterSet | Should Be 'ByAutomation'
        ($command.ParameterSets.Name | Sort-Object) -join ',' | Should Be 'ByAutomation,ById'
        $command.Parameters['Automation'].ParameterType | Should Be ([PSCustomObject])
        $metadata = $command.Parameters['Automation'].ParameterSets['ByAutomation']
        $metadata.IsMandatory | Should Be $true
        $metadata.Position | Should Be 0
        $metadata.ValueFromPipeline | Should Be $true
        $metadata.ValueFromPipelineByPropertyName | Should Be $false
        $command.Parameters['AutomationId'].ParameterType | Should Be ([string])
        $command.Parameters['AutomationId'].ParameterSets['ById'].IsMandatory | Should Be $true
        $command.Parameters['AutomationId'].ParameterSets['ById'].Position | Should Be ([int]::MinValue)
        $command.Parameters['AutomationId'].ParameterSets['ById'].ValueFromPipeline | Should Be $false
        $command.OutputType[0].Type | Should Be ([PSCustomObject])
        $command.Parameters.ContainsKey('WhatIf') | Should Be $false
    }
}

InModuleScope PSAction1 {
    Describe 'Get-Action1AutomationEndpoints extraction' {
        BeforeEach {
            $script:Action1_BaseURI = ''
            $script:endpointSource = [pscustomobject]@{
                type = 'AutomationSchedule'
                id = 'synthetic_schedule'
                endpoints = @(
                    [pscustomobject]@{
                        id = '11111111-1111-1111-1111-111111111111'
                        type = 'Endpoint'
                        name = 'Response metadata'
                    }
                    @{ id = 'ALL'; type = 'EndpointGroup' }
                )
            }
            Mock Get-Action1ApiVersion { throw 'Extraction must not resolve the API version.' }
            Mock Get-Action1Automation { throw 'Object extraction must not fetch an automation.' }
            Mock Invoke-Action1ApiRequest { throw 'Extraction must not call the API.' }
            Mock New-Action1Signature { throw 'Extraction must not sign.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            Assert-MockCalled Get-Action1ApiVersion -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled New-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'extracts flat and nested response targets without changing the source' {
            foreach ($nested in @($false, $true)) {
                if ($nested) {
                    $endpointSource | Add-Member -NotePropertyName configuration `
                        -NotePropertyValue @{ endpoints = @(@{ id = 'wrong'; type = 'EndpointGroup' }) }
                }
                $before = ConvertTo-Json $endpointSource -Depth 10 -Compress
                $targets = @(Get-Action1AutomationEndpoints -Automation $endpointSource)
                $targets.Count | Should Be 2
                $targets[0].id | Should Be $endpointSource.endpoints[0].id
                $targets[0].type | Should Be 'Endpoint'
                ($targets[0].PSObject.Properties.Name -join ',') | Should Be 'id,type'
                $targets[1].id | Should Be 'ALL'
                $targets[1].type | Should Be 'EndpointGroup'
                $targets[0].id = 'Changed locally'
                ConvertTo-Json $endpointSource -Depth 10 -Compress | Should Be $before
            }
        }

        It 'accepts one dictionary schedule' {
            $other = @{ type = 'AutomationSchedule'; endpoints = @(@{ id = 'other'; type = 'EndpointGroup' }) }
            $targets = @(Get-Action1AutomationEndpoints -Automation $other)
            $targets.Count | Should Be 1
            $targets[0].id | Should Be 'other'
        }

        It 'extracts each piped schedule without an additional lookup' {
            $other = @{ type = 'AutomationSchedule'; endpoints = @(@{ id = 'other'; type = 'EndpointGroup' }) }
            $targets = @(@($endpointSource, $other) | Get-Action1AutomationEndpoints)
            $targets.Count | Should Be 3
            $targets[2].id | Should Be 'other'
            Assert-MockCalled Get-Action1Automation -Times 0 -Exactly -Scope It
        }

        It 'fetches by ID once and extracts the same references as the object workflow' {
            Mock Get-Action1Automation { $script:endpointSource }
            $expected = @(Get-Action1AutomationEndpoints -Automation $endpointSource)
            $actual = @(Get-Action1AutomationEndpoints -AutomationId synthetic_schedule)
            ConvertTo-Json $actual -Depth 5 -Compress |
                Should Be (ConvertTo-Json $expected -Depth 5 -Compress)
            Assert-MockCalled Get-Action1Automation -Times 1 -Exactly -Scope It `
                -ParameterFilter { $AutomationId -eq 'synthetic_schedule' }
        }

        It 'rejects conflicting parameters and invalid IDs before lookup' {
            { Get-Action1AutomationEndpoints -Automation $endpointSource -AutomationId synthetic_schedule } |
                Should Throw
            foreach ($id in @($null, '', ' ')) {
                { Get-Action1AutomationEndpoints -AutomationId $id } | Should Throw
            }
            Assert-MockCalled Get-Action1Automation -Times 0 -Exactly -Scope It
        }

        It 'propagates lookup errors and rejects empty, collection, or malformed lookup results' {
            Mock Get-Action1Automation { throw 'Synthetic lookup failure.' }
            { Get-Action1AutomationEndpoints -AutomationId synthetic_schedule } |
                Should Throw 'Synthetic lookup failure.'
            Mock Get-Action1Automation { Write-Error 'Synthetic lookup error.' }
            { Get-Action1AutomationEndpoints -AutomationId synthetic_schedule } |
                Should Throw 'Synthetic lookup error.'
            foreach ($response in @(
                $null, @($endpointSource, $endpointSource),
                @{ type = 'Script'; endpoints = @() }, @{ type = 'AutomationSchedule' }
            )) {
                $script:lookupResponse = $response
                Mock Get-Action1Automation { $script:lookupResponse }
                { Get-Action1AutomationEndpoints -AutomationId synthetic_schedule } | Should Throw
            }
        }

        It 'accepts one schedule in the API <Version> response layout' -TestCases @(
            @{ Version = '3.0'; ExpectedCount = 2 }
            @{ Version = '4.0'; ExpectedCount = 1 }
        ) {
            param($Version, $ExpectedCount)

            if ($Version -eq '4.0') {
                $endpointSource.endpoints = @($endpointSource.endpoints[0])
                $endpointSource | Add-Member -NotePropertyName configuration `
                    -NotePropertyValue ([pscustomobject]@{
                        id = '22222222-2222-2222-2222-222222222222'
                        type = 'AutomationScheduleConfiguration'
                        name = 'Synthetic schedule'
                        actions = @()
                    })
            }
            else {
                $endpointSource | Add-Member -NotePropertyName name `
                    -NotePropertyValue 'Synthetic schedule'
                $endpointSource | Add-Member -NotePropertyName actions -NotePropertyValue @()
            }
            $targets = @(Get-Action1AutomationEndpoints -Automation $endpointSource)
            $targets.Count | Should Be $ExpectedCount
            for ($i = 0; $i -lt $ExpectedCount; $i++) {
                $targets[$i].id | Should Be $endpointSource.endpoints[$i].id
                $targets[$i].type | Should Be $endpointSource.endpoints[$i].type
            }
        }

        It 'emits zero, one, or multiple references with caller-controlled array capture' {
            foreach ($count in @(0, 1, 2)) {
                $endpointSource.endpoints = @(
                    for ($i = 0; $i -lt $count; $i++) {
                        @{ id = "group_$i"; type = 'EndpointGroup' }
                    }
                )
                $targets = @(Get-Action1AutomationEndpoints $endpointSource)
                $targets.Count | Should Be $count
            }
        }

        It 'rejects missing and null collections while allowing empty collections' {
            { Get-Action1AutomationEndpoints @{ type = 'AutomationSchedule' } } |
                Should Throw 'The automation has no endpoints collection.'
            { Get-Action1AutomationEndpoints @{
                    type = 'AutomationSchedule'; endpoints = $null
                }
            } | Should Throw 'The automation has no endpoints collection.'
            @(Get-Action1AutomationEndpoints @{
                type = 'AutomationSchedule'; endpoints = @()
            }).Count | Should Be 0
        }

        It 'rejects scalar, array, page, and unrelated resource inputs' {
            foreach ($source in @(
                '{}', 42, @($endpointSource), @($endpointSource, $endpointSource),
                [System.Collections.ArrayList]@($endpointSource),
                @{ type = 'ResultPage'; items = @($endpointSource) },
                @{ endpoints = @() }, @{ type = $null; endpoints = @() },
                @{ type = ''; endpoints = @() },
                @{ type = 'Script'; endpoints = @() }
            )) {
                { Get-Action1AutomationEndpoints -Automation $source } | Should Throw
            }
            { Get-Action1AutomationEndpoints -Automation $null } | Should Throw
        }

        It 'rejects malformed target references without emitting partial output' {
            foreach ($target in @(
                $null, 'group', @{ id = 'ALL' }, @{ id = 42; type = 'EndpointGroup' },
                @{ id = ' '; type = 'EndpointGroup' },
                @{ id = 'ALL'; type = 'Endpoint' }, @{ id = 'group'; type = 'Unknown' }
            )) {
                $endpointSource.endpoints = @(@{ id = 'valid'; type = 'EndpointGroup' }, $target)
                $script:partialTargets = @()
                { Get-Action1AutomationEndpoints $endpointSource | ForEach-Object {
                        $script:partialTargets += $_
                    }
                } | Should Throw
                $partialTargets.Count | Should Be 0
            }
        }
    }
}
