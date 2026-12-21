# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. All requests and signatures are mocked.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

InModuleScope PSAction1 {
    Describe 'Start-Action1Automation RunNow conversion' {
        BeforeEach {
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:Action1_Default_Org_Id = '11111111-1111-1111-1111-111111111111'
            $script:Action1_DebugEnabled = $false
            $script:runNowTargets = @(New-Action1AutomationEndpoint -Id ALL -Type EndpointGroup)
            $script:runNowResponse = [pscustomobject]@{ id = 'synthetic-result' }
            $script:runNowRequest = $null
            $script:runNowSignedConfiguration = $null
            Mock Initialize-Action1DefaultOrg { $true }
            Mock Add-Action1Signature {
                $script:runNowSignedConfiguration = $InputObject.configuration |
                    ConvertTo-Json -Depth 20 -Compress | ConvertFrom-Json
                $InputObject
            }
            Mock Test-Action1Signature { $true }
            Mock Invoke-Action1ApiRequest {
                $script:runNowRequest = @{ Method = $Method; Path = $Path; Body = $Body }
                $script:runNowResponse
            }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        It 'converts <Timing> in a <Representation> for API <Version> before signing' -TestCases @(
            foreach ($version in @('3.0', '4.0')) {
                foreach ($representation in @('Dictionary', 'PSCustomObject')) {
                    foreach ($timing in @(
                        'Disabled', 'Once', 'Weekly', 'Monthly', 'EveryMinutes',
                        'Past', 'Future', 'Missing', 'Null', 'Malformed', 'Mixed', 'EmptyFields'
                    )) {
                        @{ Version = $version; Representation = $representation; Timing = $timing }
                    }
                }
            }
        ) {
            param($Version, $Representation, $Timing)

            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $properties = [ordered]@{
                id = '22222222-2222-2222-2222-222222222222'
                type = 'AutomationScheduleConfiguration'
                organization_id = $script:Action1_Default_Org_Id
                name = 'Synthetic conversion'
                actions = @(New-Action1AutomationAction -Name Reboot `
                    -TemplateId reboot -Parameters @{})
                retry_minutes = '75'
                extension = [pscustomobject]@{ retained = 'custom value' }
            }
            switch ($Timing) {
                'Disabled' { $properties['settings'] = 'DISABLED' }
                'Once' { $properties['settings'] = 'ENABLED ONCE AT:12-00-00 DATE:2030-01-01' }
                'Weekly' { $properties['settings'] = 'ENABLED WEEKLY:Mon AT:12-00-00' }
                'Monthly' { $properties['settings'] = 'ENABLED MONTHLY:4 AT:12-00-00' }
                'EveryMinutes' {
                    $properties['settings'] = 'ENABLED EVERY:30 AT:12-00-00 DATE:2030-01-01'
                }
                'Past' { $properties['start_time'] = '2000-01-01_00-00-00' }
                'Future' { $properties['start_time'] = '2099-01-01_00-00-00' }
                'Null' { $properties['start_time'] = $null }
                'Malformed' { $properties['start_time'] = 42 }
                'Mixed' {
                    $properties['start_time'] = 'invalid timestamp'
                    $properties['settings'] = 'DISABLED'
                }
                'EmptyFields' {
                    $properties['settings'] = $null
                    $properties['settings_timezone'] = ''
                }
            }
            if ($properties.Contains('settings') -and $Timing -ne 'EmptyFields') {
                $properties['settings_timezone'] = 'LOCALTIME'
            }
            $configuration = $properties
            if ($Representation -eq 'PSCustomObject') {
                $configuration = [pscustomobject]$properties
            }
            $before = $configuration | ConvertTo-Json -Depth 20 -Compress
            $earliest = [datetime]::UtcNow.AddSeconds(-1)
            $output = @(Start-Action1Automation -AutomationConfiguration $configuration `
                -Endpoints $runNowTargets -Force -ErrorAction Stop)
            $latest = [datetime]::UtcNow

            $output.Count | Should Be 1
            [object]::ReferenceEquals($output[0], $runNowResponse) | Should Be $true
            $runNowRequest.Method | Should Be 'POST'
            $runNowRequest.Path | Should Be (
                "$script:Action1_BaseURI/automations/instances/$script:Action1_Default_Org_Id"
            )
            $submitted = $runNowRequest.Body
            $signCount = 0
            if ($Version -eq '4.0') {
                $submitted = $runNowRequest.Body.configuration
                $signCount = 1
                $runNowSignedConfiguration.start_time | Should BeExactly $submitted.start_time
                $runNowSignedConfiguration.PSObject.Properties.Name -contains 'settings' |
                    Should Be $false
                $runNowSignedConfiguration.PSObject.Properties.Name -contains 'settings_timezone' |
                    Should Be $false
            }
            $submitted.PSObject.Properties.Name -contains 'settings' | Should Be $false
            $submitted.PSObject.Properties.Name -contains 'settings_timezone' | Should Be $false
            $start = [datetime]::ParseExact(
                $submitted.start_time, 'yyyy-MM-dd_HH-mm-ss', [cultureinfo]::InvariantCulture
            )
            ($start -ge $earliest -and $start -le $latest) | Should Be $true
            $submitted.id | Should Be $properties.id
            $submitted.name | Should Be $properties.name
            $submitted.type | Should Be $properties.type
            $submitted.organization_id | Should Be $properties.organization_id
            $submitted.retry_minutes | Should BeExactly '75'
            $submitted.extension.retained | Should Be 'custom value'
            $submitted.actions | ConvertTo-Json -Depth 10 -Compress |
                Should Be ($properties.actions | ConvertTo-Json -Depth 10 -Compress)
            $runNowRequest.Body.endpoints.Count | Should Be 1
            $runNowRequest.Body.endpoints[0].id | Should Be 'ALL'
            $configuration | ConvertTo-Json -Depth 20 -Compress | Should Be $before
            Assert-MockCalled Add-Action1Signature -Times $signCount -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }

        It 'preserves numeric retry_minutes in the default API RunNow format' {
            $script:Action1_BaseURI = 'https://example.invalid/api/3.0'
            $configuration = @{
                name = 'Legacy RunNow'
                actions = @(New-Action1AutomationAction -Name Reboot `
                    -TemplateId reboot -Parameters @{})
                retry_minutes = 75
            }
            $null = Start-Action1Automation -AutomationConfiguration $configuration `
                -Endpoints $runNowTargets -Force -ErrorAction Stop
            ($runNowRequest.Body.retry_minutes -is [int]) | Should Be $true
            $runNowRequest.Body.retry_minutes | Should Be 75
            $runNowRequest.Body.start_time | Should Match '^\d{4}-\d{2}-\d{2}_\d{2}-\d{2}-\d{2}$'
            $configuration.ContainsKey('start_time') | Should Be $false
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }

        It 'leaves a scheduled configuration unchanged and skips work for WhatIf' {
            $configuration = @{
                settings = 'DISABLED'; settings_timezone = 'LOCALTIME'
                start_time = '2000-01-01_00-00-00'
            }
            $before = $configuration | ConvertTo-Json -Compress
            Mock Get-Action1ApiVersion { throw 'WhatIf must skip version resolution.' }
            Mock Test-Action1AutomationConfiguration { throw 'WhatIf must skip validation.' }
            $output = @(Start-Action1Automation -AutomationConfiguration $configuration `
                -Endpoints $runNowTargets -Force -WhatIf)
            $output.Count | Should Be 0
            $configuration | ConvertTo-Json -Compress | Should Be $before
            Assert-MockCalled Get-Action1ApiVersion -Times 0 -Exactly -Scope It
            Assert-MockCalled Test-Action1AutomationConfiguration -Times 0 -Exactly -Scope It
            Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }
    }
}
