# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Set-Action1Region public contract' {
    It 'exports an optional ETP switch and preserves positional Region binding' {
        $command = Get-Command Set-Action1Region -Module PSAction1
        $command.Parameters['ETP'].ParameterType |
            Should Be ([System.Management.Automation.SwitchParameter])
        $command.ParameterSets[0].Parameters |
            Where-Object { $_.Name -eq 'ETP' } |
            ForEach-Object { $_.IsMandatory | Should Be $false }
        $command.ParameterSets[0].Parameters |
            Where-Object { $_.Name -eq 'Region' } |
            ForEach-Object {
                $_.Position | Should Be 0
                $_.IsMandatory | Should Be $false
            }
    }

    It 'does not add ETP to the deprecated locale setter' {
        (Get-Command Set-Action1Locale -Module PSAction1).Parameters.ContainsKey('ETP') |
            Should Be $false
    }
}

InModuleScope PSAction1 {
    Describe 'Set-Action1Region API version selection' {
        BeforeEach {
            $script:savedRegionState = @{
                BaseUri = $script:Action1_BaseURI
                Region = $script:Action1_Region
                Token = $script:Action1_Token
                APIKey = $script:Action1_APIKey
                Secret = $script:Action1_Secret
                Interactive = $script:Action1_Interactive
            }
            $script:Action1_BaseURI = ''
            $script:Action1_Region = ''
            $script:Action1_Token = $null
            $script:Action1_Interactive = $false
            $script:Action1_APIKey = 'synthetic-client-id'
            $script:Action1_Secret = New-Object System.Security.SecureString
            $script:Action1_Secret.AppendChar('x')
            $script:regionEtp3 = 'no'
            $script:regionEtp4 = 'yes'
            $script:regionNoEnterprise = $false
            $script:regionRequestUris = New-Object 'System.Collections.Generic.List[string]'
            $script:regionListMessages = New-Object 'System.Collections.Generic.List[string]'

            Mock Read-Host { throw 'Unexpected region prompt.' }
            Mock Write-Information { $script:regionListMessages.Add([string]$MessageData) }

            # Exercise the real ETP getter, request helper, and token initialization.
            Mock Invoke-WebRequest {
                $script:regionRequestUris.Add([string]$Uri)
                if ($Uri -match '/oauth2/token$') {
                    return [pscustomobject]@{
                        StatusCode = 200
                        Content = '{"access_token":"synthetic-token","expires_in":3600}'
                    }
                }
                if ($script:regionNoEnterprise) {
                    return [pscustomobject]@{ StatusCode = 200; Content = '' }
                }
                if ($Uri -match '/api/3\.0/enterprise$') {
                    $etpValue = $script:regionEtp3
                }
                elseif ($Uri -match '/api/4\.0/enterprise$') {
                    $etpValue = $script:regionEtp4
                }
                else {
                    throw "Unexpected synthetic request URI: $Uri"
                }
                return [pscustomobject]@{
                    StatusCode = 200
                    Content = '{"name":"Synthetic enterprise","etp_enabled":"' +
                        $etpValue + '"}'
                }
            }
        }

        AfterEach {
            $script:Action1_BaseURI = $savedRegionState.BaseUri
            $script:Action1_Region = $savedRegionState.Region
            $script:Action1_Token = $savedRegionState.Token
            $script:Action1_APIKey = $savedRegionState.APIKey
            $script:Action1_Secret = $savedRegionState.Secret
            $script:Action1_Interactive = $savedRegionState.Interactive
        }

        It 'returns only a Boolean from region validation without prompting or warning' `
            -TestCases @(
                @{ Region = 'EU2' }
                @{ Region = 'NA-2' }
                @{ Region = 'NorthAmerica-2' }
            ) {
            param($Region)
            $output = @(Test-Action1Region -Region $Region `
                -WarningVariable regionWarnings -WarningAction SilentlyContinue)

            $output.Count | Should Be 1
            $output[0].GetType() | Should Be ([bool])
            $output[0] | Should Be $true
            $regionWarnings.Count | Should Be 0
            $regionRequestUris.Count | Should Be 0
            Assert-MockCalled Read-Host -Times 0 -Exactly -Scope It
        }

        It 'rejects invalid explicit values in both private helper modes without prompting' `
            -TestCases @(
                @{ Region = 'not-a-region' }
                @{ Region = '' }
                @{ Region = ' ' }
                @{ Region = $null }
            ) {
            param($Region)
            $invalidRegion = $Region

            { Test-Action1Region -Region $invalidRegion } | Should Throw
            { Test-Action1Region -Region $invalidRegion -PassThru } | Should Throw

            $regionRequestUris.Count | Should Be 0
            Assert-MockCalled Read-Host -Times 0 -Exactly -Scope It
        }

        It 'rejects an omitted region in Boolean mode without prompting' {
            { Test-Action1Region } | Should Throw 'Invalid Action1 region'
            Assert-MockCalled Read-Host -Times 0 -Exactly -Scope It
        }

        It 'returns only the entered name when the private helper prompts with PassThru' {
            Mock Read-Host { 'EU2' }

            $output = @(Test-Action1Region -PassThru)

            $output.Count | Should Be 1
            $output[0].GetType() | Should Be ([string])
            $output[0] | Should BeExactly 'EU2'
            $regionRequestUris.Count | Should Be 0
            $script:Action1_BaseURI | Should Be ''
            $script:Action1_Region | Should Be ''
            Assert-MockCalled Read-Host -Times 1 -Exactly -Scope It
        }

        It 'preserves explicit region spelling and canonical warning text with PassThru' `
            -TestCases @(
                @{ Region = 'eu2'; LegacyName = ''; Replacement = '' }
                @{ Region = 'na-2'; LegacyName = 'NA-2'; Replacement = 'NA2' }
                @{
                    Region = 'northamerica-2'
                    LegacyName = 'NorthAmerica-2'
                    Replacement = 'NorthAmerica2'
                }
            ) {
            param($Region, $LegacyName, $Replacement)
            $output = @(Test-Action1Region -Region $Region -PassThru `
                -WarningVariable regionWarnings -WarningAction SilentlyContinue)

            $output.Count | Should Be 1
            $output[0] | Should BeExactly $Region
            if ($LegacyName) {
                $regionWarnings.Count | Should Be 1
                [string]$regionWarnings[0] | Should BeExactly (
                    "'$LegacyName' is a temporary region name. Please use '$Replacement' instead."
                )
            }
            else {
                $regionWarnings.Count | Should Be 0
            }
            Assert-MockCalled Read-Host -Times 0 -Exactly -Scope It
        }

        It 'offers all supported names except temporary aliases when Region is omitted' {
            Mock Read-Host {
                if ($regionListMessages.Count -ne 1) {
                    throw 'The supported region list must appear before the prompt.'
                }
                return 'EU2'
            }

            $output = Set-Action1Region

            ($null -eq $output) | Should Be $true
            $expectedRegions = @(
                'NorthAmerica', 'NA', 'NorthAmerica2', 'NA2', 'NorthAmerica3', 'NA3',
                'Europe', 'EU', 'Europe2', 'EU2', 'Australia', 'AU', 'UnitedKingdom', 'UK'
            )
            $regionListMessages.Count | Should Be 1
            $regionListMessages[0] |
                Should BeExactly ('Supported regions: {0}' -f ($expectedRegions -join ', '))
            Get-Action1Region | Should Be 'EU2'
            $script:Action1_BaseURI | Should Be 'https://app.eu-2.action1.com/api/3.0'
            $regionRequestUris.Count | Should Be 2
            Assert-MockCalled Read-Host -Times 1 -Exactly -Scope It
            Assert-MockCalled Read-Host -Times 1 -Exactly -Scope It -ParameterFilter {
                $Prompt -eq 'Enter your Action1 region'
            }
        }

        It 'honors ETP when entering a region at the prompt' {
            Mock Read-Host { 'NorthAmerica' }

            Set-Action1Region -ETP

            Get-Action1Region | Should Be 'NorthAmerica'
            $script:Action1_BaseURI | Should Be 'https://app.action1.com/api/4.0'
            $regionRequestUris.Count | Should Be 2
            $regionRequestUris[0] | Should Be 'https://app.action1.com/api/4.0/oauth2/token'
        }

        It 'rejects invalid prompted region <Region> before requests or state changes' `
            -TestCases @(
                @{ Region = 'not-a-region' }
                @{ Region = '' }
                @{ Region = ' ' }
                @{ Region = $null }
                @{ Region = '9' }
            ) {
            param($Region)
            Set-Action1Region UK
            $previousToken = $script:Action1_Token
            $script:invalidPromptedRegion = $Region
            Mock Read-Host { $script:invalidPromptedRegion }

            { Set-Action1Region } | Should Throw 'Invalid Action1 region'

            Get-Action1Region | Should Be 'UK'
            $script:Action1_BaseURI | Should Be 'https://app.uk.action1.com/api/3.0'
            [object]::ReferenceEquals($script:Action1_Token, $previousToken) | Should Be $true
            $regionRequestUris.Count | Should Be 2
            Assert-MockCalled Read-Host -Times 1 -Exactly -Scope It
        }

        It 'accepts temporary aliases entered at the prompt with a warning' -TestCases @(
            @{ Region = 'NA-2'; Replacement = 'NA2' }
            @{ Region = 'NorthAmerica-2'; Replacement = 'NorthAmerica2' }
        ) {
            param($Region, $Replacement)
            $script:promptedLegacyRegion = $Region
            Mock Read-Host { $script:promptedLegacyRegion }

            Set-Action1Region -WarningVariable regionWarnings -WarningAction SilentlyContinue

            Get-Action1Region | Should BeExactly $Region
            $regionWarnings.Count | Should Be 1
            [string]$regionWarnings[0] |
                Should BeExactly "'$Region' is a temporary region name. Please use '$Replacement' instead."
            $regionListMessages[0] | Should Not Match 'NA-2|NorthAmerica-2'
        }

        It 'allows choosing a different region when one is already configured' {
            Set-Action1Region Europe
            Mock Read-Host { 'na2' }

            Set-Action1Region

            Get-Action1Region | Should BeExactly 'na2'
            $script:Action1_BaseURI | Should Be 'https://app.na-2.action1.com/api/3.0'
            $regionRequestUris.Count | Should Be 4
        }

        It 'preserves the configured region and token if the region prompt fails' {
            Set-Action1Region UK
            $previousToken = $script:Action1_Token
            Mock Read-Host { throw 'Synthetic region prompt failure.' }

            { Set-Action1Region } | Should Throw 'Synthetic region prompt failure.'

            Get-Action1Region | Should Be 'UK'
            $script:Action1_BaseURI | Should Be 'https://app.uk.action1.com/api/3.0'
            [object]::ReferenceEquals($script:Action1_Token, $previousToken) | Should Be $true
            $regionRequestUris.Count | Should Be 2
        }

        It 'uses the same region list and prompt for automatic interactive initialization' {
            $script:Action1_Interactive = $true
            Mock Read-Host { 'UK' }

            Initialize-Action1Region | Should Be $true

            Get-Action1Region | Should Be 'UK'
            $regionListMessages.Count | Should Be 1
            $regionListMessages[0] | Should Not Match 'NA-2|NorthAmerica-2'
            Assert-MockCalled Read-Host -Times 1 -Exactly -Scope It
        }

        It 'requires interactive mode for automatic initialization without a region' {
            { Initialize-Action1Region } | Should Throw 'Region not set.'
            $regionRequestUris.Count | Should Be 0
            Assert-MockCalled Read-Host -Times 0 -Exactly -Scope It
        }

        It 'keeps the configured region during subsequent automatic initialization' {
            Set-Action1Region Europe

            Initialize-Action1Region | Should Be $true

            Get-Action1Region | Should Be 'Europe'
            $regionRequestUris.Count | Should Be 2
            Assert-MockCalled Read-Host -Times 0 -Exactly -Scope It
        }

        $regionCases = @(
            @{ Region = 'NorthAmerica'; HostName = 'app.action1.com' }
            @{ Region = 'NA'; HostName = 'app.action1.com' }
            @{ Region = 'NorthAmerica2'; HostName = 'app.na-2.action1.com' }
            @{ Region = 'NA2'; HostName = 'app.na-2.action1.com' }
            @{ Region = 'NorthAmerica-2'; HostName = 'app.na-2.action1.com' }
            @{ Region = 'NA-2'; HostName = 'app.na-2.action1.com' }
            @{ Region = 'NorthAmerica3'; HostName = 'app.na-3.action1.com' }
            @{ Region = 'NA3'; HostName = 'app.na-3.action1.com' }
            @{ Region = 'Europe'; HostName = 'app.eu.action1.com' }
            @{ Region = 'EU'; HostName = 'app.eu.action1.com' }
            @{ Region = 'Europe2'; HostName = 'app.eu-2.action1.com' }
            @{ Region = 'EU2'; HostName = 'app.eu-2.action1.com' }
            @{ Region = 'Australia'; HostName = 'app.au.action1.com' }
            @{ Region = 'AU'; HostName = 'app.au.action1.com' }
            @{ Region = 'UnitedKingdom'; HostName = 'app.uk.action1.com' }
            @{ Region = 'UK'; HostName = 'app.uk.action1.com' }
        )

        It 'selects API 3.0 for <Region> when the initial ETP check is false' `
            -TestCases $regionCases {
            param($Region, $HostName)
            $output = Set-Action1Region $Region -WarningAction SilentlyContinue
            ($null -eq $output) | Should Be $true
            $script:Action1_BaseURI | Should Be "https://$HostName/api/3.0"
            Get-Action1Region | Should Be $Region
            $regionRequestUris.Count | Should Be 2
            $regionRequestUris[0] | Should Be "https://$HostName/api/3.0/oauth2/token"
            $regionRequestUris[1] | Should Be "https://$HostName/api/3.0/enterprise"
            $script:Action1_Hosts[$Region] | Should Be "https://$HostName/api"
        }

        It 'selects and validates API 4.0 for <Region> with ETP' -TestCases $regionCases {
            param($Region, $HostName)
            $output = Set-Action1Region $Region -ETP -WarningAction SilentlyContinue
            ($null -eq $output) | Should Be $true
            $script:Action1_BaseURI | Should Be "https://$HostName/api/4.0"
            Get-Action1Region | Should Be $Region
            $regionRequestUris.Count | Should Be 2
            $regionRequestUris[0] | Should Be "https://$HostName/api/4.0/oauth2/token"
            $regionRequestUris[1] | Should Be "https://$HostName/api/4.0/enterprise"
        }

        It 'switches to API 4.0 and validates again when API 3.0 reports ETP' {
            $script:regionEtp3 = 'yes'
            Set-Action1Region Europe
            $script:Action1_BaseURI | Should Be 'https://app.eu.action1.com/api/4.0'
            $regionRequestUris.Count | Should Be 4
            $regionRequestUris[1] | Should Be 'https://app.eu.action1.com/api/3.0/enterprise'
            $regionRequestUris[2] | Should Be 'https://app.eu.action1.com/api/4.0/oauth2/token'
            $regionRequestUris[3] | Should Be 'https://app.eu.action1.com/api/4.0/enterprise'
            Get-Action1ApiVersion | Should Be '4.0'
        }

        It 'treats ETP false as the API 3.0 detection path' {
            Set-Action1Region Europe -ETP:$false
            $script:Action1_BaseURI | Should Be 'https://app.eu.action1.com/api/3.0'
            Get-Action1ApiVersion | Should Be '3.0'
        }

        It 'returns to API 3.0 when ETP is omitted on a subsequent call' {
            Set-Action1Region Europe -ETP
            Set-Action1Region Europe
            $script:Action1_BaseURI | Should Be 'https://app.eu.action1.com/api/3.0'
            $regionRequestUris.Count | Should Be 4
            $regionRequestUris[2] | Should Be 'https://app.eu.action1.com/api/3.0/oauth2/token'
        }

        It 'refreshes authentication when changing regions' {
            Set-Action1Region Europe
            Set-Action1Region UK
            $regionRequestUris[2] | Should Be 'https://app.uk.action1.com/api/3.0/oauth2/token'
            $regionRequestUris[3] | Should Be 'https://app.uk.action1.com/api/3.0/enterprise'
        }

        It 'reuses a valid token when the selected URI is unchanged' {
            Set-Action1Region Europe
            Set-Action1Region EU
            $regionRequestUris.Count | Should Be 3
            $regionRequestUris[2] | Should Be 'https://app.eu.action1.com/api/3.0/enterprise'
            Get-Action1Region | Should Be 'EU'
        }

        It 'throws and restores previous state when explicit API 4.0 ETP validation fails' {
            Set-Action1Region UK
            $previousToken = $script:Action1_Token
            $script:regionEtp4 = 'no'
            { Set-Action1Region Europe -ETP } | Should Throw 'ETP is not enabled for region'
            $script:Action1_BaseURI | Should Be 'https://app.uk.action1.com/api/3.0'
            Get-Action1Region | Should Be 'UK'
            [object]::ReferenceEquals($script:Action1_Token, $previousToken) | Should Be $true
        }

        It 'throws and clears selection when auto-detected ETP cannot be confirmed on API 4.0' {
            $script:regionEtp3 = 'yes'
            $script:regionEtp4 = 'no'
            { Set-Action1Region Europe } | Should Throw 'ETP is not enabled for region'
            $script:Action1_BaseURI | Should Be ''
            $script:Action1_Region | Should Be ''
            ($null -eq $script:Action1_Token) | Should Be $true
            $regionRequestUris.Count | Should Be 4
        }

        It 'retains API 3.0 when the initial enterprise lookup returns no data' {
            $script:regionNoEnterprise = $true
            Set-Action1Region Europe
            $script:Action1_BaseURI | Should Be 'https://app.eu.action1.com/api/3.0'
            $regionRequestUris.Count | Should Be 2
        }

        It 'throws when explicit ETP validation returns no enterprise data' {
            $script:regionNoEnterprise = $true
            { Set-Action1Region Europe -ETP } | Should Throw 'ETP is not enabled for region'
            $script:Action1_BaseURI | Should Be ''
            $regionRequestUris.Count | Should Be 2
        }

        It 'preserves aliases and matches region names case-insensitively' {
            Set-Action1Region eu2
            Get-Action1Region | Should BeExactly 'eu2'
            $script:Action1_BaseURI | Should Be 'https://app.eu-2.action1.com/api/3.0'
        }

        It 'warns for each temporary dashed alias' -TestCases @(
            @{ Region = 'NA-2'; Replacement = 'NA2' }
            @{ Region = 'NorthAmerica-2'; Replacement = 'NorthAmerica2' }
        ) {
            param($Region, $Replacement)
            Set-Action1Region $Region -WarningVariable regionWarnings -WarningAction SilentlyContinue
            $regionWarnings.Count | Should Be 1
            [string]$regionWarnings[0] |
                Should Be "'$Region' is a temporary region name. Please use '$Replacement' instead."
        }

        It 'preserves configuration if a temporary alias warning is treated as an error' {
            { Set-Action1Region NA-2 -WarningAction Stop } | Should Throw
            $script:Action1_BaseURI | Should Be ''
            $regionRequestUris.Count | Should Be 0
        }

        It 'rejects invalid region input before requests or state changes' -TestCases @(
            @{ Region = 'not-a-region' }
            @{ Region = '' }
            @{ Region = ' ' }
            @{ Region = $null }
        ) {
            param($Region)
            $invalidRegion = $Region
            { Set-Action1Region -Region $invalidRegion } | Should Throw
            $script:Action1_BaseURI | Should Be ''
            $script:Action1_Region | Should Be ''
            $regionRequestUris.Count | Should Be 0
            Assert-MockCalled Read-Host -Times 0 -Exactly -Scope It
        }

        It 'requires credentials before selecting a region' -TestCases @(
            @{ Missing = 'APIKey' }
            @{ Missing = 'Secret' }
            @{ Missing = 'EmptySecret' }
        ) {
            param($Missing)
            switch ($Missing) {
                'APIKey' { $script:Action1_APIKey = '' }
                'Secret' { $script:Action1_Secret = $null }
                'EmptySecret' { $script:Action1_Secret = New-Object System.Security.SecureString }
            }
            { Set-Action1Region Europe } | Should Throw 'Call Set-Action1Credentials'
            { Set-Action1Region } | Should Throw 'Call Set-Action1Credentials'
            $script:Action1_BaseURI | Should Be ''
            $regionRequestUris.Count | Should Be 0
            Assert-MockCalled Read-Host -Times 0 -Exactly -Scope It
        }

        It 'retains the legacy wrapper default detection behavior' {
            $script:regionEtp3 = 'yes'
            Set-Action1Locale Europe
            $script:Action1_BaseURI | Should Be 'https://app.eu.action1.com/api/4.0'
            $regionRequestUris.Count | Should Be 4
        }

        It 'warns once for temporary aliases passed through the legacy locale setter' `
            -TestCases @(
                @{ Region = 'NA-2' }
                @{ Region = 'NorthAmerica-2' }
            ) {
            param($Region)
            Mock Write-Warning {}

            Set-Action1Locale -Region $Region

            Get-Action1Region | Should BeExactly $Region
            Assert-MockCalled Write-Warning -Times 1 -Exactly -Scope It -ParameterFilter {
                $Message -like '*temporary region name*'
            }
            Assert-MockCalled Read-Host -Times 0 -Exactly -Scope It
        }

        It 'uses the shared version constants for URI-only region resolution' {
            $originalDefault = $script:Action1_ApiVersionDefault
            $originalEtp = $script:Action1_ApiVersionETP
            try {
                $script:Action1_ApiVersionDefault = '3.7'
                $script:Action1_ApiVersionETP = '4.9'
                foreach ($version in @('3.7', '4.9')) {
                    foreach ($suffix in @('', '/')) {
                        $script:Action1_BaseURI = "https://app.eu-2.action1.com/api/$version$suffix"
                        Get-Action1Region | Should Be 'Europe2'
                    }
                }
                $script:Action1_BaseURI = 'https://app.eu-2.action1.com/api/3.0'
                ($null -eq (Get-Action1Region)) | Should Be $true
                $regionRequestUris.Count | Should Be 0
            }
            finally {
                $script:Action1_ApiVersionDefault = $originalDefault
                $script:Action1_ApiVersionETP = $originalEtp
            }
        }

        It 'resolves a versioned URI to the first canonical region when the region is unset' `
            -TestCases @(
                @{ Suffix = '/3.0' }
                @{ Suffix = '/4.0' }
                @{ Suffix = '/3.0/' }
                @{ Suffix = '/4.0/' }
            ) {
            param($Suffix)
            $script:Action1_BaseURI = 'https://app.eu-2.action1.com/api' + $Suffix
            Get-Action1Region | Should Be 'Europe2'
            $regionRequestUris.Count | Should Be 0
        }

        It 'does not resolve an unknown API version or unknown host' -TestCases @(
            @{ Uri = 'https://app.eu.action1.com/api/5.0' }
            @{ Uri = 'https://example.invalid/api/3.0' }
            @{ Uri = '' }
        ) {
            param($Uri)
            $script:Action1_BaseURI = $Uri
            ($null -eq (Get-Action1Region)) | Should Be $true
        }
    }
}
