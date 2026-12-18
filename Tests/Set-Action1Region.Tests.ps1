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
            ForEach-Object { $_.Position | Should Be 0 }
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
            }
            $script:Action1_BaseURI = ''
            $script:Action1_Region = ''
            $script:Action1_Token = $null
            $script:Action1_APIKey = 'synthetic-client-id'
            $script:Action1_Secret = New-Object System.Security.SecureString
            $script:Action1_Secret.AppendChar('x')
            $script:regionEtp3 = 'no'
            $script:regionEtp4 = 'yes'
            $script:regionNoEnterprise = $false
            $script:regionRequestUris = New-Object 'System.Collections.Generic.List[string]'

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
            $script:Action1_BaseURI | Should Be ''
            $regionRequestUris.Count | Should Be 0
        }

        It 'retains the legacy wrapper default detection behavior' {
            $script:regionEtp3 = 'yes'
            Set-Action1Locale Europe
            $script:Action1_BaseURI | Should Be 'https://app.eu.action1.com/api/4.0'
            $regionRequestUris.Count | Should Be 4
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
