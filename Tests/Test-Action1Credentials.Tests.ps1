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
    Describe 'Test-Action1Credentials' {
        BeforeEach {
            $script:savedCredentialState = @{
                APIKey = $script:Action1_APIKey
                Secret = $script:Action1_Secret
                Interactive = $script:Action1_Interactive
            }
            $script:Action1_APIKey = 'synthetic-client-id'
            $script:Action1_Secret = New-Object System.Security.SecureString
            $script:Action1_Secret.AppendChar('x')
            $script:Action1_Interactive = $false

            Mock Initialize-Action1Region { $true }
            Mock Invoke-Action1ApiRequest {
                [pscustomobject]@{ access_token = 'synthetic-token'; expires_in = 3600 }
            }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
            Mock Set-Action1Credentials {}
        }

        AfterEach {
            $script:Action1_APIKey = $savedCredentialState.APIKey
            $script:Action1_Secret = $savedCredentialState.Secret
            $script:Action1_Interactive = $savedCredentialState.Interactive
        }

        It 'returns one true Boolean without changing valid credentials or calling the API' {
            $originalSecret = $script:Action1_Secret
            $output = @(Test-Action1Credentials)
            $output.Count | Should Be 1
            ($output[0] -is [bool]) | Should Be $true
            $output[0] | Should Be $true
            $script:Action1_APIKey | Should Be 'synthetic-client-id'
            [object]::ReferenceEquals($script:Action1_Secret, $originalSecret) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'returns one false Boolean for <InvalidState>' -TestCases @(
            @{ InvalidState = 'null API key' }
            @{ InvalidState = 'empty API key' }
            @{ InvalidState = 'nonstring API key' }
            @{ InvalidState = 'SecureString API key' }
            @{ InvalidState = 'null secret' }
            @{ InvalidState = 'empty secret' }
            @{ InvalidState = 'plaintext secret' }
            @{ InvalidState = 'nonstring secret' }
        ) {
            param($InvalidState)
            switch ($InvalidState) {
                'null API key' { $script:Action1_APIKey = $null }
                'empty API key' { $script:Action1_APIKey = '' }
                'nonstring API key' { $script:Action1_APIKey = 123 }
                'SecureString API key' { $script:Action1_APIKey = $script:Action1_Secret }
                'null secret' { $script:Action1_Secret = $null }
                'empty secret' { $script:Action1_Secret = New-Object System.Security.SecureString }
                'plaintext secret' { $script:Action1_Secret = 'synthetic-plaintext' }
                'nonstring secret' { $script:Action1_Secret = 123 }
            }
            $output = @(Test-Action1Credentials)
            $output.Count | Should Be 1
            ($output[0] -is [bool]) | Should Be $true
            $output[0] | Should Be $false
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'remains private to the module' {
            (Get-Module PSAction1).ExportedFunctions.ContainsKey('Test-Action1Credentials') |
                Should Be $false
        }

        It 'lets the token request proceed with valid stored credentials' {
            $token = Request-Action1Token
            $token.access_token | Should Be 'synthetic-token'
            ($token.expires_at -is [datetime]) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'POST' -and $SkipAuthenticationCheck -and $SensitiveData -and
                    $Body.client_id -eq 'synthetic-client-id'
                }
            Assert-MockCalled Set-Action1Credentials -Times 0 -Exactly -Scope It
        }

        It 'returns null and an error to the caller without making a request' {
            $script:Action1_Secret = $null
            # A script boundary makes a regressed exit fail this test without stopping Pester.
            $probePath = Join-Path $TestDrive 'RequestTokenProbe.ps1'
            $probeScript = @"
`$tokenErrors = @()
`$token = Request-Action1Token -ErrorAction SilentlyContinue -ErrorVariable tokenErrors
[pscustomobject]@{ Token = `$token; Errors = @(`$tokenErrors) }
"@
            Set-Content -LiteralPath $probePath -Value $probeScript -Encoding UTF8

            $result = & $probePath

            ($null -ne $result) | Should Be $true
            ($null -eq $result.Token) | Should Be $true
            $result.Errors.Count | Should Be 1
            $result.Errors[0].Exception.Message | Should Match 'Authentication details are not set'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Set-Action1Credentials -Times 0 -Exactly -Scope It
        }

        It 'honors ErrorAction Stop for missing credentials before any request' {
            $script:Action1_Secret = $null
            { Request-Action1Token -ErrorAction Stop } |
                Should Throw 'Authentication details are not set'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

    }
}
