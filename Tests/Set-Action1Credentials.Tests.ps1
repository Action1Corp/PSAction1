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
    Describe 'Set-Action1Credentials' {
        BeforeEach {
            $script:savedCredentialState = @{
                APIKey = $script:Action1_APIKey
                Secret = $script:Action1_Secret
            }
            $script:Action1_APIKey = 'existing-client-id'
            $script:Action1_Secret = New-Object System.Security.SecureString
            $script:Action1_Secret.AppendChar('e')
            $script:existingSecret = $script:Action1_Secret
            $script:promptedSecret = New-Object System.Security.SecureString
            $script:promptedSecret.AppendChar('s')

            Mock Read-Host { $script:promptedSecret }
            Mock Invoke-Action1ApiRequest { throw 'Tests must not call the API.' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            $script:Action1_APIKey = $savedCredentialState.APIKey
            $script:Action1_Secret = $savedCredentialState.Secret
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'keeps the API key mandatory and makes the object Secret optional' {
            $command = Get-Command Set-Action1Credentials -Module PSAction1
            $command.Parameters['APIKey'].ParameterSets['__AllParameterSets'].IsMandatory |
                Should Be $true
            $command.Parameters['Secret'].ParameterSets['__AllParameterSets'].IsMandatory |
                Should Be $false
            $command.Parameters['Secret'].ParameterType | Should Be ([object])
            $command.Parameters['Secret'].ParameterSets['__AllParameterSets'].Position |
                Should Be 1
        }

        It 'prompts securely for an omitted secret without warnings or pipeline output' {
            # Fail before invoking an old mandatory Secret prompt, which cannot be mocked.
            $command = Get-Command Set-Action1Credentials
            $command.Parameters['Secret'].ParameterSets['__AllParameterSets'].IsMandatory |
                Should Be $false
            $warnings = @()

            $output = @(Set-Action1Credentials -APIKey 'synthetic-client-id' `
                -WarningVariable warnings)

            $output.Count | Should Be 0
            $warnings.Count | Should Be 0
            $script:Action1_APIKey | Should Be 'synthetic-client-id'
            [object]::ReferenceEquals($script:Action1_Secret, $script:promptedSecret) |
                Should Be $true
            Assert-MockCalled Read-Host -Times 1 -Exactly -Scope It
            Assert-MockCalled Read-Host -Times 1 -Exactly -Scope It -ParameterFilter {
                $AsSecureString -and $Prompt -eq 'Action1 API secret'
            }
        }

        It 'accepts an explicit <InputKind> without prompting' -TestCases @(
            @{ InputKind = 'SecureString' }
            @{ InputKind = 'positional SecureString' }
            @{ InputKind = 'plaintext string' }
        ) {
            param($InputKind)
            $warnings = @()
            $secret = $script:promptedSecret
            if ($InputKind -eq 'plaintext string') {
                $secret = 'synthetic-secret'
            }

            if ($InputKind -eq 'positional SecureString') {
                $output = @(Set-Action1Credentials 'synthetic-client-id' $secret)
            }
            else {
                $output = @(Set-Action1Credentials -APIKey 'synthetic-client-id' `
                    -Secret $secret -WarningVariable warnings -WarningAction SilentlyContinue)
            }

            $output.Count | Should Be 0
            $script:Action1_APIKey | Should Be 'synthetic-client-id'
            ($script:Action1_Secret -is [System.Security.SecureString]) | Should Be $true
            if ($InputKind -eq 'plaintext string') {
                $warnings.Count | Should Be 1
                $warnings[0].Message | Should Match 'plaintext.*insecure.*deprecated'
                $script:Action1_Secret.Length | Should Be $secret.Length
            }
            else {
                [object]::ReferenceEquals($script:Action1_Secret, $secret) | Should Be $true
                $warnings.Count | Should Be 0
            }
            Assert-MockCalled Read-Host -Times 0 -Exactly -Scope It
        }

        It 'rejects an explicit <InvalidInput> without prompting or replacing credentials' -TestCases @(
            @{ InvalidInput = 'null' }
            @{ InvalidInput = 'empty string' }
            @{ InvalidInput = 'empty SecureString' }
            @{ InvalidInput = 'unsupported type' }
        ) {
            param($InvalidInput)
            $secret = switch ($InvalidInput) {
                'null' { $null }
                'empty string' { '' }
                'empty SecureString' { New-Object System.Security.SecureString }
                'unsupported type' { 42 }
            }

            { Set-Action1Credentials -APIKey 'replacement-client-id' -Secret $secret `
                -ErrorAction Stop } | Should Throw

            $script:Action1_APIKey | Should Be 'existing-client-id'
            [object]::ReferenceEquals($script:Action1_Secret, $script:existingSecret) |
                Should Be $true
            Assert-MockCalled Read-Host -Times 0 -Exactly -Scope It
        }

        It 'rejects an empty prompted secret without replacing credentials' {
            $command = Get-Command Set-Action1Credentials
            $command.Parameters['Secret'].ParameterSets['__AllParameterSets'].IsMandatory |
                Should Be $false
            $script:promptedSecret = New-Object System.Security.SecureString

            { Set-Action1Credentials -APIKey 'replacement-client-id' -ErrorAction Stop } |
                Should Throw 'Secret must not be empty.'

            $script:Action1_APIKey | Should Be 'existing-client-id'
            [object]::ReferenceEquals($script:Action1_Secret, $script:existingSecret) |
                Should Be $true
        }

        It 'preserves credentials if reading the secret fails' {
            $command = Get-Command Set-Action1Credentials
            $command.Parameters['Secret'].ParameterSets['__AllParameterSets'].IsMandatory |
                Should Be $false
            Mock Read-Host { throw 'Synthetic prompt failure.' }

            { Set-Action1Credentials -APIKey 'replacement-client-id' -ErrorAction Stop } |
                Should Throw 'Synthetic prompt failure.'

            $script:Action1_APIKey | Should Be 'existing-client-id'
            [object]::ReferenceEquals($script:Action1_Secret, $script:existingSecret) |
                Should Be $true
        }
    }
}
