# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Execute the published examples against synthetic responses and mocked boundaries.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

InModuleScope PSAction1 {
    $exampleCases = @(foreach ($file in Get-ChildItem (Join-Path $script:ModuleRoot 'docs\help\script') -Filter '*.md') {
        $markdown = Get-Content -LiteralPath $file.FullName -Raw -Encoding UTF8
        $examples = [regex]::Matches($markdown, '(?ms)^```powershell\r?\n(.*?)^```')
        for ($index = 0; $index -lt $examples.Count; $index++) {
            $snippet = $examples[$index].Groups[1].Value
            foreach ($version in @('3.0', '4.0')) {
                if ($version -eq '4.0' -and $snippet -match '# Use a session configured without ETP') {
                    continue
                }
                @{
                    Page = $file.BaseName
                    Example = $index + 1
                    Version = $version
                    Snippet = $snippet
                }
            }
        }
    })

    Describe 'Script Markdown examples' {
        BeforeEach {
            $script:helpSavedBaseUri = $script:Action1_BaseURI
            $script:helpMutations = @()
            $script:helpScript = [pscustomobject]@{
                id = 'synthetic_script'; type = 'Script'; name = 'Synthetic script'
                description = 'Original'; platform = 'Windows'; language = 'PowerShell'
                script_text = 'Write-Output $Message'; params = @(
                    [pscustomobject]@{ name = 'Message'; type = 'String'; default = 'Original' }
                )
                builtin = 'no'; status = 'Published'; reboot_exit_codes = ''
                self = 'https://example.invalid/script'; enterprise_id = 'response-only'
            }
            Mock Read-Host { 'synthetic_script' }
            Mock Invoke-WebRequest { throw 'Documentation tests must not use the network.' }
            Mock Get-Action1DefaultOrgId { throw 'Scripts do not require an organization.' }
            Mock Invoke-Action1PagedGetRequest {
                if ($AsPages) {
                    return [pscustomobject]@{ Items = @($script:helpScript); PageNumber = 1 }
                }
                $script:helpScript
            }
            Mock Invoke-Action1ApiRequest {
                if ($Method -eq 'GET') { return $script:helpScript }
                $script:helpMutations += [pscustomobject]@{
                    Method = $Method; Path = $Path; Body = $Body
                }
                if ($Method -eq 'DELETE') { return '' }
                [pscustomobject]@{ id = 'saved_script'; type = 'Script' }
            }
            Mock Add-Action1Signature { $InputObject }
            Mock Test-Action1Signature { $true }
        }

        AfterEach {
            $script:Action1_BaseURI = $script:helpSavedBaseUri
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Get-Action1DefaultOrgId -Times 0 -Exactly -Scope It
        }

        It 'runs <Page> example <Example> using API <Version>' -TestCases $exampleCases {
            param($Page, $Example, $Version, $Snippet)
            Write-Action1Debug "Validating $Page example $Example with API $Version."
            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            if ($Version -eq '4.0') {
                $configuration = [pscustomobject]@{
                    id = 'existing_configuration'; type = 'ScriptConfiguration'
                    name = $script:helpScript.name; description = $script:helpScript.description
                    platform = 'Windows'; language = 'PowerShell'
                    script_text = $script:helpScript.script_text; params = $script:helpScript.params
                    organization_id = 'all'; builtin = 'yes'
                }
                $script:helpScript = [pscustomobject]@{
                    id = 'synthetic_script'; type = 'Script'; configuration = $configuration
                    signatures = @('stale response signature')
                }
            }
            $before = $script:helpScript | ConvertTo-Json -Depth 20 -Compress
            $tokens = $null
            $parseErrors = $null
            $null = [Management.Automation.Language.Parser]::ParseInput(
                $Snippet, [ref]$tokens, [ref]$parseErrors)
            @($parseErrors).Count | Should Be 0

            # Preserve parameter binding while suppressing interactive confirmation.
            $executable = [regex]::Replace($Snippet, '-Confirm(?=\s|$)', '-Confirm:$false')
            $ConfirmPreference = 'None'
            $ErrorActionPreference = 'Stop'
            $null = & ([scriptblock]::Create($executable))

            ($script:helpScript | ConvertTo-Json -Depth 20 -Compress) | Should BeExactly $before
            if ($Snippet -match '-WhatIf') {
                $script:helpMutations.Count | Should Be 0
                Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
            }
            foreach ($request in $script:helpMutations) {
                if ($request.Method -eq 'DELETE') { continue }
                $body = $request.Body
                $config = $body
                if ($Version -eq '4.0') {
                    $config = $body.configuration
                    $config.type | Should BeExactly 'ScriptConfiguration'
                    $config.id | Should Not BeNullOrEmpty
                    if ($Snippet -match 'Get-Action1ScriptConfiguration') {
                        $config.organization_id | Should BeExactly 'all'
                        if ($request.Method -eq 'PATCH') {
                            $config.id | Should BeExactly 'existing_configuration'
                        }
                        else {
                            $config.id | Should Not Be 'existing_configuration'
                        }
                    }
                    Assert-MockCalled Add-Action1Signature -Times 1 -Exactly -Scope It
                }
                else {
                    ($body.PSObject.Properties.Name -contains 'configuration') | Should Be $false
                    ($body.PSObject.Properties.Name -contains 'id') | Should Be $false
                    Assert-MockCalled Add-Action1Signature -Times 0 -Exactly -Scope It
                }
                $config.name | Should Not BeNullOrEmpty
                $config.script_text | Should Not BeNullOrEmpty
                $config.params.GetType().IsArray | Should Be $true
                ($config.PSObject.Properties.Name -contains 'self') | Should Be $false
                ($config.PSObject.Properties.Name -contains 'enterprise_id') | Should Be $false
            }
        }
    }
}
