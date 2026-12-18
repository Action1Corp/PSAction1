# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Get-Action1Scripts export' {
    It 'exports the command from the module manifest' {
        $command = Get-Command Get-Action1Scripts -Module PSAction1
        $command.Name | Should Be 'Get-Action1Scripts'
    }
}

InModuleScope PSAction1 {
    Describe 'Get-Action1Scripts' {
        BeforeEach {
            $script:savedScriptsBaseUri = $script:Action1_BaseURI
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:scriptItem = [pscustomobject]@{ id = 'synthetic_script'; name = 'Test script' }
            $script:scriptsPage = [pscustomobject]@{
                items = @($script:scriptItem)
                total_items = '1'
                from = '0'
                limit = '200'
                next_page = ''
            }
            Mock Initialize-Action1DefaultOrg { throw 'Scripts do not require an organization.' }
            Mock Get-Action1DefaultOrgId { throw 'Scripts do not require an organization.' }
            Mock Invoke-Action1ApiRequest { $script:scriptsPage }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $savedScriptsBaseUri
        }

        It 'requests scripts/all with default paging and no organization or body' {
            $output = Get-Action1Scripts
            [object]::ReferenceEquals($output, $scriptItem) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'GET' -and
                    $Path -eq 'https://example.invalid/api/4.0/scripts/all' -and
                    $Label -eq 'Scripts' -and $null -eq $Body -and
                    $AddArgs -eq 'from=0&limit=200'
                }
            Assert-MockCalled Initialize-Action1DefaultOrg -Times 0 -Exactly -Scope It
            Assert-MockCalled Get-Action1DefaultOrgId -Times 0 -Exactly -Scope It
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'filters built-in scripts with builtin=yes' {
            $null = Get-Action1Scripts -Type Builtin
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Path -eq 'https://example.invalid/api/4.0/scripts/all' -and
                    $AddArgs -eq 'builtin=yes&from=0&limit=200'
                }
        }

        It 'filters custom scripts with builtin=no' {
            $null = Get-Action1Scripts -Type Custom
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter { $AddArgs -eq 'builtin=no&from=0&limit=200' }
        }

        It 'filters each supported platform without adding a builtin filter' {
            foreach ($platform in @('Windows', 'Mac', 'Linux')) {
                $null = Get-Action1Scripts -Platform $platform
            }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter { $AddArgs -eq 'platform=Windows&from=0&limit=200' }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter { $AddArgs -eq 'platform=Mac&from=0&limit=200' }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter { $AddArgs -eq 'platform=Linux&from=0&limit=200' }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 3 -Exactly -Scope It
        }

        It 'keeps both filters on every offset page with AsPages' {
            $script:scriptsPage.total_items = '2'
            $script:scriptsPage.limit = '1'
            Mock Invoke-Action1ApiRequest {
                if ($AddArgs -eq 'builtin=no&platform=Linux&from=0&limit=1') {
                    return $script:scriptsPage
                }
                if ($AddArgs -eq 'builtin=no&platform=Linux&from=1&limit=1') {
                    return [pscustomobject]@{
                        items = @([pscustomobject]@{ id = 'second_script' })
                        total_items = '2'; from = '1'; limit = '1'; next_page = ''
                    }
                }
                throw "Unexpected page query: $AddArgs"
            }
            $output = @(Get-Action1Scripts -Type Custom -Platform Linux -AsPages -Limit 1)
            $output.Count | Should Be 2
            $output[0].PageNumber | Should Be 1
            $output[1].Items[0].id | Should Be 'second_script'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 2 -Exactly -Scope It
        }

        It 'rejects invalid filters before requesting data' {
            { Get-Action1Scripts -Type 'Other' } | Should Throw
            { Get-Action1Scripts -Type '' } | Should Throw
            { Get-Action1Scripts -Type $null } | Should Throw
            { Get-Action1Scripts -Platform 'Other' } | Should Throw
            { Get-Action1Scripts -Platform '' } | Should Throw
            { Get-Action1Scripts -Platform $null } | Should Throw
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'streams unchanged items from every page with a custom page size' {
            $script:scriptsPage.total_items = '2'
            $script:scriptsPage.limit = '1'
            $script:secondScriptItem = [pscustomobject]@{ id = 'second_script' }
            Mock Invoke-Action1ApiRequest {
                if ($AddArgs -eq 'from=0&limit=1') { return $script:scriptsPage }
                if ($AddArgs -eq 'from=1&limit=1') {
                    return [pscustomobject]@{
                        items = @($script:secondScriptItem)
                        total_items = '2'; from = '1'; limit = '1'; next_page = ''
                    }
                }
                throw "Unexpected page query: $AddArgs"
            }
            $output = @(Get-Action1Scripts -Limit 1)
            $output.Count | Should Be 2
            [object]::ReferenceEquals($output[0], $scriptItem) | Should Be $true
            [object]::ReferenceEquals($output[1], $secondScriptItem) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 2 -Exactly -Scope It
        }

        It 'returns every page envelope when following next_page links' {
            $script:scriptsPage.PSObject.Properties.Remove('total_items')
            $script:scriptsPage.next_page = 'https://example.invalid/api/4.0/scripts/all?from=1&limit=50'
            Mock Invoke-Action1ApiRequest {
                if ($Path -eq $script:scriptsPage.next_page) {
                    return [pscustomobject]@{
                        items = @([pscustomobject]@{ id = 'second_script' })
                        from = '1'; limit = '50'; next_page = ''
                    }
                }
                return $script:scriptsPage
            }
            $output = @(Get-Action1Scripts -AsPages -Limit 50)
            $output.Count | Should Be 2
            $output[0].PageNumber | Should Be 1
            $output[1].PageNumber | Should Be 2
            $output[1].Items[0].id | Should Be 'second_script'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 2 -Exactly -Scope It
        }

        It 'emits page metadata and honors a custom page size with AsPages' {
            $script:scriptsPage.limit = '50'
            $output = Get-Action1Scripts -AsPages -Limit 50
            $output.PageNumber | Should Be 1
            $output.Items.Count | Should Be 1
            [object]::ReferenceEquals($output.Items[0], $scriptItem) | Should Be $true
            $output.From | Should Be '0'
            $output.TotalItems | Should Be '1'
            $output.Limit | Should Be '50'
            $output.NextPage | Should Be ''
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter { $AddArgs -eq 'from=0&limit=50' }
        }

        It 'supports AsPage as an alias' {
            $output = Get-Action1Scripts -AsPage
            $output.PageNumber | Should Be 1
            $output.Items.Count | Should Be 1
        }

        It 'streams items when AsPages is explicitly false' {
            $output = Get-Action1Scripts -AsPages:$false
            [object]::ReferenceEquals($output, $scriptItem) | Should Be $true
        }

        It 'returns no items for an empty page' {
            $script:scriptsPage.items = @()
            $script:scriptsPage.total_items = '0'
            $output = @(Get-Action1Scripts)
            $output.Count | Should Be 0
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }

        It 'preserves empty page envelopes with AsPages' {
            $script:scriptsPage.items = @()
            $script:scriptsPage.total_items = '0'
            $output = @(Get-Action1Scripts -AsPages)
            $output.Count | Should Be 1
            $output[0].Items.Count | Should Be 0
            $output[0].TotalItems | Should Be '0'
        }

        It 'rejects invalid page sizes before requesting data' {
            { Get-Action1Scripts -Limit 0 } | Should Throw
            { Get-Action1Scripts -Limit 201 } | Should Throw
            { Get-Action1Scripts -Limit $null } | Should Throw
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'returns no response when the request helper returns null' {
            Mock Invoke-Action1ApiRequest { $null }
            $output = Get-Action1Scripts
            ($null -eq $output) | Should Be $true
        }

        It 'propagates terminating request errors' {
            Mock Invoke-Action1ApiRequest { throw 'Synthetic request failure.' }
            { Get-Action1Scripts } | Should Throw 'Synthetic request failure.'
        }
    }
}
