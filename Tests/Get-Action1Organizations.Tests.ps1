# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Get-Action1Organizations public contract' {
    It 'exports PSCustomObject output with paging parameters and no aliases' {
        $command = Get-Command Get-Action1Organizations -Module PSAction1
        $command.OutputType[0].Type | Should Be ([PSCustomObject])
        $command.ParameterSets.Name -contains 'AllOrganizations' | Should Be $true
        $command.ParameterSets.Name -contains 'AsPage' | Should Be $true
        $command.Parameters['AsPages'].Aliases.Count | Should Be 0
    }
}

InModuleScope PSAction1 {
    Describe 'Get-Action1Organizations raw output' {
        BeforeEach {
            $script:savedOrganizationsBaseUri = $script:Action1_BaseURI
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:firstOrganization = [pscustomobject][ordered]@{
                id = '11111111-1111-1111-1111-111111111111'
                name = 'Zulu'
                description = 'First organization'
                type = 'Organization'
                enterprise_id = '33333333-3333-3333-3333-333333333333'
                extra = [pscustomobject]@{ enabled = $false; count = 0 }
            }
            $script:secondOrganization = [pscustomobject]@{
                id = '22222222-2222-2222-2222-222222222222'
                name = 'Alpha'
            }
            $script:organizationsPage = [pscustomobject]@{
                items = @($script:firstOrganization, $script:secondOrganization)
                total_items = '2'
                from = '0'
                limit = '200'
                next_page = ''
            }
            Mock Invoke-Action1ApiRequest { $script:organizationsPage }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
            Mock Initialize-Action1DefaultOrg {
                throw 'Organizations do not require a default organization.'
            }
        }

        AfterEach {
            $script:Action1_BaseURI = $script:savedOrganizationsBaseUri
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
            Assert-MockCalled Initialize-Action1DefaultOrg -Times 0 -Exactly -Scope It
        }

        It 'returns the original objects in API order for API <Version>' -TestCases @(
            @{ Version = '3.0' }
            @{ Version = '4.0' }
        ) {
            param($Version)

            $script:Action1_BaseURI = "https://example.invalid/api/$Version"
            $output = @(Get-Action1Organizations)

            $output.Count | Should Be 2
            [object]::ReferenceEquals($output[0], $firstOrganization) | Should Be $true
            [object]::ReferenceEquals($output[1], $secondOrganization) | Should Be $true
            ($output[0].PSObject.Properties.Name -join ',') |
                Should Be 'id,name,description,type,enterprise_id,extra'
            $output[0].extra.enabled | Should Be $false
            $output[0].extra.count | Should Be 0
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'GET' -and
                    $Path -eq ($script:Action1_BaseURI + '/organizations') -and
                    $Label -eq 'Organizations' -and $AddArgs -eq 'limit=200'
                }
        }

        It 'keeps raw items and metadata with AsPages' {
            $script:organizationsPage.limit = '50'
            $output = @(Get-Action1Organizations -AsPages -Limit 50)

            $output.Count | Should Be 1
            $output[0].Items.Count | Should Be 2
            [object]::ReferenceEquals($output[0].Items[0], $firstOrganization) |
                Should Be $true
            [object]::ReferenceEquals($output[0].Items[1], $secondOrganization) |
                Should Be $true
            $output[0].PageNumber | Should Be 1
            $output[0].From | Should Be '0'
            $output[0].Limit | Should Be '50'
            $output[0].TotalItems | Should Be '2'
            $output[0].NextPage | Should Be ''
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter { $AddArgs -eq 'limit=50' }
        }

        It 'streams raw items when AsPages is explicitly false' {
            $output = @(Get-Action1Organizations -AsPages:$false)
            [object]::ReferenceEquals($output[0], $firstOrganization) | Should Be $true
        }

        It 'retrieves later offset pages with AsPages set to <AsPages>' -TestCases @(
            @{ AsPages = $false }
            @{ AsPages = $true }
        ) {
            param($AsPages)

            $script:organizationsPage.items = @($script:firstOrganization)
            $script:organizationsPage.limit = '2'
            Mock Invoke-Action1ApiRequest {
                if ($AddArgs -eq 'limit=2') { return $script:organizationsPage }
                if ($AddArgs -eq 'from=1&limit=2') {
                    return [pscustomobject]@{
                        items = @($script:secondOrganization)
                        total_items = '2'; from = '1'; limit = '2'; next_page = ''
                    }
                }
                throw "Unexpected page query: $AddArgs"
            }

            $output = @(Get-Action1Organizations -Limit 2 -AsPages:$AsPages)
            $output.Count | Should Be 2
            if ($AsPages) {
                $output[1].PageNumber | Should Be 2
                $output = @($output[0].Items[0], $output[1].Items[0])
            }
            [object]::ReferenceEquals($output[0], $firstOrganization) | Should Be $true
            [object]::ReferenceEquals($output[1], $secondOrganization) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 2 -Exactly -Scope It
        }

        It 'retains the organizations first-page workaround for Limit 1' {
            $script:organizationsPage.total_items = '3'
            $script:organizationsPage.limit = '2'
            Mock Invoke-Action1ApiRequest {
                if ($AddArgs -eq 'limit=2') { return $script:organizationsPage }
                if ($AddArgs -eq 'from=2&limit=1') {
                    return [pscustomobject]@{
                        items = @([pscustomobject]@{ id = 'third'; name = 'Third' })
                        total_items = '3'; from = '2'; limit = '1'; next_page = ''
                    }
                }
                throw "Unexpected page query: $AddArgs"
            }

            $output = @(Get-Action1Organizations -Limit 1)
            $output.Count | Should Be 3
            $output[2].id | Should Be 'third'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 2 -Exactly -Scope It
        }

        It 'returns an empty collection when no organizations are available' {
            $script:organizationsPage.items = @()
            $script:organizationsPage.total_items = '0'
            @(Get-Action1Organizations).Count | Should Be 0
        }

        It 'retains empty page envelopes in page mode' {
            $script:organizationsPage.items = @()
            $script:organizationsPage.total_items = '0'
            $output = @(Get-Action1Organizations -AsPages)
            $output.Count | Should Be 1
            $output[0].Items.Count | Should Be 0
            $output[0].TotalItems | Should Be '0'
        }

        It 'returns no objects when the request helper returns null' {
            Mock Invoke-Action1ApiRequest { $null }
            $output = Get-Action1Organizations
            ($null -eq $output) | Should Be $true
        }

        It 'propagates terminating request errors' {
            Mock Invoke-Action1ApiRequest { throw 'Synthetic request failure.' }
            { Get-Action1Organizations } | Should Throw 'Synthetic request failure.'
        }

        It 'rejects invalid page sizes before requesting organizations' {
            { Get-Action1Organizations -Limit 0 } | Should Throw
            { Get-Action1Organizations -Limit 201 } | Should Throw
            { Get-Action1Organizations -Limit $null } | Should Throw
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }
    }
}
