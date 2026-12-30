# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Organization public parameter contract' {
    It 'declares raw organization objects as the singular GET output type' {
        $command = Get-Command Get-Action1Organization -Module PSAction1
        $command.OutputType.Count | Should Be 1
        $command.OutputType[0].Type | Should Be ([pscustomobject])
    }

    It 'exposes typed Organization input on <CommandName> without aliases' -TestCases @(
        @{ CommandName = 'Update-Action1Organization' }
        @{ CommandName = 'Remove-Action1Organization' }
    ) {
        param($CommandName)

        $command = Get-Command $CommandName -Module PSAction1
        $command.Parameters.ContainsKey('Organization') | Should Be $true
        $command.Parameters.ContainsKey('OrganizationObject') | Should Be $false
        $parameter = $command.Parameters['Organization']
        $parameter.ParameterType | Should Be ([pscustomobject])
        $parameter.Aliases.Count | Should Be 0
        $parameter.ParameterSets['ByOrganizationObject'].IsMandatory | Should Be $true
        $parameter.ParameterSets['ByOrganizationObject'].ValueFromPipeline |
            Should Be $true
        $command.DefaultParameterSet | Should Be 'ByOrgId'
    }
}

InModuleScope PSAction1 {
    Describe 'Organization parameter aliases' {
        It 'has no aliases on declared parameters of <CommandName>' -TestCases @(
            @{ CommandName = 'Get-Action1Organization' }
            @{ CommandName = 'Get-Action1Organizations' }
            @{ CommandName = 'New-Action1Organization' }
            @{ CommandName = 'Update-Action1Organization' }
            @{ CommandName = 'Remove-Action1Organization' }
            @{ CommandName = 'Export-Action1OrganizationsJson' }
            @{ CommandName = 'Import-Action1OrganizationsJson' }
        ) {
            param($CommandName)

            $command = Get-Command $CommandName
            $parameters = @($command.ScriptBlock.Ast.Body.ParamBlock.Parameters)
            ($parameters.Count -gt 0) | Should Be $true
            foreach ($parameter in $parameters) {
                $parameterName = $parameter.Name.VariablePath.UserPath
                $command.Parameters[$parameterName].Aliases.Count | Should Be 0
            }
        }
    }

    Describe 'Organization callers using raw collection items' {
        BeforeEach {
            $script:savedConsumerBaseUri = $script:Action1_BaseURI
            $script:savedConsumerOrgId = $script:Action1_Default_Org_Id
            $script:savedConsumerOrgName = $script:Action1_Default_Org_Name
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:consumerOrganization = [pscustomobject]@{
                id = '11111111-1111-1111-1111-111111111111'
                name = 'Accounting'
                description = 'Accounting organization'
                type = 'Organization'
                enterprise_id = '33333333-3333-3333-3333-333333333333'
            }
            $script:otherConsumerOrganization = [pscustomobject]@{
                id = '22222222-2222-2222-2222-222222222222'
                name = 'Test Lab'
                description = 'Other organization'
                type = 'Organization'
                enterprise_id = '33333333-3333-3333-3333-333333333333'
            }
            $script:consumerPage = [pscustomobject]@{
                items = @($script:consumerOrganization, $script:otherConsumerOrganization)
                total_items = '2'; from = '0'; limit = '200'; next_page = ''
            }
            Mock Invoke-Action1ApiRequest {
                if (
                    $Method -eq 'GET' -and
                    $Path -eq ($script:Action1_BaseURI + '/organizations')
                ) {
                    return $script:consumerPage
                }
                return $script:consumerOrganization
            }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $script:savedConsumerBaseUri
            $script:Action1_Default_Org_Id = $script:savedConsumerOrgId
            $script:Action1_Default_Org_Name = $script:savedConsumerOrgName
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'updates organizations using <IdProperty> and <NameProperty>' -TestCases @(
            @{ IdProperty = 'id'; NameProperty = 'name' }
            @{ IdProperty = 'OrgId'; NameProperty = 'OrgName' }
            @{ IdProperty = 'Org_ID'; NameProperty = 'Org_Name' }
        ) {
            param($IdProperty, $NameProperty)

            $properties = @{}
            $properties[$IdProperty] = "  $($consumerOrganization.id)  "
            $properties[$NameProperty] = '  Accounting  '
            $output = Update-Action1Organization `
                -Organization ([pscustomobject]$properties) `
                -Description 'Updated' -Confirm:$false

            [object]::ReferenceEquals($output, $consumerOrganization) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'PATCH' -and
                    $Path -eq ($script:Action1_BaseURI + '/organizations/' +
                        '11111111-1111-1111-1111-111111111111') -and
                    $Label -eq ("Update organization with id '" +
                        "11111111-1111-1111-1111-111111111111' and name 'Accounting'")
                }
        }

        It 'rejects invalid organization objects on <CommandName>' -TestCases @(
            @{ CommandName = 'Update-Action1Organization' }
            @{ CommandName = 'Remove-Action1Organization' }
        ) {
            param($CommandName)

            $invalidObjects = @(
                $null
                [pscustomobject]@{ name = 'Accounting' }
                [pscustomobject]@{ id = ''; name = 'Accounting' }
                [pscustomobject]@{ id = ' '; name = 'Accounting' }
                [pscustomobject]@{ id = 'invalid'; name = 'Accounting' }
                [pscustomobject]@{ id = '../users/id'; name = 'Accounting' }
            )
            foreach ($organizationObject in $invalidObjects) {
                $arguments = @{
                    Organization = $organizationObject
                    Confirm = $false
                    ErrorAction = 'SilentlyContinue'
                }
                if ($CommandName -eq 'Update-Action1Organization') {
                    $arguments.Description = 'Updated'
                }
                $output = @(& $CommandName @arguments)

                if ($CommandName -eq 'Update-Action1Organization') {
                    $output.Count | Should Be 0
                }
                else {
                    $output.Count | Should Be 1
                    $output[0].Status | Should Be 'Invalid'
                    ($output[0].PSObject.Properties.Name -join ',') |
                        Should Be 'OrgId,OrgName,Status,Response'
                }
            }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'continues after invalid pipeline input on <CommandName>' -TestCases @(
            @{ CommandName = 'Update-Action1Organization' }
            @{ CommandName = 'Remove-Action1Organization' }
        ) {
            param($CommandName)

            $arguments = @{ Confirm = $false; ErrorAction = 'SilentlyContinue' }
            if ($CommandName -eq 'Update-Action1Organization') {
                $arguments.Description = 'Updated'
            }
            $organizations = @(
                $consumerOrganization
                [pscustomobject]@{ name = 'Missing ID' }
                $otherConsumerOrganization
            )
            $output = @($organizations | & $CommandName @arguments)

            if ($CommandName -eq 'Update-Action1Organization') {
                $output.Count | Should Be 2
            }
            else {
                ($output.Status -join ',') | Should Be 'Removed,Invalid,Removed'
                $output[1].OrgName | Should Be 'Missing ID'
                [string]::IsNullOrEmpty($output[1].OrgId) | Should Be $true
                $output[2].OrgId | Should Be $otherConsumerOrganization.id
                $output[2].OrgName | Should Be $otherConsumerOrganization.name
            }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 2 -Exactly -Scope It
        }

        It 'resolves the original organization by name without projecting it' {
            $output = Resolve-Action1Organization -OrgName 'accounting'
            [object]::ReferenceEquals($output, $consumerOrganization) | Should Be $true
        }

        It 'resolves the original organization by ID without projecting it' {
            $output = Resolve-Action1Organization -OrgId $consumerOrganization.id
            [object]::ReferenceEquals($output, $consumerOrganization) | Should Be $true
        }

        It 'reports a missing organization name' {
            { Resolve-Action1Organization -OrgName 'Missing' } |
                Should Throw "Organization with name 'Missing' was not found."
        }

        It 'reports a missing organization ID' {
            { Resolve-Action1Organization -OrgId '44444444-4444-4444-4444-444444444444' } |
                Should Throw "Organization with ID '44444444-4444-4444-4444-444444444444' was not found."
        }

        It 'includes raw names and IDs when reporting ambiguous names' {
            $script:otherConsumerOrganization.name = 'ACCOUNTING'
            $message = ''
            try {
                Resolve-Action1Organization -OrgName 'Accounting'
            }
            catch {
                $message = $_.Exception.Message
            }
            $message | Should Match 'not unique'
            $message | Should Match ([regex]::Escape($consumerOrganization.id))
            $message | Should Match ([regex]::Escape($otherConsumerOrganization.id))
            $message | Should Match 'Accounting'
        }

        It 'gets organization details after resolving the raw name and ID' {
            $output = Get-Action1Organization -OrgName 'accounting'
            [object]::ReferenceEquals($output, $consumerOrganization) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'GET' -and
                    $Path -eq ($script:Action1_BaseURI + '/organizations/' +
                        '11111111-1111-1111-1111-111111111111') -and
                    $Label -match 'Accounting'
                }
        }

        It 'pipes a fetched organization to <CommandName>' -TestCases @(
            @{ CommandName = 'Update-Action1Organization' }
            @{ CommandName = 'Remove-Action1Organization' }
        ) {
            param($CommandName)

            $arguments = @{ Confirm = $false }
            if ($CommandName -eq 'Update-Action1Organization') {
                $arguments.Description = 'Updated'
            }
            $output = @(
                Get-Action1Organization -OrgID $consumerOrganization.id |
                    & $CommandName @arguments
            )

            $output.Count | Should Be 1
            Assert-MockCalled Invoke-Action1ApiRequest -Times 2 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -in @('PATCH', 'DELETE') -and
                    $Path -eq ($script:Action1_BaseURI + '/organizations/' +
                        '11111111-1111-1111-1111-111111111111')
                }
        }

        It 'accepts -<ParameterName> on <CommandName>' -TestCases @(
            @{ CommandName = 'Update-Action1Organization'; ParameterName = 'Organization' }
            @{ CommandName = 'Remove-Action1Organization'; ParameterName = 'Organization' }
        ) {
            param($CommandName, $ParameterName)

            $arguments = @{ Confirm = $false }
            $arguments[$ParameterName] = $consumerOrganization
            if ($CommandName -eq 'Update-Action1Organization') {
                $arguments.Description = 'Updated'
            }

            $output = @(& $CommandName @arguments)

            $output.Count | Should Be 1
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }

        It 'rejects removed -<ParameterName> on <CommandName>' -TestCases @(
            @{ CommandName = 'Get-Action1Organization'; ParameterName = 'Org_ID' }
            @{ CommandName = 'Get-Action1Organization'; ParameterName = 'Org_Name' }
            @{ CommandName = 'Update-Action1Organization'; ParameterName = 'Org_ID' }
            @{ CommandName = 'Update-Action1Organization'; ParameterName = 'OrganizationObject' }
            @{ CommandName = 'Remove-Action1Organization'; ParameterName = 'Org_ID' }
            @{ CommandName = 'Remove-Action1Organization'; ParameterName = 'OrganizationObject' }
        ) {
            param($CommandName, $ParameterName)

            $arguments = @{ ErrorAction = 'Stop' }
            $arguments[$ParameterName] = $consumerOrganization.id
            if ($ParameterName -eq 'OrganizationObject') {
                $arguments[$ParameterName] = $consumerOrganization
            }
            elseif ($ParameterName -eq 'Org_Name') {
                $arguments[$ParameterName] = $consumerOrganization.name
            }
            if ($CommandName -eq 'Update-Action1Organization') {
                $arguments.Description = 'Updated'
            }
            if ($CommandName -ne 'Get-Action1Organization') {
                $arguments.WhatIf = $true
            }

            $bindingError = $null
            try {
                $null = & $CommandName @arguments
            }
            catch {
                $bindingError = $_
            }

            $bindingError.FullyQualifiedErrorId | Should Match '^NamedParameterNotFound'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'honors WhatIf for a typed organization update' {
            $output = @(
                Update-Action1Organization -Organization $consumerOrganization `
                    -Description 'Updated' -WhatIf
            )

            $output.Count | Should Be 0
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'handles null Organization input on <CommandName> without requests' -TestCases @(
            @{ CommandName = 'Update-Action1Organization' }
            @{ CommandName = 'Remove-Action1Organization' }
        ) {
            param($CommandName)

            $arguments = @{
                Organization = $null
                Confirm = $false
                ErrorAction = 'SilentlyContinue'
            }
            if ($CommandName -eq 'Update-Action1Organization') {
                $arguments.Description = 'Updated'
            }

            $output = @(& $CommandName @arguments)

            if ($CommandName -eq 'Update-Action1Organization') {
                $output.Count | Should Be 0
            }
            else {
                $output.Count | Should Be 1
                $output[0].Status | Should Be 'Invalid'
            }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'processes each organization from a collection with <CommandName>' -TestCases @(
            @{ CommandName = 'Update-Action1Organization' }
            @{ CommandName = 'Remove-Action1Organization' }
        ) {
            param($CommandName)

            $arguments = @{ Confirm = $false }
            if ($CommandName -eq 'Update-Action1Organization') {
                $arguments.Description = 'Updated'
            }

            $output = @(Get-Action1Organizations | & $CommandName @arguments)

            $output.Count | Should Be 2
            Assert-MockCalled Invoke-Action1ApiRequest -Times 3 -Exactly -Scope It
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -in @('PATCH', 'DELETE') -and
                    $Path -eq ($script:Action1_BaseURI + '/organizations/' +
                        '11111111-1111-1111-1111-111111111111')
                }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -in @('PATCH', 'DELETE') -and
                    $Path -eq ($script:Action1_BaseURI + '/organizations/' +
                        '22222222-2222-2222-2222-222222222222')
                }
        }

        It 'creates an organization with a name-only label' {
            $output = New-Action1Organization -Name 'Accounting' -Confirm:$false

            [object]::ReferenceEquals($output, $consumerOrganization) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'POST' -and
                    $Path -eq ($script:Action1_BaseURI + '/organizations') -and
                    $Label -eq "Create organization with name 'Accounting'" -and
                    $Body.name -eq 'Accounting'
                }
        }

        It 'passes raw list items through the update pipeline' {
            $output = Get-Action1Organizations |
                Where-Object name -eq 'Accounting' |
                Update-Action1Organization -Description 'Updated' -Confirm:$false

            [object]::ReferenceEquals($output, $consumerOrganization) | Should Be $true
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'PATCH' -and
                    $Path -eq ($script:Action1_BaseURI + '/organizations/' +
                        '11111111-1111-1111-1111-111111111111') -and
                    $Body.description -eq 'Updated'
                }
        }

        It 'keeps public removal fields for <Status> results' -TestCases @(
            @{ Status = 'Invalid' }
            @{ Status = 'Skipped' }
            @{ Status = 'Failed' }
        ) {
            param($Status)

            $expectedId = $consumerOrganization.id
            $arguments = @{
                Organization = $consumerOrganization
                Confirm = $false
                ErrorAction = 'SilentlyContinue'
            }
            switch ($Status) {
                'Invalid' {
                    $expectedId = 'invalid'
                    $arguments.Organization = [pscustomobject]@{
                        id = $expectedId
                        name = $consumerOrganization.name
                    }
                }
                'Skipped' { $arguments.WhatIf = $true }
                'Failed' { Mock Invoke-Action1ApiRequest { $null } }
            }

            $output = Remove-Action1Organization @arguments

            $output.Status | Should Be $Status
            $output.OrgId | Should Be $expectedId
            $output.OrgName | Should Be $consumerOrganization.name
            ($null -eq $output.Response) | Should Be $true
            ($output.PSObject.Properties.Name -join ',') |
                Should Be 'OrgId,OrgName,Status,Response'
        }

        It 'returns the requested removal shape using <IdProperty> and <NameProperty>' -TestCases @(
            @{ IdProperty = 'id'; NameProperty = 'name' }
            @{ IdProperty = 'OrgId'; NameProperty = 'OrgName' }
            @{ IdProperty = 'Org_ID'; NameProperty = 'Org_Name' }
        ) {
            param($IdProperty, $NameProperty)

            $properties = @{}
            $properties[$IdProperty] = "  $($consumerOrganization.id)  "
            $properties[$NameProperty] = '  Accounting  '
            $output = Remove-Action1Organization `
                -Organization ([pscustomobject]$properties) -Force

            $output.Status | Should Be 'Removed'
            $output.OrgId | Should Be $consumerOrganization.id
            $output.OrgName | Should Be $consumerOrganization.name
            [object]::ReferenceEquals($output.Response, $consumerOrganization) |
                Should Be $true
            ($output.PSObject.Properties.Name -join ',') |
                Should Be 'OrgId,OrgName,Status,Response'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'DELETE' -and $RawResponse -and
                    $Path -eq ($script:Action1_BaseURI + '/organizations/' +
                        '11111111-1111-1111-1111-111111111111')
                }
        }

        It 'returns a null organization name when removing directly by ID' {
            Mock Invoke-Action1ApiRequest { '' }
            $output = Remove-Action1Organization `
                -OrgID ("  $($consumerOrganization.id)  ") -Force

            $output.OrgId | Should Be $consumerOrganization.id
            ($null -eq $output.OrgName) | Should Be $true
            $output.Status | Should Be 'Removed'
            ($null -eq $output.Response) | Should Be $false
            $output.Response | Should Be ''
            ($output.PSObject.Properties.Name -join ',') |
                Should Be 'OrgId,OrgName,Status,Response'
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }

        It 'honors Force with WhatIf on <CommandName>' -TestCases @(
            @{ CommandName = 'Update-Action1Organization' }
            @{ CommandName = 'Remove-Action1Organization' }
        ) {
            param($CommandName)

            $arguments = @{
                Organization = $consumerOrganization
                Force = $true
                WhatIf = $true
            }
            if ($CommandName -eq 'Update-Action1Organization') {
                $arguments.Description = 'Updated'
            }
            $output = @(& $CommandName @arguments)

            if ($CommandName -eq 'Update-Action1Organization') {
                $output.Count | Should Be 0
            }
            else {
                $output.Count | Should Be 1
                $output[0].Status | Should Be 'Skipped'
                $output[0].OrgId | Should Be $consumerOrganization.id
                $output[0].OrgName | Should Be $consumerOrganization.name
            }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 0 -Exactly -Scope It
        }

        It 'passes raw list items through the removal pipeline' {
            $output = Get-Action1Organizations |
                Where-Object name -eq 'Accounting' |
                Remove-Action1Organization -Confirm:$false

            $output.Status | Should Be 'Removed'
            $output.OrgId | Should Be $consumerOrganization.id
            $output.OrgName | Should Be $consumerOrganization.name
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Method -eq 'DELETE' -and $RawResponse -and
                    $Path -eq ($script:Action1_BaseURI + '/organizations/' +
                        '11111111-1111-1111-1111-111111111111')
                }
        }
    }

    Describe 'Organization JSON export from raw page items' {
        BeforeEach {
            $script:savedExportBaseUri = $script:Action1_BaseURI
            $script:Action1_BaseURI = 'https://example.invalid/api/4.0'
            $script:exportOrganization = [pscustomobject]@{
                id = '11111111-1111-1111-1111-111111111111'
                name = 'Accounting'
                description = 'Accounting organization'
                type = 'Organization'
                enterprise_id = '33333333-3333-3333-3333-333333333333'
            }
            $script:otherExportOrganization = [pscustomobject]@{
                id = '22222222-2222-2222-2222-222222222222'
                name = 'Test Lab'
                description = 'Other organization'
                type = 'Organization'
                enterprise_id = '33333333-3333-3333-3333-333333333333'
            }
            $script:exportPage = [pscustomobject]@{
                items = @($script:exportOrganization, $script:otherExportOrganization)
                total_items = '2'; from = '0'; limit = '200'; next_page = ''
            }
            Mock Invoke-Action1ApiRequest { $script:exportPage }
            Mock Get-Action1Region { 'US' }
            Mock Get-Action1EnterpriseId { '33333333-3333-3333-3333-333333333333' }
            Mock Invoke-WebRequest { throw 'Tests must not call the network.' }
        }

        AfterEach {
            $script:Action1_BaseURI = $script:savedExportBaseUri
            Assert-MockCalled Invoke-WebRequest -Times 0 -Exactly -Scope It
        }

        It 'imports source IDs and names from <IdProperty> and <NameProperty>' -TestCases @(
            @{ IdProperty = 'id'; NameProperty = 'name' }
            @{ IdProperty = 'OrgId'; NameProperty = 'OrgName' }
            @{ IdProperty = 'Org_ID'; NameProperty = 'Org_Name' }
        ) {
            param($IdProperty, $NameProperty)

            $sourcePath = Join-Path $TestDrive "import-source-$IdProperty.json"
            $mapPath = Join-Path $TestDrive "organization-map-$IdProperty.json"
            Export-Action1OrganizationsJson -Path $sourcePath
            $source = Get-Content -LiteralPath $sourcePath -Raw | ConvertFrom-Json
            foreach ($item in $source.items) {
                $properties = @{}
                $properties[$IdProperty] = "  $($item.id)  "
                $properties[$NameProperty] = "  $($item.name)  "
                $item.PSObject.Properties.Remove('id')
                $item.PSObject.Properties.Remove('name')
                $item | Add-Member -NotePropertyMembers $properties
            }
            $source | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $sourcePath
            Mock New-Action1Organization {
                $targetId = '44444444-4444-4444-4444-444444444444'
                if ($Name -eq 'Test Lab') {
                    $targetId = '55555555-5555-5555-5555-555555555555'
                }
                [pscustomobject]@{ id = $targetId; name = $Name }
            }

            $result = Import-Action1OrganizationsJson `
                -Path $sourcePath `
                -MapPath $mapPath `
                -Confirm:$false `
                -ErrorAction Stop

            $result.Processed | Should Be 2
            $result.Created | Should Be 2
            $result.Failed | Should Be 0
            $mapping = Get-Content -LiteralPath $mapPath -Raw | ConvertFrom-Json
            $mapping.($exportOrganization.id).name | Should Be 'Accounting'
            $mapping.($otherExportOrganization.id).name | Should Be 'Test Lab'
            Assert-MockCalled New-Action1Organization -Times 2 -Exactly -Scope It
            Assert-MockCalled New-Action1Organization -Times 1 -Exactly -Scope It `
                -ParameterFilter {
                    $Name -eq 'Accounting' -and
                    $Description -eq 'Accounting organization'
                }
            Assert-MockCalled Invoke-Action1ApiRequest -Times 1 -Exactly -Scope It
        }

        It 'counts an invalid import source ID and continues with valid items' {
            $sourcePath = Join-Path $TestDrive 'invalid-import-source.json'
            $mapPath = Join-Path $TestDrive 'invalid-organization-map.json'
            Export-Action1OrganizationsJson -Path $sourcePath
            $source = Get-Content -LiteralPath $sourcePath -Raw | ConvertFrom-Json
            $source.items[0].id = '../users/id'
            $source | ConvertTo-Json -Depth 10 | Set-Content -LiteralPath $sourcePath
            Mock New-Action1Organization {
                [pscustomobject]@{
                    id = '55555555-5555-5555-5555-555555555555'
                    name = $Name
                }
            }

            $result = Import-Action1OrganizationsJson `
                -Path $sourcePath -MapPath $mapPath -Confirm:$false `
                -ErrorAction SilentlyContinue

            $result.Processed | Should Be 2
            $result.Created | Should Be 1
            $result.Failed | Should Be 1
            $mapping = Get-Content -LiteralPath $mapPath -Raw | ConvertFrom-Json
            $mapping.($otherExportOrganization.id).name | Should Be 'Test Lab'
            ($null -eq $mapping.PSObject.Properties['../users/id']) | Should Be $true
            Assert-MockCalled New-Action1Organization -Times 1 -Exactly -Scope It `
                -ParameterFilter { $Name -eq 'Test Lab' }
        }

        It 'exports raw fields into the documented JSON schema' {
            $exportPath = Join-Path $TestDrive 'organizations.json'
            $output = @(Export-Action1OrganizationsJson -Path $exportPath)
            $output.Count | Should Be 0
            $content = Get-Content -LiteralPath $exportPath -Raw | ConvertFrom-Json

            $content.schema | Should Be 'PSAction1.Organization.v1'
            $content.items.Count | Should Be 2
            $item = $content.items[0]
            ($item.PSObject.Properties.Name -join ',') |
                Should Be 'id,type,self,name,description,enterprise_id'
            $item.id | Should Be $exportOrganization.id
            $item.name | Should Be $exportOrganization.name
            $item.description | Should Be $exportOrganization.description
            $item.type | Should Be $exportOrganization.type
            $item.enterprise_id | Should Be $exportOrganization.enterprise_id
            $item.self | Should Be ($script:Action1_BaseURI + '/organizations/' +
                $exportOrganization.id)
        }

        It 'filters raw page items with <Filter>' -TestCases @(
            @{ Filter = 'OrgIds'; Value = '11111111-1111-1111-1111-111111111111' }
            @{ Filter = 'OrgNames'; Value = 'accounting' }
        ) {
            param($Filter, $Value)

            $exportPath = Join-Path $TestDrive ("filtered-organizations-$Filter.json")
            $arguments = @{ Path = $exportPath }
            $arguments[$Filter] = @($Value)
            Export-Action1OrganizationsJson @arguments
            $content = Get-Content -LiteralPath $exportPath -Raw | ConvertFrom-Json

            $content.items.Count | Should Be 1
            $content.items[0].id | Should Be $exportOrganization.id
        }

        It 'deduplicates raw organization IDs across overlapping pages' {
            $script:exportPage.total_items = '4'
            $script:exportPage.limit = '2'
            Mock Invoke-Action1ApiRequest {
                if ($AddArgs -eq 'limit=2') { return $script:exportPage }
                if ($AddArgs -eq 'from=2&limit=2') {
                    return [pscustomobject]@{
                        items = @($script:exportOrganization, $script:otherExportOrganization)
                        total_items = '4'; from = '2'; limit = '2'; next_page = ''
                    }
                }
                throw "Unexpected page query: $AddArgs"
            }
            $exportPath = Join-Path $TestDrive 'deduplicated-organizations.json'
            Export-Action1OrganizationsJson -Path $exportPath -PageSize 2
            $content = Get-Content -LiteralPath $exportPath -Raw | ConvertFrom-Json

            $content.items.Count | Should Be 2
            ($content.items.id -join ',') | Should Be (
                $exportOrganization.id + ',' + $otherExportOrganization.id
            )
            Assert-MockCalled Invoke-Action1ApiRequest -Times 2 -Exactly -Scope It
        }
    }
}
