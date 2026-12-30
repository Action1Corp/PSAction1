# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Update-Action1Organization {
    [CmdletBinding(
        SupportsShouldProcess = $true,
        DefaultParameterSetName = 'ByOrgId'
    )]
    param(
        [Parameter(
            Mandatory = $true,
            ParameterSetName = 'ByOrgId',
            Position = 0
        )]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({
            Test-Guid -Guid $_ -Label 'OrgID'
        })]
        [string]$OrgID,

        [Parameter(
            Mandatory = $true,
            ParameterSetName = 'ByOrganizationObject',
            ValueFromPipeline = $true
        )]
        [AllowNull()]
        [PSCustomObject]$Organization,

        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({
            if ([string]::IsNullOrWhiteSpace($_)) {
                throw 'Name cannot contain empty or whitespace-only values.'
            }

            $true
        })]
        [string]$Name,

        [Parameter(Mandatory = $false)]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({
            if ([string]::IsNullOrWhiteSpace($_)) {
                throw 'Description cannot contain empty or whitespace-only values.'
            }

            $true
        })]
        [string]$Description,

        [switch]$Force
    )

    begin {
        $body = @{}
        $canUpdate = $true

        if ($PSBoundParameters.ContainsKey('Name')) {
            $body.name = $Name
        }

        if ($PSBoundParameters.ContainsKey('Description')) {
            $body.description = $Description
        }

        if ($body.Count -eq 0) {
            Write-Error 'Specify at least one value to update: -Name or -Description.'
            $canUpdate = $false
        }

        if ($Force) {
            $ConfirmPreference = 'None'
        }
    }

    process {
        if (-not $canUpdate) {
            return
        }

        if ($PSCmdlet.ParameterSetName -eq 'ByOrganizationObject') {
            $organizationId = Get-FirstPropertyValue `
                -InputObject $Organization `
                -PropertyName @('id', 'OrgId', 'Org_ID')
            $organizationName = Get-FirstPropertyValue `
                -InputObject $Organization `
                -PropertyName @('name', 'OrgName', 'Org_Name')
        }
        else {
            $organizationId = $OrgID.Trim()
            $organizationName = $null
        }

        try {
            [void](Test-Guid `
                -Guid $organizationId `
                -Label "Organization ID '$organizationId'")
        }
        catch {
            Write-Action1Debug $_.Exception.Message
            Write-Error $_.Exception.Message
            return
        }

        $uriPathBuilder = Get-UriMapValue -Key 'U_Organization'

        $uri = & $uriPathBuilder $organizationId
        $path = "$Script:Action1_BaseURI{0}" -f $uri
        $organizationLabel = New-Action1OrganizationLabel `
            -OrgId $organizationId `
            -OrgName $organizationName

        if (-not $PSCmdlet.ShouldProcess($organizationLabel, 'Update organization')) {
            Write-Action1Debug "Skipped updating $organizationLabel."
            return
        }

        Write-Action1Debug "Updating $organizationLabel."

        $response = Invoke-Action1ApiRequest `
            -Method PATCH `
            -Path $path `
            -Label "Update $organizationLabel" `
            -Body $body

        if ($null -eq $response) {
            Write-Error "Failed to update $organizationLabel."
            return
        }

        Write-Action1Debug "Updated $organizationLabel."

        $response
    }
}
