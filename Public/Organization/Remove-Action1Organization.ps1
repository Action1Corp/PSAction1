# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Remove-Action1Organization {
    [CmdletBinding(
        SupportsShouldProcess = $true,
        ConfirmImpact = 'High',
        DefaultParameterSetName = 'ByOrgId'
    )]
    [OutputType([PSCustomObject])]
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

        [switch]$Force
    )

    process {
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

            [pscustomobject]@{
                OrgId    = $organizationId
                OrgName  = $organizationName
                Status   = 'Invalid'
                Response = $null
            }
            return
        }

        $uriPathBuilder = Get-UriMapValue -Key 'D_Organization'

        $uri = & $uriPathBuilder $organizationId
        $path = "$Script:Action1_BaseURI{0}" -f $uri
        $organizationLabel = New-Action1OrganizationLabel `
            -OrgId $organizationId `
            -OrgName $organizationName

        if ($Force) {
            $ConfirmPreference = 'None'
        }

        if (-not $PSCmdlet.ShouldProcess($organizationLabel, 'Delete organization')) {
            Write-Action1Debug "Skipped deleting $organizationLabel."

            [pscustomobject]@{
                OrgId    = $organizationId
                OrgName  = $organizationName
                Status   = 'Skipped'
                Response = $null
            }
            return
        }

        Write-Action1Debug "Deleting $organizationLabel."

        $response = Invoke-Action1ApiRequest `
            -Method DELETE `
            -Path $path `
            -Label "Delete $organizationLabel" `
            -RawResponse

        if ($null -eq $response) {
            Write-Error "Failed to delete $organizationLabel."

            [pscustomobject]@{
                OrgId    = $organizationId
                OrgName  = $organizationName
                Status   = 'Failed'
                Response = $null
            }
            return
        }

        Write-Action1Debug "$organizationLabel was deleted successfully."

        [pscustomobject]@{
            OrgId    = $organizationId
            OrgName  = $organizationName
            Status   = 'Removed'
            Response = $response
        }
    }
}
