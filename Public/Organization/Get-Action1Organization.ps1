# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Get-Action1Organization {
    [CmdletBinding(DefaultParameterSetName = 'ByOrgId')]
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

        [Parameter(Mandatory = $true, ParameterSetName = 'ByOrgName')]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({
            if ([string]::IsNullOrWhiteSpace($_)) {
                throw 'OrgName cannot contain empty or whitespace-only values.'
            }

            $true
        })]
        [string]$OrgName
    )

    process {
        if ($PSCmdlet.ParameterSetName -eq 'ByOrgName') {
            $organization = Resolve-Action1Organization -OrgName $OrgName
            $organizationId = ([string]$organization.id).Trim()
            $organizationName = [string]$organization.name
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

        $uriPathBuilder = Get-UriMapValue -Key 'G_Organization'

        $uri = & $uriPathBuilder $organizationId
        $path = "$Script:Action1_BaseURI{0}" -f $uri
        $organizationLabel = New-Action1OrganizationLabel `
            -OrgId $organizationId `
            -OrgName $organizationName

        Write-Action1Debug "Getting $organizationLabel."

        Invoke-Action1ApiRequest `
            -Method GET `
            -Path $path `
            -Label "Get $organizationLabel"
    }
}
