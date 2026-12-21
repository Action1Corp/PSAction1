# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Set-Action1DefaultOrg {
    [CmdletBinding(DefaultParameterSetName = 'ByName')]
    param (
        [Parameter(
            Mandatory = $true,
            ParameterSetName = 'ById'
        )]
        [ValidateNotNullOrEmpty()]
        [Alias('Org_ID')]
        [string]$OrgId,

        [Parameter(
            Mandatory = $true,
            Position = 0,
            ParameterSetName = 'ByName'
        )]
        [ValidateNotNullOrEmpty()]
        [Alias('Org_Name')]
        [string]$OrgName
    )

    switch ($PSCmdlet.ParameterSetName) {
        'ById' {
            Write-Action1Debug "Resolving default organization by ID '$OrgId'."
            $organization = Resolve-Action1OrganizationById -Org_ID $OrgId
            $Script:Action1_Default_Org_Id = $organization.Org_ID
            $Script:Action1_Default_Org_Name = $organization.Org_Name
        }

        'ByName' {
            Write-Action1Debug "Resolving default organization by name '$OrgName'."
            $organization = Resolve-Action1OrganizationByName -Org_Name $OrgName
            $Script:Action1_Default_Org_Id = $organization.Org_ID
            $Script:Action1_Default_Org_Name = $organization.Org_Name
        }
    }

    Write-Action1Debug "Default organization set to '$Script:Action1_Default_Org_Name'."
}
