# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Builds the human-readable Organization label used in ShouldProcess prompts,
# debug messages, API labels, and errors. Existing Organization operations pass
# the ID and optional name; create operations pass only the name because Action1
# has not assigned an Organization ID before the POST request.
function New-Action1OrganizationLabel {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$OrgId,

        [Parameter(Mandatory = $false)]
        [AllowNull()]
        [AllowEmptyString()]
        [string]$OrgName
    )

    if (
        [string]::IsNullOrWhiteSpace($OrgId) -and
        [string]::IsNullOrWhiteSpace($OrgName)
    ) {
        return $null
    }

    if ([string]::IsNullOrWhiteSpace($OrgId)) {
        return "organization with name '$($OrgName.Trim())'"
    }

    $organizationLabel = "organization with id '$($OrgId.Trim())'"

    if (-not [string]::IsNullOrWhiteSpace($OrgName)) {
        $organizationLabel = (
            "$organizationLabel and name '$($OrgName.Trim())'"
        )
    }

    $organizationLabel
}
