# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Resolve-Action1Organization {
    [CmdletBinding(DefaultParameterSetName = 'ByName')]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'ByName')]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({
            if ([string]::IsNullOrWhiteSpace($_)) {
                throw 'OrgName cannot contain empty or whitespace-only values.'
            }

            $true
        })]
        [string]$OrgName,

        [Parameter(Mandatory = $true, ParameterSetName = 'ById')]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({
            Test-Guid -Guid $_ -Label 'OrgId'
        })]
        [string]$OrgId
    )

    if ($PSCmdlet.ParameterSetName -eq 'ById') {
        $lookupProperty = 'id'
        $lookupLabel = 'ID'
        $lookupValue = $OrgId
    }
    else {
        $lookupProperty = 'name'
        $lookupLabel = 'name'
        $lookupValue = $OrgName
    }

    Write-Action1Debug "Resolving organization by $lookupLabel '$lookupValue'."
    $organizations = @(Get-Action1Organizations -ErrorAction Stop)

    $matchedOrgs = @(
        $organizations | Where-Object {
            $_.$lookupProperty -ieq $lookupValue
        }
    )

    if ($matchedOrgs.Count -eq 0) {
        Write-Error "Organization with $lookupLabel '$lookupValue' was not found." -ErrorAction Stop
    }

    if ($PSCmdlet.ParameterSetName -eq 'ByName' -and $matchedOrgs.Count -gt 1) {
        $matchDetails = ($matchedOrgs | ForEach-Object {
            "$($_.name) [$($_.id)]"
        }) -join ', '

        Write-Error "Organization name '$OrgName' is not unique. Matching organizations: $matchDetails. Use -OrgId with the exact organization ID." -ErrorAction Stop
    }

    return $matchedOrgs[0]
}
