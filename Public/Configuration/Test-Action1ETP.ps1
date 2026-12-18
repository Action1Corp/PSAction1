# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Test-Action1ETP {
    [CmdletBinding()]
    [OutputType([bool])]
    param()

    try {
        $enterprise = Get-Action1Enterprise -ErrorAction Stop
    }
    catch {
        Write-Action1Debug 'Unable to get enterprise settings. Returning false for ETP.'
        return $false
    }

    $enterpriseName = Get-FirstPropertyValue -InputObject $enterprise -PropertyName @('Name')
    $enterpriseLabel = 'Enterprise'
    if (-not [string]::IsNullOrEmpty($enterpriseName)) {
        $enterpriseLabel = "Enterprise '$enterpriseName'"
    }

    if ($null -ne $enterprise) {
        $etpProperty = $enterprise.PSObject.Properties['etp_enabled']

        if ($null -ne $etpProperty -and $etpProperty.Value -is [string] -and
            $etpProperty.Value -eq 'yes') {
            Write-Action1Debug "$enterpriseLabel etp_enabled is yes. Returning true for ETP."
            return $true
        }
    }

    Write-Action1Debug "$enterpriseLabel etp_enabled is unavailable or not yes. Returning false for ETP."
    return $false
}
