# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Get-Action1Regions {
    [CmdletBinding()]
    [OutputType([string])]
    param()

    Write-Action1Debug 'Listing supported Action1 regions.'

    foreach ($region in $Script:Action1_Hosts.Keys) {
        if ($Script:Action1_LegacyRegions.ContainsKey($region)) {
            '{0} (legacy - use {1})' -f $region, $Script:Action1_LegacyRegions[$region]
        }
        else {
            [string]$region
        }
    }
}
