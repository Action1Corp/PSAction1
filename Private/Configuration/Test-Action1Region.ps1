# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Test-Action1Region {
    [CmdletBinding()]
    param(
        [AllowNull()]
        [AllowEmptyString()]
        [string]$Region,
        [switch]$PassThru
    )

    # Validation attributes use the Boolean mode without prompts or warnings.
    if ($PassThru -and -not $PSBoundParameters.ContainsKey('Region')) {
        $regions = @($Script:Action1_Hosts.Keys | Where-Object {
            -not $Script:Action1_LegacyRegions.ContainsKey($_)
        })

        Write-Information ('Supported regions: {0}' -f ($regions -join ', ')) `
            -InformationAction Continue
        $Region = Read-Host -Prompt 'Enter your Action1 region'
    }

    if (
        [string]::IsNullOrWhiteSpace($Region) -or
        -not $Script:Action1_Hosts.Contains($Region)
    ) {
        $validRegions = $Script:Action1_Hosts.Keys -join ', '
        throw "Invalid Action1 region '$Region'. Supported regions: $validRegions."
    }

    if ($PassThru) {
        $legacyRegion = $Script:Action1_LegacyRegions.GetEnumerator() |
            Where-Object { $_.Key -eq $Region }
        if ($null -ne $legacyRegion) {
            Write-Warning ("'{0}' is a temporary region name. Please use '{1}' instead." -f
                $legacyRegion.Key, $legacyRegion.Value)
        }
        return $Region
    }

    return $true
}
