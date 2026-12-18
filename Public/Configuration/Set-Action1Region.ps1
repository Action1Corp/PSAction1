# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Set-Action1Region {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory)]
        [ValidateScript({ Test-Action1Region -Region $_ })]
        [String]$Region,
        [switch]$ETP
    )

    switch ($Region) {
        'NA-2' {
            Write-Warning "'NA-2' is a temporary region name. Please use 'NA2' instead."
        }
        'NorthAmerica-2' {
            Write-Warning "'NorthAmerica-2' is a temporary region name. Please use 'NorthAmerica2' instead."
        }
    }

    if (-not (Test-Action1Credentials)) {
        throw 'Call Set-Action1Credentials before running Set-Action1Region.'
    }

    $previousBaseUri = $Script:Action1_BaseURI
    $previousRegion = $Script:Action1_Region
    $previousToken = $Script:Action1_Token
    $apiVersion = if ($ETP) {
        $Script:Action1_ApiVersionETP
    }
    else {
        $Script:Action1_ApiVersionDefault
    }

    try {
        $Script:Action1_BaseURI = '{0}/{1}' -f $Script:Action1_Hosts[$Region], $apiVersion
        if ($Script:Action1_BaseURI -ne $previousBaseUri) {
            $Script:Action1_Token = $null
        }

        if (-not $ETP) {
            $ETP = Test-Action1ETP
            if ($ETP) {
                Write-Action1Debug "ETP is enabled for selected '$Region'. Module will use ETP API."
                $Script:Action1_BaseURI = '{0}/{1}' -f $Script:Action1_Hosts[$Region],
                    $Script:Action1_ApiVersionETP
                $Script:Action1_Token = $null
            }
        }

        if ($ETP -and -not (Test-Action1ETP)) {
            throw "ETP is not enabled for region '$Region' yet."
        }

        $Script:Action1_Region = $Region
        Write-Action1Debug "Action1 region set to '$Region'."
    }
    catch {
        $Script:Action1_BaseURI = $previousBaseUri
        $Script:Action1_Region = $previousRegion
        $Script:Action1_Token = $previousToken
        throw
    }
}
