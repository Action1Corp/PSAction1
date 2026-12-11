# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Remove-Action1Script {
    [CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'High')]
    param(
        [Parameter(Mandatory = $true, Position = 0)]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({
            Test-Action1ObjectId -ObjectId $_ -ParameterName 'ScriptId'
        })]
        [string]$ScriptId,

        [switch]$Force
    )

    if ($Force) {
        $ConfirmPreference = 'None'
    }

    $scriptLabel = "script '$ScriptId'"

    if (-not $PSCmdlet.ShouldProcess($scriptLabel, 'Delete script')) {
        Write-Action1Debug "Skipped deleting $scriptLabel."

        [pscustomobject]@{
            ScriptId = $ScriptId
            Status   = 'Skipped'
            Response = $null
        }
        return
    }

    $uriPathBuilder = Get-UriMapValue -Key 'D_Script'

    $uri = & $uriPathBuilder $ScriptId
    $path = "$Script:Action1_BaseURI{0}" -f $uri

    Write-Action1Debug "Deleting $scriptLabel."

    $response = Invoke-Action1ApiRequest `
        -Method DELETE `
        -Path $path `
        -Label "Delete $scriptLabel" `
        -RawResponse

    if ($null -eq $response) {
        Write-Error "Failed to delete $scriptLabel."

        [pscustomobject]@{
            ScriptId = $ScriptId
            Status   = 'Failed'
            Response = $null
        }
        return
    }

    Write-Action1Debug "$scriptLabel was deleted successfully."

    [pscustomobject]@{
        ScriptId = $ScriptId
        Status   = 'Removed'
        Response = $response
    }
}
