# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function New-Action1ScriptParam {
    [CmdletBinding(PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Name,

        [Parameter(Mandatory = $true)]
        [ValidateSet('Int', 'String', 'Float', 'DateTimeString')]
        [string]$Type,

        [AllowEmptyString()]
        [string]$DefaultValue = ''
    )

    $parameterType = @{
        Int = 'Int'; String = 'String'; Float = 'Float'; DateTimeString = 'DateTimeString'
    }[$Type]

    [pscustomobject][ordered]@{
        name    = $Name
        type    = $parameterType
        default = $DefaultValue
    }
}
