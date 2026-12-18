# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function New-Action1ScriptConfiguration {
    [CmdletBinding(PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Name,

        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Id,

        [AllowEmptyString()]
        [string]$Description,

        [ValidateSet('Mac', 'Windows', 'Linux')]
        [string]$Platform,

        [ValidateSet('Powershell', 'Command', 'Bash')]
        [string]$Language,

        [Parameter(Mandatory = $true)]
        [ValidateNotNullOrEmpty()]
        [string]$ScriptText,

        [ValidateSet('yes', 'no')]
        [string]$Builtin,

        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [ValidateScript({ $_ -ge 0 })]
        [int[]]$RebootExitCodes,

        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [PSCustomObject[]]$ScriptParams
    )

    $apiVersion = Get-Action1ApiVersion
    $isEtp = $apiVersion -eq $Script:Action1_ApiVersionETP
    $template = Get-Action1ScriptTemplate
    $templateConfiguration = $template
    if ($isEtp) {
        $templateConfiguration = $template.configuration
    }
    $config = [ordered]@{}
    foreach ($property in $templateConfiguration.PSObject.Properties) {
        $config[$property.Name] = $property.Value
    }

    $propertyMap = [ordered]@{
        Name = 'name'; Description = 'description'; Platform = 'platform'
        Language = 'language'; ScriptText = 'script_text'; ScriptParams = 'params'
    }
    foreach ($parameterName in $propertyMap.Keys) {
        if ($PSBoundParameters.ContainsKey($parameterName)) {
            $config[$propertyMap[$parameterName]] = $PSBoundParameters[$parameterName]
        }
    }
    if (-not $isEtp) {
        if ($PSBoundParameters.ContainsKey('Builtin')) {
            $config['builtin'] = $Builtin
        }
        $config['builtin'] = $config.builtin.ToLowerInvariant()
    }
    if ($PSBoundParameters.ContainsKey('RebootExitCodes')) {
        $config['reboot_exit_codes'] = $RebootExitCodes -join ','
    }

    $platforms = @{ Windows = 'Windows'; Mac = 'Mac'; Linux = 'Linux' }
    $languages = @{ Powershell = 'PowerShell'; Command = 'Command'; Bash = 'Bash' }
    if (-not $platforms.ContainsKey([string]$config.platform)) {
        throw 'Platform must be Mac, Windows, or Linux.'
    }
    $config['platform'] = $platforms[[string]$config.platform]
    if (-not $PSBoundParameters.ContainsKey('Language')) {
        if ($config.platform -in @('Mac', 'Linux')) {
            $config['language'] = 'Bash'
        }
    }
    if (-not $languages.ContainsKey([string]$config.language)) {
        throw 'Language must be Powershell, Command, or Bash.'
    }
    $config['language'] = $languages[[string]$config.language]
    if (
        ($config.platform -eq 'Windows' -and $config.language -eq 'Bash') -or
        ($config.platform -ne 'Windows' -and $config.language -ne 'Bash')
    ) {
        throw 'Windows requires Powershell or Command language; Mac and Linux require Bash.'
    }

    $config['params'] = @(foreach ($scriptParam in $config.params) {
        if (
            $null -eq $scriptParam -or
            ($scriptParam -isnot [System.Collections.IDictionary] -and
                $scriptParam -isnot [PSCustomObject])
        ) {
            throw 'ScriptParams must contain parameter objects with name and type fields.'
        }
        $parameter = [pscustomobject]$scriptParam
        if (
            [string]::IsNullOrWhiteSpace($parameter.name) -or
            [string]::IsNullOrWhiteSpace($parameter.type)
        ) {
            throw 'Each script parameter requires a nonempty name and type.'
        }
        New-Action1ScriptParam -Name $parameter.name -Type $parameter.type `
            -DefaultValue $parameter.default
    })
    if ($isEtp) {
        if ($PSBoundParameters.ContainsKey('Id')) {
            $config['id'] = $Id
        }
        else {
            $idPrefix = ($Name.ToLowerInvariant() -replace '[^\p{L}\p{Nd}]+', '_').Trim('_')
            if ([string]::IsNullOrEmpty($idPrefix)) {
                $idPrefix = 'script'
            }
            $timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
            $config['id'] = '{0}_{1}' -f $idPrefix, $timestamp
        }
    }

    Write-Action1Debug "Built unsigned API $apiVersion script request body."
    if ($isEtp) {
        $template.configuration = [pscustomobject]$config
        return $template
    }
    [pscustomobject]$config
}
