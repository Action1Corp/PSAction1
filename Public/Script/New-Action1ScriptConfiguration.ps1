# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function New-Action1ScriptConfiguration {
    [CmdletBinding(DefaultParameterSetName = 'Create', PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'Create')]
        [Parameter(ParameterSetName = 'FromExistingScript')]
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
        [PSCustomObject[]]$ScriptParams,

        [Parameter(ParameterSetName = 'FromExistingScript')]
        [ValidateNotNull()]
        [object]$ExistingScript
    )

    $apiVersion = Get-Action1ApiVersion
    $isEtp = $apiVersion -eq $Script:Action1_ApiVersionETP
    $fromExisting = $PSBoundParameters.ContainsKey('ExistingScript')
    $template = Get-Action1ScriptTemplate
    $templateConfiguration = $template
    if ($isEtp) {
        $templateConfiguration = $template.configuration
    }
    $config = [ordered]@{}
    foreach ($property in $templateConfiguration.PSObject.Properties) {
        $config[$property.Name] = $property.Value
    }

    if ($fromExisting) {
        if (
            $ExistingScript -isnot [System.Collections.IDictionary] -and
            $ExistingScript -isnot [PSCustomObject]
        ) {
            throw 'ExistingScript must be a dictionary or PSCustomObject, not JSON text or an array.'
        }
        $source = [pscustomobject]$ExistingScript
        if (
            $source.PSObject.Properties.Name -contains 'items' -or
            ($source.type -and $source.type -notin @('Script', 'ScriptConfiguration'))
        ) {
            throw 'Supply one script or script request body, not a result page or another resource.'
        }
        if ($source.PSObject.Properties.Name -contains 'configuration') {
            if (-not $isEtp) {
                throw 'An existing nested script configuration requires an ETP session.'
            }
            if (
                $source.configuration -isnot [System.Collections.IDictionary] -and
                $source.configuration -isnot [PSCustomObject]
            ) {
                throw 'The existing configuration must be a dictionary or PSCustomObject.'
            }
            $source = [pscustomobject]$source.configuration
            if ($source.type -and $source.type -cne 'ScriptConfiguration') {
                throw 'The existing configuration type must be ScriptConfiguration.'
            }
        }

        # Copy only request fields. Response metadata and stale signatures are excluded.
        foreach ($propertyName in @($config.Keys)) {
            if ($propertyName -ne 'type' -and $source.PSObject.Properties.Name -contains $propertyName) {
                $config[$propertyName] = $source.$propertyName
            }
        }
        if ($isEtp -and $source.PSObject.Properties.Name -contains 'organization_id') {
            $config['organization_id'] = $source.organization_id
        }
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
        if ($config.builtin -notin @('yes', 'no')) {
            throw 'The existing builtin value must be yes or no. Specify Builtin explicitly.'
        }
        $config['builtin'] = $config.builtin.ToLowerInvariant()
    }
    if ($PSBoundParameters.ContainsKey('RebootExitCodes')) {
        $config['reboot_exit_codes'] = $RebootExitCodes -join ','
    }
    if ([string]::IsNullOrWhiteSpace($config.name)) {
        throw 'The script must have a nonempty Name. Specify Name explicitly.'
    }

    $platforms = @{ Windows = 'Windows'; Mac = 'Mac'; Linux = 'Linux' }
    $languages = @{ Powershell = 'PowerShell'; Command = 'Command'; Bash = 'Bash' }
    if (-not $platforms.ContainsKey([string]$config.platform)) {
        throw 'Platform must be Mac, Windows, or Linux.'
    }
    $config['platform'] = $platforms[[string]$config.platform]
    if (-not $fromExisting -and -not $PSBoundParameters.ContainsKey('Language')) {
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
    if (
        $null -ne $config.reboot_exit_codes -and
        [string]$config.reboot_exit_codes -notmatch '^(?:[0-9]+(?:,[0-9]+)*)?$'
    ) {
        throw 'Existing reboot_exit_codes must be a comma-separated string of nonnegative integers.'
    }
    $config['reboot_exit_codes'] = [string]$config.reboot_exit_codes

    if ($isEtp) {
        if ($PSBoundParameters.ContainsKey('Id')) {
            $config['id'] = $Id
        }
        elseif (-not $fromExisting) {
            $idPrefix = ($Name.ToLowerInvariant() -replace '[^\p{L}\p{Nd}]+', '_').Trim('_')
            if ([string]::IsNullOrEmpty($idPrefix)) {
                $idPrefix = 'script'
            }
            $timestamp = [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
            $config['id'] = '{0}_{1}' -f $idPrefix, $timestamp
        }
        if ($config.id -isnot [string] -or [string]::IsNullOrWhiteSpace($config.id)) {
            throw 'The existing script has no usable configuration ID. Specify Id explicitly.'
        }
    }

    Write-Action1Debug "Built unsigned API $apiVersion script request body."
    if ($isEtp) {
        $template.configuration = [pscustomobject]$config
        return $template
    }
    [pscustomobject]$config
}
