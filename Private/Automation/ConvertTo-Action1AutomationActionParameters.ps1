# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function ConvertTo-Action1AutomationActionParameters {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateScript({ $Script:Action1_AutomationActionTypes.ContainsKey($_) })]
        [string]$ActionType,

        [Parameter(Mandatory = $true)]
        [ValidateNotNull()]
        [System.Collections.IDictionary]$BoundParameters
    )

    # PSBoundParameters and OrderedDictionary expose different lookup methods.
    $argumentsByName = @{}
    foreach ($key in $BoundParameters.Keys) {
        $argumentsByName[$key] = $BoundParameters[$key]
    }
    $definition = $Script:Action1_AutomationActionTypes[$ActionType]
    foreach ($parameterName in $definition.RequiredParameters) {
        if (-not $argumentsByName.ContainsKey($parameterName)) {
            throw "$ActionType requires $parameterName."
        }
    }
    $parameters = [ordered]@{}
    foreach ($parameterName in $Script:Action1_AutomationActionParameterMap.Keys) {
        if (-not $argumentsByName.ContainsKey($parameterName)) {
            continue
        }
        if ($parameterName -notin $definition.AllowedParameters) {
            throw "$parameterName is not supported for ActionType $ActionType."
        }
        $value = $argumentsByName[$parameterName]
        if ($value -is [bool]) {
            $value = 'no'
            if ($argumentsByName[$parameterName]) { $value = 'yes' }
        }
        $parameters[$Script:Action1_AutomationActionParameterMap[$parameterName]] = $value
    }

    foreach ($propertyName in @('packages', 'excluded_updates')) {
        if (-not $parameters.Contains($propertyName)) { continue }
        foreach ($selection in $parameters[$propertyName]) {
            if (
                $selection -isnot [System.Collections.IDictionary] -and
                $selection -isnot [PSCustomObject]
            ) {
                throw "$propertyName entries must be package ID-to-version objects."
            }
            $properties = @(([pscustomobject]$selection).PSObject.Properties)
            if (
                $properties.Count -ne 1 -or
                [string]::IsNullOrWhiteSpace($properties[0].Name) -or
                $properties[0].Value -isnot [string] -or
                [string]::IsNullOrWhiteSpace($properties[0].Value)
            ) {
                throw "Each $propertyName entry must map one nonempty package ID to a version string."
            }
        }
    }

    if ($parameters['scope'] -ieq 'MatchingFilters') {
        $parameters['scope'] = 'MatchingFilters'
        if (-not $parameters.Contains('filters') -or $parameters['filters'].Count -eq 0) {
            throw 'Scope MatchingFilters requires nonempty Filters.'
        }
    }

    if ($ActionType -eq 'RunScript') {
        $hasScriptId = $argumentsByName.ContainsKey('ScriptId')
        $hasScriptText = $argumentsByName.ContainsKey('ScriptText')
        if ($hasScriptId -eq $hasScriptText) {
            throw 'RunScript requires exactly one of ScriptId or ScriptText.'
        }
        foreach ($parameterName in @('ScriptFileName', 'ScriptLanguage', 'Platform')) {
            if ($hasScriptId -and $argumentsByName.ContainsKey($parameterName)) {
                throw "$parameterName applies only to inline ScriptText."
            }
        }
        if ($hasScriptText) {
            foreach ($parameterName in @('ScriptLanguage', 'Platform')) {
                if (-not $argumentsByName.ContainsKey($parameterName)) {
                    throw "Inline ScriptText requires $parameterName."
                }
            }
            $platforms = @{ Windows = 'Windows'; Mac = 'Mac'; Linux = 'Linux' }
            $parameters['platform'] = $platforms[$argumentsByName['Platform']]
        }
        $languages = @{ PowerShell = 'PowerShell'; Command = 'Command'; Bash = 'Bash' }
        foreach ($propertyName in @('run_script_language', 'condition_script_language')) {
            if ($parameters.Contains($propertyName)) {
                $parameters[$propertyName] = $languages[$parameters[$propertyName]]
            }
        }
        if (
            $hasScriptText -and (
                ($parameters['platform'] -eq 'Windows' -and
                    $parameters['run_script_language'] -eq 'Bash') -or
                ($parameters['platform'] -ne 'Windows' -and
                    $parameters['run_script_language'] -ne 'Bash')
            )
        ) {
            throw 'Windows requires PowerShell or Command; Mac and Linux require Bash.'
        }
        if (
            -not [string]::IsNullOrEmpty($parameters['condition_script_text']) -and
            -not $parameters.Contains('condition_script_language')
        ) {
            throw 'ConditionScriptText requires ConditionScriptLanguage.'
        }
        foreach ($argument in $parameters['run_script_params']) {
            if (
                $argument -isnot [System.Collections.IDictionary] -and
                $argument -isnot [PSCustomObject]
            ) {
                throw 'ScriptParameters entries must be objects with name, type, and value.'
            }
            $argumentObject = [pscustomobject]$argument
            foreach ($propertyName in @('name', 'type')) {
                if (
                    $argumentObject.$propertyName -isnot [string] -or
                    [string]::IsNullOrWhiteSpace($argumentObject.$propertyName)
                ) {
                    throw "Each ScriptParameters entry requires a nonempty $propertyName string."
                }
            }
            if (
                $argumentObject.PSObject.Properties.Name -notcontains 'value' -or
                $null -eq $argumentObject.value -or
                $argumentObject.value -is [array] -or
                $argumentObject.value -is [System.Collections.IDictionary] -or
                $argumentObject.value -is [PSCustomObject]
            ) {
                throw 'Each ScriptParameters entry requires a non-null scalar value.'
            }
        }
    }

    if ($parameters.Contains('reboot_options')) {
        $options = $parameters['reboot_options']
        if (
            $options -isnot [System.Collections.IDictionary] -and
            $options -isnot [PSCustomObject]
        ) {
            throw 'RebootOptions must be a dictionary or PSCustomObject.'
        }
        $optionObject = [pscustomobject]$options
        $optionsCopy = [ordered]@{}
        foreach ($property in $optionObject.PSObject.Properties) {
            $optionsCopy[$property.Name] = $property.Value
        }
        foreach ($propertyName in @('auto_reboot', 'show_message')) {
            if ($propertyName -eq 'show_message' -and -not $optionsCopy.Contains($propertyName)) {
                continue
            }
            $value = $optionsCopy[$propertyName]
            if ($value -isnot [string] -or $value -notin @('yes', 'no')) {
                throw "RebootOptions.$propertyName must be 'yes' or 'no'."
            }
            $optionsCopy[$propertyName] = $value.ToLowerInvariant()
        }
        if ($optionsCopy.Contains('message_text') -and $optionsCopy['message_text'] -isnot [string]) {
            throw 'RebootOptions.message_text must be a string.'
        }
        if ($optionsCopy.Contains('timeout')) {
            $timeout = $optionsCopy['timeout']
            if (($timeout -isnot [int] -and $timeout -isnot [long]) -or $timeout -lt 0) {
                throw 'RebootOptions.timeout must be a nonnegative integer.'
            }
        }
        if (
            $optionsCopy['show_message'] -eq 'yes' -and (
                [string]::IsNullOrWhiteSpace($optionsCopy['message_text']) -or
                -not $optionsCopy.Contains('timeout')
            )
        ) {
            throw 'RebootOptions.show_message yes requires message_text and timeout.'
        }
        $parameters['reboot_options'] = [pscustomobject]$optionsCopy
    }

    return [pscustomobject]$parameters
}
