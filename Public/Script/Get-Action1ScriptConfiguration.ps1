# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Get-Action1ScriptConfiguration {
    [CmdletBinding(DefaultParameterSetName = 'ByScript', PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true,
            ParameterSetName = 'ByScript')]
        [ValidateNotNull()]
        [object]$Script,

        [Parameter(Mandatory = $true, ParameterSetName = 'ById')]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$ScriptId
    )

    process {
        $scriptObject = $Script
        if ($PSCmdlet.ParameterSetName -eq 'ById') {
            $scriptObject = Get-Action1Script -ScriptId $ScriptId -ErrorAction Stop
        }
        if (
            $scriptObject -isnot [System.Collections.IDictionary] -and
            $scriptObject -isnot [PSCustomObject]
        ) {
            throw 'Script must be one script object returned by Get-Action1Script.'
        }
        $source = [pscustomobject]$scriptObject
        if ($source.type -cne 'Script' -or
            $source.PSObject.Properties.Name -contains 'items') {
            throw 'Supply one Script object returned by Get-Action1Script.'
        }

        $nested = $source.PSObject.Properties.Name -contains 'configuration'
        $apiVersion = Get-Action1ApiVersion
        if ($nested -ne ($apiVersion -eq $Script:Action1_ApiVersionETP)) {
            throw 'The script response format must match the configured API version.'
        }
        if ($nested) {
            if (
                $source.configuration -isnot [System.Collections.IDictionary] -and
                $source.configuration -isnot [PSCustomObject]
            ) {
                throw 'The script configuration must be a dictionary or PSCustomObject.'
            }
            $source = [pscustomobject]$source.configuration
            if ($source.type -cne 'ScriptConfiguration') {
                throw 'The configuration type must be ScriptConfiguration.'
            }
            if ($source.id -isnot [string] -or [string]::IsNullOrWhiteSpace($source.id)) {
                throw 'The script configuration must have a nonempty string ID.'
            }
        }
        foreach ($propertyName in @('name', 'platform', 'language', 'script_text')) {
            if ($source.$propertyName -isnot [string] -or
                [string]::IsNullOrWhiteSpace($source.$propertyName)) {
                throw "The script configuration must have a nonempty $propertyName string."
            }
        }

        $arguments = @{
            Name = $source.name
            Platform = $source.platform
            Language = $source.language
            ScriptText = $source.script_text
        }
        if ($nested) {
            $arguments['Id'] = $source.id
        }
        foreach ($entry in @(
            @{ Parameter = 'Description'; Property = 'description' }
            @{ Parameter = 'ScriptParams'; Property = 'params' }
        )) {
            if ($source.PSObject.Properties.Name -contains $entry.Property) {
                $arguments[$entry.Parameter] = $source.($entry.Property)
            }
        }
        # Reuse the builder's request fields, defaults, and parameter copies.
        $body = New-Action1ScriptConfiguration @arguments
        $configuration = $body
        if ($nested) {
            $configuration = $body.configuration
            if ($source.PSObject.Properties.Name -contains 'organization_id') {
                $configuration | Add-Member -NotePropertyName organization_id `
                    -NotePropertyValue $source.organization_id
            }
        }
        else {
            if ($source.PSObject.Properties.Name -contains 'builtin') {
                if ($source.builtin -isnot [string] -or $source.builtin -notin @('yes', 'no')) {
                    throw 'builtin must be yes or no.'
                }
                $configuration.builtin = $source.builtin.ToLowerInvariant()
            }
            foreach ($propertyName in @('status', 'file_name')) {
                if ($source.PSObject.Properties.Name -contains $propertyName) {
                    $configuration.$propertyName = $source.$propertyName
                }
            }
        }
        if ($source.PSObject.Properties.Name -contains 'reboot_exit_codes') {
            if ($null -ne $source.reboot_exit_codes -and
                ($source.reboot_exit_codes -isnot [string] -or
                    $source.reboot_exit_codes -notmatch '^(?:[0-9]+(?:,[0-9]+)*)?$')) {
                throw 'reboot_exit_codes must be a comma-separated string of nonnegative integers.'
            }
            $configuration.reboot_exit_codes = [string]$source.reboot_exit_codes
        }

        Write-Action1Debug 'Extracted unsigned script request body.'
        $body
    }
}
