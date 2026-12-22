---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1ScriptConfiguration

## SYNOPSIS

Extracts an unsigned request body from an existing Action1 script.

## SYNTAX

### ByScript (Default)
```
Get-Action1ScriptConfiguration [-Script] <Object> [<CommonParameters>]
```

### ById
```
Get-Action1ScriptConfiguration -ScriptId <String> [<CommonParameters>]
```

## DESCRIPTION

Accepts one Script response from **Get-Action1Script** and returns a separate,
unsigned request body for **New-Action1Script** or **Update-Action1Script**.
Alternatively, supply ScriptId to retrieve the script through **Get-Action1Script**
before extracting its configuration. Script accepts a dictionary or PSCustomObject,
positionally, by name, or through the pipeline. ScriptId is a named parameter.

The response must match the configured session: API 3.0 without ETP has flat script
fields; API 4.0 with ETP has a Script wrapper containing a ScriptConfiguration.
The returned body uses that same request format. API 4.0 returns an object with a
`configuration` property, ready to pass directly to a submitter; do not wrap it again.
To edit API 4.0 fields, edit that nested object. API 3.0 fields are at the root.

The command copies recognized request fields and rebuilds parameter objects.
Editing returned fields or parameter defaults leaves the supplied Script response
unchanged. Script text, name, description, platform, language, parameters, and
reboot exit codes are retained. Missing optional fields use the builder defaults:
empty description, empty parameter array, and empty reboot exit code string.
Response metadata, unknown fields, and stale signatures are excluded.

API 3.0 retains builtin, status, and file_name when supplied, with defaults of no,
Published, and an empty string. Existing builtin values must be yes or no and are
normalized to lowercase. Its request body omits the response id and type.
API 4.0 retains configuration.id, which can differ from the resource ID, and
preserves an explicit organization_id, including all or a dedicated organization
GUID. Absent scope remains absent. API 4.0 omits builtin, status, and file_name.

For an update, preserve the configuration ID and supply the resource ScriptId
separately. For a new copy, change the name and assign a new API 4.0 configuration
ID; renaming alone does not change identity. Set builtin to no for an API 3.0
custom copy. Edit the extracted body manually rather than passing it to
**New-Action1ScriptConfiguration**, which builds new bodies from explicit arguments.

Configure **Set-Action1Credentials** before **Set-Action1Region**. The Script set
uses local session state and performs no request. The ScriptId set performs one
GET. Extraction does not sign, submit, execute scripts, or resolve a default
organization. Configure **Set-Action1Sign** before submitting through ETP.

## EXAMPLES

### Example 1: Retrieve, extract, edit, and preview an update

```powershell
$scriptId = Read-Host 'Script resource ID to update'
$script = Get-Action1Script -ScriptId $scriptId -ErrorAction Stop
$body = Get-Action1ScriptConfiguration -Script $script
$configuration = $body
if ($body.PSObject.Properties.Name -contains 'configuration') {
    $configuration = $body.configuration
}
$configuration.description = 'Updated description; existing script text retained.'
$configuration.reboot_exit_codes = '3010,1641'
Update-Action1Script -ScriptId $scriptId -ScriptConfiguration $body -WhatIf
```

Works with API 3.0 or 4.0 in a matching session. The original response and the
configuration identity are preserved. Reboot exit codes in the extracted object
are a comma-separated string. After reviewing the body, remove WhatIf to submit;
the submitter performs any required ETP signing on the completed configuration.

### Example 2: Extract directly by ID

```powershell
$scriptId = Read-Host 'Script resource ID'
$body = Get-Action1ScriptConfiguration -ScriptId $scriptId -ErrorAction Stop
$body | ConvertTo-Json -Depth 20
```

Calls Get-Action1Script once and returns the complete unsigned request body. This
is the shorter form of Get-Action1Script followed by local extraction.

### Example 3: Create a copy with a separate identity

```powershell
$sourceId = Read-Host 'Source script resource ID'
$script = Get-Action1Script -ScriptId $sourceId -ErrorAction Stop
$body = $script | Get-Action1ScriptConfiguration
$configuration = $body
if ($body.PSObject.Properties.Name -contains 'configuration') {
    $configuration = $body.configuration
    $configuration.id = [guid]::NewGuid().ToString()
}
else {
    $configuration.builtin = 'no'
}
$configuration.name = 'Copy of ' + $configuration.name
$configuration.description = 'A custom copy of the source script.'
New-Action1Script -ScriptConfiguration $body -WhatIf
```

Retains source text, parameters, platform, language, and any explicit ETP scope.
The new ETP ID identifies the copy rather than the source. Review scope before
submission. The source response is unchanged. Remove WhatIf after reviewing.

### Example 4: Replace script text and the complete parameter collection

```powershell
$scriptId = Read-Host 'Windows PowerShell script resource ID to update'
$script = Get-Action1Script -ScriptId $scriptId -ErrorAction Stop
$body = Get-Action1ScriptConfiguration -Script $script
$configuration = $body
if ($body.PSObject.Properties.Name -contains 'configuration') {
    $configuration = $body.configuration
}
$configuration.platform = 'Windows'
$configuration.language = 'PowerShell'
$configuration.script_text = 'Write-Output $Message'
$configuration.params = @(
    New-Action1ScriptParam -Name Message -Type String -DefaultValue 'Updated message'
)
$configuration.reboot_exit_codes = ''
Update-Action1Script -ScriptId $scriptId -ScriptConfiguration $body -WhatIf
```

Assigning params replaces the whole collection; use @() to clear it. Keep the
script text and parameter names consistent. Script text is stored, never executed
by extraction or submission. An empty reboot_exit_codes string clears the codes.

## PARAMETERS

### -Script

One parsed Script response from **Get-Action1Script**, as a dictionary or
PSCustomObject. Accepts pipeline input by value. JSON text, arrays, result pages,
unrelated resources, and malformed configurations are rejected. Required fields
include a nonempty name, platform, language, and script_text; API 4.0 also requires
a nonempty string configuration ID and type ScriptConfiguration.

```yaml
Type: Object
Parameter Sets: ByScript
Aliases:

Required: True
Position: 0
Default value: None
Accept pipeline input: True (ByValue)
Accept wildcard characters: False
```

### -ScriptId

The resource ID passed to **Get-Action1Script**. Null, empty, and whitespace IDs
are rejected. Use Script or ScriptId in each invocation, not both.

```yaml
Type: String
Parameter Sets: ById
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

### System.Object

You can pipe Script objects returned by Get-Action1Script to this command.

## OUTPUTS

### System.Management.Automation.PSCustomObject

One unsigned request body per Script: flat for API 3.0, or an object containing
configuration for API 4.0. Pass the entire result through ScriptConfiguration on
New-Action1Script or Update-Action1Script.

## NOTES

Extraction validates platform/language combinations and parameter objects through
the local builder. Invalid input, a mismatched session, or an empty getter result
produces a terminating error. Getter errors propagate. This command does not
convert a response between API versions. Submission checks service acceptance.

## RELATED LINKS

[Get-Action1Script](Get-Action1Script.md)
[Get-Action1Scripts](Get-Action1Scripts.md)
[New-Action1ScriptConfiguration](New-Action1ScriptConfiguration.md)
[New-Action1ScriptParam](New-Action1ScriptParam.md)
[New-Action1Script](New-Action1Script.md)
[Update-Action1Script](Update-Action1Script.md)
[Set-Action1Credentials](../configuration/Set-Action1Credentials.md)
[Set-Action1Region](../configuration/Set-Action1Region.md)
[Set-Action1Sign](../configuration/Set-Action1Sign.md)
