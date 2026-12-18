---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# New-Action1Script

## SYNOPSIS

Creates an Action1 script from a new or extracted configuration.

## SYNTAX

```
New-Action1Script [-ScriptConfiguration] <Object> [-Force] [-WhatIf] [-Confirm] [<CommonParameters>]
```

## DESCRIPTION

Creates a script by sending the supplied definition as the body of a POST request
to `/scripts/all`. The command uses the configured module base URI and returns
the API response without changing its properties. A default organization is not
required for this route; script scope is supplied by the definition.

Build **ScriptConfiguration** with **New-Action1ScriptConfiguration**. For a new
definition, supply Name, ScriptText, and the intended platform and language. Create
parameter objects with **New-Action1ScriptParam** and pass their array through
ScriptParams. The builder returns the complete request body in the format selected
by the configured session: flat without ETP, or nested `configuration` with ETP.

To copy an existing script, retrieve it with **Get-Action1Script**, extract a
request body with **Get-Action1ScriptConfiguration**, and edit the returned fields
manually. Edit body.configuration in API 4.0, or the root body in API 3.0. Pass the
whole extracted body through ScriptConfiguration. The extractor removes response
metadata and stale signatures and copies parameters without changing the source.
For a new ETP copy, assign a new configuration.id explicitly; changing the name
alone retains the source identity. For an API 3.0 custom copy, set builtin to no.
Assign a new params array to replace the complete collection, or @() to clear it.

Configure credentials with **Set-Action1Credentials** before selecting the region
with **Set-Action1Region**. For ETP, configure **Set-Action1Sign** before submission.
The builders construct unsigned objects locally; this command performs submission
and any required signing.

When the configured session uses ETP, the command signs the final nested
`configuration` using the session credentials configured with **Set-Action1Sign**.
Signing updates the supplied object in place and replaces existing root
`signatures` with one new entry. A nonempty string configuration ID is preserved;
a missing or empty ID is generated as a GUID before signing. Shared scripts use
type `ScriptConfiguration` and organization_id `all`. If organization_id is
absent from configuration, the signature reference uses `all` without adding
that property to the signed configuration. When present, organization_id can be
`all` for shared scope or a GUID for a dedicated organization. The supplied value
is preserved in the configuration and copied to the signature reference.
Signing errors, a null signing
result, or invalid signature structure prevent submission. Signature structure
validation does not verify cryptographic validity or server acceptance.

Without ETP, the definition is passed through unchanged without signing or
signature validation. Supply the body schema expected by the configured API.

The command has high confirmation impact and prompts before creation by default.
**-Force** suppresses confirmation prompts. **-WhatIf** skips version resolution,
signing, and the POST request, including when **-Force** is specified.

## EXAMPLES

### Example 1: Build a new script and its parameters from scratch

```powershell
# Configure credentials and region first; configure Set-Action1Sign for ETP.
$scriptParams = @(
    New-Action1ScriptParam -Name 'Message' -Type String -DefaultValue 'Hello'
    New-Action1ScriptParam -Name 'RepeatCount' -Type Int -DefaultValue '2'
)
$scriptText = '1..$RepeatCount | ForEach-Object { Write-Output $Message }'
$scriptConfiguration = New-Action1ScriptConfiguration -Name 'Report a message' `
    -Description 'Writes the supplied message.' -Platform Windows -Language Powershell `
    -ScriptText $scriptText -ScriptParams $scriptParams
New-Action1Script -ScriptConfiguration $scriptConfiguration -Force -ErrorAction Stop
```

Builds the parameter array and complete definition, then submits it. This example
works with or without ETP when the session and signing prerequisites are configured.
The builder generates a configuration ID for a new ETP definition. Parameter
defaults remain strings, including the Int default. Creating a script stores its
definition; this command does not execute it on endpoints.

### Example 2: Retrieve, extract, edit, and create a new copy

```powershell
$sourceScriptId = Read-Host 'Source script resource ID'
$script = Get-Action1Script -ScriptId $sourceScriptId -ErrorAction Stop
$body = Get-Action1ScriptConfiguration -Script $script
$configuration = $body
if ($body.PSObject.Properties.Name -contains 'configuration') {
    $configuration = $body.configuration
    $configuration.id = [guid]::NewGuid().ToString()
}
else {
    $configuration.builtin = 'no'
}
$configuration.name = 'Copy of ' + $configuration.name
$configuration.description = 'A new script based on the source configuration.'
New-Action1Script -ScriptConfiguration $body -Force -ErrorAction Stop
```

Uses the response format for the configured session. Text, parameters, platform,
language, and any explicit ETP organization scope are retained. The new ETP ID
identifies the copy; the resource ID from the GET response is excluded from the
body. Without ETP, builtin no makes the copy custom. Review inherited scope before
submitting. The complete body already has the required API 4.0 wrapper.
Creating a script saves its definition; it does not execute it on endpoints.

### Example 3: Preview creation after replacing text and parameters

```powershell
$sourceScriptId = Read-Host 'Source script resource ID'
$script = Get-Action1Script -ScriptId $sourceScriptId -ErrorAction Stop
$body = Get-Action1ScriptConfiguration -Script $script
$configuration = $body
if ($body.PSObject.Properties.Name -contains 'configuration') {
    $configuration = $body.configuration
    $configuration.id = [guid]::NewGuid().ToString()
}
else {
    $configuration.builtin = 'no'
}
$configuration.name = 'Report a custom message'
$configuration.platform = 'Windows'
$configuration.language = 'PowerShell'
$configuration.script_text = 'Write-Output $Message'
$configuration.params = @(
    New-Action1ScriptParam -Name Message -Type String -DefaultValue 'Hello from the copy'
)
$configuration.reboot_exit_codes = ''
New-Action1Script -ScriptConfiguration $body -Force -WhatIf
```

Replaces the whole parameter collection and script text while preserving other
extracted settings. The preview skips signing and POST even with Force. Remove
WhatIf after reviewing the body and configuring signing for an ETP submission.

## PARAMETERS

### -Confirm

Prompts you for confirmation before creating the script.

```yaml
Type: SwitchParameter
Parameter Sets: (All)
Aliases: cf

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Force

Suppresses confirmation prompts. This parameter does not override **-WhatIf**.

```yaml
Type: SwitchParameter
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: False
Accept pipeline input: False
Accept wildcard characters: False
```

### -ScriptConfiguration

Specifies the script request body as a PowerShell object, such as a hashtable or
an object returned by **ConvertFrom-Json** or the complete body returned by **New-Action1ScriptConfiguration** or
**Get-Action1ScriptConfiguration**.
The value cannot be null or empty. Use **New-Action1ScriptParam** to create the
parameter objects passed through the builder's ScriptParams argument.
For ETP, provide a nested `configuration` containing the script fields; its
`type` is `ScriptConfiguration`. For shared scripts, `organization_id` can be
omitted or set to `all`; use an organization GUID for a dedicated scope.
Optional root signatures are replaced during signing. The command
does not convert a JSON string into an object.

```yaml
Type: Object
Parameter Sets: (All)
Aliases:

Required: True
Position: 0
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -WhatIf

Shows what would happen without signing the definition or sending the POST request.

```yaml
Type: SwitchParameter
Parameter Sets: (All)
Aliases: wi

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

### None

You cannot pipe input to this command.

## OUTPUTS

### System.Object

Returns the Action1 API response for the created script without changing its properties.

## NOTES

The command reports an error if the request helper returns null. Terminating
signing and request errors are propagated to the caller. An unsupported or
malformed API version in the configured base URI prevents submission.

After signing, any configuration edits require signing again before submission.

## RELATED LINKS

[New-Action1ScriptConfiguration](New-Action1ScriptConfiguration.md)
[Get-Action1ScriptConfiguration](Get-Action1ScriptConfiguration.md)
[New-Action1ScriptParam](New-Action1ScriptParam.md)
[Get-Action1Script](Get-Action1Script.md)
[Get-Action1Scripts](Get-Action1Scripts.md)
[Update-Action1Script](Update-Action1Script.md)
[Remove-Action1Script](Remove-Action1Script.md)
[Set-Action1Credentials](../configuration/Set-Action1Credentials.md)
[Set-Action1Region](../configuration/Set-Action1Region.md)
[Set-Action1Sign](../configuration/Set-Action1Sign.md)
