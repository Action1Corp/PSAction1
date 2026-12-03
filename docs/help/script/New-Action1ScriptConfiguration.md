---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# New-Action1ScriptConfiguration

## SYNOPSIS

Builds an unsigned Action1 script request body locally.

## SYNTAX

### Create (Default)

```
New-Action1ScriptConfiguration -Name <String> [-Id <String>] [-Description <String>]
 [-Platform <String>] [-Language <String>] -ScriptText <String> [-Builtin <String>]
 [-RebootExitCodes <Int32[]>] [-ScriptParams <PSCustomObject[]>] [<CommonParameters>]
```

### FromExistingScript

```
New-Action1ScriptConfiguration [-Name <String>] [-Id <String>] [-Description <String>]
 [-Platform <String>] [-Language <String>] -ScriptText <String> [-Builtin <String>]
 [-RebootExitCodes <Int32[]>] [-ScriptParams <PSCustomObject[]>] [-ExistingScript <Object>]
 [<CommonParameters>]
```

## DESCRIPTION

Creates a script request body for **New-Action1Script** or **Update-Action1Script**.
The configured session determines the format: sessions without ETP produce a flat
body; ETP sessions produce an object with a nested `configuration` whose type is
`ScriptConfiguration`. Configure credentials with **Set-Action1Credentials** before
selecting the region with **Set-Action1Region**. The builder reads local session
state and makes no API requests, signs nothing, and requires no default organization.

Defaults are loaded from the packaged `ScriptConfiguration.json` templates under
`Private/Templates/Script/Api3` or `Private/Templates/Script/Api4`, following the
configured session. Each call loads a fresh template relative to the module directory.

For new scripts, Name and ScriptText are mandatory. ScriptText must also be
supplied explicitly when rebuilding an existing script. Platform defaults to Windows. Language
defaults to PowerShell for Windows and Bash for Mac or Linux. Windows accepts
Powershell or Command; Mac and Linux accept Bash. Output casing is normalized to
`PowerShell`, `Command`, or `Bash`. Description defaults to an empty string.
Parameters default to an empty array, and reboot exit codes default to an empty
string. Supply the actual script text and settings required by the service before submission.

In an ETP session, a new object receives an ID derived from its lowercase name:
runs of characters other than letters and digits become underscores, leading and
trailing underscores are removed, and a UTC Unix timestamp in milliseconds is
appended. If no letters or digits remain, the prefix is `script`. An explicit Id
is preserved. The flat request format does not include an ID, even when Id is supplied.

Use ExistingScript with the response from **Get-Action1Script**: a flat Script
response without ETP, or a Script response containing a nested `configuration`
with ETP. Supply a dictionary or PSCustomObject. This selects the parameter set
FromExistingScript. ScriptText is always supplied explicitly; other fields are
inherited unless overridden. ScriptParams and RebootExitCodes replace their entire
collections; empty arrays clear them. The builder copies the recognized request
fields and parameters, excluding response metadata, unknown fields, and stale
signatures. It leaves the source object unchanged.

An existing ETP configuration retains its ID, including when Name changes. If its
ID is absent or unusable, supply Id explicitly. The builder does not infer whether
the body will be submitted for creation or update. The caller must supply the
correct identity for an update. A flat script can supply an existing ETP
configuration's fields and ID; a nested source requires an ETP session.

The flat format includes `builtin`, `status`, and `file_name`, defaulting to `no`,
`Published`, and an empty string. These fields are inherited from a flat source
when present. Builtin accepts `yes` or `no` and explicitly overrides the inherited
value without ETP. This matches the flags used by **Get-Action1Scripts**: Type
Builtin maps to `yes`, and Type Custom maps to `no`. ETP request bodies omit
`builtin`, including when the parameter is supplied or the response contains it.
New ETP configurations omit `organization_id`. Rebuilt ETP
configurations preserve its presence and value, including shared scope `all` or
a dedicated organization GUID. Submission commands perform signing validation.

## EXAMPLES

### Example 1: Build a Windows script with parameters

```powershell
# Use a session configured for the intended enterprise and region.
$scriptParams = @(
    New-Action1ScriptParam -Name 'Message' -Type String -DefaultValue 'Hello'
    New-Action1ScriptParam -Name 'Count' -Type Int -DefaultValue '1'
)
$configuration = New-Action1ScriptConfiguration -Name 'Report a message' `
    -Description 'Writes the supplied message.' -Platform Windows -Language Powershell `
    -ScriptText 'Write-Output $Message' -ScriptParams $scriptParams -RebootExitCodes 3010,1641
$configuration | ConvertTo-Json -Depth 20
```

Returns the unsigned request body for the configured session. Exit codes serialize
as `3010,1641`, and the parameters remain a JSON array, including for one parameter.

### Example 2: Build a Linux script and preview creation

```powershell
$configuration = New-Action1ScriptConfiguration -Name 'Report Linux host name' `
    -Platform Linux -ScriptText "#!/bin/bash`nhostname`n"
New-Action1Script -ScriptConfiguration $configuration -WhatIf
```

Language defaults to Bash. The preview skips signing and submission. For actual
submission in an ETP session, configure **Set-Action1Sign** first; the submission
command signs the completed configuration.

### Example 3: Rebuild an existing script for update

```powershell
$scriptId = 'existing_script_id'
$existing = Get-Action1Script -ScriptId $scriptId -ErrorAction Stop
$scriptText = $existing.script_text
if ($null -ne $existing.configuration) {
    $scriptText = $existing.configuration.script_text
}
$configuration = New-Action1ScriptConfiguration -ExistingScript $existing `
    -ScriptText $scriptText -Description 'Updated description' `
    -ScriptParams @() -RebootExitCodes @()
Update-Action1Script -ScriptId $scriptId -ScriptConfiguration $configuration -WhatIf
```

Replace the example resource ID with the ID of a script you manage. This preserves
the existing configuration ID in ETP, clears both collections, and previews the
update. The PATCH route's ScriptId is supplied separately from configuration Id.

### Example 4: Specify the builtin flag without ETP

```powershell
# Use a session configured without ETP.
$configuration = New-Action1ScriptConfiguration -Name 'Report a message' `
    -ScriptText 'Write-Output "Hello"' -Builtin no
```

Produces a flat body with `builtin` set to `no`. Use `yes` when the required
non-ETP request body must carry the builtin flag. The builder sets the field;
the service determines whether the operation is permitted.

## PARAMETERS

### -Name

The script name. Required for Create; inherited with ExistingScript unless explicitly
overridden. Null, empty, and whitespace names are rejected.

```yaml
Type: String
Parameter Sets: Create
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

```yaml
Type: String
Parameter Sets: FromExistingScript
Aliases:

Required: False
Position: Named
Default value: Existing name
Accept pipeline input: False
Accept wildcard characters: False
```

### -Id

The ETP configuration ID, which can be a non-GUID string. New objects generate it
from Name and a timestamp when omitted. Existing objects retain their ID unless
overridden; a missing existing ID must be supplied explicitly. Explicit null,
empty, and whitespace values are rejected. The flat format omits this field.

```yaml
Type: String
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: Generated for new ETP objects; existing ID for rebuilt ETP objects
Accept pipeline input: False
Accept wildcard characters: False
```

### -Description

The description. An explicit empty string clears an inherited description.

```yaml
Type: String
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: Empty string for new objects; existing value for rebuilt objects
Accept pipeline input: False
Accept wildcard characters: False
```

### -Platform

The target platform. Accepted values: Mac, Windows, Linux. The resulting language
must be compatible with this platform.

```yaml
Type: String
Parameter Sets: (All)
Aliases:
Accepted values: Mac, Windows, Linux

Required: False
Position: Named
Default value: Windows for new objects; existing value for rebuilt objects
Accept pipeline input: False
Accept wildcard characters: False
```

### -Language

The script language. Accepted values: Powershell, Command, Bash. Windows accepts
Powershell or Command; Mac and Linux accept Bash. When rebuilding a script, changing
platform does not automatically replace its inherited language; override Language
as needed.

```yaml
Type: String
Parameter Sets: (All)
Aliases:
Accepted values: Powershell, Command, Bash

Required: False
Position: Named
Default value: Platform-specific for new objects; existing value for rebuilt objects
Accept pipeline input: False
Accept wildcard characters: False
```

### -ScriptText

The script source text. Required in both parameter sets; null and empty strings
are rejected. Pass the text from the Get-Action1Script response explicitly to keep
it, or supply replacement text. Script text is stored as supplied and is not
executed by the builder.

```yaml
Type: String
Parameter Sets: (All)
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Builtin

The `builtin` flag for non-ETP request bodies. Accepted values: yes, no. New objects
default to no. Existing objects inherit the response value unless explicitly
overridden. Output is normalized to lowercase. ETP bodies omit this field even
when Builtin is supplied.

```yaml
Type: String
Parameter Sets: (All)
Aliases:
Accepted values: yes, no

Required: False
Position: Named
Default value: no for new non-ETP objects; existing value for rebuilt non-ETP objects
Accept pipeline input: False
Accept wildcard characters: False
```

### -RebootExitCodes

Nonnegative integer exit codes that indicate a reboot is required. Serialized as a
comma-separated string. An empty array clears the field. Null is rejected.

```yaml
Type: Int32[]
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: Empty string for new objects; existing value for rebuilt objects
Accept pipeline input: False
Accept wildcard characters: False
```

### -ScriptParams

The complete array of script parameter objects, typically produced by
**New-Action1ScriptParam**. Each entry requires name and type fields; default is
optional and defaults to an empty string. Null, null entries, missing names, and
unsupported types are rejected. An empty array clears existing parameters.

```yaml
Type: PSCustomObject[]
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: Empty array for new objects; existing parameters for rebuilt objects
Accept pipeline input: False
Accept wildcard characters: False
```

### -ExistingScript

A single **Get-Action1Script** response as a dictionary or PSCustomObject. Without
ETP the script fields are at the root; with ETP they are under `configuration`.
Supply a parsed object rather than JSON text, an array, or a result page.
Recognized fields are copied, ScriptText is replaced with the required argument,
and optional overrides are applied. Prepared bodies and configuration objects
are also accepted when they contain the required source fields.

```yaml
Type: Object
Parameter Sets: FromExistingScript
Aliases:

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

### System.Management.Automation.PSCustomObject

Returns one unsigned, version-specific script request body as an object.

## NOTES

The configured session must use a supported API version. The body must be submitted
through a matching session. No network request, script execution, file write, or
signature operation occurs here. Service acceptance is checked during submission.
**New-Action1Script** and **Update-Action1Script** sign the final ETP configuration.

## RELATED LINKS

[New-Action1ScriptParam](New-Action1ScriptParam.md)
[New-Action1Script](New-Action1Script.md)
[Update-Action1Script](Update-Action1Script.md)
[Get-Action1Script](Get-Action1Script.md)
[Get-Action1Scripts](Get-Action1Scripts.md)
[Set-Action1Region](../configuration/Set-Action1Region.md)
[Set-Action1Sign](../configuration/Set-Action1Sign.md)
