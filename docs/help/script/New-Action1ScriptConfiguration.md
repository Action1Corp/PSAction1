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

```
New-Action1ScriptConfiguration -Name <String> [-Id <String>] [-Description <String>] [-Platform <String>]
 [-Language <String>] -ScriptText <String> [-Builtin <String>] [-RebootExitCodes <Int32[]>]
 [-ScriptParams <PSObject[]>] [<CommonParameters>]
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

Name and ScriptText are mandatory. Platform defaults to Windows. Language defaults
to PowerShell for Windows and Bash for Mac or Linux. Windows accepts Powershell
or Command; Mac and Linux accept Bash. Output casing is normalized to PowerShell,
Command, or Bash. Description defaults to an empty string. Parameters default to
an empty array, and reboot exit codes default to an empty string. Supplied arrays
are copied; changing a returned parameter does not change the caller's objects.

In an ETP session, a new object receives an ID derived from its lowercase name:
runs of characters other than letters and digits become underscores, leading and
trailing underscores are removed, and a UTC Unix timestamp in milliseconds is
appended. If no letters or digits remain, the prefix is script. An explicit Id
is preserved. The flat request format omits ID even when Id is supplied.

The flat format includes builtin, status, and file_name, defaulting to no,
Published, and an empty string. Builtin accepts yes or no and is normalized to
lowercase. ETP bodies omit these three fields and organization_id. Submission
commands perform any required signing and scope validation.

For an existing script, use **Get-Action1Script**, then
**Get-Action1ScriptConfiguration**, edit the extracted body manually, and pass it
to **New-Action1Script** or **Update-Action1Script**. This builder accepts explicit
arguments only. The extractor retains existing text, parameters, configuration
identity, and scope while removing response metadata and signatures. For an ETP
update built from scratch, explicitly supply the existing configuration Id and
all intended fields; extraction is the easier way to retain scope and identity.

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

### Example 3: Extract and edit an existing configuration for update

```powershell
$scriptId = Read-Host 'Script resource ID to update'
$script = Get-Action1Script -ScriptId $scriptId -ErrorAction Stop
$body = Get-Action1ScriptConfiguration -Script $script
$configuration = $body
if ($body.PSObject.Properties.Name -contains 'configuration') {
    $configuration = $body.configuration
}
$configuration.description = 'Updated description'
$configuration.script_text = 'Write-Output "Updated script without parameters"'
$configuration.params = @()
$configuration.reboot_exit_codes = ''
Update-Action1Script -ScriptId $scriptId -ScriptConfiguration $body -WhatIf
```

Use the extractor for an existing script rather than rebuilding it with this
command. The example keeps the name and ETP configuration ID, replaces the text,
clears parameters and reboot codes, and previews the update. The resource ScriptId
remains separate from the configuration ID.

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

### -Builtin

The `builtin` flag for non-ETP request bodies. Accepted values: yes, no. The default
is no. Output is normalized to lowercase. ETP bodies omit this field even when
Builtin is supplied.

```yaml
Type: String
Parameter Sets: (All)
Aliases:
Accepted values: yes, no

Required: False
Position: Named
Default value: no
Accept pipeline input: False
Accept wildcard characters: False
```

### -Description

The description. An empty string is allowed.

```yaml
Type: String
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: Empty string
Accept pipeline input: False
Accept wildcard characters: False
```

### -Id

The ETP configuration ID, which can be a non-GUID string. New objects generate it
from Name and a timestamp when omitted. For an ETP replacement body, supply the
existing configuration ID explicitly. Explicit null, empty, and whitespace values
are rejected. The flat format omits this field.

```yaml
Type: String
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: Generated for ETP objects
Accept pipeline input: False
Accept wildcard characters: False
```

### -Language

The script language. Accepted values: Powershell, Command, Bash. Windows accepts
Powershell or Command; Mac and Linux accept Bash.

```yaml
Type: String
Parameter Sets: (All)
Aliases:
Accepted values: Powershell, Command, Bash

Required: False
Position: Named
Default value: PowerShell for Windows; Bash for Mac or Linux
Accept pipeline input: False
Accept wildcard characters: False
```

### -Name

The script name. Required. Null, empty, and whitespace names are rejected.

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
Default value: Windows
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
Default value: Empty string
Accept pipeline input: False
Accept wildcard characters: False
```

### -ScriptParams

The complete array of script parameter objects, typically produced by
**New-Action1ScriptParam**. Each entry requires name and type fields; default is
optional and defaults to an empty string. Null, null entries, missing names, and
unsupported types are rejected. An empty array produces no script parameters.

```yaml
Type: PSObject[]
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: Empty array
Accept pipeline input: False
Accept wildcard characters: False
```

### -ScriptText

The script source text. Required; null and empty strings are rejected. Script text
is stored as supplied and is not executed by the builder.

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

[Get-Action1ScriptConfiguration](Get-Action1ScriptConfiguration.md)
[New-Action1ScriptParam](New-Action1ScriptParam.md)
[New-Action1Script](New-Action1Script.md)
[Update-Action1Script](Update-Action1Script.md)
[Get-Action1Script](Get-Action1Script.md)
[Get-Action1Scripts](Get-Action1Scripts.md)
[Set-Action1Region](../configuration/Set-Action1Region.md)
[Set-Action1Sign](../configuration/Set-Action1Sign.md)
