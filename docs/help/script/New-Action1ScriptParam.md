---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# New-Action1ScriptParam

## SYNOPSIS

Builds a parameter object for a new or extracted script configuration.

## SYNTAX

```
New-Action1ScriptParam -Name <String> -Type <String> [-DefaultValue <String>] [<CommonParameters>]
```

## DESCRIPTION

Creates a PSCustomObject with `name`, `type`, and `default` fields for an Action1
script's `params` array. Use the resulting objects with ScriptParams on
**New-Action1ScriptConfiguration**. The same parameter shape applies to sessions
with or without ETP.

For an existing script, retrieve it with **Get-Action1Script**, extract its request
body with **Get-Action1ScriptConfiguration**, and assign a complete array of these
parameter objects to params. Edit params inside body.configuration for API 4.0,
or on the root body for API 3.0. Submit the entire body through New-Action1Script
or Update-Action1Script. Keep script text consistent with the parameter names.

The type is normalized to Int, String, Float, or DateTimeString. Default values
remain strings, including for numeric and date/time types, matching the request
schemas. Omitting DefaultValue produces an empty string. This command constructs
an object locally without API requests, signing, or script execution. It does not
parse or validate the default value against the selected type.

## EXAMPLES

### Example 1: Build a collection of script parameters

```powershell
$scriptParams = @(
    New-Action1ScriptParam -Name 'Host Name' -Type String -DefaultValue 'example.invalid'
    New-Action1ScriptParam -Name 'TTL' -Type Int -DefaultValue '64'
    New-Action1ScriptParam -Name 'Threshold' -Type Float -DefaultValue '1.5'
    New-Action1ScriptParam -Name 'StartTime' -Type DateTimeString
)
$configuration = New-Action1ScriptConfiguration -Name 'Report TTL' -Platform Windows `
    -Language Powershell -ScriptText 'Write-Output $TTL' -ScriptParams $scriptParams
```

The script builder uses the configured session to select the request body format.
Each object belongs in its params array. Parameter names containing spaces are
preserved as supplied.

### Example 2: Replace parameters in an existing script configuration

```powershell
$scriptId = Read-Host 'Script resource ID to update'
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
Update-Action1Script -ScriptId $scriptId -ScriptConfiguration $body -WhatIf
```

Replaces the complete collection with a one-item array and edits the text to use
the parameter. Use @() to remove all parameters. The extracted body retains the
existing ETP configuration ID and scope; pass its wrapper unchanged to the
submitter. Remove WhatIf after reviewing and configuring ETP signing if needed.

## PARAMETERS

### -DefaultValue

The default value as a string. An empty string is allowed. Omitted or null values
produce an empty string.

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

### -Name

The parameter name. Null, empty, and whitespace names are rejected.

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

### -Type

The parameter type. Accepted values: Int, String, Float, DateTimeString. Input is
case-insensitive and the returned value uses the casing shown here.

```yaml
Type: String
Parameter Sets: (All)
Aliases:
Accepted values: Int, String, Float, DateTimeString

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

Returns one object with the string fields name, type, and default.

## NOTES

The enclosing script builder copies the parameters into its output array. Build
the complete request body before submitting it for creation or update and ETP signing.

Configure Set-Action1Credentials before Set-Action1Region; configure Set-Action1Sign
before ETP submission. This parameter builder performs no signing or API request.

## RELATED LINKS

[New-Action1ScriptConfiguration](New-Action1ScriptConfiguration.md)
[Get-Action1Script](Get-Action1Script.md)
[Get-Action1ScriptConfiguration](Get-Action1ScriptConfiguration.md)
[Set-Action1Sign](../configuration/Set-Action1Sign.md)
[New-Action1Script](New-Action1Script.md)
[Update-Action1Script](Update-Action1Script.md)
