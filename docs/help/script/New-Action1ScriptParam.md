---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# New-Action1ScriptParam

## SYNOPSIS

Builds a script parameter object locally.

## SYNTAX

```
New-Action1ScriptParam -Name <String> -Type <String> [-DefaultValue <String>] [<CommonParameters>]
```

## DESCRIPTION

Creates a PSCustomObject with `name`, `type`, and `default` fields for an Action1
script's `params` array. Use the resulting objects with ScriptParams on
**New-Action1ScriptConfiguration**. The same parameter shape applies to sessions
with or without ETP.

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

## PARAMETERS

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

## RELATED LINKS

[New-Action1ScriptConfiguration](New-Action1ScriptConfiguration.md)
[New-Action1Script](New-Action1Script.md)
[Update-Action1Script](Update-Action1Script.md)
