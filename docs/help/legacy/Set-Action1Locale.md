---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Set-Action1Locale

## SYNOPSIS

Deprecated wrapper for `Set-Action1Region`. Sets the Action1 API region used by the PSAction1 module for the current PowerShell session.

## SYNTAX

```
Set-Action1Locale [-Region] <String> [<CommonParameters>]
```

## DESCRIPTION

`Set-Action1Locale` is deprecated and is retained only for backward compatibility with earlier versions of PSAction1.

The function forwards the supplied **Region** value to `Set-Action1Region`, which configures the Action1 API region endpoint used by subsequent module commands.

Use `Set-Action1Region` in new scripts and automation.

Run `Set-Action1Credentials` first. The forwarded call starts with the default
API version, checks ETP, and switches to the API version supporting ETP if ETP
is detected and confirmed there.
This deprecated wrapper does not expose an `-ETP` switch; use
`Set-Action1Region -ETP` to request the API version supporting ETP explicitly. Selection errors from
`Set-Action1Region` are propagated.

## EXAMPLES

### Example 1

```powershell
PS C:\> Set-Action1Locale -Region NorthAmerica
```

Sets the Action1 API region to `NorthAmerica` for the current PowerShell session.

### Example 2

```powershell
PS C:\> Set-Action1Locale -Region Europe
```

Sets the Action1 API region to `Europe` for the current PowerShell session.

### Example 3

```powershell
PS C:\> Set-Action1Locale -Region 'NA2'
```

Sets the Action1 API region using the `NA2` region value. This command is deprecated; use `Set-Action1Region` instead.

## PARAMETERS

### -Region

Specifies the Action1 API region to use.

The value is passed directly to `Set-Action1Region`.

`NA-2` and `NorthAmerica-2` are temporary names for `NA2` and `NorthAmerica2`.
They select the same regional API URL, `https://app.na-2.action1.com/api`, and the
forwarded call emits a warning to use `NA2` or `NorthAmerica2`, respectively.

Region validation uses the module's internal host lookup table.
Unsupported names produce an error listing the supported names.
Region names are case-insensitive. Each region and alias select the same regional
API URL:

- `UnitedKingdom` and `UK`: `https://app.uk.action1.com/api`.
- `NorthAmerica` and `NA`: `https://app.action1.com/api`.
- `NorthAmerica2` and `NA2`: `https://app.na-2.action1.com/api`.
- `Europe` and `EU`: `https://app.eu.action1.com/api`.
- `Australia` and `AU`: `https://app.au.action1.com/api`.
- `NorthAmerica3` and `NA3`: `https://app.na-3.action1.com/api`.
- `Europe2` and `EU2`: `https://app.eu-2.action1.com/api`.

All regions follow the same ETP detection and API version selection behavior.

Accepted values:

- NorthAmerica
- NA
- NorthAmerica2
- NA2
- NorthAmerica-2
- NA-2
- NorthAmerica3
- NA3
- Europe
- EU
- Europe2
- EU2
- Australia
- AU
- UnitedKingdom
- UK

```yaml
Type: String
Parameter Sets: (All)
Aliases:

Required: True
Position: 0
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

### None

You cannot pipe objects to this command.

## OUTPUTS

### None

This command does not write objects to the pipeline. It calls `Set-Action1Region`, which updates the module's internal region setting for the current PowerShell session.

## NOTES

This command is deprecated and may be removed in a future version of the PSAction1 module.

Use `Set-Action1Region` instead.

## RELATED LINKS

[Set-Action1Region](../configuration/Set-Action1Region.md)
