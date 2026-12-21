---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1Regions

## SYNOPSIS

Lists the supported Action1 region names and identifies legacy names and replacements.

## SYNTAX

```
Get-Action1Regions [<CommonParameters>]
```

## DESCRIPTION

`Get-Action1Regions` returns one string for every supported region name and alias,
in the order used by the module's region configuration. It includes legacy names.

Current names are returned as plain text. Legacy names include a note in
parentheses: `NA-2 (legacy - use NA2)` and
`NorthAmerica-2 (legacy - use NorthAmerica2)`. These legacy names remain accepted
by `Set-Action1Region`, which warns when they are used.

This command reads the module's local region configuration. It requires no
credentials or configured region, makes no API requests, and does not prompt or
change the current region. Listing legacy names does not issue warnings.

Use `Get-Action1Region` to retrieve the currently configured region.

## EXAMPLES

### Example 1: List supported regions

```powershell
Get-Action1Regions
```

```text
NorthAmerica
NA
NorthAmerica2
NA2
NorthAmerica-2 (legacy - use NorthAmerica2)
NA-2 (legacy - use NA2)
NorthAmerica3
NA3
Europe
EU
Europe2
EU2
Australia
AU
UnitedKingdom
UK
```

Returns each supported name on its own line, with inline recommendations for
legacy names.

## PARAMETERS

### CommonParameters

This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

### None

This command does not accept pipeline input.

## OUTPUTS

### System.String

One string per supported region name or alias. Legacy strings include a note in
parentheses identifying the name as legacy and recommending its replacement.

## NOTES

Supported in Windows PowerShell 5.1. The results describe names supported by the
installed module, rather than regions available to a particular enterprise.

When setting a region, supply its name without the parenthesized note, or use the
recommended replacement.

## RELATED LINKS

[Get-Action1Region](Get-Action1Region.md)

[Set-Action1Region](Set-Action1Region.md)

[about_PSAction1](../about_PSAction1.md)
