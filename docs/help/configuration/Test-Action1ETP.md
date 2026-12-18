---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Test-Action1ETP

## SYNOPSIS

Tests whether ETP is enabled for the current Action1 enterprise.

## SYNTAX

```
Test-Action1ETP [<CommonParameters>]
```

## DESCRIPTION

`Test-Action1ETP` calls `Get-Action1Enterprise` and checks the returned enterprise's
`etp_enabled` property. It returns `$true` when that property contains the string
`yes`, using PowerShell's case-insensitive comparison.

The command returns `$false` when no enterprise is returned, the property is
missing, its value is null or different from `yes`, or the enterprise lookup fails.

Before returning either result, the command writes a diagnostic message through
`Write-Action1Debug`, including the enterprise's `Name` property when available.
Messages are displayed when module debug mode is enabled
with `Set-Action1Debug`.

## EXAMPLES

### Example 1: Test whether ETP is enabled

```powershell
PS C:\> Test-Action1ETP
True
```

Returns `$true` when the current enterprise has `etp_enabled` set to `yes`.

### Example 2: Use the result in a condition

```powershell
PS C:\> if (Test-Action1ETP) { 'ETP is enabled.' }
```

Writes the message when the enterprise reports that ETP is enabled.

## PARAMETERS

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

### None

You cannot pipe objects to this command.

## OUTPUTS

### System.Boolean

`$true` when the enterprise reports `etp_enabled` as `yes`; otherwise, `$false`.

## NOTES

The command uses the current session's Action1 credentials and region through
`Get-Action1Enterprise`.

## RELATED LINKS

[Get-Action1Enterprise](../enterprise/Get-Action1Enterprise.md)

[Set-Action1Debug](Set-Action1Debug.md)
