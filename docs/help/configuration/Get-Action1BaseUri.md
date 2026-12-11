---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1BaseUri

## SYNOPSIS

Gets the configured Action1 API base URI for the current PowerShell session.

## SYNTAX

```
Get-Action1BaseUri [<CommonParameters>]
```

## DESCRIPTION

`Get-Action1BaseUri` returns the API base URI stored in the module's configuration,
as set by `Set-Action1Region`. The stored value is returned unchanged, including
the API version in the URI.

If the stored value is null, empty, or whitespace, the command produces no output.
It does not initialize a region, prompt for configuration, or call the API.

## EXAMPLES

### Example 1: Get the configured API base URI

```powershell
PS C:\> Get-Action1BaseUri
```

Returns the currently configured API base URI, or no output if it is not set.

### Example 2: Store the base URI for use in a script

```powershell
PS C:\> $baseUri = Get-Action1BaseUri
```

Stores the configured API base URI in a variable.

## PARAMETERS

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

### None

You cannot pipe objects to this command.

## OUTPUTS

### System.String

The configured Action1 API base URI, or no output when it is not set.

## NOTES

The URI is stored only for the duration of the current PowerShell session.

## RELATED LINKS

[Get-Action1Region](Get-Action1Region.md)

[Set-Action1Region](Set-Action1Region.md)
