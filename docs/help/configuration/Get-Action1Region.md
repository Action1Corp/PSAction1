---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1Region

## SYNOPSIS

Gets the configured Action1 API region for the current PowerShell session.

## SYNTAX

```
Get-Action1Region [<CommonParameters>]
```

## DESCRIPTION

`Get-Action1Region` returns the Action1 API region configured by `Set-Action1Region`.

Use `Get-Action1Regions` to list all supported region names with inline notes for
legacy names and their recommended replacements.

The value is stored only for the duration of the current PowerShell session.

If the region name is not available but the module has a configured API base URI, the command tries to resolve the region name from the module's internal host lookup table.

The URI fallback ignores version suffixes supported by the module for the standard
and ETP APIs, including an optional trailing slash. Unrecognized version suffixes
do not resolve a region. The result remains a region name regardless of the
selected API version.

If no region name or recognized regional base URI is configured, the command
displays an informational message directing you to `Set-Action1Region` to set a
region or `Get-Action1Regions` to list supported names. The message is written to
the information stream; the command returns no success-stream output in this case.

Examples that set a region assume `Set-Action1Credentials` has already been called.

## EXAMPLES

### Example 1: Get the configured Action1 region

```powershell
PS C:\> Get-Action1Region
```

Returns the currently configured Action1 API region.

### Example 2: Set and verify the Action1 region

```powershell
PS C:\> Set-Action1Region -Region Europe
PS C:\> Get-Action1Region
Europe
```

Configures the PSAction1 module to use the Europe API endpoint, then returns the configured region.

### Example 3: Preserve the United Kingdom alias

```powershell
PS C:\> Set-Action1Region -Region UK
PS C:\> Get-Action1Region
UK
```

Returns the supplied alias. Setting `UnitedKingdom` instead returns `UnitedKingdom`;
both names select the same UK API endpoint.

### Example 4: Preserve the Europe2 alias

```powershell
PS C:\> Set-Action1Region -Region EU2
PS C:\> Get-Action1Region
EU2
```

Returns the supplied alias. Setting `Europe2` instead returns `Europe2`;
both names select the regional URL `https://app.eu-2.action1.com/api` with the
API version determined by `Set-Action1Region` and its ETP checks.

### Example 5: Get guidance when a region is not configured

```powershell
PS C:\> Get-Action1Region
Action1 region is not yet configured. Call Set-Action1Region to set it, or Get-Action1Regions to see the list of supported regions.
```

Shows the informational message when the module cannot determine a configured
region. The command returns no success-stream output.

## PARAMETERS

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

### None

You cannot pipe objects to this command.

## OUTPUTS

### System.String

The configured Action1 API region, or no output when a region is not configured.
When no region can be determined, guidance is displayed on the information stream.

## NOTES

`Get-Action1Region` returns the region name, not the full Action1 API base URI.

When the region is inferred from the configured API base URI, duplicate host aliases resolve to the first matching region in the module's internal host lookup table.

## RELATED LINKS

[Get-Action1Regions](Get-Action1Regions.md)

[Set-Action1Region](Set-Action1Region.md)

[about_PSAction1](../about_PSAction1.md)
