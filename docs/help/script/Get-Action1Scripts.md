---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1Scripts

## SYNOPSIS

Gets scripts from Action1.

## SYNTAX

### AllScripts (Default)
```
Get-Action1Scripts [-Limit <Int32>] [<CommonParameters>]
```

### AsPage
```
Get-Action1Scripts [-AsPages] [-Limit <Int32>] [<CommonParameters>]
```

## DESCRIPTION

Gets script records by sending paginated GET requests to `/scripts/all`.
This route does not require a default organization.

By default, the command retrieves all API pages and returns individual script
objects to the pipeline without changing their properties.

Use **AsPages** to return one envelope object per API page for callers that need
to process scripts page by page.

Use **Limit** to control how many scripts are requested per API page. The value
must be from 1 through 200. The default value is 200.

## EXAMPLES

### Example 1: Get all scripts

```powershell
Get-Action1Scripts
```

Gets all scripts returned by Action1 across all available pages.

### Example 2: Use a smaller API page size

```powershell
Get-Action1Scripts -Limit 50
```

Gets all scripts, requesting up to 50 records per API page.

### Example 3: Get script pages

```powershell
Get-Action1Scripts -AsPages -Limit 50
```

Gets scripts as page envelope objects, requesting up to 50 records per API page.

## PARAMETERS

### -AsPages

Returns page envelope objects instead of individual script objects. Each page
object contains `Items`, `PageNumber`, `From`, `Limit`, `TotalItems`, and `NextPage`.

This switch changes only the output format; the command still retrieves all
available pages. Without **Limit**, it requests 200 items per page. **Limit**
controls the requested page size, not the total number of returned items.

**AsPage** is available as an alias.

```yaml
Type: SwitchParameter
Parameter Sets: AsPage
Aliases: AsPage

Required: False
Position: Named
Default value: False
Accept pipeline input: False
Accept wildcard characters: False
```

### -Limit

Specifies how many scripts to request from Action1 per API page. This controls
the page size rather than the total number of returned records.

The value must be from 1 through 200. The default value is 200.

```yaml
Type: Int32
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: 200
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

Returns script objects from Action1.

When **AsPages** is used, each page object contains `Items`, `PageNumber`,
`From`, `Limit`, `TotalItems`, and `NextPage`. The `Items` property contains
the script objects returned for that API page.

## NOTES

The command uses the shared paged GET request helper to retrieve results from
the Action1 API. Empty pages produce no individual script objects; **AsPages**
preserves empty page envelopes. A null API response produces no objects.
Terminating request errors are propagated to the caller.

## RELATED LINKS

[Set-Action1Credentials](../configuration/Set-Action1Credentials.md)
[Set-Action1Region](../configuration/Set-Action1Region.md)
