---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1Organizations

## SYNOPSIS

Gets Action1 organizations available to the current account.

## SYNTAX

### AllOrganizations (Default)
```
Get-Action1Organizations [-Limit <Int32>] [<CommonParameters>]
```

### AsPage
```
Get-Action1Organizations [-AsPages] [-Limit <Int32>] [<CommonParameters>]
```

## DESCRIPTION

`Get-Action1Organizations` calls the Action1 organizations endpoint and returns
the organization objects returned by Action1 without changing their properties.

By default, the command retrieves all API pages and streams individual
organization objects to the pipeline in API response order. Properties such as
`name`, `id`, `description`, `type`, and `enterprise_id`, along with any
additional API fields, are preserved. An empty collection produces no objects.

Use **AsPages** to return one object per API page. Page mode is intended for
export commands that need to process large result sets incrementally. In page
mode, each page object contains the original organization objects in the
**Items** property and preserves the API page order.

## EXAMPLES

### Example 1: List organizations

```powershell
PS C:\> Get-Action1Organizations
```

Returns organization details available to the current account.

### Example 2: Read organization IDs and names

```powershell
$organizations = @(Get-Action1Organizations)
$organizations | Select-Object id, name, enterprise_id
```

Collects the raw organization objects in an array and displays selected API
properties.

### Example 3: Process organization pages

```powershell
Get-Action1Organizations -AsPages -Limit 50 | ForEach-Object {
    $_.Items
}
```

Processes the raw organization objects page by page.

## PARAMETERS

### -AsPages

Returns one object per API page instead of a flattened organization list.

Each page object's **Items** property contains the original organization objects,
including `name`, `id`, `description`, `type`, `enterprise_id`, and any other
properties returned by Action1.

This switch changes only the output format; the command still retrieves all
available pages. Without **Limit**, it requests 200 items per page. **Limit**
controls the requested page size, not the total number of returned items.

```yaml
Type: SwitchParameter
Parameter Sets: AsPage
Aliases:

Required: False
Position: Named
Default value: False
Accept pipeline input: False
Accept wildcard characters: False
```

### -Limit

Specifies the page size used for paged API requests.

The value must be from 1 through 200. The default value is 200.

The command retrieves all available pages in both output modes.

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

### PSCustomObject

Returns the raw organization objects, including `name`, `id`, `description`,
`type`, `enterprise_id`, and any additional API properties. Objects retain API
response order.

When **AsPages** is used, each page object contains `Items`, `PageNumber`,
`From`, `Limit`, `TotalItems`, and `NextPage` properties. **Items** contains
the original organization objects.

## NOTES

Scripts that previously used `Org_Name`, `Org_ID`, or `EnterpriseId` from this
command must use the API property names `name`, `id`, and `enterprise_id`.

## RELATED LINKS

[Set-Action1DefaultOrg](../configuration/Set-Action1DefaultOrg.md)
[Get-Action1DefaultOrgId](../configuration/Get-Action1DefaultOrgId.md)
[Get-Action1DefaultOrgName](../configuration/Get-Action1DefaultOrgName.md)
