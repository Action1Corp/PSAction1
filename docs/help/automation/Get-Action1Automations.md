---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1Automations

## SYNOPSIS

Lists saved automations for the current Action1 organization.

## SYNTAX

### AllAutomationSchedules (Default)
```
Get-Action1Automations [-Limit <Int32>] [<CommonParameters>]
```

### AsPage
```
Get-Action1Automations [-AsPages] [-Limit <Int32>] [<CommonParameters>]
```

## DESCRIPTION

Gets automation records from `/automations/schedules/{orgId}` by using
the module default organization configured by **Set-Action1DefaultOrg**.

By default, the command retrieves all API pages and returns individual
automation objects to the pipeline without changing their properties.

Use **AsPages** to return one envelope object per API page for callers that need
to process automations page by page.

Use **Limit** to control how many automations are requested per API
page. The value must be from 1 through 200. The default value is 200.

Each automation is a saved resource with actions, targets, and schedule settings.
The API route and response type AutomationSchedule identify that saved resource.
Use **Get-Action1AutomationInstances** for running or completed executions.
Extract configuration with **Get-Action1AutomationConfiguration** and targets
with **Get-Action1AutomationEndpoints** before rebuilding or updating an automation.

## EXAMPLES

### Example 1: Get all automations

```powershell
Get-Action1Automations
```

Gets all automations in the current organization.

### Example 2: Use a smaller API page size

```powershell
Get-Action1Automations -Limit 50
```

Gets all automations, requesting up to 50 records per API page.

### Example 3: Get automation pages

```powershell
Get-Action1Automations -AsPages -Limit 50
```

Gets automations as page envelope objects, requesting up to 50 records
per API page.

### Example 4: List names and timing from saved automations

```powershell
Get-Action1Automations | Get-Action1AutomationConfiguration |
    Select-Object id, name, settings, settings_timezone, retry_minutes
```

Extracts configuration from each automation, handling flat and nested response
layouts. The displayed id belongs to the extracted configuration; retain the
original automation resource id when preparing an update or removal.

### Example 5: Read a field from the first automation through the pipeline

```powershell
(Get-Action1Automations -ErrorAction Stop |
    Select-Object -Index 0 |
    Get-Action1AutomationConfiguration -ErrorAction Stop).name
```

Selects one automation and reads its configuration name with either API response
layout. Index 0 selects the first returned item; use Where-Object to select a
specific automation instead. An empty list produces no name. Use the default
item output for these pipelines; AsPages returns envelopes instead of automations.

### Example 6: Filter configurations by name in the pipeline

```powershell
Get-Action1Automations -ErrorAction Stop |
    Get-Action1AutomationConfiguration -ErrorAction Stop |
    Where-Object { $_.name -like 'Lab -*' } |
    Select-Object name, retry_minutes, settings, settings_timezone
```

Inspects configurations whose names start with 'Lab -'. Configuration extraction
and filtering run locally after listing. For an edit-and-submit pipeline that
also retains each automation's resource ID and targets, see
[Update-Action1Automation](Update-Action1Automation.md#example-4-rename-the-first-automation-through-the-pipeline).

## PARAMETERS

### -AsPages

Returns page envelope objects instead of individual automation objects.
Each page object contains `Items`, `PageNumber`, `From`, `Limit`,
`TotalItems`, and `NextPage`.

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

Specifies how many automations to request from Action1 per API page.
This controls the page size rather than the total number of returned records.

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

### System.Management.Automation.PSCustomObject

Returns automation objects from Action1.

When **AsPages** is used, each page object contains `Items`, `PageNumber`,
`From`, `Limit`, `TotalItems`, and `NextPage`. The `Items` property contains
the automation objects returned for that API page.

## NOTES

Requires the default Action1 organization to be configured with
**Set-Action1DefaultOrg**.

The command uses the shared paged GET request helper to retrieve results from
the Action1 API.

## RELATED LINKS

[Get-Action1Automation](Get-Action1Automation.md)
[Set-Action1DefaultOrg](../configuration/Set-Action1DefaultOrg.md)
[Get-Action1AutomationInstances](Get-Action1AutomationInstances.md)
[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
[Get-Action1AutomationEndpoints](Get-Action1AutomationEndpoints.md)
[New-Action1Automation](New-Action1Automation.md)
