---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# New-Action1AutomationActionFilter

## SYNOPSIS

Builds an automation action filter locally.

## SYNTAX

```
New-Action1AutomationActionFilter -Name <String> -Values <String[]> -Operator <String> [<CommonParameters>]
```

## DESCRIPTION

Creates an object with `name`, `values`, and `operator` for an action's
`params.filters` array. No API request is made. Values remain an array even
when there is only one value. The operator is normalized to lowercase.

Separate update filters combine with AND; included values within one filter
combine with OR. The include/exclude operator controls whether matching values
are selected or excluded. Known filter values are checked against local definitions shared
by DeployUpdate and UpdateRing:

| Filter name | Accepted values |
|---|---|
| update_names | Any nonempty, non-whitespace string, including asterisks and other symbols. |
| update_security_severities | Critical, Important, Low, Moderate, Unspecified. |
| update_sources | OS - Mandatory, OS - Optional, Applications. |
| update_types | Security Updates, Definition Updates, Regular Updates, Drivers, Other Updates, Update Rollups, Critical - Non-Security. |
| update_vendors | Any nonempty, non-whitespace string, including asterisks and other symbols. |

Choice matching and known-name lookup are case-insensitive exact comparisons.
The supplied name, value text, ordering, and duplicate entries are preserved.
Wildcards and partial matches are rejected for fixed-choice filters. Free-text
values are passed through without trimming, interpreting, or expanding symbols.
Unknown nonblank filter names remain supported with structural validation for
future API extensions; API support depends on the action and API version.

The same validation applies to filters supplied directly in raw action objects
and filters supplied to **New-Action1AutomationConfiguration**. An unsupported
choice produces a terminating error identifying the filter, rejected value, and
supported choices.

Use the returned object with the typed Filters parameter or inside the raw
Parameters dictionary of **New-Action1AutomationAction**, then place that action
in a run-now or scheduled configuration. Filters select action content; they do
not select endpoint targets.
The definition is submitted with **Start-Action1Automation** or
**New-Action1Automation**, and updated schedules use
**Update-Action1Automation**.

There is no existing-object parameter. Reconstruct a stored filter by explicitly
passing its name, values, and operator. Retrieve stored actions with
**Get-Action1AutomationConfiguration** and pass the selected actions explicitly
to the configuration builder.

Unless stated otherwise, the examples use the API version supporting ETP and
the configured default test organization. Configure credentials first, then
select the region with `Set-Action1Region -ETP`. Builder output follows the configured session.
The endpoint and Automation getters contact Action1 and require an authenticated
session; the builders themselves only construct objects locally. Configure
**Set-Action1Sign** before submitting a definition for ETP. See the related
submission command for the complete create/read/cleanup flow.

## EXAMPLES

### Example 1: Build a filter, action, and new Automation definition

```powershell
$filter = New-Action1AutomationActionFilter -Name update_types `
    -Values 'Security Updates' -Operator include
$action = New-Action1AutomationAction -Name 'Security updates' `
    -ActionType DeployUpdate -Scope MatchingFilters -Filters @($filter) `
    -RebootOptions @{ auto_reboot = 'no' }

$endpoints = @(Get-Action1Endpoints -Status Connected -ErrorAction Stop)
if ($endpoints.Count -eq 0) { throw 'No connected test endpoint was returned.' }
$target = New-Action1AutomationEndpoint -Id $endpoints[0].id -Type Endpoint

$runName = 'Documentation run ' + [guid]::NewGuid().ToString('N')
$definition = New-Action1AutomationConfiguration -Name $runName `
    -Actions @($action) -RetryMinutes 10 `
    -StartTime ([DateTimeOffset]::UtcNow)
```

The singleton filter value is kept as an array and the filter is wrapped in the
action parameter `filters` array. Targets are supplied separately. This only builds
the unsigned definition; **Start-Action1Automation** submits it and creates a run.

### Example 2: Reconstruct a filter from an existing action

```powershell
$schedules = @(Get-Action1Automations -ErrorAction Stop)
if ($schedules.Count -eq 0) { throw 'No source schedule was returned.' }
$source = Get-Action1Automation `
    -AutomationId $schedules[0].id -ErrorAction Stop
$stored = Get-Action1AutomationConfiguration -Automation $source
$sourceActions = @($stored.actions | Where-Object { $null -ne $_ })
if ($sourceActions.Count -eq 0) { throw 'The source schedule has no actions.' }
$sourceAction = $sourceActions[0]
$sourceFilters = @($sourceAction.params.filters | Where-Object { $null -ne $_ })
if ($sourceFilters.Count -eq 0) { throw 'The source action has no filters.' }
$sourceFilter = $sourceFilters[0]
$filter = New-Action1AutomationActionFilter -Name $sourceFilter.name `
    -Values @($sourceFilter.values) -Operator $sourceFilter.operator
$parameters = @{}
foreach ($property in $sourceAction.params.PSObject.Properties) {
    $parameters[$property.Name] = $property.Value
}
$parameters.filters = @($filter)
$rebuiltAction = New-Action1AutomationAction -Name $sourceAction.name `
    -TemplateId $sourceAction.template_id -Parameters $parameters
$definition = New-Action1AutomationConfiguration -Name $stored.name `
    -Actions @($rebuiltAction) `
    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 10)
```

There is no ExistingFilter parameter. This example passes the retrieved filter
fields explicitly and replaces the first action with a rebuilt action containing
only that filter. It copies the parameter properties into a new dictionary before
replacing filters; it does not edit the retrieved parameter object in place.

### Example 3: Build an explicit exclusion filter

```powershell
$excludedSources = New-Action1AutomationActionFilter -Name update_sources `
    -Values Applications -Operator exclude
```

Builds another local filter object. Add it to the action filters array only when
the selected action and API version support that key and value. Validation uses
the local filter definitions without querying the server or executing an Automation.

### Example 4: Combine free-text and fixed-choice filters

```powershell
$nameFilter = New-Action1AutomationActionFilter -Name update_names `
    -Values '*zip*', '*Browser*' -Operator include
$vendorFilter = New-Action1AutomationActionFilter -Name update_vendors `
    -Values '*Oracle*', 'Example & Co.' -Operator exclude
$severityFilter = New-Action1AutomationActionFilter -Name update_security_severities `
    -Values Critical, Important -Operator include
$action = New-Action1AutomationAction -Name 'Filtered updates' `
    -ActionType DeployUpdate -Scope MatchingFilters `
    -Filters @($nameFilter, $vendorFilter, $severityFilter)
```

Preserves the name and vendor patterns exactly. Every severity must be one of the
documented choices; an unknown severity such as Critcal is rejected locally.

## PARAMETERS

### -Name

The API filter key. Known keys are update_names, update_security_severities,
update_sources, update_types, and update_vendors. Must be nonempty and
non-whitespace. Known-name lookup is case-insensitive. Unknown names retain
structural validation for future API extensions. The supplied name is preserved.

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

### -Operator

The filter operation. Accepted values: include, exclude.

```yaml
Type: String
Parameter Sets: (All)
Aliases:
Accepted values: include, exclude

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Values

One or more nonempty, non-whitespace filter values. Null entries are rejected.
For update_security_severities, update_sources, and update_types, each value must
exactly match one of the choices listed in DESCRIPTION, ignoring case. For
update_names, update_vendors, and unknown filter names, any nonblank string is
accepted. Value text, ordering, and duplicate entries are preserved. Asterisks and
other symbols in free-text values pass through for Action1 to interpret.

```yaml
Type: String[]
Parameter Sets: (All)
Aliases:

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

Returns one PSCustomObject containing `name`, `values` as an array, and `operator`.

## NOTES

This command validates filter structure and locally defined fixed choices.
Unsupported choices for known fixed-choice filters are rejected, including in
raw actions and inherited configurations. Unknown filter names retain structural
validation. No server catalogue is queried; select keys and values supported by
the chosen action and API version.

## RELATED LINKS

[New-Action1AutomationSchedule](New-Action1AutomationSchedule.md)
[New-Action1AutomationAction](New-Action1AutomationAction.md)
[New-Action1AutomationConfiguration](New-Action1AutomationConfiguration.md)
[Start-Action1Automation](Start-Action1Automation.md)
[New-Action1Automation](New-Action1Automation.md)
[Get-Action1Endpoints](../endpoint/Get-Action1Endpoints.md)
[Get-Action1EndpointGroups](../endpointgroup/Get-Action1EndpointGroups.md)
[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
