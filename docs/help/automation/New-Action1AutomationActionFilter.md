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
choice writes an error identifying the filter and returns no object by default.
With module debug logging enabled, the diagnostic message includes the rejected
value and supported choices.

Raw filter objects require string name and operator fields and an array of
strings for values. Numbers, Booleans, null entries, and a scalar values field
are rejected when validating actions or configurations.

Use the returned object with Filters on **New-Action1AutomationDeployUpdateAction**
or **New-Action1AutomationUpdateRingAction**, then place the action
in a configuration for a saved automation or a run-now execution. Filters select
action content; endpoint references select targets. Submit the configuration with
**Start-Action1Automation** or **New-Action1Automation**. Use
**Update-Action1Automation** to update a saved automation.

There is no existing-object parameter. Reconstruct a stored filter by explicitly
passing its name, values, and operator. Retrieve stored actions with
**Get-Action1AutomationConfiguration** and pass the selected actions explicitly
to the configuration builder.

The local action, filter, schedule, and endpoint builders prepare objects without
API calls. Configure credentials, a region, and a default organization before
using getters and building the enclosing configuration. Its format follows the
configured base URI. Configure **Set-Action1Sign** before real ETP submission.
See **New-Action1Automation** and **Start-Action1Automation** for complete
creation and run-now workflows.

## EXAMPLES

### Example 1: Build a filter, action, and new automation configuration

```powershell
$filter = New-Action1AutomationActionFilter -Name update_types `
    -Values 'Security Updates' -Operator include
$action = New-Action1AutomationDeployUpdateAction -Name 'Security updates' `
    -Scope MatchingFilters -Filters @($filter) `
    -RebootOptions @{ auto_reboot = 'no' }

$endpoints = @(Get-Action1Endpoints -Status Connected -ErrorAction Stop)
if ($endpoints.Count -eq 0) {
    Write-Error 'No connected test endpoint was returned.'
    return
}
$target = New-Action1AutomationEndpoint -Id $endpoints[0].id -Type Endpoint

$runName = 'Documentation run ' + [guid]::NewGuid().ToString('N')
$configuration = New-Action1AutomationConfiguration -Name $runName `
    -Actions @($action) `
    -Schedule (New-Action1AutomationSchedule -RunNow -RetryMinutes 10)
```

The singleton filter value is kept as an array and the filter is wrapped in the
action parameter `filters` array. Targets are supplied separately. This builds
the unsigned configuration; **Start-Action1Automation** submits it and creates a run.

### Example 2: Reconstruct a filter from an existing action

```powershell
$automations = @(Get-Action1Automations -ErrorAction Stop)
if ($automations.Count -eq 0) {
    Write-Error 'No source automation was returned.'
    return
}
$source = Get-Action1Automation `
    -AutomationId $automations[0].id -ErrorAction Stop
$stored = Get-Action1AutomationConfiguration -Automation $source
$sourceActions = @($stored.actions | Where-Object { $_.template_id -eq 'deploy_update' })
if ($sourceActions.Count -eq 0) {
    Write-Error 'The source automation has no actions.'
    return
}
$sourceAction = $sourceActions[0]
$sourceFilters = @($sourceAction.params.filters | Where-Object { $null -ne $_ })
if ($sourceFilters.Count -eq 0) {
    Write-Error 'The source action has no filters.'
    return
}
$sourceFilter = $sourceFilters[0]
$filter = New-Action1AutomationActionFilter -Name $sourceFilter.name `
    -Values @($sourceFilter.values) -Operator $sourceFilter.operator
$rebuiltAction = New-Action1AutomationDeployUpdateAction -Name $sourceAction.name `
    -Scope $sourceAction.params.scope -Filters @($filter)
$configuration = New-Action1AutomationConfiguration -Name $stored.name `
    -Actions @($rebuiltAction) `
    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 10)
```

There is no ExistingFilter parameter. This example passes the retrieved filter
fields explicitly and replaces the first action with a rebuilt action containing
only that filter and its stored scope. Supply other optional settings explicitly
if needed. It does not edit the retrieved parameter object in place.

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
$action = New-Action1AutomationDeployUpdateAction -Name 'Filtered updates' `
    -Scope MatchingFilters `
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

Invalid filter objects write an error and return no object by default.
Use `-ErrorAction Stop` for a terminating error. Enable detailed validation
diagnostics with `Set-Action1Debug -Enabled $true`.

This command validates filter structure and locally defined fixed choices.
Unsupported choices for known fixed-choice filters are rejected, including in
raw actions and inherited configurations. Unknown filter names retain structural
validation. No server catalogue is queried; select keys and values supported by
the chosen action and API version.

## RELATED LINKS

[New-Action1AutomationSchedule](New-Action1AutomationSchedule.md)
[New-Action1AutomationDeploySoftwareAction](New-Action1AutomationDeploySoftwareAction.md)
[New-Action1AutomationDeployUpdateAction](New-Action1AutomationDeployUpdateAction.md)
[New-Action1AutomationRunScriptAction](New-Action1AutomationRunScriptAction.md)
[New-Action1AutomationRebootAction](New-Action1AutomationRebootAction.md)
[New-Action1AutomationUninstallSoftwareAction](New-Action1AutomationUninstallSoftwareAction.md)
[New-Action1AutomationUpdateRingAction](New-Action1AutomationUpdateRingAction.md)
[New-Action1AutomationConfiguration](New-Action1AutomationConfiguration.md)
[Start-Action1Automation](Start-Action1Automation.md)
[New-Action1Automation](New-Action1Automation.md)
[Get-Action1Endpoints](../endpoint/Get-Action1Endpoints.md)
[Get-Action1EndpointGroups](../endpointgroup/Get-Action1EndpointGroups.md)
[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
