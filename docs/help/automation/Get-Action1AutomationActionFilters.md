---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1AutomationActionFilters

## SYNOPSIS

Extracts editable filters from an automation action for reuse by action builders.

## SYNTAX

```
Get-Action1AutomationActionFilters [-AutomationAction] <PSObject> [<CommonParameters>]
```

## DESCRIPTION

Accepts one automation action as a PSCustomObject or dictionary, including pipeline
input by value, and emits its params.filters entries in their stored order. Obtain
the action with **Get-Action1AutomationActions** or a dedicated action builder.
The action must have a params dictionary or PSCustomObject. This command extracts
filters without validating the complete action or resolving a session API version.

Each output filter is checked by the module's existing action-filter validator.
Filters require a nonempty string name, an include or exclude operator, and a
nonempty array of nonempty strings in values. Known choice filters also enforce
their supported values. Unknown filter names and extension fields are retained.
An invalid filter stops extraction before any filters from that action are emitted.

An absent filters field or an empty array produces no output. Null or non-array
filters and malformed filter entries are rejected. JSON text, arrays supplied as
AutomationAction, and objects without a params object are rejected. Pipeline input
is processed one action at a time; output from earlier actions remains available
if a later action fails validation.

Every filter is returned as a new PSCustomObject, and its values array is copied.
Changing name, operator, or entries in values leaves the source action unchanged.
Additional nested extension objects retain their references. Capture output with
`@(...)` to keep an array for zero, one, or multiple filters, edit the objects or
collection, then pass the complete array to **New-Action1AutomationDeployUpdateAction
-Filters** or **New-Action1AutomationUpdateRingAction -Filters**.

Only DeployUpdate and UpdateRing actions support Filters. Their Scope MatchingFilters
requires at least one filter. Omit Filters when building an update action without
filters; an explicitly empty array is preserved where allowed. Both builders
validate the edited filters again. They accept explicit arguments, so use
ForEach-Object when calling a builder within a pipeline.

Extraction runs locally without API requests or signing. This command returns
objects; creating or updating a remote automation requires a submission command.

## EXAMPLES

### Example 1: Extract filters from a saved action through the pipeline

```powershell
$automationId = Read-Host 'Source automation ID'
$filters = @(Get-Action1AutomationActions -AutomationId $automationId -ErrorAction Stop |
    Where-Object { $_.template_id -eq 'deploy_update' } |
    Select-Object -First 1 |
    Get-Action1AutomationActionFilters -ErrorAction Stop)
$filters | Select-Object name, operator, values
```

Retrieves one automation and extracts the first DeployUpdate action's filters locally.
The actions getter handles flat API 3 and nested API 4 responses. An action without
filters produces an empty result, as does a pipeline with no matching action.

### Example 2: Edit filters and rebuild a DeployUpdate action

```powershell
$filter = New-Action1AutomationActionFilter -Name update_names `
    -Values '*maintenance*' -Operator include
$sourceAction = New-Action1AutomationDeployUpdateAction -Name 'Maintenance updates' `
    -Scope MatchingFilters -Filters @($filter)
$filters = @($sourceAction | Get-Action1AutomationActionFilters -ErrorAction Stop |
    ForEach-Object {
        $_.values[0] = '*approved maintenance*'
        $_
    })
$filters += New-Action1AutomationActionFilter -Name update_vendors `
    -Values '*Example*' -Operator exclude
$rebuiltAction = New-Action1AutomationDeployUpdateAction -Name 'Updates copy' `
    -Scope MatchingFilters -Filters $filters -ErrorAction Stop
```

Edits one copied filter through the pipeline and adds another to the collection.
The final `$_` emits each edited filter. The source filter and its values array
remain unchanged. The builder validates the complete edited collection and creates
a fresh action ID. Pass -ActionId $sourceAction.id to retain identity for an update.

## PARAMETERS

### -AutomationAction

One automation action PSCustomObject or dictionary whose params property is an
object. Accepts pipeline input by value. Supply an action rather than an automation
response, a configuration wrapper, JSON text, or an array of actions as one argument.

```yaml
Type: PSObject
Parameter Sets: (All)
Aliases:

Required: True
Position: 0
Default value: None
Accept pipeline input: True (ByValue)
Accept wildcard characters: False
```

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

### System.Management.Automation.PSCustomObject

You can pipe automation actions to the AutomationAction parameter.

## OUTPUTS

### System.Management.Automation.PSCustomObject

Zero or more validated filter objects per action, in their stored order. Each
filter and its values array are copied. Use array capture to keep the collection shape.

## NOTES

Compatible with Windows PowerShell 5.1. Invalid input raises a terminating error.
Known choice values are validated from local templates without session configuration.

## RELATED LINKS

[Get-Action1AutomationActions](Get-Action1AutomationActions.md)
[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
[New-Action1AutomationActionFilter](New-Action1AutomationActionFilter.md)
[New-Action1AutomationDeployUpdateAction](New-Action1AutomationDeployUpdateAction.md)
[New-Action1AutomationUpdateRingAction](New-Action1AutomationUpdateRingAction.md)
