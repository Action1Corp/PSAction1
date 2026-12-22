---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# New-Action1AutomationAction

## SYNOPSIS

Builds an automation action locally from named type-specific parameters or a raw template.

## SYNTAX

### Raw (Default)
```
New-Action1AutomationAction -Name <String> -TemplateId <String> -Parameters <Object> [-ActionId <String>]
 [<CommonParameters>]
```

### Typed
```
New-Action1AutomationAction -Name <String> -ActionType <String> [-DisplaySummary <String>]
 [-Packages <Object[]>] [-Scope <String>] [-Filters <Object[]>] [-ExcludedUpdates <Object[]>]
 [-RequireUpdateApproval <Boolean>] [-AutomaticApproveUpdates <Boolean>] [-AutomaticInstallDelayDays <Int32>]
 [-ScriptId <String>] [-ScriptText <String>] [-ScriptFileName <String>] [-ScriptLanguage <String>]
 [-Platform <String>] [-ScriptParameters <Object[]>] [-ConditionScriptText <String>]
 [-ConditionScriptFileName <String>] [-ConditionScriptLanguage <String>] [-RebootExitCodes <String>]
 [-RebootOptions <Object>] [-ActionId <String>] [<CommonParameters>]
```

## DESCRIPTION

Creates one action containing `name`, `template_id`, `params`, and `id`.
The action can be reused with the configuration builder for APIs with or without ETP support.
No API request is made, and no configured region or credentials are required to
construct the action itself. ActionType selects a supported action and maps its
named parameters to the API's params object. ActionType is not added to the output.

| ActionType | template_id | Typed requirements and additional parameters |
|---|---|---|
| DeploySoftware | deploy_package | Packages is required. |
| DeployUpdate | deploy_update | Scope is required. Supports Filters, ExcludedUpdates, RequireUpdateApproval, AutomaticApproveUpdates, and AutomaticInstallDelayDays. |
| RunScript | run_script | Exactly one of ScriptId or ScriptText is required. Supports script arguments, condition scripts, and reboot exit codes. Inline ScriptText also requires ScriptLanguage and Platform. |
| Reboot | reboot | RebootOptions is required. |
| UninstallSoftware | uninstall_program | Packages is required. |
| UpdateRing | update_ring | Scope is required. Supports the same update parameters as DeployUpdate. |

DisplaySummary and RebootOptions are supported by all six types. Parameters for
another type are rejected, including explicitly supplied false or empty values.
PowerShell parameter sets distinguish Raw and Typed construction; the ActionType
value does not select a parameter set. Type-specific requirements are checked
after parameter binding. ScriptLanguage and ConditionScriptLanguage accept
PowerShell, Command, or Bash; Platform accepts Windows, Mac, or Linux.

The run_script template supplies a fresh empty run_script_params array unless
overridden. No reboot, approval policy, installation delay, or scope is selected
automatically. Explicit Boolean approval values become yes/no strings; installation
delay remains an integer. Omitted optional fields remain absent. Scope
MatchingFilters requires a nonempty Filters collection. Other nonempty scope
values are passed through; server support depends on the action and API version.

The Raw set preserves the existing TemplateId/Parameters interface. Unknown
nonempty template IDs and extra parameter fields are accepted. Action and filter
structure is validated in Raw mode, including local fixed-choice rules for known
filter names. Known fields also use the JSON types recorded in
`Private/Templates/Automation/FieldTypes.json`: text and yes/no fields require
strings, installation delay and reboot timeout require integers, and collections
require arrays with correctly typed entries. Numeric or Boolean values in string
fields write an error and return no action by default. Unknown filter names
retain structural validation. Server-specific required parameters remain the
caller's responsibility. Use Raw mode for
unsupported fields or future API extensions. Local templates cover all six supported types.

Nested selections, arguments, and filters retain their supplied references and
types. Typed RebootOptions is copied before normalizing its yes/no fields.
Construction does not modify caller-owned objects; later edits to shared nested
objects can affect the originals.

Build actions before the enclosing Automation Configuration. The usual flow is
**New-Action1AutomationActionFilter** -> this command ->
**New-Action1AutomationConfiguration** ->
the appropriate submission command. Build target references separately with **New-Action1AutomationEndpoint** and pass them as Endpoints to submission.
Targets and action filters serve different purposes: targets select endpoints;
filters are parameters of an action.

There is no existing-object parameter on this command. To reconstruct an action
from a retrieved Automation, pass its name, template_id, params, and optional id
explicitly. Alternatively, retrieve configuration with
**Get-Action1AutomationConfiguration** and pass its actions explicitly to the builder. A configuration can
contain different action types in order; no configuration-level template_id is added.

The local action, filter, schedule, and endpoint builders prepare objects without
API calls. Configure credentials, a region, and a default organization before
using getters and building the enclosing configuration. Its format follows the
configured base URI. Configure **Set-Action1Sign** before real ETP submission.
See **New-Action1Automation** and **Start-Action1Automation** for complete
creation and run-now workflows.

## EXAMPLES

### Example 1: Build a typed update action and a run-now configuration

```powershell
$filter = New-Action1AutomationActionFilter -Name update_types `
    -Values 'Security Updates' -Operator include
$action = New-Action1AutomationAction -Name 'Security updates' `
    -ActionType DeployUpdate -Scope MatchingFilters -Filters @($filter) `
    -RequireUpdateApproval $true -AutomaticApproveUpdates $false `
    -AutomaticInstallDelayDays 1 -RebootOptions @{ auto_reboot = 'no' }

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

Builds the filter and action before assembling the configuration. No script-library
or package ID is invented. The action receives a new ID; the security-update scope
and reboot preference are explicit. Use **Start-Action1Automation** for submission,
instance discovery, read-back, and stop.

### Example 2: Reconstruct an action from an existing automation

```powershell
$automations = @(Get-Action1Automations -ErrorAction Stop)
if ($automations.Count -eq 0) {
    Write-Error 'No source automation was returned.'
    return
}
$source = Get-Action1Automation `
    -AutomationId $automations[0].id -ErrorAction Stop
$stored = Get-Action1AutomationConfiguration -Automation $source
$sourceActions = @($stored.actions | Where-Object { $null -ne $_ })
if ($sourceActions.Count -eq 0) {
    Write-Error 'The source automation has no actions.'
    return
}
$sourceAction = $sourceActions[0]
$actionParameters = @{
    Name = $sourceAction.name
    TemplateId = $sourceAction.template_id
    Parameters = $sourceAction.params
}
if (-not [string]::IsNullOrWhiteSpace([string]$sourceAction.id)) {
    $actionParameters.ActionId = $sourceAction.id
}
$rebuiltAction = New-Action1AutomationAction @actionParameters
$configuration = New-Action1AutomationConfiguration -Name $stored.name `
    -Actions @($rebuiltAction) `
    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 10)
```

There is no ExistingAction parameter. Pass the existing action fields explicitly.
A present action ID is preserved; omitting ActionId generates a new one. Supplying
Actions replaces the whole action array, so this example intentionally retains only
the first action. Reconstruct all actions when the full source sequence is required.

### Example 3: Reuse a newly built action in a configuration with disabled timing

```powershell
$automationName = 'Documentation automation ' + [guid]::NewGuid().ToString('N')
$configuration = New-Action1AutomationConfiguration -Name $automationName `
    -Actions @($action) `
    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 10)
```

Uses `$action` from Example 1. Actions are components of either
run-now or automation configurations; this builder does not create a remote action.
See **New-Action1Automation** for creation, update, read-back, and removal.

### Example 4: Build inline script and reboot actions

```powershell
$scriptAction = New-Action1AutomationAction -Name 'Maintenance message' `
    -ActionType RunScript -ScriptText "Write-Output 'Maintenance preparation'" `
    -ScriptLanguage PowerShell -Platform Windows -ScriptParameters @() `
    -ConditionScriptText '' -ConditionScriptLanguage PowerShell `
    -RebootExitCodes '' -RebootOptions @{ auto_reboot = 'no' }

$rebootAction = New-Action1AutomationAction -Name 'Maintenance reboot' `
    -ActionType Reboot -DisplaySummary 'Show a maintenance message' `
    -RebootOptions @{
        auto_reboot = 'yes'
        show_message = 'yes'
        message_text = 'Please save your work before maintenance.'
        timeout = 240
    }
```

Constructs two local actions. Neither script execution nor reboot occurs during
construction. For a library script, use ScriptId with a real library identifier
instead of ScriptText, ScriptLanguage, Platform, and ScriptFileName. Invocation
arguments use name/type/value objects, for example
`@{ name = 'Force'; type = 'String'; value = 'No' }`.
**New-Action1ScriptParam** creates name/type/default definitions and is not an
invocation-argument builder.

### Example 5: Build deployment and uninstallation actions from stored package selections

```powershell
$softwareAction = @($stored.actions | Where-Object {
    $_.template_id -eq 'deploy_package'
} | Select-Object -First 1)
if ($softwareAction.Count -eq 0) {
    Write-Error 'Select a source automation containing a Deploy software action.'
    return
}
$deployAction = New-Action1AutomationAction -Name 'Deploy selected versions' `
    -ActionType DeploySoftware -Packages @($softwareAction[0].params.packages) `
    -RebootOptions @{ auto_reboot = 'no' }

$uninstallPackages = @(foreach ($selection in $softwareAction[0].params.packages) {
    foreach ($property in ([pscustomobject]$selection).PSObject.Properties) {
        $package = @{}
        $package[$property.Name] = '*'
        $package
    }
})
$uninstallAction = New-Action1AutomationAction -Name 'Uninstall all selected versions' `
    -ActionType UninstallSoftware -Packages $uninstallPackages `
    -RebootOptions @{ auto_reboot = 'no' }
```

Uses the retrieved source from Example 2. Package IDs come from that source;
deployment retains its version selectors, while uninstallation explicitly uses
the all-versions wildcard. Each array entry maps one package ID to a version string.

### Example 6: Combine a script and Update Ring in a configuration with schedule settings

```powershell
$ringAction = New-Action1AutomationAction -Name 'Update Ring' `
    -ActionType UpdateRing -Scope MatchingFilters -Filters @($filter) `
    -RequireUpdateApproval $true -AutomaticApproveUpdates $false `
    -AutomaticInstallDelayDays 0 -ExcludedUpdates @() `
    -RebootOptions @{ auto_reboot = 'no' }

$ringConfiguration = New-Action1AutomationConfiguration -Name 'Maintenance ring' `
    -Actions @($scriptAction, $ringAction) `
    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 1500)
```

Uses the filter from Example 1 and script action from Example 4.
Preserves the supplied action order and a zero-day installation delay. No
preparatory script is inserted automatically. Use an enabled Schedule object
when the configuration should execute on a schedule.

## PARAMETERS

### -ActionId

The action identity. Any nonempty, non-whitespace string is accepted, including older prefixed IDs.

```yaml
Type: String
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: A new GUID
Accept pipeline input: False
Accept wildcard characters: False
```

### -ActionType

The supported action to construct: DeploySoftware, DeployUpdate, RunScript, Reboot, UninstallSoftware, or UpdateRing. Values are case-insensitive. Maps to the action's template_id. Required in Typed mode.

```yaml
Type: String
Parameter Sets: Typed
Aliases:
Accepted values: DeploySoftware, DeployUpdate, RunScript, Reboot, UninstallSoftware, UpdateRing

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -AutomaticApproveUpdates

For DeployUpdate and UpdateRing, explicitly selects automatic approval. Serializes true as yes and false as no. Omission does not add automatic_approve_updates.

```yaml
Type: Boolean
Parameter Sets: Typed
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -AutomaticInstallDelayDays

Optional nonnegative installation delay for DeployUpdate and UpdateRing. Zero is preserved as an integer. Omission does not add automatic_install_delay_days.

```yaml
Type: Int32
Parameter Sets: Typed
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ConditionScriptFileName

Optional condition_script_file_name for RunScript. Empty strings are allowed and preserved.

```yaml
Type: String
Parameter Sets: Typed
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ConditionScriptLanguage

Condition-script language for RunScript: PowerShell, Command, or Bash. Required when ConditionScriptText is nonempty and normalized to canonical casing.

```yaml
Type: String
Parameter Sets: Typed
Aliases:
Accepted values: PowerShell, Command, Bash

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ConditionScriptText

Optional condition_script_text for RunScript. A nonempty condition requires ConditionScriptLanguage. Empty text is allowed and preserved.

```yaml
Type: String
Parameter Sets: Typed
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -DisplaySummary

Optional display_summary for any typed action. An explicitly empty string is preserved.

```yaml
Type: String
Parameter Sets: Typed
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ExcludedUpdates

Excluded package/version selections for DeployUpdate or UpdateRing. Uses the same entry shape as Packages. An explicitly empty array is allowed and preserved.

```yaml
Type: Object[]
Parameter Sets: Typed
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Filters

Filters for DeployUpdate or UpdateRing. Use New-Action1AutomationActionFilter or objects with name, values, and operator. Each values collection must contain nonempty strings; operator is include or exclude. MatchingFilters requires at least one filter.

Known fixed-choice filters (update_security_severities, update_sources, and
update_types) are validated using the same local definitions as
[New-Action1AutomationActionFilter](New-Action1AutomationActionFilter.md), which
lists the supported choices. Matching is case-insensitive and exact. update_names
and update_vendors preserve free text, including asterisks and other symbols.
Unknown names retain structural validation. Raw Parameters filters use these
same rules. Filter ordering and contents are preserved.

```yaml
Type: Object[]
Parameter Sets: Typed
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Name

The action display name. Must be nonempty and non-whitespace.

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

### -Packages

Package selections for DeploySoftware or UninstallSoftware; required for both types. Supply a nonempty array of dictionaries or PSCustomObjects, each with exactly one nonempty package ID mapped to a nonempty version string. Selectors such as Latest and * are preserved.

```yaml
Type: Object[]
Parameter Sets: Typed
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Parameters

A dictionary or PSCustomObject mapped to params. JSON strings, scalars, and null are rejected. Known nested fields must have their schema types, including string package versions and script argument values, integer delays and timeouts, and arrays of valid filter, package-selection, or script-argument objects. Unknown extension fields are preserved.

```yaml
Type: Object
Parameter Sets: Raw
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Platform

Inline script platform: Windows, Mac, or Linux. Required with ScriptText and normalized to canonical casing.

```yaml
Type: String
Parameter Sets: Typed
Aliases:
Accepted values: Windows, Mac, Linux

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -RebootExitCodes

Optional reboot_exit_codes string for RunScript. Empty strings are allowed and preserved. Omission leaves the field absent.

```yaml
Type: String
Parameter Sets: Typed
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -RebootOptions

Reboot behavior for any typed action; required for Reboot. Supply a dictionary or PSCustomObject with auto_reboot as yes or no. Optional show_message also accepts yes or no. If show_message is yes, provide nonempty message_text and a nonnegative integer timeout. Optional message_text must be a string; timeout must be an Int32 or Int64. A copy is returned with canonical lowercase yes/no values; extra option fields are preserved.

```yaml
Type: Object
Parameter Sets: Typed
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -RequireUpdateApproval

For DeployUpdate and UpdateRing, explicitly selects whether update approval is required. Serializes true as yes and false as no. Omission does not add require_update_approval.

```yaml
Type: Boolean
Parameter Sets: Typed
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Scope

Required for DeployUpdate and UpdateRing. MatchingFilters is normalized to that casing and requires nonempty Filters. Other nonempty scope strings are passed through without selecting or validating additional server-specific modes.

```yaml
Type: String
Parameter Sets: Typed
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ScriptFileName

Optional inline run_script_file_name for RunScript with ScriptText. An empty string is allowed.

```yaml
Type: String
Parameter Sets: Typed
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ScriptId

Real library script identifier for RunScript. Must be nonempty and non-whitespace. Supply exactly one of ScriptId or ScriptText. Inline ScriptFileName, ScriptLanguage, and Platform cannot accompany ScriptId.

```yaml
Type: String
Parameter Sets: Typed
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ScriptLanguage

Inline script language: PowerShell, Command, or Bash. Required with ScriptText and normalized to canonical casing. Windows supports PowerShell or Command; Mac and Linux require Bash.

```yaml
Type: String
Parameter Sets: Typed
Aliases:
Accepted values: PowerShell, Command, Bash

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ScriptParameters

RunScript invocation arguments mapped to run_script_params. Entries must be dictionaries or PSCustomObjects with nonempty name and type strings and a present string value; empty string values are allowed. Supply numeric and Boolean argument text as strings, such as value = '0' or value = 'false', even when type is Int. These are name/type/value arguments, not name/type/default script definitions. Empty arrays are allowed; omission uses the template's empty array.

```yaml
Type: Object[]
Parameter Sets: Typed
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ScriptText

Nonempty inline script text for RunScript. Requires ScriptLanguage and Platform. Cannot accompany ScriptId.

```yaml
Type: String
Parameter Sets: Typed
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -TemplateId

The API action template ID. Unknown nonempty IDs are allowed. Use either
TemplateId with Parameters or ActionType with named typed parameters.

```yaml
Type: String
Parameter Sets: Raw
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

Returns one PSCustomObject containing name, template_id, params, and id. Raw
parameters retain their nested references and types. Typed selections, arguments,
and filters also retain nested references; typed RebootOptions is copied and its
yes/no fields are normalized.

## NOTES

Invalid action objects write an error and return no object by default.
Use `-ErrorAction Stop` for a terminating error. Enable detailed validation
diagnostics with `Set-Action1Debug -Enabled $true`.

Construction does not sign the action or create a remote resource. For ETP,
signing applies to the completed automation configuration. The local templates
are examples of supported structure, not exhaustive API schemas.

## RELATED LINKS

[New-Action1AutomationSchedule](New-Action1AutomationSchedule.md)
[New-Action1AutomationActionFilter](New-Action1AutomationActionFilter.md)
[New-Action1AutomationConfiguration](New-Action1AutomationConfiguration.md)
[New-Action1AutomationEndpoint](New-Action1AutomationEndpoint.md)
[Start-Action1Automation](Start-Action1Automation.md)
[New-Action1Automation](New-Action1Automation.md)
[Get-Action1Endpoints](../endpoint/Get-Action1Endpoints.md)
[Get-Action1EndpointGroups](../endpointgroup/Get-Action1EndpointGroups.md)
[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
