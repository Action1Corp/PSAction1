---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# New-Action1AutomationConfiguration

## SYNOPSIS

Builds an unsigned configuration with actions and timing for saving or running an automation.

## SYNTAX

```
New-Action1AutomationConfiguration -Name <String> -Actions <PSObject[]> -Schedule <PSObject>
 [<CommonParameters>]
```

## DESCRIPTION

Creates one configuration object for **Start-Action1Automation**,
**New-Action1Automation**, or **Update-Action1Automation**. Build actions first
with any of these commands; each returns one [PSCustomObject]:

- **New-Action1AutomationDeploySoftwareAction**
- **New-Action1AutomationDeployUpdateAction**
- **New-Action1AutomationRunScriptAction**
- **New-Action1AutomationRebootAction**
- **New-Action1AutomationUninstallSoftwareAction**
- **New-Action1AutomationUpdateRingAction**

Collect mixed actions in a [PSCustomObject[]] array and pass it to
Actions. Their order is preserved. Reuse stored actions with
**Get-Action1AutomationActions**. Supply timing through Schedule as one
PSCustomObject returned by **New-Action1AutomationSchedule** or extracted by
**Get-Action1AutomationSchedule**.
For run-now timing, use
**New-Action1AutomationSchedule -RunNow -RetryMinutes** and pass its result as
Schedule. Other schedule kinds build configurations for saved automations.
Set the retry window with New-Action1AutomationSchedule -RetryMinutes.

The configured session base URI selects the API format. For ETP, every call
generates a fresh configuration GUID and reads organization_id from
**Get-Action1DefaultOrgId**. Configure the default organization before building.
ETP run-now configurations copy start_time from the supplied timing object;
this builder does not generate a timestamp. Configurations with schedule settings
exclude start_time. The default API produces flat configuration fields without
ETP identity fields or start_time.
**Start-Action1Automation** converts either API's configuration to RunNow timing
on submission, removing settings and settings_timezone and setting start_time to
the current UTC time, even when this builder supplied a different timestamp.

This command constructs a new configuration from explicit arguments. Retrieve a
stored automation's fields with **Get-Action1AutomationConfiguration**, select its
actions, and supply a name and timing explicitly to build a new configuration.
Extract targets separately with **Get-Action1AutomationEndpoints**.

For updates, retrieve configuration with **Get-Action1AutomationConfiguration**
and edit its properties manually to retain configuration identity and extension
fields. If constructing a complete replacement with this builder, explicitly
assign the stored ETP configuration id to the result before updating. The route
ID passed to Update-Action1Automation identifies the automation resource and can
differ from configuration.id. Fields omitted from a fresh build are not inherited.

Targets remain separate. Use **Get-Action1AutomationEndpoints** to extract stored
references, or **New-Action1AutomationEndpoint** to build them, then pass the
collection as Endpoints to submission. Configuration excludes endpoints, request
wrappers, signatures, and response metadata.

Construction makes no API requests and performs no signing. Validation checks
local structure, known JSON field types, and supported action/filter rules, not
service acceptance or whether referenced scripts and targets exist. Nested action objects retain their
references; later edits can affect caller-owned actions. For ETP, missing action
IDs are generated on new action objects without modifying the supplied actions.
Submission signs the final ETP configuration after confirmation.

Manually supplied timing fields must be strings, including retry_minutes for
both API formats. Known action fields retain their schema types: script argument
values and package versions are strings; installation delays and reboot timeouts
are integers. Invalid types write an error and return no configuration by default.

## EXAMPLES

### Example 1: Build all components for a new automation

```powershell
$filter = New-Action1AutomationActionFilter -Name update_types `
    -Values 'Security Updates' -Operator include
$action = New-Action1AutomationDeployUpdateAction -Name 'Security updates' `
    -Scope MatchingFilters -Filters @($filter) `
    -RebootOptions @{ auto_reboot = 'no' }
$schedule = New-Action1AutomationSchedule -Disabled -RetryMinutes 60
$endpointId = Read-Host 'Target endpoint GUID'
$targets = @(New-Action1AutomationEndpoint -Id $endpointId -Type Endpoint)
$configuration = New-Action1AutomationConfiguration -Name 'Maintenance automation' `
    -Actions @($action) -Schedule $schedule
New-Action1Automation -AutomationConfiguration $configuration `
    -Endpoints $targets -WhatIf
```

Builds the action filter, action, schedule settings, target reference, and unsigned
configuration. Only submission creates the saved automation; WhatIf previews it.
The configuration holds the schedule settings and actions, while targets are passed
separately. Configure **Set-Action1Sign** before real ETP submission. See
**Start-Action1Automation** for the complete run-now construction workflow.

### Example 2: Build a new automation configuration from explicitly selected stored actions

```powershell
$automationId = Read-Host 'Source automation resource ID'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$stored = Get-Action1AutomationConfiguration -Automation $automation
$endpoints = @(Get-Action1AutomationEndpoints -Automation $automation)
$schedule = New-Action1AutomationSchedule -Disabled -RetryMinutes 480
$configuration = New-Action1AutomationConfiguration -Name ($stored.name + ' Copy') `
    -Actions $stored.actions -Schedule $schedule
New-Action1Automation -AutomationConfiguration $configuration `
    -Endpoints $endpoints -WhatIf
```

The getter handles both flat and nested automation responses. Only the selected
actions are reused. Timing is explicit, and ETP receives a new configuration GUID
and the current default organization. Rebuild individual actions with
the relevant dedicated action builder if they need new IDs. Extra source fields are not inherited.

### Example 3: Change a stored configuration manually and preview an update

```powershell
$automationId = Read-Host 'Test automation resource ID'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$configuration = $automation | Get-Action1AutomationConfiguration
$endpoints = @($automation | Get-Action1AutomationEndpoints)
$configuration.name = 'Updated maintenance automation'
$timing = New-Action1AutomationSchedule -Disabled -RetryMinutes 120
$configuration.retry_minutes = $timing.retry_minutes
$configuration.settings = $timing.settings
$configuration.settings_timezone = $timing.settings_timezone
Update-Action1Automation -AutomationId $automationId `
    -AutomationConfiguration $configuration -Endpoints $endpoints -WhatIf
```

Retains the stored ETP configuration identity and additional configuration fields.
The getter returns a new top-level object; these scalar edits leave the retrieved
Automation unchanged. Nested objects remain shared. All three schedule fields are
assigned explicitly. Submission sends the complete configuration and target collection.

### Example 4: Build a complete replacement while retaining ETP configuration identity

```powershell
# Continue with the stored configuration and endpoints from Example 3.
$replacement = New-Action1AutomationConfiguration -Name 'Replacement automation' `
    -Actions $configuration.actions `
    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 240)
if ($replacement.PSObject.Properties.Name -contains 'id') {
    $replacement.id = $configuration.id
}
Update-Action1Automation -AutomationId $automationId `
    -AutomationConfiguration $replacement -Endpoints $endpoints -WhatIf
```

The builder generates a new ETP ID; the caller explicitly restores the stored ID
for this update. The replacement uses the configured default organization and
does not inherit extension fields. Use the same organization and API version as
the retrieved automation.

### Example 5: Create actions of different types

The dedicated action builder pages provide creation examples for all six action types:

- [Deploy selected software packages](New-Action1AutomationDeploySoftwareAction.md#example-1-build-this-action-locally).
- [Deploy updates selected by filters](New-Action1AutomationDeployUpdateAction.md#example-1-build-this-action-locally).
- [Run a library script with arguments](New-Action1AutomationRunScriptAction.md#example-1-build-this-action-locally).
- [Reboot with a user message and timeout](New-Action1AutomationRebootAction.md#example-1-build-this-action-locally).
- [Uninstall selected software](New-Action1AutomationUninstallSoftwareAction.md#example-1-build-this-action-locally).
- [Configure an update ring with approval and installation delay settings](New-Action1AutomationUpdateRingAction.md#example-1-build-this-action-locally).

For a script supplied as text, see
[Build an inline PowerShell action](New-Action1AutomationRunScriptAction.md#example-4-build-an-inline-powershell-action).

Each builder returns one [PSCustomObject]. See
[Combine different action types in a configuration](New-Action1AutomationRunScriptAction.md#example-2-combine-different-action-types-in-a-configuration)
for collecting actions in a [PSCustomObject[]] array and passing it to Actions in
the desired order. Each builder page also includes Example 3 for rebuilding a
selected stored action and choosing whether to retain its ActionId for an update.

### Example 6: Build and submit configuration through the pipeline

```powershell
# Reuse $action and $targets from Example 1.
New-Action1AutomationSchedule -Disabled -RetryMinutes 60 -ErrorAction Stop |
    ForEach-Object {
        New-Action1AutomationConfiguration -Name 'Pipeline maintenance' `
            -Actions @($action) -Schedule $_ -ErrorAction Stop
    } |
    ForEach-Object {
        New-Action1Automation -AutomationConfiguration $_ -Endpoints $targets -WhatIf
    }
```

Passes each stage's output to ForEach-Object, which supplies it as the named
Schedule or AutomationConfiguration argument. The configuration builder and
New-Action1Automation do not accept pipeline input directly. The final WhatIf
previews creation; remove it to save the disabled automation. Keep the complete
target array separate from the configuration throughout the flow.

### Example 7: Extract stored actions and schedule settings for a new configuration

```powershell
$automationId = Read-Host 'Source automation resource ID'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$actions = @($automation | Get-Action1AutomationActions -ErrorAction Stop)
$configuration = $automation |
    Get-Action1AutomationSchedule -ErrorAction Stop |
    ForEach-Object {
        New-Action1AutomationConfiguration -Name 'Maintenance copy' `
            -Actions $actions -Schedule $_ -ErrorAction Stop
    }
$configuration | Select-Object name, retry_minutes, settings, settings_timezone
```

Reuses actions and timing from the same GET response in either API layout. Array
capture keeps Actions a collection. The schedule getter emits one timing object;
ForEach-Object passes it to the builder's named Schedule parameter. The builder
generates a fresh ETP configuration GUID and uses the current default organization,
while source action IDs are retained. This example only builds configuration;
extract targets separately before submitting with New-Action1Automation.

## PARAMETERS

### -Actions

Nonempty PSCustomObject array of automation actions, built with the dedicated DeploySoftware, DeployUpdate, RunScript, Reboot, UninstallSoftware, or UpdateRing action builder, or extracted with Get-Action1AutomationActions. Capture extracted actions with `@(...)` to preserve their collection shape. Null entries and malformed actions are rejected. Order and existing action IDs are preserved.

```yaml
Type: PSObject[]
Parameter Sets: (All)
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Name

Nonempty, non-whitespace name for the new configuration.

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

### -Schedule

One PSCustomObject containing timing returned by New-Action1AutomationSchedule,
extracted with Get-Action1AutomationSchedule, or constructed manually with
`[pscustomobject]@{ ... }`. Existing dictionary inputs
are normalized to PSCustomObject before their timing fields are read.
RunNow requires retry_minutes and a valid UTC start_time in yyyy-MM-dd_HH-mm-ss
format, with no settings or settings_timezone fields. The ETP configuration copies
both fields; the default API copies only retry_minutes. Schedule timing for a saved automation
requires retry_minutes, settings, and settings_timezone and excludes start_time.
Required for every configuration. Mixed timing fields are rejected.
DISABLED prepares timing that prevents execution when the automation is saved.

```yaml
Type: PSObject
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

One fresh unsigned configuration object, with actions and timing but no targets
or request wrapper. ETP configurations include a new GUID, type, and default organization.

## NOTES

Invalid configurations or timing objects write an error and return no object by default.
Use `-ErrorAction Stop` for a terminating error. Enable detailed validation
diagnostics with `Set-Action1Debug -Enabled $true`.

The configured base URI must identify a supported API version. ETP construction
requires a valid default organization GUID but does not initialize the organization
through an API request. This local builder has no WhatIf or Confirm parameters.

## RELATED LINKS

[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
[Get-Action1AutomationActions](Get-Action1AutomationActions.md)
[Get-Action1AutomationSchedule](Get-Action1AutomationSchedule.md)
[Get-Action1AutomationEndpoints](Get-Action1AutomationEndpoints.md)
[New-Action1AutomationDeploySoftwareAction](New-Action1AutomationDeploySoftwareAction.md)
[New-Action1AutomationDeployUpdateAction](New-Action1AutomationDeployUpdateAction.md)
[New-Action1AutomationRunScriptAction](New-Action1AutomationRunScriptAction.md)
[New-Action1AutomationRebootAction](New-Action1AutomationRebootAction.md)
[New-Action1AutomationUninstallSoftwareAction](New-Action1AutomationUninstallSoftwareAction.md)
[New-Action1AutomationUpdateRingAction](New-Action1AutomationUpdateRingAction.md)
[New-Action1AutomationActionFilter](New-Action1AutomationActionFilter.md)
[New-Action1AutomationEndpoint](New-Action1AutomationEndpoint.md)
[New-Action1AutomationSchedule](New-Action1AutomationSchedule.md)
[New-Action1Automation](New-Action1Automation.md)
[Start-Action1Automation](Start-Action1Automation.md)
[Update-Action1Automation](Update-Action1Automation.md)
[Get-Action1Automation](Get-Action1Automation.md)
[Set-Action1DefaultOrg](../configuration/Set-Action1DefaultOrg.md)
[Set-Action1Sign](../configuration/Set-Action1Sign.md)
