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

### Create (Default)
```
New-Action1AutomationConfiguration -Name <String> -Actions <Object[]> -RetryMinutes <Int32>
 [-StartTime <DateTimeOffset>] [<CommonParameters>]
```

### CreateSchedule
```
New-Action1AutomationConfiguration -Name <String> -Actions <Object[]> -Schedule <Object> [<CommonParameters>]
```

## DESCRIPTION

Creates one configuration object for **Start-Action1Automation**,
**New-Action1Automation**, or **Update-Action1Automation**. Build actions first
with **New-Action1AutomationAction**. For explicit run-now timing, use
**New-Action1AutomationSchedule -RunNow -RetryMinutes** and pass its result as
Schedule. A positive RetryMinutes value directly on this command also builds a
run configuration. Other schedule kinds build configurations for saved automations.
RetryMinutes and StartTime cannot be combined with Schedule.

The configured session base URI selects the API format. For ETP, every call
generates a fresh configuration GUID and reads organization_id from
**Get-Action1DefaultOrgId**. Configure the default organization before building.
Run-now configurations include the timestamp from RunNow timing, or the current
UTC start time unless StartTime is supplied. Configurations with schedule settings
exclude start_time. The default API produces flat configuration fields without
ETP identity fields or start_time and rejects an explicit StartTime parameter.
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
$action = New-Action1AutomationAction -Name 'Security updates' `
    -ActionType DeployUpdate -Scope MatchingFilters -Filters @($filter) `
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
New-Action1AutomationAction if they need new IDs. Extra source fields are not inherited.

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

## PARAMETERS

### -Actions

Nonempty array of automation actions, usually built with New-Action1AutomationAction. Null entries and malformed actions are rejected. Order and existing action IDs are preserved.

```yaml
Type: Object[]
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

### -RetryMinutes

Positive retry deadline or maintenance window in minutes, serialized as a string.
Required when building a run without Schedule. RunNow timing can also be supplied
through New-Action1AutomationSchedule -RunNow and Schedule.

```yaml
Type: Int32
Parameter Sets: Create
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Schedule

Timing returned by New-Action1AutomationSchedule, or a dictionary or PSCustomObject.
RunNow requires retry_minutes and a valid UTC start_time in yyyy-MM-dd_HH-mm-ss
format, with no settings or settings_timezone fields. The ETP configuration copies
both fields; the default API copies only retry_minutes. Schedule timing for a saved automation
requires retry_minutes, settings, and settings_timezone and excludes start_time.
Mixed timing fields are rejected. Cannot be combined with RetryMinutes or StartTime.
DISABLED prepares timing that prevents execution when the automation is saved.

```yaml
Type: Object
Parameter Sets: CreateSchedule
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -StartTime

ETP configuration start time, converted to UTC and formatted as yyyy-MM-dd_HH-mm-ss.
Rejected for the default API and unavailable for configurations with schedule settings.
Start-Action1Automation replaces this value with the current UTC time when submitting.

```yaml
Type: DateTimeOffset
Parameter Sets: Create
Aliases:

Required: False
Position: Named
Default value: Current UTC time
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
[Get-Action1AutomationEndpoints](Get-Action1AutomationEndpoints.md)
[New-Action1AutomationAction](New-Action1AutomationAction.md)
[New-Action1AutomationActionFilter](New-Action1AutomationActionFilter.md)
[New-Action1AutomationEndpoint](New-Action1AutomationEndpoint.md)
[New-Action1AutomationSchedule](New-Action1AutomationSchedule.md)
[New-Action1Automation](New-Action1Automation.md)
[Start-Action1Automation](Start-Action1Automation.md)
[Update-Action1Automation](Update-Action1Automation.md)
[Get-Action1Automation](Get-Action1Automation.md)
[Set-Action1DefaultOrg](../configuration/Set-Action1DefaultOrg.md)
[Set-Action1Sign](../configuration/Set-Action1Sign.md)
