---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Update-Action1Automation

## SYNOPSIS

Updates a saved automation in the current Action1 organization.

## SYNTAX

```
Update-Action1Automation [-AutomationId] <String> [[-AutomationConfiguration] <PSCustomObject>] [-Endpoints] <PSCustomObject[]>
 [-Force] [-WhatIf] [-Confirm] [<CommonParameters>]
```

## DESCRIPTION

Updates an automation by sending PATCH to
`/automations/schedules/{orgId}/{automationId}` using the default organization
configured by **Set-Action1DefaultOrg**. **AutomationId** supplies the
saved automation resource ID in this command. Retrieve it with
**Get-Action1Automations** or **Get-Action1Automation**. A running or completed
execution has a separate instance ID.

Supply the complete **AutomationConfiguration** and **Endpoints** collection.
The command does not fetch or merge stored fields. Extract existing values with
**Get-Action1AutomationConfiguration** and **Get-Action1AutomationEndpoints**.
The configuration holds the name, actions, and schedule settings; targets remain
separate. Editing an extracted configuration retains its identity and extension
fields. Nested objects remain shared with the source, so scalar edits are the
simplest way to preserve unrelated stored content.

To replace the configuration, build filters, actions, and timing with
**New-Action1AutomationActionFilter**, **New-Action1AutomationDeployUpdateAction**, and
**New-Action1AutomationSchedule**, then call **New-Action1AutomationConfiguration**.
For ETP updates, explicitly restore the stored configuration.id to the newly built
configuration. That ID belongs to the signed configuration; the automation ID
belongs in the request path. A fresh build does not inherit omitted fields.

Timing must contain retry_minutes, settings, and settings_timezone. Disabled,
Once, Weekly, Monthly, and EveryMinutes timing are supported. RunNow timing and
any start_time field are rejected. An empty Endpoints array is allowed only with
DISABLED settings. Changing an automation's schedule controls future executions.
Use **Stop-Action1AutomationInstance** to request that a running execution stop.

The configured base URI selects the request format. Without ETP, configuration
and endpoints are combined at the root. With ETP, configuration and endpoints
are root-level properties, configuration is signed using **Set-Action1Sign**
credentials, and root-level signatures are attached. A missing ETP configuration
GUID is generated in the request. Supplied objects are not modified; nested
values remain shared. Invalid configuration, targets, or signatures prevent
submission. Signature validation checks structure, not cryptographic validity.
Use -ErrorAction Stop for terminating errors.

**-WhatIf** skips signing and PATCH. **-Confirm** requests confirmation;
**-Force** suppresses confirmation while honoring **-WhatIf**. Earlier reads and
builders still run. The configuration must match the configured API version and
default organization. Configure signing credentials before real ETP submission.
See **New-Action1Automation** for the complete construction and creation workflow.

This command takes explicit configuration and target arguments and does not
accept pipeline input. Use ForEach-Object to edit a piped configuration and call
this command for each selected automation. Retain the source automation's id
for AutomationId; an ETP configuration.id identifies a different object.

## EXAMPLES

### Example 1: Rename an automation and replace its schedule settings

```powershell
$automationId = Read-Host 'Automation ID to update'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$configuration = Get-Action1AutomationConfiguration -Automation $automation
$targets = @(Get-Action1AutomationEndpoints -Automation $automation)

$schedule = New-Action1AutomationSchedule -Disabled -RetryMinutes 120
$configuration.name = $configuration.name + ' Updated'
$configuration.retry_minutes = $schedule.retry_minutes
$configuration.settings = $schedule.settings
$configuration.settings_timezone = $schedule.settings_timezone
Update-Action1Automation -AutomationId $automationId `
    -AutomationConfiguration $configuration -Endpoints $targets -WhatIf
```

Retains configuration identity, actions, and stored targets. Assign all three
timing properties to replace the schedule settings. Remove WhatIf to update the
automation. The parameter AutomationId receives its saved automation ID.

### Example 2: Build a complete replacement configuration

```powershell
$automationId = Read-Host 'Automation ID to update'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$stored = Get-Action1AutomationConfiguration -Automation $automation
$targets = @(Get-Action1AutomationEndpoints -Automation $automation)

$filter = New-Action1AutomationActionFilter -Name update_types `
    -Values 'Security Updates' -Operator include
$action = New-Action1AutomationDeployUpdateAction -Name 'Security updates' `
    -Scope MatchingFilters -Filters @($filter) `
    -RebootOptions @{ auto_reboot = 'no' }
$schedule = New-Action1AutomationSchedule -Disabled -RetryMinutes 60
$replacement = New-Action1AutomationConfiguration -Name ($stored.name + ' Rebuilt') `
    -Actions @($action) -Schedule $schedule
if ($replacement.PSObject.Properties.Name -contains 'id') {
    $replacement.id = $stored.id
}
Update-Action1Automation -AutomationId $automationId `
    -AutomationConfiguration $replacement -Endpoints $targets -WhatIf
```

Builds new actions and schedule settings, reuses the full target collection, and
restores the stored ETP configuration identity. The default API builder has no
configuration id property to replace. This is a complete replacement; extension
fields from the source are not inherited.

### Example 3: Submit an update and read the automation again

```powershell
# Continue with the configuration and targets from Example 1.
$response = Update-Action1Automation -AutomationId $automationId `
    -AutomationConfiguration $configuration -Endpoints $targets -Confirm `
    -ErrorAction Stop
$updated = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$updated | Get-Action1AutomationConfiguration | Format-List
$updated | Get-Action1AutomationEndpoints
```

Requests confirmation, submits the configuration and target collection, and
reads the automation. Allow for service read-after-write delays when checking
changed fields. Reading configuration and targets separately works with both
flat and nested API responses.

### Example 4: Rename the first automation through the pipeline

```powershell
Get-Action1Automations -ErrorAction Stop |
    Select-Object -Index 0 -PipelineVariable automation |
    Get-Action1AutomationConfiguration -ErrorAction Stop |
    ForEach-Object {
        $_.name = $_.name + ' Updated'
        $targets = @($automation | Get-Action1AutomationEndpoints -ErrorAction Stop)
        Update-Action1Automation -AutomationId $automation.id `
            -AutomationConfiguration $_ -Endpoints $targets -WhatIf
    }
```

PipelineVariable on Select-Object keeps the selected source automation in
`$automation` while `$_` holds its extracted configuration. The update uses the
source resource ID, the edited configuration, and the complete stored target
collection. Both extraction helpers work locally with flat and nested responses.
WhatIf previews the PATCH; remove it to submit the rename. Select a specific
automation with Where-Object instead of Index 0 when needed. If the list is
empty, the ForEach-Object block does not run.

### Example 5: Change the retry window for matching automations through the pipeline

```powershell
Get-Action1Automations -ErrorAction Stop |
    Where-Object {
        ($_ | Get-Action1AutomationConfiguration -ErrorAction Stop).name -like 'Lab -*'
    } |
    ForEach-Object {
        $configuration = $_ | Get-Action1AutomationConfiguration -ErrorAction Stop
        $configuration.retry_minutes = '120'
        $targets = @($_ | Get-Action1AutomationEndpoints -ErrorAction Stop)
        Update-Action1Automation -AutomationId $_.id `
            -AutomationConfiguration $configuration -Endpoints $targets -WhatIf
    }
```

Previews a separate update for each automation whose configuration name starts
with 'Lab -'. retry_minutes must remain a string. Each update retains its own
configuration identity, actions, schedule settings, and target collection.
Extraction in Where-Object and ForEach-Object makes no additional GET requests.
Remove WhatIf to submit the updates; multiple submissions are separate requests
and earlier successful updates remain if a later request fails.

## PARAMETERS

### -AutomationConfiguration

Specifies configuration fields directly as a PSCustomObject or dictionary, normally
returned by **New-Action1AutomationConfiguration**. Excludes endpoints, signatures,
and the configuration wrapper used in ETP request bodies. The configuration version
and organization must match the request URI. Configure signing credentials with
**Set-Action1Sign** for ETP. Signing changes the newly assembled request and leaves
the supplied configuration unchanged.


```yaml
Type: PSCustomObject
Parameter Sets: (All)
Aliases:

Required: False
Position: 1
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -AutomationId

Specifies the ID of the saved automation to update. This value supplies the
`{automationId}` path segment. The value cannot be null or empty.

```yaml
Type: String
Parameter Sets: (All)
Aliases:

Required: True
Position: 0
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Confirm

Prompts you for confirmation before running the cmdlet.

```yaml
Type: SwitchParameter
Parameter Sets: (All)
Aliases: cf

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Endpoints

The complete PSCustomObject array of endpoint and endpoint-group references, built with
**New-Action1AutomationEndpoint** or extracted with
**Get-Action1AutomationEndpoints**. Pass the collection separately from
AutomationConfiguration. Dictionary entries are also supported. An empty array is accepted only for an automation with DISABLED timing;
null collections, null entries, and malformed references are rejected. For an
update, this is the complete replacement target collection.

```yaml
Type: PSCustomObject[]
Parameter Sets: (All)
Aliases:

Required: True
Position: 2
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Force

Suppresses confirmation prompts. This parameter does not override **-WhatIf**.

```yaml
Type: SwitchParameter
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: False
Accept pipeline input: False
Accept wildcard characters: False
```

### -WhatIf

Shows what would happen if the cmdlet runs without sending the PATCH request.

```yaml
Type: SwitchParameter
Parameter Sets: (All)
Aliases: wi

Required: False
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

Returns the Action1 API response for the updated automation without
changing its properties.

## NOTES

Invalid configurations produce an error and stop submission. Enable detailed
validation diagnostics with `Set-Action1Debug -Enabled $true`; use
`-ErrorAction Stop` to make the reported error terminating.

Known configuration and nested action fields are checked for their JSON types
before signing or submission. Timing fields, package versions, and script
argument values must be strings; installation delays and reboot timeouts must be
integers. Invalid types stop submission with an error.

Requires the default Action1 organization to be configured with
**Set-Action1DefaultOrg**. The request URL uses that default organization.

The command reports an error if the request helper returns a null response.

## RELATED LINKS

[New-Action1AutomationSchedule](New-Action1AutomationSchedule.md)
[New-Action1AutomationConfiguration](New-Action1AutomationConfiguration.md)
[Get-Action1Automations](Get-Action1Automations.md)
[New-Action1Automation](New-Action1Automation.md)
[Set-Action1DefaultOrg](../configuration/Set-Action1DefaultOrg.md)
[Set-Action1Sign](../configuration/Set-Action1Sign.md)
[Get-Action1Automation](Get-Action1Automation.md)
[New-Action1AutomationActionFilter](New-Action1AutomationActionFilter.md)
[New-Action1AutomationDeploySoftwareAction](New-Action1AutomationDeploySoftwareAction.md)
[New-Action1AutomationDeployUpdateAction](New-Action1AutomationDeployUpdateAction.md)
[New-Action1AutomationRunScriptAction](New-Action1AutomationRunScriptAction.md)
[New-Action1AutomationRebootAction](New-Action1AutomationRebootAction.md)
[New-Action1AutomationUninstallSoftwareAction](New-Action1AutomationUninstallSoftwareAction.md)
[New-Action1AutomationUpdateRingAction](New-Action1AutomationUpdateRingAction.md)
[New-Action1AutomationEndpoint](New-Action1AutomationEndpoint.md)
[Get-Action1AutomationEndpoints](Get-Action1AutomationEndpoints.md)
[Remove-Action1Automation](Remove-Action1Automation.md)
[Get-Action1Endpoints](../endpoint/Get-Action1Endpoints.md)
[Get-Action1EndpointGroups](../endpointgroup/Get-Action1EndpointGroups.md)
[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
