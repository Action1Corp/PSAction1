---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# New-Action1Automation

## SYNOPSIS

Creates an automation in the current Action1 organization.

## SYNTAX

```
New-Action1Automation [-AutomationConfiguration] <PSObject> [-Endpoints] <PSObject[]> [-Force] [-WhatIf]
 [-Confirm] [<CommonParameters>]
```

## DESCRIPTION

Creates a saved automation from an unsigned configuration and a separate collection
of endpoint or endpoint-group references. The configuration contains the name,
actions, and schedule settings. Build those settings locally with
**New-Action1AutomationSchedule**, then pass them to
**New-Action1AutomationConfiguration -Schedule**.

An automation is the saved resource. Its schedule controls when it runs; an
automation instance represents one running or completed execution. This command
sends POST to `/automations/schedules/{orgId}` using the default organization set
by **Set-Action1DefaultOrg**. The API route and response type AutomationSchedule
refer to the automation resource. **New-Action1AutomationSchedule** only builds
its timing settings locally.

Use Disabled, Once, Weekly, Monthly, or EveryMinutes timing. The configuration
must include retry_minutes, settings, and settings_timezone. RunNow timing and
any start_time field, including null or empty values, are rejected. To run
immediately, build a separate RunNow configuration and submit it with
**Start-Action1Automation**.

Build actions with **New-Action1AutomationDeployUpdateAction** and any action filters with
**New-Action1AutomationActionFilter**. Filters select action content, such as
updates; target references select endpoints. Build targets with
**New-Action1AutomationEndpoint**, or extract them from an existing automation
with **Get-Action1AutomationEndpoints**. To create a copy, extract configuration
with **Get-Action1AutomationConfiguration**, then pass selected actions, a name,
and timing to the configuration builder. A new ETP configuration gets a fresh GUID
and the current default organization; source extension fields are not inherited.
Use **Get-Action1AutomationActions** and **Get-Action1AutomationSchedule** to extract
the source actions and timing separately when rebuilding configuration.

The configured base URI selects the API format. Without ETP, the request combines
configuration fields and endpoints at the root. With ETP, the request contains
configuration and endpoints at the root, signs configuration using credentials
from **Set-Action1Sign**, and attaches signatures. The supplied configuration and
target references are not modified; nested values remain shared. A missing ETP
configuration GUID is generated in the request. Structural signature validation
does not verify cryptographic validity. Invalid configurations, targets, or
signatures prevent submission. Use -ErrorAction Stop for terminating errors.

An empty Endpoints array is accepted only when settings is DISABLED. Enabled
timing requires targets and can execute the configured actions at the scheduled
time. A disabled automation is saved without executing its actions.

The command prompts for confirmation by default. **-WhatIf** skips signing and
the POST request. **-Force** suppresses confirmation while honoring **-WhatIf**.
Getters and builders run before the submission command and are unaffected by its
WhatIf switch.

The examples assume credentials, a region, and a default organization configured
through **Set-Action1Credentials**, **Set-Action1Region**, and
**Set-Action1DefaultOrg**. Configure **Set-Action1Sign** before real ETP submission.
The configuration must match the configured API version and organization.

## EXAMPLES

### Example 1: Build all components and create a disabled automation

```powershell
# Action filter: select the update content for the action.
$filter = New-Action1AutomationActionFilter -Name update_types `
    -Values 'Security Updates' -Operator include
$action = New-Action1AutomationDeployUpdateAction -Name 'Security updates' `
    -Scope MatchingFilters -Filters @($filter) `
    -RebootOptions @{ auto_reboot = 'no' }

# Schedule: build timing settings without creating a remote resource.
$schedule = New-Action1AutomationSchedule -Disabled -RetryMinutes 60

# Endpoint: obtain a real endpoint and build its target reference.
$endpoints = @(Get-Action1Endpoints -Status Connected -ErrorAction Stop)
if ($endpoints.Count -eq 0) {
    Write-Error 'No connected endpoint was returned.'
    return
}
$targets = @(New-Action1AutomationEndpoint -Id $endpoints[0].id -Type Endpoint)

# Configuration: combine the name, actions, and timing; keep targets separate.
$automationName = 'Documentation automation ' + [guid]::NewGuid().ToString('N')
$configuration = New-Action1AutomationConfiguration -Name $automationName `
    -Actions @($action) -Schedule $schedule
$beforeIds = @(Get-Action1Automations -ErrorAction Stop |
    Select-Object -ExpandProperty id)

# Submission: create the automation, prompting for confirmation.
$createResponse = New-Action1Automation -AutomationConfiguration $configuration `
    -Endpoints $targets -ErrorAction Stop

# Discover the saved automation ID; it is separate from configuration.id.
$created = $null
for ($attempt = 1; $attempt -le 6; $attempt++) {
    $matches = @(Get-Action1Automations -ErrorAction Stop | Where-Object {
        $item = Get-Action1AutomationConfiguration -Automation $_
        $_.id -notin $beforeIds -and $item.name -ceq $automationName
    })
    if ($matches.Count -gt 1) {
        Write-Error 'More than one new automation matches.'
        return
    }
    if ($matches.Count -eq 1) { $created = $matches[0]; break }
    if ($attempt -lt 6) { Start-Sleep -Seconds 2 }
}
if ($null -eq $created) {
    Write-Error 'The new automation was not listed in time.'
    return
}
$automationId = [string]$created.id
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$stored = Get-Action1AutomationConfiguration -Automation $automation
$storedTargets = @(Get-Action1AutomationEndpoints -Automation $automation)
```

Builds an action filter, action, schedule, endpoint reference, and configuration,
then creates and reads the automation. DISABLED prevents execution. The extraction
helpers handle both flat and nested response layouts. Capture endpoint output
with `@(...)` so it remains an array for zero, one, or multiple targets.

### Example 2: Preview an automation with a weekly schedule

```powershell
# Reuse the action and targets built in Example 1.
$schedule = New-Action1AutomationSchedule -Weekly -DaysOfWeek Sat,Sun `
    -At '02:00:00' -Timezone LOCALTIME -RetryMinutes 480
$configuration = New-Action1AutomationConfiguration -Name 'Weekend updates' `
    -Actions @($action) -Schedule $schedule
New-Action1Automation -AutomationConfiguration $configuration `
    -Endpoints $targets -WhatIf
```

Previews creation of an automation whose schedule runs at 02:00 in each endpoint's
local timezone on Saturdays and Sundays. Remove WhatIf to submit it. The saved
automation can then produce execution instances according to its schedule.

### Example 3: Create a new configuration from an existing automation and its targets

```powershell
$sourceId = Read-Host 'Source automation ID'
$source = Get-Action1Automation -AutomationId $sourceId -ErrorAction Stop
$stored = Get-Action1AutomationConfiguration -Automation $source
$targets = @(Get-Action1AutomationEndpoints -Automation $source)
$schedule = New-Action1AutomationSchedule -Disabled -RetryMinutes 60
$copy = New-Action1AutomationConfiguration -Name ($stored.name + ' Copy') `
    -Actions $stored.actions -Schedule $schedule
New-Action1Automation -AutomationConfiguration $copy -Endpoints $targets -WhatIf
```

Both extraction helpers reuse one GET response. Actions and target references
come from the source; name and timing are explicit. The builder generates a fresh
ETP configuration identity. Existing action IDs are retained unless actions are
rebuilt. Remove WhatIf to save the disabled copy. See **Start-Action1Automation**
for reusing the same source actions and targets in a separate run-now execution.

### Example 4: Update and remove the automation created in Example 1

```powershell
# Continue with the automation ID discovered in Example 1.
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$configuration = Get-Action1AutomationConfiguration -Automation $automation
$targets = @(Get-Action1AutomationEndpoints -Automation $automation)
if ($configuration.name -cne $automationName) {
    Write-Error 'The selected automation does not match Example 1.'
    return
}
$configuration.name = $automationName + ' Updated'
Update-Action1Automation -AutomationId $automationId `
    -AutomationConfiguration $configuration -Endpoints $targets -ErrorAction Stop

$updated = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$updated | Get-Action1AutomationConfiguration | Format-List
Remove-Action1Automation -AutomationId $automationId -ErrorAction Stop
```

Updates and removes the saved automation, with confirmation before removal.
Update-Action1Automation uses the parameter name AutomationId for the
saved automation ID. The extracted configuration retains its own identity.
For service read-after-write delays, repeat the GET before relying on changed
fields. Use **Stop-Action1AutomationInstance** to stop a running execution.

### Example 5: Create a disabled copy through the pipeline

```powershell
Get-Action1Automations -ErrorAction Stop |
    Select-Object -Index 0 -PipelineVariable automation |
    Get-Action1AutomationConfiguration -ErrorAction Stop |
    ForEach-Object {
        $schedule = New-Action1AutomationSchedule -Disabled -RetryMinutes 60 `
            -ErrorAction Stop
        $copy = New-Action1AutomationConfiguration -Name ($_.name + ' Copy') `
            -Actions $_.actions -Schedule $schedule -ErrorAction Stop
        $targets = @($automation | Get-Action1AutomationEndpoints -ErrorAction Stop)
        New-Action1Automation -AutomationConfiguration $copy -Endpoints $targets -WhatIf
    }
```

PipelineVariable retains the selected automation for target extraction while
its configuration moves through the pipeline. ForEach-Object calls the builder
and submission command with named arguments; neither accepts pipeline input.
The builder generates a fresh ETP configuration identity, while source action
IDs are retained. The new automation uses DISABLED timing and the source targets.
Remove WhatIf to save it. An empty automation list creates no copy.

### Example 6: Extract actions, timing, and targets to preview a disabled copy

```powershell
Get-Action1Automations -ErrorAction Stop |
    Select-Object -Index 0 |
    ForEach-Object {
        $source = $_
        $actions = @($source | Get-Action1AutomationActions -ErrorAction Stop)
        $targets = @($source | Get-Action1AutomationEndpoints -ErrorAction Stop)
        $source | Get-Action1AutomationSchedule -ErrorAction Stop |
            ForEach-Object {
                $_.settings = 'DISABLED'
                $copy = New-Action1AutomationConfiguration -Name 'Maintenance copy' `
                    -Actions $actions -Schedule $_ -ErrorAction Stop
                New-Action1Automation -AutomationConfiguration $copy `
                    -Endpoints $targets -WhatIf
            }
    }
```

All three extractors reuse the selected automation without additional GETs. The
new timing object retains the source retry window and timezone, and its settings
are changed locally to DISABLED. The source remains unchanged. ForEach-Object
supplies explicit arguments to the builder and submission command, which do not
accept pipeline input directly. ETP receives a fresh configuration identity;
existing action IDs are retained. Remove WhatIf to save the disabled copy. An
empty automation list creates no copy.

## PARAMETERS

### -AutomationConfiguration

Specifies configuration fields directly as a PSCustomObject or dictionary, normally
returned by **New-Action1AutomationConfiguration**. Excludes endpoints, signatures,
and the configuration wrapper used in ETP request bodies. The configuration version
and organization must match the request URI. Configure signing credentials with
**Set-Action1Sign** for ETP. Signing changes the newly assembled request and leaves
the supplied configuration unchanged.


```yaml
Type: PSObject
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
null collections, null entries, and malformed references are rejected.

```yaml
Type: PSObject[]
Parameter Sets: (All)
Aliases:

Required: True
Position: 1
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

Shows what would happen if the cmdlet runs without sending the POST request.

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

Returns the API response unchanged. Use **Get-Action1Automations** and
**Get-Action1Automation** to find and inspect the saved automation resource.
The configuration GUID and execution instance IDs have separate roles.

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
[Set-Action1DefaultOrg](../configuration/Set-Action1DefaultOrg.md)
[Set-Action1Sign](../configuration/Set-Action1Sign.md)
[New-Action1AutomationActionFilter](New-Action1AutomationActionFilter.md)
[New-Action1AutomationDeploySoftwareAction](New-Action1AutomationDeploySoftwareAction.md)
[New-Action1AutomationDeployUpdateAction](New-Action1AutomationDeployUpdateAction.md)
[New-Action1AutomationRunScriptAction](New-Action1AutomationRunScriptAction.md)
[New-Action1AutomationRebootAction](New-Action1AutomationRebootAction.md)
[New-Action1AutomationUninstallSoftwareAction](New-Action1AutomationUninstallSoftwareAction.md)
[New-Action1AutomationUpdateRingAction](New-Action1AutomationUpdateRingAction.md)
[New-Action1AutomationEndpoint](New-Action1AutomationEndpoint.md)
[Get-Action1AutomationEndpoints](Get-Action1AutomationEndpoints.md)
[Get-Action1Automation](Get-Action1Automation.md)
[Update-Action1Automation](Update-Action1Automation.md)
[Remove-Action1Automation](Remove-Action1Automation.md)
[Get-Action1Endpoints](../endpoint/Get-Action1Endpoints.md)
[Get-Action1EndpointGroups](../endpointgroup/Get-Action1EndpointGroups.md)
[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
[Get-Action1AutomationActions](Get-Action1AutomationActions.md)
[Get-Action1AutomationSchedule](Get-Action1AutomationSchedule.md)
[Start-Action1Automation](Start-Action1Automation.md)
[Get-Action1AutomationInstances](Get-Action1AutomationInstances.md)
