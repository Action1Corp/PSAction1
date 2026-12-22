---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Start-Action1Automation

## SYNOPSIS

Runs an automation immediately, creating an automation instance in the current organization.

## SYNTAX

```
Start-Action1Automation [-AutomationConfiguration] <PSCustomObject> [-Endpoints] <PSCustomObject[]> [-Force] [-WhatIf]
 [-Confirm] [<CommonParameters>]
```

## DESCRIPTION

Submits an automation configuration for a one-time run-now execution by sending
POST to `/automations/instances/{orgId}` using the default organization configured
by **Set-Action1DefaultOrg**. The resulting automation instance represents the
running or completed execution. Supply configuration and targets; this command
has no automation ID parameter and does not look up a saved automation.

Build an action filter with **New-Action1AutomationActionFilter**, an action with
**New-Action1AutomationDeployUpdateAction**, RunNow timing with
**New-Action1AutomationSchedule -RunNow**, and configuration with
**New-Action1AutomationConfiguration**. Build target references separately with
**New-Action1AutomationEndpoint**. To reuse a saved automation, retrieve it with
**Get-Action1Automation**, extract its configuration with
**Get-Action1AutomationConfiguration** and targets with
**Get-Action1AutomationEndpoints**, and pass them directly to this command.

Every submission is converted to RunNow timing. After confirmation, the command
copies the configuration, removes settings and settings_timezone if present, and
sets start_time to the current UTC time in yyyy-MM-dd_HH-mm-ss format. An existing
start_time is always replaced, including past, future, null, or malformed values.
This applies to both the default API and ETP. Retry settings, actions, configuration
identity, and other configuration fields are retained. The converted configuration
is validated before signing or submission. At least one endpoint or endpoint-group
reference is required.

The configured base URI selects the API format. Without ETP, configuration fields
and endpoints are combined at the root. With ETP, the request has configuration
and endpoints at the root; configuration is signed using credentials configured
through **Set-Action1Sign**, and root-level signatures are attached. A missing
ETP configuration GUID is generated in the request. The supplied configuration
and targets are not modified; nested values remain shared. Invalid configuration,
targets, or signatures prevent submission. Signature validation checks structure,
not cryptographic validity. Use -ErrorAction Stop for terminating errors.

The command prompts for confirmation by default. **-WhatIf** skips signing and
the POST request. **-Force** suppresses confirmation while honoring **-WhatIf**.
Earlier getters and builders still run. Once submitted, actions can execute on
the targets; auto_reboot = 'no' in the update example disables automatic reboot.

Use **Get-Action1AutomationInstances** for completed instances and its
**-NotCompleted** switch for active or pending instances. An instance resource ID,
a saved automation ID, and an ETP configuration GUID have separate roles. Use
instance IDs with **Get-Action1AutomationInstance**,
**Get-Action1AutomationInstanceEndpointsResults**,
**Get-Action1AutomationInstanceEndpointDetails**, and
**Stop-Action1AutomationInstance**.

The examples assume credentials, a region, and a default organization configured
through **Set-Action1Credentials**, **Set-Action1Region**, and
**Set-Action1DefaultOrg**. Configure **Set-Action1Sign** before real ETP submission.
Configuration must match the configured API version and organization.

## EXAMPLES

### Example 1: Build all components and run an automation now

```powershell
$filter = New-Action1AutomationActionFilter -Name update_types `
    -Values 'Security Updates' -Operator include
$action = New-Action1AutomationDeployUpdateAction -Name 'Security updates' `
    -Scope MatchingFilters -Filters @($filter) `
    -RebootOptions @{ auto_reboot = 'no' }

$endpoints = @(Get-Action1Endpoints -Status Connected -ErrorAction Stop)
if ($endpoints.Count -eq 0) {
    Write-Error 'No connected endpoint was returned.'
    return
}
$targets = @(New-Action1AutomationEndpoint -Id $endpoints[0].id -Type Endpoint)
$runName = 'Documentation run ' + [guid]::NewGuid().ToString('N')

# Capture completed and active instance IDs before starting.
$beforeIds = @(
    @(Get-Action1AutomationInstances -ErrorAction Stop) +
    @(Get-Action1AutomationInstances -NotCompleted -ErrorAction Stop) |
        Select-Object -ExpandProperty id -Unique
)

# Start-Action1Automation refreshes start_time when execution is confirmed.
$schedule = New-Action1AutomationSchedule -RunNow -RetryMinutes 60
$configuration = New-Action1AutomationConfiguration -Name $runName `
    -Actions @($action) -Schedule $schedule
$startResponse = Start-Action1Automation -AutomationConfiguration $configuration `
    -Endpoints $targets -ErrorAction Stop
```

Creates the filter, action, endpoint reference, RunNow timing, and configuration,
then prompts before starting execution. Matching security updates can be installed
on the selected endpoint. Use WhatIf on Start-Action1Automation to preview the
submission. This creates a separate execution instance without saving an automation.

### Example 2: Run saved automation actions on its stored targets

```powershell
$automationId = Read-Host 'Source automation ID'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$stored = Get-Action1AutomationConfiguration -Automation $automation
$targets = @(Get-Action1AutomationEndpoints -Automation $automation)
if ($targets.Count -eq 0) {
    Write-Error 'RunNow requires at least one target.'
    return
}
Start-Action1Automation -AutomationConfiguration $stored `
    -Endpoints $targets -WhatIf
```

Extracts configuration and endpoint references from one saved automation response.
Remove WhatIf to submit its configuration with fresh RunNow timing. The request
retains the stored configuration identity, actions, retry_minutes, and extension
fields; the local stored object keeps its original schedule fields.

### Example 3: Find the execution started in Example 1 and inspect its results

```powershell
# Continue with $beforeIds and the unique $runName from Example 1.
$created = $null
for ($attempt = 1; $attempt -le 6; $attempt++) {
    $instances = @(
        @(Get-Action1AutomationInstances -ErrorAction Stop) +
        @(Get-Action1AutomationInstances -NotCompleted -ErrorAction Stop) |
            Sort-Object -Property id -Unique
    )
    $matches = @($instances | Where-Object {
        $itemName = if ($_.configuration.name) { $_.configuration.name } else { $_.name }
        $_.id -notin $beforeIds -and $itemName -ceq $runName
    })
    if ($matches.Count -gt 1) {
        Write-Error 'More than one new instance matches.'
        return
    }
    if ($matches.Count -eq 1) { $created = $matches[0]; break }
    if ($attempt -lt 6) { Start-Sleep -Seconds 2 }
}
if ($null -eq $created) {
    Write-Error 'The new instance was not listed in time.'
    return
}
$instanceId = [string]$created.id
$instance = Get-Action1AutomationInstance -AutomationInstanceId $instanceId `
    -ErrorAction Stop
$results = @(Get-Action1AutomationInstanceEndpointsResults `
    -AutomationInstanceId $instanceId -ErrorAction Stop)
```

Checks both lists because a run may complete quickly. The instance ID comes from
the newly listed execution. The API submission response is returned unchanged;
do not assume its id is an execution ID. Results can change while a run proceeds.
Use **Stop-Action1AutomationInstance** with this instance ID to request that an
active run stop. Completed actions are not undone.

### Example 4: Load a saved configuration file and preview immediate execution

```powershell
$saved = Get-Content -LiteralPath '.\AutomationConfiguration.json' -Raw | ConvertFrom-Json
$endpointId = Read-Host 'Target endpoint GUID'
$targets = @(New-Action1AutomationEndpoint -Id $endpointId -Type Endpoint)
Start-Action1Automation -AutomationConfiguration $saved `
    -Endpoints $targets -Force -WhatIf
```

The file contains configuration fields, such as output saved from
Get-Action1AutomationConfiguration with ConvertTo-Json -Depth 20. On submission,
Start-Action1Automation replaces any stored timing with the current UTC start_time
and removes schedule settings. WhatIf skips conversion, signing, and execution
even with Force.

### Example 5: Preview running the first saved automation through the pipeline

```powershell
Get-Action1Automations -ErrorAction Stop |
    Select-Object -Index 0 -PipelineVariable automation |
    Get-Action1AutomationConfiguration -ErrorAction Stop |
    ForEach-Object {
        $targets = @($automation | Get-Action1AutomationEndpoints -ErrorAction Stop)
        if ($targets.Count -eq 0) { throw 'RunNow requires at least one target.' }
        Start-Action1Automation -AutomationConfiguration $_ -Endpoints $targets -WhatIf
    }
```

PipelineVariable retains the source automation while its configuration passes
to ForEach-Object. Start-Action1Automation takes explicit configuration and
target arguments and does not accept pipeline input. Remove WhatIf to run its
actions on the stored targets in a separate execution instance. Submission
converts the stored schedule settings to RunNow with the current UTC start time;
the saved automation keeps its schedule. An empty list starts no execution.

## PARAMETERS

### -AutomationConfiguration

Specifies configuration fields directly as a PSCustomObject or dictionary, normally
returned by **New-Action1AutomationConfiguration** or
**Get-Action1AutomationConfiguration**. Excludes endpoints, signatures,
and the configuration wrapper used in ETP request bodies. Accepts saved schedule
settings or RunNow timing. The command removes settings and settings_timezone and
sets or replaces start_time with the current UTC time before validation and signing.
The remaining configuration fields must be valid for RunNow. The API version
and organization must match the request URI. Configure signing credentials with
**Set-Action1Sign** for ETP. Signing changes the newly assembled request and leaves
the supplied configuration unchanged.


```yaml
Type: PSCustomObject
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
AutomationConfiguration. Dictionary entries are also supported. At least one target is required. Empty or null collections,
null entries, and malformed references are rejected.

```yaml
Type: PSCustomObject[]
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

Returns the API submission response unchanged. Use the completed and active
instance lists and **Get-Action1AutomationInstance** to locate the resulting
execution. The response shape depends on the service.

## NOTES

Invalid configurations produce an error and stop submission. Enable detailed
validation diagnostics with `Set-Action1Debug -Enabled $true`; use
`-ErrorAction Stop` to make the reported error terminating.

Known configuration and nested action fields are checked for their JSON types
before signing or submission. retry_minutes, package versions, and script
argument values must be strings; installation delays and reboot timeouts must be
integers. Invalid types stop submission with an error.

Requires the default Action1 organization to be configured with
**Set-Action1DefaultOrg**. The request URL uses that default organization.

The command reports an error if the request helper returns a null response.

## RELATED LINKS

[Get-Action1AutomationInstances](Get-Action1AutomationInstances.md)
[New-Action1AutomationConfiguration](New-Action1AutomationConfiguration.md)
[New-Action1AutomationSchedule](New-Action1AutomationSchedule.md)
[Get-Action1AutomationInstance](Get-Action1AutomationInstance.md)
[New-Action1Automation](New-Action1Automation.md)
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
[Stop-Action1AutomationInstance](Stop-Action1AutomationInstance.md)
[Get-Action1Endpoints](../endpoint/Get-Action1Endpoints.md)
[Get-Action1EndpointGroups](../endpointgroup/Get-Action1EndpointGroups.md)
[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
