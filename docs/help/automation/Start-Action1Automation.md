---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Start-Action1Automation

## SYNOPSIS

Starts an automation in the current Action1 organization.

## SYNTAX

```
Start-Action1Automation [-AutomationConfiguration] <Object> [-Endpoints] <Object[]> [-Force] [-WhatIf] [-Confirm] [<CommonParameters>]
```

## DESCRIPTION

Starts an automation by sending a POST request to
`/automations/instances/{orgId}` using the module default organization configured
by **Set-Action1DefaultOrg**.

Supply **AutomationConfiguration** as the configuration object returned by
**New-Action1AutomationConfiguration**, and pass target references separately with
**Endpoints**. Build references with **New-Action1AutomationEndpoint**, or extract
them from a retrieved schedule with **Get-Action1AutomationEndpoints**. Configuration
fields include actions and timing and exclude endpoints, signatures, and a wrapper.

The configured region's base URI determines the request format. Without ETP,
configuration fields and endpoints are combined at the root. For ETP, the command
builds a body with root-level configuration and endpoints, signs only configuration
using the session credentials set by **Set-Action1Sign**, and attaches root-level
signatures before submission. The shared request helper serializes the final body
as JSON. Unsupported API versions fail before signing or submission.

The supplied configuration and endpoint references are not modified. A missing
ETP configuration GUID is generated in the request, which receives one fresh
signature. Nested configuration values remain shared with the supplied object.
Signature validation checks reference and signature fields (alg, iat, kid, value),
not cryptographic validity. Signing failures or invalid signatures prevent the
request. Empty endpoint arrays are accepted only for DISABLED schedules. Null or
malformed endpoint references are rejected before signing. Other service errors
are reported by the request helper.

The command prompts for confirmation before starting an automation.
Use **-WhatIf** to preview the operation without signing or sending the POST
request. Use **-Force** to suppress confirmation prompts while still honoring
**-WhatIf**.

Build from scratch by resolving real endpoint/group IDs and constructing a
filter, action, target, and **New-Action1AutomationConfiguration**. Build from an
existing object by reading one instance and passing it to that builder through
ExistingAutomation. Supply missing actions to the builder and targets to submission and
choose a new configuration GUID and start time for the separate execution.

The unsigned run-now definition is sometimes called an Automation Instance
Definition. An Automation instance itself exists only after submission. Its
execution ID, the ETP configuration GUID, and a schedule resource ID have
different roles. Discover the new instance from completed and active lists using
the baseline IDs and a generated name, read it by that instance ID, then pass the
same ID to **Stop-Action1AutomationInstance**. There is no public instance update or delete
command; starting a revised definition creates a separate run.

The examples use an authenticated session configured for ETP,
a default test organization, and signing credentials configured through
**Set-Action1Credentials**, **Set-Action1Region -ETP**, **Set-Action1DefaultOrg**, and
**Set-Action1Sign**. The definition's API version and organization must match
the submission URI. The security-update action can install matching updates when
started; its `auto_reboot = 'no'` parameter disables automatic reboot. Schedules
in these examples remain `DISABLED`.

## EXAMPLES

### Example 1: Build from scratch, start, discover, read, and stop one run

```powershell
$endpoints = @(Get-Action1Endpoints -Status Connected -ErrorAction Stop)
if ($endpoints.Count -eq 0) { throw 'No connected test endpoint was returned.' }
$target = New-Action1AutomationEndpoint -Id $endpoints[0].id -Type Endpoint

$filter = New-Action1AutomationActionFilter -Name update_types `
    -Values 'Security Updates' -Operator include
$action = New-Action1AutomationAction -Name 'Security updates' `
    -ActionType DeployUpdate -Scope MatchingFilters -Filters @($filter) `
    -RebootOptions @{ auto_reboot = 'no' }

$runName = 'Documentation run ' + [guid]::NewGuid().ToString('N')
$definition = New-Action1AutomationConfiguration -Name $runName `
    -Actions @($action) -RetryMinutes 10 `
    -OrganizationId (Get-Action1DefaultOrgId) `
    -StartTime ([DateTimeOffset]::UtcNow)

# Save both completed and active IDs before submitting the definition.
$beforeIds = @(
    @(Get-Action1AutomationInstances -ErrorAction Stop) +
    @(Get-Action1AutomationInstances -NotCompleted -ErrorAction Stop) |
        Select-Object -ExpandProperty id -Unique
)
$startResponse = Start-Action1Automation -AutomationConfiguration $definition `
    -Force -ErrorAction Stop -Endpoints @($target)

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
    if ($matches.Count -gt 1) { throw 'More than one fresh run matches this name.' }
    if ($matches.Count -eq 1) { $created = $matches[0]; break }
    if ($attempt -lt 6) { Start-Sleep -Seconds 2 }
}
if ($null -eq $created) { throw 'The new run did not appear before the timeout.' }
$instanceId = [string]$created.id
$details = Get-Action1AutomationInstance -AutomationInstanceId $instanceId -ErrorAction Stop
if ($null -eq $details -or $details.id -ne $instanceId) { throw 'Instance read-back failed.' }

$stopResponse = Stop-Action1AutomationInstance -AutomationInstanceId $instanceId `
    -Force -ErrorAction Stop
```

The builder returns an unsigned run-now definition. For ETP, Start signs its final
configuration and submits POST. Bounded list discovery identifies the new instance
even if it completes quickly. Read-back and stop use the discovered instance ID.
The stop response acknowledges the request; it does not delete execution history.

### Example 2: Build from an existing instance and start a separate run

```powershell
$instances = @(
    @(Get-Action1AutomationInstances -ErrorAction Stop) +
    @(Get-Action1AutomationInstances -NotCompleted -ErrorAction Stop) |
        Sort-Object -Property id -Unique
)
if ($instances.Count -eq 0) { throw 'No source instance was returned.' }
$source = Get-Action1AutomationInstance `
    -AutomationInstanceId $instances[0].id -ErrorAction Stop

$runName = 'Documentation cloned run ' + [guid]::NewGuid().ToString('N')
$definition = New-Action1AutomationConfiguration -ExistingAutomation $source `
    -Name $runName -Actions @($action) -RetryMinutes 10 `
    -OrganizationId (Get-Action1DefaultOrgId) `
    -ConfigurationId ([guid]::NewGuid().ToString()) `
    -StartTime ([DateTimeOffset]::UtcNow)

# Save both completed and active IDs before submitting the definition.
$beforeIds = @(
    @(Get-Action1AutomationInstances -ErrorAction Stop) +
    @(Get-Action1AutomationInstances -NotCompleted -ErrorAction Stop) |
        Select-Object -ExpandProperty id -Unique
)
$startResponse = Start-Action1Automation -AutomationConfiguration $definition `
    -Force -ErrorAction Stop -Endpoints @($target)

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
    if ($matches.Count -gt 1) { throw 'More than one fresh run matches this name.' }
    if ($matches.Count -eq 1) { $created = $matches[0]; break }
    if ($attempt -lt 6) { Start-Sleep -Seconds 2 }
}
if ($null -eq $created) { throw 'The new run did not appear before the timeout.' }
$instanceId = [string]$created.id
$details = Get-Action1AutomationInstance -AutomationInstanceId $instanceId -ErrorAction Stop
if ($null -eq $details -or $details.id -ne $instanceId) { throw 'Instance read-back failed.' }

$stopResponse = Stop-Action1AutomationInstance -AutomationInstanceId $instanceId `
    -Force -ErrorAction Stop
```

Uses the freshly built `$action` and real `$target` from Example 1 to supplement or
replace source collections. It explicitly replaces configuration identity and start
time. This creates a new execution; it does not update the original instance.
When the source has usable actions, Actions can be omitted from the configuration builder. Pass Endpoints separately to submission.

### Example 3: Load a saved definition, rebuild it, and preview submission

```powershell
$saved = Get-Content -LiteralPath '.\AutomationConfiguration.json' -Raw | ConvertFrom-Json
$definition = New-Action1AutomationConfiguration -ExistingAutomation $saved `
    -Name ('Preview run ' + [guid]::NewGuid().ToString('N')) `
    -ConfigurationId ([guid]::NewGuid().ToString()) `
    -StartTime ([DateTimeOffset]::UtcNow)
Start-Action1Automation -AutomationConfiguration $definition -Force -WhatIf -Endpoints @($target)
```

The file must contain configuration for the configured organization. The separate target reference comes from Example 1.
The builder returns an unsigned object. WhatIf skips signing and submission,
including when Force is present; it does not skip the earlier file read or builder.

## PARAMETERS

### -AutomationConfiguration

Specifies configuration fields directly as a dictionary or PSCustomObject, normally
returned by **New-Action1AutomationConfiguration**. Excludes endpoints, signatures,
and the configuration wrapper used in ETP request bodies. The configuration version
and organization must match the request URI. Configure signing credentials with
**Set-Action1Sign** for ETP. Signing changes the newly assembled request and leaves
the supplied configuration unchanged.
```yaml
Type: Object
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

The complete array of endpoint and endpoint-group references, built with
**New-Action1AutomationEndpoint** or extracted with
**Get-Action1AutomationEndpoints**. Pass the collection separately from
AutomationConfiguration. An empty array is accepted only for a DISABLED schedule;
null collections, null entries, and malformed references are rejected. For an
update, this is the complete replacement target collection.

```yaml
Type: Object[]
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

Returns the Action1 API submission response without changing its properties.
The response shape depends on the service. Use the completed/active list
difference and detail getter shown above to obtain the new instance resource
ID rather than assuming a response ID is that execution ID.

## NOTES

Requires the default Action1 organization to be configured with
**Set-Action1DefaultOrg**. The request URL uses that default organization.

The command reports an error if the request helper returns a null response.

## RELATED LINKS

[Get-Action1AutomationInstances](Get-Action1AutomationInstances.md)
[New-Action1AutomationConfiguration](New-Action1AutomationConfiguration.md)
[Get-Action1AutomationInstance](Get-Action1AutomationInstance.md)
[New-Action1Automation](New-Action1Automation.md)
[Set-Action1DefaultOrg](../configuration/Set-Action1DefaultOrg.md)
[Set-Action1Sign](../configuration/Set-Action1Sign.md)
[New-Action1AutomationActionFilter](New-Action1AutomationActionFilter.md)
[New-Action1AutomationAction](New-Action1AutomationAction.md)
[New-Action1AutomationEndpoint](New-Action1AutomationEndpoint.md)
[Get-Action1AutomationEndpoints](Get-Action1AutomationEndpoints.md)
[Stop-Action1AutomationInstance](Stop-Action1AutomationInstance.md)
[Get-Action1Endpoints](../endpoint/Get-Action1Endpoints.md)
[Get-Action1EndpointGroups](../endpointgroup/Get-Action1EndpointGroups.md)
