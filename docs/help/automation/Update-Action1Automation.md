---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Update-Action1Automation

## SYNOPSIS

Updates an automation schedule in the current Action1 organization.

## SYNTAX

```
Update-Action1Automation [-AutomationInstanceId] <String> [[-AutomationConfiguration] <Object>] [-Endpoints] <Object[]> [-Force]
 [-WhatIf] [-Confirm] [<CommonParameters>]
```

## DESCRIPTION

Updates an automation schedule by sending a PATCH request to
`/automations/schedules/{orgId}/{automationId}` using the module default
organization configured by **Set-Action1DefaultOrg**. The
**AutomationInstanceId** parameter supplies the `{automationId}` path segment
and identifies the schedule to update.

Supply **AutomationConfiguration** as the configuration object returned by
**New-Action1AutomationConfiguration**, and pass target references separately with
**Endpoints**. Build references with **New-Action1AutomationEndpoint**, or extract
them from a retrieved schedule with **Get-Action1AutomationEndpoints**. Configuration
fields include actions and timing and exclude endpoints, signatures, and a wrapper.

Configuration must contain valid stored schedule timing: retry_minutes, settings,
and settings_timezone. Build it with **New-Action1AutomationSchedule** using
Disabled, Once, Weekly, Monthly, or EveryMinutes and pass it through
**New-Action1AutomationConfiguration -Schedule**. RunNow configurations and any
start_time field, including null or empty values, are rejected. Invalid
configurations produce Write-Error and stop before signing or submission.
Use -ErrorAction Stop for a terminating error.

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

Use **-WhatIf** to preview the operation without signing or sending the PATCH
request. Use **-Confirm** to request confirmation or **-Force** to suppress
confirmation prompts while still honoring **-WhatIf**.

The command sends the supplied configuration and complete target collection.
It does not fetch or merge existing schedule fields. Retrieve configuration with
**Get-Action1AutomationConfiguration**, edit properties manually, and extract
endpoints separately when reusing stored values.

Alternatively, build a complete replacement with **New-Action1AutomationConfiguration**
and explicitly assign its id from the stored ETP configuration. A fresh build uses
the configured default organization and does not inherit unspecified fields.
Keep `configuration.id` for the signed body and the schedule resource ID for
AutomationInstanceId in the request path; use the corresponding list/detail
getters to obtain both rather than treating an instance execution ID as either.

Verify changes with both **Get-Action1Automations** and
**Get-Action1Automation**, allowing bounded read-after-write delay.
The complete create/update/remove examples are in **New-Action1Automation**.
This command updates a schedule definition, not an already running instance.

The examples use an authenticated session configured for ETP,
a default test organization, and signing credentials configured through
**Set-Action1Credentials**, **Set-Action1Region -ETP**, **Set-Action1DefaultOrg**, and
**Set-Action1Sign**. The definition's API version and organization must match
the submission URI. The security-update action can install matching updates when
started; its `auto_reboot = 'no'` parameter disables automatic reboot. Schedules
in these examples remain `DISABLED`.

## EXAMPLES

### Example 1: Update a test schedule using its existing object

```powershell
# Supply the resource ID of a test schedule you intend to update.
$scheduleId = Read-Host 'Test schedule resource ID'
$details = Get-Action1Automation -AutomationId $scheduleId -ErrorAction Stop
if ($null -eq $details) { throw 'The selected schedule was not returned.' }
$scheduleName = $details.configuration.name
$configurationId = [string]$details.configuration.id

# Retrieve the stored configuration and assign replacement scalar fields explicitly.
$updateDefinition = Get-Action1AutomationConfiguration -Automation $details
$updateDefinition.name = "$scheduleName Updated"
$timing = New-Action1AutomationSchedule -Disabled -RetryMinutes 11
$updateDefinition.retry_minutes = $timing.retry_minutes
$updateDefinition.settings = $timing.settings
$updateDefinition.settings_timezone = $timing.settings_timezone

$updateResponse = Update-Action1Automation -AutomationInstanceId $scheduleId `
    -AutomationConfiguration $updateDefinition -Force -ErrorAction Stop -Endpoints @(Get-Action1AutomationEndpoints -Automation $details)

$verified = $false
for ($attempt = 1; $attempt -le 6; $attempt++) {
    $schedules = @(Get-Action1Automations -ErrorAction Stop)
    $listed = @($schedules | Where-Object {
        $_.id -eq $scheduleId -and $_.configuration.name -ceq "$scheduleName Updated"
    })
    $updated = Get-Action1Automation `
        -AutomationId $scheduleId -ErrorAction Stop
    if ($listed.Count -eq 1 -and $null -ne $updated -and
        $updated.configuration.id -eq $configurationId -and
        $updated.configuration.name -ceq "$scheduleName Updated" -and
        [string]$updated.configuration.retry_minutes -eq '11' -and
        $updated.configuration.settings -ceq 'DISABLED' -and
        $updated.configuration.settings_timezone -ceq 'UTC') {
        $verified = $true
        break
    }
    if ($attempt -lt 6) { Start-Sleep -Seconds 2 }
}
if (-not $verified) { throw 'Updated schedule fields did not read back before the timeout.' }
```

Reads the full object, rebuilds the unsigned definition with scalar overrides,
and submits PATCH. Actions and configuration identity are inherited; targets are extracted separately.
The schedule stays disabled. Bounded list and detail reads verify the update.
The complete **New-Action1Automation** examples create a disposable schedule
first and remove it afterward.

### Example 2: Replace the definition using builders from scratch

```powershell
$endpoints = @(Get-Action1Endpoints -Status Connected -ErrorAction Stop)
if ($endpoints.Count -eq 0) { throw 'No connected test endpoint was returned.' }
$target = New-Action1AutomationEndpoint -Id $endpoints[0].id -Type Endpoint

$filter = New-Action1AutomationActionFilter -Name update_types `
    -Values 'Security Updates' -Operator include
$action = New-Action1AutomationAction -Name 'Security updates' `
    -ActionType DeployUpdate -Scope MatchingFilters -Filters @($filter) `
    -RebootOptions @{ auto_reboot = 'no' }

# Supply the resource ID of the test schedule whose full definition will be replaced.
$scheduleId = Read-Host 'Test schedule resource ID'
$details = Get-Action1Automation -AutomationId $scheduleId -ErrorAction Stop
if ($null -eq $details) { throw 'The selected schedule was not returned.' }
$scheduleName = $details.configuration.name
$configurationId = [string]$details.configuration.id

# Rebuild with CreateSchedule parameters; retain the stored configuration identity.
$updateDefinition = New-Action1AutomationConfiguration `
    -Name "$scheduleName Updated" -Actions @($action) `
    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 11)
$updateDefinition.id = $configurationId

$updateResponse = Update-Action1Automation -AutomationInstanceId $scheduleId `
    -AutomationConfiguration $updateDefinition -Force -ErrorAction Stop -Endpoints @($target)

$verified = $false
for ($attempt = 1; $attempt -le 6; $attempt++) {
    $schedules = @(Get-Action1Automations -ErrorAction Stop)
    $listed = @($schedules | Where-Object {
        $_.id -eq $scheduleId -and $_.configuration.name -ceq "$scheduleName Updated"
    })
    $updated = Get-Action1Automation `
        -AutomationId $scheduleId -ErrorAction Stop
    if ($listed.Count -eq 1 -and $null -ne $updated -and
        $updated.configuration.id -eq $configurationId -and
        $updated.configuration.name -ceq "$scheduleName Updated" -and
        [string]$updated.configuration.retry_minutes -eq '11' -and
        $updated.configuration.settings -ceq 'DISABLED' -and
        $updated.configuration.settings_timezone -ceq 'UTC') {
        $verified = $true
        break
    }
    if ($attempt -lt 6) { Start-Sleep -Seconds 2 }
}
if (-not $verified) { throw 'Updated schedule fields did not read back before the timeout.' }
```

Builds a new filter, action, and real target, then uses the CreateSchedule parameter set for
the replacement body. Retaining the stored configuration GUID is explicit. This is
a full definition, not a sparse merge: fields and collections not supplied by this
flow are not inherited from the selected schedule.

### Example 3: Rebuild a saved schedule definition and preview an update

```powershell
$saved = Get-Content -LiteralPath '.\AutomationConfiguration.json' -Raw | ConvertFrom-Json
$scheduleId = Read-Host 'Test schedule resource ID'
$current = Get-Action1Automation -AutomationId $scheduleId -ErrorAction Stop
if ($null -eq $current) { throw 'The selected schedule was not returned.' }
$stored = Get-Action1AutomationConfiguration -Automation $current
$updateDefinition = New-Action1AutomationConfiguration -Name $saved.name `
    -Actions $saved.actions `
    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 10)
$updateDefinition.id = $stored.id
Update-Action1Automation -AutomationInstanceId $scheduleId `
    -AutomationConfiguration $updateDefinition -Force -WhatIf -Endpoints @(Get-Action1AutomationEndpoints -Automation $current)
```

Uses the stored resource identity and the saved definition content. WhatIf skips
signing and PATCH but does not skip the preceding file read, GET, or builder calls.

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

Required: False
Position: 1
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -AutomationInstanceId

Specifies the ID of the automation schedule to update. Despite the parameter
name, this value identifies the schedule and supplies the `{automationId}` path
segment. The value cannot be null or empty.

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

Returns the Action1 API response for the updated automation schedule without
changing its properties.

## NOTES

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
[New-Action1AutomationAction](New-Action1AutomationAction.md)
[New-Action1AutomationEndpoint](New-Action1AutomationEndpoint.md)
[Get-Action1AutomationEndpoints](Get-Action1AutomationEndpoints.md)
[Remove-Action1Automation](Remove-Action1Automation.md)
[Get-Action1Endpoints](../endpoint/Get-Action1Endpoints.md)
[Get-Action1EndpointGroups](../endpointgroup/Get-Action1EndpointGroups.md)
[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
