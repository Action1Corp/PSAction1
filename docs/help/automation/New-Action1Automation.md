---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# New-Action1Automation

## SYNOPSIS

Creates an automation schedule in the current Action1 organization.

## SYNTAX

```
New-Action1Automation [-AutomationConfiguration] <Object> [-Endpoints] <Object[]> [-Force] [-WhatIf] [-Confirm] [<CommonParameters>]
```

## DESCRIPTION

Creates an automation schedule by sending a POST request to
`/automations/schedules/{orgId}` using the module default organization configured
by **Set-Action1DefaultOrg**.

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

The command prompts for confirmation before creating an automation schedule.
Use **-WhatIf** to preview the operation without signing or sending the POST
request. Use **-Force** to suppress confirmation prompts while still honoring
**-WhatIf**.

The full flow is list -> build -> create -> discover the fresh schedule ID ->
read -> build updated definition -> update -> verify list and detail reads ->
remove -> verify list absence and direct GET failure. Build from scratch with
the action/filter/target builders, or retrieve a full schedule and use
**Get-Action1AutomationConfiguration** to select fields for a new configuration.

For a new copy, the configuration builder generates a fresh ETP GUID. For an
update, retain the stored configuration GUID and pass the schedule resource ID
to **Update-Action1Automation -AutomationInstanceId**. Neither the
builder nor the submission response should be used to guess an execution ID.
After schedule removal, the observed behavior for the API version supporting ETP
is HTTP 400 with a matching
not-found message, surfaced by the module as Action1ApiRequestHttp400 when
ErrorAction is Stop. HTTP 200 is not a successful post-removal result.

The examples use an authenticated session configured for ETP,
a default test organization, and signing credentials configured through
**Set-Action1Credentials**, **Set-Action1Region -ETP**, **Set-Action1DefaultOrg**, and
**Set-Action1Sign**. The definition's API version and organization must match
the submission URI. The security-update action can install matching updates when
started; its `auto_reboot = 'no'` parameter disables automatic reboot. Schedules
in these examples remain `DISABLED`.

## EXAMPLES

### Example 1: Build from scratch and run the complete disabled schedule CRUD flow

```powershell
$endpoints = @(Get-Action1Endpoints -Status Connected -ErrorAction Stop)
if ($endpoints.Count -eq 0) { throw 'No connected test endpoint was returned.' }
$target = New-Action1AutomationEndpoint -Id $endpoints[0].id -Type Endpoint

$filter = New-Action1AutomationActionFilter -Name update_types `
    -Values 'Security Updates' -Operator include
$action = New-Action1AutomationAction -Name 'Security updates' `
    -ActionType DeployUpdate -Scope MatchingFilters -Filters @($filter) `
    -RebootOptions @{ auto_reboot = 'no' }

$scheduleName = 'Documentation schedule ' + [guid]::NewGuid().ToString('N')
$definition = New-Action1AutomationConfiguration -Name $scheduleName `
    -Actions @($action) `
    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 10)

$beforeIds = @(Get-Action1Automations -ErrorAction Stop |
    Select-Object -ExpandProperty id)
$configurationId = [string]$definition.id
$createResponse = New-Action1Automation `
    -AutomationConfiguration $definition -Force -ErrorAction Stop -Endpoints @($target)

$created = $null
for ($attempt = 1; $attempt -le 6; $attempt++) {
    $schedules = @(Get-Action1Automations -ErrorAction Stop)
    $matches = @($schedules | Where-Object {
        $_.id -notin $beforeIds -and $_.configuration.name -ceq $scheduleName
    })
    if ($matches.Count -gt 1) { throw 'More than one fresh schedule matches this name.' }
    if ($matches.Count -eq 1) { $created = $matches[0]; break }
    if ($attempt -lt 6) { Start-Sleep -Seconds 2 }
}
if ($null -eq $created) { throw 'The new schedule did not appear before the timeout.' }
$scheduleId = [string]$created.id
$details = Get-Action1Automation -AutomationId $scheduleId -ErrorAction Stop
if ($null -eq $details -or $details.id -ne $scheduleId -or
    $details.configuration.id -ne $configurationId -or
    $details.configuration.name -cne $scheduleName) {
    throw 'Created schedule read-back failed.'
}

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

# Remove only the schedule discovered for this generated name and absent from the baseline.
$owned = Get-Action1Automation -AutomationId $scheduleId -ErrorAction Stop
if ($null -eq $owned -or $owned.id -ne $scheduleId -or $scheduleId -in $beforeIds -or
    -not $owned.configuration.name.StartsWith($scheduleName, [StringComparison]::Ordinal)) {
    throw 'Refusing removal: the schedule does not belong to this example run.'
}
$removeResponse = Remove-Action1Automation `
    -AutomationId $scheduleId -Force -ErrorAction Stop
if ($removeResponse.Status -ne 'Removed') { throw 'The schedule was not removed.' }

$remaining = @()
for ($attempt = 1; $attempt -le 6; $attempt++) {
    $remaining = @(Get-Action1Automations -ErrorAction Stop |
        Where-Object { $_.id -eq $scheduleId })
    if ($remaining.Count -eq 0) { break }
    if ($attempt -lt 6) { Start-Sleep -Seconds 2 }
}
if ($remaining.Count -gt 0) { throw 'The removed schedule is still listed.' }
try {
    $deleted = Get-Action1Automation `
        -AutomationId $scheduleId -ErrorAction Stop
    throw 'Expected HTTP 400 after schedule removal.'
}
catch {
    $notFoundPattern = [regex]::Escape("Automation with id=$scheduleId not found")
    if (($_.FullyQualifiedErrorId -split ',')[0] -ne 'Action1ApiRequestHttp400' -or
        $_.Exception.Message -notmatch $notFoundPattern) {
        throw
    }
    Write-Verbose "Expected HTTP 400: schedule [$scheduleId] was not found."
}
```

Creates a schedule, discovers its resource ID from the saved list and generated name,
and reads it directly. The update is also built from scratch while retaining the
stored configuration GUID. Both list and direct read verify the changed name; the
direct read also checks retry minutes, disabled state, timezone, and configuration ID.
Cleanup verifies ownership, removes the schedule, confirms list absence, and accepts
only the matching HTTP 400 not-found error from the direct getter.

### Example 2: Clone an existing schedule and run the same CRUD flow

```powershell
$schedules = @(Get-Action1Automations -ErrorAction Stop)
if ($schedules.Count -eq 0) { throw 'No source schedule was returned.' }
$source = Get-Action1Automation `
    -AutomationId $schedules[0].id -ErrorAction Stop

$scheduleName = 'Documentation cloned schedule ' + [guid]::NewGuid().ToString('N')
$stored = Get-Action1AutomationConfiguration -Automation $source
$definition = New-Action1AutomationConfiguration -Name $scheduleName `
    -Actions $stored.actions `
    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 10)

$beforeIds = @(Get-Action1Automations -ErrorAction Stop |
    Select-Object -ExpandProperty id)
$configurationId = [string]$definition.id
$createResponse = New-Action1Automation `
    -AutomationConfiguration $definition -Force -ErrorAction Stop -Endpoints @(Get-Action1AutomationEndpoints -Automation $source)

$created = $null
for ($attempt = 1; $attempt -le 6; $attempt++) {
    $schedules = @(Get-Action1Automations -ErrorAction Stop)
    $matches = @($schedules | Where-Object {
        $_.id -notin $beforeIds -and $_.configuration.name -ceq $scheduleName
    })
    if ($matches.Count -gt 1) { throw 'More than one fresh schedule matches this name.' }
    if ($matches.Count -eq 1) { $created = $matches[0]; break }
    if ($attempt -lt 6) { Start-Sleep -Seconds 2 }
}
if ($null -eq $created) { throw 'The new schedule did not appear before the timeout.' }
$scheduleId = [string]$created.id
$details = Get-Action1Automation -AutomationId $scheduleId -ErrorAction Stop
if ($null -eq $details -or $details.id -ne $scheduleId -or
    $details.configuration.id -ne $configurationId -or
    $details.configuration.name -cne $scheduleName) {
    throw 'Created schedule read-back failed.'
}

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

# Remove only the schedule discovered for this generated name and absent from the baseline.
$owned = Get-Action1Automation -AutomationId $scheduleId -ErrorAction Stop
if ($null -eq $owned -or $owned.id -ne $scheduleId -or $scheduleId -in $beforeIds -or
    -not $owned.configuration.name.StartsWith($scheduleName, [StringComparison]::Ordinal)) {
    throw 'Refusing removal: the schedule does not belong to this example run.'
}
$removeResponse = Remove-Action1Automation `
    -AutomationId $scheduleId -Force -ErrorAction Stop
if ($removeResponse.Status -ne 'Removed') { throw 'The schedule was not removed.' }

$remaining = @()
for ($attempt = 1; $attempt -le 6; $attempt++) {
    $remaining = @(Get-Action1Automations -ErrorAction Stop |
        Where-Object { $_.id -eq $scheduleId })
    if ($remaining.Count -eq 0) { break }
    if ($attempt -lt 6) { Start-Sleep -Seconds 2 }
}
if ($remaining.Count -gt 0) { throw 'The removed schedule is still listed.' }
try {
    $deleted = Get-Action1Automation `
        -AutomationId $scheduleId -ErrorAction Stop
    throw 'Expected HTTP 400 after schedule removal.'
}
catch {
    $notFoundPattern = [regex]::Escape("Automation with id=$scheduleId not found")
    if (($_.FullyQualifiedErrorId -split ',')[0] -ne 'Action1ApiRequestHttp400' -or
        $_.Exception.Message -notmatch $notFoundPattern) {
        throw
    }
    Write-Verbose "Expected HTTP 400: schedule [$scheduleId] was not found."
}
```

The source must include usable actions; select or extract targets separately. Provide explicit
replacements as shown by **New-Action1AutomationConfiguration**. Creating the
new copy uses a fresh configuration GUID. Updating it preserves that GUID by
retrieving configuration and assigning scalar fields manually. Every mutation
after create uses the discovered clone ID; the source resource is retained.
Clone targets and actions are not executed because
the new schedule stays disabled.

### Example 3: Preview creation of an already built schedule definition

```powershell
# $target is prepared in Example 1.
New-Action1Automation -AutomationConfiguration $definition -Endpoints @($target) -Force -WhatIf
```

Use a definition built by Example 1 or 2 before submission. WhatIf skips signing
and the POST request. Earlier getters used to construct that definition still run.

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

Returns the Action1 API response for the created automation schedule without
changing its properties.

## NOTES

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
[New-Action1AutomationAction](New-Action1AutomationAction.md)
[New-Action1AutomationEndpoint](New-Action1AutomationEndpoint.md)
[Get-Action1AutomationEndpoints](Get-Action1AutomationEndpoints.md)
[Get-Action1Automation](Get-Action1Automation.md)
[Update-Action1Automation](Update-Action1Automation.md)
[Remove-Action1Automation](Remove-Action1Automation.md)
[Get-Action1Endpoints](../endpoint/Get-Action1Endpoints.md)
[Get-Action1EndpointGroups](../endpointgroup/Get-Action1EndpointGroups.md)
[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
