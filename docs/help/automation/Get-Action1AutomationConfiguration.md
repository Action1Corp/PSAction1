---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1AutomationConfiguration

## SYNOPSIS

Extracts configuration from a retrieved Automation schedule.

## SYNTAX

### ByAutomation (Default)

```
Get-Action1AutomationConfiguration [-Automation] <Object> [<CommonParameters>]
```

### ById

```
Get-Action1AutomationConfiguration -AutomationId <String> [<CommonParameters>]
```

## DESCRIPTION

Accepts one dictionary or PSCustomObject with type AutomationSchedule returned
by **Get-Action1Automation**, including pipeline input by value, and returns one
configuration object. Extraction from Automation runs locally without resolving
the session API version, making requests, or signing. Both supported response
layouts produce configuration fields directly, without a configuration wrapper.

Alternatively, supply AutomationId. The command calls **Get-Action1Automation**
once with that ID, then extracts configuration from the result. Lookup requires
an authenticated session and the configured default organization. Lookup errors
stop extraction. Automation and AutomationId are mutually exclusive.

For a nested ETP response, reads configuration and preserves its id, type,
organization_id, actions, timing, and extension fields. The nested object must
have type AutomationScheduleConfiguration.

For a flat API 3.0 response, returns exactly these properties in order: id, type,
name, organization_id, retry_minutes, actions, settings, and settings_timezone.
The id is the source schedule ID, which can be a non-GUID string. The type is
normalized to AutomationScheduleConfiguration. The remaining source values,
including action IDs and nested action parameters, are retained. Additional flat
response fields such as randomize_start are omitted.

The flat response's organization_id is used when available. Otherwise, the
owning organization is read from the schedule's self URL. If neither is
available, **Get-Action1DefaultOrgId** supplies the local default organization.
The resolved organization must be a valid GUID. Extraction of the supplied API
3.0 response with its self URL does not require session configuration.

Both layouts exclude endpoints, signatures, known response metadata, and the
configuration wrapper. A nonempty string name is required. This command extracts
stored values without validating a complete submission, generating IDs, or filling
missing actions and timing. A flat response's schedule ID is retained as supplied;
use New-Action1AutomationConfiguration to generate a fresh ETP configuration ID
when building a new automation from those actions.

The returned top-level object is new, so assigning a scalar property does not
modify the supplied Automation. Nested values, including actions and extensions,
retain their references; editing them can affect the source.

Use the result to inspect or manually edit a configuration for
**Update-Action1Automation**. To create another automation, explicitly select
fields such as actions and pass them with a name and timing to
**New-Action1AutomationConfiguration**. That builder generates a fresh ETP
configuration GUID using the current default organization. Extract endpoint
references separately with **Get-Action1AutomationEndpoints**.

JSON text, arrays supplied as Automation, result pages, instances, unrelated
resource types, and malformed nested configurations are rejected. Pipeline input
is processed one schedule at a time.

## EXAMPLES

### Example 1: Extract configuration from a stored schedule

```powershell
$scheduleId = Read-Host 'Source schedule resource ID'
$automation = Get-Action1Automation -AutomationId $scheduleId -ErrorAction Stop
$configuration = $automation | Get-Action1AutomationConfiguration
```

The first getter contacts Action1. Extraction then runs locally.

### Example 2: Retrieve configuration directly by schedule ID

```powershell
$scheduleId = Read-Host 'Source schedule resource ID'
$configuration = Get-Action1AutomationConfiguration -AutomationId $scheduleId
```

Performs one schedule lookup and returns the same configuration as object extraction.

### Example 3: Manually prepare an update while retaining configuration identity

```powershell
$scheduleId = Read-Host 'Test schedule resource ID'
$automation = Get-Action1Automation -AutomationId $scheduleId -ErrorAction Stop
$configuration = Get-Action1AutomationConfiguration -Automation $automation
$endpoints = @(Get-Action1AutomationEndpoints -Automation $automation)
$configuration.name = 'Updated schedule'
Update-Action1Automation -AutomationInstanceId $scheduleId `
    -AutomationConfiguration $configuration -Endpoints $endpoints -WhatIf
```

Retains stored configuration fields and identity. WhatIf skips signing and PATCH.
The configuration and complete target collection must match the configured API
version and organization. Configure Set-Action1Sign before real ETP submission.

### Example 4: Build a new configuration using selected stored fields

```powershell
# Continue with the stored configuration and endpoint references from Example 3.
$timing = New-Action1AutomationSchedule -Disabled -RetryMinutes 60
$newConfiguration = New-Action1AutomationConfiguration `
    -Name ($configuration.name + ' Copy') -Actions $configuration.actions -Schedule $timing
New-Action1Automation -AutomationConfiguration $newConfiguration `
    -Endpoints $endpoints -WhatIf
```

Explicitly reuses the actions and chooses new timing. ETP receives a fresh
configuration ID and the current default organization. Additional source fields
are not inherited. Existing action IDs are retained unless actions are rebuilt.

## PARAMETERS

### -Automation

One AutomationSchedule dictionary or PSCustomObject returned by
Get-Action1Automation. Accepts pipeline input by value. Cannot be combined with AutomationId.

```yaml
Type: Object
Parameter Sets: ByAutomation
Aliases:

Required: True
Position: 0
Default value: None
Accept pipeline input: True (ByValue)
Accept wildcard characters: False
```

### -AutomationId

Named schedule resource ID passed to Get-Action1Automation. Must be nonempty and
non-whitespace. Cannot be combined with Automation and does not accept pipeline input.

```yaml
Type: String
Parameter Sets: ById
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

### System.Object

You can pipe Automation schedule objects to the Automation parameter.

## OUTPUTS

### System.Management.Automation.PSCustomObject

One configuration object per schedule, excluding targets and request wrappers.
Both API layouts return type AutomationScheduleConfiguration. Flat API 3.0
responses are mapped to the eight configuration properties listed above.

## NOTES

Automation extraction is local. AutomationId performs a schedule GET before
extraction. The result is unsigned; submission commands sign the final ETP request.

## RELATED LINKS

[Get-Action1Automation](Get-Action1Automation.md)
[Get-Action1AutomationEndpoints](Get-Action1AutomationEndpoints.md)
[New-Action1AutomationConfiguration](New-Action1AutomationConfiguration.md)
[New-Action1AutomationSchedule](New-Action1AutomationSchedule.md)
[New-Action1Automation](New-Action1Automation.md)
[Start-Action1Automation](Start-Action1Automation.md)
[Update-Action1Automation](Update-Action1Automation.md)
