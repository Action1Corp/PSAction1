---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1AutomationConfiguration

## SYNOPSIS

Extracts the configuration of a saved automation for inspection, updates, or reuse.

## SYNTAX

### ByAutomation (Default)
```
Get-Action1AutomationConfiguration [-Automation] <PSObject> [<CommonParameters>]
```

### ById
```
Get-Action1AutomationConfiguration -AutomationId <String> [<CommonParameters>]
```

## DESCRIPTION

Accepts one PSCustomObject with type AutomationSchedule returned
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
The id is the source automation ID, which can be a non-GUID string. The type is
normalized to AutomationScheduleConfiguration. The remaining source values,
including action IDs and nested action parameters, are retained. Additional flat
response fields such as randomize_start are omitted.

The flat response's organization_id is used when available. Otherwise, the
owning organization is read from the automation's self URL. If neither is
available, **Get-Action1DefaultOrgId** supplies the local default organization.
The resolved organization must be a valid GUID. Extraction of the supplied API
3.0 response with its self URL does not require session configuration.

Both layouts exclude endpoints, signatures, known response metadata, and the
configuration wrapper. A nonempty string name is required. This command extracts
stored values without validating a complete submission, generating IDs, or filling
missing actions and timing. A flat response's automation ID is retained as supplied;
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
is processed one automation at a time.

## EXAMPLES

### Example 1: Extract configuration from an automation response

```powershell
$automationId = Read-Host 'Source automation ID'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$configuration = $automation | Get-Action1AutomationConfiguration
$configuration | Format-List
```

The first getter contacts Action1. Extraction runs locally and handles flat and
nested responses. The saved resource has API type AutomationSchedule; its
configuration contains actions and schedule settings.

### Example 2: Retrieve configuration directly by automation ID

```powershell
$automationId = Read-Host 'Source automation ID'
$configuration = Get-Action1AutomationConfiguration -AutomationId $automationId
```

Performs one automation GET before extracting the configuration.

### Example 3: Create a new configuration from stored actions and targets

```powershell
$automationId = Read-Host 'Source automation ID'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$stored = Get-Action1AutomationConfiguration -Automation $automation
$targets = @(Get-Action1AutomationEndpoints -Automation $automation)
$schedule = New-Action1AutomationSchedule -Disabled -RetryMinutes 60
$configuration = New-Action1AutomationConfiguration -Name ($stored.name + ' Copy') `
    -Actions $stored.actions -Schedule $schedule
New-Action1Automation -AutomationConfiguration $configuration `
    -Endpoints $targets -WhatIf
```

Extracts configuration and targets from the same response, then explicitly selects
actions and new timing. A new ETP configuration receives a fresh GUID and the
current default organization. Extra source fields are not inherited. Existing
action IDs are retained unless actions are rebuilt. Remove WhatIf to save the
copy as a disabled automation.

### Example 4: Reuse stored actions in a new run-now configuration

```powershell
$automationId = Read-Host 'Source automation ID'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$stored = Get-Action1AutomationConfiguration -Automation $automation
$targets = @(Get-Action1AutomationEndpoints -Automation $automation)
if ($targets.Count -eq 0) { throw 'RunNow requires at least one target.' }
$schedule = New-Action1AutomationSchedule -RunNow -RetryMinutes 60
$configuration = New-Action1AutomationConfiguration `
    -Name ($stored.name + ' Run now') -Actions $stored.actions -Schedule $schedule
Start-Action1Automation -AutomationConfiguration $configuration `
    -Endpoints $targets -WhatIf
```

Replaces the saved schedule settings with RunNow timing by building a new
configuration. Remove WhatIf to create a separate execution instance. The saved
automation keeps its existing schedule. You can also pass the extracted
configuration directly to Start-Action1Automation; it converts saved schedule
settings to RunNow timing on submission.

### Example 5: Prepare an update while retaining configuration identity

```powershell
$automationId = Read-Host 'Automation ID to update'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$configuration = Get-Action1AutomationConfiguration -Automation $automation
$targets = @(Get-Action1AutomationEndpoints -Automation $automation)
$configuration.name = $configuration.name + ' Updated'
Update-Action1Automation -AutomationId $automationId `
    -AutomationConfiguration $configuration -Endpoints $targets -WhatIf
```

Retains stored configuration fields and identity. The configuration and target
collection must match the configured API version and organization. WhatIf skips
signing and PATCH. Configure **Set-Action1Sign** before real ETP submission.

### Example 6: Select, edit, and emit a configuration through the pipeline

```powershell
$configuration = Get-Action1Automations -ErrorAction Stop |
    Select-Object -Index 0 |
    Get-Action1AutomationConfiguration -ErrorAction Stop |
    ForEach-Object {
        $_.name = $_.name + ' Updated'
        $_.retry_minutes = '120'
        $_
    }
$configuration | Select-Object name, retry_minutes, id
```

Edits the first automation's extracted configuration locally. retry_minutes is a
string in both API formats. The final `$_` emits the whole configuration after
the assignments. A parenthesized assignment such as
`($configuration.name = 'Updated')` emits the assigned string; it does not emit
the configuration object.

To submit the result, retain the source automation's resource ID and extract its
targets separately. Update-Action1Automation takes explicit arguments and does
not accept configuration objects directly from the pipeline. See
[Rename the first automation through the pipeline](Update-Action1Automation.md#example-4-rename-the-first-automation-through-the-pipeline)
for a complete example using PipelineVariable to retain the source object.

## PARAMETERS

### -Automation

One AutomationSchedule PSCustomObject or dictionary returned by
Get-Action1Automation. Accepts pipeline input by value. Cannot be combined with AutomationId.

```yaml
Type: PSObject
Parameter Sets: ByAutomation
Aliases:

Required: True
Position: 0
Default value: None
Accept pipeline input: True (ByValue)
Accept wildcard characters: False
```

### -AutomationId

Named automation resource ID passed to Get-Action1Automation. Must be nonempty and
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

### System.Management.Automation.PSCustomObject

You can pipe automation objects to the Automation parameter.

## OUTPUTS

### System.Management.Automation.PSCustomObject

One configuration object per automation, excluding targets and request wrappers.
Both API layouts return type AutomationScheduleConfiguration. Flat API 3.0
responses are mapped to the eight configuration properties listed above.

## NOTES

Automation extraction is local. AutomationId performs an automation GET before
extraction. The result is unsigned; submission commands sign the final ETP request.

## RELATED LINKS

[Get-Action1Automation](Get-Action1Automation.md)
[Get-Action1AutomationActions](Get-Action1AutomationActions.md)
[Get-Action1AutomationSchedule](Get-Action1AutomationSchedule.md)
[Get-Action1AutomationEndpoints](Get-Action1AutomationEndpoints.md)
[New-Action1AutomationConfiguration](New-Action1AutomationConfiguration.md)
[New-Action1AutomationSchedule](New-Action1AutomationSchedule.md)
[New-Action1Automation](New-Action1Automation.md)
[Start-Action1Automation](Start-Action1Automation.md)
[Update-Action1Automation](Update-Action1Automation.md)
