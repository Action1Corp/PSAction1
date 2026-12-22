---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1AutomationActions

## SYNOPSIS

Extracts the actions of a saved automation for inspection or reuse.

## SYNTAX

### ByAutomation (Default)
```
Get-Action1AutomationActions [-Automation] <PSObject> [<CommonParameters>]
```

### ById
```
Get-Action1AutomationActions -AutomationId <String> [<CommonParameters>]
```

## DESCRIPTION

Accepts one AutomationSchedule object returned by **Get-Action1Automation**,
including pipeline input by value, and emits its actions in their stored order.
Uses **Get-Action1AutomationConfiguration** to handle flat API 3.0 responses and
nested ETP configurations. Supplying an object performs local extraction.

Alternatively, supply AutomationId to call **Get-Action1Automation** once before
extracting the actions. Lookup requires an authenticated session and the configured
default organization. Automation and AutomationId are mutually exclusive. Lookup
errors stop extraction.

The actions field must be an array of dictionaries or PSCustomObjects. An empty
array produces no output. Missing or null collections and non-object entries are
rejected. Each action is checked by the module's existing action validator before
any actions from that automation are emitted. Validation requires nonempty name
and template_id strings, a params object, and a nonempty string id when supplied.
Known fields must have their expected JSON types, and action filters are validated.
An invalid action stops extraction without emitting any actions from that automation.

Action IDs, parameters, and extension fields are retained without generating IDs.
Validation checks local structure rather than service acceptance. Supplied Automation
objects have the same requirements as **Get-Action1AutomationConfiguration**,
including its flat-response organization resolution.

Capture output with `@(...)` to keep an array for zero, one, or multiple actions,
then pass it to **New-Action1AutomationConfiguration -Actions**. Extraction does
not modify the source. Returned PSCustomObject actions and nested values retain
their references; editing them can affect the supplied Automation. Dictionary
actions are converted to PSCustomObjects with their nested references retained.
Use **Get-Action1AutomationActionFilters** to extract separate filter objects and
copied values arrays before editing filters for reuse by
**New-Action1AutomationDeployUpdateAction** or **New-Action1AutomationUpdateRingAction**.

## EXAMPLES

### Example 1: Extract actions through the pipeline

```powershell
$automationId = Read-Host 'Source automation ID'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$actions = @($automation | Get-Action1AutomationActions -ErrorAction Stop)
$actions | Select-Object id, name, template_id
```

Retrieves one saved automation, then extracts its actions locally. The array
capture preserves the collection shape even when only one action is returned.

### Example 2: Retrieve actions directly by automation ID

```powershell
$automationId = Read-Host 'Source automation ID'
$actions = @(Get-Action1AutomationActions -AutomationId $automationId -ErrorAction Stop)
```

Performs one automation GET and extracts the actions from either response layout.

### Example 3: Build a fresh configuration using stored actions and timing

```powershell
$automationId = Read-Host 'Source automation ID'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$actions = @($automation | Get-Action1AutomationActions -ErrorAction Stop)
$schedule = $automation | Get-Action1AutomationSchedule -ErrorAction Stop
$configuration = New-Action1AutomationConfiguration -Name 'Maintenance copy' `
    -Actions $actions -Schedule $schedule -ErrorAction Stop
```

Both extractors reuse one GET response. The builder creates a new configuration
using the configured API version and, for ETP, a fresh configuration GUID and the
default organization. Existing action IDs are retained. Empty actions cannot be
used to build a new configuration. No automation is submitted by this example.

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

You can pipe automation objects to the Automation parameter. Each automation is processed separately.

## OUTPUTS

### System.Management.Automation.PSCustomObject

Zero or more action objects per automation, in their stored order.

## NOTES

Object extraction makes no API requests and performs no signing. AutomationId
performs one automation GET before extraction. Invalid input raises a terminating error.

## RELATED LINKS

[Get-Action1Automation](Get-Action1Automation.md)
[Get-Action1AutomationActionFilters](Get-Action1AutomationActionFilters.md)
[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
[Get-Action1AutomationSchedule](Get-Action1AutomationSchedule.md)
[Get-Action1AutomationEndpoints](Get-Action1AutomationEndpoints.md)
[New-Action1AutomationConfiguration](New-Action1AutomationConfiguration.md)
[New-Action1Automation](New-Action1Automation.md)
