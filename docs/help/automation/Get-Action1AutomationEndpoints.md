---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1AutomationEndpoints

## SYNOPSIS

Extracts endpoint and endpoint-group references from a saved automation for reuse.

## SYNTAX

### ByAutomation (Default)
```
Get-Action1AutomationEndpoints [-Automation] <PSCustomObject> [<CommonParameters>]
```

### ById
```
Get-Action1AutomationEndpoints -AutomationId <String> [<CommonParameters>]
```

## DESCRIPTION

Accepts one object with type AutomationSchedule returned by
**Get-Action1Automation** through the Automation parameter, including pipeline
input by value, and emits its root-level endpoints as references containing id
and type. This workflow runs locally and makes no API request.

Alternatively, supply AutomationId. The command calls **Get-Action1Automation**
with that ID, then applies the same validation and extraction to the returned
object. Lookup requires an authenticated session and the configured default
organization. Lookup failures stop extraction. Automation and AutomationId are
mutually exclusive. Both workflows support the flat default API response and
the nested ETP response and perform no signing.

References are validated using **New-Action1AutomationEndpoint**. Endpoint IDs
must be GUIDs; endpoint-group IDs must be nonempty strings. Mixed endpoints and
groups retain their order. Response metadata is omitted from the returned
references, and the source object is not modified.

Use the references as the separate **Endpoints** argument to
**New-Action1Automation**, **Start-Action1Automation**, or
**Update-Action1Automation**. Use **New-Action1AutomationConfiguration** to build
the configuration separately. This command does not query whether targets exist.

An empty endpoints collection produces no output. Capture with `@(...)` for a
stable array with zero, one, or multiple references. Missing or null collections,
null or malformed references, JSON text, arrays (including singleton arrays),
collections, result pages, and objects with missing or unrelated resource types
are rejected when passed as the Automation argument. Pipeline input is processed
one Automation object at a time; each object must have type AutomationSchedule.

## EXAMPLES

### Example 1: Extract target references from an automation response

```powershell
$automationId = Read-Host 'Source automation ID'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$targets = @($automation | Get-Action1AutomationEndpoints)
```

The getter contacts Action1. Extraction runs locally. Capture output with `@(...)`
to obtain an array with zero, one, or multiple references, including mixed endpoints
and groups. These references describe configured targets rather than execution results.

### Example 2: Retrieve target references directly by automation ID

```powershell
$automationId = Read-Host 'Source automation ID'
$targets = @(Get-Action1AutomationEndpoints -AutomationId $automationId)
```

Fetches one automation and extracts its references. The API resource type is
AutomationSchedule for both flat and nested response layouts.

### Example 3: Reuse targets when building a new automation configuration

```powershell
$automationId = Read-Host 'Source automation ID'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$targets = @(Get-Action1AutomationEndpoints -Automation $automation)
$stored = Get-Action1AutomationConfiguration -Automation $automation
$schedule = New-Action1AutomationSchedule -Disabled -RetryMinutes 60
$configuration = New-Action1AutomationConfiguration -Name ($stored.name + ' Copy') `
    -Actions $stored.actions -Schedule $schedule
New-Action1Automation -AutomationConfiguration $configuration `
    -Endpoints $targets -WhatIf
```

Uses one response for configuration and target extraction. The new configuration
holds actions and timing; targets are passed separately to submission. ETP receives
a fresh configuration identity. Remove WhatIf to save the disabled copy. An empty
target collection is accepted only with DISABLED schedule settings.

### Example 4: Reuse targets for a separate run-now execution

```powershell
$automationId = Read-Host 'Source automation ID'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$targets = @(Get-Action1AutomationEndpoints -Automation $automation)
$stored = Get-Action1AutomationConfiguration -Automation $automation
if ($targets.Count -eq 0) { throw 'RunNow requires at least one target.' }
$schedule = New-Action1AutomationSchedule -RunNow -RetryMinutes 60
$configuration = New-Action1AutomationConfiguration `
    -Name ($stored.name + ' Run now') -Actions $stored.actions -Schedule $schedule
Start-Action1Automation -AutomationConfiguration $configuration `
    -Endpoints $targets -WhatIf
```

Builds new RunNow timing instead of copying the saved schedule settings. Remove
WhatIf to execute the stored actions on the extracted targets. The source automation
and its schedule remain available. Configure **Set-Action1Sign** before real ETP
submission, and use **Get-Action1AutomationInstances** to inspect executions.

### Example 5: Collect the first automation's targets through the pipeline

```powershell
$targets = @(
    Get-Action1Automations -ErrorAction Stop |
        Select-Object -Index 0 |
        Get-Action1AutomationEndpoints -ErrorAction Stop
)
$targets | Select-Object id, type
```

Emits the selected automation's endpoint and endpoint-group references and
collects them as one array. The array is empty when no automation or no targets
are returned. Pass it as the named Endpoints argument when saving, updating, or
starting an automation; those commands do not accept targets as pipeline input.
Keep display commands such as Format-Table at the end of an inspection pipeline.

## PARAMETERS

### -Automation

One PSCustomObject with type AutomationSchedule returned by **Get-Action1Automation**,
or an equivalent dictionary. The endpoints collection is read from the
resource root, outside the configuration property in an ETP response. Accepts
pipeline input by value. Cannot be combined with AutomationId.

```yaml
Type: PSCustomObject
Parameter Sets: ByAutomation
Aliases:

Required: True
Position: 0
Default value: None
Accept pipeline input: True (ByValue)
Accept wildcard characters: False
```

### -AutomationId

The named automation resource ID passed to Get-Action1Automation. Must be nonempty and
non-whitespace. Cannot be combined with Automation and does not accept pipeline
input. Lookup uses the configured default organization and returns endpoint
references after validating the retrieved Automation object.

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

Emits one reference with id and type per target. Capture with `@(...)` to obtain
an array even for an empty or singleton collection.

## NOTES

The Automation parameter set extracts references locally. AutomationId performs
an automation GET before extraction. Get-Action1AutomationInstanceEndpointsResults
retrieves execution results from the service and serves a different purpose.

## RELATED LINKS

[Get-Action1Automation](Get-Action1Automation.md)
[New-Action1AutomationEndpoint](New-Action1AutomationEndpoint.md)
[New-Action1AutomationConfiguration](New-Action1AutomationConfiguration.md)
[New-Action1Automation](New-Action1Automation.md)
[Start-Action1Automation](Start-Action1Automation.md)
[Update-Action1Automation](Update-Action1Automation.md)
[Get-Action1AutomationInstanceEndpointsResults](Get-Action1AutomationInstanceEndpointsResults.md)
[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
