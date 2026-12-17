---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1AutomationEndpoints

## SYNOPSIS

Extracts endpoint references from a retrieved Automation schedule.

## SYNTAX

### ByAutomation (Default)

```
Get-Action1AutomationEndpoints [-Automation] <Object> [<CommonParameters>]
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

### Example 1: Extract references from a stored schedule

```powershell
$scheduleId = Read-Host 'Source schedule resource ID'
$automation = Get-Action1Automation -AutomationId $scheduleId -ErrorAction Stop
$endpoints = @($automation | Get-Action1AutomationEndpoints)
```

The getter contacts Action1. Endpoint extraction then runs locally.

### Example 2: Retrieve endpoint references by schedule ID

```powershell
$scheduleId = Read-Host 'Source schedule resource ID'
$endpoints = @(Get-Action1AutomationEndpoints -AutomationId $scheduleId)
```

Fetches one Automation through Get-Action1Automation and extracts its references.

### Example 3: Rebuild configuration and preview an update with the stored targets

```powershell
$scheduleId = Read-Host 'Test schedule resource ID'
$automation = Get-Action1Automation -AutomationId $scheduleId -ErrorAction Stop
$endpoints = @(Get-Action1AutomationEndpoints -Automation $automation)
$configuration = Get-Action1AutomationConfiguration -Automation $automation
$configuration.name = 'Updated schedule'
Update-Action1Automation -AutomationInstanceId $scheduleId `
    -AutomationConfiguration $configuration -Endpoints $endpoints -WhatIf
```

Retains configuration identity and stored references. WhatIf skips signing and
PATCH. An empty target collection is accepted by submission only for a disabled
schedule. Configure session signing credentials with **Set-Action1Sign** before
submitting an ETP request without WhatIf.

## PARAMETERS

### -Automation

One object with type AutomationSchedule returned by **Get-Action1Automation**,
as a dictionary or PSCustomObject. The endpoints collection is read from the
resource root, outside the configuration property in an ETP response. Accepts
pipeline input by value. Cannot be combined with AutomationId.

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

The named schedule resource ID passed to Get-Action1Automation. Must be nonempty and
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

### System.Object

You can pipe Automation schedule objects to the Automation parameter.

## OUTPUTS

### System.Management.Automation.PSCustomObject

Emits one reference with id and type per target. Capture with `@(...)` to obtain
an array even for an empty or singleton collection.

## NOTES

The Automation parameter set extracts references locally. AutomationId performs
a schedule GET before extraction. Get-Action1AutomationInstanceEndpointsResults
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
