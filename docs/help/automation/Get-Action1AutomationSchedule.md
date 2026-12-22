---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1AutomationSchedule

## SYNOPSIS

Extracts the schedule settings of a saved automation for inspection or reuse.

## SYNTAX

### ByAutomation (Default)
```
Get-Action1AutomationSchedule [-Automation] <PSObject> [<CommonParameters>]
```

### ById
```
Get-Action1AutomationSchedule -AutomationId <String> [<CommonParameters>]
```

## DESCRIPTION

Accepts one AutomationSchedule object returned by **Get-Action1Automation**,
including pipeline input by value, and returns one schedule settings object.
Uses **Get-Action1AutomationConfiguration** to handle flat API 3.0 responses and
nested ETP configurations. Supplying an object performs local extraction.

Alternatively, supply AutomationId to call **Get-Action1Automation** once before
extracting timing. Lookup requires an authenticated session and the configured
default organization. Automation and AutomationId are mutually exclusive. Lookup
errors stop extraction.

Returns exactly retry_minutes, settings, and settings_timezone, in that order.
All three fields must be strings and must satisfy the saved schedule timing rules
used by **New-Action1AutomationSchedule**: a positive Int32 retry window, UTC or
LOCALTIME, and DISABLED or valid Once, Weekly, Monthly, or EveryMinutes settings.
Missing, null, malformed, or incorrectly typed timing is rejected without coercion.
Supplied Automation objects have the same requirements as
**Get-Action1AutomationConfiguration**, including its flat-response organization resolution.

The new object can be passed directly as **New-Action1AutomationConfiguration
-Schedule**. Editing its scalar fields leaves the source Automation unchanged.
The result excludes identity fields, actions, endpoints, signatures, start_time,
and response metadata. This command extracts saved timing settings; use
**New-Action1AutomationSchedule -RunNow** to build timing for a new run-now configuration.

## EXAMPLES

### Example 1: Extract schedule settings through the pipeline

```powershell
$automationId = Read-Host 'Source automation ID'
$schedule = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop |
    Get-Action1AutomationSchedule -ErrorAction Stop
$schedule | Format-List
```

Retrieves one saved automation and extracts its retry window, schedule expression,
and timezone locally.

### Example 2: Retrieve schedule settings directly by automation ID

```powershell
$automationId = Read-Host 'Source automation ID'
$schedule = Get-Action1AutomationSchedule -AutomationId $automationId -ErrorAction Stop
```

Performs one automation GET and extracts timing from either response layout.

### Example 3: Reuse saved timing in a new configuration through the pipeline

```powershell
$automationId = Read-Host 'Source automation ID'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$actions = @($automation | Get-Action1AutomationActions -ErrorAction Stop)
$configuration = $automation |
    Get-Action1AutomationSchedule -ErrorAction Stop |
    ForEach-Object {
        New-Action1AutomationConfiguration -Name 'Maintenance copy' `
            -Actions $actions -Schedule $_ -ErrorAction Stop
    }
```

Reuses source actions and timing from one GET response. ForEach-Object passes the
timing object as a named argument because the configuration builder does not
accept pipeline input directly. ETP receives a fresh configuration GUID. This
example constructs configuration locally without creating a remote automation.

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

One schedule settings object per automation, containing retry_minutes, settings,
and settings_timezone as strings.

## NOTES

Object extraction makes no API requests and performs no signing. AutomationId
performs one automation GET before extraction. Invalid input raises a terminating error.

## RELATED LINKS

[Get-Action1Automation](Get-Action1Automation.md)
[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
[Get-Action1AutomationActions](Get-Action1AutomationActions.md)
[Get-Action1AutomationEndpoints](Get-Action1AutomationEndpoints.md)
[New-Action1AutomationSchedule](New-Action1AutomationSchedule.md)
[New-Action1AutomationConfiguration](New-Action1AutomationConfiguration.md)
[New-Action1Automation](New-Action1Automation.md)
