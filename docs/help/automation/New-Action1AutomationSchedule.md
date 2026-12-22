---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# New-Action1AutomationSchedule

## SYNOPSIS

Builds schedule settings or RunNow timing locally for an automation configuration.

## SYNTAX

### Disabled (Default)
```
New-Action1AutomationSchedule [-Disabled] -RetryMinutes <Int32> [-Timezone <String>] [<CommonParameters>]
```

### RunNow
```
New-Action1AutomationSchedule [-RunNow] -RetryMinutes <Int32> [<CommonParameters>]
```

### Once
```
New-Action1AutomationSchedule [-Once] -Date <DateTime> -At <TimeSpan> -RetryMinutes <Int32>
 [-Timezone <String>] [<CommonParameters>]
```

### Weekly
```
New-Action1AutomationSchedule [-Weekly] -At <TimeSpan> -DaysOfWeek <String[]> -RetryMinutes <Int32>
 [-Timezone <String>] [<CommonParameters>]
```

### Monthly
```
New-Action1AutomationSchedule [-Monthly] -At <TimeSpan> -DayOfMonth <Int32> -RetryMinutes <Int32>
 [-Timezone <String>] [<CommonParameters>]
```

### EveryMinutes
```
New-Action1AutomationSchedule -EveryMinutes <Int32> -Date <DateTime> -At <TimeSpan> -RetryMinutes <Int32>
 [-Timezone <String>] [<CommonParameters>]
```

## DESCRIPTION

Returns one PSCustomObject. RunNow returns the string properties `retry_minutes`
and `start_time`, using the current UTC time in yyyy-MM-dd_HH-mm-ss format.
Timing for a saved automation returns three string properties: `retry_minutes`, `settings`,
and `settings_timezone`. Pass this PSCustomObject directly to the Schedule parameter of
**New-Action1AutomationConfiguration**. All supported schedule kinds can be used
with any automation action type. Construction requires no region, credentials,
organization, signing, or API request, and does not support WhatIf or Confirm.

When editing timing objects manually, retain these string types. A numeric
retry_minutes value is rejected by configuration validation for both API formats,
including default API RunNow configurations.

Select one schedule kind. RunNow prepares timing for **Start-Action1Automation**
and excludes settings and settings_timezone. Its timestamp is captured when this
builder runs; **Start-Action1Automation** refreshes it to the current UTC time
when submitting. Timezone, Date, and At cannot be
combined with RunNow. Disabled produces `DISABLED`. Once and EveryMinutes
include both a date and a time. Weekly specifies one or more unique weekdays;
Monthly specifies a day from 1 through 31. Times are formatted as HH-mm-ss and
dates as yyyy-MM-dd using invariant culture. Weekday spelling and timezone are
normalized to the API's casing. Weekday order follows the supplied array.

Timezone defaults to UTC. UTC interprets Date and At as UTC calendar and clock
components. LOCALTIME interprets them in each endpoint's local timezone.
The builder does not convert through the timezone of the computer running
PowerShell. Date contributes only its calendar date; At contributes the clock
time. At must be a whole-second TimeSpan from 00:00:00 through 23:59:59.

RetryMinutes is the missed-schedule catch-up and maintenance window measured
from the scheduled start. Offline endpoints can start when they reconnect within
that window, and execution must finish by its deadline. For a 02:00 schedule with
RetryMinutes 480, the deadline is 10:00. An endpoint reconnecting at 08:00 has two
hours remaining; one reconnecting at 12:00 does not start. RetryMinutes is
independent of EveryMinutes, which controls recurrence. Both are positive Int32
values; neither is derived from the other.

The same private validator accepts PSCustomObject timing and checks builder output,
manually supplied timing, and the final schedule in the configuration builder. It rejects
malformed expressions, impossible dates, invalid times, duplicate weekdays,
unsupported timezones, and missing or incorrectly typed fields. Past dates are
allowed for rebuilding existing definitions. A monthly day 31 is allowed without
inventing a policy for months with fewer days.

This command constructs timing settings only. **Start-Action1Automation** converts
the supplied configuration to RunNow timing before submission, removing settings
and settings_timezone and setting start_time to the current UTC time.
**New-Action1Automation** and **Update-Action1Automation**
accept configurations with schedule settings and reject RunNow timing. The configuration
builder omits start_time for the default API's existing run-now format.

## EXAMPLES

### Example 1: Build weekend settings in each endpoint's local timezone

```powershell
$schedule = New-Action1AutomationSchedule -Weekly -DaysOfWeek Sat,Sun `
    -At '01:00:00' -RetryMinutes 1500 -Timezone LOCALTIME
$schedule | ConvertTo-Json
```

Returns retry_minutes `1500`, settings `ENABLED WEEKLY:Sat,Sun AT:01-00-00`,
and settings_timezone `LOCALTIME`. All three properties are strings.

### Example 2: Build each of the other schedule kinds

```powershell
$disabled = New-Action1AutomationSchedule -Disabled -RetryMinutes 1500
$once = New-Action1AutomationSchedule -Once -Date ([datetime]::Today.AddDays(1)) `
    -At '19:47:00' -RetryMinutes 2820 -Timezone LOCALTIME
$weekdays = New-Action1AutomationSchedule -Weekly -DaysOfWeek Mon,Tue,Wed,Thu,Fri `
    -At '18:59:00' -RetryMinutes 1380
$monthly = New-Action1AutomationSchedule -Monthly -DayOfMonth 3 `
    -At '20:03:00' -RetryMinutes 11520 -Timezone LOCALTIME
$every = New-Action1AutomationSchedule -EveryMinutes 360 -Date ([datetime]::Today.AddDays(1)) `
    -At '19:55:00' -RetryMinutes 1500 -Timezone LOCALTIME
```

EveryMinutes preserves the anchor date/time and a recurrence of 360 minutes.
Its maintenance window remains 1500 minutes. Disabled and weekdays default to UTC.

### Example 3: Build schedule settings and preview creation of an automation

```powershell
$filter = New-Action1AutomationActionFilter -Name update_types `
    -Values 'Security Updates' -Operator include
$action = New-Action1AutomationDeployUpdateAction -Name 'Security updates' `
    -Scope MatchingFilters -Filters @($filter) `
    -RebootOptions @{ auto_reboot = 'no' }
$schedule = New-Action1AutomationSchedule -Disabled -RetryMinutes 480
$endpointId = Read-Host 'Target endpoint GUID'
$targets = @(New-Action1AutomationEndpoint -Id $endpointId -Type Endpoint)
$configuration = New-Action1AutomationConfiguration -Name 'Prepared maintenance' `
    -Actions @($action) -Schedule $schedule
New-Action1Automation -AutomationConfiguration $configuration `
    -Endpoints $targets -WhatIf
```

The schedule builder returns timing settings. The configuration builder adds the
name and actions using the configured API version, and New-Action1Automation
creates the saved automation when WhatIf is removed. Targets are supplied separately.
Configure the region and default organization before building configuration, and
**Set-Action1Sign** before real ETP submission.

### Example 4: Replace all timing fields while rebuilding an existing automation

```powershell
$automationId = Read-Host 'Test automation resource ID'
$source = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$schedule = New-Action1AutomationSchedule -Weekly -DaysOfWeek Sat,Sun `
    -At '01:00:00' -RetryMinutes 1500 -Timezone LOCALTIME
$configuration = Get-Action1AutomationConfiguration -Automation $source
$configuration.retry_minutes = $schedule.retry_minutes
$configuration.settings = $schedule.settings
$configuration.settings_timezone = $schedule.settings_timezone
```

The getter contacts Action1. The builders only prepare objects. Configuration
identity and actions are retained by extraction. Extract targets separately with
Get-Action1AutomationEndpoints. Assign all three timing fields explicitly when
replacing schedule timing; omitted assignments leave the stored values in place.

### Example 5: Build explicit RunNow timing and preview execution

```powershell
$action = New-Action1AutomationRebootAction -Name Reboot -RebootOptions @{ auto_reboot = 'yes' }
$endpointId = Read-Host 'Target endpoint GUID'
$targets = @(New-Action1AutomationEndpoint -Id $endpointId -Type Endpoint)
$timing = New-Action1AutomationSchedule -RunNow -RetryMinutes 60
$configuration = New-Action1AutomationConfiguration -Name 'Immediate reboot' `
    -Actions @($action) -Schedule $timing
Start-Action1Automation -AutomationConfiguration $configuration `
    -Endpoints $targets -WhatIf
```

RunNow returns retry_minutes and the current UTC start_time without scheduled
settings or a timezone field. The ETP configuration copies that timestamp.
The configuration builder omits start_time for the default API.
Start-Action1Automation sets a fresh UTC start_time on submission for either API.
WhatIf previews execution without signing or sending a request.

## PARAMETERS

### -At

Clock time as a TimeSpan, such as '01:00:00'. Must be nonnegative, less than one
day, and contain no fractional seconds. No timezone conversion is performed.

```yaml
Type: TimeSpan
Parameter Sets: Once, Weekly, Monthly, EveryMinutes
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Date

Calendar date for a one-time execution or the anchor of a recurring minute
schedule. The time-of-day and DateTime Kind are not used. Past dates are allowed.

```yaml
Type: DateTime
Parameter Sets: Once, EveryMinutes
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -DayOfMonth

Monthly calendar day, from 1 through 31.

```yaml
Type: Int32
Parameter Sets: Monthly
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -DaysOfWeek

One or more unique weekdays: Mon, Tue, Wed, Thu, Fri, Sat, Sun. Input casing is
normalized, and the supplied order is retained. Empty arrays are rejected.

```yaml
Type: String[]
Parameter Sets: Weekly
Aliases:
Accepted values: Mon, Tue, Wed, Thu, Fri, Sat, Sun

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Disabled

Builds DISABLED schedule settings for a saved automation. The switch must be true.

```yaml
Type: SwitchParameter
Parameter Sets: Disabled
Aliases:

Required: True
Position: Named
Default value: False
Accept pipeline input: False
Accept wildcard characters: False
```

### -EveryMinutes

Positive recurrence interval, from 1 through 2147483647 minutes. Requires Date
and At. Independent of the catch-up and maintenance window in RetryMinutes.

```yaml
Type: Int32
Parameter Sets: EveryMinutes
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Monthly

Builds a monthly schedule using DayOfMonth and At. The switch must be true.

```yaml
Type: SwitchParameter
Parameter Sets: Monthly
Aliases:

Required: True
Position: Named
Default value: False
Accept pipeline input: False
Accept wildcard characters: False
```

### -Once

Builds a one-time schedule using Date and At. The switch must be true.

```yaml
Type: SwitchParameter
Parameter Sets: Once
Aliases:

Required: True
Position: Named
Default value: False
Accept pipeline input: False
Accept wildcard characters: False
```

### -RetryMinutes

Missed-schedule catch-up and maintenance window measured from the scheduled start,
from 1 through 2147483647 minutes. Required for every schedule kind, including
Disabled and RunNow. Serialized as the retry_minutes string.

```yaml
Type: Int32
Parameter Sets: (All)
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -RunNow

Builds timing for immediate execution with the current UTC start_time and the
specified retry_minutes. The switch must be true. Does not create or start an
automation. Pass the result through New-Action1AutomationConfiguration -Schedule
and then submit with Start-Action1Automation.

```yaml
Type: SwitchParameter
Parameter Sets: RunNow
Aliases:

Required: True
Position: Named
Default value: False
Accept pipeline input: False
Accept wildcard characters: False
```

### -Timezone

Interprets the calendar and clock components in UTC or each endpoint's local
timezone (LOCALTIME). Input casing is normalized to uppercase.
Available only for schedule kinds for saved automations; RunNow always uses UTC.

```yaml
Type: String
Parameter Sets: Disabled, Once, Weekly, Monthly, EveryMinutes
Aliases:
Accepted values: UTC, LOCALTIME

Required: False
Position: Named
Default value: UTC
Accept pipeline input: False
Accept wildcard characters: False
```

### -Weekly

Builds a weekly schedule using DaysOfWeek and At. The switch must be true.

```yaml
Type: SwitchParameter
Parameter Sets: Weekly
Aliases:

Required: True
Position: Named
Default value: False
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

One fresh object with retry_minutes and start_time for RunNow, or retry_minutes,
settings, and settings_timezone for a stored automation. All properties are strings,
ready for New-Action1AutomationConfiguration -Schedule.

## NOTES

Invalid timing objects write an error and return no object by default.
Use `-ErrorAction Stop` for a terminating error. Enable detailed validation
diagnostics with `Set-Action1Debug -Enabled $true`.

This is a local builder. It does not create a remote automation or calculate next
execution times. Local validation does not prove server acceptance or execution
behavior around daylight-saving changes or missing monthly days.

## RELATED LINKS

[New-Action1AutomationConfiguration](New-Action1AutomationConfiguration.md)
[New-Action1AutomationDeploySoftwareAction](New-Action1AutomationDeploySoftwareAction.md)
[New-Action1AutomationDeployUpdateAction](New-Action1AutomationDeployUpdateAction.md)
[New-Action1AutomationRunScriptAction](New-Action1AutomationRunScriptAction.md)
[New-Action1AutomationRebootAction](New-Action1AutomationRebootAction.md)
[New-Action1AutomationUninstallSoftwareAction](New-Action1AutomationUninstallSoftwareAction.md)
[New-Action1AutomationUpdateRingAction](New-Action1AutomationUpdateRingAction.md)
[New-Action1AutomationEndpoint](New-Action1AutomationEndpoint.md)
[New-Action1Automation](New-Action1Automation.md)
[Start-Action1Automation](Start-Action1Automation.md)
[Update-Action1Automation](Update-Action1Automation.md)
[Get-Action1Automation](Get-Action1Automation.md)
[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
