---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# New-Action1AutomationConfiguration

## SYNOPSIS

Builds an unsigned automation configuration for a run or schedule.

## SYNTAX

### Create (Default)
```
New-Action1AutomationConfiguration -Name <String> -Actions <Object[]> -Endpoints <Object[]> -RetryMinutes <Int32>
 [-OrganizationId <String>]
 [-ConfigurationId <String>] [-StartTime <DateTimeOffset>] [<CommonParameters>]
```

### FromAutomation
```
New-Action1AutomationConfiguration [-Name <String>] [-Actions <Object[]>] [-Endpoints <Object[]>]
 [-RetryMinutes <Int32>] [-Schedule <Object>]
 [-OrganizationId <String>] [-ConfigurationId <String>] [-StartTime <DateTimeOffset>]
 -ExistingAutomation <Object> [<CommonParameters>]
```

### CreateSchedule

```
New-Action1AutomationConfiguration -Name <String> -Actions <Object[]> -Endpoints <Object[]> -Schedule <Object>
 [-OrganizationId <String>] [-ConfigurationId <String>] [<CommonParameters>]
```

## DESCRIPTION

Builds one Automation Configuration PSCustomObject without contacting Action1.
It replaces **New-Action1AutomationDefinition** and
**New-Action1AutomationScheduleDefinition**. Create populates a local run-now
template with RetryMinutes. CreateSchedule uses the three-field object returned by
**New-Action1AutomationSchedule**: retry_minutes, settings, and settings_timezone.
New schedules do not receive a default start time. Schedule replaces the previous
raw Settings and SettingsTimezone parameters; existing callers must migrate.
New run-now configurations for ETP default StartTime to the current UTC time.
FromAutomation constructs a fresh top-level configuration
from an existing instance, schedule, or prepared request, then applies only
parameters explicitly supplied by the caller. It does not decide whether the
result will be submitted through POST or PATCH.

Output without ETP is flat. Output for ETP contains configuration and root-level
endpoints. Nested sources for ETP use their configuration object; a flat instance
response supplies its available definition fields. Result pages and JSON strings
are rejected. The selected API version controls the output format; nested sources
for ETP are not accepted as inputs without ETP.

Existing configuration fields, IDs, action IDs, start times, schedule settings,
and additional fields are retained unless explicitly overridden. Known response
metadata such as self, status, percent_completed, endpoint_results, end_time,
last_run, and next_run is excluded, as are signatures. The outer resource type
is not used as the configuration type. The caller is responsible for choosing
identities and timestamps appropriate to the intended request.

FromAutomation does not generate configuration IDs, action IDs, organization IDs,
or start times. Missing or invalid required identities for ETP must be supplied
explicitly using ConfigurationId and OrganizationId. In particular, a flat
AutomationInstance.id may contain an execution timestamp and cannot be used as
an ETP configuration GUID without an explicit caller override.

Name, Actions, and Endpoints are mandatory for Create and CreateSchedule.
Create additionally requires RetryMinutes; CreateSchedule requires Schedule.
FromAutomation inherits these fields; explicit parameters replace the corresponding
property or complete collection. A source with empty or missing actions requires
an explicit Actions value. A source without endpoints requires explicit Endpoints.
No follow-up API lookup is performed to retrieve missing action configuration.

Filters in supplied or inherited actions use the same local validation as
[New-Action1AutomationActionFilter](New-Action1AutomationActionFilter.md).
update_security_severities, update_sources, and update_types require supported
fixed choices. update_names and update_vendors preserve free text, including
asterisks and other symbols. Unknown filter names retain structural validation.
Invalid known choices are rejected when constructing or rebuilding either a
run-now or scheduled configuration. Filter ordering and contents are preserved.

Definitions containing settings are checked as schedules, allowing empty targets
only for DISABLED settings. Other definitions require nonempty targets. Nested
action, parameter, target, and extension objects are reused, so later edits to
those objects can affect the source. No deep copy or JSON round trip is performed.

Schedule replaces all three inherited timing fields together. ExistingSchedule is
an alias for ExistingAutomation. Converting an instance into a schedule requires
a complete Schedule object and removes its inherited run-now start_time from the
new configuration. RetryMinutes and StartTime cannot be supplied for a scheduled
configuration. Omit Schedule to retain inherited timing fields. Inherited schedules
are also validated; invalid timing fields require a complete replacement Schedule.
Schedule accepts a dictionary or PSCustomObject with three nonempty string fields.
retry_minutes must be a positive Int32 integer string; settings must be DISABLED
or a valid ONCE, EVERY, WEEKLY, or MONTHLY expression; settings_timezone must be
UTC or LOCALTIME. Other Schedule properties are ignored. Arrays and JSON text are
rejected. The three fields are copied without retaining the Schedule object.

Pass the result to **Start-Action1Automation -AutomationConfiguration** for run-now
POST, **New-Action1Automation -AutomationConfiguration** for schedule POST,
or **Update-Action1Automation -AutomationConfiguration** for schedule PATCH.
The builder does not choose POST or PATCH. For a schedule clone, explicitly assign
a fresh ConfigurationId for ETP; for updates, retain the stored configuration.id.
The schedule resource ID is passed separately as AutomationInstanceId to the update
command. Creation parameter sets can construct a complete replacement for an update.

The configured base URI selects the standard or ETP output format at construction
time. Unsupported API versions are rejected before a definition is constructed.
Both Create and reuse of an existing definition follow the configured session.
Call **Set-Action1Region** before building a definition. Construction reads local
module state without making an API request. RetryMinutes is a retry deadline/maintenance
window, not an interval between attempts, and is serialized as a string.

A run-now Automation definition is the request object used to create an
Automation instance with **Start-Action1Automation**. There is no separate public
Automation Instance Definition builder: this command supplies that role. The
instance is the execution resource returned by the service and read with
**Get-Action1AutomationInstance**. Its resource ID is used by
**Stop-Action1AutomationInstance**, while the ETP `configuration.id` identifies the
signed configuration. Do not interchange those IDs.

The construction flow is filter -> action -> real target reference -> unsigned
definition -> Start -> instance discovery -> detail read -> Stop. For a source
instance, retrieve its details first, then use ExistingAutomation and supply
missing actions or targets. For a separate run, explicitly choose a fresh
configuration GUID and current start time. See the complete examples below.

Unless stated otherwise, the examples use the API version supporting ETP and
the configured default test organization. Configure credentials first, then
select the region with `Set-Action1Region -ETP`. Builder output follows the configured session.
The endpoint and Automation getters contact Action1 and require an authenticated
session; the builders themselves only construct objects locally. Configure
**Set-Action1Sign** before submitting a definition for ETP. See the related
submission command for the complete create/read/cleanup flow.

## EXAMPLES

### Example 1: Build a run-now Automation definition from scratch

```powershell
$endpoints = @(Get-Action1Endpoints -Status Connected -ErrorAction Stop)
if ($endpoints.Count -eq 0) { throw 'No connected test endpoint was returned.' }
$target = New-Action1AutomationEndpoints -Id $endpoints[0].id -Type Endpoint

$filter = New-Action1AutomationActionFilter -Name update_types `
    -Values 'Security Updates' -Operator include
$action = New-Action1AutomationAction -Name 'Security updates' `
    -ActionType DeployUpdate -Scope MatchingFilters -Filters @($filter) `
    -RebootOptions @{ auto_reboot = 'no' }

$runName = 'Documentation run ' + [guid]::NewGuid().ToString('N')
$definition = New-Action1AutomationConfiguration -Name $runName `
    -Actions @($action) -Endpoints @($target) -RetryMinutes 10 `
    -OrganizationId (Get-Action1DefaultOrgId) `
    -StartTime ([DateTimeOffset]::UtcNow)

$definition | ConvertTo-Json -Depth 100
```

Selects a real connected endpoint, then builds filter -> action -> target collection ->
run-now definition. No instance is created until **Start-Action1Automation** is called.
Create generates `configuration.id` when omitted and uses the supplied UTC start time.

### Example 2: Build from an existing instance with a fresh identity and start time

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
    -Name $runName -Actions @($action) -Endpoints @($target) -RetryMinutes 10 `
    -OrganizationId (Get-Action1DefaultOrgId) `
    -ConfigurationId ([guid]::NewGuid().ToString()) `
    -StartTime ([DateTimeOffset]::UtcNow)
```

Uses `$action` and `$target` from Example 1 as explicit replacements. This also covers
instance responses whose actions or targets are empty. The source execution ID is
not treated as a configuration GUID. Other available definition fields are inherited;
response metadata and signatures are omitted.

### Example 3: Start the definition, discover its instance, read it, and stop it

```powershell
# Save both completed and active IDs before submitting the definition.
$beforeIds = @(
    @(Get-Action1AutomationInstances -ErrorAction Stop) +
    @(Get-Action1AutomationInstances -NotCompleted -ErrorAction Stop) |
        Select-Object -ExpandProperty id -Unique
)
$startResponse = Start-Action1Automation -AutomationConfiguration $definition `
    -Force -ErrorAction Stop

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

Continues with `$definition` and `$runName` from Example 1 or 2. List discovery uses
both completed and active runs because the default getter returns completed runs.
The fresh instance ID comes from the list difference and exact generated name,
rather than from `configuration.id` or an assumed submission-response field.
Stopping leaves execution history readable and does not undo completed actions.

### Example 4: Rebuild an unsigned definition from saved JSON

```powershell
$saved = Get-Content -LiteralPath '.\AutomationConfiguration.json' -Raw | ConvertFrom-Json
$definition = New-Action1AutomationConfiguration -ExistingAutomation $saved `
    -Name ('Rebuilt run ' + [guid]::NewGuid().ToString('N')) -RetryMinutes 11 `
    -ConfigurationId ([guid]::NewGuid().ToString()) `
    -StartTime ([DateTimeOffset]::UtcNow)
```

Requires a saved definition for ETP with usable actions, targets, and organization ID.
A new configuration identity and timestamp are explicit caller choices. The builder
returns an unsigned object; submission signs the final configuration again.

### Example 5: Build an equivalent body without ETP

Configure a session for an enterprise without ETP first. Resolve `$action` and
`$target` as shown in Example 1 for that organization. The builder follows this session.

```powershell
$legacyDefinition = New-Action1AutomationConfiguration -Name 'Legacy test run' `
    -Actions @($action) -Endpoints @($target) -RetryMinutes 10
```

Output without ETP is flat; omit the
ETP-only OrganizationId, ConfigurationId, and StartTime parameters. Submit
this body only through a session configured for an enterprise without ETP.

### Example 6: Build and submit a disabled schedule from scratch

Use the action and target from Example 1 in the configured ETP session.

```powershell
$scheduleConfiguration = New-Action1AutomationConfiguration `
    -Name 'Documentation disabled schedule' -Actions @($action) -Endpoints @($target) `
    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 10) `
    -OrganizationId (Get-Action1DefaultOrgId)

$response = New-Action1Automation `
    -AutomationConfiguration $scheduleConfiguration -Force -ErrorAction Stop
```

Returns a nested configuration with root-level endpoints and no signatures or default
start_time. The submission command signs the final ETP configuration. In a session
without ETP, omit OrganizationId to build the equivalent flat schedule body. See
**New-Action1Automation** for schedule discovery and cleanup of a test schedule.

### Example 7: Rebuild an existing schedule for an update

```powershell
$scheduleId = Read-Host 'Test schedule resource ID'
$details = Get-Action1Automation `
    -AutomationId $scheduleId -ErrorAction Stop
$updateConfiguration = New-Action1AutomationConfiguration -ExistingAutomation $details `
    -Name 'Documentation updated schedule' `
    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 11)
$response = Update-Action1Automation -AutomationInstanceId $scheduleId `
    -AutomationConfiguration $updateConfiguration -Force -ErrorAction Stop
```

Preserves configuration identity, actions, endpoints, and extensions while excluding
response metadata and stale signatures. The source remains unchanged at the top level.
The submission command signs the changed configuration before PATCH. ExistingSchedule
can be used as an alias for ExistingAutomation.

### Example 8: Clone an existing schedule with a new configuration identity

```powershell
$scheduleId = Read-Host 'Source schedule resource ID'
$source = Get-Action1Automation `
    -AutomationId $scheduleId -ErrorAction Stop
$cloneConfiguration = New-Action1AutomationConfiguration -ExistingAutomation $source `
    -Name ('Documentation clone ' + [guid]::NewGuid().ToString('N')) `
    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 10) `
    -OrganizationId (Get-Action1DefaultOrgId) `
    -ConfigurationId ([guid]::NewGuid().ToString())
$response = New-Action1Automation `
    -AutomationConfiguration $cloneConfiguration -Force -ErrorAction Stop
```

Reads a full source schedule and assigns a fresh configuration GUID before POST.
Supply Actions or Endpoints explicitly if the response omits those required fields.

## PARAMETERS

### -Actions

The complete nonempty action array. Required for Create and CreateSchedule; otherwise inherited. Explicit use replaces the entire array. Null and malformed entries are rejected.

```yaml
Type: Object[]
Parameter Sets: Create, CreateSchedule
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

```yaml
Type: Object[]
Parameter Sets: FromAutomation
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ConfigurationId

Requires the API version supporting ETP. Explicitly overrides the configuration GUID. Create generates an ID when omitted. FromAutomation retains the source ID and never generates a replacement.

```yaml
Type: String
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: A new GUID for Create; source ID for FromAutomation
Accept pipeline input: False
Accept wildcard characters: False
```

### -Endpoints

The explicit target array. Required for Create and CreateSchedule; otherwise inherited. An empty array is accepted only when the resulting definition is a DISABLED schedule. Null is rejected.

```yaml
Type: Object[]
Parameter Sets: Create, CreateSchedule
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

```yaml
Type: Object[]
Parameter Sets: FromAutomation
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -ExistingAutomation

An instance, schedule, or prepared configuration as a dictionary or PSCustomObject. Optional overrides supplement or replace its fields. Supply one object, not a result page, JSON string, or array. ExistingSchedule is an alias with the same inheritance behavior.

```yaml
Type: Object
Parameter Sets: FromAutomation
Aliases: ExistingSchedule

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Name

The automation name. Required for Create and CreateSchedule; otherwise inherited and replaced only when explicitly supplied. Must be nonempty and non-whitespace.

```yaml
Type: String
Parameter Sets: Create, CreateSchedule
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

```yaml
Type: String
Parameter Sets: FromAutomation
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -OrganizationId

Requires the API version supporting ETP. Explicitly overrides organization_id. Create uses the local default organization when omitted. FromAutomation preserves the source and requires an explicit value if missing or invalid.

```yaml
Type: String
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: Configured default for Create; source value for FromAutomation
Accept pipeline input: False
Accept wildcard characters: False
```

### -RetryMinutes

Positive catch-up and maintenance window in minutes, serialized as retry_minutes
string. Required for new run-now configurations (Create). FromAutomation accepts
this override only for run-now configurations. Scheduled configurations get this
value from Schedule, or inherit it when Schedule is omitted. This value is
independent of recurrence minutes in an EVERY expression.

```yaml
Type: Int32
Parameter Sets: Create
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

```yaml
Type: Int32
Parameter Sets: FromAutomation
Aliases:

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Schedule

The validated object returned by New-Action1AutomationSchedule, or a dictionary or
PSCustomObject with retry_minutes, settings, and settings_timezone string fields.
Replaces all three timing fields together; cannot be combined with RetryMinutes
or StartTime. UTC and LOCALTIME are supported. Omission selects run-now creation
or preserves inherited timing when using ExistingAutomation. DISABLED creates a
stored, disabled schedule rather than a run-now configuration.

```yaml
Type: Object
Parameter Sets: CreateSchedule
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

```yaml
Type: Object
Parameter Sets: FromAutomation
Aliases:

Required: False
Position: Named
Default value: Source timing fields
Accept pipeline input: False
Accept wildcard characters: False
```

### -StartTime

Requires the API version supporting ETP and a run-now configuration. Explicit values
are converted to UTC and formatted as yyyy-MM-dd_HH-mm-ss. Create defaults to current
UTC time. FromAutomation retains the original value or its absence for a run.
Supplying Schedule removes inherited start_time. Scheduled configurations cannot
contain a run-now start_time.

```yaml
Type: DateTimeOffset
Parameter Sets: Create, FromAutomation
Aliases:

Required: False
Position: Named
Default value: Current UTC time for new runs; source value or absence for FromAutomation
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

Returns one Automation Configuration PSCustomObject containing the complete unsigned
request body, including endpoints. API 3 output is flat. API 4 output contains a
configuration property with type AutomationScheduleConfiguration and root-level
endpoints. Nested objects may share source references.

## NOTES

The body version and organization must match the submission URI. The builder does
not infer POST/PATCH intent or reset inherited identities. Run timestamps are
preserved unless overridden, or removed by an explicit Schedule replacement.
Preserving, removing, or overriding IDs is the caller's responsibility.

A flat instance's execution ID is preserved as supplied, not parsed into a
configuration ID. ETP GUID validation still applies; explicitly override the
configuration identity when necessary. Captured instance lists contain empty
actions arrays and cannot supply a complete action definition on their own.

Create still generates missing action IDs for ETP. FromAutomation retains the
presence or absence of existing action IDs. `start_time` for ETP, when present,
is checked for format; an absent source start time is not invented.

**Start-Action1Automation**, **New-Action1Automation**, and
**Update-Action1Automation** sign the completed ETP configuration and attach
root-level signatures using credentials configured with **Set-Action1Sign**.
Changing a configuration requires a new signature. Generated Create timestamps
use UTC as the module convention. The service validates submitted action
parameters and required fields; structural validation does not prove server acceptance.

## RELATED LINKS

[New-Action1AutomationSchedule](New-Action1AutomationSchedule.md)
[New-Action1AutomationAction](New-Action1AutomationAction.md)
[New-Action1AutomationEndpoints](New-Action1AutomationEndpoints.md)
[New-Action1Automation](New-Action1Automation.md)
[Update-Action1Automation](Update-Action1Automation.md)
[Get-Action1Automation](Get-Action1Automation.md)
[Get-Action1AutomationInstance](Get-Action1AutomationInstance.md)
[Start-Action1Automation](Start-Action1Automation.md)
[New-Action1AutomationActionFilter](New-Action1AutomationActionFilter.md)
[Get-Action1AutomationInstances](Get-Action1AutomationInstances.md)
[Stop-Action1AutomationInstance](Stop-Action1AutomationInstance.md)
[Get-Action1Endpoints](../endpoint/Get-Action1Endpoints.md)
[Get-Action1EndpointGroups](../endpointgroup/Get-Action1EndpointGroups.md)
