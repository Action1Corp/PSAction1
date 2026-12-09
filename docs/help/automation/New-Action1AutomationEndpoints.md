---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# New-Action1AutomationEndpoints

## SYNOPSIS

Builds a collection of automation endpoint or endpoint-group references locally.

## SYNTAX

```
New-Action1AutomationEndpoints -Id <String[]> -Type <String> [<CommonParameters>]
```

## DESCRIPTION

Creates one object with `id` and `type` for each supplied ID, for use in an
automation's `endpoints` array. The same Type applies to every ID in one call.
No API request is made. Individual endpoint IDs must be GUIDs. Endpoint-group IDs
can be nonempty strings, including the explicit all-endpoints group ID `ALL`.
The returned type is normalized to `Endpoint` or `EndpointGroup`. All IDs are
validated before any references are emitted. Null, empty, and whitespace IDs and
empty ID collections are rejected.

References are emitted individually to the pipeline. Capture the result with
`@(...)` to obtain an array even when supplying one ID. To combine endpoint and
endpoint-group references, collect the output of separate calls with each Type.

For a new definition, obtain an actual ID from **Get-Action1Endpoints** or
**Get-Action1EndpointGroups**, build the references, and pass the collection as
Endpoints to **New-Action1AutomationConfiguration**. The builder does not look up
or create endpoints or groups.

There is no existing-object parameter. A stored target can be reconstructed by
passing its id and type explicitly, or inherited through the enclosing builder's
ExistingAutomation/ExistingSchedule parameter. Explicit Endpoints replaces the
whole target collection. Submission creates an instance or schedule, not a new
endpoint or endpoint group.

Unless stated otherwise, the examples use the API version supporting ETP and
the configured default test organization. Configure credentials first, then
select the region with `Set-Action1Region -ETP`. Builder output follows the configured session.
The endpoint and Automation getters contact Action1 and require an authenticated
session; the builders themselves only construct objects locally. Configure
**Set-Action1Sign** before submitting a definition for ETP. See the related
submission command for the complete create/read/cleanup flow.

## EXAMPLES

### Example 1: Select connected endpoints and build a definition

```powershell
$endpoints = @(Get-Action1Endpoints -Status Connected -ErrorAction Stop |
    Select-Object -First 2)
if ($endpoints.Count -eq 0) { throw 'No connected test endpoint was returned.' }
$automationEndpoints = @(New-Action1AutomationEndpoints -Id $endpoints.id -Type Endpoint)

$filter = New-Action1AutomationActionFilter -Name update_types `
    -Values 'Security Updates' -Operator include
$action = New-Action1AutomationAction -Name 'Security updates' `
    -TemplateId deploy_update -Parameters @{
        scope = 'MatchingFilters'
        filters = @($filter)
        reboot_options = @{ auto_reboot = 'no' }
    }

$runName = 'Documentation run ' + [guid]::NewGuid().ToString('N')
$definition = New-Action1AutomationConfiguration -Name $runName `
    -Actions @($action) -Endpoints $automationEndpoints -RetryMinutes 10 `
    -OrganizationId (Get-Action1DefaultOrgId) `
    -StartTime ([DateTimeOffset]::UtcNow)
```

Resolves up to two connected endpoints before building their references.
The collection belongs in the definition Endpoints array, separately from actions
and action filters. Starting the definition executes its actions on those endpoints.

### Example 2: Select endpoint groups returned by the service

```powershell
$groups = @(Get-Action1EndpointGroups -ErrorAction Stop | Select-Object -First 2)
if ($groups.Count -eq 0) { throw 'No endpoint group was returned.' }
$groupTargets = @(New-Action1AutomationEndpoints -Id $groups.id -Type EndpointGroup)
$scheduleName = 'Documentation group schedule ' + [guid]::NewGuid().ToString('N')
$definition = New-Action1AutomationConfiguration -Name $scheduleName `
    -Actions @($action) -Endpoints $groupTargets `
    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 10) `
    -OrganizationId (Get-Action1DefaultOrgId)
```

Uses `$action` from Example 1 and selects up to two groups. IDs come from the getter rather
than made-up names or automatic ALL selection. The disabled definition can be
submitted through **New-Action1Automation**.

### Example 3: Reconstruct stored endpoint references from an existing schedule

```powershell
$schedules = @(Get-Action1Automations -ErrorAction Stop)
if ($schedules.Count -eq 0) { throw 'No source schedule was returned.' }
$source = Get-Action1Automation `
    -AutomationInstanceId $schedules[0].id -ErrorAction Stop
$sourceTargets = @($source.endpoints | Where-Object { $null -ne $_ })
if ($sourceTargets.Count -eq 0) { throw 'The source schedule has no targets.' }
$automationEndpoints = @(foreach ($sourceTarget in $sourceTargets) {
    New-Action1AutomationEndpoints -Id $sourceTarget.id -Type $sourceTarget.type
})
$definition = New-Action1AutomationConfiguration -ExistingSchedule $source `
    -Endpoints $automationEndpoints `
    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 10)
```

There is no ExistingTarget parameter. Existing IDs and types are passed
explicitly. This rebuilds the entire collection, including mixed endpoints and groups.
The builder checks the reference shape; use the endpoint or endpoint-group getter
again when current target existence must be verified.

## PARAMETERS

### -Id

One or more endpoint GUIDs or endpoint-group IDs. Every ID uses the same Type.
Null, empty, and whitespace entries and empty collections are rejected. A single
ID remains supported.

```yaml
Type: String[]
Parameter Sets: (All)
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Type

The type used for every ID in this call. Accepted values: Endpoint, EndpointGroup.

```yaml
Type: String
Parameter Sets: (All)
Aliases:
Accepted values: Endpoint, EndpointGroup

Required: True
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

Returns one PSCustomObject containing `id` and `type` per supplied ID. Objects are
emitted individually to the pipeline. Use `@(New-Action1AutomationEndpoints ...)`
when a stable array is needed for either one or multiple IDs.

## NOTES

This command constructs references; it does not verify that the targets exist.
It does not require credentials, a region, or a default organization.

## RELATED LINKS

[New-Action1AutomationSchedule](New-Action1AutomationSchedule.md)
[New-Action1AutomationConfiguration](New-Action1AutomationConfiguration.md)
[New-Action1AutomationAction](New-Action1AutomationAction.md)
[Start-Action1Automation](Start-Action1Automation.md)
[New-Action1Automation](New-Action1Automation.md)
[Get-Action1Endpoints](../endpoint/Get-Action1Endpoints.md)
[Get-Action1EndpointGroups](../endpointgroup/Get-Action1EndpointGroups.md)
