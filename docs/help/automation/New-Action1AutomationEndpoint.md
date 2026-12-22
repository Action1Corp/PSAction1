---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# New-Action1AutomationEndpoint

## SYNOPSIS

Builds one automation endpoint or endpoint-group reference locally.

## SYNTAX

```
New-Action1AutomationEndpoint -Id <String> -Type <String> [<CommonParameters>]
```

## DESCRIPTION

Creates one object with `id` and `type` for one supplied ID, for use in an
automation's `endpoints` array. No API request is made. Endpoint IDs must be GUIDs. Endpoint-group IDs
can be nonempty strings, including the explicit all-endpoints group ID `ALL`.
The returned type is normalized to `Endpoint` or `EndpointGroup`. Null, empty,
whitespace, and multiple IDs are rejected.

Returns exactly one reference. Collect separate calls with `@(...)` to build an
array of endpoint and endpoint-group references. For multiple IDs returned by
a getter, call this command once per ID in a foreach loop.

For a new configuration, obtain an actual ID from **Get-Action1Endpoints** or
**Get-Action1EndpointGroups**, build the references, and pass the collection as
Endpoints to **Start-Action1Automation**, **New-Action1Automation**, or
**Update-Action1Automation**. The builder does not look up or create endpoints or groups.

Use **Get-Action1AutomationEndpoints** to extract stored references from an automation
returned by Get-Action1Automation. Pass targets separately from the configuration
to the submission command. An update replaces the whole target collection.
Submission creates an execution instance or saved automation, not endpoints or endpoint groups.

The local action, filter, schedule, and endpoint builders prepare objects without
API calls. Configure credentials, a region, and a default organization before
using getters and building the enclosing configuration. Its format follows the
configured base URI. Configure **Set-Action1Sign** before real ETP submission.
See **New-Action1Automation** and **Start-Action1Automation** for complete
creation and run-now workflows.

## EXAMPLES

### Example 1: Select connected endpoints and build a configuration

```powershell
$endpoints = @(Get-Action1Endpoints -Status Connected -ErrorAction Stop |
    Select-Object -First 2)
if ($endpoints.Count -eq 0) {
    Write-Error 'No connected test endpoint was returned.'
    return
}
$automationEndpoints = @(foreach ($endpoint in $endpoints) {
    New-Action1AutomationEndpoint -Id $endpoint.id -Type Endpoint
})

$filter = New-Action1AutomationActionFilter -Name update_types `
    -Values 'Security Updates' -Operator include
$action = New-Action1AutomationDeployUpdateAction -Name 'Security updates' `
    -Scope MatchingFilters -Filters @($filter) `
    -RebootOptions @{ auto_reboot = 'no' }

$runName = 'Documentation run ' + [guid]::NewGuid().ToString('N')
$configuration = New-Action1AutomationConfiguration -Name $runName `
    -Actions @($action) `
    -Schedule (New-Action1AutomationSchedule -RunNow -RetryMinutes 10)
Start-Action1Automation -AutomationConfiguration $configuration `
    -Endpoints $automationEndpoints -WhatIf
```

Resolves up to two connected endpoints before building their references.
Pass the collection to the submission command through Endpoints, separately from actions
and action filters. Starting the configuration executes its actions on those endpoints.

### Example 2: Select endpoint groups returned by the service

```powershell
$groups = @(Get-Action1EndpointGroups -ErrorAction Stop | Select-Object -First 2)
if ($groups.Count -eq 0) {
    Write-Error 'No endpoint group was returned.'
    return
}
$groupTargets = @(foreach ($group in $groups) {
    New-Action1AutomationEndpoint -Id $group.id -Type EndpointGroup
})
$automationName = 'Documentation group automation ' + [guid]::NewGuid().ToString('N')
$configuration = New-Action1AutomationConfiguration -Name $automationName `
    -Actions @($action) `
    -Schedule (New-Action1AutomationSchedule -Disabled -RetryMinutes 10)
New-Action1Automation -AutomationConfiguration $configuration `
    -Endpoints $groupTargets -WhatIf
```

Uses `$action` from Example 1 and selects up to two groups returned by the service.
WhatIf previews creation of an automation using those group references.

### Example 3: Combine endpoint groups and an endpoint

```powershell
# Use the groups and connected endpoints selected in Examples 1 and 2.
$mixedTargets = @(
    foreach ($group in $groups) {
        New-Action1AutomationEndpoint -Id $group.id -Type EndpointGroup
    }
    New-Action1AutomationEndpoint -Id $endpoints[0].id -Type Endpoint
)
ConvertTo-Json -InputObject $mixedTargets -Depth 5
```

Each call sets its own Type. The resulting array can contain both target types
and can be passed directly as Endpoints to a submission command.

### Example 4: Reconstruct stored endpoint references from an existing automation

```powershell
$automations = @(Get-Action1Automations -ErrorAction Stop)
if ($automations.Count -eq 0) {
    Write-Error 'No source automation was returned.'
    return
}
$source = Get-Action1Automation `
    -AutomationId $automations[0].id -ErrorAction Stop
$automationEndpoints = @(Get-Action1AutomationEndpoints -Automation $source)
$configuration = Get-Action1AutomationConfiguration -Automation $source
$timing = New-Action1AutomationSchedule -Disabled -RetryMinutes 10
$configuration.retry_minutes = $timing.retry_minutes
$configuration.settings = $timing.settings
$configuration.settings_timezone = $timing.settings_timezone
Update-Action1Automation -AutomationId $source.id `
    -AutomationConfiguration $configuration -Endpoints $automationEndpoints -WhatIf
```

Extracts the entire stored collection, including mixed endpoints and groups, and
previews an automation update. Use the endpoint or endpoint-group getter when current
target existence must be verified. Empty targets can be reused for a disabled automation.

## PARAMETERS

### -Id

One endpoint GUID or endpoint-group ID. Null, empty, whitespace, and multiple
IDs are rejected. Use a separate call for each target reference.

```yaml
Type: String
Parameter Sets: (All)
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Type

The type used for the supplied ID. Accepted values: Endpoint, EndpointGroup.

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

Returns exactly one PSCustomObject containing `id` and `type`. Collect calls in
`@(...)` when the submission command needs an array of target references.

## NOTES

Invalid endpoint IDs write an error and return no object by default. Use
`-ErrorAction Stop` to make the error terminating. Suppressing an error with
`SilentlyContinue` or `Ignore` still stops object construction.

This command constructs references; it does not verify that the targets exist.
It does not require credentials, a region, or a default organization.

## RELATED LINKS

[Get-Action1AutomationEndpoints](Get-Action1AutomationEndpoints.md)
[New-Action1AutomationSchedule](New-Action1AutomationSchedule.md)
[New-Action1AutomationConfiguration](New-Action1AutomationConfiguration.md)
[New-Action1AutomationDeploySoftwareAction](New-Action1AutomationDeploySoftwareAction.md)
[New-Action1AutomationDeployUpdateAction](New-Action1AutomationDeployUpdateAction.md)
[New-Action1AutomationRunScriptAction](New-Action1AutomationRunScriptAction.md)
[New-Action1AutomationRebootAction](New-Action1AutomationRebootAction.md)
[New-Action1AutomationUninstallSoftwareAction](New-Action1AutomationUninstallSoftwareAction.md)
[New-Action1AutomationUpdateRingAction](New-Action1AutomationUpdateRingAction.md)
[Start-Action1Automation](Start-Action1Automation.md)
[New-Action1Automation](New-Action1Automation.md)
[Get-Action1Endpoints](../endpoint/Get-Action1Endpoints.md)
[Get-Action1EndpointGroups](../endpointgroup/Get-Action1EndpointGroups.md)
[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
