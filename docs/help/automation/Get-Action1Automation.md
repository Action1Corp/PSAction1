---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1Automation

## SYNOPSIS

Gets one saved automation by ID for the current Action1 organization.

## SYNTAX

```
Get-Action1Automation [-AutomationId] <String> [<CommonParameters>]
```

## DESCRIPTION

Gets a saved automation from `/automations/schedules/{orgId}/{automationId}` using
the module default organization configured by **Set-Action1DefaultOrg**. The API
calls this resource AutomationSchedule. Its configuration contains the name,
actions, and schedule settings, with endpoint references stored separately.

Returns the service response unchanged without pagination. Use
**Get-Action1AutomationConfiguration** to extract configuration fields from either
a flat or nested response, and **Get-Action1AutomationEndpoints** to extract target
references. These helpers prepare values for an update or a new configuration.
**Get-Action1AutomationInstance** reads a particular running or completed execution.

## EXAMPLES

### Example 1: Get an automation by ID

```powershell
Get-Action1Automation -AutomationId '11111111-1111-1111-1111-111111111111'
```

Gets the specified automation in the current organization.

### Example 2: Display automation details

```powershell
Get-Action1Automation '11111111-1111-1111-1111-111111111111' |
    Format-List
```

Passes the automation ID positionally and displays all returned fields.

### Example 3: Reuse an automation's actions and endpoints in a new configuration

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

Builds a new configuration from selected stored fields and passes targets
separately. For ETP, the builder creates a new configuration GUID. WhatIf previews
creation of the automation. See **Start-Action1Automation** for a RunNow variant.

## PARAMETERS

### -AutomationId

Specifies the ID of the automation to retrieve. The value cannot be
null or empty. This parameter supplies the `{automationId}` path segment.

```yaml
Type: String
Parameter Sets: (All)
Aliases:

Required: True
Position: 0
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

Returns the automation object returned by Action1.

## NOTES

Requires the default Action1 organization to be configured with
**Set-Action1DefaultOrg**.

The command uses **Invoke-Action1ApiRequest** to send a single GET request.

## RELATED LINKS

[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)

[Get-Action1AutomationEndpoints](Get-Action1AutomationEndpoints.md)

[Get-Action1Automations](Get-Action1Automations.md)
[Set-Action1DefaultOrg](../configuration/Set-Action1DefaultOrg.md)
[New-Action1Automation](New-Action1Automation.md)
[Start-Action1Automation](Start-Action1Automation.md)
[Get-Action1AutomationInstance](Get-Action1AutomationInstance.md)
