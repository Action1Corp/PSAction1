---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Stop-Action1AutomationInstance

## SYNOPSIS

Requests that a running automation instance stop in the current organization.

## SYNTAX

```
Stop-Action1AutomationInstance [-AutomationInstanceId] <String> [-Force] [-WhatIf] [-Confirm]
 [<CommonParameters>]
```

## DESCRIPTION

Requests that an automation instance stop by sending POST without a body to
`/automations/instances/{orgId}/{instanceId}/stop` using the default organization
configured by **Set-Action1DefaultOrg**. An instance is a running or completed
automation execution. Select an active instance with
**Get-Action1AutomationInstances -NotCompleted** and inspect it with
**Get-Action1AutomationInstance** before requesting a stop.

Supply the execution's **AutomationInstanceId**. The saved automation ID and
configuration.id identify different objects. **Start-Action1Automation** submits
a configuration and targets for a new run; use the instance list to find that
execution. See its examples for complete construction and instance discovery.

Stopping does not undo completed endpoint actions or delete execution history.
The saved automation and its schedule settings remain available. Change future
scheduled executions with **Update-Action1Automation**, or remove the saved
automation with **Remove-Action1Automation**. A completed instance may have no
remaining work to stop.

The command prompts for confirmation by default. **-WhatIf** skips the POST
request. **-Force** suppresses confirmation while honoring **-WhatIf**. No
configuration body or signing credentials are required for the stop request.

## EXAMPLES

### Example 1: Select, inspect, and stop an active instance

```powershell
$instances = @(Get-Action1AutomationInstances -NotCompleted -ErrorAction Stop)
$instances | Select-Object id, name, status
$instanceId = Read-Host 'Automation instance ID to stop'
$selected = @($instances | Where-Object { $_.id -eq $instanceId })
if ($selected.Count -ne 1) {
    Write-Error 'Select exactly one returned instance ID.'
    return
}
$instance = Get-Action1AutomationInstance -AutomationInstanceId $instanceId `
    -ErrorAction Stop
if ($null -eq $instance -or $instance.id -ne $instanceId) {
    Write-Error 'Instance read-back failed.'
    return
}
$response = Stop-Action1AutomationInstance -AutomationInstanceId $instanceId `
    -ErrorAction Stop
```

Lists active executions, reads the selected instance, and prompts before stopping.
The instance can finish between the list and stop requests; completed actions
remain completed.

### Example 2: Preview a stop and inspect execution history

```powershell
$instanceId = Read-Host 'Automation instance ID'
Stop-Action1AutomationInstance -AutomationInstanceId $instanceId -Force -WhatIf
Get-Action1AutomationInstance -AutomationInstanceId $instanceId
Get-Action1AutomationInstanceEndpointsResults -AutomationInstanceId $instanceId
```

WhatIf skips the stop request even with Force. The separate getters still run and
read instance history and endpoint results. Use the same execution instance ID
with all three commands.

## PARAMETERS

### -AutomationInstanceId

Specifies the ID of the automation instance to stop. The value cannot be null
or empty.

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

### -Confirm

Prompts you for confirmation before running the cmdlet.

```yaml
Type: SwitchParameter
Parameter Sets: (All)
Aliases: cf

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Force

Suppresses confirmation prompts. This parameter does not override **-WhatIf**.

```yaml
Type: SwitchParameter
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: False
Accept pipeline input: False
Accept wildcard characters: False
```

### -WhatIf

Shows what would happen if the cmdlet runs without sending the POST request.

```yaml
Type: SwitchParameter
Parameter Sets: (All)
Aliases: wi

Required: False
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

Returns the stop API response unchanged. Acknowledgment of the request does not
establish that every endpoint has stopped. Inspect the instance and its endpoint
results to follow execution status.

## NOTES

Requires the default Action1 organization to be configured with
**Set-Action1DefaultOrg**. The request URL uses that default organization.

The command reports an error if the request helper returns a null response.

## RELATED LINKS

[Start-Action1Automation](Start-Action1Automation.md)
[Get-Action1AutomationInstances](Get-Action1AutomationInstances.md)
[Get-Action1AutomationInstance](Get-Action1AutomationInstance.md)
[Set-Action1DefaultOrg](../configuration/Set-Action1DefaultOrg.md)
[New-Action1AutomationConfiguration](New-Action1AutomationConfiguration.md)
[Update-Action1Automation](Update-Action1Automation.md)
[Remove-Action1Automation](Remove-Action1Automation.md)
[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)
