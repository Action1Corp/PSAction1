---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Remove-Action1Automation

## SYNOPSIS

Deletes a saved automation from the current Action1 organization.

## SYNTAX

```
Remove-Action1Automation [-AutomationId] <String> [-Force] [-WhatIf] [-Confirm] [<CommonParameters>]
```

## DESCRIPTION

Deletes a saved automation by sending DELETE to
`/automations/schedules/{orgId}/{automationId}` using the module default
organization configured by **Set-Action1DefaultOrg**. AutomationId identifies
the saved resource returned by **Get-Action1Automations** or
**Get-Action1Automation**. Its configuration includes actions and schedule settings.
The API route and response type AutomationSchedule refer to that automation.

To stop a running execution, use **Stop-Action1AutomationInstance** with its
execution instance ID. This command accepts the saved automation ID; it does not
send an instance stop request.

The command uses **ConfirmImpact = High** and prompts for confirmation by default.
**-WhatIf** skips default organization initialization and the DELETE request.
**-Force** or **-Confirm:$false** suppresses confirmation. Force still honors WhatIf.

## EXAMPLES

### Example 1: Inspect and delete a saved automation

```powershell
$automationId = Read-Host 'Automation ID to remove'
$automation = Get-Action1Automation -AutomationId $automationId -ErrorAction Stop
$automation | Get-Action1AutomationConfiguration | Format-List
Remove-Action1Automation -AutomationId $automationId -ErrorAction Stop
```

Reads the automation and displays its configuration, then prompts before deletion.
Use the saved automation resource ID rather than an execution instance ID.

### Example 2: Delete an automation without prompting

```powershell
$automationId = Read-Host 'Automation ID to remove'
Remove-Action1Automation -AutomationId $automationId -Force -ErrorAction Stop
```

Deletes the specified saved automation without confirmation.

### Example 3: Preview deleting an automation

```powershell
$automationId = Read-Host 'Automation ID to remove'
Remove-Action1Automation -AutomationId $automationId -Force -WhatIf
```

Shows the operation and returns Status = Skipped without making an API request,
even with Force. The result's AutomationInstanceId property contains the saved
automation ID supplied to AutomationId; its property name is retained for compatibility.

## PARAMETERS

### -AutomationId

Specifies the ID of the automation to delete. This value supplies the
`{automationId}` path segment. Supply a single ID containing only ASCII letters,
digits, hyphens, underscores, periods, or tildes. The value cannot be null, empty,
`.` or `..`. URLs, paths, percent-encoded values, whitespace, query strings, and
fragments are rejected during parameter binding, before confirmation or any API
request. This validation also applies with **-Force** and **-WhatIf**.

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

Prompts you for confirmation before deleting the automation.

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

Shows what would happen if the cmdlet runs without sending the DELETE request.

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

Returns a result containing **AutomationInstanceId**, **Status**, and **Response**.
**AutomationInstanceId** contains the ID supplied through **AutomationId** and
retains its existing name for compatibility.
**Status** is **Removed** when the request succeeds, **Skipped** when
**ShouldProcess** declines the operation, or **Failed** when the request helper
returns null. **Response** contains the raw API response content on success and
is null for skipped or failed operations. Successful empty response content is
returned as an empty string in **Response**.

## NOTES

Requires the default Action1 organization to be configured with
**Set-Action1DefaultOrg**. The request URL uses that default organization.

The command reports an error if the request helper returns a null response.
With **-ErrorAction Stop**, the error terminates the command before a failed
result can be returned.

## RELATED LINKS

[Get-Action1Automations](Get-Action1Automations.md)
[New-Action1Automation](New-Action1Automation.md)
[Update-Action1Automation](Update-Action1Automation.md)
[Set-Action1DefaultOrg](../configuration/Set-Action1DefaultOrg.md)
[Get-Action1Automation](Get-Action1Automation.md)
[Stop-Action1AutomationInstance](Stop-Action1AutomationInstance.md)
