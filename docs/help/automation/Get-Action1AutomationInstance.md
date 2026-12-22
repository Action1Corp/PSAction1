---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1AutomationInstance

## SYNOPSIS

Gets one running or completed automation instance by its execution ID.

## SYNTAX

```
Get-Action1AutomationInstance [-AutomationInstanceId] <String> [<CommonParameters>]
```

## DESCRIPTION

Gets an automation instance from
`/automations/instances/{orgId}/{automationInstanceId}` by using the module
default organization configured by **Set-Action1DefaultOrg**.

The command calls the shared API request helper without pagination and returns
the response object without changing its properties.

An instance represents one running or completed automation execution. Obtain its
ID from **Get-Action1AutomationInstances**. Use **Get-Action1Automation** with an
automation ID to read the saved resource and its schedule settings. Instance IDs
and saved automation IDs identify different resources.

## EXAMPLES

### Example 1: Get an automation instance by ID

```powershell
Get-Action1AutomationInstance -AutomationInstanceId '11111111-1111-1111-1111-111111111111'
```

Gets the specified automation instance in the current organization.

### Example 2: Display automation instance details

```powershell
Get-Action1AutomationInstance '11111111-1111-1111-1111-111111111111' |
    Format-List
```

Passes the automation instance ID positionally and displays all returned fields.

### Example 3: Inspect a completed execution and its endpoint results

```powershell
$instances = @(Get-Action1AutomationInstances -ErrorAction Stop)
if ($instances.Count -eq 0) {
    Write-Error 'No completed instance was returned.'
    return
}
$instanceId = [string]$instances[0].id
Get-Action1AutomationInstance -AutomationInstanceId $instanceId
Get-Action1AutomationInstanceEndpointsResults -AutomationInstanceId $instanceId
```

Uses the execution ID consistently. Add NotCompleted to the list getter when
selecting an active or pending execution.

## PARAMETERS

### -AutomationInstanceId

Specifies the ID of the automation instance to retrieve. The value cannot be
null or empty.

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

Returns the automation instance object returned by Action1.

## NOTES

Requires the default Action1 organization to be configured with
**Set-Action1DefaultOrg**.

The command uses **Invoke-Action1ApiRequest** to send a single GET request.

## RELATED LINKS

[Get-Action1AutomationInstances](Get-Action1AutomationInstances.md)
[Set-Action1DefaultOrg](../configuration/Set-Action1DefaultOrg.md)
[Start-Action1Automation](Start-Action1Automation.md)
[Get-Action1AutomationInstanceEndpointsResults](Get-Action1AutomationInstanceEndpointsResults.md)
[Stop-Action1AutomationInstance](Stop-Action1AutomationInstance.md)
[Get-Action1Automation](Get-Action1Automation.md)
