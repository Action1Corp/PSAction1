---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1Automation

## SYNOPSIS

Gets one automation schedule by ID for the current Action1 organization.

## SYNTAX

```
Get-Action1Automation [-AutomationId] <String> [<CommonParameters>]
```

## DESCRIPTION

Gets an automation schedule from
`/automations/schedules/{orgId}/{automationId}` by using the module
default organization configured by **Set-Action1DefaultOrg**.

The command calls the shared API request helper without pagination and returns
the response object without changing its properties.

## EXAMPLES

### Example 1: Get an automation schedule by ID

```powershell
Get-Action1Automation -AutomationId '11111111-1111-1111-1111-111111111111'
```

Gets the specified automation schedule in the current organization.

### Example 2: Display automation schedule details

```powershell
Get-Action1Automation '11111111-1111-1111-1111-111111111111' |
    Format-List
```

Passes the automation schedule ID positionally and displays all returned fields.

## PARAMETERS

### -AutomationId

Specifies the ID of the automation schedule to retrieve. The value cannot be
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

Returns the automation schedule object returned by Action1.

## NOTES

Requires the default Action1 organization to be configured with
**Set-Action1DefaultOrg**.

The command uses **Invoke-Action1ApiRequest** to send a single GET request.

## RELATED LINKS

[Get-Action1AutomationConfiguration](Get-Action1AutomationConfiguration.md)

[Get-Action1AutomationEndpoints](Get-Action1AutomationEndpoints.md)

[Get-Action1Automations](Get-Action1Automations.md)
[Set-Action1DefaultOrg](../configuration/Set-Action1DefaultOrg.md)
