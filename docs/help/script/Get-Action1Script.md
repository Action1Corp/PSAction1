---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1Script

## SYNOPSIS

Gets one Action1 script by ID.

## SYNTAX

```
Get-Action1Script [-ScriptId] <String> [<CommonParameters>]
```

## DESCRIPTION

Gets a script by sending a single GET request to `/scripts/all/{scriptId}`.
This route does not require a default organization.

The command uses the configured module base URI and returns the API response
object without changing its properties. It does not use pagination.

## EXAMPLES

### Example 1: Get a script by ID

```powershell
Get-Action1Script -ScriptId 'synthetic_script'
```

Gets the specified script. Replace the example ID with an ID returned by
**Get-Action1Scripts**.

### Example 2: Display script details

```powershell
Get-Action1Script 'synthetic_script' | Format-List
```

Passes the script ID positionally and displays the returned fields.

## PARAMETERS

### -ScriptId

Specifies the ID of the script to retrieve. The value cannot be null or empty.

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

### System.Object

Returns the script object returned by Action1.

## NOTES

The command uses **Invoke-Action1ApiRequest** to send a single GET request.
A null API response is returned as null. Terminating request errors are
propagated to the caller.

## RELATED LINKS

[Get-Action1Scripts](Get-Action1Scripts.md)
[Set-Action1Credentials](../configuration/Set-Action1Credentials.md)
[Set-Action1Region](../configuration/Set-Action1Region.md)
