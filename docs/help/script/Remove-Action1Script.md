---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Remove-Action1Script

## SYNOPSIS

Deletes an Action1 script by its resource ID.

## SYNTAX

```
Remove-Action1Script [-ScriptId] <String> [-Force] [-WhatIf] [-Confirm] [<CommonParameters>]
```

## DESCRIPTION

Deletes a script by sending a DELETE request to `/scripts/all/{scriptId}`.
The command uses the configured module base URI. This route does not require
a default organization.

Use the resource id returned by **Get-Action1Script** or **Get-Action1Scripts**.
The API 4.0 configuration.id can differ and does not select the DELETE route.
To inspect or reuse a definition before deletion, retrieve the script, extract its
body with **Get-Action1ScriptConfiguration**, and edit or copy it through
**New-Action1Script** or **Update-Action1Script**. Deletion accepts only ScriptId
and does not consume a configuration body.

The command uses **ConfirmImpact = High** and prompts for confirmation with the
default confirmation preference. Use **-WhatIf** to preview the operation without
sending the DELETE request. Use **-Force** or **-Confirm:$false** to suppress
confirmation prompts. **-Force** still honors **-WhatIf**.

## EXAMPLES

### Example 1: Delete a script

```powershell
Remove-Action1Script -ScriptId 'synthetic_script'
```

Prompts for confirmation and deletes the specified script if confirmed. Replace
the example ID with an ID returned by **Get-Action1Scripts**.

### Example 2: Delete a script without prompting

```powershell
Remove-Action1Script 'synthetic_script' -Force
```

Passes the script ID positionally and deletes the script without prompting.

### Example 3: Preview a script deletion

```powershell
Remove-Action1Script -ScriptId 'synthetic_script' -Force -WhatIf
```

Shows the deletion operation and returns a result with **Status** set to
**Skipped**, without sending an API request, even when **-Force** is specified.

### Example 4: Inspect an extracted configuration before previewing deletion

```powershell
$scriptId = Read-Host 'Script resource ID to inspect'
$script = Get-Action1Script -ScriptId $scriptId -ErrorAction Stop
$body = Get-Action1ScriptConfiguration -Script $script
$body | ConvertTo-Json -Depth 20
Remove-Action1Script -ScriptId $scriptId -WhatIf
```

Retrieves the full script, displays its unsigned request body without response
metadata, and previews deletion using the resource ID. See New-Action1Script for
retrieving, extracting, editing, and creating a separate copy with a new ETP
configuration ID. See Update-Action1Script to retain identity and update the source.

## PARAMETERS

### -Confirm

Prompts you for confirmation before deleting the script.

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

### -ScriptId

Specifies the ID of the script to delete. Supply a single ID containing only
ASCII letters, digits, hyphens, underscores, periods, or tildes. The value cannot
be null, empty, `.` or `..`. URLs, paths, percent-encoded values, whitespace,
query strings, and fragments are rejected during parameter binding, before
confirmation or any API request. This validation also applies with **-Force**
and **-WhatIf**.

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

Returns a result containing **ScriptId**, **Status**, and **Response**.
**Status** is **Removed** when the request succeeds, **Skipped** when
**ShouldProcess** declines the operation, or **Failed** when the request helper
returns null. **Response** contains the raw API response content on success and
is null for skipped or failed operations. Successful empty response content is
returned as an empty string in **Response**.

## NOTES

The command reports an error if the request helper returns a null response.
With **-ErrorAction Stop**, the error terminates the command before a failed
result can be returned. Terminating request errors are propagated to the caller.

Configure Set-Action1Credentials before Set-Action1Region. Configuration extraction
uses the matching session format. ETP signing is required when submitting a new or
updated script, not when deleting one.

## RELATED LINKS

[Get-Action1Script](Get-Action1Script.md)
[Get-Action1Scripts](Get-Action1Scripts.md)
[Get-Action1ScriptConfiguration](Get-Action1ScriptConfiguration.md)
[New-Action1Script](New-Action1Script.md)
[Update-Action1Script](Update-Action1Script.md)
[Set-Action1Credentials](../configuration/Set-Action1Credentials.md)
[Set-Action1Region](../configuration/Set-Action1Region.md)
