---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Update-Action1Script

## SYNOPSIS

Updates an Action1 script from a supplied definition.

## SYNTAX

```
Update-Action1Script [-ScriptId] <String> [[-ScriptConfiguration] <Object>]
 [-Force] [-WhatIf] [-Confirm] [<CommonParameters>]
```

## DESCRIPTION

Updates the script identified by **ScriptId** by sending the supplied definition
as the body of a PATCH request to `/scripts/all/{scriptId}`. The command uses the
configured module base URI and returns the API response without changing its
properties. A default organization is not required for this route; script scope
is supplied by the definition.

Supply the body schema expected by the configured session. Without ETP, the
script fields are at the root and the body passes through unchanged, without
signing or signature validation. With ETP, script fields are nested inside
`configuration`, whose `type` is `ScriptConfiguration`. The command signs this
final configuration using session credentials configured with **Set-Action1Sign**
and replaces root `signatures` with one new entry. Signing updates the supplied
object in place. Existing nonempty string script configuration IDs are preserved;
a missing or empty ID is generated as a GUID. Preserve the existing configuration
ID when updating a script. **ScriptId** supplies only the request path and is not
copied into the configuration.

Shared scripts use `all` as the signature reference's `organization_id`. When
`configuration.organization_id` is absent, the reference uses `all` without adding
that property to the signed configuration. When present, `organization_id` can be
`all` for shared scope or a GUID for a dedicated organization. The supplied value
is preserved in the configuration and copied to the signature reference. The
PATCH route remains `/scripts/all/{scriptId}` for either scope.

Signing errors, a null signing result,
or invalid signature structure prevent submission. Signature structure validation
does not verify cryptographic validity or server acceptance.

The command submits the supplied body without retrieving or merging existing
script fields or converting between schemas. For ETP, supply the complete intended
configuration to sign. Convert JSON text or file contents with **ConvertFrom-Json**
before passing the definition.

Use **-Confirm** to request confirmation or **-Force** to suppress confirmation
prompts. **-WhatIf** skips version resolution, signing, and the PATCH request,
including when **-Force** is specified.

## EXAMPLES

### Example 1: Update a script from a saved ETP request body

```powershell
# Configure credentials and an ETP-enabled region before this example.
$passphrase = Read-Host 'Action1 signing passphrase' -AsSecureString
Set-Action1Sign -Action1KeyPath 'C:\Keys\Action1.key' -Passphrase $passphrase

$scriptId = Read-Host 'Script resource ID to update'
$scriptConfiguration = Get-Content -LiteralPath '.\update-script-etp.json' -Raw |
    ConvertFrom-Json
$scriptConfiguration.configuration.description = 'Updated script description'
Update-Action1Script -ScriptId $scriptId -ScriptConfiguration $scriptConfiguration `
    -Force -ErrorAction Stop
```

Loads an ETP request with nested `configuration`, retains its stored ID, edits
the description, and submits the newly signed definition. Prior signatures in
the file are replaced. This command updates the stored script definition.

### Example 2: Update a script in a session without ETP

```powershell
# Use a session configured without ETP for this flat request body.
$scriptId = Read-Host 'Script resource ID to update'
$scriptConfiguration = @{
    name = 'Report Windows host name'
    description = 'Reports the computer name.'
    reboot_exit_codes = ''
    platform = 'Windows'
    language = 'PowerShell'
    builtin = 'no'
    status = 'Published'
    params = @()
    file_name = ''
    script_text = 'Write-Output $env:COMPUTERNAME'
}
Update-Action1Script -ScriptId $scriptId -ScriptConfiguration $scriptConfiguration -Confirm
```

Sends the flat definition unchanged after confirmation, without signing it.

### Example 3: Preview an update

```powershell
$scriptId = Read-Host 'Script resource ID to update'
$scriptConfiguration = Get-Content -LiteralPath '.\update-script.json' -Raw |
    ConvertFrom-Json
Update-Action1Script -ScriptId $scriptId -ScriptConfiguration $scriptConfiguration -Force -WhatIf
```

Previews the update without changing or signing the definition or sending PATCH.

## PARAMETERS

### -ScriptId

Specifies the resource ID of the script to update in the request path. The value
cannot be null or empty. Script resource IDs can be non-GUID strings.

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

### -ScriptConfiguration

Specifies the PATCH body as a PowerShell object, such as a hashtable or an object
returned by **ConvertFrom-Json**. A supplied value cannot be null or empty.
Although optional at parameter binding, a definition is required to send an
update request. If omitted, the command reports an error without sending a
request; **-WhatIf** can preview the operation without one.

Use a flat script body without ETP or nested `configuration` with ETP. Signing
updates the object in place and replaces prior root signatures. The command does
not parse a JSON string or merge existing script values into this body.
For `ScriptConfiguration`, `organization_id` is optional. If supplied, use `all`
for shared scope or a GUID for a dedicated organization.

```yaml
Type: Object
Parameter Sets: (All)
Aliases:

Required: False
Position: 1
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Confirm

Prompts you for confirmation before updating the script.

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

Shows what would happen without signing the definition or sending the PATCH request.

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

### System.Object

Returns the Action1 API response for the updated script without changing its properties.

## NOTES

The command reports an error if the request helper returns null. Terminating
signing and request errors are propagated to the caller. An unsupported or
malformed API version in the configured base URI prevents submission.

After signing, any configuration edits require signing again before submission.

## RELATED LINKS

[Get-Action1Script](Get-Action1Script.md)
[Get-Action1Scripts](Get-Action1Scripts.md)
[New-Action1Script](New-Action1Script.md)
[Remove-Action1Script](Remove-Action1Script.md)
[Set-Action1Credentials](../configuration/Set-Action1Credentials.md)
[Set-Action1Region](../configuration/Set-Action1Region.md)
[Set-Action1Sign](../configuration/Set-Action1Sign.md)
