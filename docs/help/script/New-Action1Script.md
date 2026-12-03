---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# New-Action1Script

## SYNOPSIS

Creates an Action1 script from a supplied definition.

## SYNTAX

```
New-Action1Script [-ScriptConfiguration] <Object> [-Force] [-WhatIf] [-Confirm] [<CommonParameters>]
```

## DESCRIPTION

Creates a script by sending the supplied definition as the body of a POST request
to `/scripts/all/`. The command uses the configured module base URI and returns
the API response without changing its properties. A default organization is not
required for this route; script scope is supplied by the definition.

When the configured session uses ETP, the command signs the final nested
`configuration` using the session credentials configured with **Set-Action1Sign**.
Signing updates the supplied object in place and replaces existing root
`signatures` with one new entry. A nonempty string configuration ID is preserved;
a missing or empty ID is generated as a GUID before signing. Shared scripts use
type `ScriptConfiguration` and organization_id `all`. If organization_id is
absent from configuration, the signature reference uses `all` without adding
that property to the signed configuration. When present, organization_id can be
`all` for shared scope or a GUID for a dedicated organization. The supplied value
is preserved in the configuration and copied to the signature reference.
Signing errors, a null signing
result, or invalid signature structure prevent submission. Signature structure
validation does not verify cryptographic validity or server acceptance.

Without ETP, the definition is passed through unchanged without signing or
signature validation. Supply the body schema expected by the configured API.

The command has high confirmation impact and prompts before creation by default.
**-Force** suppresses confirmation prompts. **-WhatIf** skips version resolution,
signing, and the POST request, including when **-Force** is specified.

## EXAMPLES

### Example 1: Create a shared script in an ETP session

```powershell
# Configure credentials and an ETP-enabled region before this example.
$passphrase = Read-Host 'Action1 signing passphrase' -AsSecureString
Set-Action1Sign -Action1KeyPath 'C:\Keys\Action1.key' -Passphrase $passphrase

$scriptConfiguration = @{
    configuration = @{
        id = [guid]::NewGuid().ToString()
        organization_id = 'all'
        type = 'ScriptConfiguration'
        name = 'Report Linux host name'
        platform = 'Linux'
        language = 'Bash'
        script_text = "#!/bin/bash`nhostname`n"
        builtin = 'no'
        description = 'Reports the host name on Linux hosts.'
        params = @()
        reboot_exit_codes = '10,11'
    }
}
New-Action1Script -ScriptConfiguration $scriptConfiguration -Force -ErrorAction Stop
```

Builds a definition and submits it with automatic ETP signing. The supplied
configuration and its script text are signed before the request. Creating a
script stores its definition; this command does not execute it on endpoints.

### Example 2: Preview creation from a JSON definition

```powershell
$scriptConfiguration = Get-Content -LiteralPath '.\script-definition.json' -Raw |
    ConvertFrom-Json
New-Action1Script -ScriptConfiguration $scriptConfiguration -Force -WhatIf
```

Loads a request body from a file and previews creation without changing the
definition, signing it, or sending a POST request.

## PARAMETERS

### -ScriptConfiguration

Specifies the script request body as a PowerShell object, such as a hashtable or
an object returned by **ConvertFrom-Json**. The value cannot be null or empty.
For ETP, provide a nested `configuration` containing the script fields; its
`type` is `ScriptConfiguration`. For shared scripts, `organization_id` can be
omitted or set to `all`; use an organization GUID for a dedicated scope.
Optional root signatures are replaced during signing. The command
does not convert a JSON string into an object.

```yaml
Type: Object
Parameter Sets: (All)
Aliases:

Required: True
Position: 0
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Confirm

Prompts you for confirmation before creating the script.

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

Shows what would happen without signing the definition or sending the POST request.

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

Returns the Action1 API response for the created script without changing its properties.

## NOTES

The command reports an error if the request helper returns null. Terminating
signing and request errors are propagated to the caller. An unsupported or
malformed API version in the configured base URI prevents submission.

After signing, any configuration edits require signing again before submission.

## RELATED LINKS

[Get-Action1Script](Get-Action1Script.md)
[Get-Action1Scripts](Get-Action1Scripts.md)
[Update-Action1Script](Update-Action1Script.md)
[Remove-Action1Script](Remove-Action1Script.md)
[Set-Action1Credentials](../configuration/Set-Action1Credentials.md)
[Set-Action1Region](../configuration/Set-Action1Region.md)
[Set-Action1Sign](../configuration/Set-Action1Sign.md)
