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

Use **New-Action1ScriptConfiguration** to create **ScriptConfiguration** before
calling this command. To retain current fields, retrieve the script with
**Get-Action1Script**, pass the response through ExistingScript, and supply
ScriptText explicitly. The response has root-level fields without ETP and a
nested configuration with ETP. The builder inherits fields and configuration
identity unless overridden, removes response metadata and stale signatures, and
leaves the source object unchanged.

To construct a complete replacement body from scratch, supply the builder's
Name, ScriptText, platform, language, and other intended settings without
ExistingScript. Create parameter objects with **New-Action1ScriptParam** and pass
their array through ScriptParams. Arrays replace whole collections; omit
ScriptParams with ExistingScript to retain parameters, or pass an empty array
to clear them. For an ETP replacement built from scratch, supply Id explicitly
with the existing configuration ID; otherwise the builder generates a new ID.
Use ExistingScript when retaining organization scope and other existing fields.

The builder selects the request format from the configured session. Configure
**Set-Action1Credentials** before **Set-Action1Region**, and configure
**Set-Action1Sign** before submitting through an ETP session. Building the body
is local and unsigned; this command performs the PATCH and any required signing.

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

### Example 1: Rebuild the configuration from an existing script object

```powershell
# Configure credentials and region first; configure Set-Action1Sign for ETP.
$scriptId = Read-Host 'Script resource ID to update'
$existing = Get-Action1Script -ScriptId $scriptId -ErrorAction Stop
$sourceConfiguration = $existing
if ($existing.PSObject.Properties.Name -contains 'configuration') {
    $sourceConfiguration = $existing.configuration
}
$scriptConfiguration = New-Action1ScriptConfiguration -ExistingScript $existing `
    -ScriptText $sourceConfiguration.script_text -Description 'Updated script description'
Update-Action1Script -ScriptId $scriptId -ScriptConfiguration $scriptConfiguration `
    -Force -ErrorAction Stop
```

Works with or without ETP. ScriptText is mandatory even when ExistingScript is
supplied; here it is copied from the response without modification. Name,
parameters, platform, language, configuration identity, and organization scope
are inherited. The builder changes only the requested description and excludes
response metadata and stale signatures. ScriptId remains the resource ID used
for the PATCH path; the ETP configuration ID is preserved separately.

### Example 2: Build a replacement body from scratch without ETP

```powershell
# Use a session configured without ETP for this flat request body.
$scriptId = Read-Host 'Script resource ID to update'
$scriptParams = @(
    New-Action1ScriptParam -Name 'Message' -Type String -DefaultValue 'Updated message'
)
$scriptConfiguration = New-Action1ScriptConfiguration -Name 'Report Windows message' `
    -Description 'Writes the supplied message.' -Platform Windows -Language Powershell `
    -ScriptText 'Write-Output $Message' -ScriptParams $scriptParams -Builtin no
Update-Action1Script -ScriptId $scriptId -ScriptConfiguration $scriptConfiguration -Confirm
```

Builds all request fields from arguments and template defaults, including the
single-item parameter array, and sends the flat body after confirmation. The
submission command does not merge this body with existing fields. For ETP, use
Example 1 to preserve the existing configuration ID and scope, or provide the
correct Id explicitly when building a complete replacement without ExistingScript.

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
returned by **ConvertFrom-Json** or **New-Action1ScriptConfiguration**. A supplied
value cannot be null or empty. Use **New-Action1ScriptParam** to construct the
parameter objects passed through the builder's ScriptParams argument.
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

[New-Action1ScriptConfiguration](New-Action1ScriptConfiguration.md)
[New-Action1ScriptParam](New-Action1ScriptParam.md)
[Get-Action1Script](Get-Action1Script.md)
[Get-Action1Scripts](Get-Action1Scripts.md)
[New-Action1Script](New-Action1Script.md)
[Remove-Action1Script](Remove-Action1Script.md)
[Set-Action1Credentials](../configuration/Set-Action1Credentials.md)
[Set-Action1Region](../configuration/Set-Action1Region.md)
[Set-Action1Sign](../configuration/Set-Action1Sign.md)
