---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Update-Action1Script

## SYNOPSIS

Updates an Action1 script with an edited or new configuration.

## SYNTAX

```
Update-Action1Script [-ScriptId] <String> [[-ScriptConfiguration] <Object>] [-Force] [-WhatIf] [-Confirm]
 [<CommonParameters>]
```

## DESCRIPTION

Updates the script identified by **ScriptId** by sending the supplied definition
as the body of a PATCH request to `/scripts/all/{scriptId}`. The command uses the
configured module base URI and returns the API response without changing its
properties. A default organization is not required for this route; script scope
is supplied by the definition.

To retain current fields, retrieve the script with **Get-Action1Script**, extract
its request body with **Get-Action1ScriptConfiguration**, and edit the returned
fields manually. API 3.0 fields are at the root; API 4.0 fields are in
body.configuration. The extractor retains script text, parameters, configuration
identity, and explicit organization scope and excludes response metadata and stale
signatures. Editing the extracted body does not change the retrieved response.
Pass the entire body through ScriptConfiguration, including its API 4.0 wrapper.

Use **New-Action1ScriptParam** to construct replacement params entries. Assigning
an array replaces the whole collection; @() clears it. The extracted
reboot_exit_codes field is a comma-separated string; assign an empty string to
clear it. Preserve configuration.id for an ETP update and supply the resource
ScriptId separately. The command does not merge omitted fields with the current
script, so submit the complete intended configuration.

To build a complete replacement from scratch, use **New-Action1ScriptConfiguration**
with Name, ScriptText, and all intended settings. For ETP, provide the existing
configuration Id explicitly; the builder otherwise creates a new ID. Prefer
extraction when preserving existing scope and settings.

Configure **Set-Action1Credentials** before **Set-Action1Region**, and configure
**Set-Action1Sign** before ETP submission. Extraction and construction are unsigned;
this command performs the PATCH and any required signing.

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

### Example 1: Retrieve, extract, edit, and update an existing script

```powershell
# Configure credentials and region first; configure Set-Action1Sign for ETP.
$scriptId = Read-Host 'Script resource ID to update'
$script = Get-Action1Script -ScriptId $scriptId -ErrorAction Stop
$body = Get-Action1ScriptConfiguration -Script $script
$configuration = $body
if ($body.PSObject.Properties.Name -contains 'configuration') {
    $configuration = $body.configuration
}
$configuration.description = 'Updated script description'
$configuration.reboot_exit_codes = '3010,1641'
Update-Action1Script -ScriptId $scriptId -ScriptConfiguration $body `
    -Force -ErrorAction Stop
```

Works with API 3.0 and 4.0 in a matching session. Text, name, parameters, platform,
language, and ETP configuration identity and scope are retained. ScriptId selects
the PATCH route; it is separate from configuration.id. The source response remains
unchanged. The submitter signs the final configuration when ETP is enabled.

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
correct Id explicitly when building a complete replacement from arguments.

### Example 3: Replace text and parameters, then preview the update

```powershell
$scriptId = Read-Host 'Script resource ID to update'
$script = Get-Action1Script -ScriptId $scriptId -ErrorAction Stop
$body = $script | Get-Action1ScriptConfiguration
$configuration = $body
if ($body.PSObject.Properties.Name -contains 'configuration') {
    $configuration = $body.configuration
}
$configuration.platform = 'Windows'
$configuration.language = 'PowerShell'
$configuration.script_text = '1..$RepeatCount | ForEach-Object { Write-Output $Message }'
$configuration.params = @(
    New-Action1ScriptParam -Name Message -Type String -DefaultValue 'Updated message'
    New-Action1ScriptParam -Name RepeatCount -Type Int -DefaultValue '2'
)
$configuration.reboot_exit_codes = ''
Update-Action1Script -ScriptId $scriptId -ScriptConfiguration $body -Force -WhatIf
```

Keeps configuration identity while replacing the whole parameter array and text.
The preview skips signing and PATCH. Remove WhatIf after reviewing the body to
submit it. To retain existing parameters, leave params unchanged; to remove all
parameters, assign @() and make the script text consistent with that choice.

## PARAMETERS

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

### -ScriptConfiguration

Specifies the PATCH body as a PowerShell object, such as a hashtable or an object
returned by **ConvertFrom-Json** or the complete body returned by **New-Action1ScriptConfiguration** or
**Get-Action1ScriptConfiguration**. A supplied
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
[Get-Action1ScriptConfiguration](Get-Action1ScriptConfiguration.md)
[New-Action1ScriptParam](New-Action1ScriptParam.md)
[Get-Action1Script](Get-Action1Script.md)
[Get-Action1Scripts](Get-Action1Scripts.md)
[New-Action1Script](New-Action1Script.md)
[Remove-Action1Script](Remove-Action1Script.md)
[Set-Action1Credentials](../configuration/Set-Action1Credentials.md)
[Set-Action1Region](../configuration/Set-Action1Region.md)
[Set-Action1Sign](../configuration/Set-Action1Sign.md)
