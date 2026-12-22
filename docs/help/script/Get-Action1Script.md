---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1Script

## SYNOPSIS

Gets one Action1 script by ID for inspection or configuration reuse.

## SYNTAX

```
Get-Action1Script [-ScriptId] <String> [<CommonParameters>]
```

## DESCRIPTION

Gets a script by sending a single GET request to `/scripts/all/{scriptId}`.
This route does not require a default organization.

The command uses the configured module base URI and returns the API response
object without changing its properties. It does not use pagination.

API 3.0 returns flat Script fields. API 4.0 returns a Script wrapper containing
configuration. To prepare a request body, pass the response to
**Get-Action1ScriptConfiguration**, edit the extracted fields, and submit the
complete body with **New-Action1Script** or **Update-Action1Script**. The extractor
copies request fields and parameters and removes response metadata and signatures.
The raw GET response should not be used as a request body.

Configure **Set-Action1Credentials** before **Set-Action1Region**. Extraction uses
the matching session format. ETP submission additionally requires **Set-Action1Sign**.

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

### Example 3: Retrieve, extract, edit, and preview an update

```powershell
$scriptId = Read-Host 'Script resource ID to update'
$script = Get-Action1Script -ScriptId $scriptId -ErrorAction Stop
$body = Get-Action1ScriptConfiguration -Script $script
$configuration = $body
if ($body.PSObject.Properties.Name -contains 'configuration') {
    $configuration = $body.configuration
}
$configuration.description = 'Updated description'
Update-Action1Script -ScriptId $scriptId -ScriptConfiguration $body -WhatIf
```

Keeps text, parameters, and configuration identity. Edit the nested configuration
for API 4.0 or root fields for API 3.0, then pass the entire body to the submitter.
Remove WhatIf after review to submit and perform any required ETP signing. For a
new copy, also change the name and API 4.0 configuration ID before calling
New-Action1Script; see its copy example for the full flow.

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

API 3.0 fields are at the root. API 4.0 script fields are in configuration; the
root resource id and configuration.id may differ.

## NOTES

The command uses **Invoke-Action1ApiRequest** to send a single GET request.
A null API response is returned as null. Terminating request errors are
propagated to the caller.

## RELATED LINKS

[Get-Action1Scripts](Get-Action1Scripts.md)
[Get-Action1ScriptConfiguration](Get-Action1ScriptConfiguration.md)
[New-Action1Script](New-Action1Script.md)
[Update-Action1Script](Update-Action1Script.md)
[Set-Action1Sign](../configuration/Set-Action1Sign.md)
[Set-Action1Credentials](../configuration/Set-Action1Credentials.md)
[Set-Action1Region](../configuration/Set-Action1Region.md)
