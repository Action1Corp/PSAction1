---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Get-Action1Scripts

## SYNOPSIS

Lists Action1 scripts with optional type and platform filters.

## SYNTAX

### AllScripts (Default)
```
Get-Action1Scripts [-Limit <Int32>] [-Type <String>] [-Platform <String>] [<CommonParameters>]
```

### AsPage
```
Get-Action1Scripts [-AsPages] [-Limit <Int32>] [-Type <String>] [-Platform <String>] [<CommonParameters>]
```

## DESCRIPTION

Gets script records by sending paginated GET requests to `/scripts/all`.
This route does not require a default organization.

Use **Type** to select built-in scripts (`Builtin`, sending `builtin=yes`) or
custom scripts (`Custom`, sending `builtin=no`). When **Type** is omitted, the
command does not add a `builtin` filter.

Use **Platform** to filter scripts by `Windows`, `Mac`, or `Linux`, sending the
selected value as the `platform` query parameter. When **Platform** is omitted,
the command does not add a `platform` filter. Both filters can be combined with
each other, **AsPages**, and **Limit**.

By default, the command retrieves all API pages and returns individual script
objects to the pipeline without changing their properties.

Use **AsPages** to return one envelope object per API page for callers that need
to process scripts page by page.

Use **Limit** to control how many scripts are requested per API page. The value
must be from 1 through 200. The default value is 200.

To reuse a listed script, select its resource ID, retrieve the full response with
**Get-Action1Script**, then extract a request body with
**Get-Action1ScriptConfiguration**. Edit that body manually and submit it through
**New-Action1Script** or **Update-Action1Script**. Retrieve the single resource
before extraction rather than assuming a list item contains every script field.
With AsPages, select IDs from each envelope's Items collection.

## EXAMPLES

### Example 1: Get all scripts

```powershell
Get-Action1Scripts
```

Gets all scripts returned by Action1 across all available pages.

### Example 2: Use a smaller API page size

```powershell
Get-Action1Scripts -Limit 50
```

Gets all scripts, requesting up to 50 records per API page.

### Example 3: Get script pages

```powershell
Get-Action1Scripts -AsPages -Limit 50
```

Gets scripts as page envelope objects, requesting up to 50 records per API page.

### Example 4: Get built-in scripts

```powershell
Get-Action1Scripts -Type Builtin
```

Gets built-in scripts by adding `builtin=yes` to the request query.

### Example 5: Get scripts for Mac

```powershell
Get-Action1Scripts -Platform Mac
```

Gets scripts for Mac by adding `platform=Mac` without a `builtin` filter.

### Example 6: Get custom Linux scripts as pages

```powershell
Get-Action1Scripts -Type Custom -Platform Linux -AsPages -Limit 50
```

Gets all matching pages with `builtin=no` and `platform=Linux`, requesting up
to 50 scripts per page.

### Example 7: Select a custom script and edit its configuration

```powershell
$candidate = Get-Action1Scripts -Type Custom -Platform Windows |
    Select-Object -First 1
if ($null -eq $candidate) {
    throw 'No custom Windows script was returned.'
}
$scriptId = $candidate.id
$script = Get-Action1Script -ScriptId $scriptId -ErrorAction Stop
$body = Get-Action1ScriptConfiguration -Script $script
$configuration = $body
if ($body.PSObject.Properties.Name -contains 'configuration') {
    $configuration = $body.configuration
}
$configuration.description = 'Reviewed custom Windows script'
Update-Action1Script -ScriptId $scriptId -ScriptConfiguration $body -WhatIf
```

Lists candidates, retrieves one full Script response, extracts its unsigned body,
and previews an update while keeping text, parameters, and identity. Review the
selected ID before removing WhatIf. API 4.0 edits belong in body.configuration;
API 3.0 edits belong at the root. Pass the whole body to the submitter.

## PARAMETERS

### -AsPages

Returns page envelope objects instead of individual script objects. Each page
object contains `Items`, `PageNumber`, `From`, `Limit`, `TotalItems`, and `NextPage`.

This switch changes only the output format; the command still retrieves all
available pages. Without **Limit**, it requests 200 items per page. **Limit**
controls the requested page size, not the total number of returned items.

**AsPage** is available as an alias.

```yaml
Type: SwitchParameter
Parameter Sets: AsPage
Aliases: AsPage

Required: False
Position: Named
Default value: False
Accept pipeline input: False
Accept wildcard characters: False
```

### -Limit

Specifies how many scripts to request from Action1 per API page. This controls
the page size rather than the total number of returned records.

The value must be from 1 through 200. The default value is 200.

```yaml
Type: Int32
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: 200
Accept pipeline input: False
Accept wildcard characters: False
```

### -Platform

Filters scripts by platform. Accepted values are `Windows`, `Mac`, and `Linux`.
The selected value is sent as the `platform` query parameter. Omit this
parameter to leave that query parameter absent. Explicit null, empty, or
unsupported values are rejected.

```yaml
Type: String
Parameter Sets: (All)
Aliases:
Accepted values: Windows, Mac, Linux

Required: False
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Type

Filters scripts by type. `Builtin` sends `builtin=yes`; `Custom` sends
`builtin=no`. Omit this parameter to leave the `builtin` query parameter absent.
Explicit null, empty, or unsupported values are rejected.

```yaml
Type: String
Parameter Sets: (All)
Aliases:
Accepted values: Builtin, Custom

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

Returns script objects from Action1.

When **AsPages** is used, each page object contains `Items`, `PageNumber`,
`From`, `Limit`, `TotalItems`, and `NextPage`. The `Items` property contains
the script objects returned for that API page.

## NOTES

The command uses the shared paged GET request helper to retrieve results from
the Action1 API. Empty pages produce no individual script objects; **AsPages**
preserves empty page envelopes. A null API response produces no objects.
Terminating request errors are propagated to the caller.

Configure Set-Action1Credentials before Set-Action1Region. Use a matching API
session when extracting a response, and configure Set-Action1Sign before ETP
submission. See New-Action1Script for a copy workflow with a new configuration ID.

## RELATED LINKS

[Get-Action1Script](Get-Action1Script.md)
[Get-Action1ScriptConfiguration](Get-Action1ScriptConfiguration.md)
[New-Action1Script](New-Action1Script.md)
[Update-Action1Script](Update-Action1Script.md)
[Set-Action1Sign](../configuration/Set-Action1Sign.md)
[Set-Action1Credentials](../configuration/Set-Action1Credentials.md)
[Set-Action1Region](../configuration/Set-Action1Region.md)
