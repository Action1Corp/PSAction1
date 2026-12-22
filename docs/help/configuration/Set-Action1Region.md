---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Set-Action1Region

## SYNOPSIS

Sets the Action1 API region endpoint used by the PSAction1 module.

## SYNTAX

```
Set-Action1Region [[-Region] <String>] [-ETP] [<CommonParameters>]
```

## DESCRIPTION

`Set-Action1Region` configures the base Action1 API endpoint used by the PSAction1 module for subsequent requests in the current PowerShell session.

The command updates the module's internal region setting by selecting one of the supported regional API endpoints from the module's internal host lookup table.

Run `Set-Action1Credentials` first. Credentials are required both when supplying
`-Region` and when entering a region at the prompt. This command makes an authenticated
enterprise request through `Test-Action1ETP` after setting the API base URI.

When `-Region` is omitted, the command displays a list of supported
regions and aliases, excluding the temporary names `NA-2` and `NorthAmerica-2`.
Enter a region name or alias, such as `Europe2` or `EU2`. Names are case-insensitive.
Invalid input raises an error listing the supported names without changing the
previous configuration. The list and prompt appear even if a region is already
configured and do not require `Set-Action1Interactive`. You can also use the prompt with `-ETP`.
Supply `-Region` explicitly for unattended use.

Without `-ETP` (including `-ETP:$false`), selection starts with the default API
version for every region. If `Test-Action1ETP` returns false, that version remains
selected. If it returns true, the command switches to the API version supporting
ETP and checks ETP again.

With `-ETP`, selection starts with the API version supporting ETP and checks ETP
there. A false check throws a terminating error. If selection throws, the previous
base URI, region, and authentication token are restored. Changing the base URI clears the
cached token so validation authenticates against the selected URI.

`Test-Action1ETP` returns false both when ETP is disabled and when the enterprise
lookup fails. Consequently, a failed initial check without `-ETP` leaves the
default API version selected; a false check after selecting the API version
supporting ETP stops selection.

Region validation uses the module's internal host lookup table.
Use `Get-Action1Regions` to list all supported names with inline legacy notes and
replacement recommendations without selecting a region.
Region names are case-insensitive. Unsupported names are rejected before the
configured region changes, with an error listing the supported names.

`NA-2` and `NorthAmerica-2` are temporary names for `NA2` and `NorthAmerica2`.
They select the same regional URL, `https://app.na-2.action1.com/api`, and emit a
warning to use `NA2` or `NorthAmerica2`, respectively.

All examples assume `Set-Action1Credentials` has already been called. Examples
without `-ETP` retain the default API version when the initial ETP check returns
false and switch to the API version supporting ETP when ETP is detected and confirmed.

## EXAMPLES

### Example 1

```powershell
PS C:\> Set-Action1Region -Region Europe
```

Configures the PSAction1 module to use the Europe API endpoint.
`EU` selects the same regional API URL, `https://app.eu.action1.com/api`.

### Example 2

```powershell
PS C:\> Set-Action1Region -Region NorthAmerica
```

Configures the PSAction1 module to use the North America API endpoint.
`NA` selects the same regional API URL, `https://app.action1.com/api`.

### Example 3

```powershell
PS C:\> Set-Action1Region -Region Australia
```

Configures the PSAction1 module to use the Australia API endpoint.
`AU` selects the same regional API URL, `https://app.au.action1.com/api`.

### Example 4

```powershell
PS C:\> Set-Action1Region -Region 'NorthAmerica2'
```

Configures the PSAction1 module to use the NorthAmerica2 API endpoint.

### Example 5

```powershell
PS C:\> Set-Action1Region -Region 'NA2'
```

Configures the PSAction1 module to use the NA2 API endpoint value.

### Example 6: Select the United Kingdom region

```powershell
PS C:\> Set-Action1Region -Region UK
```

Selects the regional API URL `https://app.uk.action1.com/api` and checks ETP.
`UnitedKingdom` selects the same endpoint.

### Example 7: Select the third North America region

```powershell
PS C:\> Set-Action1Region -Region 'NorthAmerica3'
```

Selects the regional API URL `https://app.na-3.action1.com/api` and checks ETP.
`NA3` selects the same endpoint.

### Example 8: Select Europe2

```powershell
PS C:\> Set-Action1Region -Region 'Europe2'
```

Selects the regional API URL `https://app.eu-2.action1.com/api` and checks ETP.
`EU2` selects the same endpoint.
API version selection follows the same ETP checks for every region.

### Example 9: Select the API version supporting ETP and verify ETP

```powershell
PS C:\> Set-Action1Region -Region Europe -ETP
```

Selects the API version supporting ETP for Europe before checking ETP.
Throws and restores the previous configuration if ETP cannot be confirmed.

### Example 10: Choose a region interactively

```powershell
PS C:\> Set-Action1Region
Supported regions: NorthAmerica, NA, NorthAmerica2, NA2, NorthAmerica3, NA3, Europe, EU, Europe2, EU2, Australia, AU, UnitedKingdom, UK
Enter your Action1 region: EU2
```

Displays the supported regions and aliases, excluding `NA-2` and
`NorthAmerica-2`, then prompts for a region name. This example enters `EU2`.
Use `Set-Action1Region -ETP` to enter a region at the same prompt and require ETP.

## PARAMETERS

### -ETP

Starts region selection with the API version supporting ETP and requires
`Test-Action1ETP` to return true there. The switch is optional and defaults to false.
Without it, the command starts with the default API version and automatically
selects and validates the API version supporting ETP if the initial ETP check
returns true.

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

### -Region

Specifies the Action1 API region to use.

If omitted, displays the supported regions and prompts for a region name or alias.
Explicit null, empty, and unsupported values are rejected without prompting.
The temporary names `NA-2` and `NorthAmerica-2` remain accepted when supplied
explicitly or entered at the prompt, but are excluded from the displayed list.

Accepted values are:

- NorthAmerica
- NA
- NorthAmerica2
- NA2
- NorthAmerica-2
- NA-2
- NorthAmerica3
- NA3
- Europe
- EU
- Europe2
- EU2
- Australia
- AU
- UnitedKingdom
- UK

```yaml
Type: String
Parameter Sets: (All)
Aliases:

Required: False
Position: 0
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

### None

You cannot pipe objects to this command.

## OUTPUTS

### None

This command does not return output. It sets an internal module variable used to determine the Action1 API base URI for the current PowerShell session.

## NOTES

This command affects all subsequent PSAction1 commands in the current PowerShell session that use the module's configured Action1 API base URI.

Set credentials before calling this command. Region selection itself makes API
requests and produces no success-stream output.

## RELATED LINKS

[Get-Action1Regions](Get-Action1Regions.md)

[about_PSAction1](../about_PSAction1.md)

[Get-Action1Region](Get-Action1Region.md)

[Set-Action1Credentials](Set-Action1Credentials.md)

[Test-Action1ETP](Test-Action1ETP.md)

[Set-Action1Locale](../legacy/Set-Action1Locale.md)
