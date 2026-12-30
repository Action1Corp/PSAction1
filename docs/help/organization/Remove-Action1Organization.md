---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Remove-Action1Organization

## SYNOPSIS

Removes one Action1 organization.

## SYNTAX

### ByOrgId (Default)
```
Remove-Action1Organization [-OrgID] <String> [-Force] [-WhatIf] [-Confirm] [<CommonParameters>]
```

### ByOrganizationObject
```
Remove-Action1Organization -Organization <PSObject> [-Force] [-WhatIf] [-Confirm] [<CommonParameters>]
```

## DESCRIPTION

`Remove-Action1Organization` calls the Action1 organizations API and removes an
organization by ID.

The organization ID is validated before the DELETE request is sent.

The command accepts an organization ID in standard GUID format or an
organization object with an **id**, **OrgId**, or **Org_ID** property. When the
organization object includes **name**, **OrgName**, or **Org_Name**, the name is
included in confirmation, debug, and error information.

Use **Organization** to pass a **PSCustomObject** returned by
`Get-Action1Organization` or `Get-Action1Organizations`.

The command reads the ID and optional name directly from each input object and
trims surrounding whitespace. A null object, missing ID, or invalid ID produces
an error and an **Invalid** result without sending a DELETE request. Pipeline
processing continues with later objects unless **-ErrorAction Stop** is used.

The API fails when the specified organization still contains endpoints or when
it is the last organization in the enterprise.

This command has **ConfirmImpact = High** and prompts for confirmation with the
default PowerShell confirmation preference. Use **-WhatIf** to preview the
delete operation without sending the DELETE request. Use **-Confirm** to request
confirmation explicitly. Use the named **-Force** switch to bypass confirmation
prompts while still honoring **-WhatIf**.

## EXAMPLES

### Example 1: Remove an organization

```powershell
Remove-Action1Organization -OrgID '88c8b425-871e-4ff6-9afc-00df8592c6db'
```

Prompts for confirmation and removes the specified organization.

### Example 2: Preview organization removal

```powershell
Remove-Action1Organization `
    -OrgID '88c8b425-871e-4ff6-9afc-00df8592c6db' `
    -WhatIf
```

Shows what would be removed without sending the DELETE request.

### Example 3: Remove an organization from the pipeline

```powershell
Get-Action1Organizations |
    Where-Object name -eq 'Test Lab' |
    Remove-Action1Organization -Force
```

Removes an organization by using the raw **id** property from the piped object.

### Example 4: Preview removal of a fetched organization

```powershell
Get-Action1Organization -OrgName 'Test Lab' |
    Remove-Action1Organization -WhatIf
```

Uses the fetched organization directly and previews its removal without sending
the DELETE request.

## PARAMETERS

### -Confirm

Prompts you for confirmation before running the command.

```yaml
Type: SwitchParameter
Parameter Sets: (All)
Aliases: cf

Required: False
Position: Named
Default value: False
Accept pipeline input: False
Accept wildcard characters: False
```

### -Force

Bypasses confirmation prompts. **-WhatIf** is still honored when it is specified.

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

### -OrgID

Specifies the organization ID.

The organization ID must use the standard GUID format, such as
`88c8b425-871e-4ff6-9afc-00df8592c6db`.

```yaml
Type: String
Parameter Sets: ByOrgId
Aliases:

Required: True
Position: 0
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -Organization

Specifies a **PSCustomObject** organization, such as an object returned by
`Get-Action1Organization`. The object must include an **id**, **OrgId**, or
**Org_ID** property.

```yaml
Type: PSObject
Parameter Sets: ByOrganizationObject
Aliases:

Required: True
Position: Named
Default value: None
Accept pipeline input: True (ByValue)
Accept wildcard characters: False
```

### -WhatIf

Shows what would happen if the command runs. The command is not run.

```yaml
Type: SwitchParameter
Parameter Sets: (All)
Aliases: wi

Required: False
Position: Named
Default value: False
Accept pipeline input: False
Accept wildcard characters: False
```

### CommonParameters
This cmdlet supports the common parameters: -Debug, -ErrorAction, -ErrorVariable, -InformationAction, -InformationVariable, -OutVariable, -OutBuffer, -PipelineVariable, -Verbose, -WarningAction, and -WarningVariable. For more information, see [about_CommonParameters](http://go.microsoft.com/fwlink/?LinkID=113216).

## INPUTS

### PSCustomObject

You can pipe organizations returned by `Get-Action1Organization` or
`Get-Action1Organizations` to this command. Each object must include an **id**,
**OrgId**, or **Org_ID** property.

## OUTPUTS

### PSCustomObject

Returns one **PSCustomObject** per processed organization with these properties:

* **OrgId**: The trimmed organization ID.
* **OrgName**: The optional trimmed name read from the input object. This is
  null when the command is called with **-OrgID**.
* **Status**: **Removed** when deletion succeeds, **Skipped** when **-WhatIf**
  or declined confirmation prevents deletion, **Invalid** for an invalid input
  object or ID, or **Failed** when the API helper returns null.
* **Response**: The raw DELETE response for **Removed**, otherwise null.

The same property names are used for every status. Invalid input or a failed
DELETE request also writes an error; **-ErrorAction Stop** terminates the command
before the corresponding result is emitted. An invalid value supplied directly
to **-OrgID** fails parameter validation before processing and produces no result.

## NOTES

Requires permission to manage organizations in Action1.

## RELATED LINKS

[Get-Action1Organization](Get-Action1Organization.md)
[Get-Action1Organizations](Get-Action1Organizations.md)
[New-Action1Organization](New-Action1Organization.md)
[Update-Action1Organization](Update-Action1Organization.md)
