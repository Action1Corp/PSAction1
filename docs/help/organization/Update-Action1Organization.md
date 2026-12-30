---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Update-Action1Organization

## SYNOPSIS

Updates the name or description of one Action1 organization.

## SYNTAX

### ByOrgId (Default)
```
Update-Action1Organization [-OrgID] <String> [-Name <String>] [-Description <String>] [-Force] [-WhatIf]
 [-Confirm] [<CommonParameters>]
```

### ByOrganizationObject
```
Update-Action1Organization -Organization <PSObject> [-Name <String>] [-Description <String>] [-Force] [-WhatIf]
 [-Confirm] [<CommonParameters>]
```

## DESCRIPTION

`Update-Action1Organization` calls the Action1 organizations API and updates
settings for a specific organization.

The organization ID is validated before the PATCH request is sent.

The command accepts an organization ID in standard GUID format or an
organization object with an **id**, **OrgId**, or **Org_ID** property. When the
organization object includes **name**, **OrgName**, or **Org_Name**, the name is
included in confirmation, debug, and error information.

Use **Organization** to pass a **PSCustomObject** returned by
`Get-Action1Organization` or `Get-Action1Organizations`.

The command reads the ID and optional name directly from each input object and
trims surrounding whitespace. A null object, missing ID, or invalid ID produces
an error without sending a PATCH request. Pipeline processing continues with
later objects unless **-ErrorAction Stop** is used.

Specify at least one value to update: **-Name** or **-Description**. You can
specify both parameters in the same command.

The PATCH request body includes only the update parameters that you specify.
For example, when you specify only **-Name**, the request body contains only
**name**. When you specify both **-Name** and **-Description**, the request body
contains both **name** and **description**.

This command supports PowerShell confirmation. Use **-WhatIf** to preview the
update without sending the PATCH request. Use **-Confirm** to prompt before
sending the PATCH request. Use the named **-Force** switch to bypass confirmation
prompts while still honoring **-WhatIf**.

## EXAMPLES

### Example 1: Update an organization name

```powershell
Update-Action1Organization `
    -OrgID '88c8b425-871e-4ff6-9afc-00df8592c6db' `
    -Name 'My Organization'
```

Updates the name of the specified organization.

### Example 2: Update an organization description

```powershell
Update-Action1Organization `
    -OrgID '88c8b425-871e-4ff6-9afc-00df8592c6db' `
    -Description 'This is my organization description example text'
```

Updates the description of the specified organization.

### Example 3: Update an organization object from the pipeline

```powershell
Get-Action1Organizations |
    Where-Object name -eq 'Accounting' |
    Update-Action1Organization -Description 'Accounting department'
```

Updates an organization by using the raw **id** property from the piped object.

### Example 4: Preview an organization update

```powershell
Update-Action1Organization `
    -OrgID '88c8b425-871e-4ff6-9afc-00df8592c6db' `
    -Name 'My Organization' `
    -WhatIf
```

Shows what would be updated without sending the PATCH request.

### Example 5: Update an organization without prompting

```powershell
Update-Action1Organization `
    -OrgID '88c8b425-871e-4ff6-9afc-00df8592c6db' `
    -Description 'This is my organization description example text' `
    -Force
```

Updates the organization description without prompting for confirmation.

### Example 6: Update a fetched organization

```powershell
$organization = Get-Action1Organization -OrgName 'Accounting'
Update-Action1Organization -Organization $organization `
    -Description 'Accounting department' -WhatIf
```

Uses the fetched organization directly and previews its update without sending
the PATCH request.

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

### -Description

Specifies the new organization description. Empty and whitespace-only values
are rejected.

Specify **-Description**, **-Name**, or both. The command writes an error when
neither parameter is specified.

```yaml
Type: String
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: None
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

### -Name

Specifies the new organization name. Empty and whitespace-only values are
rejected.

Specify **-Name**, **-Description**, or both. The command writes an error when
neither parameter is specified.

```yaml
Type: String
Parameter Sets: (All)
Aliases:

Required: False
Position: Named
Default value: None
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

### System.Object

Returns the raw updated organization object returned by Action1 for each
successful PATCH request. Skipped or invalid input and null API responses do
not produce output. API failures also write an error.

## NOTES

Requires permission to manage organizations in Action1.

## RELATED LINKS

[Get-Action1Organization](Get-Action1Organization.md)
[Get-Action1Organizations](Get-Action1Organizations.md)
[New-Action1Organization](New-Action1Organization.md)
[Remove-Action1Organization](Remove-Action1Organization.md)
