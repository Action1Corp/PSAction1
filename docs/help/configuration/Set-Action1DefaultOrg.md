---
external help file: PSAction1-help.xml
Module Name: PSAction1
online version:
schema: 2.0.0
---

# Set-Action1DefaultOrg

## SYNOPSIS

Sets the default Action1 organization for the current PowerShell session.

## SYNTAX

### ByName (Default)
```
Set-Action1DefaultOrg [-OrgName] <String> [<CommonParameters>]
```

### ById
```
Set-Action1DefaultOrg -OrgId <String> [<CommonParameters>]
```

## DESCRIPTION

`Set-Action1DefaultOrg` configures the default Action1 organization context used by other commands in the module.

The command supports two ways to set the default organization:

* By organization ID using `-OrgId`.
* By unique organization name using `-OrgName`.

When called without parameters in an interactive session, PowerShell prompts for `OrgName` (alias `Org_Name`).

The first unnamed argument binds to `OrgName`. To select an organization by ID, specify `-OrgId` or its alias `-Org_ID`.

When `-OrgId` is used, the command resolves the organization by ID and stores both the organization ID and organization name as the default organization context.

When `-OrgName` is used, the command retrieves the available organizations, searches for an organization with the specified name, and stores both the matching organization's ID and name as the default organization context.

Both **OrgId** and **OrgName** lookups use the raw `id` and `name` properties returned by
`Get-Action1Organizations`.

The default organization value is stored only for the duration of the current PowerShell session.

## EXAMPLES

### Example 1: Set the default organization by ID

```powershell
PS C:\> Set-Action1DefaultOrg -OrgId "88c8b425-871e-4ff6-9afc-00df8592c6db"
```

Resolves the organization by ID and sets it as the default organization.

This is the recommended option for automation scripts because organization IDs are unique and unambiguous.

### Example 2: Set the default organization by name

```powershell
PS C:\> Set-Action1DefaultOrg -OrgName "MyOrgName"
```

Finds an organization named `MyOrgName` and stores its organization ID and name as the default organization context.

The organization name must be unique. If more than one organization has the specified name, the command returns a terminating error and the organization ID must be used instead.

### Example 3: Use the Org_ID alias

```powershell
PS C:\> Set-Action1DefaultOrg -Org_ID "88c8b425-871e-4ff6-9afc-00df8592c6db"
```

Uses the `Org_ID` alias for `-OrgId`.

### Example 4: Use the Org_Name alias

```powershell
PS C:\> Set-Action1DefaultOrg -Org_Name "MyOrgName"
```

Uses the `Org_Name` alias for `-OrgName`.

### Example 5: Set the default organization by a positional name

```powershell
PS C:\> Set-Action1DefaultOrg "MyOrgName"
```

Binds the first unnamed argument to `OrgName` and sets the default organization by name.

## PARAMETERS

### -OrgId

Specifies the Action1 organization ID to use as the default organization for subsequent module commands.

The organization ID must use the standard GUID format, such as
`88c8b425-871e-4ff6-9afc-00df8592c6db`. Invalid IDs are rejected before lookup.

The command resolves the ID through the API and stores the matching organization ID and name.

```yaml
Type: String
Parameter Sets: ById
Aliases: Org_ID

Required: True
Position: Named
Default value: None
Accept pipeline input: False
Accept wildcard characters: False
```

### -OrgName

Specifies the Action1 organization name to resolve and use as the default organization.

The name cannot be empty or contain only whitespace.

The command searches the available organizations for an exact name match. The name must match exactly and must identify a single organization.

If no organization is found, the command returns a terminating error.

If multiple organizations have the same name, the command returns a terminating error and instructs the user to specify the organization ID with `-OrgId`.

Using this parameter requires valid Action1 authentication and access to list organizations.

```yaml
Type: String
Parameter Sets: ByName
Aliases: Org_Name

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

You cannot pipe objects to this command.

## OUTPUTS

### None

This command does not produce output. It sets a module-level default organization value for the current PowerShell session.

## NOTES

The default organization value is stored in a script scope variable and is available only for the lifetime of the current PowerShell session.

`-OrgId` is the most deterministic option and should be preferred in automation scripts.

`-OrgName` is provided for convenience in interactive scenarios and scripts where organization names are known to be unique.

## RELATED LINKS

[Get-Action1Organizations](../organization/Get-Action1Organizations.md)
[Get-Action1DefaultOrgId](Get-Action1DefaultOrgId.md)
[Get-Action1DefaultOrgName](Get-Action1DefaultOrgName.md)
[Set-Action1Credentials](Set-Action1Credentials.md)
[Set-Action1Region](Set-Action1Region.md)
[about_PSAction1](../about_PSAction1.md)
