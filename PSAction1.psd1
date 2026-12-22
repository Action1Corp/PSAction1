# Name: PSAction1
# Description: Powershell module for working with the Action1 API.

# Documentation: https://github.com/Action1Corp/PSAction1/
# Use Action1 Roadmap system (https://roadmap.action1.com/) to submit feedback or enhancement requests.

# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

@{

    # Script module or binary module file associated with this manifest.
    RootModule        = 'PSAction1.psm1'

    # Version number of this module.
    ModuleVersion     = '2.0.17'

    # Supported PSEditions
    # CompatiblePSEditions = @()

    # ID used to uniquely identify this module
    GUID              = 'e5ede30e-11cd-442c-87f8-478d2ef0a4c0'

    # Author of this module
    Author            = 'Gene Moody'

    # Company or vendor of this module
    CompanyName       = 'Action1 Corporation'

    # Copyright statement for this module
    Copyright         = '(c) 2026 Action1 Corporation. All rights reserved.'

    # Description of the functionality provided by this module
    Description       = 'API Interface for Action1'

    # Minimum version of the Windows PowerShell engine required by this module
    PowerShellVersion = '5.1'

    # Name of the Windows PowerShell host required by this module
    # PowerShellHostName = ''

    # Minimum version of the Windows PowerShell host required by this module
    # PowerShellHostVersion = ''

    # Minimum version of Microsoft .NET Framework required by this module. This prerequisite is valid for the PowerShell Desktop edition only.
    # DotNetFrameworkVersion = ''

    # Minimum version of the common language runtime (CLR) required by this module. This prerequisite is valid for the PowerShell Desktop edition only.
    # CLRVersion = ''

    # Processor architecture (None, X86, Amd64) required by this module
    # ProcessorArchitecture = ''

    # Modules that must be imported into the global environment prior to importing this module
    # RequiredModules = @()

    # Assemblies that must be loaded prior to importing this module
    # RequiredAssemblies = @()

    # Script files (.ps1) that are run in the caller's environment prior to importing this module.
    # ScriptsToProcess = @()

    # Type files (.ps1xml) to be loaded when importing this module
    # TypesToProcess = @()

    # Format files (.ps1xml) to be loaded when importing this module
    # FormatsToProcess = @()

    # Modules to import as nested modules of the module specified in RootModule/ModuleToProcess
    # NestedModules = @()

    # Functions to export from this module, for best performance, do not use wildcards and do not delete the entry, use an empty array if there are no functions to export.
    FunctionsToExport = @(
        # Configuration
        'Get-Action1BaseUri'
        'Set-Action1Credentials'
        'Set-Action1Sign'
        'Set-Action1DefaultOrg'
        'Get-Action1DefaultOrgId'
        'Get-Action1DefaultOrgName'
        'Set-Action1Region'
        'Get-Action1Region'
        'Get-Action1Regions'
        'Set-Action1Debug'
        'Get-Action1Debug'
        'Test-Action1ETP'

        # Enterprise
        'Get-Action1Enterprise'
        'Get-Action1EnterpriseId'
        'Update-Action1Enterprise'

        # Organization
        'Get-Action1Organization'
        'Get-Action1Organizations'
        'New-Action1Organization'
        'Update-Action1Organization'
        'Remove-Action1Organization'
        'Export-Action1OrganizationsJson'

        # User
        'Get-Action1User'
        'Get-Action1UserRoles'
        'Get-Action1Users'
        'New-Action1User'
        'Update-Action1User'
        'Remove-Action1User'
        'Export-Action1UserRolesJson'
        'Export-Action1UsersJson'

        # Endpoint
        'Get-Action1Endpoints'
        'Get-Action1Endpoint'
        'Update-Action1Endpoint'
        'Remove-Action1Endpoint'
        'Remove-Action1Endpoints'
        'Remove-Action1DisconnectedEndpoints'
        'Remove-Action1DuplicateEndpoints'
        'Export-Action1EndpointsJson'

        # EndpointGroup
        'Get-Action1EndpointGroup'
        'Get-Action1EndpointGroupMembers'
        'Get-Action1EndpointGroups'
        'New-Action1EndpointGroup'
        'Update-Action1EndpointGroup'
        'Remove-Action1EndpointGroup'
        'Add-Action1EndpointGroupMembers'
        'Remove-Action1EndpointGroupMembers'
        'Export-Action1EndpointGroupsJson'
        'Export-Action1EndpointGroupMembersJson'

        # Script
        'Get-Action1Scripts'
        'Get-Action1Script'
        'Get-Action1ScriptConfiguration'
        'New-Action1Script'
        'New-Action1ScriptConfiguration'
        'New-Action1ScriptParam'
        'Update-Action1Script'
        'Remove-Action1Script'

        # Automation
        'Get-Action1AutomationInstances'
        'Get-Action1AutomationInstance'
        'Get-Action1AutomationInstanceEndpointsResults'
        'Get-Action1AutomationInstanceEndpointDetails'
        'Get-Action1Automation'
        'Get-Action1AutomationConfiguration'
        'Get-Action1AutomationActions'
        'Get-Action1AutomationActionFilters'
        'Get-Action1AutomationSchedule'
        'Get-Action1AutomationEndpoints'
        'Get-Action1Automations'
        'Get-Action1AutomationDeploymentStatuses'
        'New-Action1AutomationConfiguration'
        'New-Action1AutomationDeploySoftwareAction'
        'New-Action1AutomationDeployUpdateAction'
        'New-Action1AutomationRunScriptAction'
        'New-Action1AutomationRebootAction'
        'New-Action1AutomationUninstallSoftwareAction'
        'New-Action1AutomationUpdateRingAction'
        'New-Action1AutomationActionFilter'
        'New-Action1AutomationEndpoint'
        'New-Action1AutomationSchedule'
        'New-Action1Automation'
        'Update-Action1Automation'
        'Remove-Action1Automation'
        'Start-Action1Automation'
        'Stop-Action1AutomationInstance'

        # Vulnerability
        'Get-Action1Vulnerabilities'
        'Get-Action1Vulnerability'
        'Get-Action1VulnerabilityRemediations'
        'Get-Action1VulnerabilityEndpoints'
        'New-Action1CompensatingControlRemediation'
        'Update-Action1CompensatingControlRemediation'
        'Remove-Action1CompensatingControlRemediation'
        'Remove-Action1CompensatingControlRemediations'
        'Export-Action1VulnerabilitiesEndpointsCsv'

        # Legacy
        'Set-Action1Locale'
        'New-Action1'
        'Get-Action1'
        'Update-Action1'
        'Set-Action1Interactive'
        'Start-Action1Requery'
        'Start-Action1PackageUpload'
    )

    # Cmdlets to export from this module, for best performance, do not use wildcards and do not delete the entry, use an empty array if there are no cmdlets to export.
    CmdletsToExport   = @()

    # Variables to export from this module
    VariablesToExport = @()

    # Aliases to export from this module, for best performance, do not use wildcards and do not delete the entry, use an empty array if there are no aliases to export.
    AliasesToExport   = @()

    # DSC resources to export from this module
    # DscResourcesToExport = @()

    # List of all modules packaged with this module
    # ModuleList = @()

    # List of all files packaged with this module
    # FileList = @()

    # Private data to pass to the module specified in RootModule/ModuleToProcess. This may also contain a PSData hashtable with additional module metadata used by PowerShell.
    PrivateData       = @{

        PSData = @{

            # Tags applied to this module. These help with module discovery in online galleries.
            Tags = @('Action1', 'PSAction1')

            # A URL to the license for this module.
            LicenseUri = 'https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md'

            # A URL to the main website for this project.
            ProjectUri = 'https://github.com/Action1Corp/PSAction1'

            # A URL to an icon representing this module.
            # IconUri = ''

            # ReleaseNotes of this module
            ReleaseNotes = @'
New features:
    ETP support
    NA3 region support
    EU2 region support
New cmdlets:
    Automation:
        'Get-Action1AutomationInstances'
        'Get-Action1AutomationInstance'
        'Get-Action1AutomationInstanceEndpointsResults'
        'Get-Action1AutomationInstanceEndpointDetails'
        'Get-Action1Automation'
        'Get-Action1AutomationConfiguration'
        'Get-Action1AutomationActions'
        'Get-Action1AutomationActionFilters'
        'Get-Action1AutomationSchedule'
        'Get-Action1AutomationEndpoints'
        'Get-Action1Automations'
        'Get-Action1AutomationDeploymentStatuses'
        'New-Action1AutomationConfiguration'
        'New-Action1AutomationDeploySoftwareAction'
        'New-Action1AutomationDeployUpdateAction'
        'New-Action1AutomationRunScriptAction'
        'New-Action1AutomationRebootAction'
        'New-Action1AutomationUninstallSoftwareAction'
        'New-Action1AutomationUpdateRingAction'
        'New-Action1AutomationActionFilter'
        'New-Action1AutomationEndpoint'
        'New-Action1AutomationSchedule'
        'New-Action1Automation'
        'Update-Action1Automation'
        'Remove-Action1Automation'
        'Start-Action1Automation'
        'Stop-Action1AutomationInstance'

    Script:
        'Get-Action1Scripts'
        'Get-Action1Script'
        'Get-Action1ScriptConfiguration'
        'New-Action1Script'
        'New-Action1ScriptConfiguration'
        'New-Action1ScriptParam'
        'Update-Action1Script'
        'Remove-Action1Script'

    Configuration:
        'Set-Action1Sign'
        'Set-Action1Region'
        'Get-Action1Region'
        'Get-Action1Regions'
        'Test-Action1ETP'
'@

        } # End of PSData hashtable

    } # End of PrivateData hashtable

    # HelpInfo URI of this module
    # HelpInfoURI = ''

    # Default prefix for commands exported from this module. Override the default prefix using Import-Module -Prefix.
    # DefaultCommandPrefix = ''

}

