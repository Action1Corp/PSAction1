# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
Import-Module $modulePath -Force -ErrorAction Stop

Describe 'Automation structured parameter types' {
    It '<CommandName> declares structured inputs with PSCustomObject types' -TestCases @(
        @{
            CommandName = 'Get-Action1AutomationConfiguration'
            ObjectParameters = @('Automation'); ArrayParameters = @()
        }
        @{
            CommandName = 'Get-Action1AutomationEndpoints'
            ObjectParameters = @('Automation'); ArrayParameters = @()
        }
        @{
            CommandName = 'Get-Action1AutomationActionFilters'
            ObjectParameters = @('AutomationAction'); ArrayParameters = @()
        }
        @{
            CommandName = 'New-Action1Automation'
            ObjectParameters = @('AutomationConfiguration'); ArrayParameters = @('Endpoints')
        }
        @{
            CommandName = 'Start-Action1Automation'
            ObjectParameters = @('AutomationConfiguration'); ArrayParameters = @('Endpoints')
        }
        @{
            CommandName = 'Update-Action1Automation'
            ObjectParameters = @('AutomationConfiguration'); ArrayParameters = @('Endpoints')
        }
        @{
            CommandName = 'New-Action1AutomationDeploySoftwareAction'
            ObjectParameters = @('RebootOptions'); ArrayParameters = @('Packages')
        }
        @{
            CommandName = 'New-Action1AutomationDeployUpdateAction'
            ObjectParameters = @('RebootOptions'); ArrayParameters = @('Filters', 'ExcludedUpdates')
        }
        @{
            CommandName = 'New-Action1AutomationRebootAction'
            ObjectParameters = @('RebootOptions'); ArrayParameters = @()
        }
        @{
            CommandName = 'New-Action1AutomationRunScriptAction'
            ObjectParameters = @('RebootOptions'); ArrayParameters = @('ScriptParameters')
        }
        @{
            CommandName = 'New-Action1AutomationUninstallSoftwareAction'
            ObjectParameters = @('RebootOptions'); ArrayParameters = @('Packages')
        }
        @{
            CommandName = 'New-Action1AutomationUpdateRingAction'
            ObjectParameters = @('RebootOptions'); ArrayParameters = @('Filters', 'ExcludedUpdates')
        }
    ) {
        param($CommandName, $ObjectParameters, $ArrayParameters)

        $command = Get-Command $CommandName -Module PSAction1 -ErrorAction Stop
        foreach ($parameterName in $ObjectParameters) {
            $command.Parameters[$parameterName].ParameterType | Should Be ([PSCustomObject])
        }
        foreach ($parameterName in $ArrayParameters) {
            $command.Parameters[$parameterName].ParameterType | Should Be ([PSCustomObject[]])
        }
    }
}
