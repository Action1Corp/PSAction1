# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4 or later. No network calls.
$repoRoot = Split-Path $PSScriptRoot -Parent
Import-Module (Join-Path $repoRoot 'PSAction1.psd1') -Force -ErrorAction Stop

Describe 'Automation parameter aliases' {
    It 'Update-Action1Automation exposes AutomationId without the previous parameter name' {
        $command = Get-Command Update-Action1Automation -Module PSAction1
        $command.Parameters['AutomationId'].ParameterType | Should Be ([string])
        $command.Parameters['AutomationId'].Aliases.Count | Should Be 0
        $command.Parameters['AutomationId'].ParameterSets.Values.IsMandatory | Should Be $true
        $command.Parameters.ContainsKey('AutomationInstanceId') | Should Be $false
    }

    It '<CommandName> exposes its declared parameters without aliases' -TestCases @(
        Get-ChildItem -LiteralPath (Join-Path $repoRoot 'Public\Automation') -Filter '*.ps1' |
            ForEach-Object { @{ CommandName = $_.BaseName } }
    ) {
        param($CommandName)

        $command = Get-Command $CommandName -Module PSAction1 -ErrorAction Stop
        foreach ($parameter in $command.ScriptBlock.Ast.ParamBlock.Parameters) {
            $parameterName = $parameter.Name.VariablePath.UserPath
            $command.Parameters[$parameterName].Aliases.Count | Should Be 0
        }
    }
}
