# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Get-Action1AutomationActions {
    [CmdletBinding(DefaultParameterSetName = 'ByAutomation', PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true, Position = 0, ValueFromPipeline = $true,
            ParameterSetName = 'ByAutomation')]
        [ValidateNotNull()]
        [PSCustomObject]$Automation,

        [Parameter(Mandatory = $true, ParameterSetName = 'ById')]
        [ValidateNotNullOrEmpty()]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$AutomationId
    )

    process {
        $configuration = if ($PSCmdlet.ParameterSetName -eq 'ById') {
            Get-Action1AutomationConfiguration -AutomationId $AutomationId -ErrorAction Stop
        }
        else {
            Get-Action1AutomationConfiguration -Automation $Automation -ErrorAction Stop
        }
        if ($configuration.actions -isnot [array]) {
            throw 'The automation actions must be an array.'
        }
        $actions = @(foreach ($action in $configuration.actions) {
            if (
                $action -isnot [System.Collections.IDictionary] -and
                $action -isnot [System.Management.Automation.PSCustomObject]
            ) {
                throw 'Each automation action must be a dictionary or PSCustomObject.'
            }
            $actionObject = [pscustomobject]$action
            $null = Test-Action1AutomationAction -Action $actionObject -ErrorAction Stop
            $actionObject
        })
        Write-Action1Debug 'Extracted automation actions.'
        $actions
    }
}
