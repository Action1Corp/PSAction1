# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Get-Action1AutomationEndpoints {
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
        $automationObject = $Automation
        if ($PSCmdlet.ParameterSetName -eq 'ById') {
            $automationObject = Get-Action1Automation -AutomationId $AutomationId -ErrorAction Stop
        }
        if (
            $automationObject -isnot [System.Collections.IDictionary] -and
            $automationObject -isnot [System.Management.Automation.PSCustomObject]
        ) {
            throw 'Automation must be one automation object returned by Get-Action1Automation.'
        }
        $source = [pscustomobject]$automationObject
        if ($source.type -ne 'AutomationSchedule') {
            throw 'Supply one AutomationSchedule object returned by Get-Action1Automation.'
        }
        if (
            $source.PSObject.Properties.Name -notcontains 'endpoints' -or
            $null -eq $source.endpoints
        ) {
            throw 'The automation has no endpoints collection.'
        }
        $targets = @(foreach ($endpoint in $source.endpoints) {
            if (
                $endpoint -isnot [System.Collections.IDictionary] -and
                $endpoint -isnot [System.Management.Automation.PSCustomObject]
            ) {
                throw 'Each endpoint reference must be a dictionary or PSCustomObject.'
            }
            $target = [pscustomobject]$endpoint
            if ($target.id -isnot [string] -or $target.type -isnot [string]) {
                throw 'Each endpoint reference must have id and type strings.'
            }
            New-Action1AutomationEndpoint -Id $target.id -Type $target.type -ErrorAction Stop
        })
        Write-Action1Debug 'Extracted automation endpoint references.'
        $targets
    }
}
