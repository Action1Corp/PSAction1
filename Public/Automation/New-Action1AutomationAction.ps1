# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function New-Action1AutomationAction {
    [CmdletBinding(DefaultParameterSetName = 'Raw', PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Name,

        [Parameter(Mandatory = $true, ParameterSetName = 'Raw')]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$TemplateId,

        [Parameter(Mandatory = $true, ParameterSetName = 'Raw')]
        [ValidateNotNull()]
        [object]$Parameters,

        [Parameter(Mandatory = $true, ParameterSetName = 'Typed')]
        [ValidateSet(
            'DeploySoftware', 'DeployUpdate', 'RunScript',
            'Reboot', 'UninstallSoftware', 'UpdateRing'
        )]
        [string]$ActionType,

        [Parameter(ParameterSetName = 'Typed')]
        [AllowEmptyString()]
        [ValidateNotNull()]
        [string]$DisplaySummary,

        [Parameter(ParameterSetName = 'Typed')]
        [ValidateNotNullOrEmpty()]
        [object[]]$Packages,

        [Parameter(ParameterSetName = 'Typed')]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$Scope,

        [Parameter(ParameterSetName = 'Typed')]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [object[]]$Filters,

        [Parameter(ParameterSetName = 'Typed')]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [object[]]$ExcludedUpdates,

        [Parameter(ParameterSetName = 'Typed')]
        [bool]$RequireUpdateApproval,

        [Parameter(ParameterSetName = 'Typed')]
        [bool]$AutomaticApproveUpdates,

        [Parameter(ParameterSetName = 'Typed')]
        [ValidateRange(0, [int]::MaxValue)]
        [int]$AutomaticInstallDelayDays,

        [Parameter(ParameterSetName = 'Typed')]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$ScriptId,

        [Parameter(ParameterSetName = 'Typed')]
        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$ScriptText,

        [Parameter(ParameterSetName = 'Typed')]
        [AllowEmptyString()]
        [ValidateNotNull()]
        [string]$ScriptFileName,

        [Parameter(ParameterSetName = 'Typed')]
        [ValidateSet('PowerShell', 'Command', 'Bash')]
        [string]$ScriptLanguage,

        [Parameter(ParameterSetName = 'Typed')]
        [ValidateSet('Windows', 'Mac', 'Linux')]
        [string]$Platform,

        [Parameter(ParameterSetName = 'Typed')]
        [AllowEmptyCollection()]
        [ValidateNotNull()]
        [object[]]$ScriptParameters,

        [Parameter(ParameterSetName = 'Typed')]
        [AllowEmptyString()]
        [ValidateNotNull()]
        [string]$ConditionScriptText,

        [Parameter(ParameterSetName = 'Typed')]
        [AllowEmptyString()]
        [ValidateNotNull()]
        [string]$ConditionScriptFileName,

        [Parameter(ParameterSetName = 'Typed')]
        [ValidateSet('PowerShell', 'Command', 'Bash')]
        [string]$ConditionScriptLanguage,

        [Parameter(ParameterSetName = 'Typed')]
        [AllowEmptyString()]
        [ValidateNotNull()]
        [string]$RebootExitCodes,

        [Parameter(ParameterSetName = 'Typed')]
        [ValidateNotNull()]
        [object]$RebootOptions,

        [ValidateScript({ -not [string]::IsNullOrWhiteSpace($_) })]
        [string]$ActionId = (New-Guid).Guid
    )

    if ($PSCmdlet.ParameterSetName -eq 'Typed') {
        $definition = $Script:Action1_AutomationActionTypes[$ActionType]
        $TemplateId = $definition.TemplateId
        try {
            $Parameters = ConvertTo-Action1AutomationActionParameters `
                -ActionType $ActionType -BoundParameters $PSBoundParameters -ErrorAction Stop
        }
        catch {
            Write-Error -ErrorRecord $_ -ErrorAction $ErrorActionPreference
            return
        }
        if ($null -eq $Parameters) {
            return
        }
    }
    if (
        $Parameters -isnot [System.Collections.IDictionary] -and
        $Parameters -isnot [PSCustomObject]
    ) {
        Write-Error 'Parameters must be a dictionary or PSCustomObject, not a JSON string.' -ErrorAction $ErrorActionPreference
        return
    }
    $parameterObject = [pscustomobject]$Parameters
    $definition = $Script:Action1_AutomationActionTypes.Values |
        Where-Object { $_.TemplateId -eq $TemplateId } | Select-Object -First 1
    if ($null -ne $definition) {
        try {
            $action = Get-Action1AutomationTemplate -Name $definition.TemplateName -ErrorAction Stop
        }
        catch {
            Write-Error -ErrorRecord $_ -ErrorAction $ErrorActionPreference
            return
        }
        if ($null -eq $action) {
            return
        }
    }
    else {
        # Custom action templates retain their supplied ID and parameter object.
        $action = [pscustomobject][ordered]@{
            name        = ''
            template_id = $TemplateId
            params      = [pscustomobject]@{}
        }
    }
    foreach ($property in $parameterObject.PSObject.Properties) {
        $action.params | Add-Member -NotePropertyName $property.Name `
            -NotePropertyValue $property.Value -Force
    }
    $action.name = $Name
    $action | Add-Member -NotePropertyName 'id' -NotePropertyValue $ActionId
    try {
        $null = Test-Action1AutomationAction -Action $action -ErrorAction Stop
    }
    catch {
        Write-Action1Debug $_.Exception.Message
        Write-Error "Invalid automation action: $($_.Exception.Message)" `
            -ErrorAction $ErrorActionPreference
        return
    }
    Write-Action1Debug "Built automation action for template '$TemplateId'."
    return $action
}
