# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function New-Action1AutomationSchedule {
    [CmdletBinding(DefaultParameterSetName = 'Disabled', PositionalBinding = $false)]
    [OutputType([PSCustomObject])]
    param(
        [Parameter(Mandatory = $true, ParameterSetName = 'RunNow')]
        [switch]$RunNow,

        [Parameter(Mandatory = $true, ParameterSetName = 'Disabled')]
        [switch]$Disabled,

        [Parameter(Mandatory = $true, ParameterSetName = 'Once')]
        [switch]$Once,

        [Parameter(Mandatory = $true, ParameterSetName = 'Weekly')]
        [switch]$Weekly,

        [Parameter(Mandatory = $true, ParameterSetName = 'Monthly')]
        [switch]$Monthly,

        [Parameter(Mandatory = $true, ParameterSetName = 'EveryMinutes')]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$EveryMinutes,

        [Parameter(Mandatory = $true, ParameterSetName = 'Once')]
        [Parameter(Mandatory = $true, ParameterSetName = 'EveryMinutes')]
        [ValidateNotNull()]
        [datetime]$Date,

        [Parameter(Mandatory = $true, ParameterSetName = 'Once')]
        [Parameter(Mandatory = $true, ParameterSetName = 'Weekly')]
        [Parameter(Mandatory = $true, ParameterSetName = 'Monthly')]
        [Parameter(Mandatory = $true, ParameterSetName = 'EveryMinutes')]
        [ValidateNotNull()]
        [ValidateScript({
            $_ -ge [timespan]::Zero -and $_ -lt [timespan]::FromDays(1) -and
            $_.Ticks % [timespan]::TicksPerSecond -eq 0
        })]
        [timespan]$At,

        [Parameter(Mandatory = $true, ParameterSetName = 'Weekly')]
        [ValidateNotNullOrEmpty()]
        [ValidateSet('Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun')]
        [string[]]$DaysOfWeek,

        [Parameter(Mandatory = $true, ParameterSetName = 'Monthly')]
        [ValidateRange(1, 31)]
        [int]$DayOfMonth,

        [Parameter(Mandatory = $true)]
        [ValidateRange(1, [int]::MaxValue)]
        [int]$RetryMinutes,

        [Parameter(ParameterSetName = 'Disabled')]
        [Parameter(ParameterSetName = 'Once')]
        [Parameter(ParameterSetName = 'Weekly')]
        [Parameter(ParameterSetName = 'Monthly')]
        [Parameter(ParameterSetName = 'EveryMinutes')]
        [ValidateNotNullOrEmpty()]
        [ValidateSet('UTC', 'LOCALTIME')]
        [string]$Timezone = 'UTC'
    )

    $scheduleType = $PSCmdlet.ParameterSetName
    if ($scheduleType -ne 'EveryMinutes' -and -not $PSBoundParameters[$scheduleType]) {
        Write-Error "The $scheduleType switch must be enabled." -ErrorAction $ErrorActionPreference
        return
    }
    if ($scheduleType -eq 'RunNow') {
        $schedule = [pscustomobject][ordered]@{
            retry_minutes = $RetryMinutes.ToString([cultureinfo]::InvariantCulture)
            start_time    = [datetime]::UtcNow.ToString(
                $Script:Action1_ApiTimestampTemplate, [cultureinfo]::InvariantCulture
            )
        }
        try {
            $null = Test-Action1AutomationSchedule -Schedule $schedule -ErrorAction Stop
        }
        catch {
            Write-Action1Debug $_.Exception.Message
            Write-Error "Invalid RunNow automation timing: $($_.Exception.Message)" `
                -ErrorAction $ErrorActionPreference
            return
        }
        Write-Action1Debug 'Built a RunNow automation schedule with the current UTC start time.'
        return $schedule
    }
    $settings = 'DISABLED'
    if ($scheduleType -ne 'Disabled') {
        $timeText = $At.ToString('hh\-mm\-ss', [cultureinfo]::InvariantCulture)
        switch ($scheduleType) {
            'Once' { $settings = "ENABLED ONCE AT:$timeText" }
            'EveryMinutes' { $settings = "ENABLED EVERY:$EveryMinutes AT:$timeText" }
            'Monthly' { $settings = "ENABLED MONTHLY:$DayOfMonth AT:$timeText" }
            'Weekly' {
                $dayNames = @{
                    mon = 'Mon'; tue = 'Tue'; wed = 'Wed'; thu = 'Thu'
                    fri = 'Fri'; sat = 'Sat'; sun = 'Sun'
                }
                $days = @($DaysOfWeek | ForEach-Object { $dayNames[$_] }) -join ','
                $settings = "ENABLED WEEKLY:$days AT:$timeText"
            }
        }
        if ($scheduleType -in @('Once', 'EveryMinutes')) {
            $dateText = $Date.ToString('yyyy-MM-dd', [cultureinfo]::InvariantCulture)
            $settings += " DATE:$dateText"
        }
    }
    $schedule = [pscustomobject][ordered]@{
        retry_minutes     = $RetryMinutes.ToString([cultureinfo]::InvariantCulture)
        settings          = $settings
        settings_timezone = $Timezone.ToUpperInvariant()
    }
    try {
        $null = Test-Action1AutomationSchedule -Schedule $schedule -ErrorAction Stop
    }
    catch {
        Write-Action1Debug $_.Exception.Message
        Write-Error "Invalid automation schedule settings: $($_.Exception.Message)" `
            -ErrorAction $ErrorActionPreference
        return
    }
    Write-Action1Debug "Built a $scheduleType automation schedule in $($schedule.settings_timezone)."
    return $schedule
}
