# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

function Test-Action1AutomationSchedule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)]
        [ValidateNotNull()]
        [object]$Schedule,

        [ValidateSet('RunNow', 'Schedule')]
        [string]$Operation
    )

    if (
        $Schedule -isnot [System.Collections.IDictionary] -and
        $Schedule -isnot [PSCustomObject]
    ) {
        throw 'Schedule must be a dictionary or PSCustomObject, not JSON text or an array.'
    }
    $scheduleObject = [pscustomobject]$Schedule
    $hasStartTime = $scheduleObject.PSObject.Properties.Name -contains 'start_time'
    if (-not $PSBoundParameters.ContainsKey('Operation')) {
        if ($hasStartTime) {
            $Operation = 'RunNow'
        }
        elseif (
            $scheduleObject.PSObject.Properties.Name -contains 'settings' -or
            $scheduleObject.PSObject.Properties.Name -contains 'settings_timezone'
        ) {
            $Operation = 'Schedule'
        }
        else {
            throw 'Schedule must contain RunNow start_time or scheduled settings and settings_timezone.'
        }
    }

    $isRunNow = $Operation -eq 'RunNow'
    if ($isRunNow) {
        foreach ($propertyName in @('settings', 'settings_timezone')) {
            if ($scheduleObject.PSObject.Properties.Name -contains $propertyName) {
                throw "Run-now schedules cannot contain $propertyName."
            }
        }
        if (-not $hasStartTime) {
            if ((Get-Action1ApiVersion) -eq $Script:Action1_ApiVersionETP) {
                throw 'Run-now configurations require start_time in yyyy-MM-dd_HH-mm-ss format.'
            }
            # The default API has no start_time; retain its existing retry value handling.
            $retryMinutes = 0
            if (
                -not [int]::TryParse([string]$scheduleObject.retry_minutes, [ref]$retryMinutes) -or
                $retryMinutes -lt 1
            ) {
                throw 'RetryMinutes must be a positive integer.'
            }
            return $true
        }
    }
    elseif ($hasStartTime) {
        throw 'Scheduled configurations cannot contain a run-now start_time.'
    }

    $propertyNames = @('retry_minutes', 'settings', 'settings_timezone')
    if ($isRunNow) {
        $propertyNames = @('retry_minutes', 'start_time')
    }
    foreach ($propertyName in $propertyNames) {
        if (
            $null -eq $scheduleObject.PSObject.Properties[$propertyName] -or
            $scheduleObject.$propertyName -isnot [string] -or
            [string]::IsNullOrWhiteSpace($scheduleObject.$propertyName)
        ) {
            throw "Schedule $propertyName must be a nonempty string."
        }
    }

    $retryMinutes = 0
    if (
        $scheduleObject.retry_minutes -cnotmatch '\A[1-9][0-9]*\z' -or
        -not [int]::TryParse($scheduleObject.retry_minutes, [ref]$retryMinutes)
    ) {
        throw 'Schedule retry_minutes must be a positive Int32 integer string.'
    }
    if ($isRunNow) {
        $parsedStartTime = [datetime]::MinValue
        if (-not [datetime]::TryParseExact(
            $scheduleObject.start_time, $Script:Action1_ApiTimestampTemplate,
            [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]::None,
            [ref]$parsedStartTime
        )) {
            throw 'Run-now start_time must be a valid UTC timestamp in yyyy-MM-dd_HH-mm-ss format.'
        }
        return $true
    }
    if ($scheduleObject.settings_timezone -cnotin @('UTC', 'LOCALTIME')) {
        throw 'Schedule settings_timezone must be UTC or LOCALTIME.'
    }
    if ($scheduleObject.settings -ceq 'DISABLED') {
        return $true
    }

    $dayPattern = '(?:Mon|Tue|Wed|Thu|Fri|Sat|Sun)'
    $pattern = '\AENABLED (?:(?<once>ONCE)|EVERY:(?<interval>[1-9][0-9]*)|' +
        'WEEKLY:(?<days>' + $dayPattern + '(?:,' + $dayPattern + ')*)|' +
        'MONTHLY:(?<day>[1-9]|[12][0-9]|3[01]))' +
        ' AT:(?<time>[0-9]{2}-[0-9]{2}-[0-9]{2})' +
        '(?: DATE:(?<date>[0-9]{4}-[0-9]{2}-[0-9]{2}))?\z'
    $scheduleMatch = [regex]::Match($scheduleObject.settings, $pattern)
    if (-not $scheduleMatch.Success) {
        throw 'Schedule settings must be DISABLED or a valid ONCE, EVERY, WEEKLY, or MONTHLY expression.'
    }

    $requiresDate = $scheduleMatch.Groups['once'].Success -or
        $scheduleMatch.Groups['interval'].Success
    if ($requiresDate -ne $scheduleMatch.Groups['date'].Success) {
        throw 'Schedule DATE is required for ONCE and EVERY and is not supported for WEEKLY or MONTHLY.'
    }
    $parsedTime = [datetime]::MinValue
    if (-not [datetime]::TryParseExact(
        $scheduleMatch.Groups['time'].Value, 'HH-mm-ss',
        [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]::None,
        [ref]$parsedTime
    )) {
        throw 'Schedule AT must be a valid whole-second time from 00-00-00 through 23-59-59.'
    }
    if ($requiresDate) {
        $parsedDate = [datetime]::MinValue
        if (-not [datetime]::TryParseExact(
            $scheduleMatch.Groups['date'].Value, 'yyyy-MM-dd',
            [cultureinfo]::InvariantCulture, [Globalization.DateTimeStyles]::None,
            [ref]$parsedDate
        )) {
            throw 'Schedule DATE must be a valid calendar date in yyyy-MM-dd format.'
        }
    }
    if ($scheduleMatch.Groups['interval'].Success) {
        $intervalMinutes = 0
        if (-not [int]::TryParse(
            $scheduleMatch.Groups['interval'].Value, [ref]$intervalMinutes
        )) {
            throw 'Schedule EVERY must be a positive Int32 integer.'
        }
    }
    if ($scheduleMatch.Groups['days'].Success) {
        $seenDays = @{}
        foreach ($day in $scheduleMatch.Groups['days'].Value.Split(',')) {
            if ($seenDays.ContainsKey($day)) {
                throw 'Schedule WEEKLY cannot contain duplicate weekdays.'
            }
            $seenDays[$day] = $true
        }
    }
    return $true
}
