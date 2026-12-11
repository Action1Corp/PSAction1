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
        [object]$Schedule
    )

    if (
        $Schedule -isnot [System.Collections.IDictionary] -and
        $Schedule -isnot [PSCustomObject]
    ) {
        throw 'Schedule must be a dictionary or PSCustomObject, not JSON text or an array.'
    }
    $scheduleObject = [pscustomobject]$Schedule
    foreach ($propertyName in @('retry_minutes', 'settings', 'settings_timezone')) {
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
