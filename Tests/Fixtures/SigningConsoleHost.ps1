# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Isolate console detachment from Pester and the user's PowerShell session.
[CmdletBinding()]
param(
    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$ModulePath,

    [Parameter(Mandatory)]
    [ValidateNotNullOrEmpty()]
    [string]$ProbeDirectory,

    [Parameter(Mandatory)]
    [ValidateSet('DetachedSuccess', 'DetachedFailure', 'RestoreSuccess', 'RestoreFailure')]
    [string]$Mode
)

$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
# This type only simulates ISE's missing console; the signing fixture is PowerShell.
Add-Type -Namespace PSAction1SigningConsoleTest -Name NativeConsole -MemberDefinition @'
[System.Runtime.InteropServices.DllImport("kernel32.dll", SetLastError = true)]
public static extern bool FreeConsole();
'@

$module = Import-Module $ModulePath -Force -PassThru -ErrorAction Stop
$fixtureDirectory = $PSScriptRoot
$env:TEMP = $ProbeDirectory
$result = & $module {
    param($ProbeDirectory, $FixtureDirectory, $Mode)

    function Test-Action1SignTool { return $true }
    $script:Action1_SignToolPath = $ProbeDirectory
    $script:Action1_SignKeyPath = Join-Path $ProbeDirectory 'synthetic key.txt'
    $keyMode = if ($Mode.EndsWith('Failure')) { 'exit' } else { 'success' }
    $null = New-Item -Path $script:Action1_SignKeyPath -ItemType File -Value $keyMode
    $syntheticSecret = 'synthetic-p' + [char]0xE4 + 'ss-' + [char]0x3A9
    $script:Action1_SignPassphrase = New-Object Security.SecureString
    foreach ($character in $syntheticSecret.ToCharArray()) {
        $script:Action1_SignPassphrase.AppendChar($character)
    }
    $script:Action1_SignPassphrase.MakeReadOnly()
    $configuration = [pscustomobject][ordered]@{
        id = '11111111-1111-1111-1111-111111111111'
        type = 'SyntheticConfiguration'
        organization_id = '22222222-2222-2222-2222-222222222222'
        name = 'Unicode ' + [char]0x3A9
    }
    $request = [pscustomobject]@{ configuration = $configuration }
    $savedInputEncoding = $global:OutputEncoding

    if ($Mode.StartsWith('Detached')) {
        $script:Action1_SignToolFileName = 'Native Signing Tool.cmd'
        $nativeAdapter = Join-Path $FixtureDirectory 'NativeSigningTool.ps1'
        $powershellPath = Join-Path $PSHOME 'powershell.exe'
        $launcher = '@echo off' + "`r`n" + '"' + $powershellPath +
            '" -NoLogo -NoProfile -NonInteractive -File "' + $nativeAdapter + '" %*' +
            "`r`n" + 'exit /b %errorlevel%'
        $null = New-Item -Path (Join-Path $ProbeDirectory $script:Action1_SignToolFileName) `
            -ItemType File -Value $launcher
        if (-not [PSAction1SigningConsoleTest.NativeConsole]::FreeConsole()) {
            throw 'The isolated signing probe could not detach its console.'
        }
    }
    else {
        $script:Action1_SignToolFileName = 'Losing Console.ps1'
        $fixturePath = (Join-Path $FixtureDirectory 'SigningTool.ps1').Replace("'", "''")
        $wrapper = @'
$fixtureOutput = $input | & '__FIXTURE__' @args
$fixtureExitCode = $LASTEXITCODE
$null = [PSAction1SigningConsoleTest.NativeConsole]::FreeConsole()
$fixtureOutput
exit $fixtureExitCode
'@
        $null = New-Item -Path (Join-Path $ProbeDirectory $script:Action1_SignToolFileName) `
            -ItemType File -Value $wrapper.Replace('__FIXTURE__', $fixturePath)
    }

    $failure = $null
    $signedRequest = $null
    try {
        $signedRequest = Add-Action1Signature -InputObject $request -ErrorAction Stop
    }
    catch {
        $failure = $_
    }
    $pathRecord = $script:Action1_SignKeyPath + '.path'
    $configurationRecord = $script:Action1_SignKeyPath + '.config'
    $configurationPreserved = $false
    if (Test-Path -LiteralPath $configurationRecord) {
        $configurationPreserved = [IO.File]::ReadAllText($configurationRecord) -ceq
            (ConvertTo-Json -InputObject $configuration -Depth 100 -Compress)
    }
    [pscustomobject]@{
        FailureMessage = if ($null -ne $failure) { $failure.Exception.Message } else { $null }
        SignatureValue = if ($null -ne $signedRequest) {
            $signedRequest.signatures[0].object_signature.value
        }
        else { $null }
        FixtureInvoked = Test-Path -LiteralPath $pathRecord
        ConfigurationPreserved = $configurationPreserved
        InputEncodingRestored = [object]::ReferenceEquals($global:OutputEncoding, $savedInputEncoding)
        TemporaryFilesRemaining = @(Get-ChildItem -LiteralPath $ProbeDirectory `
            -Filter 'PSAction1-Signing-*.json' -File).Count
        UnchangedOnFailure = [object]::ReferenceEquals($request.configuration, $configuration) -and
            $null -eq $request.PSObject.Properties['signatures']
    }
} $ProbeDirectory $fixtureDirectory $Mode
$result | ConvertTo-Json -Compress
