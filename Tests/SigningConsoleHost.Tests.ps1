# Action1 Public Repository Material
# Subject to TERMS_OF_USE.md (https://github.com/Action1Corp/PSAction1/blob/main/TERMS_OF_USE.md)
# Provided AS IS
# Use at your own risk
# Review and test before production deployment
# (c) Action1 Corporation

# Windows PowerShell 5.1 / Pester 3.4. Synthetic signatures, no keys or network.
Describe 'Signing with an unavailable Windows console' {
    function Invoke-ConsoleSigningProbe {
        param([string]$Mode)

        $modulePath = Join-Path (Split-Path $PSScriptRoot -Parent) 'PSAction1.psd1'
        $fixturePath = Join-Path $PSScriptRoot 'Fixtures\SigningConsoleHost.ps1'
        $probeDirectory = Join-Path $TestDrive ([guid]::NewGuid().ToString())
        $null = New-Item -Path $probeDirectory -ItemType Directory
        $command = "& '{0}' -ModulePath '{1}' -ProbeDirectory '{2}' -Mode '{3}'" -f
            $fixturePath.Replace("'", "''"), $modulePath.Replace("'", "''"),
            $probeDirectory.Replace("'", "''"), $Mode
        $encodedCommand = [Convert]::ToBase64String([Text.Encoding]::Unicode.GetBytes($command))
        $startInfo = New-Object Diagnostics.ProcessStartInfo
        $startInfo.FileName = Join-Path $PSHOME 'powershell.exe'
        $startInfo.Arguments = '-NoLogo -NoProfile -NonInteractive -EncodedCommand ' + $encodedCommand
        $startInfo.UseShellExecute = $false
        $startInfo.CreateNoWindow = $true
        $startInfo.RedirectStandardOutput = $true
        $startInfo.RedirectStandardError = $true
        $process = New-Object Diagnostics.Process
        $process.StartInfo = $startInfo
        try {
            $null = $process.Start()
            $stdoutTask = $process.StandardOutput.ReadToEndAsync()
            $stderrTask = $process.StandardError.ReadToEndAsync()
            if (-not $process.WaitForExit(30000)) {
                $process.Kill()
                throw 'The isolated console signing probe timed out.'
            }
            if ($process.ExitCode -ne 0) {
                throw ('The isolated console signing probe failed: ' + $stderrTask.Result)
            }
            ConvertFrom-Json -InputObject $stdoutTask.Result -ErrorAction Stop
        }
        finally {
            $process.Dispose()
        }
    }

    It 'signs successfully and cleans up in <Mode>' -TestCases @(
        @{ Mode = 'DetachedSuccess' }
        @{ Mode = 'RestoreSuccess' }
    ) {
        param($Mode)
        $result = Invoke-ConsoleSigningProbe -Mode $Mode
        $result.FailureMessage | Should BeNullOrEmpty
        $result.SignatureValue | Should Be 'synthetic-signature'
        $result.FixtureInvoked | Should Be $true
        $result.ConfigurationPreserved | Should Be $true
        $result.InputEncodingRestored | Should Be $true
        $result.TemporaryFilesRemaining | Should Be 0
    }

    It 'preserves the tool failure and cleans up in <Mode>' -TestCases @(
        @{ Mode = 'DetachedFailure' }
        @{ Mode = 'RestoreFailure' }
    ) {
        param($Mode)
        $result = Invoke-ConsoleSigningProbe -Mode $Mode
        $result.FailureMessage | Should Be 'Action1 signing tool failed with exit code 23.'
        $result.SignatureValue | Should BeNullOrEmpty
        $result.FixtureInvoked | Should Be $true
        $result.ConfigurationPreserved | Should Be $true
        $result.InputEncodingRestored | Should Be $true
        $result.TemporaryFilesRemaining | Should Be 0
        $result.UnchangedOnFailure | Should Be $true
    }
}
