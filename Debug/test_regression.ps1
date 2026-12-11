#Requires -Version 5.1
<#
.SYNOPSIS
    Runs all automated checks in separate Windows PowerShell 5.1 processes.
.DESCRIPTION
    Aggregates failures, rejects empty/Pending/Skipped Pester runs, and saves JSON,
    JUnit XML, command coverage (with -Coverage), and per-suite logs. No application startup is
    executed. The suites are independent, so they run at the same time unless -Sequential is given;
    the report keeps the order of -Suites.
.PARAMETER Coverage
    Measure command coverage in the Pester suites, as CI does. It makes them several times slower.
.PARAMETER Sequential
    Run one suite at a time, for example to read the logs of a hanging suite.
#>
param(
    [string]$OutputDirectory = (Join-Path $PSScriptRoot 'test-results'),
    [ValidateRange(10,1800)][int]$SuiteTimeoutSeconds = 300,
    [string[]]$Suites = @('test_privacy.ps1', 'test_update.ps1', 'test_network_math.ps1', 'test_network_configuration.ps1',
        'test_export.ps1', 'test_profiles.ps1', 'test_log_query.ps1', 'Network_Core.Tests.ps1', 'Network_Transactions.Tests.ps1', 'test_syntax.ps1', 'test_runner_contracts.ps1'),
    [switch]$Coverage,
    [switch]$Sequential
)
$ErrorActionPreference = 'Stop'
$windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
if (-not (Test-Path -LiteralPath $windowsPowerShell)) { throw 'Windows PowerShell 5.1 is required.' }
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null
$OutputDirectory = (Resolve-Path -LiteralPath $OutputDirectory).Path
if ($Suites.Count -eq 0) { throw 'At least one suite is required.' }
# Coverage makes a Pester suite take minutes; the default timeout is for runs without it.
if ($Coverage -and -not $PSBoundParameters.ContainsKey('SuiteTimeoutSeconds')) { $SuiteTimeoutSeconds = 900 }

function Start-RegressionSuite {
    param([string]$Suite)
    $run = [ordered]@{
        Suite = $Suite
        SuitePath = Join-Path $PSScriptRoot $Suite
        LogPath = Join-Path $OutputDirectory ([IO.Path]::GetFileNameWithoutExtension($Suite) + '.log')
        ErrorPath = Join-Path $OutputDirectory ([IO.Path]::GetFileNameWithoutExtension($Suite) + '.stderr.log')
        ResultPath = Join-Path $OutputDirectory ([IO.Path]::GetFileNameWithoutExtension($Suite) + '.json')
        Started = Get-Date
        Process = $null
        StartError = $null
    }
    try {
        if (Test-Path -LiteralPath $run.ResultPath) { Remove-Item -LiteralPath $run.ResultPath -Force }
        if (-not (Test-Path -LiteralPath $run.SuitePath)) { throw "Missing suite $Suite" }
        $arguments = @('-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File')
        if ($Suite -like '*.Tests.ps1') {
            $arguments += @((Join-Path $PSScriptRoot 'invoke_pester_suite.ps1'), '-TestsPath', $run.SuitePath, '-ResultPath', $run.ResultPath)
            if ($Coverage) { $arguments += '-Coverage' }
        } else {
            $arguments += $run.SuitePath
            if ($Suite -eq 'test_syntax.ps1') { $arguments += '-RequireAnalyzer' }
        }
        # Start-Process joins arguments on Windows; all paths are quoted as literal values.
        $quotedArguments = @($arguments | ForEach-Object { if ($_ -like '-*') { $_ } else { '"' + $_.Replace('"', '\"') + '"' } })
        $run.Process = Start-Process -FilePath $windowsPowerShell -ArgumentList $quotedArguments -WindowStyle Hidden `
            -RedirectStandardOutput $run.LogPath -RedirectStandardError $run.ErrorPath -PassThru
        $null = $run.Process.Handle # Retain the handle so Windows PowerShell can read ExitCode after a fast child exits.
    } catch { $run.StartError = $_.Exception.Message }
    return $run
}

function Complete-RegressionSuite {
    param($Run)
    $suite = $Run.Suite
    try {
        if ($Run.StartError) { throw $Run.StartError }
        $process = $Run.Process
        # Each suite gets its full timeout from its own start, also when others ran meanwhile.
        $remaining = [int][math]::Max(0, $SuiteTimeoutSeconds * 1000 - ((Get-Date) - $Run.Started).TotalMilliseconds)
        $completed = $process.WaitForExit($remaining)
        if (-not $completed) { $process.Kill(); $process.WaitForExit(); throw "Suite timed out after $SuiteTimeoutSeconds seconds" }
        $process.Refresh()
        $exitCode = $process.ExitCode
        if ($null -eq $exitCode) { throw 'Child process did not report an exit code' }
        $record = [ordered]@{ Suite = $suite; ExitCode = $exitCode; Status = $(if ($exitCode -eq 0) { 'Passed' } else { 'Failed' }); DurationSeconds = [math]::Round(($process.ExitTime - $Run.Started).TotalSeconds, 2) }
        if ($suite -like '*.Tests.ps1' -and (Test-Path -LiteralPath $Run.ResultPath)) {
            $named = Get-Content -LiteralPath $Run.ResultPath -Raw | ConvertFrom-Json
            $record.Total = $named.Total; $record.Passed = $named.Passed; $record.Failed = $named.Failed
            if ($named.Total -eq 0 -or $named.Failed -gt 0 -or $named.Skipped -gt 0 -or $named.Pending -gt 0) {
                $record.Status = 'Failed'; $record.ExitCode = 1
            }
        }
        elseif ($suite -like '*.Tests.ps1') { throw 'Pester child did not produce a result report' }
        if ($exitCode -ne 0) {
            Get-Content -LiteralPath $Run.LogPath -Tail 30 | Out-Host
            Get-Content -LiteralPath $Run.ErrorPath -Tail 20 | Out-Host
        }
        Write-Host "$suite`: $($record.Status) ($($record.DurationSeconds)s)"
        return [pscustomobject]$record
    } catch {
        Write-Host "$suite`: Failed: $_" -ForegroundColor Red
        return [pscustomobject]@{ Suite = $suite; ExitCode = 1; Status = 'Failed'; Error = $_.Exception.Message }
    }
}

$results = @()
if ($Sequential) {
    foreach ($suite in $Suites) {
        Write-Host "Running $suite..." -ForegroundColor Cyan
        $results += Complete-RegressionSuite -Run (Start-RegressionSuite -Suite $suite)
    }
} else {
    Write-Host "Running $($Suites.Count) suites at the same time$(if ($Coverage) { ', with coverage' })..." -ForegroundColor Cyan
    $runs = @(foreach ($suite in $Suites) { Start-RegressionSuite -Suite $suite })
    foreach ($run in $runs) { $results += Complete-RegressionSuite -Run $run }
}
$summary = [ordered]@{
    Timestamp = (Get-Date).ToString('o'); HostVersion = [string]$PSVersionTable.PSVersion
    Coverage = [bool]$Coverage
    Suites = $results; FailedSuites = @($results | Where-Object Status -ne 'Passed').Count
    NamedTests = ($results | Where-Object { $_.PSObject.Properties['Total'] } | Measure-Object Total -Sum).Sum
}
$summary | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $OutputDirectory 'summary.json') -Encoding UTF8
$results | Format-Table Suite, Status, Total, DurationSeconds -AutoSize | Out-Host
Write-Host "Reports: $OutputDirectory"
if ($summary.FailedSuites -gt 0) { exit 1 }
exit 0
