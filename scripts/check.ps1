#Requires -Version 5.1
<#
.SYNOPSIS
    Runs the same checks as CI: build, version, and the regression suite with static analysis.

.DESCRIPTION
    Run from any folder. Tests run in Windows PowerShell 5.1 (the compatibility baseline) and
    need Pester 3.4 or 4.x and PSScriptAnalyzer; see Debug/TESTING.md.

.PARAMETER Only
    Runs only the named checks: build, regression.

.PARAMETER Coverage
    Also measures command coverage in the Pester suites, as CI does. That makes the check several
    minutes slower; without it the suites run at the same time and finish in a few minutes.

.EXAMPLE
    .\scripts\check.ps1
.EXAMPLE
    .\scripts\check.ps1 -Only build
.EXAMPLE
    .\scripts\check.ps1 -Coverage
#>
param([string[]]$Only, [switch]$Coverage)

$root = Split-Path -Parent $PSScriptRoot
$allChecks = @('build', 'regression')
# -File passes "build,regression" as one string.
$checks = @($Only | ForEach-Object { $_ -split '[,\s]+' } | Where-Object { $_ } | ForEach-Object { $_.ToLowerInvariant() })
foreach ($name in $checks) { if ($allChecks -notcontains $name) { Write-Host "Unknown check '$name'. Use: $($allChecks -join ', ')" -ForegroundColor Red; exit 2 } }
if ($checks.Count -eq 0) { $checks = $allChecks }
$windowsPowerShell = Join-Path $env:SystemRoot 'System32\WindowsPowerShell\v1.0\powershell.exe'
$failed = @()

function Invoke-Check {
    param([string]$Name, [string[]]$Arguments)
    Write-Host ''
    Write-Host "== $Name" -ForegroundColor Cyan
    & $windowsPowerShell @(@('-NoProfile', '-ExecutionPolicy', 'Bypass', '-File') + $Arguments)
    if ($LASTEXITCODE -ne 0) { $script:failed += $Name }
}

foreach ($check in $checks) {
    switch ($check) {
        'build' {
            Invoke-Check 'Network_Configuration.ps1 matches src/' @((Join-Path $root 'scripts\build.ps1'), '-Check')
            Invoke-Check 'Version is the same everywhere' @((Join-Path $root 'scripts\set-version.ps1'), '-Check')
        }
        # The regression runner also runs Debug/test_syntax.ps1 with the analyzer required.
        'regression' {
            $regression = @(Join-Path $root 'Debug\test_regression.ps1')
            if ($Coverage) { $regression += '-Coverage' }
            Invoke-Check 'Regression tests and static checks (Windows PowerShell 5.1)' $regression
        }
    }
}

Write-Host ''
if ($failed.Count) {
    Write-Host "Failed: $($failed -join ', ')" -ForegroundColor Red
    exit 1
}
Write-Host 'All checks passed.' -ForegroundColor Green
exit 0
