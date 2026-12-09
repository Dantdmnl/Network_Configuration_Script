#Requires -Version 5.1
<#
.SYNOPSIS
    Sets the script version everywhere it appears, or checks that all places agree.

.DESCRIPTION
    The version appears on the first line of src/00-header.ps1 (which the updater reads), in
    README.md and as a heading in CHANGELOG.md. -Version updates all of them, turns the Unreleased
    notes into the new release dated today (or -Date), adds an empty Unreleased section and builds
    Network_Configuration.ps1.

    -Check fails when the places disagree or the changelog has no section for the version
    (used by scripts/check.ps1 and CI).

    -Notes writes the changelog section of the current version, for release notes.

.EXAMPLE
    .\scripts\set-version.ps1 -Version 3.1
.EXAMPLE
    .\scripts\set-version.ps1 -Version 3.1 -Date 2026-12-10
.EXAMPLE
    .\scripts\set-version.ps1 -Check
.EXAMPLE
    .\scripts\set-version.ps1 -Notes
#>
[CmdletBinding(DefaultParameterSetName = 'Check')]
param(
    [Parameter(Mandatory = $true, ParameterSetName = 'Set')][string]$Version,
    [Parameter(ParameterSetName = 'Set')][string]$Date = (Get-Date -Format 'yyyy-MM-dd'),
    [Parameter(ParameterSetName = 'Check')][switch]$Check,
    [Parameter(Mandatory = $true, ParameterSetName = 'Notes')][switch]$Notes
)

$ErrorActionPreference = 'Stop'
$root = Split-Path -Parent $PSScriptRoot
$encoding = New-Object System.Text.UTF8Encoding($false)
$versionPattern = '\d+(?:\.\d+){1,3}'

# Each place: file, and a pattern with the version in group 'v'.
$places = @(
    @{ File = 'src\00-header.ps1'; Name = 'header (# Version:)'; Pattern = "\A# Version: (?<v>$versionPattern)(?=\r?\n)" }
    @{ File = 'README.md'; Name = '**Version**'; Pattern = "\*\*Version\*\*: (?<v>$versionPattern)" }
)

function Read-Text([string]$RelativePath) { [IO.File]::ReadAllText((Join-Path $root $RelativePath)) }
function Write-Text([string]$RelativePath, [string]$Text) { [IO.File]::WriteAllText((Join-Path $root $RelativePath), $Text, $encoding) }

function Get-FoundVersions {
    foreach ($place in $places) {
        $match = [regex]::Match((Read-Text $place.File), $place.Pattern)
        [PSCustomObject]@{ Place = "$($place.File): $($place.Name)"; Version = if ($match.Success) { $match.Groups['v'].Value } else { $null } }
    }
}

if ($PSCmdlet.ParameterSetName -eq 'Notes') {
    $current = @(Get-FoundVersions)[0].Version
    $section = [regex]::Match((Read-Text 'CHANGELOG.md'), '(?ms)^## \[' + [regex]::Escape($current) + '\] - \d{4}-\d{2}-\d{2}[ \t]*\r?\n(?<body>.*?)(?=^## \[|\z)')
    $body = $section.Groups['body'].Value.Trim()
    if (-not $section.Success -or $body -notmatch '(?m)^[-*] \S') { throw "CHANGELOG.md has no notes for $current." }
    $body
    exit 0
}

if ($PSCmdlet.ParameterSetName -eq 'Check') {
    $found = @(Get-FoundVersions)
    $problems = @()
    foreach ($item in $found) { if (-not $item.Version) { $problems += "$($item.Place): version not found" } }
    $versions = @($found | Where-Object Version | Select-Object -ExpandProperty Version -Unique)
    if ($versions.Count -gt 1) {
        $problems += 'Versions differ: ' + (($found | ForEach-Object { "$($_.Place) = $($_.Version)" }) -join '; ')
    }
    $changelog = Read-Text 'CHANGELOG.md'
    if ($versions.Count -eq 1 -and $changelog -notmatch ('(?m)^## \[' + [regex]::Escape($versions[0]) + '\] - \d{4}-\d{2}-\d{2}')) {
        $problems += "CHANGELOG.md has no '## [$($versions[0])] - date' section"
    }
    if ($changelog -notmatch '(?m)^## \[Unreleased\]') { $problems += 'CHANGELOG.md has no ## [Unreleased] section' }
    if ($problems.Count) {
        $problems | ForEach-Object { Write-Host $_ -ForegroundColor Red }
        Write-Host 'Run .\scripts\set-version.ps1 -Version <x.y> to make them agree.'
        exit 1
    }
    Write-Host "Version $($versions[0]) is consistent." -ForegroundColor Green
    exit 0
}

if ($Version -notmatch "^$versionPattern$") { throw "Use a version like 3.1 or 3.1.1, not '$Version'." }
if ($Date -notmatch '^\d{4}-\d{2}-\d{2}$') { throw "Use a date like 2026-12-10, not '$Date'." }
$current = @(Get-FoundVersions | Where-Object Version | Select-Object -ExpandProperty Version -Unique)
if ($current.Count -eq 1 -and [version]$Version -lt [version]$current[0]) {
    throw "Version $Version is lower than the current version $($current[0])."
}

foreach ($place in $places) {
    $text = Read-Text $place.File
    $regex = New-Object System.Text.RegularExpressions.Regex($place.Pattern)
    if (-not $regex.IsMatch($text)) { throw "$($place.File): $($place.Name) not found." }
    $text = $regex.Replace($text, { param($m) $m.Value.Replace($m.Groups['v'].Value, $Version) }, 1)
    Write-Text $place.File $text
}

$changelog = Read-Text 'CHANGELOG.md'
if ($changelog -match ('(?m)^## \[' + [regex]::Escape($Version) + '\]')) {
    Write-Host "CHANGELOG.md already has a section for $Version; left as is." -ForegroundColor Yellow
} else {
    $unreleased = [regex]::Match($changelog, '(?ms)^## \[Unreleased\][ \t]*\r?\n(?<body>.*?)(?=^## \[|\z)')
    if (-not $unreleased.Success) { throw 'CHANGELOG.md has no ## [Unreleased] section.' }
    if (-not $unreleased.Groups['body'].Value.Trim()) { Write-Host 'The Unreleased section is empty.' -ForegroundColor Yellow }
    $newline = if ($changelog.Contains("`r`n")) { "`r`n" } else { "`n" }
    $heading = '## [Unreleased]' + $newline + $newline + "## [$Version] - $Date" + $newline
    $changelog = $changelog.Substring(0, $unreleased.Index) + $heading + $changelog.Substring($unreleased.Index + $unreleased.Length - $unreleased.Groups['body'].Length)
    Write-Text 'CHANGELOG.md' $changelog
}

& (Join-Path $PSScriptRoot 'build.ps1')
if (-not $?) { exit 1 }
Write-Host ''
Write-Host "Version set to $Version." -ForegroundColor Green
Write-Host 'Next: run .\scripts\check.ps1, then commit and push.'
