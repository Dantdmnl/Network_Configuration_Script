# Version: 3.2.1
#Requires -Version 5.1
# Network Configuration Script
#
# Features:
# - Static IP and DHCP configuration
# - Live Interface Monitoring with real-time event tracking
# - Network connectivity testing (Gateway, DNS, Internet)
# - JSON IP profiles with legacy XML fallback
# - Subnet Calculator with CIDR calculations
# - Interface management and renaming
# - Opt-in logging with IP address masking
# - Data pseudonymization (IP addresses)
# - Privacy & Data Management dashboard
#
# Credits:
# - Subnet Calculator: Inspired by various PowerShell community implementations
#   including work from robert-gaines, Jzubia, and other contributors
#
# This file is built from the parts in src/ by scripts/build.ps1. Edit src/, then build.
#
# Usage:
#   .\Network_Configuration.ps1                    Ask whether to open the window or the console menu
#   .\Network_Configuration.ps1 -StartupMode GUI   Open the window
#   .\Network_Configuration.ps1 -StartupMode CLI   Open the console menu

[CmdletBinding()]
param (
    [ValidateSet('', 'CLI', 'GUI')]
    [string]$StartupMode = '',

    # Set when the script moved itself to another PowerShell for the window; it does not move again.
    [switch]$NoHostSwitch,
    # Set when another process started this one for the window: it is told once the window shows.
    [string]$StartupSignal = '',
    # Set by the desktop shortcut, which starts the script without a console window (conhost --headless).
    [switch]$NoConsole
)

# The GUI's background runner loads this file for its functions only ($NetworkConfigLibraryMode).
$script:LibraryMode = [bool](Get-Variable -Name NetworkConfigLibraryMode -ValueOnly -ErrorAction SilentlyContinue)
$script:StartupSignalName = if ($StartupSignal -match '^Local\\NetworkConfiguration-[0-9a-f]{32}$') { $StartupSignal } else { $null }
$script:StartupSplash = $null

# Set console colors for better visibility
if (-not $script:LibraryMode -and ($Host.UI.SupportsVirtualTerminal -or $Host.Name -eq 'ConsoleHost')) {
    try {
        $Host.UI.RawUI.BackgroundColor = 'Black'
        $Host.UI.RawUI.ForegroundColor = 'Gray'
        Clear-Host
    } catch {
        Write-Verbose "Console colors could not be set: $_"
    }
}

# Data paths
$script:AppDataDir = Join-Path $env:APPDATA 'Network_Configuration_Script'
if (-not (Test-Path $script:AppDataDir)) {
    New-Item -Path $script:AppDataDir -ItemType Directory | Out-Null
}
$script:ConfigFile = 'IPConfiguration.xml'
$script:LogFileName = 'network_config.log'
$script:VersionFile = 'version.txt'
$script:InterfaceFile = 'selected_interface.txt'
$script:ConsentFile = 'gdpr_consent.txt'
$script:ProfilesDirName = 'Profiles'
$script:BackupsDirName = 'Backups'
$script:ConfigPath = Join-Path $script:AppDataDir $script:ConfigFile
$script:LogPath = Join-Path $script:AppDataDir $script:LogFileName
$script:VersionPath = Join-Path $script:AppDataDir $script:VersionFile
$script:InterfacePath = Join-Path $script:AppDataDir $script:InterfaceFile
$script:ConsentPath = Join-Path $script:AppDataDir $script:ConsentFile
$script:ProfilesPath = Join-Path $script:AppDataDir $script:ProfilesDirName
$script:BackupsPath = Join-Path $script:AppDataDir $script:BackupsDirName
$script:PreferencesPath = Join-Path $script:AppDataDir 'preferences.json'
$script:ToolHistoryPath = Join-Path $script:AppDataDir 'tool_history.json'
$script:ApplicationPath = $MyInvocation.MyCommand.Path
$script:DocumentationUrl = 'https://dantdmnl.github.io/Network_Configuration_Script/'
foreach ($directory in @($script:ProfilesPath, $script:BackupsPath)) {
    if (-not (Test-Path $directory)) {
        New-Item -Path $directory -ItemType Directory | Out-Null
    }
}

# Move data files from older locations (script folder or user profile)
$scriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
foreach ($file in @($script:ConfigFile, $script:LogFileName, $script:VersionFile, $script:InterfaceFile, $script:ConsentFile)) {
    $oldScriptPath = Join-Path $scriptDir $file
    $oldUserProfilePath = Join-Path $env:USERPROFILE $file
    $newPath = Join-Path $script:AppDataDir $file
    if ((Test-Path $oldScriptPath) -and -not (Test-Path $newPath)) {
        Move-Item -Path $oldScriptPath -Destination $newPath
    }
    if ((Test-Path $oldUserProfilePath) -and -not (Test-Path $newPath)) {
        Move-Item -Path $oldUserProfilePath -Destination $newPath
    }
}

# Ensure version.txt reflects the current script version
# Extract version from the header comment (first line: # Version: X.X)
$scriptContent = Get-Content $MyInvocation.MyCommand.Path -TotalCount 1
if ($scriptContent -match '^# Version:\s*(\d+(?:\.\d+){1,3})\s*$') {
    $currentScriptVersion = $matches[1]

    if (Test-Path $script:VersionPath) {
        $savedVersion = (Get-Content $script:VersionPath -ErrorAction SilentlyContinue).Trim()
        if ($savedVersion -ne $currentScriptVersion) {
            Set-Content -Path $script:VersionPath -Value $currentScriptVersion -Force
        }
    } else {
        Set-Content -Path $script:VersionPath -Value $currentScriptVersion -Force
    }
}

# Extract version dynamically from the script header before any consent or logging metadata is written
$script:ScriptVersion = "Unknown"
try {
    $scriptContent = Get-Content -Path $MyInvocation.MyCommand.Path -TotalCount 5 -ErrorAction SilentlyContinue
    $versionLine = $scriptContent | Where-Object { $_ -match "^# Version:" } | Select-Object -First 1
    if ($versionLine) {
        $script:ScriptVersion = ($versionLine -replace "^# Version:\s*", "").Trim()
    }
} catch {
    Write-Verbose "Could not extract script version from header: $_"
}

# Check for elevation and re-run as administrator if needed
if (-not $script:LibraryMode -and -not ([Security.Principal.WindowsPrincipal] [Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole] "Administrator")) {
    Write-Host ""
    Write-Host "Administrator privileges are required to change network adapter settings." -ForegroundColor Yellow
    Write-Host "A User Account Control prompt will open. Choose Yes to continue." -ForegroundColor Gray
    Write-Host ""

    try {
        # Without a console window (the desktop shortcut), only the window can run hidden: when the
        # saved choice is the window, start it like -StartupMode GUI. Otherwise the elevated copy
        # opens a console window for the startup question or the console menu.
        if ($NoConsole -and -not $StartupMode) {
            $plannedMode = 'Prompt'
            try {
                if (Test-Path -LiteralPath $script:PreferencesPath) {
                    $plannedMode = [string](Get-Content -LiteralPath $script:PreferencesPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop).PreferredMode
                }
            } catch { $plannedMode = 'Prompt' }
            if ($plannedMode -eq 'GUI') { $StartupMode = 'GUI' }
        }
        $scriptPath = $MyInvocation.MyCommand.Definition
        $launchArgs = "-NoProfile -ExecutionPolicy Bypass -File `"$scriptPath`""
        if ($StartupMode) { $launchArgs += " -StartupMode $StartupMode" }
        if ($NoHostSwitch) { $launchArgs += ' -NoHostSwitch' }
        if ($script:StartupSignalName) { $launchArgs += " -StartupSignal $($script:StartupSignalName)" }
        # Elevate the same PowerShell that runs now. The window starts without a console window.
        $elevatedHost = Join-Path $PSHOME $(if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' })
        if ($StartupMode -eq 'GUI') { $launchArgs = "-STA $launchArgs" }
        $windowStyle = if ($StartupMode -eq 'GUI') { 'Hidden' } else { 'Normal' }
        Start-Process -FilePath $elevatedHost -ArgumentList $launchArgs -Verb RunAs -WorkingDirectory $scriptDir -WindowStyle $windowStyle -ErrorAction Stop | Out-Null
        exit
    } catch {
        # Nobody can see or answer a prompt without a console window.
        if ($NoConsole) { exit 1 }
        Write-Host "[ERROR] The script was not started as administrator." -ForegroundColor Red
        Write-Host "Network configuration changes cannot continue without elevation." -ForegroundColor Yellow
        Write-Host "Start PowerShell as Administrator, or rerun the script and accept the UAC prompt." -ForegroundColor Gray
        Write-Host ""
        Read-Host "Press Enter to exit"
        exit 1
    }
}

# Logging settings
$script:MaxLogSizeMB = 5      # Max log file size (MB) before rotation
$script:MaxLogArchives = 5    # Number of rotated log files to keep
$script:MaxLogAgeDays = 30    # Remove rotated logs older than this many days
$script:MaxBackupArchives = 5 # Number of script/network backup files to keep per backup type
$script:MaxBackupAgeDays = 30 # Remove backups older than this many days
$script:MinLogLevel = "INFO"  # Minimum log level to record
$script:LogFile = $script:LogPath
$script:LogLevels = @{
    "DEBUG"    = 1
    "INFO"     = 2
    "WARN"     = 3
    "ERROR"    = 4
    "CRITICAL" = 5
}

# Privacy defaults; Get-GDPRConsent loads the saved choice at startup
$script:LoggingConsent = $false
$script:PseudonymizeData = $true  # Always pseudonymize IP addresses by default
