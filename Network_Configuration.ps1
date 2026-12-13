# Version: 3.3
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

#region Console helpers

function Read-YesNo {
    param (
        [Parameter(Mandatory=$true)]
        [string]$Prompt,

        [bool]$Default = $false
    )

    $suffix = if ($Default) { " (Y/n)" } else { " (y/N)" }
    while ($true) {
        $response = (Read-Host "$Prompt$suffix").Trim().ToLower()
        if ([string]::IsNullOrWhiteSpace($response)) {
            return $Default
        }

        switch ($response) {
            "y" { return $true }
            "yes" { return $true }
            "n" { return $false }
            "no" { return $false }
            default {
                Write-Host "Please answer y or n." -ForegroundColor Yellow
            }
        }
    }
}

function Confirm-NetworkChange {
    <#
    .SYNOPSIS
        Asks before an action that replaces the adapter's IPv4 settings; the default is No.
    #>
    param (
        [Parameter(Mandatory=$true)][string]$InterfaceName,
        [Parameter(Mandatory=$true)][string]$Action
    )

    Write-Host ""
    Write-Host "  $Action on '$InterfaceName' replaces its current IPv4 address, gateway and DNS settings." -ForegroundColor Yellow
    if ($env:SESSIONNAME -like 'RDP-*') {
        Write-Host "  [WARN] This is a Remote Desktop session. If it runs over this adapter, you may be disconnected." -ForegroundColor Yellow
    }
    return (Read-YesNo -Prompt "  Continue?" -Default $false)
}

function Get-ValidatedInput {
    param (
        [string]$Prompt,
        [scriptblock]$ValidationFunction,
        [string]$ErrorMessage = "Invalid input. Please try again.",
        [int]$MaxAttempts = 3,
        [string]$DefaultValue = $null
    )
    
    for ($attempt = 1; $attempt -le $MaxAttempts; $attempt++) {
        if ($DefaultValue) {
            $userInput = (Read-Host "$Prompt (default: $DefaultValue)").Trim()
            if ([string]::IsNullOrWhiteSpace($userInput)) { 
                $userInput = $DefaultValue 
            }
        } else {
            $userInput = (Read-Host $Prompt).Trim()
        }
        
        if (& $ValidationFunction $userInput) {
            return $userInput
        } else {
            Write-Host $ErrorMessage -ForegroundColor Red
            if ($attempt -eq $MaxAttempts) {
                throw "Maximum validation attempts exceeded for input: $Prompt"
            }
        }
    }
}

# Menu input function with ESC support
function Read-MenuChoice {
    <#
    .SYNOPSIS
        Reads menu input with ESC support and handles multi-digit options
    #>
    param(
        [switch]$AllowEscape
    )
    
    # Check if we're in a true console that supports ReadKey
    $supportsReadKey = $false
    try {
        if ($null -ne [Console]::KeyAvailable) {
            $supportsReadKey = $true
        }
    } catch {
        Write-Verbose "Console ReadKey support could not be detected: $_"
    }
    
    if ($supportsReadKey) {
        # Build input character by character
        $userInput = ""
        while ($true) {
            try {
                $key = [Console]::ReadKey($true)
                
                # Handle ESC
                if ($AllowEscape -and $key.Key -eq [ConsoleKey]::Escape) {
                    Write-Host ""
                    return [char]27
                }
                
                # Handle Enter - submit input
                if ($key.Key -eq [ConsoleKey]::Enter) {
                    Write-Host ""
                    return $userInput.Trim()
                }
                
                # Handle Backspace
                if ($key.Key -eq [ConsoleKey]::Backspace) {
                    if ($userInput.Length -gt 0) {
                        $userInput = $userInput.Substring(0, $userInput.Length - 1)
                        Write-Host "`b `b" -NoNewline
                    }
                    continue
                }
                
                # Handle regular characters
                if ($key.KeyChar -match '[0-9a-zA-Z]') {
                    $userInput += $key.KeyChar
                    Write-Host $key.KeyChar -NoNewline -ForegroundColor Cyan
                }
            } catch {
                break
            }
        }
        return $userInput.Trim()
    } else {
        # Fallback to Read-Host for ISE/VS Code
        $userInput = Read-Host
        return $userInput.Trim()
    }
}

# Loading animation function with progress steps
function Show-LoadingAnimation {
    param (
        [string]$Message = "Initializing",
        [string[]]$Steps = @(),
        [int]$StepDelayMs = 300
    )
    
    if ($Steps.Count -eq 0) {
        # Simple loading with progress dots
        Write-Host -NoNewline "$Message"
        for ($i = 0; $i -lt 3; $i++) {
            Write-Host -NoNewline "."
            Start-Sleep -Milliseconds 200
        }
        Write-Host " [OK]" -ForegroundColor Green
    } else {
        # Multi-step loading with checkmarks
        Write-Host $Message -ForegroundColor Cyan
        foreach ($step in $Steps) {
            Write-Host -NoNewline "  [" -ForegroundColor Gray
            Write-Host -NoNewline "..." -ForegroundColor Yellow
            Write-Host -NoNewline "]" -ForegroundColor Gray
            Write-Host -NoNewline " $step"
            Start-Sleep -Milliseconds $StepDelayMs
            Write-Host "`r  " -NoNewline
            Write-Host "[OK]" -ForegroundColor Green -NoNewline
            Write-Host " $step"
        }
    }
}

function Remove-OldFiles {
    [CmdletBinding()]
    [OutputType([int])]
    param (
        [Parameter(Mandatory=$true)]
        [string]$Path,

        [Parameter(Mandatory=$true)]
        [string]$Filter,

        [ValidateRange(1,1000)]
        [int]$KeepNewest = 5,

        [ValidateRange(1,3650)]
        [int]$MaxAgeDays = 30
    )

    if (-not (Test-Path $Path)) { return 0 }

    $deletedCount = 0
    $cutoff = (Get-Date).AddDays(-$MaxAgeDays)
    $files = @(Get-ChildItem -Path $Path -Filter $Filter -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)

    foreach ($oldFile in ($files | Where-Object { $_.LastWriteTime -lt $cutoff })) {
        try {
            Remove-Item -LiteralPath $oldFile.FullName -Force -ErrorAction Stop
            $deletedCount++
        } catch {
            Write-Verbose "Could not remove old file '$($oldFile.FullName)': $_"
        }
    }

    $remainingFiles = @(Get-ChildItem -Path $Path -Filter $Filter -File -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending)
    foreach ($extraFile in ($remainingFiles | Select-Object -Skip $KeepNewest)) {
        try {
            Remove-Item -LiteralPath $extraFile.FullName -Force -ErrorAction Stop
            $deletedCount++
        } catch {
            Write-Verbose "Could not remove extra file '$($extraFile.FullName)': $_"
        }
    }

    return $deletedCount
}

function Remove-LocalItemSafe {
    param (
        [Parameter(Mandatory=$true)]
        [string]$Path,

        [string]$DisplayName = $null,

        [switch]$Recurse
    )

    if (-not (Test-Path $Path)) { return $false }

    if ([string]::IsNullOrWhiteSpace($DisplayName)) {
        $DisplayName = Split-Path $Path -Leaf
    }

    try {
        if ($Recurse) {
            Remove-Item -LiteralPath $Path -Recurse -Force -ErrorAction Stop
        } else {
            Remove-Item -LiteralPath $Path -Force -ErrorAction Stop
        }

        Write-Host "  [OK] Deleted $DisplayName" -ForegroundColor Green
        return $true
    } catch {
        Write-Host "  [WARN] Could not delete ${DisplayName}: $_" -ForegroundColor Yellow
        return $false
    }
}
#endregion

#region Privacy controls

# Function to check and request GDPR consent
function Import-GDPRConsent {
    <#
    .SYNOPSIS
        Loads a saved logging choice. Returns $true when one was found, $false when the user
        still has to be asked (no file, or a file that is not a valid record).
    #>
    if (-not (Test-Path -LiteralPath $script:ConsentPath)) { return $false }
    try {
        $consentData = Get-Content -LiteralPath $script:ConsentPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($consentData.LoggingConsent -isnot [bool]) {
            throw 'Stored logging consent must be a JSON boolean; request explicit consent again.'
        }
        $script:LoggingConsent = $consentData.LoggingConsent
        # Existing consent files may contain false; current consent always promises masked logs.
        $script:PseudonymizeData = $true
        return $true
    } catch {
        Write-Verbose "Consent file is invalid or corrupted: $_"
        return $false
    }
}

function Set-LoggingConsent {
    <#
    .SYNOPSIS
        Records the user's logging choice and applies it to this session.
    #>
    param ([Parameter(Mandatory=$true)][bool]$Enabled)
    $script:LoggingConsent = $Enabled
    $script:PseudonymizeData = $true
    $consentData = @{
        LoggingConsent = $Enabled
        PseudonymizeData = $true
        ConsentDate = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        Version = $script:ScriptVersion
    }
    $consentData | ConvertTo-Json | Set-Content -Path $script:ConsentPath -Encoding UTF8
}

function Get-GDPRConsent {
    if (Import-GDPRConsent) { return }

    # Show privacy notice
    Clear-Host
    Write-Host "===========================================================================" -ForegroundColor Cyan
    Write-Host "                         PRIVACY NOTICE (GDPR)                            " -ForegroundColor Cyan
    Write-Host "===========================================================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "This script can collect the following data for troubleshooting purposes:" -ForegroundColor Yellow
    Write-Host ""
    Write-Host "  - Network interface names (e.g., 'Ethernet', 'Wi-Fi')" -ForegroundColor White
    Write-Host "  - IP addresses (pseudonymized: 192.168.1.xxx)" -ForegroundColor White
    Write-Host "  - Subnet masks and gateway addresses (pseudonymized)" -ForegroundColor White
    Write-Host "  - DNS server addresses (pseudonymized)" -ForegroundColor White
    Write-Host "  - Saved profiles and backups may contain full IP settings" -ForegroundColor White
    Write-Host "  - Script actions and errors" -ForegroundColor White
    Write-Host "  - Timestamps of operations" -ForegroundColor White
    Write-Host ""
    Write-Host "Data Protection:" -ForegroundColor Green
    Write-Host "  [OK] Logs, profiles, and backups are stored locally" -ForegroundColor Gray
    Write-Host "  - MAC vendor lookup sends a MAC prefix to api.macvendors.com" -ForegroundColor Gray
    Write-Host "  - Checking for updates contacts GitHub (the chosen update source) and downloads the release script" -ForegroundColor Gray
    Write-Host "  - Installing PowerShell 7 (when you choose it, for the Windows 11 style) downloads it from Microsoft with winget" -ForegroundColor Gray
    Write-Host "  [OK] IP addresses are pseudonymized (last octet hidden)" -ForegroundColor Gray
    Write-Host "  [OK] You can delete logs or all local data at any time" -ForegroundColor Gray
    Write-Host "  [OK] Logs are stored in: $script:AppDataDir" -ForegroundColor Gray
    Write-Host ""
    Write-Host "Your Rights:" -ForegroundColor Green
    Write-Host "  - Right to access your data (view logs)" -ForegroundColor Gray
    Write-Host "  - Right to delete your data (clear all logs)" -ForegroundColor Gray
    Write-Host "  - Right to withdraw consent at any time" -ForegroundColor Gray
    Write-Host ""
    Write-Host "Note: Logging helps diagnose network configuration issues." -ForegroundColor DarkGray
    Write-Host "      The script will function normally if you decline." -ForegroundColor DarkGray
    Write-Host ""
    
    if (Read-YesNo -Prompt "Do you consent to logging with data pseudonymization?" -Default $false) {
        Set-LoggingConsent -Enabled $true
        Write-Host ""
        Write-Host "[OK] Thank you. Logging enabled with data pseudonymization." -ForegroundColor Green
        Write-Host "  You can manage your data via the 'Privacy & Data' menu option." -ForegroundColor Gray
    } else {
        Set-LoggingConsent -Enabled $false
        Write-Host ""
        Write-Host "[OK] Logging disabled. The script will function normally." -ForegroundColor Yellow
    }
    Write-Host ""
    Start-Sleep -Seconds 2
}

# Function to pseudonymize IP addresses (GDPR data minimization)
function Hide-IPAddress {
    param ([string]$IPAddress)
    
    if (-not $script:PseudonymizeData -or [string]::IsNullOrWhiteSpace($IPAddress)) {
        return $IPAddress
    }
    
    # Hide last octet of IPv4 addresses
    if ($IPAddress -match '^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)\d{1,3}$') {
        return $IPAddress -replace '^(\d{1,3}\.\d{1,3}\.\d{1,3}\.)\d{1,3}$', '${1}xxx'
    }
    
    # Expand compressed IPv6 before masking the host half of the address.
    $parsedAddress = $null
    if ([System.Net.IPAddress]::TryParse($IPAddress, [ref]$parsedAddress) -and
        $parsedAddress.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
        $bytes = $parsedAddress.GetAddressBytes()
        $networkPart = for ($i = 0; $i -lt 8; $i += 2) {
            '{0:x}' -f (([int]$bytes[$i] -shl 8) -bor [int]$bytes[$i + 1])
        }
        return "$(($networkPart -join ':')):xxxx:xxxx:xxxx:xxxx"
    }
    
    return $IPAddress
}

# Function to show GDPR data management menu
function Show-GDPRMenu {
    Clear-Host
    Write-Host "===========================================================================" -ForegroundColor Cyan
    Write-Host "                      PRIVACY & DATA MANAGEMENT                           " -ForegroundColor Cyan
    Write-Host "===========================================================================" -ForegroundColor Cyan
    Write-Host ""
    
    $consentStatus = if ($script:LoggingConsent) { "Enabled" } else { "Disabled" }
    $pseudoStatus = if ($script:PseudonymizeData) { "Enabled" } else { "Disabled" }
    
    Write-Host "Current Settings:" -ForegroundColor Yellow
    Write-Host "  Logging: $consentStatus" -ForegroundColor White
    Write-Host "  Data Pseudonymization: $pseudoStatus" -ForegroundColor White
    Write-Host "  Data Location: $script:AppDataDir" -ForegroundColor Gray
    Write-Host "  Log Retention: $script:MaxLogArchives archive(s), $script:MaxLogAgeDays day(s)" -ForegroundColor Gray
    Write-Host "  Backup Retention: $script:MaxBackupArchives per type, $script:MaxBackupAgeDays day(s)" -ForegroundColor Gray
    Write-Host ""
    
    Write-Host "Options:" -ForegroundColor Cyan
    Write-Host "  [1] View Privacy Notice" -ForegroundColor White
    Write-Host "  [2] Query Logs" -ForegroundColor White
    Write-Host "  [3] Delete Logs Only" -ForegroundColor White
    Write-Host "  [4] Delete All Local Data" -ForegroundColor Yellow
    Write-Host "  [5] Change Logging Consent" -ForegroundColor White
    Write-Host "  [6] Export Data (Data Portability)" -ForegroundColor White
    Write-Host "  [b] Back to Main Menu" -ForegroundColor White
    Write-Host ""
    
    $choice = (Read-Host "Select an option").Trim().ToLower()
    
    switch ($choice) {
        "1" {
            Show-PrivacyNotice
            Read-Host "`nPress Enter to continue"
            Show-GDPRMenu
        }
        "2" {
            Show-LogViewer
            Show-GDPRMenu
        }
        "3" {
            Remove-AllLogs
            Read-Host "`nPress Enter to continue"
            Show-GDPRMenu
        }
        "4" {
            Remove-AllLocalData
            Read-Host "`nPress Enter to continue"
            Show-GDPRMenu
        }
        "5" {
            Update-GDPRConsent
            Read-Host "`nPress Enter to continue"
            Show-GDPRMenu
        }
        "6" {
            Export-UserData
            Read-Host "`nPress Enter to continue"
            Show-GDPRMenu
        }
        "b" {
            return
        }
        default {
            Write-Host "Invalid option. Please try again." -ForegroundColor Red
            Start-Sleep -Seconds 1
            Show-GDPRMenu
        }
    }
}

# Function to show privacy notice
function Show-PrivacyNotice {
    Clear-Host
    Write-Host "===========================================================================" -ForegroundColor Cyan
    Write-Host "                    PRIVACY NOTICE & DATA POLICY                          " -ForegroundColor Cyan
    Write-Host "===========================================================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "1. OVERVIEW" -ForegroundColor Yellow
    Write-Host "   This script runs on your computer and does not require an account." -ForegroundColor White
    Write-Host ""
    Write-Host "2. DATA COLLECTED" -ForegroundColor Yellow
    Write-Host "   - Network interface names" -ForegroundColor White
    Write-Host "   - IP addresses (pseudonymized by default)" -ForegroundColor White
    Write-Host "   - Network configuration settings" -ForegroundColor White
    Write-Host "   - Saved IP profiles and managed backup snapshots" -ForegroundColor White
    Write-Host "   - Timestamps of operations" -ForegroundColor White
    Write-Host "   - Error messages and diagnostic information" -ForegroundColor White
    Write-Host ""
    Write-Host "3. PURPOSE OF PROCESSING" -ForegroundColor Yellow
    Write-Host "   - Troubleshooting network configuration issues" -ForegroundColor White
    Write-Host "   - Providing operational history for review" -ForegroundColor White
    Write-Host "   - Debugging script errors" -ForegroundColor White
    Write-Host ""
    Write-Host "4. LOGGING CHOICE" -ForegroundColor Yellow
    Write-Host "   - Logs are written only after you opt in" -ForegroundColor White
    Write-Host "   - Profiles and backups are created by user actions" -ForegroundColor White
    Write-Host ""
    Write-Host "5. DATA STORAGE" -ForegroundColor Yellow
    Write-Host "   - Location: $script:AppDataDir" -ForegroundColor White
    Write-Host "   - Log retention: rotated after $script:MaxLogSizeMB MB; keeping $script:MaxLogArchives archive(s) for up to $script:MaxLogAgeDays day(s)" -ForegroundColor White
    Write-Host "   - Backup retention: keeping $script:MaxBackupArchives backup(s) per type for up to $script:MaxBackupAgeDays day(s)" -ForegroundColor White
    Write-Host "   - Access follows the file permissions on your computer" -ForegroundColor White
    Write-Host ""
    Write-Host "6. DATA SHARING" -ForegroundColor Yellow
    Write-Host "   - Logs, profiles, and backups are stored locally" -ForegroundColor Green
    Write-Host "   - MAC vendor lookup sends the first 6 MAC digits to api.macvendors.com" -ForegroundColor White
    Write-Host "   - Update checks read the latest GitHub release of the update source and download its script" -ForegroundColor White
    Write-Host "   - Installing PowerShell 7 for the Windows 11 style uses winget, which downloads it from Microsoft" -ForegroundColor White
    Write-Host ""
    Write-Host "7. DATA CONTROLS" -ForegroundColor Yellow
    Write-Host "   - View logs" -ForegroundColor White
    Write-Host "   - Change or withdraw logging consent" -ForegroundColor White
    Write-Host "   - Delete logs or all local script data" -ForegroundColor White
    Write-Host "   - Export local script data" -ForegroundColor White
    Write-Host ""
    Write-Host "8. DATA SECURITY" -ForegroundColor Yellow
    Write-Host "   - Log IP addresses are pseudonymized (last octet replaced with 'xxx')" -ForegroundColor White
    Write-Host "   - Profiles and backups may store full IP settings so they remain usable" -ForegroundColor White
    Write-Host "   - Log access follows the file permissions on your computer" -ForegroundColor White
    Write-Host "   - Automatic log and backup cleanup to prevent excessive data retention" -ForegroundColor White
    Write-Host ""
    Write-Host "9. CONTACT" -ForegroundColor Yellow
    Write-Host "   This is an open-source tool. For questions, visit:" -ForegroundColor White
    Write-Host "   https://github.com/Dantdmnl/Network_Configuration_Script" -ForegroundColor Cyan
}

# Function to delete logs and consent record without removing saved profiles or backups
function Remove-AllLogs {
    Write-Host ""
    Write-Host "=== Delete Logs Only ===" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "This will permanently delete:" -ForegroundColor Yellow
    Write-Host "  - All log files" -ForegroundColor White
    Write-Host "  - All rotated log archives" -ForegroundColor White
    Write-Host "  - Consent record (you will be asked again)" -ForegroundColor White
    Write-Host ""
    Write-Host "Note: Configuration files (IP settings, interface) will NOT be deleted." -ForegroundColor Gray
    Write-Host ""
    
    if (Read-YesNo -Prompt "Delete logs and consent record?" -Default $false) {
        $deletedCount = Clear-NetworkLogFiles
        Write-Host ""
        Write-Host "[OK] Successfully deleted $deletedCount log file(s)" -ForegroundColor Green
        Write-Host "  Your data has been erased." -ForegroundColor Green
    } else {
        Write-Host "[X] Deletion cancelled" -ForegroundColor Yellow
    }
}

function Clear-NetworkLogFiles {
    <#
    .SYNOPSIS
        Deletes the log, its rotated archives and the consent record. Returns the number deleted.
    #>
    $deletedCount = 0
    if (Remove-LocalItemSafe -Path $script:LogFile -DisplayName "main log file") { $deletedCount++ }
    foreach ($archiveLog in @(Get-ChildItem -Path $script:AppDataDir -Filter "$($script:LogFileName).*" -File -ErrorAction SilentlyContinue)) {
        if (Remove-LocalItemSafe -Path $archiveLog.FullName -DisplayName "log archive $($archiveLog.Name)") { $deletedCount++ }
    }
    if (Remove-LocalItemSafe -Path $script:ConsentPath -DisplayName "consent record") { $deletedCount++ }
    $script:LoggingConsent = $false
    return $deletedCount
}

function Clear-NetworkLocalData {
    <#
    .SYNOPSIS
        Deletes all local data (logs, consent, preferences, tool history, selected adapter,
        profiles, backups).
        Returns the number of items deleted. The script file itself stays.
    #>
    $deletedCount = 0
    $pathsToDelete = @(
        $script:LogFile,
        $script:ConfigPath,
        $script:VersionPath,
        $script:InterfacePath,
        $script:ConsentPath,
        $script:PreferencesPath,
        $script:ToolHistoryPath
    )

    foreach ($path in $pathsToDelete) {
        if ($path -and (Remove-LocalItemSafe -Path $path)) {
            $deletedCount++
        }
    }

    foreach ($file in @(Get-ChildItem -Path $script:AppDataDir -Filter "$($script:LogFileName).*" -File -ErrorAction SilentlyContinue)) {
        if (Remove-LocalItemSafe -Path $file.FullName -DisplayName $file.Name) {
            $deletedCount++
        }
    }

    foreach ($directory in @($script:ProfilesPath, $script:BackupsPath)) {
        if (Remove-LocalItemSafe -Path $directory -Recurse) {
            $deletedCount++
        }
    }

    foreach ($directory in @($script:ProfilesPath, $script:BackupsPath)) {
        if (-not (Test-Path $directory)) {
            New-Item -Path $directory -ItemType Directory -Force | Out-Null
        }
    }

    $script:LoggingConsent = $false
    $script:PseudonymizeData = $true
    return $deletedCount
}

function Remove-AllLocalData {
    Write-Host ""
    Write-Host "=== Delete All Local Data ===" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "This will permanently delete local data stored by this script:" -ForegroundColor Yellow
    Write-Host "  - Logs and rotated log archives" -ForegroundColor White
    Write-Host "  - GDPR consent record" -ForegroundColor White
    Write-Host "  - Selected adapter, preferences, tool history and legacy configuration files" -ForegroundColor White
    Write-Host "  - Saved IP profiles" -ForegroundColor White
    Write-Host "  - Managed backup files" -ForegroundColor White
    Write-Host ""
    Write-Host "The script file itself will not be deleted." -ForegroundColor Gray
    Write-Host ""

    $confirmation = (Read-Host "Type DELETE to permanently remove all local data").Trim()
    if ($confirmation -ne "DELETE") {
        Write-Host "[X] Local data deletion cancelled" -ForegroundColor Yellow
        return
    }

    $deletedCount = Clear-NetworkLocalData

    Write-Host ""
    Write-Host "[OK] Deleted $deletedCount local data item(s)" -ForegroundColor Green
    Write-Host "  You will be asked for privacy consent again next time." -ForegroundColor Gray
}

# Function to update consent
function Update-GDPRConsent {
    Write-Host ""
    Write-Host "=== Change Logging Consent ===" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "Current Status: " -NoNewline
    if ($script:LoggingConsent) {
        Write-Host "Logging ENABLED" -ForegroundColor Green
    } else {
        Write-Host "Logging DISABLED" -ForegroundColor Red
    }
    Write-Host ""
    
    Set-LoggingConsent -Enabled (Read-YesNo -Prompt "Enable logging?" -Default $script:LoggingConsent)
    
    Write-Host ""
    if ($script:LoggingConsent) {
        Write-Host "[OK] Logging enabled" -ForegroundColor Green
    } else {
        Write-Host "[OK] Logging disabled" -ForegroundColor Yellow
    }
}

# Function to export user data (Data Portability)
function Export-UserData {
    param (
        [string]$ExportDirectory = [Environment]::GetFolderPath('Desktop'),
        [string]$TemporaryRoot = [System.IO.Path]::GetTempPath(),
        # The window asks its own questions: skip the prompt, return the archive path and let errors through.
        [switch]$NoPrompt
    )

    Write-Host ""
    Write-Host "=== Data Portability ===" -ForegroundColor Cyan
    Write-Host ""

    $tempDir = $null
    $exportPath = $null
    $exported = $false
    try {
        if (-not (Test-Path -LiteralPath $ExportDirectory -PathType Container)) {
            throw "Export directory does not exist: $ExportDirectory"
        }
        if (-not (Test-Path -LiteralPath $TemporaryRoot -PathType Container)) {
            throw "Temporary directory does not exist: $TemporaryRoot"
        }
        $exportId = "$(Get-Date -Format 'yyyyMMdd_HHmmss')_$([guid]::NewGuid().ToString('N').Substring(0, 8))"
        $exportPath = Join-Path $ExportDirectory "NetworkScript_DataExport_$exportId.zip"
        $tempDir = Join-Path $TemporaryRoot "NetworkScript_Export_$exportId"
        New-Item -Path $tempDir -ItemType Directory -ErrorAction Stop | Out-Null
        
        # Copy all data files
        $filesToExport = @(
            @{Path = $script:LogFile; Name = "logs\network_config.log"},
            @{Path = $script:ConfigPath; Name = "config\IPConfiguration.xml"},
            @{Path = $script:ConsentPath; Name = "consent\gdpr_consent.txt"},
            @{Path = $script:InterfacePath; Name = "config\selected_interface.txt"},
            @{Path = $script:PreferencesPath; Name = "config\preferences.json"},
            @{Path = $script:ToolHistoryPath; Name = "config\tool_history.json"}
        )
        
        foreach ($file in $filesToExport) {
            if ($file.Path -and (Test-Path -LiteralPath $file.Path)) {
                $destDir = Join-Path $tempDir (Split-Path $file.Name)
                if (-not (Test-Path $destDir)) {
                    New-Item -Path $destDir -ItemType Directory -Force | Out-Null
                }
                Copy-Item -LiteralPath $file.Path -Destination (Join-Path $tempDir $file.Name) -Force -ErrorAction Stop
            }
        }
        
        # Copy rotated logs
        for ($i = 1; $i -le $script:MaxLogArchives; $i++) {
            $archiveLog = "$script:LogFile.$i.log"
            if (Test-Path $archiveLog) {
                $logsDir = Join-Path $tempDir "logs"
                if (-not (Test-Path -LiteralPath $logsDir)) {
                    New-Item -Path $logsDir -ItemType Directory -ErrorAction Stop | Out-Null
                }
                Copy-Item -LiteralPath $archiveLog -Destination (Join-Path $logsDir "network_config.$i.log") -Force -ErrorAction Stop
            }
        }

        # Copy modern JSON profiles
        if (Test-Path $script:ProfilesPath) {
            $profilesExportDir = Join-Path $tempDir "profiles"
            New-Item -Path $profilesExportDir -ItemType Directory -Force | Out-Null
            foreach ($profileFile in @(Get-ChildItem -LiteralPath $script:ProfilesPath -Filter '*.json' -File -ErrorAction Stop)) {
                Copy-Item -LiteralPath $profileFile.FullName -Destination $profilesExportDir -Force -ErrorAction Stop
            }
        }

        # Copy managed backups
        if (Test-Path $script:BackupsPath) {
            $backupsExportDir = Join-Path $tempDir "backups"
            New-Item -Path $backupsExportDir -ItemType Directory -Force | Out-Null
            foreach ($backupFile in @(Get-ChildItem -LiteralPath $script:BackupsPath -File -ErrorAction Stop)) {
                Copy-Item -LiteralPath $backupFile.FullName -Destination $backupsExportDir -Force -ErrorAction Stop
            }
        }
        
        # Create README
        $readme = @"
NETWORK CONFIGURATION SCRIPT - DATA EXPORT
Export Date: $(Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
Script Version: $script:ScriptVersion

This archive contains the available local data stored by the Network Configuration Script.

CONTENTS:
- logs/           : All log files (current and rotated)
- config/         : Network configuration files
- profiles/       : Saved JSON IP profiles
- backups/        : Managed update and network configuration backups
- consent/        : GDPR consent record

DATA FORMAT:
- Logs are in JSON format
- Profiles are in JSON format
- Legacy configuration files are in XML format
- Logs pseudonymize IP addresses when pseudonymization is enabled
- Profiles and backups may contain full IP settings so they can be reused or restored

YOUR RIGHTS:
You have the right to:
- Access this data at any time
- Request deletion of all data
- Withdraw consent for logging
- Receive data in a portable format (this export)

For more information, visit:
https://github.com/Dantdmnl/Network_Configuration_Script
"@
        $readme | Set-Content -Path (Join-Path $tempDir "README.txt")
        
        # Create ZIP archive
        Compress-Archive -Path "$tempDir\*" -DestinationPath $exportPath -ErrorAction Stop
        
        Write-Host "[OK] Data exported successfully!" -ForegroundColor Green
        Write-Host "  Location: $exportPath" -ForegroundColor Cyan
        Write-Host ""
        $exported = $true

        if (-not $NoPrompt -and (Read-YesNo -Prompt "Open export location?" -Default $false)) {
            Start-Process -FilePath "explorer.exe" -ArgumentList "/select,`"$exportPath`""
        }
    } catch {
        Write-Host "[X] Error exporting data: $_" -ForegroundColor Red
        Write-LogMessage -Message "Data export failed: $($_.Exception.Message)" -Level "ERROR"
        if ($exportPath -and (Test-Path -LiteralPath $exportPath)) {
            Remove-Item -LiteralPath $exportPath -Force -ErrorAction SilentlyContinue
        }
        if ($NoPrompt) { throw }
    } finally {
        if ($tempDir -and (Test-Path -LiteralPath $tempDir)) {
            $resolvedTempDir = [System.IO.Path]::GetFullPath($tempDir)
            $resolvedTempRoot = [System.IO.Path]::GetFullPath($TemporaryRoot).TrimEnd('\') + '\'
            if ($resolvedTempDir.StartsWith($resolvedTempRoot, [System.StringComparison]::OrdinalIgnoreCase)) {
                try {
                    Remove-Item -LiteralPath $resolvedTempDir -Recurse -Force -ErrorAction Stop
                } catch {
                    Write-Host "[WARN] Could not remove temporary export data: $_" -ForegroundColor Yellow
                }
            }
        }
    }
    if ($NoPrompt -and $exported) { return $exportPath }
}
#endregion

#region Logging, backups and log viewer

# Function to rotate logs
function Invoke-LogRotation {
    if (Test-Path -Path $script:LogFile) {
        $fileSizeMB = (Get-Item $script:LogFile).Length / 1MB
        if ($fileSizeMB -ge $script:MaxLogSizeMB) {
            $oldestLog = "$script:LogFile.$script:MaxLogArchives.log"
            if (Test-Path -Path $oldestLog) {
                Remove-Item -Path $oldestLog -Force
            }
            for ($i = $script:MaxLogArchives - 1; $i -ge 1; $i--) {
                $oldLog = "$script:LogFile.$i.log"
                $newLog = "$script:LogFile.$($i + 1).log"
                if (Test-Path -Path $oldLog) {
                    Rename-Item -Path $oldLog -NewName $newLog -Force
                }
            }
            Rename-Item -Path $script:LogFile -NewName "$script:LogFile.1.log" -Force
        }
    }

    $null = Remove-OldFiles -Path $script:AppDataDir `
                             -Filter "$($script:LogFileName).*" `
                             -KeepNewest $script:MaxLogArchives `
                             -MaxAgeDays $script:MaxLogAgeDays
}

# Function to log messages
function Write-LogMessage {
    param (
        [string]$Message,
        [ValidateSet("DEBUG", "INFO", "WARN", "ERROR", "CRITICAL")]
        [string]$Level = "INFO"
    )
    
    # Respect GDPR consent - only log if user consented
    if (-not $script:LoggingConsent) { return }
    
    if ($script:LogLevels[$Level] -lt $script:LogLevels[$script:MinLogLevel]) { return }
    try {
    # File logging must never prevent configuration recovery.
    $ErrorActionPreference = 'Stop'
    
    # Pseudonymize IP addresses in the message
    if ($script:PseudonymizeData) {
        # Parse IPv6 candidates so compressed and full addresses are masked in full.
        $ipv6Candidate = '(?<![0-9A-Za-z:.%])(?=[0-9A-Fa-f:.%]*:)[0-9A-Fa-f:.%]+(?![0-9A-Za-z:.%])'
        $Message = [regex]::Replace($Message, $ipv6Candidate, [System.Text.RegularExpressions.MatchEvaluator]{
            param($match)
            $parsedAddress = $null
            if ([System.Net.IPAddress]::TryParse($match.Value, [ref]$parsedAddress) -and
                $parsedAddress.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6) {
                return Hide-IPAddress -IPAddress $match.Value
            }
            return $match.Value
        })

        # Match IPv4 addresses after IPv6, including IPv4-mapped IPv6 addresses.
        $Message = $Message -replace '\b(\d{1,3}\.\d{1,3}\.\d{1,3}\.)\d{1,3}\b', '${1}xxx'
    }
    
    Invoke-LogRotation
    $logEntry = [ordered]@{
        timestamp = (Get-Date -Format 'yyyy-MM-dd HH:mm:ss')
        level = $Level
        message = $Message
    } | ConvertTo-Json -Compress
    $logEntry = $logEntry -replace '\\u0027', "'" -replace '\\u003c', '<' -replace '\\u003e', '>' -replace '\\u0026', '&'
    $logEntry | Out-File -FilePath $script:LogFile -Append -Encoding UTF8
    } catch {
        if (-not $script:LogWriteFailureReported) {
            $script:LogWriteFailureReported = $true
            Write-Host '[WARN] File logging unavailable; network operations will continue.' -ForegroundColor Yellow
        }
    }
}

function Invoke-BackupRetention {
    [CmdletBinding()]
    param (
        [string]$Filter = "*"
    )

    $removed = Remove-OldFiles -Path $script:BackupsPath `
                               -Filter $Filter `
                               -KeepNewest $script:MaxBackupArchives `
                               -MaxAgeDays $script:MaxBackupAgeDays

    if ($removed -gt 0) {
        Write-LogMessage -Message "Backup retention removed $removed old backup file(s) matching '$Filter'." -Level "INFO"
    }
}

function New-ManagedBackupPath {
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$BaseName,

        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$Extension
    )

    if (-not (Test-Path $script:BackupsPath)) {
        New-Item -Path $script:BackupsPath -ItemType Directory -Force | Out-Null
    }

    $safeBaseName = $BaseName -replace '[\\/:*?"<>|]', '_'
    $safeExtension = $Extension.TrimStart('.')
    $timestamp = Get-Date -Format "yyyyMMdd_HHmmss_fff"
    $uniqueId = [guid]::NewGuid().ToString('N').Substring(0, 8)
    return (Join-Path $script:BackupsPath "$safeBaseName`_$timestamp`_$uniqueId.$safeExtension")
}

function Invoke-StartupHousekeeping {
    $null = Remove-OldFiles -Path $script:AppDataDir `
                             -Filter "$($script:LogFileName).*" `
                             -KeepNewest $script:MaxLogArchives `
                             -MaxAgeDays $script:MaxLogAgeDays

    $null = Remove-OldFiles -Path $script:BackupsPath `
                             -Filter "*" `
                             -KeepNewest ($script:MaxBackupArchives * 4) `
                             -MaxAgeDays $script:MaxBackupAgeDays
}

# Function to open the log file
function Open-LogFile {
    if (Test-Path -Path $script:LogFile) {
        Start-Process -FilePath "notepad.exe" -ArgumentList $script:LogFile
    } else {
        Write-Host "Log file not found." -ForegroundColor Red
    }
}

function Get-NetworkLogEntries {
    [CmdletBinding()]
    [OutputType([object[]])]
    param (
        [string]$LogPath = $script:LogFile,
        [ValidateRange(0,100)][int]$MaxArchives = $script:MaxLogArchives,
        [ValidateSet('ALL','DEBUG','INFO','WARN','ERROR','CRITICAL')][string]$Level = 'ALL',
        [datetime]$From = [datetime]::MinValue,
        [datetime]$Until = [datetime]::MaxValue,
        [string]$SearchText = '',
        [ValidateRange(1,1000)][int]$MaxResults = 200
    )

    if ($From -ge $Until) { throw 'The start date must be earlier than the end date.' }

    $entries = New-Object 'System.Collections.Generic.List[object]'
    $paths = @($LogPath)
    for ($i = 1; $i -le $MaxArchives; $i++) {
        $paths += "$LogPath.$i.log"
    }

    foreach ($filePath in $paths) {
        if (-not (Test-Path -LiteralPath $filePath -PathType Leaf)) { continue }
        try {
            foreach ($line in (Get-Content -LiteralPath $filePath -ErrorAction Stop)) {
                if ([string]::IsNullOrWhiteSpace($line)) { continue }
                try {
                    $record = $line | ConvertFrom-Json -ErrorAction Stop
                    $timestamp = [datetime]::MinValue
                    $validTime = [datetime]::TryParseExact(
                        [string]$record.timestamp, 'yyyy-MM-dd HH:mm:ss',
                        [System.Globalization.CultureInfo]::InvariantCulture,
                        [System.Globalization.DateTimeStyles]::None, [ref]$timestamp)
                    if (-not $validTime -or $null -eq $record.message) { continue }

                    $recordLevel = ([string]$record.level).ToUpperInvariant()
                    if ($recordLevel -notin @('DEBUG','INFO','WARN','ERROR','CRITICAL')) { continue }
                    if ($Level -ne 'ALL' -and $recordLevel -ne $Level) { continue }
                    if ($timestamp -lt $From -or $timestamp -ge $Until) { continue }

                    $message = [string]$record.message
                    if ($SearchText -and $message.IndexOf($SearchText, [System.StringComparison]::OrdinalIgnoreCase) -lt 0) { continue }
                    $entries.Add([pscustomobject]@{
                        Timestamp = $timestamp
                        Level = $recordLevel
                        Message = $message
                        Source = Split-Path -Leaf $filePath
                    })
                } catch {
                    # Old or damaged log lines should not hide valid entries.
                    continue
                }
            }
        } catch {
            Write-Warning "Could not read log file '$filePath': $_"
        }
    }

    return @($entries | Sort-Object Timestamp -Descending | Select-Object -First $MaxResults)
}

function Show-LogViewer {
    while ($true) {
        Clear-Host
        Write-Host "=== Log Viewer ===" -ForegroundColor Cyan
        Write-Host "  [1] Recent entries (current log and archives)" -ForegroundColor White
        Write-Host "  [2] Query by level, date, and message" -ForegroundColor White
        Write-Host "  [3] Open current raw log in Notepad" -ForegroundColor White
        Write-Host "  [b] Back" -ForegroundColor Gray
        if (-not $script:LoggingConsent) {
            Write-Host "Logging is off; previously saved logs can still be viewed." -ForegroundColor Yellow
        }

        $choice = (Read-Host 'Select an option').Trim().ToLowerInvariant()
        if ($choice -eq 'b') { return }
        if ($choice -eq '3') { Open-LogFile; continue }
        if ($choice -notin @('1','2')) { continue }

        $query = @{ MaxResults = 200 }
        if ($choice -eq '2') {
            $levelText = (Read-Host 'Level (ALL, DEBUG, INFO, WARN, ERROR, CRITICAL; default ALL)').Trim().ToUpperInvariant()
            if ($levelText -and $levelText -notin @('ALL','DEBUG','INFO','WARN','ERROR','CRITICAL')) {
                Write-Host 'Invalid level.' -ForegroundColor Red
                Read-Host 'Press Enter to continue'
                continue
            }
            if ($levelText) { $query.Level = $levelText }
            $query.SearchText = (Read-Host 'Message contains (literal text; blank for any)').Trim()

            $fromText = (Read-Host 'From date (yyyy-MM-dd; blank for any)').Trim()
            $throughText = (Read-Host 'Through date (yyyy-MM-dd; blank for any)').Trim()
            $parsedDate = [datetime]::MinValue
            $dateFormat = 'yyyy-MM-dd'
            $culture = [System.Globalization.CultureInfo]::InvariantCulture
            $dateStyle = [System.Globalization.DateTimeStyles]::None
            if ($fromText) {
                if (-not [datetime]::TryParseExact($fromText, $dateFormat, $culture, $dateStyle, [ref]$parsedDate)) {
                    Write-Host 'Invalid from date.' -ForegroundColor Red
                    Read-Host 'Press Enter to continue'
                    continue
                }
                $query.From = $parsedDate
            }
            if ($throughText) {
                if (-not [datetime]::TryParseExact($throughText, $dateFormat, $culture, $dateStyle, [ref]$parsedDate)) {
                    Write-Host 'Invalid through date.' -ForegroundColor Red
                    Read-Host 'Press Enter to continue'
                    continue
                }
                $query.Until = if ($parsedDate.Date -eq [datetime]::MaxValue.Date) {
                    [datetime]::MaxValue
                } else {
                    $parsedDate.AddDays(1)
                }
            }
            if ($query.From -and $query.Until -and $query.From -ge $query.Until) {
                Write-Host 'The from date must be on or before the through date.' -ForegroundColor Red
                Read-Host 'Press Enter to continue'
                continue
            }

            $limitText = (Read-Host 'Maximum results (1-1000; default 200)').Trim()
            if ($limitText) {
                $limit = 0
                if (-not [int]::TryParse($limitText, [ref]$limit) -or $limit -lt 1 -or $limit -gt 1000) {
                    Write-Host 'Invalid result limit.' -ForegroundColor Red
                    Read-Host 'Press Enter to continue'
                    continue
                }
                $query.MaxResults = $limit
            }
        }

        $results = @(Get-NetworkLogEntries @query)
        if ($results.Count -eq 0) {
            Write-Host 'No matching log entries found.' -ForegroundColor Yellow
            Read-Host 'Press Enter to continue'
            continue
        }

        $pageSize = 20
        $page = 0
        $pageCount = [int][math]::Ceiling($results.Count / $pageSize)
        while ($true) {
            Clear-Host
            Write-Host "=== Log Results: $($results.Count) shown (limit $($query.MaxResults)) ===" -ForegroundColor Cyan
            Write-Host "Page $($page + 1) of $pageCount" -ForegroundColor Gray
            $first = $page * $pageSize
            $last = [math]::Min($first + $pageSize - 1, $results.Count - 1)
            for ($i = $first; $i -le $last; $i++) {
                $entry = $results[$i]
                $color = switch ($entry.Level) {
                    'WARN' { 'Yellow' }
                    'ERROR' { 'Red' }
                    'CRITICAL' { 'Magenta' }
                    'DEBUG' { 'DarkGray' }
                    default { 'White' }
                }
                Write-Host ("{0} [{1}] {2} ({3})" -f $entry.Timestamp.ToString('yyyy-MM-dd HH:mm:ss'),
                    $entry.Level, $entry.Message, $entry.Source) -ForegroundColor $color
            }
            $action = (Read-Host '[n]ext page, [p]revious page, [b]ack').Trim().ToLowerInvariant()
            if ($action -eq 'b') { break }
            if ($action -eq 'n' -and $page -lt $pageCount - 1) { $page++ }
            if ($action -eq 'p' -and $page -gt 0) { $page-- }
        }
    }
}
#endregion

#region Script updates

function Get-NetworkScriptDefaultRepository {
    <# .SYNOPSIS
        The official GitHub repository that updates come from unless another source is chosen.
    #>
    return 'Dantdmnl/Network_Configuration_Script'
}

function ConvertTo-NetworkScriptRepository {
    <#
    .SYNOPSIS
        Reads an update source as owner/repository. Accepts owner/repository or the repository's
        https://github.com address. Returns $null when the text is not a GitHub repository. Pure function.
    #>
    param ([AllowNull()][AllowEmptyString()][string]$Text)
    if (-not $Text) { return $null }
    $value = $Text.Trim() -replace '^(?:https://)?(?:www\.)?github\.com/', ''
    $value = $value -replace '(?:\.git)?/*$', ''
    $match = [regex]::Match($value, '^([A-Za-z0-9](?:[A-Za-z0-9]|-(?=[A-Za-z0-9])){0,38})/([A-Za-z0-9._-]{1,100})$')
    if (-not $match.Success -or $match.Groups[2].Value -in @('.', '..')) { return $null }
    return '{0}/{1}' -f $match.Groups[1].Value, $match.Groups[2].Value
}

function Test-NetworkScriptRepository {
    <# .SYNOPSIS
        Whether a value is a repository in the stored owner/repository form. Pure function.
    #>
    param ([AllowNull()][AllowEmptyString()][string]$Repository)
    return ([bool]$Repository -and (ConvertTo-NetworkScriptRepository -Text $Repository) -ceq $Repository)
}

function Test-NetworkScriptOfficialRepository {
    <# .SYNOPSIS
        Whether a repository is the official one (GitHub names ignore case). Pure function.
    #>
    param ([AllowNull()][AllowEmptyString()][string]$Repository)
    return ($Repository -ieq (Get-NetworkScriptDefaultRepository))
}

function Get-NetworkScriptUpdateRepository {
    <# .SYNOPSIS
        The repository updates come from: the UpdateRepository preference, or the official repository.
    #>
    $configured = $null
    try { $configured = (Get-NetworkPreferences).UpdateRepository }
    catch { Write-LogMessage -Message "Could not read the update source; using the official repository: $($_.Exception.Message)" -Level "WARN" }
    if (Test-NetworkScriptRepository -Repository $configured) { return $configured }
    return Get-NetworkScriptDefaultRepository
}

function ConvertTo-NetworkScriptReleaseInfo {
    <#
    .SYNOPSIS
        Validates a GitHub release object and returns what the updater needs from it.
    .DESCRIPTION
        Accepts only a stable release tagged v<version> with exactly one uploaded
        Network_Configuration.ps1 asset that has a SHA-256 digest and the download URL of that
        release in the update source repository (the official repository when none is given).
    #>
    param (
        [Parameter(Mandatory=$true)]$Release,
        [string]$Repository
    )

    if (-not $Repository) { $Repository = Get-NetworkScriptDefaultRepository }
    if (-not (Test-NetworkScriptRepository -Repository $Repository)) { throw 'The update source is not a GitHub repository in the form owner/repository.' }
    $tag = [string]$Release.tag_name
    if ($Release.draft -or $Release.prerelease -or $tag -cnotmatch '^[Vv]\d+(\.\d+){1,3}$') {
        throw 'The latest release is not a supported stable version.'
    }
    $assets = @($Release.assets | Where-Object { $_.name -ceq 'Network_Configuration.ps1' -and $_.state -eq 'uploaded' })
    if ($assets.Count -ne 1) { throw 'The release must contain exactly one Network_Configuration.ps1 asset.' }
    $asset = $assets[0]
    if ([string]$asset.digest -notmatch '^sha256:[a-fA-F0-9]{64}$') {
        throw 'The release asset has no SHA-256 digest. Download the update manually from the release page.'
    }
    $size = [long]$asset.size
    if ($size -le 0 -or $size -gt 5MB) { throw 'Unexpected release asset size.' }

    # GitHub owner and repository names ignore case; the tag and file name must match exactly.
    $releasesUrl = "https://github.com/$Repository/releases"
    $downloadUrl = "$releasesUrl/download/$tag/Network_Configuration.ps1"
    $assetUrl = [string]$asset.browser_download_url
    $prefix = "$releasesUrl/download/"
    if (-not $assetUrl.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase) -or
        $assetUrl.Substring([Math]::Min($assetUrl.Length, $prefix.Length)) -cne "$tag/Network_Configuration.ps1") {
        throw "The release download address does not belong to $Repository."
    }

    return [pscustomobject]@{
        Version = [version]$tag.Substring(1)
        Tag = $tag
        DownloadUrl = $downloadUrl
        Digest = [string]$asset.digest
        Size = $size
        ReleaseUrl = "$releasesUrl/tag/$tag"
        Repository = $Repository
    }
}

function Get-NetworkScriptRelease {
    <#
    .SYNOPSIS
        Reads the latest stable release of the update source from GitHub without downloading or
        running code. Without -Repository it uses the chosen update source.
    #>
    param ([string]$Repository)
    if (-not $Repository) { $Repository = Get-NetworkScriptUpdateRepository }
    if (-not (Test-NetworkScriptRepository -Repository $Repository)) { throw 'The update source is not a GitHub repository in the form owner/repository.' }
    $previousProtocol = [Net.ServicePointManager]::SecurityProtocol
    try {
        [Net.ServicePointManager]::SecurityProtocol = $previousProtocol -bor [Net.SecurityProtocolType]::Tls12
        try {
            $release = Invoke-RestMethod -Uri "https://api.github.com/repos/$Repository/releases/latest" `
                -Headers @{ Accept = 'application/vnd.github+json'; 'User-Agent' = 'Network-Configuration-Script-Updater' } `
                -TimeoutSec 20 -ErrorAction Stop
        } catch {
            $requestError = $_
            $statusCode = 0
            try { $statusCode = [int]$requestError.Exception.Response.StatusCode } catch { $statusCode = 0 }
            if ($statusCode -eq 404) { throw "No published release was found in $Repository. Check the update source." }
            throw $requestError
        }
        return ConvertTo-NetworkScriptReleaseInfo -Release $release -Repository $Repository
    } finally {
        [Net.ServicePointManager]::SecurityProtocol = $previousProtocol
    }
}

function Get-NetworkScriptFileVersion {
    <#
    .SYNOPSIS
        Returns the version of a Network Configuration script file after checking that it is complete.
    #>
    param ([Parameter(Mandatory=$true)][string]$Path)

    $parseErrors = $null
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($Path, [ref]$null, [ref]$parseErrors)
    if ($parseErrors -and $parseErrors.Count -gt 0) {
        throw "The script did not pass PowerShell parser validation: $($parseErrors[0].Message)"
    }
    $versionMatch = [regex]::Match([System.IO.File]::ReadAllText($Path), '\A# Version: ([0-9]+(?:\.[0-9]+){1,3})\s*(?:\r?\n|$)')
    if (-not $versionMatch.Success) { throw 'The script is missing a valid version header.' }

    $functions = @($ast.EndBlock.Statements | Where-Object { $_ -is [System.Management.Automation.Language.FunctionDefinitionAst] } | ForEach-Object { $_.Name })
    foreach ($required in @('Set-StaticIP', 'Set-DHCP', 'Update-NetworkScript')) {
        if ($functions -notcontains $required) { throw 'The script is not a complete Network Configuration script.' }
    }
    return [version]$versionMatch.Groups[1].Value
}

function Install-NetworkScriptUpdate {
    <#
    .SYNOPSIS
        Downloads a release asset, verifies it, and replaces the current script, keeping a backup.
    #>
    param (
        [Parameter(Mandatory=$true)]$Release,
        [Parameter(Mandatory=$true)][string]$CurrentScriptPath,
        [Parameter(Mandatory=$true)][string]$BackupPath
    )

    # Revalidate the input and use only the URL built from the repository and tag.
    $checked = ConvertTo-NetworkScriptReleaseInfo -Repository ([string]$Release.Repository) -Release ([pscustomobject]@{
        tag_name = $Release.Tag; draft = $false; prerelease = $false
        assets = @([pscustomobject]@{
            name = 'Network_Configuration.ps1'; state = 'uploaded'; digest = $Release.Digest
            size = $Release.Size; browser_download_url = $Release.DownloadUrl
        })
    })
    $currentFile = Get-Item -LiteralPath $CurrentScriptPath -ErrorAction Stop
    if ($currentFile.PSIsContainer -or $currentFile.Extension -ne '.ps1') { throw 'The current script path must be a .ps1 file.' }
    $currentPath = $currentFile.FullName
    $originalHash = (Get-FileHash -LiteralPath $currentPath -Algorithm SHA256 -ErrorAction Stop).Hash

    # Stage next to the script so the final replacement stays on one volume.
    $id = [guid]::NewGuid().ToString('N')
    $stagedPath = Join-Path $currentFile.DirectoryName (".{0}.{1}.update" -f $currentFile.Name, $id)
    $replaceBackupPath = Join-Path $currentFile.DirectoryName (".{0}.{1}.backup" -f $currentFile.Name, $id)
    $previousProtocol = [Net.ServicePointManager]::SecurityProtocol
    try {
        [Net.ServicePointManager]::SecurityProtocol = $previousProtocol -bor [Net.SecurityProtocolType]::Tls12
        Invoke-WebRequest -Uri $checked.DownloadUrl -UseBasicParsing -TimeoutSec 60 -OutFile $stagedPath -ErrorAction Stop | Out-Null
        if ((Get-Item -LiteralPath $stagedPath -ErrorAction Stop).Length -ne $checked.Size) {
            throw 'The downloaded size does not match the release asset.'
        }
        $downloadHash = (Get-FileHash -LiteralPath $stagedPath -Algorithm SHA256 -ErrorAction Stop).Hash
        if (('sha256:' + $downloadHash) -ine $checked.Digest) { throw 'The downloaded SHA-256 does not match the release asset.' }
        if ((Get-NetworkScriptFileVersion -Path $stagedPath) -ne $checked.Version) {
            throw 'The script version does not match the release tag.'
        }
        if ((Get-FileHash -LiteralPath $currentPath -Algorithm SHA256 -ErrorAction Stop).Hash -ne $originalHash) {
            throw 'The local script changed during the download.'
        }

        Copy-Item -LiteralPath $currentPath -Destination $BackupPath -ErrorAction Stop
        [System.IO.File]::Replace($stagedPath, $currentPath, $replaceBackupPath)
        return $checked.Version
    } finally {
        [Net.ServicePointManager]::SecurityProtocol = $previousProtocol
        foreach ($temporaryPath in @($stagedPath, $replaceBackupPath)) {
            if (Test-Path -LiteralPath $temporaryPath) {
                Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

function Install-NetworkScriptRelease {
    <#
    .SYNOPSIS
        Backs up the running script, installs a verified release over it, applies backup retention
        and records the new version. Returns the backup path. Errors leave the script unchanged.
    #>
    param (
        [Parameter(Mandatory=$true)]$Release,
        [Parameter(Mandatory=$true)][string]$CurrentScriptPath
    )
    $backupPath = New-ManagedBackupPath -BaseName "script_update" -Extension "ps1"
    $null = Install-NetworkScriptUpdate -Release $Release -CurrentScriptPath $CurrentScriptPath -BackupPath $backupPath
    Invoke-BackupRetention -Filter "script_update_*.ps1"
    Write-LogMessage -Message "A backup of the current script has been saved as $backupPath." -Level "INFO"
    Set-Content -Path $script:VersionPath -Value $Release.Version.ToString()
    Write-LogMessage -Message "The script has been updated successfully to version $($Release.Version)." -Level "INFO"
    return $backupPath
}

function Update-NetworkScript {
    param (
        [string]$CurrentScriptPath
    )

    # Define the user's profile path for version tracking
    $versionFilePath = $script:VersionPath

    # Determine the current script path
    if (-not $CurrentScriptPath) {
        $CurrentScriptPath = if ($MyInvocation.MyCommand.Path -and (Test-Path $MyInvocation.MyCommand.Path)) {
            $MyInvocation.MyCommand.Path
        } elseif ($PSScriptRoot -and $PSScriptRoot -ne "") {
            Join-Path -Path $PSScriptRoot -ChildPath (Split-Path -Leaf $PSCommandPath)
        } else {
            Write-Host "Unable to determine the script's current path automatically. Please provide the script's full path." -ForegroundColor Yellow
            $manualPath = (Read-Host "Enter the full path to the current script").Trim()
            if (-not (Test-Path -LiteralPath $manualPath -PathType Leaf)) {
                Write-Host "Error: The specified path does not exist." -ForegroundColor Red
                Write-LogMessage -Message "Manual script path not found: $manualPath" -Level "ERROR"
                return
            }
            $manualPath
        }
    }

    if (-not $CurrentScriptPath -or -not (Test-Path -LiteralPath $CurrentScriptPath -PathType Leaf)) {
        Write-Host "Error: Could not determine script path. Update cancelled." -ForegroundColor Red
        Write-LogMessage -Message "Could not determine script path for update." -Level "ERROR"
        return
    }

    $updateRepository = Get-NetworkScriptUpdateRepository
    Write-Host "Checking for script updates from github.com/$updateRepository" -ForegroundColor Yellow
    if (-not (Test-NetworkScriptOfficialRepository -Repository $updateRepository)) {
        Write-Host "This is not the official repository. Change it with [S] in the Updates menu." -ForegroundColor Yellow
    }
    Write-LogMessage -Message "Checking for script updates from $updateRepository" -Level "INFO"

    # Ensure the version file exists
    if (-not (Test-Path $versionFilePath)) {
        Write-Host "Version file not found. Creating a new one with version 0.0" -ForegroundColor Yellow
        Write-LogMessage -Message "Version file not found. Creating a new one with version 0.0" -Level "WARN"
        Set-Content -Path $versionFilePath -Value "0.0"
    }

    $currentVersion = if ($script:ScriptVersion -and $script:ScriptVersion -ne "Unknown") {
        $script:ScriptVersion
    } else {
        (Get-Content $versionFilePath -ErrorAction SilentlyContinue).Trim()
    }

    try {
        $release = Get-NetworkScriptRelease -Repository $updateRepository
    } catch {
        Write-Host "Could not check for updates: $($_.Exception.Message)" -ForegroundColor Red
        Write-LogMessage -Message "Update check failed: $($_.Exception.Message)" -Level "ERROR"
        return
    }

    try {
        $currentVer = [version]$currentVersion
    } catch {
        Write-Host "The installed version '$currentVersion' could not be read. Update cancelled." -ForegroundColor Red
        Write-LogMessage -Message "Installed version '$currentVersion' could not be read." -Level "ERROR"
        return
    }
    $remoteVersion = $release.Version.ToString()

    if ($release.Version -le $currentVer) {
        if ($release.Version -eq $currentVer) {
            Write-Host "The script is up-to-date (Version: $currentVersion)." -ForegroundColor Green
            Write-LogMessage -Message "The script is up-to-date (Version: $currentVersion)." -Level "INFO"
        } else {
            Write-Host "Your version ($currentVersion) is newer than the latest release ($remoteVersion)." -ForegroundColor Yellow
            Write-LogMessage -Message "Local version ($currentVersion) is newer than the latest release ($remoteVersion)." -Level "INFO"
        }
        return
    }

    Write-Host "An updated version of the script is available (Current: $currentVersion, Latest: $remoteVersion)." -ForegroundColor Cyan
    Write-Host "Release notes: $($release.ReleaseUrl)" -ForegroundColor Gray
    Write-LogMessage -Message "An updated version of the script is available (Current: $currentVersion, Latest: $remoteVersion)." -Level "WARN"

    if (-not (Read-YesNo -Prompt "Would you like to update to the latest version?" -Default $false)) {
        Write-Host "The script was not updated." -ForegroundColor Yellow
        Write-LogMessage -Message "Update skipped by user." -Level "INFO"
        return
    }

    try {
        Write-Host "Downloading and verifying the release" -ForegroundColor Yellow
        # Back up the current script in the managed backup folder.
        $BackupPath = Install-NetworkScriptRelease -Release $release -CurrentScriptPath $CurrentScriptPath
    } catch {
        Write-Host "Update failed: $($_.Exception.Message) The script was not changed." -ForegroundColor Red
        Write-LogMessage -Message "Update to $remoteVersion failed: $($_.Exception.Message)" -Level "ERROR"
        return
    }

    Write-Host "A backup of the current script has been saved as $BackupPath." -ForegroundColor Yellow
    Write-Host "The script has been updated successfully to version $remoteVersion. Rerun the script to apply the update." -ForegroundColor Green
}

function Set-NetworkScriptUpdateRepository {
    <#
    .SYNOPSIS
        Saves the update source. Accepts owner/repository or a github.com address; an empty value
        or 'default' returns to the official repository. Returns the saved repository.
    #>
    param ([AllowEmptyString()][string]$Text)
    $repository = if (-not $Text -or $Text.Trim() -ieq 'default') { Get-NetworkScriptDefaultRepository } else { ConvertTo-NetworkScriptRepository -Text $Text }
    if (-not $repository) { throw 'Enter the update source as owner/repository, for example Dantdmnl/Network_Configuration_Script.' }
    Set-NetworkPreference -Name 'UpdateRepository' -Value $repository
    return $repository
}

function Invoke-NetworkScriptUpdateMenu {
    <#
    .SYNOPSIS
        Console Updates menu: check for updates, or change where updates come from.
    #>
    param ([string]$CurrentScriptPath)
    $repository = Get-NetworkScriptUpdateRepository
    $official = Test-NetworkScriptOfficialRepository -Repository $repository
    Write-Host ""
    Write-Host "=== Updates ===" -ForegroundColor Cyan
    Write-Host "  Update source: github.com/$repository $(if ($official) { '(official)' } else { '(not the official repository)' })" -ForegroundColor $(if ($official) { 'White' } else { 'Yellow' })
    Write-Host "  [Enter] Check for updates   [S] Change update source   [0] Back" -ForegroundColor White
    $choice = (Read-Host "  Choice").Trim()
    if ($choice -eq '0') { return }
    if ($choice -ine 's') {
        if ($CurrentScriptPath) { Update-NetworkScript -CurrentScriptPath $CurrentScriptPath } else { Update-NetworkScript }
        return
    }
    Write-Host ""
    Write-Host "  Enter a GitHub repository as owner/repository or its github.com address." -ForegroundColor White
    Write-Host "  Updates are installed only from its latest stable release, checked against GitHub's SHA-256 digest." -ForegroundColor Gray
    Write-Host "  Leave empty to keep $repository; type 'default' for the official repository." -ForegroundColor Gray
    $text = (Read-Host "  Update source").Trim()
    if (-not $text) { Write-Host "  The update source was not changed." -ForegroundColor Yellow; return }
    $newRepository = if ($text -ieq 'default') { Get-NetworkScriptDefaultRepository } else { ConvertTo-NetworkScriptRepository -Text $text }
    if (-not $newRepository) {
        Write-Host "  '$text' is not a GitHub repository. Use owner/repository, for example $(Get-NetworkScriptDefaultRepository)." -ForegroundColor Red
        return
    }
    if (-not (Test-NetworkScriptOfficialRepository -Repository $newRepository)) {
        Write-Host ""
        Write-Host "  Updates from $newRepository replace this script with code published there, and the script" -ForegroundColor Yellow
        Write-Host "  runs as administrator. Use only a repository you trust." -ForegroundColor Yellow
        if (-not (Read-YesNo -Prompt "  Use github.com/$($newRepository) as the update source?" -Default $false)) {
            Write-Host "  The update source was not changed." -ForegroundColor Yellow
            return
        }
    }
    try {
        $saved = Set-NetworkScriptUpdateRepository -Text $newRepository
        Write-Host "  [OK] Updates now come from github.com/$saved." -ForegroundColor Green
    } catch {
        Write-Host "  The update source could not be saved: $($_.Exception.Message)" -ForegroundColor Red
        Write-LogMessage -Message "Could not save the update source: $($_.Exception.Message)" -Level "ERROR"
    }
}
#endregion

#region Input validation and IPv4 math

# Input validation functions for enhanced robustness
function Test-ValidIPAddress {
    <#
    .SYNOPSIS
        Validates if a string is a valid IPv4 address.
    
    .PARAMETER IPAddress
        The IP address string to validate.
    
    .OUTPUTS
        Boolean indicating if the IP is valid.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory=$true)]
        [AllowEmptyString()]
        [string]$IPAddress
    )
    
    if ([string]::IsNullOrWhiteSpace($IPAddress) -or
        $IPAddress -notmatch '^[0-9]{1,3}(\.[0-9]{1,3}){3}$') { return $false }
    
    try {
        $ip = [System.Net.IPAddress]::Parse($IPAddress)
        # Check if it's IPv4 and not in reserved ranges
        if ($ip.AddressFamily -eq 'InterNetwork') {
            if ($ip.ToString() -ne $IPAddress) { return $false }
            $bytes = $ip.GetAddressBytes()
            # Exclude invalid ranges: 0.x.x.x, 127.x.x.x, 224-255.x.x.x
            if ($bytes[0] -eq 0 -or $bytes[0] -eq 127 -or $bytes[0] -ge 224) {
                return $false
            }
            return $true
        }
        return $false
    } catch {
        return $false
    }
}

function Test-ValidSubnetMask {
    <#
    .SYNOPSIS
        Validates if a string is a valid subnet mask.
    
    .PARAMETER SubnetInput
        The subnet mask to validate (supports dotted decimal, CIDR, or /CIDR notation).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory=$true)]
        [AllowEmptyString()]
        [string]$SubnetInput
    )
    
    if ([string]::IsNullOrWhiteSpace($SubnetInput)) { return $false }
    
    # Check if it's a prefix length (8-32 or /8-/32)
    if ($SubnetInput -match "^/?([8-9]|[12][0-9]|3[0-2])$") {
        return $true
    }
    
    # Check if it's a valid subnet mask notation
    if ($SubnetInput -match "^\d+(\.\d+){3}$") {
        try {
            $octets = $SubnetInput -split '\.'
            
            # Validate each octet is 0-255
            foreach ($octet in $octets) {
                $num = [int]$octet
                if ($num -lt 0 -or $num -gt 255) {
                    return $false
                }
            }
            
            # Convert to binary and check if it's a valid subnet mask
            $binaryMask = ""
            foreach ($octet in $octets) {
                $binaryMask += [Convert]::ToString([int]$octet, 2).PadLeft(8, '0')
            }
            
            # Valid subnet mask should have consecutive 1s followed by consecutive 0s
            $prefixLength = ($binaryMask.ToCharArray() | Where-Object { $_ -eq '1' }).Count
            if ($binaryMask -match "^1*0*$" -and $prefixLength -ge 8 -and $prefixLength -le 32) {
                return $true
            }
        } catch {
            return $false
        }
    }
    
    return $false
}

function Get-AdapterNameProblem {
    <#
    .SYNOPSIS
        Why the network settings of an adapter with this name cannot be changed safely, or an empty
        string. Windows' network commands read [ ] * ? as a pattern in some places and literally in
        others, so a change could fail halfway or reach another adapter. Renaming the adapter
        removes the problem. Pure function.
    #>
    param ([string]$Name)
    if ([string]$Name -match '[\[\]\*\?`]') {
        return "The name '$Name' contains [ ] * ? or ``, which Windows' network commands read as a pattern. Rename the adapter first (without those characters); then its settings can be changed safely."
    }
    return ''
}

function Test-ValidInterfaceName {
    <#
    .SYNOPSIS
        Validates if a network interface name exists.
    
    .PARAMETER InterfaceName
        The interface name to validate.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory=$true)]
        [AllowEmptyString()]
        [string]$InterfaceName
    )
    
    if ([string]::IsNullOrWhiteSpace($InterfaceName)) { return $false }
    
    return ($null -ne (Get-NetworkAdapterSafe -InterfaceName $InterfaceName))
}

function Get-NetworkAdapterSafe {
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$InterfaceName,

        [switch]$RequireUp
    )

    try {
        # Escaped: Get-NetAdapter reads [ ] * ? in a name as a pattern.
        $adapter = Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ErrorAction Stop | Select-Object -First 1
        if ($RequireUp -and $adapter.Status -ne "Up") {
            return $null
        }

        return $adapter
    } catch {
        return $null
    }
}

function Test-ValidDNSServer {
    <#
    .SYNOPSIS
        Validates if a string is a valid IPv4 DNS server address.
    
    .PARAMETER DNSServer
        The DNS server IPv4 address to validate.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory=$true)]
        [AllowEmptyString()]
        [string]$DNSServer
    )

    if ([string]::IsNullOrWhiteSpace($DNSServer)) { return $false }

    return (Test-ValidIPAddress -IPAddress $DNSServer)
}

# Function to calculate prefix length from subnet mask
function Get-PrefixLength {
    <#
    .SYNOPSIS
        Converts a subnet mask to CIDR prefix length.
    
    .PARAMETER SubnetInput
        Subnet mask in dotted decimal (e.g., 255.255.255.0), CIDR (24), or /CIDR (/24) notation.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$SubnetInput
    )

    if (-not (Test-ValidSubnetMask -SubnetInput $SubnetInput)) {
        throw "Invalid subnet mask or prefix length: $SubnetInput"
    }

    if ($SubnetInput -match "^\d+(\.\d+){3}$") {
        # It's a subnet mask like 255.255.255.0
        $binarySubnetMask = [Convert]::ToString([IPAddress]::Parse($SubnetInput).Address, 2).PadLeft(32, '0')
        return ($binarySubnetMask -split '').Where({ $_ -eq '1' }).Count
    } elseif ($SubnetInput -match "^\d+$") {
        # It's a prefix length like 24
        return [int]$SubnetInput
    } elseif ($SubnetInput -match "^/\d+$") {
        # It's a prefix length like /24
        return [int]($SubnetInput -replace "/")
    } else {
        throw "Invalid subnet format. Please enter a valid subnet mask (e.g., 255.255.255.0) or prefix length (e.g., 24 or /24)."
    }
}

function ConvertTo-IPv4UInt32 {
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$IPAddress
    )

    $bytes = [System.Net.IPAddress]::Parse($IPAddress).GetAddressBytes()
    return ([uint64]$bytes[0] * 16777216) + ([uint64]$bytes[1] * 65536) + ([uint64]$bytes[2] * 256) + [uint64]$bytes[3]
}

function ConvertFrom-IPv4UInt32 {
    param (
        [Parameter(Mandatory=$true)]
        [uint64]$Address
    )

    $octet1 = [int]([math]::Floor($Address / 16777216) % 256)
    $octet2 = [int]([math]::Floor($Address / 65536) % 256)
    $octet3 = [int]([math]::Floor($Address / 256) % 256)
    $octet4 = [int]($Address % 256)

    return "$octet1.$octet2.$octet3.$octet4"
}

function Get-IPv4NetworkDetails {
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$IPAddress,

        [Parameter(Mandatory=$true)]
        [ValidateRange(0,32)]
        [int]$PrefixLength
    )

    $ipValue = ConvertTo-IPv4UInt32 -IPAddress $IPAddress
    $hostBits = 32 - $PrefixLength
    $blockSize = [uint64][math]::Pow(2, $hostBits)
    $networkValue = if ($PrefixLength -eq 0) { [uint64]0 } else { [uint64]([math]::Floor($ipValue / $blockSize) * $blockSize) }
    $broadcastValue = if ($PrefixLength -eq 32) { $networkValue } else { $networkValue + $blockSize - 1 }

    return @{
        NetworkAddress = ConvertFrom-IPv4UInt32 -Address $networkValue
        BroadcastAddress = ConvertFrom-IPv4UInt32 -Address $broadcastValue
        NetworkValue = $networkValue
        BroadcastValue = $broadcastValue
        IPValue = $ipValue
    }
}

# Function to suggest a default gateway based on IP address and subnet
function Get-SuggestedGateway {
    param (
        [string]$IPAddress,
        [int]$PrefixLength = 24  # Default to /24 if not specified
    )

    if (-not (Test-ValidIPAddress -IPAddress $IPAddress) -or $PrefixLength -lt 8 -or $PrefixLength -gt 32) {
        throw "Invalid IPv4 address or prefix length for gateway suggestions."
    }

    $details = Get-IPv4NetworkDetails -IPAddress $IPAddress -PrefixLength $PrefixLength
    if ($PrefixLength -eq 32) { return @() }
    if ($PrefixLength -eq 31) {
        $peer = if ($details.IPValue -eq $details.NetworkValue) {
            $details.BroadcastValue
        } else {
            $details.NetworkValue
        }
        return @(ConvertFrom-IPv4UInt32 -Address $peer)
    }

    $candidates = @(($details.NetworkValue + 1), ($details.BroadcastValue - 1))
    return @($candidates | Where-Object { $_ -ne $details.IPValue } |
        Select-Object -Unique | ForEach-Object { ConvertFrom-IPv4UInt32 -Address $_ })
}

# Subnet Calculator Function
# Inspired by various PowerShell subnet calculator implementations from the community
# This function provides comprehensive subnet calculations for network planning
function Test-ValidDnsServerAddress {
    <# .SYNOPSIS
        A DNS server for a lookup: a usable IPv4 address or a unicast IPv6 address. Pure function
        apart from the IPv4 validator.
    #>
    param ([string]$Address)
    if (Test-ValidDNSServer -DNSServer $Address) { return $true }
    if (-not (Test-ValidIPv6Address -IPAddress $Address)) { return $false }
    $type = (Get-IPv6NetworkDetails -IPAddress $Address -PrefixLength 128).Type
    return ($type -notin @('Unspecified', 'Multicast'))
}

function Invoke-SubnetCalculator {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory=$false)]
        [string]$IPAddress,
        
        [Parameter(Mandatory=$false)]
        [string]$SubnetMask,
        
        [Parameter(Mandatory=$false)]
        [int]$CIDR
    )
    
    Write-Host ""
    Write-Host ("="*70) -ForegroundColor Cyan
    Write-Host "Subnet Calculator" -ForegroundColor Cyan
    Write-Host ("="*70) -ForegroundColor Cyan
    Write-Host ""
    
    # Helper function to convert IP to binary
    function ConvertTo-Binary {
        param ([string]$IPAddress)
        $octets = $IPAddress -split '\.'
        $binary = ($octets | ForEach-Object {
            [Convert]::ToString([int]$_, 2).PadLeft(8, '0')
        }) -join ''
        return $binary
    }
    
    # Helper function to convert binary to IP
    function ConvertFrom-Binary {
        param ([string]$Binary)
        $ip = @()
        for ($i = 0; $i -lt 32; $i += 8) {
            $ip += [Convert]::ToInt32($Binary.Substring($i, 8), 2)
        }
        return $ip -join '.'
    }
    
    # Helper function to convert CIDR to subnet mask
    function ConvertTo-SubnetMask {
        param ([int]$CIDR)
        if ($CIDR -lt 0 -or $CIDR -gt 32) {
            throw "CIDR must be between 0 and 32"
        }
        $binary = ('1' * $CIDR).PadRight(32, '0')
        return ConvertFrom-Binary -Binary $binary
    }
    
    # Helper function to convert subnet mask to CIDR
    function ConvertTo-CIDR {
        param ([string]$SubnetMask)
        $binary = ConvertTo-Binary -IPAddress $SubnetMask
        return ($binary -replace '0', '').Length
    }
    
    # Interactive mode if parameters not provided
    if (-not $IPAddress) {
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            $IPAddress = (Read-Host "Enter an IPv4 or IPv6 address (blank to cancel, e.g., 192.168.1.10 or 2001:db8::10)").Trim()
            if ([string]::IsNullOrWhiteSpace($IPAddress)) {
                Write-Host "Subnet calculation cancelled." -ForegroundColor Yellow
                return
            }

            if ((Test-ValidIPAddress -IPAddress $IPAddress) -or (Test-ValidIPv6Address -IPAddress $IPAddress)) {
                break
            }

            Write-Host "Invalid IP address. Please enter a valid IPv4 or IPv6 address." -ForegroundColor Red
            if ($attempt -eq 3) {
                Write-Host "Maximum attempts reached. Returning to main menu." -ForegroundColor Yellow
                return
            }
        }
    } elseif (-not (Test-ValidIPAddress -IPAddress $IPAddress) -and -not (Test-ValidIPv6Address -IPAddress $IPAddress)) {
        Write-Host "Invalid IP address. Please enter a valid IPv4 or IPv6 address." -ForegroundColor Red
        return
    }

    if (Test-ValidIPv6Address -IPAddress $IPAddress) {
        $v6Prefix = if ($CIDR) { Get-IPv6PrefixLength -Text ([string]$CIDR) } else { $null }
        for ($attempt = 1; $null -eq $v6Prefix -and $attempt -le 3; $attempt++) {
            $prefixInput = (Read-Host "Enter the prefix length (0-128, default: 64)").Trim()
            $v6Prefix = if ($prefixInput) { Get-IPv6PrefixLength -Text $prefixInput } else { 64 }
            if ($null -eq $v6Prefix) { Write-Host "Use a prefix length from 0 to 128, such as 64 or /48." -ForegroundColor Red }
        }
        if ($null -eq $v6Prefix) { Write-Host "Maximum attempts reached. Returning to main menu." -ForegroundColor Yellow; return }
        Write-IPv6SubnetDetails -IPAddress $IPAddress -PrefixLength $v6Prefix
        Write-Host ""
        Write-Host ("="*70) -ForegroundColor Cyan
        return
    }

    if ($CIDR -ne 0) {
        if ($CIDR -lt 8 -or $CIDR -gt 32) {
            Write-Host "Invalid CIDR value. CIDR must be between 8 and 32." -ForegroundColor Red
            return
        }
    }
    
    if (-not $SubnetMask -and -not $CIDR) {
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            $maskInput = (Read-Host "Enter Subnet Mask or CIDR (blank to cancel, e.g., 255.255.255.0 or 24 or /24)").Trim()
            if ([string]::IsNullOrWhiteSpace($maskInput)) {
                Write-Host "Subnet calculation cancelled." -ForegroundColor Yellow
                return
            }

            # Parse and validate input
            if ($maskInput -match "^/?([8-9]|[12][0-9]|3[0-2])$") {
                # CIDR notation with or without /
                $CIDR = [int]($maskInput -replace "/", "")
                break
            } elseif ($maskInput -match "^\d+\.\d+\.\d+\.\d+$") {
                # Dotted decimal subnet mask
                if (Test-ValidSubnetMask -SubnetInput $maskInput) {
                    $SubnetMask = $maskInput
                    break
                } else {
                    Write-Host "Invalid subnet mask. Please enter a valid subnet mask (e.g., 255.255.255.0)." -ForegroundColor Red
                }
            } else {
                Write-Host "Invalid format. Please enter a subnet mask (255.255.255.0) or CIDR notation (24 or /24)." -ForegroundColor Red
            }

            if ($attempt -eq 3) {
                Write-Host "Maximum attempts reached. Returning to main menu." -ForegroundColor Yellow
                return
            }
        }
    }
    
    # Validate CIDR if provided
    if ($CIDR) {
        if ($CIDR -lt 8 -or $CIDR -gt 32) {
            Write-Host "Invalid CIDR value. CIDR must be between 8 and 32." -ForegroundColor Red
            return
        }
    }
    
    # Convert between CIDR and subnet mask if needed
    if ($CIDR -and -not $SubnetMask) {
        try {
            if ($CIDR -lt 8 -or $CIDR -gt 32) {
                Write-Host "Invalid CIDR value. CIDR must be between 8 and 32." -ForegroundColor Red
                return
            }
            $SubnetMask = ConvertTo-SubnetMask -CIDR $CIDR
        } catch {
            Write-Host "Error converting CIDR to subnet mask: $_" -ForegroundColor Red
            return
        }
    } elseif ($SubnetMask -and -not $CIDR) {
        try {
            if (-not (Test-ValidSubnetMask -SubnetInput $SubnetMask)) {
                Write-Host "Invalid subnet mask format. Please enter a valid subnet mask." -ForegroundColor Red
                return
            }
            $CIDR = ConvertTo-CIDR -SubnetMask $SubnetMask
        } catch {
            Write-Host "Error converting subnet mask to CIDR: $_" -ForegroundColor Red
            return
        }
    }
    
    # Calculate network information
    try {
        $ipBinary = ConvertTo-Binary -IPAddress $IPAddress
        $maskBinary = ConvertTo-Binary -IPAddress $SubnetMask
        
        # Calculate network address (IP AND Mask)
        $networkBinary = ""
        for ($i = 0; $i -lt 32; $i++) {
            if ($ipBinary[$i] -eq '1' -and $maskBinary[$i] -eq '1') {
                $networkBinary += '1'
            } else {
                $networkBinary += '0'
            }
        }
        $networkAddress = ConvertFrom-Binary -Binary $networkBinary
        
        # Calculate broadcast address (Network OR NOT Mask)
        $broadcastBinary = ""
        for ($i = 0; $i -lt 32; $i++) {
            if ($maskBinary[$i] -eq '0') {
                $broadcastBinary += '1'
            } else {
                $broadcastBinary += $networkBinary[$i]
            }
        }
        $broadcastAddress = ConvertFrom-Binary -Binary $broadcastBinary
        
        # Calculate wildcard mask (bitwise NOT of subnet mask)
        $wildcardBinary = $maskBinary -replace '1', 'X' -replace '0', '1' -replace 'X', '0'
        $wildcardMask = ConvertFrom-Binary -Binary $wildcardBinary
        
        # Calculate total hosts
        $hostBits = 32 - $CIDR
        $totalHosts = [Math]::Pow(2, $hostBits)
        $usableHosts = if ($CIDR -eq 32) { 1 } elseif ($CIDR -eq 31) { 2 } else { $totalHosts - 2 }

        # Calculate first and last usable IP
        if ($CIDR -eq 32) {
            $firstUsableIP = $IPAddress
            $lastUsableIP = $IPAddress
        } elseif ($CIDR -eq 31) {
            $firstUsableIP = $networkAddress
            $lastUsableIP = $broadcastAddress
        } else {
            $firstIPOctets = $networkAddress -split '\.'
            $firstIPOctets[3] = [string]([int]$firstIPOctets[3] + 1)
            $firstUsableIP = $firstIPOctets -join '.'

            $lastIPOctets = $broadcastAddress -split '\.'
            $lastIPOctets[3] = [string]([int]$lastIPOctets[3] - 1)
            $lastUsableIP = $lastIPOctets -join '.'
        }
        
        # Determine network class
        $firstOctet = [int]($IPAddress -split '\.')[0]
        $networkClass = if ($firstOctet -ge 1 -and $firstOctet -le 126) { "A" }
                       elseif ($firstOctet -ge 128 -and $firstOctet -le 191) { "B" }
                       elseif ($firstOctet -ge 192 -and $firstOctet -le 223) { "C" }
                       elseif ($firstOctet -ge 224 -and $firstOctet -le 239) { "D (Multicast)" }
                       elseif ($firstOctet -ge 240 -and $firstOctet -le 255) { "E (Reserved)" }
                       else { "Invalid" }
        
        # Check if private IP
        $isPrivate = ($IPAddress -match '^10\.') -or 
                     ($IPAddress -match '^172\.(1[6-9]|2[0-9]|3[0-1])\.') -or 
                     ($IPAddress -match '^192\.168\.')
        
        # Display results
        Write-Host "Network Information:" -ForegroundColor Green
        Write-Host ("-"*70) -ForegroundColor Gray
        Write-Host ("IP Address:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$IPAddress" -ForegroundColor White
        Write-Host ("Subnet Mask:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$SubnetMask" -ForegroundColor White
        Write-Host ("CIDR Notation:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "/$CIDR" -ForegroundColor White
        Write-Host ("Wildcard Mask:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$wildcardMask" -ForegroundColor White
        Write-Host ""
        
        Write-Host ("Network Address:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$networkAddress" -ForegroundColor Cyan
        Write-Host ("Broadcast Address:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$broadcastAddress" -ForegroundColor Cyan
        Write-Host ("First Usable IP:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$firstUsableIP" -ForegroundColor White
        Write-Host ("Last Usable IP:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$lastUsableIP" -ForegroundColor White
        Write-Host ""
        
        Write-Host ("Total Hosts:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$totalHosts" -ForegroundColor White
        Write-Host ("Usable Hosts:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$usableHosts" -ForegroundColor White
        Write-Host ""
        
        Write-Host ("Network Class:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$networkClass" -ForegroundColor White
        Write-Host ("IP Type:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        if ($isPrivate) {
            Write-Host "Private" -ForegroundColor Green
        } else {
            Write-Host "Public" -ForegroundColor Cyan
        }
        Write-Host ""
        
        # Binary representation section
        Write-Host "Binary Representation:" -ForegroundColor Green
        Write-Host ("-"*70) -ForegroundColor Gray
        Write-Host ("IP Address:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$($ipBinary.Substring(0,8)).$($ipBinary.Substring(8,8)).$($ipBinary.Substring(16,8)).$($ipBinary.Substring(24,8))" -ForegroundColor Gray
        Write-Host ("Subnet Mask:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$($maskBinary.Substring(0,8)).$($maskBinary.Substring(8,8)).$($maskBinary.Substring(16,8)).$($maskBinary.Substring(24,8))" -ForegroundColor Gray
        Write-Host ("Network Address:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$($networkBinary.Substring(0,8)).$($networkBinary.Substring(8,8)).$($networkBinary.Substring(16,8)).$($networkBinary.Substring(24,8))" -ForegroundColor Gray
        Write-Host ""
        
        # Subnetting guide
        if ($CIDR -lt 30) {
            Write-Host "Quick Subnetting Reference:" -ForegroundColor Green
            Write-Host ("-"*70) -ForegroundColor Gray
            Write-Host "To create smaller subnets, increase CIDR (fewer hosts per subnet)" -ForegroundColor White
            Write-Host "Examples for this network:" -ForegroundColor Yellow
            
            $suggestions = @(
                @{ CIDR = $CIDR + 1; Desc = "Split into 2 subnets" },
                @{ CIDR = $CIDR + 2; Desc = "Split into 4 subnets" },
                @{ CIDR = $CIDR + 3; Desc = "Split into 8 subnets" }
            )
            
            foreach ($suggestion in $suggestions) {
                if ($suggestion.CIDR -le 30) {
                    $newHosts = [Math]::Pow(2, (32 - $suggestion.CIDR)) - 2
                    Write-Host "  /$($suggestion.CIDR) - $($suggestion.Desc) with $newHosts usable hosts each" -ForegroundColor White
                }
            }
        }
        
        Write-Host ""
        Write-Host ("="*70) -ForegroundColor Cyan
        
        Write-LogMessage -Message "Subnet calculation performed: $IPAddress/$CIDR" -Level "INFO"
        
    } catch {
        Write-Host "Error during subnet calculation: $_" -ForegroundColor Red
        Write-LogMessage -Message "Error during subnet calculation: $_" -Level "ERROR"
    }
}

function Get-DnsServerPresets {
    <# .SYNOPSIS
        Well-known public DNS services, to fill in DNS servers quickly: Name, IPv4 and IPv6 (two
        servers each). Choosing one sends nothing anywhere; it only fills in the fields. Pure function.
    #>
    return @(
        [pscustomobject]@{ Name = 'Cloudflare'; IPv4 = @('1.1.1.1', '1.0.0.1'); IPv6 = @('2606:4700:4700::1111', '2606:4700:4700::1001') },
        [pscustomobject]@{ Name = 'Google'; IPv4 = @('8.8.8.8', '8.8.4.4'); IPv6 = @('2001:4860:4860::8888', '2001:4860:4860::8844') },
        [pscustomobject]@{ Name = 'Quad9'; IPv4 = @('9.9.9.9', '149.112.112.112'); IPv6 = @('2620:fe::fe', '2620:fe::9') },
        [pscustomobject]@{ Name = 'OpenDNS'; IPv4 = @('208.67.222.222', '208.67.220.220'); IPv6 = @('2620:119:35::35', '2620:119:53::53') }
    )
}

function Get-DnsServerPreset {
    <# .SYNOPSIS
        The DNS service with this name (any case, see Get-DnsServerPresets), or $null. Pure function.
    #>
    param ([string]$Name)
    $wanted = ([string]$Name).Trim()
    if (-not $wanted) { return $null }
    return @(Get-DnsServerPresets | Where-Object { $_.Name -ieq $wanted })[0]
}

function Get-DnsServerPresetNames {
    <# .SYNOPSIS
        The names of the DNS services in lower case, for console prompts. Pure function.
    #>
    return ((Get-DnsServerPresets | ForEach-Object { $_.Name.ToLowerInvariant() }) -join ', ')
}
#endregion

#region IPv6 validation and math

function Test-ValidIPv6Address {
    <# .SYNOPSIS
        Whether a text is an IPv6 address, with or without a %zone (as in fe80::1%12). Pure function.
    #>
    param ([string]$IPAddress)
    if ([string]::IsNullOrWhiteSpace($IPAddress) -or $IPAddress.Trim() -notmatch ':') { return $false }
    $parsed = $null
    return ([System.Net.IPAddress]::TryParse($IPAddress.Trim(), [ref]$parsed) -and $parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6)
}

function Get-IPv6PrefixLength {
    <# .SYNOPSIS
        An IPv6 prefix length from text such as 64 or /64, or $null. Pure function.
    #>
    param ([string]$Text)
    $value = 0
    if ([int]::TryParse(([string]$Text).Trim().TrimStart('/'), [ref]$value) -and $value -ge 0 -and $value -le 128) { return $value }
    return $null
}

function Get-IPv6NetworkDetails {
    <#
    .SYNOPSIS
        The network of an IPv6 address: Network, Last, Expanded, AddressCount, Subnets64 (how many
        /64 networks fit, for a prefix of 64 or shorter) and Type. Pure function.
    #>
    param (
        [Parameter(Mandatory=$true)][string]$IPAddress,
        [Parameter(Mandatory=$true)][ValidateRange(0,128)][int]$PrefixLength
    )
    $address = [System.Net.IPAddress]::Parse(($IPAddress.Trim() -split '%')[0])
    if ($address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) { throw "Not an IPv6 address: $IPAddress" }
    $bytes = $address.GetAddressBytes()
    $network = New-Object byte[] 16
    $last = New-Object byte[] 16
    for ($i = 0; $i -lt 16; $i++) {
        $bits = [Math]::Max(0, [Math]::Min(8, $PrefixLength - 8 * $i))
        $mask = (0xFF -shl (8 - $bits)) -band 0xFF
        $network[$i] = [byte]($bytes[$i] -band $mask)
        $last[$i] = [byte]($network[$i] -bor ((-bnot $mask) -band 0xFF))
    }
    $hextets = for ($i = 0; $i -lt 16; $i += 2) { '{0:x4}' -f (([int]$bytes[$i] -shl 8) -bor [int]$bytes[$i + 1]) }
    $hex = ($hextets -join '')
    $type = if ($hex -eq ('0' * 32)) { 'Unspecified' }
        elseif ($hex -eq ('0' * 31 + '1')) { 'Loopback' }
        elseif ($hex.StartsWith('00000000000000000000ffff')) { 'IPv4-mapped' }
        elseif ($bytes[0] -eq 0xFF) { 'Multicast' }
        elseif ($bytes[0] -eq 0xFE -and ($bytes[1] -band 0xC0) -eq 0x80) { 'Link-local' }
        elseif (($bytes[0] -band 0xFE) -eq 0xFC) { 'Unique local (private)' }
        elseif ($hex.StartsWith('20010db8')) { 'Documentation (example addresses)' }
        elseif ($hex.StartsWith('20010000')) { 'Teredo' }
        elseif ($hex.StartsWith('2002')) { '6to4' }
        elseif (($bytes[0] -band 0xE0) -eq 0x20) { 'Global unicast (public)' }
        else { 'Reserved' }
    return [pscustomobject]@{
        Address = $address.ToString()
        Expanded = $hextets -join ':'
        PrefixLength = $PrefixLength
        Network = ([System.Net.IPAddress]::new($network)).ToString()
        Last = ([System.Net.IPAddress]::new($last)).ToString()
        AddressCount = [System.Numerics.BigInteger]::Pow(2, 128 - $PrefixLength)
        Subnets64 = if ($PrefixLength -le 64) { [System.Numerics.BigInteger]::Pow(2, 64 - $PrefixLength) } else { $null }
        Type = $type
    }
}

function Write-IPv6SubnetDetails {
    <# .SYNOPSIS
        Prints the IPv6 subnet calculation, for the console and the window's tool alike.
    #>
    param ([Parameter(Mandatory=$true)][string]$IPAddress, [Parameter(Mandatory=$true)][int]$PrefixLength)
    $details = Get-IPv6NetworkDetails -IPAddress $IPAddress -PrefixLength $PrefixLength
    Write-Host "$($details.Address)/$PrefixLength" -ForegroundColor Cyan
    Write-Host ("Network          {0}/{1}" -f $details.Network, $PrefixLength)
    Write-Host ("Full address     {0}" -f $details.Expanded)
    Write-Host ("First address    {0}" -f $details.Network)
    Write-Host ("Last address     {0}" -f $details.Last)
    Write-Host ("Addresses        {0} (2^{1})" -f $details.AddressCount.ToString('N0'), (128 - $PrefixLength))
    if ($null -ne $details.Subnets64 -and $PrefixLength -lt 64) { Write-Host ("/64 networks     {0}" -f $details.Subnets64.ToString('N0')) }
    Write-Host ("Address type     {0}" -f $details.Type)
    if ($PrefixLength -ne 64 -and $PrefixLength -lt 127 -and $details.Type -notin @('Loopback', 'Multicast')) {
        Write-Host "A network with devices is almost always a /64: automatic addresses (SLAAC) need it." -ForegroundColor Gray
    }
    Write-Host "IPv6 has no broadcast address, so every address in the range can be used." -ForegroundColor Gray
    Write-LogMessage -Message "IPv6 subnet calculation: $($details.Network)/$PrefixLength" -Level "INFO"
}

function Test-IPv6StaticInput {
    <#
    .SYNOPSIS
        Checks static IPv6 settings as Set-StaticIPv6 will. Returns Errors (field to message),
        Warnings (to confirm before applying), Values (addresses in their short form,
        PrefixLength as a number) and IsValid. Pure function apart from the validators.
    .DESCRIPTION
        The prefix length defaults to 64. The gateway is optional and must be a link-local address
        (what routers announce) or an address inside the prefix. DNS servers are optional, because
        IPv4 DNS servers answer IPv6 (AAAA) lookups too.
    #>
    param ([string]$IPAddress, [string]$PrefixLength, [string]$Gateway, [string]$PrimaryDNS, [string]$SecondaryDNS)
    $errors = [ordered]@{}
    $warnings = @()
    $values = @{
        IPAddress = ([string]$IPAddress).Trim()
        PrefixLength = ([string]$PrefixLength).Trim()
        Gateway = ([string]$Gateway).Trim()
        PrimaryDNS = ([string]$PrimaryDNS).Trim()
        SecondaryDNS = ([string]$SecondaryDNS).Trim()
    }
    $refused = @{
        'Unspecified' = 'This is the unspecified address (::).'
        'Loopback' = 'This is the loopback address (::1).'
        'IPv4-mapped' = 'This is an IPv4 address written as IPv6. Use static IPv4 for it.'
        'Multicast' = 'This is a multicast address, which a device cannot use as its own.'
        'Link-local' = 'Windows makes the link-local address (fe80::) itself. Use a global or unique local (fd00::/8) address.'
        'Teredo' = 'Teredo addresses come from a tunnel and cannot be set by hand.'
        'Reserved' = 'This range is reserved. Use a global or unique local (fd00::/8) address.'
    }
    if (-not $values.IPAddress) { $errors.IPAddress = 'Enter an IPv6 address.' }
    elseif ($values.IPAddress -match '[%/]' -or -not (Test-ValidIPv6Address -IPAddress $values.IPAddress)) {
        $errors.IPAddress = 'This is not an IPv6 address. Enter the prefix length in its own field.'
    } else {
        $type = (Get-IPv6NetworkDetails -IPAddress $values.IPAddress -PrefixLength 128).Type
        if ($refused.ContainsKey($type)) { $errors.IPAddress = $refused[$type] }
        else { $values.IPAddress = ([System.Net.IPAddress]::Parse($values.IPAddress)).ToString() }
    }
    $prefix = if ($values.PrefixLength) { Get-IPv6PrefixLength -Text $values.PrefixLength } else { 64 }
    if ($null -eq $prefix -or $prefix -lt 1) { $errors.PrefixLength = 'Use a prefix length from 1 to 128, usually 64.' }
    else { $values.PrefixLength = [int]$prefix }

    if ($values.Gateway) {
        $gatewayText = ($values.Gateway -split '%')[0]
        if (-not (Test-ValidIPv6Address -IPAddress $gatewayText)) { $errors.Gateway = 'This is not an IPv6 address.' }
        else {
            $gatewayType = (Get-IPv6NetworkDetails -IPAddress $gatewayText -PrefixLength 128).Type
            $values.Gateway = ([System.Net.IPAddress]::Parse($gatewayText)).ToString()
            if ($gatewayType -in @('Unspecified', 'Loopback', 'Multicast', 'IPv4-mapped')) { $errors.Gateway = 'This address cannot be a gateway.' }
            elseif ($values.Gateway -eq $values.IPAddress) { $errors.Gateway = 'The gateway cannot be this computer''s own address.' }
            elseif ($gatewayType -ne 'Link-local' -and -not $errors.Contains('IPAddress') -and -not $errors.Contains('PrefixLength')) {
                $network = (Get-IPv6NetworkDetails -IPAddress $values.IPAddress -PrefixLength $values.PrefixLength).Network
                if ((Get-IPv6NetworkDetails -IPAddress $values.Gateway -PrefixLength $values.PrefixLength).Network -ne $network) {
                    $errors.Gateway = "The gateway must be in $network/$($values.PrefixLength) or a link-local address (fe80::)."
                }
            }
        }
    }
    foreach ($field in @('PrimaryDNS', 'SecondaryDNS')) {
        if (-not $values[$field]) { continue }
        if ($values[$field] -match '%' -or -not (Test-ValidIPv6Address -IPAddress $values[$field]) -or -not (Test-ValidDnsServerAddress -Address $values[$field])) {
            $errors[$field] = 'This is not a usable IPv6 address.'
        } else { $values[$field] = ([System.Net.IPAddress]::Parse($values[$field])).ToString() }
    }
    if ($values.SecondaryDNS -and -not $values.PrimaryDNS -and -not $errors.Contains('SecondaryDNS')) {
        $values.PrimaryDNS = $values.SecondaryDNS
        $values.SecondaryDNS = ''
    }

    if (-not $errors.Contains('IPAddress') -and -not $errors.Contains('PrefixLength')) {
        $details = Get-IPv6NetworkDetails -IPAddress $values.IPAddress -PrefixLength $values.PrefixLength
        if ($values.PrefixLength -lt 127 -and $details.Network -eq $values.IPAddress) {
            $warnings += "$($values.IPAddress) is the first address of $($details.Network)/$($values.PrefixLength), which routers answer to (subnet-router anycast)."
        }
        if ($values.PrefixLength -ne 64 -and $values.PrefixLength -lt 127) {
            $warnings += "The prefix is /$($values.PrefixLength). A network with devices almost always uses /64."
        }
    }
    return [pscustomobject]@{ Errors = $errors; Warnings = $warnings; Values = $values; IsValid = ($errors.Count -eq 0) }
}

function Test-ProfileIPv6Input {
    <#
    .SYNOPSIS
        Checks the optional IPv6 part of a profile. Errors and Values use the profile's field names
        (IPv6Address, IPv6PrefixLength, IPv6Gateway, IPv6PrimaryDNS, IPv6SecondaryDNS). Without an
        address the profile leaves IPv6 alone and all values are empty. Pure function apart from
        the validators.
    #>
    param ([string]$IPv6Address, [string]$IPv6PrefixLength, [string]$IPv6Gateway, [string]$IPv6PrimaryDNS, [string]$IPv6SecondaryDNS)
    $names = [ordered]@{ IPAddress = 'IPv6Address'; PrefixLength = 'IPv6PrefixLength'; Gateway = 'IPv6Gateway'; PrimaryDNS = 'IPv6PrimaryDNS'; SecondaryDNS = 'IPv6SecondaryDNS' }
    $errors = [ordered]@{}
    $values = @{ IPv6Address = ''; IPv6PrefixLength = ''; IPv6Gateway = ''; IPv6PrimaryDNS = ''; IPv6SecondaryDNS = '' }
    if ([string]::IsNullOrWhiteSpace($IPv6Address)) {
        if (@($IPv6Gateway, $IPv6PrimaryDNS, $IPv6SecondaryDNS | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count) {
            $errors.IPv6Address = 'Enter an IPv6 address, or clear the other IPv6 fields.'
        }
        return [pscustomobject]@{ Errors = $errors; Values = $values; IsValid = ($errors.Count -eq 0); HasIPv6 = $false }
    }
    $check = Test-IPv6StaticInput -IPAddress $IPv6Address -PrefixLength $IPv6PrefixLength -Gateway $IPv6Gateway -PrimaryDNS $IPv6PrimaryDNS -SecondaryDNS $IPv6SecondaryDNS
    foreach ($field in $names.Keys) {
        if ($check.Errors.Contains($field)) { $errors[$names[$field]] = $check.Errors[$field] }
        $values[$names[$field]] = [string]$check.Values[$field]
    }
    return [pscustomobject]@{ Errors = $errors; Values = $values; IsValid = ($errors.Count -eq 0); HasIPv6 = $true }
}
#endregion

#region IPv4 store operations, backup and recovery

function Test-IPConflict {
    <#
    .SYNOPSIS
        Checks local ownership and exact IPv4 neighbors on the selected interface.
        A negative probe is advisory; Windows DAD is checked during address application.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory=$true)][string]$IPAddress,
        [Parameter(Mandatory=$true)][string]$InterfaceName
    )
    try {
        $adapter = Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ErrorAction Stop
        $local = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object IPAddress -eq $IPAddress)
        if ($local | Where-Object { $_.InterfaceIndex -ne $adapter.ifIndex -or $_.AddressState -eq 'Duplicate' }) {
            Write-Host '    [!] Address belongs to another local interface or is marked Duplicate' -ForegroundColor Yellow
            return $true
        }
        if ($local) { return $false }
        # A regular ping may populate the neighbor cache. It is not a gratuitous ARP probe,
        # and a response through another interface is not evidence on this interface.
        $ping = New-Object System.Net.NetworkInformation.Ping
        try { $null = $ping.Send($IPAddress, 500) } finally { $ping.Dispose() }
        $neighbors = @(Get-NetNeighbor -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.IPAddress -eq $IPAddress -and $_.State -in @('Reachable', 'Stale', 'Delay', 'Probe', 'Permanent') -and
                $_.LinkLayerAddress -and $_.LinkLayerAddress -notmatch '^(00[-:]?){5}00$|^(FF[-:]?){5}FF$' })
        if ($neighbors) {
            Write-Host "    [!] Possible conflict: neighbor $($neighbors[0].LinkLayerAddress) on $InterfaceName" -ForegroundColor Yellow
            Write-LogMessage -Message "Possible IP conflict for $IPAddress on ${InterfaceName}: $($neighbors[0].LinkLayerAddress)" -Level 'WARN'
            return $true
        }
        Write-Host '    No conflict observed; Windows will also perform duplicate-address detection.' -ForegroundColor Gray
        return $false
    } catch {
        Write-Host '    Conflict probe inconclusive; Windows duplicate-address detection will be checked.' -ForegroundColor Yellow
        Write-LogMessage -Message "Conflict probe inconclusive for ${IPAddress}: $_" -Level 'WARN'
        return $false
    }
}

function Get-IPv4StoreState {
    [CmdletBinding()]
    param ([string]$InterfaceName, [ValidateSet('Address', 'Route')][string]$Kind, [string]$PolicyStore = 'ActiveStore',
        [ValidateSet('IPv4', 'IPv6')][string]$AddressFamily = 'IPv4')
    # CIM reports an empty filtered store as ObjectNotFound. Other read failures must abort.
    # This and the IPv4 helpers below also take -AddressFamily IPv6, for the IPv6 settings.
    $queryErrors = @()
    $parameters = @{ InterfaceAlias = $InterfaceName; AddressFamily = $AddressFamily; PolicyStore = $PolicyStore; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'queryErrors' }
    $result = if ($Kind -eq 'Address') { @(Get-NetIPAddress @parameters) } else { @(Get-NetRoute @parameters) }
    foreach ($queryError in $queryErrors) {
        if ($queryError.CategoryInfo.Category -ne 'ObjectNotFound') { throw $queryError }
    }
    return $result
}

function Backup-NetworkConfiguration {
    <#
    .SYNOPSIS
        Creates a backup snapshot of network configuration.
    
    .PARAMETER InterfaceName
        The network interface to backup.

    .PARAMETER IncludeIPv6
        Also records the IPv6 settings (see Get-IPv6ConfigurationSnapshot) under the IPv6 key,
        for Restore-IPv6Configuration. The backup fails when they cannot be read.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory=$true)]
        [string]$InterfaceName,

        [switch]$IncludeIPv6
    )
    
    try {
        $adapter = Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ErrorAction Stop
        $dnsRegistryPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\' + ([guid]$adapter.InterfaceGuid).ToString('B')
        $dnsOverride = (Get-ItemProperty -LiteralPath $dnsRegistryPath -ErrorAction Stop).NameServer
        # An IPv6 change also works on an adapter whose IPv4 is turned off; the IPv4 part is then empty.
        $ipv4Bound = $true
        if ($IncludeIPv6) {
            $ipv4Binding = @(Get-NetAdapterBinding -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ComponentID 'ms_tcpip' -ErrorAction Stop)
            $ipv4Bound = $ipv4Binding.Count -eq 0 -or [bool]$ipv4Binding[0].Enabled
        }
        $backup = @{
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            Interface = $InterfaceName
            IPv4Address = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address)
            PersistentAddresses = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore PersistentStore)
            IPv4Routes = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Route)
            PersistentRoutes = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Route -PolicyStore PersistentStore)
            DNSServers = if ($ipv4Bound) { @((Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses) } else { @() }
            DHCPEnabled = if ($ipv4Bound) { (Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction Stop).Dhcp } else { 'IPv4 off' }
            DNSAutomatic = [string]::IsNullOrWhiteSpace($dnsOverride)
        }
        if ($ipv4Bound -and $backup.DHCPEnabled -notin @('Enabled', 'Disabled')) { throw 'Could not determine the original DHCP state' }
        if ($IncludeIPv6) { $backup.IPv6 = Get-IPv6ConfigurationSnapshot -InterfaceName $InterfaceName -InterfaceGuid $adapter.InterfaceGuid }

        try {
            $safeInterfaceName = $InterfaceName -replace '[\\/:*?"<>|]', '_'
            $backupPath = New-ManagedBackupPath -BaseName "network_$safeInterfaceName" -Extension "json"
            $backupFile = [ordered]@{
                FormatVersion = 2
                ScriptVersion = $script:ScriptVersion
                Timestamp = $backup.Timestamp
                Interface = $backup.Interface
                DHCPEnabled = [string]$backup.DHCPEnabled
                DNSServers = @($backup.DNSServers)
                DNSAutomatic = $backup.DNSAutomatic
                PersistentAddresses = @($backup.PersistentAddresses | Select-Object IPAddress, PrefixLength, SkipAsSource)
                PersistentRoutes = @($backup.PersistentRoutes | Select-Object DestinationPrefix, NextHop, RouteMetric, Protocol)
                IPv4Addresses = @(
                    $backup.IPv4Address | ForEach-Object {
                        [ordered]@{
                            IPAddress = $_.IPAddress
                            PrefixLength = $_.PrefixLength
                            PrefixOrigin = [string]$_.PrefixOrigin
                            SuffixOrigin = [string]$_.SuffixOrigin
                            AddressState = [string]$_.AddressState
                            SkipAsSource = $_.SkipAsSource
                        }
                    }
                )
                IPv4Routes = @(
                    $backup.IPv4Routes | ForEach-Object {
                        [ordered]@{
                            DestinationPrefix = $_.DestinationPrefix
                            NextHop = $_.NextHop
                            RouteMetric = $_.RouteMetric
                            Protocol = [string]$_.Protocol
                        }
                    }
                )
            }
            if ($backup.IPv6) { $backupFile.IPv6 = $backup.IPv6 }
            $backupFile | ConvertTo-Json -Depth 5 | Set-Content -Path $backupPath -Encoding UTF8 -ErrorAction Stop
            $backup.BackupPath = $backupPath
            Invoke-BackupRetention -Filter "network_$safeInterfaceName`_*.json"
        } catch {
            Write-LogMessage -Message "Could not write managed network backup for ${InterfaceName}: $_" -Level "WARN"
        }
        
        Write-LogMessage -Message "Network configuration backup created for $InterfaceName" -Level "INFO"
        return $backup
    } catch {
        Write-LogMessage -Message "Failed to backup network configuration: $_" -Level "ERROR"
        return $null
    }
}

function Show-IPv4ConfigurationSummary {
    param (
        [Parameter(Mandatory=$true)]
        [string]$InterfaceName,

        [object]$IPConfig = $null,

        [object]$IPv4Address = $null,

        [string]$DHCPStatus = $null
    )

    if (-not $IPConfig) {
        $IPConfig = Get-NetIPConfiguration -InterfaceAlias $InterfaceName -ErrorAction SilentlyContinue
    }

    if (-not $IPv4Address -and $IPConfig -and $IPConfig.IPv4Address) {
        $IPv4Address = if ($IPConfig.IPv4Address -is [array]) {
            $IPConfig.IPv4Address | Select-Object -First 1
        } else {
            $IPConfig.IPv4Address
        }
    }

    if (-not $DHCPStatus) {
        $DHCPStatus = (Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp
    }

    Write-Host "`nCurrent IP configuration for interface: $InterfaceName" -ForegroundColor Cyan

    if ($IPv4Address -and $IPv4Address.IPAddress) {
        Write-Host "IP Address: $($IPv4Address.IPAddress)" -ForegroundColor White
        Write-Host "Subnet Mask: /$($IPv4Address.PrefixLength)" -ForegroundColor White
    } else {
        Write-Host "IP Address: (not configured)" -ForegroundColor DarkYellow
        Write-Host "Subnet Mask: (not configured)" -ForegroundColor DarkYellow
    }

    if ($IPConfig -and $IPConfig.IPv4DefaultGateway) {
        Write-Host "Default Gateway: $($IPConfig.IPv4DefaultGateway.NextHop)" -ForegroundColor White
    } else {
        Write-Host "Default Gateway: (not set)" -ForegroundColor DarkYellow
    }

    if ($IPConfig -and $IPConfig.DnsServer -and $IPConfig.DnsServer.ServerAddresses) {
        $ipv4DnsServers = $IPConfig.DnsServer.ServerAddresses | Where-Object { $_ -match "^\d+\.\d+\.\d+\.\d+$" }
        if ($ipv4DnsServers) {
            Write-Host "DNS Servers (IPv4): $($ipv4DnsServers -join ', ')" -ForegroundColor White
        } else {
            Write-Host "DNS Servers (IPv4): (none configured)" -ForegroundColor DarkYellow
        }
    } else {
        Write-Host "DNS Servers (IPv4): (none configured)" -ForegroundColor DarkYellow
    }

    if ($DHCPStatus) {
        $dhcpColor = if ($DHCPStatus -eq 'Disabled') { 'White' } else { 'Yellow' }
        Write-Host "DHCP Status: $DHCPStatus" -ForegroundColor $dhcpColor
    }
}

function Remove-IPv4AddressSafe {
    param (
        [Parameter(Mandatory=$true)]
        [string]$InterfaceName,

        [Parameter(Mandatory=$true)]
        [string]$IPAddress,

        [string]$PrefixLength = $null,

        [switch]$Quiet,

        [ValidateSet('IPv4', 'IPv6')][string]$AddressFamily = 'IPv4'
    )

    try {
        foreach ($store in @('PersistentStore', 'ActiveStore')) {
            $existing = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore $store -AddressFamily $AddressFamily | Where-Object IPAddress -eq $IPAddress)
            if ($existing) {
                Remove-NetIPAddress -IPAddress $IPAddress -InterfaceAlias $InterfaceName -AddressFamily $AddressFamily -PolicyStore $store -Confirm:$false -ErrorAction Stop
            }
            if (Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore $store -AddressFamily $AddressFamily | Where-Object IPAddress -eq $IPAddress) {
                throw "Address removal did not verify in $store"
            }
        }
        if (-not $Quiet) {
            $suffix = if ($PrefixLength) { "/$PrefixLength" } else { "" }
            Write-LogMessage -Message "Removed $AddressFamily address from ${InterfaceName}: $IPAddress$suffix" -Level "DEBUG"
        }
        return $true
    } catch {
        if (-not $Quiet) {
            Write-LogMessage -Message "Warning: Could not remove $AddressFamily address $IPAddress from ${InterfaceName}: $_" -Level "WARN"
        }
        return $false
    }
}

function Set-IPv4DefaultGatewaySafe {
    param (
        [Parameter(Mandatory=$true)]
        [string]$InterfaceName,

        [string]$Gateway,

        [ValidateSet('IPv4', 'IPv6')][string]$AddressFamily = 'IPv4'
    )

    try {
        $default = if ($AddressFamily -eq 'IPv6') { '::/0' } else { '0.0.0.0/0' }
        # Routes belong to an interface and store. Never inspect/remove another adapter's routes.
        foreach ($store in @('PersistentStore', 'ActiveStore')) {
            $routes = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Route -PolicyStore $store -AddressFamily $AddressFamily |
                Where-Object DestinationPrefix -eq $default)
            # A learned route (DHCP, or an IPv6 router advertisement) is not a static gateway.
            $setRoutes = @($routes | Where-Object { if ($AddressFamily -eq 'IPv6') { $_.Protocol -eq 'NetMgmt' } else { $_.Protocol -ne 'Dhcp' } })
            foreach ($route in $routes) {
                if (-not $Gateway -or $route.NextHop -ne $Gateway -or $setRoutes -notcontains $route) {
                    Remove-NetRoute -InterfaceAlias $InterfaceName -AddressFamily $AddressFamily -DestinationPrefix $default -NextHop $route.NextHop -PolicyStore $store -Confirm:$false -ErrorAction Stop
                }
            }
            if ($Gateway -and -not ($setRoutes | Where-Object NextHop -eq $Gateway)) {
                $routeParameters = @{ InterfaceAlias = $InterfaceName; AddressFamily = $AddressFamily; DestinationPrefix = $default; NextHop = $Gateway; ErrorAction = 'Stop' }
                if ($store -eq 'PersistentStore') {
                    # New-NetRoute cannot create directly in PersistentStore. Omit
                    # PolicyStore to create both stores, clearing any active collision.
                    $activeMatch = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Route -AddressFamily $AddressFamily |
                        Where-Object { $_.DestinationPrefix -eq $default -and $_.NextHop -eq $Gateway })
                    if ($activeMatch) {
                        Remove-NetRoute -InterfaceAlias $InterfaceName -AddressFamily $AddressFamily -DestinationPrefix $default -NextHop $Gateway -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop
                    }
                } else { $routeParameters.PolicyStore = 'ActiveStore' }
                New-NetRoute @routeParameters | Out-Null
            }
            $verifiedRoutes = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Route -PolicyStore $store -AddressFamily $AddressFamily | Where-Object DestinationPrefix -eq $default)
            if (($Gateway -and -not ($verifiedRoutes | Where-Object NextHop -eq $Gateway)) -or
                ($verifiedRoutes | Where-Object { -not $Gateway -or $_.NextHop -ne $Gateway })) {
                throw "Default route verification failed in $store"
            }
        }
        Write-LogMessage -Message "Updated gateway to $Gateway" -Level "INFO"
        return $true
    } catch {
        Write-Host "  [ERROR] Gateway $Gateway on $InterfaceName ($store): $($_.Exception.Message)" -ForegroundColor Red
        Write-LogMessage -Message "Warning: Could not update gateway $Gateway on $InterfaceName in ${store}: $_" -Level "WARN"
        return $false
    }
}

function Set-IPv4DnsServersSafe {
    param (
        [Parameter(Mandatory=$true)]
        [string]$InterfaceName,

        [Parameter(Mandatory=$true)]
        [string[]]$DNSServers,

        [ValidateSet('IPv4', 'IPv6')][string]$AddressFamily = 'IPv4'
    )

    try {
        Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -AddressFamily $AddressFamily -ErrorAction Stop |
            Set-DnsClientServerAddress -ServerAddresses $DNSServers -ErrorAction Stop
        Start-Sleep -Milliseconds 500
        $verifyDNS = (Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -AddressFamily $AddressFamily -ErrorAction SilentlyContinue).ServerAddresses
        if (($verifyDNS -join ',') -ne ($DNSServers -join ',')) { return $false }

        return $true
    } catch {
        Write-LogMessage -Message "Attempt to set DNS failed: $_" -Level "WARN"
        return $false
    }
}

function Reset-IPv4DnsServersSafe {
    param (
        [Parameter(Mandatory=$true)]
        [string]$InterfaceName,

        [switch]$Quiet,

        [ValidateSet('IPv4', 'IPv6')][string]$AddressFamily = 'IPv4'
    )

    try {
        Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -AddressFamily $AddressFamily -ErrorAction Stop |
            Set-DnsClientServerAddress -ResetServerAddresses -ErrorAction Stop
        if (-not $Quiet) {
            Write-LogMessage -Message "Reset $AddressFamily DNS server addresses for $InterfaceName" -Level "DEBUG"
        }
        return $true
    } catch {
        if (-not $Quiet) {
            Write-LogMessage -Message "Could not reset $AddressFamily DNS server addresses for ${InterfaceName}: $_" -Level "WARN"
        }
        return $false
    }
}

function Wait-IPv4AddressReady {
    param ([string]$InterfaceName, [string]$IPAddress, [int]$PrefixLength, [int]$TimeoutSeconds = 15,
        [ValidateSet('IPv4', 'IPv6')][string]$AddressFamily = 'IPv4')
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $address = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -AddressFamily $AddressFamily |
            Where-Object { $_.IPAddress -eq $IPAddress -and $_.PrefixLength -eq $PrefixLength })
        if ($address | Where-Object AddressState -eq 'Duplicate') { throw "Windows detected a duplicate address: $IPAddress" }
        if ($address | Where-Object AddressState -eq 'Preferred') { return }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)
    throw "Address $IPAddress/$PrefixLength did not become Preferred within $TimeoutSeconds seconds"
}

function Invoke-InterfaceDHCPRenewal {
    <#
    .SYNOPSIS
        Renews DHCP on one adapter using the Windows CIM provider and a structured result.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory=$true)][string]$InterfaceName,
        [ValidateRange(1,120)][int]$OperationTimeoutSeconds = 20
    )
    $adapter = Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ErrorAction Stop
    $interfaceIndex = [uint32]$adapter.ifIndex
    $configuration = @(Get-CimInstance -Namespace 'root/cimv2' -ClassName Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex = $interfaceIndex" -OperationTimeoutSec $OperationTimeoutSeconds -ErrorAction Stop)
    if ($configuration.Count -ne 1 -or [guid]$configuration[0].SettingID -ne [guid]$adapter.InterfaceGuid) {
        throw "Could not uniquely identify the DHCP configuration for $InterfaceName"
    }
    $result = Invoke-CimMethod -InputObject $configuration[0] -MethodName RenewDHCPLease -OperationTimeoutSec $OperationTimeoutSeconds -ErrorAction Stop
    if ($null -eq $result -or $null -eq $result.ReturnValue) { throw 'DHCP renewal provider did not return a result code' }
    switch ([uint32]$result.ReturnValue) {
        0 { return }
        1 { throw "DHCP renewal for $InterfaceName requires a reboot; a usable lease is not confirmed" }
        default { throw "DHCP renewal failed for $InterfaceName (Windows result $($result.ReturnValue))" }
    }
}

function Restore-NetworkConfiguration {
    param ([Parameter(Mandatory=$true)][hashtable]$Backup)
    $name = $Backup.Interface
    try {
        Set-NetIPInterface -InterfaceAlias $name -AddressFamily IPv4 -Dhcp Disabled -ErrorAction Stop
        if (-not (Set-IPv4DefaultGatewaySafe -InterfaceName $name)) { throw 'Could not clear partial gateway configuration' }
        $partialAddresses = @(@(Get-IPv4StoreState -InterfaceName $name -Kind Address) + @(Get-IPv4StoreState -InterfaceName $name -Kind Address -PolicyStore PersistentStore) | Sort-Object IPAddress -Unique)
        foreach ($address in $partialAddresses) {
            if (-not (Remove-IPv4AddressSafe -InterfaceName $name -IPAddress $address.IPAddress)) { throw 'Could not remove partial address' }
        }
        foreach ($address in @($Backup.IPv4Address | Where-Object PrefixOrigin -eq 'Manual')) {
            $addressParams = @{
                InterfaceAlias = $name; AddressFamily = 'IPv4'; IPAddress = $address.IPAddress
                PrefixLength = $address.PrefixLength; SkipAsSource = [bool]$address.SkipAsSource
            }
            if ($null -ne $address.ValidLifetime) { $addressParams.ValidLifetime = $address.ValidLifetime }
            if ($null -ne $address.PreferredLifetime) { $addressParams.PreferredLifetime = $address.PreferredLifetime }
            $persistentOriginal = @($Backup.PersistentAddresses | Where-Object IPAddress -eq $address.IPAddress)
            if (-not $persistentOriginal) {
                $addressParams.PolicyStore = 'ActiveStore'
            } else {
                # Build the persistent version using the documented dual-store create,
                # then adjust only ActiveStore if its original settings differ.
                $addressParams.PrefixLength = $persistentOriginal[0].PrefixLength
                $addressParams.SkipAsSource = [bool]$persistentOriginal[0].SkipAsSource
            }
            New-NetIPAddress @addressParams -ErrorAction Stop | Out-Null
            if ($persistentOriginal -and ($address.PrefixLength -ne $persistentOriginal[0].PrefixLength -or $address.SkipAsSource -ne $persistentOriginal[0].SkipAsSource)) {
                Set-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 -IPAddress $address.IPAddress -PrefixLength $address.PrefixLength -SkipAsSource ([bool]$address.SkipAsSource) -PolicyStore ActiveStore -ErrorAction Stop
            }
            Wait-IPv4AddressReady -InterfaceName $name -IPAddress $address.IPAddress -PrefixLength $address.PrefixLength
        }
        foreach ($address in @($Backup.PersistentAddresses | Where-Object PrefixOrigin -eq 'Manual')) {
            $activeOriginal = @($Backup.IPv4Address | Where-Object { $_.IPAddress -eq $address.IPAddress -and $_.PrefixOrigin -eq 'Manual' })
            if (-not $activeOriginal) {
                # Create using the documented dual-store default, then remove only the
                # temporary ActiveStore entry to recover a saved-only address.
                New-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 -IPAddress $address.IPAddress -PrefixLength $address.PrefixLength -SkipAsSource ([bool]$address.SkipAsSource) -ErrorAction Stop | Out-Null
                Remove-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 -IPAddress $address.IPAddress -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop
            }
        }
        foreach ($store in @('PersistentStore', 'ActiveStore')) {
            $savedRoutes = if ($store -eq 'PersistentStore') { $Backup.PersistentRoutes } else { $Backup.IPv4Routes }
            foreach ($route in @($savedRoutes | Where-Object { $_.Protocol -eq 'NetMgmt' })) {
                $existing = @(Get-IPv4StoreState -InterfaceName $name -Kind Route -PolicyStore $store |
                    Where-Object { $_.DestinationPrefix -eq $route.DestinationPrefix -and $_.NextHop -eq $route.NextHop })
                if (-not $existing) {
                    $routeParameters = @{ InterfaceAlias = $name; AddressFamily = 'IPv4'; DestinationPrefix = $route.DestinationPrefix; NextHop = $route.NextHop; RouteMetric = $route.RouteMetric; ErrorAction = 'Stop' }
                    if ($store -eq 'PersistentStore') {
                        $activeMatch = @(Get-IPv4StoreState -InterfaceName $name -Kind Route |
                            Where-Object { $_.DestinationPrefix -eq $route.DestinationPrefix -and $_.NextHop -eq $route.NextHop })
                        if ($activeMatch) {
                            Remove-NetRoute -InterfaceAlias $name -AddressFamily IPv4 -DestinationPrefix $route.DestinationPrefix -NextHop $route.NextHop -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop
                        }
                    } else { $routeParameters.PolicyStore = 'ActiveStore' }
                    New-NetRoute @routeParameters | Out-Null
                    if ($store -eq 'PersistentStore' -and -not ($Backup.IPv4Routes | Where-Object { $_.Protocol -eq 'NetMgmt' -and $_.DestinationPrefix -eq $route.DestinationPrefix -and $_.NextHop -eq $route.NextHop })) {
                        Remove-NetRoute -InterfaceAlias $name -AddressFamily IPv4 -DestinationPrefix $route.DestinationPrefix -NextHop $route.NextHop -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop
                    }
                } elseif ($existing | Where-Object RouteMetric -ne $route.RouteMetric) {
                    Set-NetRoute -InterfaceAlias $name -AddressFamily IPv4 -DestinationPrefix $route.DestinationPrefix -NextHop $route.NextHop -RouteMetric $route.RouteMetric -PolicyStore $store -ErrorAction Stop
                }
                $restored = @(Get-IPv4StoreState -InterfaceName $name -Kind Route -PolicyStore $store |
                    Where-Object { $_.DestinationPrefix -eq $route.DestinationPrefix -and $_.NextHop -eq $route.NextHop -and $_.RouteMetric -eq $route.RouteMetric })
                if (-not $restored) { throw "Restored route did not verify in $store" }
            }
        }
        Set-NetIPInterface -InterfaceAlias $name -AddressFamily IPv4 -Dhcp $Backup.DHCPEnabled -ErrorAction Stop
        if ($Backup.DNSAutomatic) {
            if (-not (Reset-IPv4DnsServersSafe -InterfaceName $name)) { throw 'Could not restore automatic DNS' }
        } elseif ($Backup.DNSServers.Count -gt 0) {
            if (-not (Set-IPv4DnsServersSafe -InterfaceName $name -DNSServers $Backup.DNSServers)) { throw 'Could not restore DNS' }
        } else {
            if (-not (Reset-IPv4DnsServersSafe -InterfaceName $name)) { throw 'Could not restore DNS' }
        }
        if ($Backup.DHCPEnabled -eq 'Enabled') {
            Invoke-InterfaceDHCPRenewal -InterfaceName $name
            $lease = @()
            for ($leaseAttempt = 0; $leaseAttempt -lt 20; $leaseAttempt++) {
                $lease = @(Get-IPv4StoreState -InterfaceName $name -Kind Address | Where-Object {
                    $_.PrefixOrigin -eq 'Dhcp' -and $_.AddressState -eq 'Preferred' -and
                    $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '0.0.0.0'
                })
                if ($lease.Count -gt 0) { break }
                Start-Sleep -Milliseconds 500
            }
            if (-not $lease) { throw 'DHCP settings restored, but no usable lease was observed' }
        }
        if ((Get-NetIPInterface -InterfaceAlias $name -AddressFamily IPv4 -ErrorAction Stop).Dhcp -ne $Backup.DHCPEnabled) { throw 'Restored DHCP state did not verify' }
        foreach ($store in @('ActiveStore', 'PersistentStore')) {
            $original = if ($store -eq 'ActiveStore') { $Backup.IPv4Address } else { $Backup.PersistentAddresses }
            $expected = @($original | Where-Object PrefixOrigin -eq 'Manual' | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)/$($_.SkipAsSource)" } | Sort-Object)
            $actual = @(Get-IPv4StoreState -InterfaceName $name -Kind Address -PolicyStore $store | Where-Object PrefixOrigin -eq 'Manual' |
                ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)/$($_.SkipAsSource)" } | Sort-Object)
            if (($actual -join ',') -ne ($expected -join ',')) { throw "Restored addresses did not verify in $store" }
        }
        return $true
    } catch {
        Write-LogMessage -Message "Network rollback failed for ${name}: $_" -Level 'ERROR'
        return $false
    }
}
#endregion

#region IPv6 backup and recovery

function Get-IPv6ConfigurationSnapshot {
    <#
    .SYNOPSIS
        Records the IPv6 settings the IPv6 functions change, as plain values (they go into the
        backup file as they are).
    .DESCRIPTION
        Enabled is the adapter's IPv6 binding (ms_tcpip6). When it is on, the snapshot also holds
        the manually set addresses and ::/0 routes of both stores, router discovery, DHCPv6 and the
        IPv6 DNS servers. DNSAutomatic means no DNS server was set by hand (the Tcpip6 NameServer
        value is empty); Windows' fec0:0:0:ffff:: placeholders are not recorded as servers.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName, [Parameter(Mandatory=$true)]$InterfaceGuid)
    $binding = @(Get-NetAdapterBinding -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ComponentID 'ms_tcpip6' -ErrorAction Stop)
    if ($binding.Count -ne 1) { throw "Could not read the IPv6 binding of $InterfaceName" }
    $snapshot = @{
        Enabled = [bool]$binding[0].Enabled; RouterDiscovery = ''; Dhcp = ''
        Addresses = @(); PersistentAddresses = @(); Routes = @(); PersistentRoutes = @()
        DNSServers = @(); DNSAutomatic = $true
    }
    if (-not $snapshot.Enabled) { return $snapshot }
    $interface = Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv6 -ErrorAction Stop
    $snapshot.RouterDiscovery = [string]$interface.RouterDiscovery
    $snapshot.Dhcp = [string]$interface.Dhcp
    foreach ($store in @('ActiveStore', 'PersistentStore')) {
        $addresses = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore $store -AddressFamily IPv6 |
            Where-Object PrefixOrigin -eq 'Manual' |
            ForEach-Object { @{ IPAddress = [string]$_.IPAddress; PrefixLength = [int]$_.PrefixLength; SkipAsSource = [bool]$_.SkipAsSource } })
        $routes = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Route -PolicyStore $store -AddressFamily IPv6 |
            Where-Object { $_.DestinationPrefix -eq '::/0' -and $_.Protocol -eq 'NetMgmt' } |
            ForEach-Object { @{ NextHop = [string]$_.NextHop; RouteMetric = [int]$_.RouteMetric } })
        if ($store -eq 'ActiveStore') { $snapshot.Addresses = $addresses; $snapshot.Routes = $routes }
        else { $snapshot.PersistentAddresses = $addresses; $snapshot.PersistentRoutes = $routes }
    }
    $dnsPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\' + ([guid]$InterfaceGuid).ToString('B')
    $override = (Get-ItemProperty -LiteralPath $dnsPath -ErrorAction SilentlyContinue).NameServer
    $snapshot.DNSAutomatic = [string]::IsNullOrWhiteSpace($override)
    $placeholders = @('fec0:0:0:ffff::1', 'fec0:0:0:ffff::2', 'fec0:0:0:ffff::3')
    $snapshot.DNSServers = @((Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -AddressFamily IPv6 -ErrorAction Stop).ServerAddresses |
        Where-Object { $_ -and ([string]$_).ToLowerInvariant() -notin $placeholders } | ForEach-Object { [string]$_ })
    return $snapshot
}

function Wait-IPv6Interface {
    <# .SYNOPSIS
        Waits until Windows lists the IPv6 interface of an adapter, after its binding was turned on.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName, [int]$TimeoutSeconds = 15)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        if (Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv6 -ErrorAction SilentlyContinue) { return }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)
    throw "IPv6 did not start on $InterfaceName within $TimeoutSeconds seconds"
}

function Restore-IPv6Configuration {
    <#
    .SYNOPSIS
        Puts back the IPv6 settings of a backup made with Backup-NetworkConfiguration -IncludeIPv6.
        Returns $true when they were restored and verified.
    #>
    param ([Parameter(Mandatory=$true)][hashtable]$Backup)
    $name = $Backup.Interface
    $saved = $Backup.IPv6
    try {
        if (-not $saved) { throw 'The backup holds no IPv6 settings' }
        $escaped = [System.Management.Automation.WildcardPattern]::Escape($name)
        $enabled = [bool](@(Get-NetAdapterBinding -Name $escaped -ComponentID 'ms_tcpip6' -ErrorAction Stop)[0].Enabled)
        if (-not $saved.Enabled) {
            if ($enabled) { Disable-NetAdapterBinding -Name $escaped -ComponentID 'ms_tcpip6' -ErrorAction Stop }
            if (@(Get-NetAdapterBinding -Name $escaped -ComponentID 'ms_tcpip6' -ErrorAction Stop)[0].Enabled) { throw 'IPv6 is still on' }
            return $true
        }
        if (-not $enabled) {
            Enable-NetAdapterBinding -Name $escaped -ComponentID 'ms_tcpip6' -ErrorAction Stop
            Wait-IPv6Interface -InterfaceName $name
        }
        $partial = @(@(Get-IPv4StoreState -InterfaceName $name -Kind Address -AddressFamily IPv6) +
            @(Get-IPv4StoreState -InterfaceName $name -Kind Address -PolicyStore PersistentStore -AddressFamily IPv6) |
            Where-Object PrefixOrigin -eq 'Manual' | Sort-Object IPAddress -Unique)
        foreach ($address in $partial) {
            if (-not (Remove-IPv4AddressSafe -InterfaceName $name -IPAddress $address.IPAddress -AddressFamily IPv6)) { throw "Could not remove $($address.IPAddress)" }
        }
        if (-not (Set-IPv4DefaultGatewaySafe -InterfaceName $name -AddressFamily IPv6)) { throw 'Could not clear the IPv6 gateway' }
        # New-NetIPAddress and New-NetRoute create in both stores unless told otherwise; an entry
        # that was only in one store is created in both and then taken out of the other.
        foreach ($address in @($saved.PersistentAddresses)) {
            New-NetIPAddress -InterfaceAlias $name -AddressFamily IPv6 -IPAddress $address.IPAddress -PrefixLength $address.PrefixLength -SkipAsSource ([bool]$address.SkipAsSource) -ErrorAction Stop | Out-Null
            if (-not @($saved.Addresses | Where-Object { $_.IPAddress -eq $address.IPAddress })) {
                Remove-NetIPAddress -InterfaceAlias $name -AddressFamily IPv6 -IPAddress $address.IPAddress -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop
            }
        }
        foreach ($address in @($saved.Addresses | Where-Object { $ip = $_.IPAddress; -not @($saved.PersistentAddresses | Where-Object { $_.IPAddress -eq $ip }) })) {
            New-NetIPAddress -InterfaceAlias $name -AddressFamily IPv6 -IPAddress $address.IPAddress -PrefixLength $address.PrefixLength -SkipAsSource ([bool]$address.SkipAsSource) -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
        }
        foreach ($route in @($saved.PersistentRoutes)) {
            New-NetRoute -InterfaceAlias $name -AddressFamily IPv6 -DestinationPrefix '::/0' -NextHop $route.NextHop -RouteMetric $route.RouteMetric -ErrorAction Stop | Out-Null
            if (-not @($saved.Routes | Where-Object { $_.NextHop -eq $route.NextHop })) {
                Remove-NetRoute -InterfaceAlias $name -AddressFamily IPv6 -DestinationPrefix '::/0' -NextHop $route.NextHop -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop
            }
        }
        foreach ($route in @($saved.Routes | Where-Object { $hop = $_.NextHop; -not @($saved.PersistentRoutes | Where-Object { $_.NextHop -eq $hop }) })) {
            New-NetRoute -InterfaceAlias $name -AddressFamily IPv6 -DestinationPrefix '::/0' -NextHop $route.NextHop -RouteMetric $route.RouteMetric -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
        }
        $interfaceSettings = @{}
        if ($saved.RouterDiscovery) { $interfaceSettings.RouterDiscovery = $saved.RouterDiscovery }
        if ($saved.Dhcp) { $interfaceSettings.Dhcp = $saved.Dhcp }
        if ($interfaceSettings.Count) { Set-NetIPInterface -InterfaceAlias $name -AddressFamily IPv6 @interfaceSettings -ErrorAction Stop }
        $dnsServers = @($saved.DNSServers | Where-Object { $_ })
        if ($saved.DNSAutomatic -or -not $dnsServers.Count) {
            if (-not (Reset-IPv4DnsServersSafe -InterfaceName $name -AddressFamily IPv6)) { throw 'Could not restore automatic IPv6 DNS' }
        } elseif (-not (Set-IPv4DnsServersSafe -InterfaceName $name -DNSServers $dnsServers -AddressFamily IPv6)) { throw 'Could not restore the IPv6 DNS servers' }
        foreach ($store in @('ActiveStore', 'PersistentStore')) {
            $original = if ($store -eq 'ActiveStore') { $saved.Addresses } else { $saved.PersistentAddresses }
            $expected = @($original | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" } | Sort-Object)
            $actual = @(Get-IPv4StoreState -InterfaceName $name -Kind Address -PolicyStore $store -AddressFamily IPv6 | Where-Object PrefixOrigin -eq 'Manual' |
                ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" } | Sort-Object)
            if (($actual -join ',') -ne ($expected -join ',')) { throw "Restored IPv6 addresses did not verify in $store" }
        }
        Write-LogMessage -Message "IPv6 settings restored for $name" -Level 'INFO'
        return $true
    } catch {
        Write-LogMessage -Message "IPv6 rollback failed for ${name}: $_" -Level 'ERROR'
        return $false
    }
}
#endregion

#region Saved interface, IP profiles and settings input

# Function to save selected interface
function Save-SelectedInterface {
    param ([string]$InterfaceName)
    Set-Content -Path $interfacePath -Value $InterfaceName
    Write-LogMessage -Message "Selected interface saved: $InterfaceName" -Level "INFO"
}

# Function to load selected interface
function Get-SavedInterface {
    if (Test-Path $interfacePath) {
        return Get-Content -Path $interfacePath
    } else {
        return $null
    }
}

function Get-SafeProfileFileName {
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$Name
    )

    $safeName = $Name.Trim()
    foreach ($char in [System.IO.Path]::GetInvalidFileNameChars()) {
        $safeName = $safeName.Replace($char, '-')
    }

    $safeName = $safeName -replace '\s+', '-'
    $safeName = $safeName -replace '[^a-zA-Z0-9_.-]', '-'
    $safeName = $safeName.Trim('-', '.', '_')

    if ([string]::IsNullOrWhiteSpace($safeName)) {
        $safeName = "profile"
    }

    return $safeName.ToLower()
}

function Write-IPProfileFile {
    param (
        [Parameter(Mandatory=$true)][string]$Path,
        [Parameter(Mandatory=$true)][string]$Json
    )

    $directory = Split-Path -Parent $Path
    $stagedPath = Join-Path $directory (".{0}.{1}.tmp" -f (Split-Path -Leaf $Path), [guid]::NewGuid().ToString('N'))
    $replaceBackupPath = Join-Path $directory (".{0}.{1}.backup" -f (Split-Path -Leaf $Path), [guid]::NewGuid().ToString('N'))
    try {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($stagedPath, $Json, $utf8NoBom)
        $null = Get-Content -LiteralPath $stagedPath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop

        if (Test-Path -LiteralPath $Path) {
            [System.IO.File]::Replace($stagedPath, $Path, $replaceBackupPath)
        } else {
            [System.IO.File]::Move($stagedPath, $Path)
        }
    } finally {
        foreach ($temporaryPath in @($stagedPath, $replaceBackupPath)) {
            if (Test-Path -LiteralPath $temporaryPath) {
                Remove-Item -LiteralPath $temporaryPath -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

function Get-IPProfiles {
    if (-not (Test-Path $profilesPath)) {
        return @()
    }

    $profiles = @()
    $profileFiles = Get-ChildItem -Path $profilesPath -Filter "*.json" -ErrorAction SilentlyContinue
    foreach ($file in $profileFiles) {
        try {
            $profileData = Get-Content -Path $file.FullName -Raw -ErrorAction Stop | ConvertFrom-Json
            $profiles += [pscustomobject]@{
                Name = $profileData.Name
                Environment = $profileData.Environment
                Description = $profileData.Description
                InterfaceName = $profileData.InterfaceName
                IPAddress = $profileData.IPAddress
                SubnetMask = $profileData.SubnetMask
                Gateway = $profileData.Gateway
                PrimaryDNS = $profileData.PrimaryDNS
                SecondaryDNS = $profileData.SecondaryDNS
                IPv6Address = [string]$profileData.IPv6Address
                IPv6PrefixLength = [string]$profileData.IPv6PrefixLength
                IPv6Gateway = [string]$profileData.IPv6Gateway
                IPv6PrimaryDNS = [string]$profileData.IPv6PrimaryDNS
                IPv6SecondaryDNS = [string]$profileData.IPv6SecondaryDNS
                UpdatedAt = $profileData.UpdatedAt
                Path = $file.FullName
            }
        } catch {
            Write-LogMessage -Message "Could not read profile '$($file.FullName)': $_" -Level "WARN"
        }
    }

    return @($profiles | Sort-Object Environment, Name)
}

function Get-CurrentIPProfileSettings {
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$InterfaceName
    )

    try {
        $ipConfig = Get-NetIPConfiguration -InterfaceAlias $InterfaceName -ErrorAction Stop
        $ipInterface = Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction Stop
        $ipv4Address = $ipConfig.IPv4Address |
            Where-Object { $_.IPAddress -and $_.IPAddress -notlike "169.254.*" } |
            Select-Object -First 1

        if (-not $ipv4Address) {
            Write-Host "No usable IPv4 address found on $InterfaceName." -ForegroundColor Yellow
            return $null
        }

        if ($ipInterface.Dhcp -eq "Enabled") {
            Write-Host "This adapter is currently using DHCP. Static IP profiles save fixed IPv4 settings only." -ForegroundColor Yellow
            return $null
        }

        $dnsServers = @()
        if ($ipConfig.DnsServer -and $ipConfig.DnsServer.ServerAddresses) {
            $dnsServers = @($ipConfig.DnsServer.ServerAddresses | Where-Object { Test-ValidDNSServer -DNSServer $_ })
        }

        if ($dnsServers.Count -eq 0) {
            Write-Host "No IPv4 DNS server is configured on $InterfaceName." -ForegroundColor Yellow
            return $null
        }

        $settings = @{
            IPAddress = $ipv4Address.IPAddress
            SubnetMask = [string]$ipv4Address.PrefixLength
            Gateway = if ($ipConfig.IPv4DefaultGateway) { $ipConfig.IPv4DefaultGateway.NextHop } else { $null }
            PrimaryDNS = $dnsServers[0]
            SecondaryDNS = if ($dnsServers.Count -gt 1) { $dnsServers[1] } else { $null }
        }
        # A static IPv6 address goes into the profile too; automatic IPv6 is left out.
        try {
            $v6 = if ($ipConfig.InterfaceIndex) { Get-IPv6AdapterInfo -InterfaceIndex $ipConfig.InterfaceIndex -Connectivity '' } else { $null }
            $manual = @($v6.Addresses | Where-Object { $_.PrefixOrigin -eq 'Manual' -and $_.Scope -in @('Global', 'Unique local') })
            if ($manual.Count) {
                $settings.IPv6Address = $manual[0].Address
                $settings.IPv6PrefixLength = [string]$manual[0].PrefixLength
                $settings.IPv6Gateway = $v6.Gateway
                $v6Dns = @($v6.DnsServers)
                if ($v6Dns.Count) { $settings.IPv6PrimaryDNS = $v6Dns[0] }
                if ($v6Dns.Count -gt 1) { $settings.IPv6SecondaryDNS = $v6Dns[1] }
            }
        } catch {
            Write-LogMessage -Message "IPv6 settings not read for the profile: $_" -Level "DEBUG"
        }
        return $settings
    } catch {
        Write-Host "Could not read current adapter configuration: $_" -ForegroundColor Red
        Write-LogMessage -Message "Could not read current adapter configuration for profile save: $_" -Level "ERROR"
        return $null
    }
}

function Get-IPProfilePath {
    <# .SYNOPSIS
        The file a profile with this name and group is saved in. An empty group is General.
    #>
    param ([Parameter(Mandatory=$true)][string]$Name, [string]$Environment)
    $group = if ([string]::IsNullOrWhiteSpace($Environment)) { 'General' } else { $Environment.Trim() }
    return (Join-Path $profilesPath ('{0}.json' -f (Get-SafeProfileFileName -Name "$group-$($Name.Trim())")))
}

function Save-IPProfileEdit {
    <#
    .SYNOPSIS
        Saves a changed profile. When the name and group still map to the original file, that file
        is overwritten. Otherwise the settings are saved as Save-IPProfile does (Exists and
        NameConflict included) and the original file is deleted once they are saved. The original's
        note and adapter are kept unless Settings gives new ones. Returns Save-IPProfile's result.
    #>
    param ($Original, [Parameter(Mandatory=$true)][hashtable]$Settings, [switch]$Replace)
    $values = @{}
    foreach ($key in $Settings.Keys) { $values[$key] = $Settings[$key] }
    $samePath = $false
    $originalPath = if ($Original -and $Original.Path) { [string]$Original.Path } else { '' }
    if ($originalPath) {
        foreach ($key in @('Description', 'InterfaceName')) {
            if (-not $values[$key] -and $Original.$key) { $values[$key] = [string]$Original.$key }
        }
        $target = [System.IO.Path]::GetFullPath((Get-IPProfilePath -Name $values.Name -Environment $values.Environment))
        $samePath = $target -ieq [System.IO.Path]::GetFullPath($originalPath)
    }
    $saved = Save-IPProfile @values -Replace:($Replace -or $samePath)
    if ($saved.Status -eq 'Saved' -and $originalPath -and -not $samePath -and (Test-Path -LiteralPath $originalPath)) {
        $removed = Remove-IPProfile -Path $originalPath 6>$null
        if (-not $removed) {
            Write-LogMessage -Message "The old file of a renamed profile was not deleted: $(Split-Path -Leaf $originalPath)" -Level "WARN"
        }
    }
    return $saved
}

function Save-IPProfile {
    <#
    .SYNOPSIS
        Writes an IP profile without asking anything. Returns Status (Saved, Exists, NameConflict),
        Name, Environment and Path.

    .PARAMETER Replace
        Overwrite a profile with the same name and group. Without it, such a profile returns Exists.
    #>
    param (
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$Name,
        [string]$Environment,
        [string]$Description,
        [string]$InterfaceName,
        [Parameter(Mandatory=$true)][string]$IPAddress,
        [Parameter(Mandatory=$true)][string]$SubnetMask,
        [string]$Gateway,
        [Parameter(Mandatory=$true)][string]$PrimaryDNS,
        [string]$SecondaryDNS,
        [string]$IPv6Address,
        [string]$IPv6PrefixLength,
        [string]$IPv6Gateway,
        [string]$IPv6PrimaryDNS,
        [string]$IPv6SecondaryDNS,
        [switch]$Replace
    )

    $Name = $Name.Trim()
    $Environment = if ([string]::IsNullOrWhiteSpace($Environment)) { 'General' } else { $Environment.Trim() }
    if (-not (Test-Path $profilesPath)) {
        New-Item -Path $profilesPath -ItemType Directory -Force | Out-Null
    }
    $profilePath = Get-IPProfilePath -Name $Name -Environment $Environment
    $now = Get-Date -Format 'yyyy-MM-dd HH:mm:ss'
    $createdAt = $now
    $result = [pscustomobject]@{ Status = 'Saved'; Name = $Name; Environment = $Environment; Path = $profilePath }

    if (Test-Path -LiteralPath $profilePath) {
        # Unreadable profiles are never overwritten: the error reaches the caller.
        $existingProfile = Get-Content -LiteralPath $profilePath -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop
        if ($existingProfile.Name -ne $Name -or $existingProfile.Environment -ne $Environment) {
            $result.Status = 'NameConflict'
            return $result
        }
        if (-not $Replace) {
            $result.Status = 'Exists'
            return $result
        }
        if ($existingProfile.CreatedAt) { $createdAt = $existingProfile.CreatedAt }
    }

    $profileRecord = [ordered]@{
        FormatVersion = 1
        Name = $Name
        Environment = $Environment
        Description = $Description
        InterfaceName = $InterfaceName
        IPAddress = $IPAddress
        SubnetMask = $SubnetMask
        Gateway = $Gateway
        PrimaryDNS = $PrimaryDNS
        SecondaryDNS = $SecondaryDNS
        CreatedAt = $createdAt
        UpdatedAt = $now
        ScriptVersion = $script:ScriptVersion
    }
    # IPv6 is optional: a profile without an IPv6 address leaves the adapter's IPv6 alone.
    if ($IPv6Address) {
        $profileRecord.IPv6Address = $IPv6Address
        $profileRecord.IPv6PrefixLength = if ($IPv6PrefixLength) { $IPv6PrefixLength } else { '64' }
        $profileRecord.IPv6Gateway = $IPv6Gateway
        $profileRecord.IPv6PrimaryDNS = $IPv6PrimaryDNS
        $profileRecord.IPv6SecondaryDNS = $IPv6SecondaryDNS
    }
    Write-IPProfileFile -Path $profilePath -Json ($profileRecord | ConvertTo-Json -Depth 4)
    Write-LogMessage -Message "IP profile saved: $Name ($Environment)" -Level "INFO"
    return $result
}

function Remove-IPProfile {
    <#
    .SYNOPSIS
        Deletes one profile file from the profiles folder. Returns $true when it was deleted.
    #>
    param ([Parameter(Mandatory=$true)][string]$Path)
    $profilesRoot = [System.IO.Path]::GetFullPath($profilesPath).TrimEnd('\') + '\'
    $fullPath = [System.IO.Path]::GetFullPath($Path)
    if (-not $fullPath.StartsWith($profilesRoot, [StringComparison]::OrdinalIgnoreCase) -or $fullPath -notlike '*.json') {
        throw "Not a profile in the profiles folder: $Path"
    }
    $removed = Remove-LocalItemSafe -Path $fullPath -DisplayName (Split-Path -Leaf $fullPath)
    if ($removed) { Write-LogMessage -Message "IP profile deleted: $(Split-Path -Leaf $fullPath)" -Level "INFO" }
    return [bool]$removed
}

# Function to save static IP configuration
function Save-StaticIPConfig {
    param (
        [string]$IPAddress,
        [string]$SubnetMask,
        [string]$Gateway = $null,
        [string]$PrimaryDNS,
        [string]$SecondaryDNS = $null,
        [string]$InterfaceName = $null,
        [hashtable]$IPv6 = @{}
    )

    if (-not (Test-Path $profilesPath)) {
        New-Item -Path $profilesPath -ItemType Directory -Force | Out-Null
    }

    Write-Host ""
    Write-Host "=== Save IP Profile ===" -ForegroundColor Cyan
    Write-Host ""

    $defaultName = if ($InterfaceName) { "$InterfaceName-$IPAddress" } else { "Profile-$IPAddress" }
    $profileName = (Read-Host "Profile name (default: $defaultName)").Trim()
    if ([string]::IsNullOrWhiteSpace($profileName)) {
        $profileName = $defaultName
    }

    $environment = (Read-Host "Environment/group (home, work, lab; optional)").Trim()
    if ([string]::IsNullOrWhiteSpace($environment)) {
        $environment = "General"
    }

    $description = (Read-Host "Short note (optional)").Trim()
    $profileSettings = @{
        Name = $profileName; Environment = $environment; Description = $description; InterfaceName = $InterfaceName
        IPAddress = $IPAddress; SubnetMask = $SubnetMask; Gateway = $Gateway; PrimaryDNS = $PrimaryDNS; SecondaryDNS = $SecondaryDNS
    }
    foreach ($key in @('IPv6Address', 'IPv6PrefixLength', 'IPv6Gateway', 'IPv6PrimaryDNS', 'IPv6SecondaryDNS')) {
        if ($IPv6[$key]) { $profileSettings[$key] = [string]$IPv6[$key] }
    }
    if ($profileSettings.IPv6Address) { Write-Host "The static IPv6 address $($profileSettings.IPv6Address)/$($profileSettings.IPv6PrefixLength) is saved too." -ForegroundColor Gray }

    try {
        $saved = Save-IPProfile @profileSettings
        if ($saved.Status -eq 'Exists') {
            if (-not (Read-YesNo -Prompt "Replace existing profile '$profileName'?" -Default $false)) {
                Write-Host "Profile save cancelled." -ForegroundColor Yellow
                return
            }
            $saved = Save-IPProfile @profileSettings -Replace
        }
    } catch {
        Write-Host "Existing profile could not be read; it was not overwritten: $_" -ForegroundColor Red
        Write-LogMessage -Message "Existing profile could not be read before overwrite: $_" -Level "WARN"
        return
    }
    if ($saved.Status -eq 'NameConflict') {
        Write-Host "A different profile already uses this filename. Choose another name or group." -ForegroundColor Yellow
        return
    }

    Write-Host "[OK] Profile saved: $profileName" -ForegroundColor Green
    Write-Host "  Group: $($saved.Environment)" -ForegroundColor Gray
    Write-Host "  File : $($saved.Path)" -ForegroundColor Gray
}

# Lists saved profiles; the user picks one to apply, or edits or deletes one
function Get-SavedIPConfig {
    $listed = $false
    while ($true) {
        $profiles = @(Get-IPProfiles)
        # After the last profile is deleted there is nothing to pick, and a legacy file is not offered.
        if ($profiles.Count -eq 0) { if ($listed) { return $null }; break }
        $listed = $true
        Write-Host ""
        Write-Host "=== IP Profiles ===" -ForegroundColor Cyan
        Write-Host ""

        for ($i = 0; $i -lt $profiles.Count; $i++) {
            $profileEntry = $profiles[$i]
            $number = $i + 1
            $group = if ($profileEntry.Environment) { $profileEntry.Environment } else { "General" }
            $note = if ($profileEntry.Description) { " - $($profileEntry.Description)" } else { "" }
            Write-Host ("  [{0}] " -f $number) -NoNewline -ForegroundColor Cyan
            Write-Host "$($profileEntry.Name)" -NoNewline -ForegroundColor White
            Write-Host "  ($group)" -NoNewline -ForegroundColor DarkGray
            Write-Host $note -ForegroundColor Gray
            Write-Host "      $($profileEntry.IPAddress)/$($profileEntry.SubnetMask)  GW: $(if($profileEntry.Gateway){$profileEntry.Gateway}else{'none'})  DNS: $($profileEntry.PrimaryDNS)$(if($profileEntry.SecondaryDNS){', ' + $profileEntry.SecondaryDNS}else{''})" -ForegroundColor DarkGray
            if ($profileEntry.IPv6Address) {
                Write-Host "      IPv6 $($profileEntry.IPv6Address)/$($profileEntry.IPv6PrefixLength)  GW: $(if($profileEntry.IPv6Gateway){$profileEntry.IPv6Gateway}else{'none'})" -ForegroundColor DarkGray
            }
        }

        Write-Host ""
        Write-Host "  [E] Edit a profile" -ForegroundColor Yellow
        Write-Host "  [D] Delete a profile" -ForegroundColor Yellow
        Write-Host "  [B] Back" -ForegroundColor DarkGray
        Write-Host ""

        $selection = (Read-Host "Select profile").Trim().ToLower()
        if ($selection -eq "b" -or [string]::IsNullOrWhiteSpace($selection)) {
            return $null
        }

        if ($selection -eq "d" -or $selection -eq "e") {
            $action = if ($selection -eq "d") { "delete" } else { "edit" }
            $pickedText = (Read-Host "Profile number to $action").Trim()
            $pickedIndex = 0
            if (-not ([int]::TryParse($pickedText, [ref]$pickedIndex) -and $pickedIndex -ge 1 -and $pickedIndex -le $profiles.Count)) {
                Write-Host "Invalid profile number." -ForegroundColor Red
                continue
            }
            $picked = $profiles[$pickedIndex - 1]
            if ($selection -eq "e") {
                [void](Edit-IPProfileInteractive -IPProfile $picked)
            } elseif (Read-YesNo -Prompt "Delete '$($picked.Name)'?" -Default $false) {
                if (Remove-LocalItemSafe -Path $picked.Path -DisplayName "profile '$($picked.Name)'") {
                    Write-LogMessage -Message "IP profile deleted: $($picked.Name)" -Level "INFO"
                }
            } else {
                Write-Host "Delete cancelled." -ForegroundColor Yellow
            }
            continue
        }

        $selectedIndex = 0
        if ([int]::TryParse($selection, [ref]$selectedIndex) -and $selectedIndex -ge 1 -and $selectedIndex -le $profiles.Count) {
            $selectedProfile = $profiles[$selectedIndex - 1]
            return @{
                Name = $selectedProfile.Name
                Environment = $selectedProfile.Environment
                Description = $selectedProfile.Description
                InterfaceName = $selectedProfile.InterfaceName
                IPAddress = $selectedProfile.IPAddress
                SubnetMask = $selectedProfile.SubnetMask
                Gateway = $selectedProfile.Gateway
                PrimaryDNS = $selectedProfile.PrimaryDNS
                SecondaryDNS = $selectedProfile.SecondaryDNS
                IPv6Address = $selectedProfile.IPv6Address
                IPv6PrefixLength = $selectedProfile.IPv6PrefixLength
                IPv6Gateway = $selectedProfile.IPv6Gateway
                IPv6PrimaryDNS = $selectedProfile.IPv6PrimaryDNS
                IPv6SecondaryDNS = $selectedProfile.IPv6SecondaryDNS
                Path = $selectedProfile.Path
            }
        }

        Write-Host "Invalid profile selection." -ForegroundColor Red
        return $null
    }

    if (Test-Path $configPath) {
        $config = Import-Clixml -Path $configPath

        Write-Host "Using legacy XML profile. Save it again to convert it to the modern JSON profile format." -ForegroundColor Yellow
        return @{
            Name          = "Legacy XML Profile"
            Environment   = "Legacy"
            IPAddress     = $config.IPAddress
            SubnetMask    = $config.SubnetMask
            Gateway       = $config.Gateway       # May be $null
            PrimaryDNS    = $config.PrimaryDNS
            SecondaryDNS  = $config.SecondaryDNS  # May be $null
        }
    } else {
        Write-Host "No saved configuration found." -ForegroundColor Yellow
        Write-LogMessage -Message "No saved IP profile found." -Level "INFO"
        return $null
    }
}

function Edit-IPProfileInteractive {
    <#
    .SYNOPSIS
        Asks for new values of a saved profile (Enter keeps a value, - clears an optional one),
        checks them as Configure IP does and saves the profile. Returns $true when it was saved.
    #>
    param ([Parameter(Mandatory=$true)]$IPProfile)
    $labels = [ordered]@{
        Name = 'Name'; Environment = 'Group'; IPAddress = 'IP address'; SubnetMask = 'Subnet mask or prefix'
        Gateway = 'Gateway (optional)'; PrimaryDNS = 'Preferred DNS'; SecondaryDNS = 'Alternate DNS (optional)'
        IPv6Address = 'IPv6 address (optional)'; IPv6PrefixLength = 'IPv6 prefix length'; IPv6Gateway = 'IPv6 gateway (optional)'
        IPv6PrimaryDNS = 'IPv6 preferred DNS (optional)'; IPv6SecondaryDNS = 'IPv6 alternate DNS (optional)'
    }
    $optional = @('Environment', 'Gateway', 'SecondaryDNS', 'IPv6Address', 'IPv6PrefixLength', 'IPv6Gateway', 'IPv6PrimaryDNS', 'IPv6SecondaryDNS')
    $current = @{}
    foreach ($key in $labels.Keys) { $current[$key] = [string]$IPProfile.$key }

    Write-Host ""
    Write-Host "=== Edit profile: $($IPProfile.Name) ===" -ForegroundColor Cyan
    Write-Host "Press Enter to keep a value; type - to clear an optional one." -ForegroundColor DarkGray
    while ($true) {
        foreach ($key in $labels.Keys) {
            # Without an IPv6 address the other IPv6 fields mean nothing, so they are not asked.
            if ($key -like 'IPv6?*' -and $key -ne 'IPv6Address' -and -not $current.IPv6Address) { $current[$key] = ''; continue }
            $shown = if ($current[$key]) { $current[$key] } elseif ($key -eq 'IPv6PrefixLength') { '64' } else { 'none' }
            $answer = ([string](Read-Host "$($labels[$key]) [$shown]")).Trim()
            if ($answer -eq '-' -and $optional -contains $key) { $current[$key] = '' }
            elseif ($answer -and $answer -ne '-') { $current[$key] = $answer }
        }
        $check = Test-GuiStaticInput -IPAddress $current.IPAddress -SubnetMask $current.SubnetMask -Gateway $current.Gateway `
            -PrimaryDNS $current.PrimaryDNS -SecondaryDNS $current.SecondaryDNS
        $v6Check = Test-ProfileIPv6Input -IPv6Address $current.IPv6Address -IPv6PrefixLength $current.IPv6PrefixLength -IPv6Gateway $current.IPv6Gateway `
            -IPv6PrimaryDNS $current.IPv6PrimaryDNS -IPv6SecondaryDNS $current.IPv6SecondaryDNS
        $problems = @()
        if ([string]::IsNullOrWhiteSpace($current.Name)) { $problems += 'Name: enter a name for the profile.' }
        foreach ($field in $check.Errors.Keys) { $problems += "$($labels[$field]): $($check.Errors[$field])" }
        foreach ($field in $v6Check.Errors.Keys) { $problems += "$($labels[$field]): $($v6Check.Errors[$field])" }
        if (-not $problems.Count) { break }
        foreach ($problem in $problems) { Write-Host "  [!] $problem" -ForegroundColor Red }
        if (-not (Read-YesNo -Prompt "Change the values again?" -Default $true)) {
            Write-Host "Profile not changed." -ForegroundColor Yellow
            return $false
        }
    }

    $settings = @{
        Name = $current.Name.Trim(); Environment = $current.Environment.Trim()
        IPAddress = $check.Values.IPAddress; SubnetMask = $check.Values.SubnetMask; Gateway = $check.Values.Gateway
        PrimaryDNS = $check.Values.PrimaryDNS; SecondaryDNS = $check.Values.SecondaryDNS
    }
    foreach ($key in $v6Check.Values.Keys) { $settings[$key] = $v6Check.Values[$key] }
    try {
        $saved = Save-IPProfileEdit -Original $IPProfile -Settings $settings
        if ($saved.Status -eq 'Exists') {
            if (-not (Read-YesNo -Prompt "A profile '$($saved.Name)' in the group '$($saved.Environment)' already exists. Replace it?" -Default $false)) {
                Write-Host "Profile not changed." -ForegroundColor Yellow
                return $false
            }
            $saved = Save-IPProfileEdit -Original $IPProfile -Settings $settings -Replace
        }
    } catch {
        Write-Host "The profile could not be saved: $_" -ForegroundColor Red
        Write-LogMessage -Message "Edited profile could not be saved: $_" -Level "ERROR"
        return $false
    }
    if ($saved.Status -eq 'NameConflict') {
        Write-Host "A different profile already uses this file name. Choose another name or group." -ForegroundColor Yellow
        return $false
    }
    Write-Host "[OK] Profile saved: $($saved.Name) ($($saved.Environment))" -ForegroundColor Green
    return $true
}

function Read-ProfileTargetAdapter {
    <#
    .SYNOPSIS
        Asks which adapter a profile is applied to: Enter for the selected adapter, a number for
        another one. Returns the adapter name, or $null when nothing should be applied.
    #>
    param ([string]$CurrentName, [string]$ProfileAdapter)
    $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Sort-Object Name)
    Write-Host ""
    Write-Host "Apply this profile to:" -ForegroundColor Cyan
    for ($i = 0; $i -lt $adapters.Count; $i++) {
        $marks = @()
        if ($adapters[$i].Name -eq $CurrentName) { $marks += 'selected' }
        if ($ProfileAdapter -and $adapters[$i].Name -eq $ProfileAdapter) { $marks += 'saved from' }
        $markText = if ($marks.Count) { "  <- $($marks -join ', ')" } else { '' }
        Write-Host ("  [{0}] {1}  ({2}){3}" -f ($i + 1), $adapters[$i].Name, $adapters[$i].Status, $markText)
    }
    if ($CurrentName) { Write-Host "  [Enter] $CurrentName" -ForegroundColor DarkGray }
    Write-Host "  [N] Do not apply" -ForegroundColor DarkGray
    $answer = ([string](Read-Host "Adapter")).Trim()
    if (-not $answer) { if ($CurrentName) { return $CurrentName } else { return $null } }
    $index = 0
    if ([int]::TryParse($answer, [ref]$index) -and $index -ge 1 -and $index -le $adapters.Count) { return [string]$adapters[$index - 1].Name }
    if ($answer -notin @('n', 'b', 'q')) { Write-Host "Invalid adapter number." -ForegroundColor Red }
    return $null
}

# Prompts user for IP settings with enhanced validation; used by options 1 (set) and 4 (save)
function Read-IPConfigurationSettings {
    param (
        [string]$InterfaceName
    )


    if ([string]::IsNullOrWhiteSpace($InterfaceName)) {
        Write-Host "No valid network interface selected. Please choose one using option 6 before configuring IP settings." -ForegroundColor Red
        Write-LogMessage -Message "Attempted IP configuration with no valid interface." -Level "ERROR"
        return $null
    }

    Write-Host "Configuring IP settings for interface: $InterfaceName" -ForegroundColor Cyan
    Write-LogMessage -Message "Starting IP configuration prompts for interface: $InterfaceName" -Level "INFO"

    try {
        # Get and validate IP Address
            try {
                $IPAddress = Get-ValidatedInput -Prompt "Enter IP Address (e.g., 192.168.1.25)" `
                                               -ValidationFunction { param($ip) Test-ValidIPAddress -IPAddress $ip } `
                                               -ErrorMessage "Invalid IP address. Please enter a valid IPv4 address (e.g., 192.168.1.25)."
            } catch {
                Write-Host "Static IP configuration cancelled: Invalid IP address entered after all attempts." -ForegroundColor Yellow
                Write-LogMessage -Message "Static IP configuration cancelled: invalid IP address entered after all attempts." -Level "INFO"
                return $null
            }

        # Get and validate Subnet Mask
        $SubnetMask = Get-ValidatedInput -Prompt "Enter Subnet Mask (e.g., 255.255.255.0 or 24)" `
                                        -ValidationFunction { param($mask) Test-ValidSubnetMask -SubnetInput $mask } `
                                        -ErrorMessage "Invalid subnet mask. Please enter a valid subnet mask (e.g., 255.255.255.0) or prefix length (e.g., 24)."

        # Calculate prefix length for gateway suggestions
        $prefixLengthForGateway = Get-PrefixLength -SubnetInput $SubnetMask
        
        # Suggest and validate Gateway
        $suggestedGateways = @(Get-SuggestedGateway -IPAddress $IPAddress -PrefixLength $prefixLengthForGateway)
        $defaultGateway = if ($suggestedGateways.Count -gt 0) { $suggestedGateways[0] } else { $null }
        if ($defaultGateway) {
            Write-Host "Suggested Gateways: $($suggestedGateways -join ', ')" -ForegroundColor Yellow
        } else {
            Write-Host "No gateway can be suggested for this address and subnet." -ForegroundColor Yellow
        }

        $Gateway = $null
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            $GatewayInput = (Read-Host "Enter Gateway [Enter=$(if($defaultGateway){$defaultGateway}else{'none'}), last=alternate, full IP, 'none' to skip]").Trim()

            if ([string]::IsNullOrWhiteSpace($GatewayInput)) {
                $Gateway = $defaultGateway
                Write-LogMessage -Message "Using suggested gateway: $Gateway" -Level "INFO"
                break
            } elseif ($GatewayInput.ToLower() -eq "none") {
                $Gateway = $null
                Write-LogMessage -Message "User chose to skip gateway configuration." -Level "INFO"
                break
            } elseif ($GatewayInput.ToLower() -eq "last" -and $suggestedGateways.Count -gt 0) {
                $Gateway = $suggestedGateways[-1]
                Write-LogMessage -Message "User selected alternate suggested gateway: $Gateway" -Level "INFO"
                break
            } elseif (Test-ValidIPAddress -IPAddress $GatewayInput) {
                $Gateway = $GatewayInput
                Write-LogMessage -Message "User provided full gateway IP: $GatewayInput" -Level "INFO"
                break
            } else {
                Write-Host "Invalid gateway. Enter a full IPv4 address, last, none, or press Enter for the shown default." -ForegroundColor Red
                Write-LogMessage -Message "Invalid gateway provided by user: $GatewayInput. Re-prompting." -Level "WARN"
                if ($attempt -eq 3) {
                    Write-Host "Maximum attempts reached. Gateway will be skipped." -ForegroundColor Yellow
                    $Gateway = $null
                    Write-LogMessage -Message "Maximum attempts reached for gateway. Skipping gateway." -Level "WARN"
                }
            }
        }

        # Get and validate Primary DNS


        $PrimaryDNS = $null
        $suggestedSecondary = "1.0.0.1"
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            $PrimaryDNSInput = (Read-Host "Enter Primary DNS (default: 1.1.1.1; or $(Get-DnsServerPresetNames))").Trim()
            if ([string]::IsNullOrWhiteSpace($PrimaryDNSInput)) {
                $PrimaryDNSInput = "1.1.1.1"
            }
            $dnsPreset = Get-DnsServerPreset -Name $PrimaryDNSInput
            if ($dnsPreset) {
                # A service name gives both of its servers; the alternate is offered next.
                $PrimaryDNSInput = $dnsPreset.IPv4[0]
                $suggestedSecondary = $dnsPreset.IPv4[1]
            }
            if (Test-ValidDNSServer -DNSServer $PrimaryDNSInput) {
                $PrimaryDNS = $PrimaryDNSInput
                Write-LogMessage -Message "User provided primary DNS: $PrimaryDNSInput" -Level "INFO"
                break
            } else {
                Write-Host "Invalid DNS server. Please enter a valid IPv4 address." -ForegroundColor Red
                Write-LogMessage -Message "Invalid primary DNS provided by user: $PrimaryDNSInput. Re-prompting." -Level "WARN"
                if ($attempt -eq 3) {
                    Write-Host "Maximum attempts reached. Using default primary DNS: 1.1.1.1" -ForegroundColor Yellow
                    $PrimaryDNS = "1.1.1.1"
                    Write-LogMessage -Message "Maximum attempts reached for primary DNS. Using default." -Level "WARN"
                    break
                }
            }
        }

            # Get and validate Secondary DNS (optional)
            $SecondaryDNS = $null
            for ($attempt = 1; $attempt -le 3; $attempt++) {
                $SecondaryDNSInput = (Read-Host "Enter Secondary DNS [Enter to use suggested: $suggestedSecondary, type 'none' to skip]").Trim()
                if ($SecondaryDNSInput -eq "") {
                    $SecondaryDNS = $suggestedSecondary
                    Write-LogMessage -Message "Using suggested secondary DNS: $suggestedSecondary" -Level "INFO"
                    break
                } elseif ($SecondaryDNSInput.ToLower() -eq "none") {
                    $SecondaryDNS = $null
                    Write-LogMessage -Message "User chose to skip secondary DNS configuration." -Level "INFO"
                    break
                } elseif (Test-ValidDNSServer -DNSServer $SecondaryDNSInput) {
                    $SecondaryDNS = $SecondaryDNSInput
                    Write-LogMessage -Message "User provided secondary DNS: $SecondaryDNSInput" -Level "INFO"
                    break
                } else {
                    Write-Host "Invalid secondary DNS server. Please enter a valid IPv4 address." -ForegroundColor Red
                    Write-LogMessage -Message "Invalid secondary DNS provided by user: $SecondaryDNSInput. Re-prompting." -Level "WARN"
                    if ($attempt -eq 3) {
                        Write-Host "Maximum attempts reached. Skipping secondary DNS configuration." -ForegroundColor Yellow
                        $SecondaryDNS = $null
                        Write-LogMessage -Message "Maximum attempts reached for secondary DNS. Skipping." -Level "WARN"
                        break
                    }
                }
            }

        # Display configuration summary for confirmation
        Write-Host "`nConfiguration Summary:" -ForegroundColor Green
        Write-Host "IP Address: $IPAddress" -ForegroundColor White
        Write-Host "Subnet Mask: $SubnetMask" -ForegroundColor White
        Write-Host "Gateway: $(if($Gateway) { $Gateway } else { '(none)' })" -ForegroundColor White
        Write-Host "Primary DNS: $PrimaryDNS" -ForegroundColor White
        Write-Host "Secondary DNS: $(if($SecondaryDNS) { $SecondaryDNS } else { '(none)' })" -ForegroundColor White

        Write-Host ""
        if (-not (Read-YesNo -Prompt "Proceed with this configuration?" -Default $true)) {
            Write-Host "Configuration cancelled by user." -ForegroundColor Yellow
            Write-LogMessage -Message "IP configuration cancelled by user." -Level "INFO"
            return $null
        }

        Write-LogMessage -Message "IP configuration validated and confirmed by user." -Level "INFO"

        return @{
            IPAddress     = $IPAddress
            SubnetMask    = $SubnetMask
            Gateway       = $Gateway
            PrimaryDNS    = $PrimaryDNS
            SecondaryDNS  = $SecondaryDNS
        }

    } catch {
        $errorMessage = "Error during IP settings input: $_"
        Write-Host $errorMessage -ForegroundColor Red
        Write-LogMessage -Message $errorMessage -Level "ERROR"
        return $null
    }
}
#endregion

#region Static IPv4 and DHCP configuration

# Function to set static IP
function Set-StaticIP {
    <#
    .SYNOPSIS
        Configures a static IP address on a network interface.
    
    .DESCRIPTION
        Sets a static IP configuration including IP address, subnet mask, gateway, and DNS servers
        with extensive validation, retry logic, and rollback capability.
    
    .PARAMETER InterfaceName
        The name of the network interface to configure.
    
    .PARAMETER IPAddress
        The static IP address to assign.
    
    .PARAMETER SubnetMask
        The subnet mask in dotted decimal or CIDR notation (e.g., 255.255.255.0 or 24).
    
    .PARAMETER Gateway
        The default gateway IP address (optional).
    
    .PARAMETER PrimaryDNS
        The primary DNS server IP address.
    
    .PARAMETER SecondaryDNS
        The secondary DNS server IP address (optional).
    
    .PARAMETER MaxRetries
        Maximum number of retry attempts for each operation (default: 2).
    
    .PARAMETER RetryDelaySeconds
        Delay in seconds between retry attempts (default: 3).

    .PARAMETER AcceptWarnings
        Continue past the "address may be in use" and "address ends in .1" warnings without asking.
        For callers that already showed these warnings to the user (the window).

    .OUTPUTS
        $true when the configuration was applied and verified, otherwise $false.

    .EXAMPLE
        Set-StaticIP -InterfaceName "Ethernet0" -IPAddress "192.168.1.100" -SubnetMask "24" -Gateway "192.168.1.1" -PrimaryDNS "1.1.1.1"
    
    .NOTES
        Requires administrative privileges.
    #>
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='Medium')]
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$InterfaceName,
        
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$IPAddress,
        
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$SubnetMask,
        
        [string]$Gateway = $null,
        
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$PrimaryDNS,
        
        [string]$SecondaryDNS = $null,
        
        [ValidateRange(1,10)]
        [int]$MaxRetries = 2,
        
        [ValidateRange(1,30)]
        [int]$RetryDelaySeconds = 3,

        [switch]$AcceptWarnings
    )

    Write-Host "Configuring static IP" -ForegroundColor Cyan
    Write-LogMessage -Message "Setting static IP configuration for interface: $InterfaceName" -Level "INFO"
    
    # Backup current configuration for rollback capability
    $backupConfig = $null
    $configurationChanged = $false

    try {
        # === PRE-FLIGHT VALIDATION ===
        Write-Host "  Running pre-flight checks" -ForegroundColor Gray
        
        # 1. Parameter validation
        if ([string]::IsNullOrWhiteSpace($InterfaceName)) {
            throw "Interface name cannot be empty"
        }
        if ([string]::IsNullOrWhiteSpace($IPAddress)) {
            throw "IP address cannot be empty"
        }
        if ([string]::IsNullOrWhiteSpace($SubnetMask)) {
            throw "Subnet mask cannot be empty"
        }
        if ([string]::IsNullOrWhiteSpace($PrimaryDNS)) {
            throw "Primary DNS cannot be empty"
        }
        
        # 2. Validate IP address values
        if (-not (Test-ValidIPAddress -IPAddress $IPAddress)) {
            throw "Invalid IP address: $IPAddress"
        }
        
        # 3. Validate DNS values
        if (-not (Test-ValidDNSServer -DNSServer $PrimaryDNS)) {
            throw "Invalid Primary DNS address: $PrimaryDNS"
        }
        if ($SecondaryDNS -and -not (Test-ValidDNSServer -DNSServer $SecondaryDNS)) {
            throw "Invalid Secondary DNS address: $SecondaryDNS"
        }
        
        # 4. Validate Gateway value if provided
        if ($Gateway -and -not (Test-ValidIPAddress -IPAddress $Gateway)) {
            throw "Invalid Gateway address: $Gateway"
        }
        
        Write-LogMessage -Message "Parameter validation passed" -Level "DEBUG"
        
        # 5. Verify interface exists and is operational
        $adapter = Get-NetworkAdapterSafe -InterfaceName $InterfaceName
        if (-not $adapter) {
            throw "Interface '$InterfaceName' not found"
        }
        $nameProblem = Get-AdapterNameProblem -Name $InterfaceName
        if ($nameProblem) { throw $nameProblem }
        Write-LogMessage -Message "Interface verification successful: $InterfaceName" -Level "INFO"
        
        # 6. Check adapter status
        if ($adapter.Status -ne "Up") {
            Write-Host "  [WARN] Interface '$InterfaceName' status is: $($adapter.Status)" -ForegroundColor Yellow
            Write-Host "  Configuration may fail if the adapter is not connected" -ForegroundColor Yellow
            Write-LogMessage -Message "Warning: Interface status is $($adapter.Status), not Up" -Level "WARN"
        }

        if (-not $PSCmdlet.ShouldProcess($InterfaceName, "Configure static IPv4 address $IPAddress/$SubnetMask")) {
            Write-Host "Static IP configuration cancelled." -ForegroundColor Yellow
            Write-LogMessage -Message "Static IP configuration cancelled by ShouldProcess for $InterfaceName" -Level "WARN"
            return $false
        }
        
        # 7. Check for IP conflicts
        Write-Host "  Checking for IP conflicts" -ForegroundColor Gray
        if (Test-IPConflict -IPAddress $IPAddress -InterfaceName $InterfaceName) {
            Write-Host "  [WARNING] IP address $IPAddress may already be in use." -ForegroundColor Yellow
            if (-not $AcceptWarnings -and -not (Read-YesNo -Prompt "Continue anyway?" -Default $false)) {
                Write-Host "  Configuration cancelled by user due to IP conflict" -ForegroundColor Yellow
                Write-LogMessage -Message "Configuration cancelled by user after IP conflict was detected for $IPAddress" -Level "INFO"
                return $false
            }
        }
        
        # Backup current configuration for potential rollback
        Write-Host "  Creating configuration backup" -ForegroundColor Gray
        $backupConfig = Backup-NetworkConfiguration -InterfaceName $InterfaceName
        if ($backupConfig) {
            Write-LogMessage -Message "Current configuration backed up successfully" -Level "DEBUG"
        } else {
            throw "Cannot safely proceed without a configuration backup"
        }

        # Convert subnet mask to prefix length
        $prefixLength = Get-PrefixLength -SubnetInput $SubnetMask
        Write-LogMessage -Message "Subnet mask processed: $SubnetMask = /$prefixLength" -Level "INFO"
        
        # 7. Validate Gateway is in same subnet as IP (critical check!)
        $ipDetails = Get-IPv4NetworkDetails -IPAddress $IPAddress -PrefixLength $prefixLength
        if ($Gateway) {
            Write-Host "  Validating gateway subnet" -ForegroundColor Gray
            
            $gwDetails = Get-IPv4NetworkDetails -IPAddress $Gateway -PrefixLength $prefixLength
            
            # Compare networks
            if ($ipDetails.NetworkAddress -ne $gwDetails.NetworkAddress) {
                Write-Host "`n[ERROR] Gateway $Gateway is not in the same subnet as IP $IPAddress/$prefixLength" -ForegroundColor Red
                Write-Host "  IP Network: $($ipDetails.NetworkAddress)/$prefixLength" -ForegroundColor Yellow
                Write-Host "  Gateway Network: $($gwDetails.NetworkAddress)/$prefixLength" -ForegroundColor Yellow
                Write-LogMessage -Message "Gateway validation failed: Gateway $Gateway not in same subnet as IP $IPAddress (IP network: $($ipDetails.NetworkAddress), Gateway network: $($gwDetails.NetworkAddress))" -Level "ERROR"
                throw "Gateway must be in the same subnet as the IP address"
            }
            
            Write-LogMessage -Message "Gateway $Gateway validated successfully (network: $($ipDetails.NetworkAddress)/$prefixLength)" -Level "DEBUG"
            if ($prefixLength -lt 31 -and $gwDetails.IPValue -in @($ipDetails.NetworkValue, $ipDetails.BroadcastValue)) {
                throw 'Gateway cannot be the subnet network or broadcast address'
            }
        }

        # Validate IP is not gateway, broadcast, or network address
        Write-Host "  Validating IP configuration" -ForegroundColor Gray
        
        $ipOctets = $IPAddress -split '\.'
        $base = ($ipOctets[0..2] -join '.')
        
        # Check if IP matches gateway
        if ($Gateway -and $IPAddress -eq $Gateway) {
            Write-Host "`n[ERROR] Cannot set IP address to the gateway address ($Gateway)" -ForegroundColor Red
            Write-LogMessage -Message "Invalid configuration: IP address ($IPAddress) matches gateway address ($Gateway)" -Level "ERROR"
            return $false
        }
        
        # Check if IP is the network address for this subnet
        if ($prefixLength -lt 31 -and $ipDetails.IPValue -eq $ipDetails.NetworkValue) {
            Write-Host "`n[ERROR] Cannot set IP to network address ($($ipDetails.NetworkAddress)/$prefixLength)" -ForegroundColor Red
            Write-LogMessage -Message "Invalid configuration: IP address ($IPAddress) is the network address for /$prefixLength" -Level "ERROR"
            return $false
        }
        
        # Check if IP is the broadcast address for this subnet
        if ($prefixLength -lt 31 -and $ipDetails.IPValue -eq $ipDetails.BroadcastValue) {
            Write-Host "`n[ERROR] Cannot set IP to broadcast address ($($ipDetails.BroadcastAddress)/$prefixLength)" -ForegroundColor Red
            Write-LogMessage -Message "Invalid configuration: IP address ($IPAddress) is the broadcast address for /$prefixLength" -Level "ERROR"
            return $false
        }
        
        # Check if IP is .1 when it shouldn't be (common mistake - user enters gateway by accident)
        $lastOctet = [int]$ipOctets[3]
        if ($lastOctet -eq 1 -and $Gateway -and $Gateway -ne "$base.1") {
            Write-Host "`n[WARN] IP ends in .1 but gateway is $Gateway - is this intentional?" -ForegroundColor Yellow
            if (-not $AcceptWarnings -and -not (Read-YesNo -Prompt "Continue with IP $IPAddress and gateway $($Gateway)?" -Default $false)) {
                Write-Host "`n[ABORT] Configuration cancelled by user" -ForegroundColor Yellow
                Write-LogMessage -Message "Configuration cancelled by user after .1 IP confirmation prompt for $IPAddress" -Level "INFO"
                return $false
            }
        }

        # Disable DHCP before address changes so a lease cannot race the static apply.
        $configurationChanged = $true
        Set-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -Dhcp Disabled -ErrorAction Stop
        if ((Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction Stop).Dhcp -ne 'Disabled') {
            throw 'DHCP did not become disabled'
        }

        Write-Host "  Applying IP configuration" -ForegroundColor Gray
        # Manage the route independently. Never pass DefaultGateway to New-NetIPAddress.
        # Re-read on retry: a CIM error can occur after an address was created.
        $ipConfigured = $false
        for ($ipAttempt = 1; $ipAttempt -le $MaxRetries; $ipAttempt++) {
            try {
                $addresses = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address)
                $matching = @($addresses | Where-Object { $_.IPAddress -eq $IPAddress -and $_.PrefixLength -eq $prefixLength -and $_.PrefixOrigin -eq 'Manual' })
                $persistentAddresses = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore PersistentStore)
                $persistentMatch = @($persistentAddresses | Where-Object { $_.IPAddress -eq $IPAddress -and $_.PrefixLength -eq $prefixLength })
                if (-not $matching -or -not $persistentMatch) {
                    $oldTarget = @(@($addresses) + @($persistentAddresses) | Where-Object IPAddress -eq $IPAddress | Sort-Object IPAddress -Unique)
                    foreach ($address in $oldTarget) {
                        if (-not (Remove-IPv4AddressSafe -InterfaceName $InterfaceName -IPAddress $address.IPAddress)) {
                            throw "Could not remove old prefix or DHCP address for $IPAddress"
                        }
                    }
                    New-NetIPAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -IPAddress $IPAddress -PrefixLength $prefixLength -ErrorAction Stop | Out-Null
                } else {
                    Set-NetIPAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -IPAddress $IPAddress -SkipAsSource $false -ErrorAction Stop
                }
                Wait-IPv4AddressReady -InterfaceName $InterfaceName -IPAddress $IPAddress -PrefixLength $prefixLength
                if (-not (Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore PersistentStore |
                    Where-Object { $_.IPAddress -eq $IPAddress -and $_.PrefixLength -eq $prefixLength })) {
                    throw 'Static address was not saved in PersistentStore'
                }
                $ipConfigured = $true
                break
            } catch {
                if ($ipAttempt -eq $MaxRetries -or $_.Exception.Message -like 'Windows detected a duplicate*') { throw }
                Write-LogMessage -Message "Address attempt $ipAttempt failed: $_" -Level 'WARN'
                Start-Sleep -Seconds $RetryDelaySeconds
            }
        }
        if (-not $ipConfigured) { throw 'Static address did not become usable' }

        Write-Host "  Managing gateway route" -ForegroundColor Gray
        if (-not (Set-IPv4DefaultGatewaySafe -InterfaceName $InterfaceName -Gateway $Gateway)) {
            throw 'Failed to configure the default gateway'
        }
        # Keep old addresses until the replacement address and route are ready.
        $superseded = @(@(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address) + @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore PersistentStore) |
            Where-Object IPAddress -ne $IPAddress | Sort-Object IPAddress -Unique)
        foreach ($address in $superseded) {
            if (-not (Remove-IPv4AddressSafe -InterfaceName $InterfaceName -IPAddress $address.IPAddress)) {
                throw "Could not remove superseded address $($address.IPAddress)"
            }
        }

        # CRITICAL STEP 3: Configure DNS with retry mechanism
        Write-Host "  Configuring DNS" -ForegroundColor Gray
        $dnsServers = @()
        if ($PrimaryDNS) { $dnsServers += $PrimaryDNS }
        if ($SecondaryDNS) { $dnsServers += $SecondaryDNS }

        if ($dnsServers.Count -gt 0) {
            $dnsConfigured = $false
            
            for ($dnsAttempt = 1; $dnsAttempt -le $MaxRetries; $dnsAttempt++) {
                try {
                    Write-LogMessage -Message "Configuring DNS servers (attempt $dnsAttempt/$MaxRetries)" -Level "INFO"
                    
                    if (Set-IPv4DnsServersSafe -InterfaceName $InterfaceName -DNSServers $dnsServers) {
                        $dnsConfigured = $true
                        Write-LogMessage -Message "DNS servers configured and verified: $($dnsServers -join ', ')" -Level "INFO"
                        break
                    } else {
                        Write-LogMessage -Message "DNS verification failed on attempt $dnsAttempt" -Level "WARN"
                        if ($dnsAttempt -lt $MaxRetries) {
                            Start-Sleep -Seconds 1
                        }
                    }
                } catch {
                    Write-LogMessage -Message "Attempt $dnsAttempt to set DNS failed: $_" -Level "WARN"
                    if ($dnsAttempt -lt $MaxRetries) {
                        Start-Sleep -Seconds 1
                    }
                }
            }
            
            if (-not $dnsConfigured) {
                throw "DNS configuration did not verify"
            }
        } else {
            Write-LogMessage -Message "No DNS servers specified. Skipping DNS configuration." -Level "WARN"
        }

        # Clear DNS cache for immediate effect
        Write-Host "  Clearing DNS cache" -ForegroundColor Gray
        try {
            Clear-DnsClientCache -ErrorAction SilentlyContinue
            Write-LogMessage -Message "DNS cache cleared successfully" -Level "DEBUG"
        } catch {
            Write-LogMessage -Message "Could not clear DNS cache: $_" -Level "DEBUG"
        }
        
        # === FINAL STATE VERIFICATION ===
        Write-Host "  Performing final state verification" -ForegroundColor Gray
        Start-Sleep -Milliseconds 1500  # Give Windows time to settle (increased from 1000ms)
        Wait-IPv4AddressReady -InterfaceName $InterfaceName -IPAddress $IPAddress -PrefixLength $prefixLength
        
        $ipConfig = Get-NetIPConfiguration -InterfaceAlias $InterfaceName -ErrorAction Stop
        $verificationPassed = $true
        $verificationIssues = @()
        
        # Get IPv4Address (handle array or single object)
        $ipv4Info = if ($ipConfig.IPv4Address -is [array]) { 
            $ipConfig.IPv4Address | Where-Object { $_.IPAddress -eq $IPAddress } | Select-Object -First 1
        } else { 
            $ipConfig.IPv4Address 
        }
        
        # If we didn't find it by matching IP, try getting any IPv4 address
        if (-not $ipv4Info -and $ipConfig.IPv4Address) {
            $ipv4Info = if ($ipConfig.IPv4Address -is [array]) {
                $ipConfig.IPv4Address | Select-Object -First 1
            } else {
                $ipConfig.IPv4Address
            }
        }
        
        # Verify IP address
        if (-not $ipv4Info -or $ipv4Info.IPAddress -ne $IPAddress) {
            $actualIP = if ($ipv4Info) { $ipv4Info.IPAddress } else { "(none)" }
            $verificationIssues += "IP address mismatch (expected: $IPAddress, actual: $actualIP)"
            $verificationPassed = $false
        }
        
        # Verify prefix length
        if (-not $ipv4Info -or $ipv4Info.PrefixLength -ne $prefixLength) {
            $actualPrefix = if ($ipv4Info) { $ipv4Info.PrefixLength } else { "(none)" }
            $verificationIssues += "Prefix length mismatch (expected: /$prefixLength, actual: /$actualPrefix)"
            $verificationPassed = $false
        }
        
        # Verify gateway (if specified)
        if ($Gateway) {
            if (-not $ipConfig.IPv4DefaultGateway -or $ipConfig.IPv4DefaultGateway.NextHop -ne $Gateway) {
                $actualGw = if ($ipConfig.IPv4DefaultGateway) { $ipConfig.IPv4DefaultGateway.NextHop } else { "(none)" }
                $verificationIssues += "Gateway mismatch (expected: $Gateway, actual: $actualGw)"
                $verificationPassed = $false
            }
        }
        
        # Verify DNS
        $currentDNS = (Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses
        if (($currentDNS -join ',') -ne ($dnsServers -join ',')) {
            $verificationIssues += "DNS server order or values differ from the requested configuration"
            $verificationPassed = $false
        }
        
        # Verify DHCP is disabled
        $dhcpStatus = (Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4).Dhcp
        if ($dhcpStatus -ne 'Disabled') {
            $verificationIssues += "DHCP is still enabled (status: $dhcpStatus)"
            $verificationPassed = $false
        }
        
        if (-not $verificationPassed) { throw ($verificationIssues -join "; ") }

        # Keep DNS reachability as a quiet diagnostic; the apply step verifies configuration state.
        if ($verificationPassed -and $Gateway -and $currentDNS) {
            $reachableDns = @()
            foreach ($dnsServer in ($currentDNS | Where-Object { Test-ValidDNSServer -DNSServer $_ })) {
                if (Test-DNSConnectivity -DNSServer $dnsServer) {
                    $reachableDns += $dnsServer
                }
            }

            if ($reachableDns.Count -gt 0) {
                Write-LogMessage -Message "Post-configuration DNS diagnostic passed for: $($reachableDns -join ', ')" -Level "DEBUG"
            } elseif (Test-SystemDNSResolution) {
                Write-LogMessage -Message "Post-configuration DNS diagnostic passed via system resolver using configured DNS settings." -Level "DEBUG"
            } else {
                Write-LogMessage -Message "Post-configuration DNS diagnostic could not confirm reachability for configured DNS servers: $($currentDNS -join ', ')" -Level "DEBUG"
            }
        } elseif (-not $Gateway) {
            Write-LogMessage -Message "Skipped DNS reachability test because no gateway is configured" -Level "DEBUG"
        }
        
        # Show summary
        Write-Host "`n[OK] Static IP configuration successful" -ForegroundColor Green
        if ($verificationPassed) {
            Write-Host "  All parameters verified successfully" -ForegroundColor Green
        }
        
        Show-IPv4ConfigurationSummary -InterfaceName $InterfaceName -IPConfig $ipConfig -IPv4Address $ipv4Info -DHCPStatus $dhcpStatus
        
        Write-LogMessage -Message "Static IP configuration verified for ${InterfaceName}: $IPAddress/$prefixLength, gateway=$(if($Gateway){$Gateway}else{'none'}), dns=$($dnsServers -join ', ')" -Level "INFO"
        return $true
    } catch {
        $errorMessage = "Error: Unable to set static IP configuration. $_"
        Write-Host ""
        Write-Host "[FAIL] Configuration failed: $errorMessage" -ForegroundColor Red
        Write-LogMessage -Message $errorMessage -Level "CRITICAL"
        
        if ($configurationChanged -and $backupConfig) {
            Write-Host "`nRestoring previous network configuration" -ForegroundColor Yellow
            if (Restore-NetworkConfiguration -Backup $backupConfig) {
                Write-Host "[OK] Previous network settings restored" -ForegroundColor Green
            } else {
                Write-Host "[FAIL] Recovery incomplete. Use the saved backup and VM console to restore settings." -ForegroundColor Red
            }
        }
        return $false
    }
}

# Function to set DHCP configuration (optimized for speed and robustness)
function Set-DHCP {
    <#
    .SYNOPSIS
        Enables DHCP configuration on a network interface.
    
    .DESCRIPTION
        Switches a network interface to DHCP mode with automatic IP address assignment,
        including retry logic and validation.
    
    .PARAMETER InterfaceName
        The name of the network interface to configure.
    
    .PARAMETER MaxRetries
        Maximum number of attempts (default: 2).

    .PARAMETER RetryDelaySeconds
        Delay in seconds between retry attempts (default: 2).

    .PARAMETER LeaseTimeoutSeconds
        How long each attempt waits for a usable lease (default: 30). Switch ports running
        spanning tree without PortFast often need about 30 seconds before DHCP traffic passes.

    .EXAMPLE
        Set-DHCP -InterfaceName "Ethernet0"

    .NOTES
        Requires administrative privileges.
    #>
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='Medium')]
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$InterfaceName,

        [ValidateRange(1,10)]
        [int]$MaxRetries = 2,

        [ValidateRange(1,30)]
        [int]$RetryDelaySeconds = 2,

        [ValidateRange(5,120)]
        [int]$LeaseTimeoutSeconds = 30
    )

    # Input validation
    if ([string]::IsNullOrWhiteSpace($InterfaceName)) {
        Write-Host "Error: No interface name provided." -ForegroundColor Red
        Write-LogMessage -Message "Error: No interface name provided for DHCP configuration." -Level "ERROR"
        return $false
    }

    Write-LogMessage -Message "Switching to DHCP for interface: $InterfaceName" -Level "INFO"

    $nameProblem = Get-AdapterNameProblem -Name $InterfaceName
    if ($nameProblem) {
        Write-Host "[ERROR] $nameProblem" -ForegroundColor Red
        Write-LogMessage -Message "DHCP not enabled: the adapter name contains pattern characters" -Level "ERROR"
        return $false
    }

    # Validate interface exists and is operational
    try {
        $interface = Get-NetworkAdapterSafe -InterfaceName $InterfaceName
        if (-not $interface) {
            throw "Interface '$InterfaceName' not found"
        }
        if ($interface.Status -ne "Up") {
            Write-Host "Warning: Interface '$InterfaceName' is not 'Up' (status: $($interface.Status))" -ForegroundColor Yellow
            Write-LogMessage -Message "Interface '$InterfaceName' status: $($interface.Status)" -Level "WARN"
        }
    } catch {
        Write-Host "Error: Interface '$InterfaceName' not found." -ForegroundColor Red
        Write-LogMessage -Message "Interface '$InterfaceName' not found: $_" -Level "ERROR"
        return $false
    }

    if (-not $PSCmdlet.ShouldProcess($InterfaceName, "Enable DHCP and reset IPv4 DNS server addresses")) {
        Write-Host "DHCP configuration cancelled." -ForegroundColor Yellow
        Write-LogMessage -Message "DHCP configuration cancelled by ShouldProcess for $InterfaceName" -Level "WARN"
        return $false
    }

    $backupConfig = Backup-NetworkConfiguration -InterfaceName $InterfaceName
    if (-not $backupConfig) {
        Write-Host '[FAIL] Cannot safely proceed without a configuration backup.' -ForegroundColor Red
        return $false
    }
    # Retry mechanism for DHCP configuration
    for ($attempt = 1; $attempt -le $MaxRetries; $attempt++) {
        try {
            if ($MaxRetries -gt 1) {
                Write-Host "Configuring DHCP (attempt $attempt/$MaxRetries)" -ForegroundColor Cyan
            } else {
                Write-Host "Configuring DHCP" -ForegroundColor Cyan
            }
            
            # Step 1: Clear existing IP configuration (parallel operations where possible)
            Write-Host "  Releasing existing configuration" -ForegroundColor Gray
            Set-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -Dhcp Disabled -ErrorAction Stop
            if (-not (Set-IPv4DefaultGatewaySafe -InterfaceName $InterfaceName)) { throw 'Could not clear static default routes' }
            
            # Remove ALL existing IP addresses (IPv4 only for speed)
            # This ensures we clear both static IPs and APIPA addresses (169.254.x.x) left from previous configs
            $existingIPs = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address)
            if ($existingIPs) {
                foreach ($ip in $existingIPs) {
                    if (-not (Remove-IPv4AddressSafe -InterfaceName $InterfaceName -IPAddress $ip.IPAddress -PrefixLength $ip.PrefixLength)) {
                        throw "Could not remove old address $($ip.IPAddress)"
                    }
                }
            }

            # Step 2: Enable DHCP and reset DNS
            Write-Host "  Enabling DHCP" -ForegroundColor Gray

            Set-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -Dhcp Enabled -ErrorAction Stop
            if (-not (Reset-IPv4DnsServersSafe -InterfaceName $InterfaceName)) {
                throw "Failed to reset DNS server addresses"
            }

            Start-Sleep -Milliseconds 500
            $dhcpStatus = (Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction Stop).Dhcp
            if ($dhcpStatus -ne "Enabled") {
                throw "DHCP enable verification failed. Current DHCP status: $dhcpStatus"
            }

            # Step 3: Trigger DHCP renewal without disconnecting (important for Wi-Fi)
            Write-Host "  Renewing DHCP lease" -ForegroundColor Gray
            
            # DHCP is already enabled, so the Windows DHCP client keeps trying on its own. A renewal
            # that fails early (for example while a switch port is still blocking) is not final:
            # only a missing lease at the end of the wait fails this attempt.
            try {
                Invoke-InterfaceDHCPRenewal -InterfaceName $InterfaceName
            } catch {
                Write-Host "  DHCP renewal not confirmed yet; waiting for a lease" -ForegroundColor DarkYellow
                Write-LogMessage -Message "DHCP renewal on attempt $attempt not confirmed: $($_.Exception.Message)" -Level "WARN"
            }

            # Step 4: Wait for DHCP lease
            $maxWait = $LeaseTimeoutSeconds
            $waitInterval = 0.5 # Check every 500ms
            $waitTime = 0
            $dhcpSuccess = $false

            Write-Host "  Waiting for DHCP lease (timeout: ${maxWait}s)" -NoNewline -ForegroundColor Gray

            while ($waitTime -lt $maxWait -and -not $dhcpSuccess) {
                Start-Sleep -Milliseconds ($waitInterval * 1000)
                $waitTime += $waitInterval

                try {
                    $ipConfig = Get-NetIPConfiguration -InterfaceAlias $InterfaceName -ErrorAction SilentlyContinue
                    if ($ipConfig -and $ipConfig.IPv4Address -and $ipConfig.IPv4Address.IPAddress) {
                        
                        # Check if we got a valid DHCP address (not APIPA)
                        $lease = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address |
                            Where-Object { $_.PrefixOrigin -eq 'Dhcp' -and $_.AddressState -eq 'Preferred' -and
                                $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '0.0.0.0' })
                        if ($lease.Count -gt 0) {
                            $dhcpSuccess = $true
                            break
                        }
                    }
                } catch {
                    # Continue waiting - interface may not be ready yet
                    Write-LogMessage -Message "Waiting for DHCP address assignment: $_" -Level "DEBUG"
                }
                
                Write-Host "." -NoNewline -ForegroundColor Gray
            }
            Write-Host "" # New line after dots

            # Step 5: Clean up any APIPA addresses that may have been assigned during DHCP wait
            if ($dhcpSuccess) {
                # Remove any APIPA (169.254.x.x) or other stray IP addresses
                $allIPs = Get-NetIPAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue
                foreach ($ip in $allIPs) {
                    # Remove APIPA addresses or multiple IPs, keeping only the DHCP-assigned one
                    if ($ip.IPAddress -like "169.254.*" -or ($allIPs.Count -gt 1 -and $ip.PrefixOrigin -eq "WellKnown")) {
                        if (Remove-IPv4AddressSafe -InterfaceName $InterfaceName -IPAddress $ip.IPAddress -Quiet) {
                            Write-LogMessage -Message "Removed stray IP address: $($ip.IPAddress)" -Level "DEBUG"
                        }
                    }
                }
                
                # Re-fetch clean config
                Start-Sleep -Milliseconds 500
                $ipConfig = Get-NetIPConfiguration -InterfaceAlias $InterfaceName -ErrorAction Stop
                $dhcpStatus = (Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp
                
                Write-Host "`n[OK] DHCP configuration successful" -ForegroundColor Green
                Show-IPv4ConfigurationSummary -InterfaceName $InterfaceName -IPConfig $ipConfig -DHCPStatus $dhcpStatus
                
                Write-LogMessage -Message "DHCP configuration applied successfully for $InterfaceName in attempt $attempt." -Level "INFO"
                
                # Clear DNS cache for immediate effect
                Clear-DnsClientCache -ErrorAction SilentlyContinue
                
                return $true
            } else {
                # Check if we got APIPA address
                $ipConfig = Get-NetIPConfiguration -InterfaceAlias $InterfaceName -ErrorAction SilentlyContinue
                if ($ipConfig -and $ipConfig.IPv4Address.IPAddress -like "169.254.*") {
                    Write-Host "Warning: Received APIPA address ($($ipConfig.IPv4Address.IPAddress)). Network may have DHCP issues." -ForegroundColor Yellow
                    Write-LogMessage -Message "APIPA address assigned on attempt $attempt. Possible network DHCP issue." -Level "WARN"
                } else {
                    Write-Host "Warning: No valid IP address received within timeout period." -ForegroundColor Yellow
                    Write-LogMessage -Message "No valid IP address received on attempt $attempt." -Level "WARN"
                }

                if ($attempt -lt $MaxRetries) {
                    Write-Host "Retrying in $RetryDelaySeconds seconds" -ForegroundColor Yellow
                    Start-Sleep -Seconds $RetryDelaySeconds
                }
            }

        } catch {
            $errorMessage = "Attempt $attempt failed: $_"
            Write-Host $errorMessage -ForegroundColor Red
            Write-LogMessage -Message $errorMessage -Level "ERROR"
            
            if ($attempt -lt $MaxRetries) {
                Write-Host "Retrying in $RetryDelaySeconds seconds" -ForegroundColor Yellow
                Start-Sleep -Seconds $RetryDelaySeconds
            }
        }
    }

    # If we get here, all attempts failed
    Write-Host "Failed to configure DHCP after $MaxRetries attempts." -ForegroundColor Red
    Write-Host "Available interfaces:" -ForegroundColor Yellow
    Get-NetAdapter | Select-Object Name, Status, LinkSpeed | Format-Table -AutoSize | Out-Host
    Write-LogMessage -Message "Failed to configure DHCP for $InterfaceName after $MaxRetries attempts." -Level "CRITICAL"
    if (Restore-NetworkConfiguration -Backup $backupConfig) {
        Write-Host '[OK] Previous network settings restored.' -ForegroundColor Green
    } else {
        Write-Host '[FAIL] Recovery incomplete. Restore settings using the saved backup and local console.' -ForegroundColor Red
    }
    return $false
}
#endregion

#region IPv6 configuration

function Write-IPv6ConfigurationSummary {
    <# .SYNOPSIS
        Prints the IPv6 settings of one adapter after a change.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName)
    $adapter = Get-NetworkAdapterSafe -InterfaceName $InterfaceName
    if (-not $adapter) { return }
    $info = Get-IPv6AdapterInfo -InterfaceIndex $adapter.ifIndex -Connectivity ''
    Write-Host "`nIPv6 on ${InterfaceName}: $(if ($info.Enabled) { $info.Mode } else { 'turned off' })" -ForegroundColor Cyan
    if (-not $info.Enabled) { return }
    foreach ($address in @($info.Addresses | Where-Object Scope -ne 'Loopback')) {
        $label = if ($address.Temporary) { 'Temporary' } else { $address.Scope }
        $state = if ($address.State -ne 'Preferred') { " ($($address.State))" } else { '' }
        Write-Host ("  {0,-13} {1}/{2}{3}" -f $label, $address.Address, $address.PrefixLength, $state) -ForegroundColor White
    }
    Write-Host ("  {0,-13} {1}" -f 'Gateway', $(if ($info.Gateway) { $info.Gateway } else { '(none)' })) -ForegroundColor White
    Write-Host ("  {0,-13} {1}" -f 'DNS servers', $(if ($info.DnsServers.Count) { $info.DnsServers -join ', ' } else { '(none; IPv4 DNS answers IPv6 lookups too)' })) -ForegroundColor White
}

function Get-IPv6ChangeTarget {
    <#
    .SYNOPSIS
        Checks the adapter and makes the backup an IPv6 change starts with. Returns the backup, or
        $null after saying why the change cannot go ahead.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName, [switch]$AllowIPv6Off)
    $nameProblem = Get-AdapterNameProblem -Name $InterfaceName
    if ($nameProblem) {
        Write-Host "[ERROR] $nameProblem" -ForegroundColor Red
        Write-LogMessage -Message "IPv6 not changed: the adapter name contains pattern characters" -Level "ERROR"
        return $null
    }
    if (-not (Get-NetworkAdapterSafe -InterfaceName $InterfaceName)) {
        Write-Host "[ERROR] Adapter '$InterfaceName' was not found." -ForegroundColor Red
        Write-LogMessage -Message "IPv6 not changed: adapter '$InterfaceName' not found" -Level "ERROR"
        return $null
    }
    $backup = Backup-NetworkConfiguration -InterfaceName $InterfaceName -IncludeIPv6
    if (-not $backup -or -not $backup.IPv6) {
        Write-Host '[FAIL] Cannot safely proceed without a configuration backup.' -ForegroundColor Red
        return $null
    }
    if (-not $AllowIPv6Off -and -not $backup.IPv6.Enabled) {
        Write-Host "[ERROR] IPv6 is turned off for '$InterfaceName'. Turn it on first." -ForegroundColor Red
        Write-LogMessage -Message "IPv6 not changed: IPv6 is turned off for $InterfaceName" -Level "WARN"
        return $null
    }
    return $backup
}

function Undo-IPv6Change {
    <# .SYNOPSIS
        Reports a failed IPv6 change and puts the previous IPv6 settings back.
    #>
    param ([Parameter(Mandatory=$true)][hashtable]$Backup, [Parameter(Mandatory=$true)][string]$Message)
    Write-Host "[FAIL] $Message" -ForegroundColor Red
    Write-LogMessage -Message "IPv6 change failed on $($Backup.Interface): $Message" -Level "ERROR"
    if (Restore-IPv6Configuration -Backup $Backup) {
        Write-Host '[OK] Previous IPv6 settings restored.' -ForegroundColor Green
    } else {
        Write-Host '[FAIL] Recovery incomplete. Restore the IPv6 settings using the saved backup and local console.' -ForegroundColor Red
    }
}

function Set-StaticIPv6 {
    <#
    .SYNOPSIS
        Gives an adapter a static IPv6 address, with an optional gateway and DNS servers.
    .DESCRIPTION
        Turns off router discovery and DHCPv6, so the adapter stops taking automatic IPv6
        addresses, and removes the other global and unique local IPv6 addresses. The link-local
        address stays. IPv4 is not touched. Makes a backup first and restores the previous IPv6
        settings when something fails.
    .PARAMETER AcceptWarnings
        Continue past the warnings of Test-IPv6StaticInput without asking. For callers that
        already showed them (the window).
    .OUTPUTS
        $true when the settings were applied and verified, otherwise $false.
    #>
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='Medium')]
    param (
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$InterfaceName,
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$IPAddress,
        [string]$PrefixLength = '64',
        [string]$Gateway,
        [string]$PrimaryDNS,
        [string]$SecondaryDNS,
        [switch]$AcceptWarnings
    )
    Write-Host "Configuring static IPv6" -ForegroundColor Cyan
    Write-LogMessage -Message "Setting static IPv6 configuration for interface: $InterfaceName" -Level "INFO"
    $check = Test-IPv6StaticInput -IPAddress $IPAddress -PrefixLength $PrefixLength -Gateway $Gateway -PrimaryDNS $PrimaryDNS -SecondaryDNS $SecondaryDNS
    if (-not $check.IsValid) {
        foreach ($problem in $check.Errors.Values) { Write-Host "[ERROR] $problem" -ForegroundColor Red }
        Write-LogMessage -Message "Static IPv6 not applied: invalid input" -Level "ERROR"
        return $false
    }
    $values = $check.Values
    foreach ($warning in @($check.Warnings)) {
        Write-Host "[WARN] $warning" -ForegroundColor Yellow
        if (-not $AcceptWarnings -and -not (Read-YesNo -Prompt 'Continue anyway?' -Default $false)) {
            Write-Host 'Static IPv6 cancelled.' -ForegroundColor Yellow
            return $false
        }
    }
    $inUse = @(Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -eq $values.IPAddress -and $_.InterfaceAlias -ne $InterfaceName })
    if ($inUse) {
        Write-Host "[ERROR] $($values.IPAddress) is already used by '$($inUse[0].InterfaceAlias)' on this computer." -ForegroundColor Red
        return $false
    }
    if (-not $PSCmdlet.ShouldProcess($InterfaceName, "Set static IPv6 $($values.IPAddress)/$($values.PrefixLength)")) {
        Write-Host 'Static IPv6 cancelled.' -ForegroundColor Yellow
        return $false
    }
    $backup = Get-IPv6ChangeTarget -InterfaceName $InterfaceName
    if (-not $backup) { return $false }
    try {
        Write-Host "  Turning off automatic IPv6 addresses" -ForegroundColor Gray
        Set-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv6 -RouterDiscovery Disabled -Dhcp Disabled -ErrorAction Stop
        $stores = @{
            ActiveStore = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -AddressFamily IPv6)
            PersistentStore = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore PersistentStore -AddressFamily IPv6)
        }
        $keep = @($stores.ActiveStore + $stores.PersistentStore | Where-Object {
            $_.IPAddress -eq $values.IPAddress -and [int]$_.PrefixLength -eq $values.PrefixLength -and $_.PrefixOrigin -eq 'Manual' })
        $present = @($stores.ActiveStore | Where-Object { $keep -contains $_ }).Count -and @($stores.PersistentStore | Where-Object { $keep -contains $_ }).Count
        $old = @($stores.ActiveStore + $stores.PersistentStore | Where-Object {
            $_.PrefixOrigin -ne 'WellKnown' -and ([string]$_.IPAddress) -notmatch '^fe[89ab][0-9a-f]:' -and -not ($present -and $keep -contains $_) } |
            Sort-Object IPAddress -Unique)
        foreach ($address in $old) {
            if (-not (Remove-IPv4AddressSafe -InterfaceName $InterfaceName -IPAddress $address.IPAddress -AddressFamily IPv6)) { throw "Could not remove $($address.IPAddress)" }
        }
        if (-not $present) {
            Write-Host "  Setting $($values.IPAddress)/$($values.PrefixLength)" -ForegroundColor Gray
            New-NetIPAddress -InterfaceAlias $InterfaceName -AddressFamily IPv6 -IPAddress $values.IPAddress -PrefixLength $values.PrefixLength -ErrorAction Stop | Out-Null
        }
        # Windows checks the network for the same address first (duplicate address detection).
        Wait-IPv4AddressReady -InterfaceName $InterfaceName -IPAddress $values.IPAddress -PrefixLength $values.PrefixLength -AddressFamily IPv6
        Write-Host "  Setting the gateway" -ForegroundColor Gray
        if (-not (Set-IPv4DefaultGatewaySafe -InterfaceName $InterfaceName -Gateway $values.Gateway -AddressFamily IPv6)) { throw 'Could not set the IPv6 gateway' }
        $dns = @(@($values.PrimaryDNS, $values.SecondaryDNS) | Where-Object { $_ })
        if ($dns.Count) {
            if (-not (Set-IPv4DnsServersSafe -InterfaceName $InterfaceName -DNSServers $dns -AddressFamily IPv6)) { throw 'Could not set the IPv6 DNS servers' }
        } elseif (-not (Reset-IPv4DnsServersSafe -InterfaceName $InterfaceName -AddressFamily IPv6)) { throw 'Could not clear the IPv6 DNS servers' }
        Clear-DnsClientCache -ErrorAction SilentlyContinue
    } catch {
        Undo-IPv6Change -Backup $backup -Message $_.Exception.Message
        return $false
    }
    Write-Host "`n[OK] Static IPv6 applied" -ForegroundColor Green
    if (-not $values.Gateway) { Write-Host "  Without a gateway, IPv6 only reaches devices in $($values.IPAddress)/$($values.PrefixLength)." -ForegroundColor Gray }
    Write-IPv6ConfigurationSummary -InterfaceName $InterfaceName
    Write-LogMessage -Message "Static IPv6 $($values.IPAddress)/$($values.PrefixLength) applied to $InterfaceName" -Level "INFO"
    return $true
}

function Set-IPv6Automatic {
    <#
    .SYNOPSIS
        Lets an adapter take its IPv6 settings from the network again (router advertisements and
        DHCPv6), removing static IPv6 addresses, gateway and DNS servers.
    .OUTPUTS
        $true when the settings were changed and verified. A network without IPv6 is not a
        failure: the adapter then keeps only its link-local address.
    #>
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='Medium')]
    param (
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$InterfaceName,
        [ValidateRange(0,60)][int]$WaitSeconds = 10
    )
    Write-Host "Switching IPv6 to automatic" -ForegroundColor Cyan
    Write-LogMessage -Message "Switching IPv6 to automatic for interface: $InterfaceName" -Level "INFO"
    if (-not $PSCmdlet.ShouldProcess($InterfaceName, 'Use automatic IPv6 settings')) {
        Write-Host 'Automatic IPv6 cancelled.' -ForegroundColor Yellow
        return $false
    }
    $backup = Get-IPv6ChangeTarget -InterfaceName $InterfaceName
    if (-not $backup) { return $false }
    try {
        Write-Host "  Removing static IPv6 settings" -ForegroundColor Gray
        $manual = @(@(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -AddressFamily IPv6) +
            @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore PersistentStore -AddressFamily IPv6) |
            Where-Object PrefixOrigin -eq 'Manual' | Sort-Object IPAddress -Unique)
        foreach ($address in $manual) {
            if (-not (Remove-IPv4AddressSafe -InterfaceName $InterfaceName -IPAddress $address.IPAddress -AddressFamily IPv6)) { throw "Could not remove $($address.IPAddress)" }
        }
        if (-not (Set-IPv4DefaultGatewaySafe -InterfaceName $InterfaceName -AddressFamily IPv6)) { throw 'Could not remove the IPv6 gateway' }
        if (-not (Reset-IPv4DnsServersSafe -InterfaceName $InterfaceName -AddressFamily IPv6)) { throw 'Could not reset the IPv6 DNS servers' }
        Write-Host "  Turning on router discovery and DHCPv6" -ForegroundColor Gray
        Set-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv6 -RouterDiscovery Enabled -Dhcp Enabled -ErrorAction Stop
        $interface = Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv6 -ErrorAction Stop
        if ([string]$interface.RouterDiscovery -ne 'Enabled' -or [string]$interface.Dhcp -ne 'Enabled') { throw 'Automatic IPv6 did not verify' }
        Clear-DnsClientCache -ErrorAction SilentlyContinue
    } catch {
        Undo-IPv6Change -Backup $backup -Message $_.Exception.Message
        return $false
    }
    $learned = @()
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    if ($WaitSeconds) { Write-Host "  Waiting for an address from the network" -NoNewline -ForegroundColor Gray }
    while ($WaitSeconds -and (Get-Date) -lt $deadline) {
        $learned = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -AddressFamily IPv6 |
            Where-Object { $_.PrefixOrigin -in @('RouterAdvertisement', 'Dhcp') -and $_.AddressState -eq 'Preferred' })
        if ($learned.Count) { break }
        Write-Host "." -NoNewline -ForegroundColor Gray
        Start-Sleep -Milliseconds 500
    }
    if ($WaitSeconds) { Write-Host "" }
    Write-Host "`n[OK] IPv6 is automatic" -ForegroundColor Green
    if ($WaitSeconds -and -not $learned.Count) {
        Write-Host "  No IPv6 address from the network yet. The network may not offer IPv6; Windows keeps listening." -ForegroundColor Yellow
    }
    Write-IPv6ConfigurationSummary -InterfaceName $InterfaceName
    Write-LogMessage -Message "IPv6 set to automatic on $InterfaceName" -Level "INFO"
    return $true
}

function Set-IPv6Enabled {
    <#
    .SYNOPSIS
        Turns IPv6 on or off for one adapter (its Internet Protocol Version 6 binding).
    .DESCRIPTION
        IPv4 keeps working. Microsoft advises against turning IPv6 off: Windows prefers it, and
        some features expect it. Turning it off for one adapter is still a common way around
        networks with broken IPv6.
    .OUTPUTS
        $true when IPv6 is in the requested state.
    #>
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='Medium')]
    param (
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$InterfaceName,
        [Parameter(Mandatory=$true)][bool]$Enabled
    )
    $word = if ($Enabled) { 'on' } else { 'off' }
    Write-Host "Turning IPv6 $word" -ForegroundColor Cyan
    Write-LogMessage -Message "Turning IPv6 $word for interface: $InterfaceName" -Level "INFO"
    if (-not $PSCmdlet.ShouldProcess($InterfaceName, "Turn IPv6 $word")) {
        Write-Host 'Nothing was changed.' -ForegroundColor Yellow
        return $false
    }
    $backup = Get-IPv6ChangeTarget -InterfaceName $InterfaceName -AllowIPv6Off
    if (-not $backup) { return $false }
    if ([bool]$backup.IPv6.Enabled -eq $Enabled) {
        Write-Host "[OK] IPv6 is already $word for '$InterfaceName'." -ForegroundColor Green
        return $true
    }
    $escaped = [System.Management.Automation.WildcardPattern]::Escape($InterfaceName)
    try {
        if ($Enabled) {
            Enable-NetAdapterBinding -Name $escaped -ComponentID 'ms_tcpip6' -ErrorAction Stop
            Wait-IPv6Interface -InterfaceName $InterfaceName
        } else {
            Disable-NetAdapterBinding -Name $escaped -ComponentID 'ms_tcpip6' -ErrorAction Stop
        }
        if ([bool](@(Get-NetAdapterBinding -Name $escaped -ComponentID 'ms_tcpip6' -ErrorAction Stop)[0].Enabled) -ne $Enabled) { throw "IPv6 did not turn $word" }
    } catch {
        Undo-IPv6Change -Backup $backup -Message $_.Exception.Message
        return $false
    }
    Write-Host "`n[OK] IPv6 is $word for '$InterfaceName'" -ForegroundColor Green
    if ($Enabled) { Write-IPv6ConfigurationSummary -InterfaceName $InterfaceName }
    Write-LogMessage -Message "IPv6 turned $word on $InterfaceName" -Level "INFO"
    return $true
}

function Read-IPv6StaticSettings {
    <#
    .SYNOPSIS
        Asks for static IPv6 settings in the console. Enter keeps the value shown; - clears an
        optional one. Returns the checked values, or $null when cancelled.
    #>
    param ([hashtable]$Defaults = @{})
    $current = @{ IPAddress = ''; PrefixLength = '64'; Gateway = ''; PrimaryDNS = ''; SecondaryDNS = '' }
    foreach ($key in @($Defaults.Keys)) { if ($current.ContainsKey($key) -and $Defaults[$key]) { $current[$key] = [string]$Defaults[$key] } }
    $prompts = [ordered]@{
        IPAddress = 'IPv6 address (such as fd12:3456:789a:1::10)'
        PrefixLength = 'Prefix length'
        Gateway = 'Gateway (optional, often fe80::1)'
        PrimaryDNS = "Preferred DNS server (optional; or $(Get-DnsServerPresetNames))"
        SecondaryDNS = 'Alternate DNS server (optional)'
    }
    for ($round = 1; $round -le 3; $round++) {
        foreach ($field in $prompts.Keys) {
            $shown = if ($current[$field]) { " [$($current[$field])]" } else { '' }
            $answer = (Read-Host "  $($prompts[$field])$shown").Trim()
            $preset = if ($field -eq 'PrimaryDNS') { Get-DnsServerPreset -Name $answer } else { $null }
            if ($preset) {
                # A service name fills in both of its servers; the alternate one can still be changed.
                $current.PrimaryDNS = $preset.IPv6[0]
                $current.SecondaryDNS = $preset.IPv6[1]
                Write-Host "    $($preset.Name): $($preset.IPv6 -join ', ')" -ForegroundColor Gray
            }
            elseif ($answer -eq '-' -and $field -ne 'IPAddress') { $current[$field] = '' }
            elseif ($answer) { $current[$field] = $answer }
        }
        $check = Test-IPv6StaticInput @current
        if ($check.IsValid) { return $check.Values }
        foreach ($problem in $check.Errors.GetEnumerator()) { Write-Host "  [ERROR] $($prompts[$problem.Key]): $($problem.Value)" -ForegroundColor Red }
        if (-not (Read-YesNo -Prompt 'Correct the settings?' -Default $true)) { return $null }
    }
    return $null
}

function Invoke-IPv6Settings {
    <#
    .SYNOPSIS
        The console's IPv6 settings: shows the current state, then static, automatic, or IPv6
        on or off for the selected adapter.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName)
    $adapter = Get-NetworkAdapterSafe -InterfaceName $InterfaceName
    if (-not $adapter) { Write-Host "[ERROR] Adapter '$InterfaceName' was not found." -ForegroundColor Red; return }
    $info = Get-IPv6AdapterInfo -InterfaceIndex $adapter.ifIndex -Connectivity ''
    Write-IPv6ConfigurationSummary -InterfaceName $InterfaceName
    Write-Host ""
    # Only an address from a DHCPv6 server has a lease to renew.
    $hasLease = @($info.Addresses | Where-Object PrefixOrigin -eq 'Dhcp').Count -gt 0
    if ($info.Enabled) {
        $renewText = if ($hasLease) { '    [4] Renew DHCPv6' } else { '' }
        Write-Host "  [1] Static IPv6    [2] Automatic    [3] Turn IPv6 off$renewText    [0] Back" -ForegroundColor Cyan
    } else {
        Write-Host "  [3] Turn IPv6 on    [0] Back" -ForegroundColor Cyan
    }
    $choice = (Read-Host "  Choice").Trim()
    $problem = Get-AdapterNameProblem -Name $InterfaceName
    if ($choice -in @('1', '2', '3', '4') -and $problem) {
        Write-Host "[ERROR] $problem" -ForegroundColor Red
        Write-Host "  Rename it under [6] Switch adapter, then N." -ForegroundColor Yellow
        return
    }
    $remote = if ($env:SESSIONNAME -like 'RDP-*') { ' This is a Remote Desktop session; if it runs over IPv6 on this adapter, you may be disconnected.' } else { '' }
    switch ($choice) {
        '1' {
            if (-not $info.Enabled) { return }
            $manual = @($info.Addresses | Where-Object { $_.PrefixOrigin -eq 'Manual' -and $_.Scope -ne 'Link-local' })
            $defaults = @{ Gateway = $info.Gateway }
            if ($manual.Count) { $defaults.IPAddress = $manual[0].Address; $defaults.PrefixLength = [string]$manual[0].PrefixLength }
            if ($info.DnsServers.Count) { $defaults.PrimaryDNS = $info.DnsServers[0] }
            if ($info.DnsServers.Count -gt 1) { $defaults.SecondaryDNS = $info.DnsServers[1] }
            Write-Host "`n  Enter keeps the value in brackets; - clears an optional one." -ForegroundColor Gray
            $values = Read-IPv6StaticSettings -Defaults $defaults
            if (-not $values) { Write-Host "`n[WARN] Configuration cancelled by user" -ForegroundColor Yellow; return }
            Write-Host "`n  Static IPv6 replaces the automatic IPv6 addresses of '$InterfaceName'. IPv4 does not change.$remote" -ForegroundColor Yellow
            if (-not (Read-YesNo -Prompt "  Apply $($values.IPAddress)/$($values.PrefixLength)?" -Default $false)) { Write-Host "`n[WARN] Nothing was changed" -ForegroundColor Yellow; return }
            $null = Set-StaticIPv6 -InterfaceName $InterfaceName -IPAddress $values.IPAddress -PrefixLength $values.PrefixLength `
                -Gateway $values.Gateway -PrimaryDNS $values.PrimaryDNS -SecondaryDNS $values.SecondaryDNS
        }
        '2' {
            if (-not $info.Enabled) { return }
            Write-Host "`n  '$InterfaceName' then takes its IPv6 settings from the network. Static IPv6 settings are removed.$remote" -ForegroundColor Yellow
            if (-not (Read-YesNo -Prompt '  Use automatic IPv6?' -Default $false)) { Write-Host "`n[WARN] Nothing was changed" -ForegroundColor Yellow; return }
            $null = Set-IPv6Automatic -InterfaceName $InterfaceName
        }
        '3' {
            if ($info.Enabled) {
                Write-Host "`n  IPv4 keeps working. Microsoft advises against turning IPv6 off; do it only when IPv6 on this network causes problems.$remote" -ForegroundColor Yellow
                if (-not (Read-YesNo -Prompt "  Turn IPv6 off for '$InterfaceName'?" -Default $false)) { Write-Host "`n[WARN] Nothing was changed" -ForegroundColor Yellow; return }
            } elseif (-not (Read-YesNo -Prompt "  Turn IPv6 on for '$InterfaceName'?" -Default $true)) { Write-Host "`n[WARN] Nothing was changed" -ForegroundColor Yellow; return }
            $null = Set-IPv6Enabled -InterfaceName $InterfaceName -Enabled (-not $info.Enabled)
        }
        '4' {
            if (-not $info.Enabled -or -not $hasLease) { return }
            Write-Host "`nRenewing the DHCPv6 lease of '$InterfaceName'" -ForegroundColor Cyan
            try {
                Invoke-IPv6DhcpRenewal -InterfaceName $InterfaceName
                Write-Host "[OK] DHCPv6 lease renewed" -ForegroundColor Green
                Write-IPv6ConfigurationSummary -InterfaceName $InterfaceName
            } catch {
                Write-Host "[FAIL] $($_.Exception.Message)" -ForegroundColor Red
                Write-LogMessage -Message "DHCPv6 renewal failed on ${InterfaceName}: $($_.Exception.Message)" -Level "WARN"
            }
        }
        default { }
    }
}

function Invoke-IpconfigCommand {
    <# .SYNOPSIS
        Runs ipconfig.exe with the given arguments and waits at most TimeoutSeconds. Returns
        ExitCode, Output (lines) and TimedOut; on a timeout ipconfig is stopped.
    #>
    param ([Parameter(Mandatory=$true)][string]$Arguments, [ValidateRange(1,300)][int]$TimeoutSeconds = 30)
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = Join-Path ([Environment]::GetFolderPath('System')) 'ipconfig.exe'
    $start.Arguments = $Arguments
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    try { $start.StandardOutputEncoding = [System.Text.Encoding]::GetEncoding([System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage) }
    catch { Write-LogMessage -Message "ipconfig output read with the default encoding: $($_.Exception.Message)" -Level "DEBUG" }
    $process = [System.Diagnostics.Process]::Start($start)
    try {
        $outputTask = $process.StandardOutput.ReadToEndAsync()
        $errorTask = $process.StandardError.ReadToEndAsync()
        $timedOut = -not $process.WaitForExit($TimeoutSeconds * 1000)
        if ($timedOut) { try { $process.Kill() } catch { Write-LogMessage -Message "ipconfig could not be stopped: $($_.Exception.Message)" -Level "DEBUG" } }
        [void]$process.WaitForExit(2000)
        $text = if ($outputTask.Wait(2000)) { $outputTask.Result } else { '' }
        if ($errorTask.Wait(2000)) { $text += $errorTask.Result }
        return [pscustomobject]@{
            ExitCode = if ($timedOut) { $null } else { $process.ExitCode }
            Output = @($text -split "`r?`n" | ForEach-Object { $_.TrimEnd() } | Where-Object { $_ })
            TimedOut = $timedOut
        }
    } finally { $process.Dispose() }
}

function Invoke-IPv6DhcpRenewal {
    <#
    .SYNOPSIS
        Renews the DHCPv6 lease of one adapter (ipconfig /renew6). Throws with the reason when it
        did not work. Only adapters that took an IPv6 address from a DHCPv6 server have a lease;
        addresses from router advertisements renew themselves.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName, [ValidateRange(5,120)][int]$TimeoutSeconds = 30)
    # ipconfig reads * in a name as a pattern and the name goes into one quoted argument.
    if ((Get-AdapterNameProblem -Name $InterfaceName) -or $InterfaceName -match '"') { throw "The name '$InterfaceName' cannot be passed to ipconfig. Rename the adapter first." }
    $interface = Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv6 -ErrorAction SilentlyContinue
    if (-not $interface) { throw "IPv6 is turned off for $InterfaceName." }
    if ([string]$interface.Dhcp -ne 'Enabled') { throw "$InterfaceName uses static IPv6 settings, so there is no DHCPv6 lease." }
    $result = Invoke-IpconfigCommand -Arguments "/renew6 `"$InterfaceName`"" -TimeoutSeconds $TimeoutSeconds
    if ($result.TimedOut) { throw "No DHCPv6 server answered within $TimeoutSeconds seconds." }
    if ($result.ExitCode -ne 0) {
        $reason = @($result.Output | Where-Object { $_ -match '\S' } | Select-Object -Last 1)
        throw "ipconfig could not renew the DHCPv6 lease$(if ($reason.Count) { ": $($reason[0].Trim())" })"
    }
    Write-LogMessage -Message "DHCPv6 lease renewed on $InterfaceName" -Level "INFO"
}
#endregion

#region Diagnostics

function Test-DNSConnectivity {
    <#
    .SYNOPSIS
        Tests if a DNS server is reachable and can resolve names.
    
    .PARAMETER DNSServer
        The DNS server IP address to test.
    
    .PARAMETER TestDomains
        Domains to try for resolution tests.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory=$true)]
        [string]$DNSServer,
        
        [string[]]$TestDomains = @("dns.msftncsi.com", "www.msftconnecttest.com", "one.one.one.one"),

        [ValidateRange(1,3)]
        [int]$Attempts = 2
    )

    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        foreach ($domain in $TestDomains) {
            try {
                $result = Resolve-DnsName -Name $domain -Server $DNSServer -Type A -QuickTimeout -ErrorAction Stop
                if ($result) { return $true }
            } catch {
                Write-LogMessage -Message "DNS connectivity test failed for $DNSServer resolving ${domain} (attempt $attempt/$Attempts): $($_.Exception.Message)" -Level "DEBUG"
            }
        }

        if ($attempt -lt $Attempts) {
            Start-Sleep -Milliseconds 500
        }
    }

    return $false
}

function Test-SystemDNSResolution {
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [string[]]$TestDomains = @("dns.msftncsi.com", "www.msftconnecttest.com", "one.one.one.one")
    )

    foreach ($domain in $TestDomains) {
        try {
            $result = Resolve-DnsName -Name $domain -Type A -QuickTimeout -ErrorAction Stop
            if ($result) { return $true }
        } catch {
            Write-LogMessage -Message "System DNS resolution test failed for ${domain}: $($_.Exception.Message)" -Level "DEBUG"
        }
    }

    return $false
}

function Initialize-IcmpProbe {
    <#
    .SYNOPSIS
        Loads NetworkConfiguration.IcmpProbe, which pings from a chosen source address
        (IcmpSendEcho2Ex; System.Net.NetworkInformation.Ping cannot choose one). Returns $false
        when it cannot be loaded, such as in constrained language mode; callers then ping without
        a source address.
    #>
    if ('NetworkConfiguration.IcmpProbe' -as [type]) { return $true }
    if ($script:IcmpProbeFailed) { return $false }
    $code = @'
using System;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
namespace NetworkConfiguration {
    public static class IcmpProbe {
        [DllImport("iphlpapi.dll", SetLastError = true)] static extern IntPtr IcmpCreateFile();
        [DllImport("iphlpapi.dll", SetLastError = true)] static extern bool IcmpCloseHandle(IntPtr handle);
        [DllImport("iphlpapi.dll", SetLastError = true)] static extern uint IcmpSendEcho2Ex(IntPtr handle, IntPtr evt, IntPtr apcRoutine, IntPtr apcContext,
            uint sourceAddress, uint destinationAddress, byte[] requestData, ushort requestSize, IntPtr requestOptions, IntPtr replyBuffer, uint replySize, uint timeout);
        // The round trip in milliseconds, or -1 without a reply. Status and RoundTripTime sit at
        // offsets 4 and 8 in both ICMP_ECHO_REPLY and ICMP_ECHO_REPLY32.
        public static long Send(string source, string target, int timeoutMs) {
            uint src = BitConverter.ToUInt32(IPAddress.Parse(source).GetAddressBytes(), 0);
            uint dst = BitConverter.ToUInt32(IPAddress.Parse(target).GetAddressBytes(), 0);
            byte[] data = new byte[32];
            int replySize = 64 + data.Length + 8 + 16;
            IntPtr reply = Marshal.AllocHGlobal(replySize);
            IntPtr handle = IcmpCreateFile();
            try {
                if (handle == IntPtr.Zero || handle == new IntPtr(-1)) { return -1; }
                uint count = IcmpSendEcho2Ex(handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, src, dst, data, (ushort)data.Length, IntPtr.Zero, reply, (uint)replySize, (uint)timeoutMs);
                if (count == 0 || Marshal.ReadInt32(reply, 4) != 0) { return -1; }
                return (uint)Marshal.ReadInt32(reply, 8);
            } finally {
                if (handle != IntPtr.Zero && handle != new IntPtr(-1)) { IcmpCloseHandle(handle); }
                Marshal.FreeHGlobal(reply);
            }
        }
        public static long[] SendMany(string source, string[] targets, int timeoutMs) {
            long[] results = new long[targets.Length];
            Task[] tasks = new Task[targets.Length];
            for (int i = 0; i < targets.Length; i++) {
                int k = i;
                tasks[k] = Task.Run(() => { results[k] = Send(source, targets[k], timeoutMs); });
            }
            Task.WaitAll(tasks);
            return results;
        }
    }
}
'@
    try {
        Add-Type -TypeDefinition $code -ErrorAction Stop
        return $true
    } catch {
        $script:IcmpProbeFailed = $true
        Write-LogMessage -Message "Pings from a chosen adapter are not available; using the default route: $($_.Exception.Message)" -Level "WARN"
        return $false
    }
}

function Get-IPv4PingStatistics {
    <#
    .SYNOPSIS
        Pings one or more IPv4 hosts and returns one result per target: Target, Sent, Received,
        Minimum, Maximum and Average (milliseconds; $null when nothing came back).

    .DESCRIPTION
        Uses System.Net.NetworkInformation.Ping, which behaves the same in Windows PowerShell 5.1
        and PowerShell 7 (Test-Connection returns different objects in each). All targets are
        pinged at the same time, once per round.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory=$true)][string[]]$Target,
        [ValidateRange(1,10)][int]$Count = 2,
        [ValidateRange(100,5000)][int]$TimeoutMs = 1000,
        # Send from this IPv4 address of one adapter, so the pings use that adapter (Windows sends a
        # packet only on the interface that owns its source address). Targets must be IPv4 addresses.
        [string]$SourceAddress
    )

    $targets = @($Target | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    $times = @{}
    foreach ($name in $targets) { $times[$name] = New-Object System.Collections.Generic.List[long] }
    $bound = $false
    if ($SourceAddress -and $targets.Count -and (Initialize-IcmpProbe)) {
        $bound = $true
        $addresses = @($targets | ForEach-Object { $parsed = $null; if ([System.Net.IPAddress]::TryParse($_, [ref]$parsed) -and $parsed.AddressFamily -eq 'InterNetwork') { $parsed.ToString() } else { '0.0.0.0' } })
        for ($round = 1; $round -le $Count; $round++) {
            $results = [NetworkConfiguration.IcmpProbe]::SendMany($SourceAddress, [string[]]$addresses, $TimeoutMs)
            for ($i = 0; $i -lt $targets.Count; $i++) { if ($addresses[$i] -ne '0.0.0.0' -and $results[$i] -ge 0) { $times[$targets[$i]].Add($results[$i]) } }
        }
    }
    for ($round = 1; $round -le $Count -and -not $bound; $round++) {
        $pending = @()
        foreach ($name in $targets) {
            $ping = New-Object System.Net.NetworkInformation.Ping
            try { $pending += [pscustomobject]@{ Target = $name; Ping = $ping; Task = $ping.SendPingAsync($name, $TimeoutMs) } }
            catch {
                $ping.Dispose()
                Write-LogMessage -Message "Ping to $name could not start: $($_.Exception.Message)" -Level "DEBUG"
            }
        }
        foreach ($item in $pending) {
            try {
                # The timeout covers name resolution as well; a reply never takes longer than this.
                if ($item.Task.Wait($TimeoutMs + 2000) -and $item.Task.Result.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $times[$item.Target].Add($item.Task.Result.RoundtripTime)
                }
            } catch {
                Write-LogMessage -Message "Ping to $($item.Target) failed: $($_.Exception.InnerException.Message)" -Level "DEBUG"
            } finally {
                $item.Ping.Dispose()
            }
        }
    }

    foreach ($name in $targets) {
        $replies = $times[$name]
        $measure = if ($replies.Count) { $replies | Measure-Object -Minimum -Maximum -Average } else { $null }
        [pscustomobject]@{
            Target = $name
            Sent = $Count
            Received = $replies.Count
            Minimum = if ($measure) { [long]$measure.Minimum } else { $null }
            Maximum = if ($measure) { [long]$measure.Maximum } else { $null }
            Average = if ($measure) { [math]::Round($measure.Average, 1) } else { $null }
        }
    }
}

function Invoke-DontFragmentPing {
    <#
    .SYNOPSIS
        Sends one IPv4 ping with the Don't Fragment flag; returns $true only for an echo reply.
    .DESCRIPTION
        Windows PowerShell 5.1 Test-Connection has no Don't Fragment option, so this uses ping.exe.
        Its text is translated, but every echo reply line contains 'TTL='; errors such as
        "needs to be fragmented" or "unreachable" do not.
    #>
    param (
        [Parameter(Mandatory=$true)][string]$Target,
        [Parameter(Mandatory=$true)][int]$PayloadSize,
        [string]$SourceAddress = $null,
        [int]$TimeoutMs = 1000
    )

    $pingArgs = @('-n', '1', '-f', '-w', $TimeoutMs, '-l', $PayloadSize)
    if ($SourceAddress) { $pingArgs += @('-S', $SourceAddress) }
    $output = & ping.exe @($pingArgs + $Target) 2>&1
    return ($LASTEXITCODE -eq 0 -and (($output | Out-String) -match 'TTL='))
}

function Test-MTUSize {
    <#
    .SYNOPSIS
        Detects the largest IPv4 MTU that reaches a target without fragmentation.

    .DESCRIPTION
        Binary search between 576 and 1500 bytes with Don't Fragment pings: at most about
        twelve pings of up to one second each. Returns $null when even the smallest packet
        gets no reply, because then the path MTU cannot be measured.

    .PARAMETER Target
        Target host to test against (default: 8.8.8.8).

    .PARAMETER InterfaceAlias
        Network interface to test (optional).
    #>
    [CmdletBinding()]
    param (
        [string]$Target = "8.8.8.8",
        [string]$InterfaceAlias = $null
    )

    $maxMTU = 1500
    $minMTU = 576
    $headerBytes = 28  # IPv4 + ICMP headers

    Write-LogMessage -Message "Testing MTU size to $Target" -Level "DEBUG"
    
    $sourceAddress = $null
    if ($InterfaceAlias) {
        try {
            $sourceAddress = (Get-NetIPAddress -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -ErrorAction Stop |
                Where-Object { $_.IPAddress -notlike "169.254.*" } |
                Select-Object -First 1).IPAddress
        } catch {
            Write-LogMessage -Message "Could not determine source address for MTU test on ${InterfaceAlias}: $($_.Exception.Message)" -Level "DEBUG"
        }
    }

    $passes = {
        param ([int]$Mtu)
        try {
            return (Invoke-DontFragmentPing -Target $Target -PayloadSize ($Mtu - $headerBytes) -SourceAddress $sourceAddress)
        } catch {
            Write-LogMessage -Message "MTU probe of $Mtu bytes failed: $($_.Exception.Message)" -Level "DEBUG"
            return $false
        }
    }

    if (& $passes $maxMTU) {
        Write-LogMessage -Message "Optimal MTU detected: $maxMTU bytes" -Level "INFO"
        return $maxMTU
    }
    if (-not (& $passes $minMTU)) {
        Write-LogMessage -Message "MTU could not be measured: no reply to a $minMTU-byte unfragmented ping to $Target" -Level "WARN"
        return $null
    }

    # Invariant: $low passes, $high does not.
    $low = $minMTU
    $high = $maxMTU
    while ($high - $low -gt 1) {
        $middle = [int][math]::Floor(($low + $high) / 2)
        if (& $passes $middle) { $low = $middle } else { $high = $middle }
    }

    Write-LogMessage -Message "Optimal MTU detected: $low bytes" -Level "INFO"
    return $low
}

function Get-NetworkProfile {
    <#
    .SYNOPSIS
        Gets the network profile/category for an interface.
    
    .PARAMETER InterfaceAlias
        The network interface name.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory=$true)]
        [string]$InterfaceAlias
    )
    
    try {
        $adapter = Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceAlias)) -ErrorAction Stop
        $netProfile = @(Get-NetConnectionProfile -InterfaceIndex $adapter.ifIndex -ErrorAction Stop)[0]
        return $netProfile.NetworkCategory
    } catch {
        Write-LogMessage -Message "Failed to get network profile for $InterfaceAlias - $($_.Exception.Message)" -Level "DEBUG"
        return "Unknown"
    }
}

function Get-NetworkPerformance {
    <#
    .SYNOPSIS
        Gets network performance statistics for an interface.
    
    .PARAMETER InterfaceName
        The network interface name.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory=$true)]
        [string]$InterfaceName
    )
    
    try {
        $adapter = Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ErrorAction Stop
        $stats = Get-NetAdapterStatistics -Name $InterfaceName -ErrorAction Stop
        
        return @{
            BytesSent = $stats.SentBytes
            BytesReceived = $stats.ReceivedBytes
            PacketsSent = $stats.SentUnicastPackets
            PacketsReceived = $stats.ReceivedUnicastPackets
            Errors = $stats.OutboundErrors + $stats.InboundErrors
            Discards = $stats.OutboundDiscardedPackets + $stats.InboundDiscardedPackets
            LinkSpeed = $adapter.LinkSpeed
            Timestamp = Get-Date
        }
    } catch {
        Write-LogMessage -Message "Failed to get network performance for $InterfaceName - $($_.Exception.Message)" -Level "DEBUG"
        return $null
    }
}

function Test-LocallyAdministeredMac {
    <#
    .SYNOPSIS
        True for a locally administered MAC address (the second bit of the first byte): Windows'
        random hardware addresses for Wi-Fi, and most virtual, VPN and tunnel adapters. No vendor
        is registered for these. Pure function.
    #>
    param ([string]$MACAddress)
    $digits = ([string]$MACAddress -replace '[:\-\.\s]', '')
    if ($digits -notmatch '^[0-9A-Fa-f]{12}$') { return $false }
    return (([Convert]::ToInt32($digits.Substring(0, 2), 16) -band 2) -ne 0)
}

function Get-MACVendor {
    <#
    .SYNOPSIS
        Looks up the manufacturer/vendor of a network device by MAC address.
    
    .PARAMETER MACAddress
        The MAC address to lookup (any format: XX:XX:XX:XX:XX:XX, XX-XX-XX-XX-XX-XX, or XXXXXXXXXXXX).
    
    .PARAMETER UseCache
        Use cached results to avoid repeated API calls (default: true).
    
    .EXAMPLE
        Get-MACVendor -MACAddress "00:1A:2B:3C:4D:5E"
        Returns vendor information for the specified MAC address.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory=$true)]
        [string]$MACAddress,
        
        [Parameter(Mandatory=$false)]
        [bool]$UseCache = $true
    )
    
    # Initialize cache at script level if not exists
    if (-not $script:MACVendorCache) {
        $script:MACVendorCache = @{}
    }
    
    try {
        # Validate and normalize MAC address
        if ([string]::IsNullOrWhiteSpace($MACAddress)) {
            Write-LogMessage -Message "Empty MAC address provided" -Level "DEBUG"
            return "Invalid MAC"
        }
        
        # Normalize MAC address (remove separators, uppercase)
        $normalizedMAC = ($MACAddress -replace '[:\-\.\s]', '').ToUpper()
        
        # Validate length (should be 12 hex characters)
        if ($normalizedMAC.Length -ne 12) {
            Write-LogMessage -Message "Invalid MAC address length: $MACAddress (expected 12 hex digits)" -Level "DEBUG"
            return "Invalid MAC"
        }
        
        # Validate hex characters only
        if ($normalizedMAC -notmatch '^[0-9A-F]{12}$') {
            Write-LogMessage -Message "Invalid MAC address format: $MACAddress (must contain only hex digits)" -Level "DEBUG"
            return "Invalid MAC"
        }
        
        # Extract OUI (first 6 characters)
        $oui = $normalizedMAC.Substring(0, 6)

        # Random Wi-Fi addresses and virtual adapters: no vendor registers these, so they are not
        # sent anywhere.
        if (Test-LocallyAdministeredMac -MACAddress $normalizedMAC) { return 'Locally administered' }

        # Check cache first
        if ($UseCache -and $script:MACVendorCache.ContainsKey($oui)) {
            return $script:MACVendorCache[$oui]
        }
        
        # Query API with timeout
        $apiUrl = "https://api.macvendors.com/$oui"
        $vendor = $null
        
        try {
            # Create web request with timeout
            $request = [System.Net.WebRequest]::Create($apiUrl)
            $request.Timeout = 2000  # 2 second timeout
            $response = $request.GetResponse()
            $stream = $response.GetResponseStream()
            $reader = New-Object System.IO.StreamReader($stream)
            $vendor = $reader.ReadToEnd()
            $reader.Close()
            $response.Close()
            
            # Cache the result
            if ($vendor -and $vendor -notmatch "error|not found") {
                $script:MACVendorCache[$oui] = $vendor
                Write-LogMessage -Message "MAC vendor lookup: $oui -> $vendor" -Level "DEBUG"
                return $vendor
            } else {
                # Don't cache - might be a temporary API issue
                return "Unknown Vendor"
            }
        } catch {
            # API failed or timeout - don't cache failures so we can retry when online
            if ($_.Exception.Message -match "404") {
                return "Unknown Vendor"
            } else {
                return "Lookup Failed"
            }
        }
        
    } catch {
        Write-LogMessage -Message "MAC vendor lookup error for $MACAddress - $($_.Exception.Message)" -Level "DEBUG"
        return "Unknown"
    }
}

# Function to test network connectivity using a specific interface (optimized)
function Test-NetworkConnectivity {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$InterfaceName,
        
        [bool]$QuickTest = $false
    )

    Write-Host "Performing network connectivity test on interface: $InterfaceName" -ForegroundColor Cyan
    if ($QuickTest) {
        Write-Host "(Running in quick test mode)" -ForegroundColor Yellow
    }
    Write-LogMessage -Message "Starting network connectivity test for interface: $InterfaceName (Quick: $QuickTest)" -Level "INFO"

    # Input validation
    if ([string]::IsNullOrWhiteSpace($InterfaceName)) {
        Write-Host "ERROR: No network interface is currently loaded." -ForegroundColor Red
        Write-LogMessage -Message "Error: No network interface is currently loaded." -Level "CRITICAL"
        return $false
    }

    # Validate interface exists
    if (-not (Test-ValidInterfaceName -InterfaceName $InterfaceName)) {
        Write-Host "ERROR: Interface '$InterfaceName' not found or inaccessible." -ForegroundColor Red
        Write-LogMessage -Message "Interface '$InterfaceName' not found or inaccessible." -Level "ERROR"
        return $false
    }

    # Fetch IP configuration with better error handling
    try {
        $ipConfig = Get-NetIPConfiguration -InterfaceAlias $InterfaceName -ErrorAction Stop
        if (-not $ipConfig.IPv4Address -or -not $ipConfig.IPv4Address.IPAddress) {
            # An IPv6-only adapter is tested over IPv6 alone.
            Write-Host "[i] No IPv4 address on $InterfaceName; testing IPv6 only." -ForegroundColor Yellow
            Write-LogMessage -Message "No IPv4 address configured on interface: $InterfaceName; IPv6 only" -Level "WARN"
            $ipv6Only = if ($ipConfig.InterfaceIndex) { Test-IPv6Connectivity -InterfaceIndex ([int]$ipConfig.InterfaceIndex) -QuickTest $QuickTest } else { $null }
            Write-Host ""
            if ($ipv6Only -eq 'Works') {
                Write-Host "Overall Result: [NETWORK OK] (IPv6 only)" -ForegroundColor Green
                return $true
            }
            Write-Host "Overall Result: [NETWORK ISSUES DETECTED] (no IPv4 address, and IPv6 does not reach the internet)" -ForegroundColor Red
            return $false
        }
    } catch {
        Write-Host "ERROR: Failed to get network configuration for interface '$InterfaceName': $_" -ForegroundColor Red
        Write-LogMessage -Message "Failed to get network configuration for interface '$InterfaceName': $_" -Level "ERROR"
        return $false
    }

    # One address, preferably not a temporary 169.254 one. Pings are sent from it, so they leave
    # through this adapter instead of the one Windows would pick (another adapter's route could
    # otherwise make an adapter without internet access look fine).
    $sourceIP = @(@($ipConfig.IPv4Address) | Sort-Object { $_.IPAddress -like '169.254.*' } | ForEach-Object { [string]$_.IPAddress })[0]
    Write-Host "Using source IP: $sourceIP" -ForegroundColor Cyan

    # Test results tracking
    $testResults = @{
        Gateway = $null
        PublicDNS = @()
        LocalDNS = @()
        DNSResolution = @()
        OverallSuccess = $true
    }

    # 1. Test Gateway Connection (Priority Test)
    # With more than one default route, the one Windows prefers (lowest metric).
    $gateway = @(@($ipConfig.IPv4DefaultGateway) | Where-Object { $_ -and $_.NextHop -and $_.NextHop -ne '0.0.0.0' } |
        Sort-Object { [int]$_.RouteMetric } | ForEach-Object { [string]$_.NextHop })[0]
    if ($gateway) {
        Write-Host "`nTesting Gateway connectivity" -ForegroundColor Yellow
        Write-Host "Gateway: $gateway" -ForegroundColor White

        $pingCount = if ($QuickTest) { 2 } else { 4 }
        $gatewayResult = Get-IPv4PingStatistics -Target $gateway -Count $pingCount -SourceAddress $sourceIP | Select-Object -First 1
        if ($gatewayResult -and $gatewayResult.Received -gt 0) {
            Write-Host "[OK] Gateway is reachable" -ForegroundColor Green
            Write-Host "  Response time: Min=$($gatewayResult.Minimum) ms, Max=$($gatewayResult.Maximum) ms, Avg=$($gatewayResult.Average) ms ($($gatewayResult.Received)/$pingCount replies)" -ForegroundColor Gray
            $testResults.Gateway = @{ Status = "Success"; IP = $gateway; AvgResponseTime = $gatewayResult.Average }
            Write-LogMessage -Message "Gateway $gateway is reachable. Avg: $($gatewayResult.Average) ms" -Level "INFO"
        } else {
            Write-Host "[FAIL] Gateway is unreachable" -ForegroundColor Red
            $testResults.Gateway = @{ Status = "Failed"; IP = $gateway; Error = 'No reply' }
            $testResults.OverallSuccess = $false
            Write-LogMessage -Message "Gateway $gateway is unreachable" -Level "ERROR"
        }
    } else {
        Write-Host "`n! No default gateway configured" -ForegroundColor DarkYellow
        Write-LogMessage -Message "No default gateway configured for interface $InterfaceName" -Level "WARN"
    }

    # 2. Test Public DNS Servers (Parallel)
    Write-Host "`nTesting Public DNS servers" -ForegroundColor Yellow
    
    $publicDnsServers = if ($QuickTest) {
        @("1.1.1.1", "8.8.8.8")  # Quick test with only 2 servers
    } else {
        @("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9")
    }
    
    $pingCount = if ($QuickTest) { 2 } else { 3 }
    foreach ($result in @(Get-IPv4PingStatistics -Target $publicDnsServers -Count $pingCount -SourceAddress $sourceIP)) {
        if ($result.Received -gt 0) {
            Write-Host "[OK] $($result.Target) - $($result.Average) ms" -ForegroundColor Green
            $testResults.PublicDNS += @{ Server = $result.Target; Status = "Success"; AvgResponseTime = $result.Average }
        } else {
            Write-Host "[FAIL] $($result.Target) - No reply" -ForegroundColor Red
            $testResults.PublicDNS += @{ Server = $result.Target; Status = "Failed"; Error = 'No reply' }
        }
    }

    # 3. Test Local DNS Servers
    $localServers = @($ipConfig.DnsServer.ServerAddresses | Where-Object { $_ -and (Test-ValidIPAddress -IPAddress $_) })
    if ($localServers.Count) {
        Write-Host "`nTesting this adapter's DNS servers" -ForegroundColor Yellow
        if ($localServers.Count) {
            foreach ($result in @(Get-IPv4PingStatistics -Target $localServers -Count $pingCount -SourceAddress $sourceIP)) {
                if ($result.Received -gt 0) {
                    Write-Host "[OK] $($result.Target) - $($result.Average) ms" -ForegroundColor Green
                    $testResults.LocalDNS += @{ Server = $result.Target; Status = "Success"; AvgResponseTime = $result.Average }
                } else {
                    # Many DNS servers do not answer pings; the resolution test below is what counts.
                    Write-Host "[WARN] $($result.Target) - No reply to ping (many DNS servers do not answer pings)" -ForegroundColor Yellow
                    $testResults.LocalDNS += @{ Server = $result.Target; Status = "Failed"; Error = 'No reply' }
                }
            }
        }
    }

    # 4. Test DNS Resolution
    if (-not $QuickTest) {
        Write-Host "`nTesting DNS resolution" -ForegroundColor Yellow
        
        # Ask this adapter's own DNS servers, in order, as Windows does; without any, the system resolver.
        $resolvers = @($ipConfig.DnsServer.ServerAddresses | Where-Object { Test-ValidIPAddress -IPAddress $_ })
        if ($resolvers.Count) { Write-Host "Using this adapter's DNS servers: $($resolvers -join ', ')" -ForegroundColor Gray }
        else { Write-Host "This adapter has no DNS servers of its own; using the system resolver." -ForegroundColor Gray }
        $testDomains = @("google.com", "cloudflare.com")
        foreach ($domain in $testDomains) {
            try {
                # -DnsOnly: an answer from the hosts file or NetBIOS does not prove that DNS works.
                $answer = $null
                $lastError = $null
                foreach ($server in @(if ($resolvers.Count) { $resolvers } else { $null })) {
                    $query = @{ Name = $domain; Type = 'A'; DnsOnly = $true; ErrorAction = 'Stop' }
                    if ($server) { $query.Server = $server }
                    try { $answer = @(Resolve-DnsName @query); break } catch { $lastError = $_ }
                }
                if ($null -eq $answer) { throw $lastError }
                $resolvedIPs = @($answer | Where-Object { $_.Type -eq 'A' } | ForEach-Object { $_.IPAddress })
                if ($resolvedIPs.Count) {
                    Write-Host "[OK] $domain -> $($resolvedIPs -join ', ')" -ForegroundColor Green
                    $testResults.DNSResolution += @{ Domain = $domain; Status = "Success"; IPs = $resolvedIPs }
                } else {
                    Write-Host "[FAIL] $domain - No IPv4 address in the answer" -ForegroundColor Red
                    $testResults.DNSResolution += @{ Domain = $domain; Status = "Failed"; Error = 'No A record' }
                    $testResults.OverallSuccess = $false
                }
            } catch {
                Write-Host "[FAIL] $domain - Resolution failed" -ForegroundColor Red
                $testResults.DNSResolution += @{ Domain = $domain; Status = "Failed"; Error = $_.Exception.Message }
                $testResults.OverallSuccess = $false
            }
        }
    }

    # 5. IPv6. Many networks offer none, so it informs but does not decide the overall result.
    $ipv6Status = if ($ipConfig.InterfaceIndex) { Test-IPv6Connectivity -InterfaceIndex ([int]$ipConfig.InterfaceIndex) -QuickTest $QuickTest } else { $null }

    # 6. Summary
    Write-Host ""
    Write-Host ("="*50) -ForegroundColor Cyan
    Write-Host "Network Test Summary for $InterfaceName" -ForegroundColor Cyan
    Write-Host ("="*50) -ForegroundColor Cyan

    $successCount = 0
    $totalTests = 0

    # Gateway summary
    if ($testResults.Gateway) {
        $totalTests++
        if ($testResults.Gateway.Status -eq "Success") { 
            $successCount++ 
            Write-Host "Gateway: [PASS]" -ForegroundColor Green
        } else {
            Write-Host "Gateway: [FAIL]" -ForegroundColor Red
        }
    }

    # DNS summary  
    # @(): in Windows PowerShell 5.1 one matching hashtable would count its keys instead.
    $dnsSuccess = @(@($testResults.PublicDNS) + @($testResults.LocalDNS) | Where-Object { $_.Status -eq "Success" }).Count
    $dnsTotal = @(@($testResults.PublicDNS) + @($testResults.LocalDNS)).Count
    $resolutionWorks = @($testResults.DNSResolution | Where-Object { $_.Status -eq "Success" }).Count -gt 0
    if ($dnsTotal -gt 0) {
        $totalTests++
        if ($dnsSuccess -gt 0) {
            $successCount++
            Write-Host "DNS Connectivity: [PASS] ($dnsSuccess/$dnsTotal servers)" -ForegroundColor Green
        } elseif ($resolutionWorks) {
            # Networks that block ping still resolve names; that is what DNS is for.
            $successCount++
            Write-Host "DNS Connectivity: [WARN] no server answered a ping, but names resolve (ping is probably blocked)" -ForegroundColor Yellow
        } else {
            Write-Host "DNS Connectivity: [FAIL] (0/$dnsTotal servers)" -ForegroundColor Red
        }
    }

    # DNS Resolution summary
    if ($testResults.DNSResolution.Count -gt 0) {
        $totalTests++
        $resolutionSuccess = @($testResults.DNSResolution | Where-Object { $_.Status -eq "Success" }).Count
        if ($resolutionSuccess -gt 0) {
            $successCount++
            Write-Host "DNS Resolution: [PASS] ($resolutionSuccess/$($testResults.DNSResolution.Count) domains)" -ForegroundColor Green
        } else {
            Write-Host "DNS Resolution: [FAIL]" -ForegroundColor Red
        }
    }
    
    switch ($ipv6Status) {
        'Works' { Write-Host "IPv6: [PASS]" -ForegroundColor Green }
        'NoInternet' { Write-Host "IPv6: [WARN] set up, but the internet is not reachable over IPv6; apps fall back to IPv4, sometimes after a delay" -ForegroundColor Yellow }
        'LocalOnly' { Write-Host "IPv6: [INFO] local network only" -ForegroundColor Gray }
        'Unavailable' { Write-Host "IPv6: [INFO] not offered by this network" -ForegroundColor Gray }
        'Off' { Write-Host "IPv6: [INFO] turned off for this adapter" -ForegroundColor Gray }
    }

    # MTU Detection (if gateway test passed)
    if (-not $QuickTest -and $testResults.Gateway -and $testResults.Gateway.Status -eq "Success") {
        Write-Host ""
        Write-Host "MTU Detection: " -NoNewline
        try {
            $mtu = Test-MTUSize -Target $testResults.Gateway.IP -InterfaceAlias $InterfaceName
            if ($mtu) {
                Write-Host "$mtu bytes" -ForegroundColor Green
                Write-LogMessage -Message "Optimal MTU for ${InterfaceName}: $mtu bytes" -Level "INFO"
            } else {
                Write-Host "Unable to detect (the gateway does not answer unfragmented pings)" -ForegroundColor Gray
            }
        } catch {
            Write-Host "Unable to detect" -ForegroundColor Gray
        }
    }

    # Overall result
    $overallSuccess = $successCount -eq $totalTests -and $testResults.OverallSuccess
    if ($overallSuccess) {
        Write-Host ""
        Write-Host "Overall Result: [NETWORK OK]" -ForegroundColor Green
        Write-LogMessage -Message "Network connectivity test PASSED for interface $InterfaceName" -Level "INFO"
    } else {
        Write-Host ""
        Write-Host "Overall Result: [NETWORK ISSUES DETECTED]" -ForegroundColor Red
        if (-not $gateway) {
            # Host-only, direct-cable and some VPN adapters have no gateway on purpose.
            Write-Host "This adapter has no default gateway, so it reaches only its own network. That is normal for" -ForegroundColor Gray
            Write-Host "host-only, direct-cable and some VPN adapters; the internet is then reached through another adapter." -ForegroundColor Gray
        }
        Write-LogMessage -Message "Network connectivity test FAILED for interface $InterfaceName" -Level "WARN"
    }

    Write-Host ("="*50) -ForegroundColor Cyan
    return $overallSuccess
}

function Invoke-DNSLookup {
    [CmdletBinding()]
    param ()

    Write-Host ""
    Write-Host "=== DNS Lookup ===" -ForegroundColor Cyan
    Write-Host ""

    $hostName = Read-ToolInput -Prompt "Enter hostname or IP to resolve" -Kind Host
    if ([string]::IsNullOrWhiteSpace($hostName)) {
        Write-Host "DNS lookup cancelled: no host entered." -ForegroundColor Yellow
        return
    }

    $recordInput = (Read-Host "Record type (A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT; default: A)").Trim().ToUpper()
    if ([string]::IsNullOrWhiteSpace($recordInput)) {
        $recordInput = "A"
    }

    $validTypes = @("A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT")
    if ($recordInput -notin $validTypes) {
        Write-Host "Invalid record type '$recordInput'. Using A." -ForegroundColor Yellow
        $recordInput = "A"
    }

    $serverInput = Read-ToolInput -Prompt "DNS server [Enter=system default, or an IPv4 or IPv6 address]" -Kind DnsServer

    try {
        $params = @{
            Name = $hostName
            Type = $recordInput
            ErrorAction = "Stop"
        }

        if (-not [string]::IsNullOrWhiteSpace($serverInput)) {
            if (-not (Test-ValidDnsServerAddress -Address $serverInput)) {
                Write-Host "Not a usable DNS server address: $serverInput" -ForegroundColor Red
                return
            }
            $params["Server"] = $serverInput
        }

        Write-Host ""
        Write-Host "Resolving $hostName ($recordInput)" -ForegroundColor Yellow
        $results = Resolve-DnsName @params

        if (-not $results) {
            Write-Host "No DNS records returned." -ForegroundColor Yellow
            return
        }

        $results |
            Select-Object Name, Type, TTL, IPAddress, NameHost, NameExchange, Preference, Strings |
            Format-Table -AutoSize

        Write-LogMessage -Message "DNS lookup completed for $hostName ($recordInput)" -Level "INFO"
    } catch {
        Write-Host "DNS lookup failed: $_" -ForegroundColor Red
        Write-LogMessage -Message "DNS lookup failed for ${hostName}: $_" -Level "ERROR"
    }
}

function Invoke-Traceroute {
    [CmdletBinding()]
    param ()

    Write-Host ""
    Write-Host "=== Traceroute ===" -ForegroundColor Cyan
    Write-Host ""

    $target = Read-ToolInput -Prompt "Enter hostname or IP to trace" -Kind Host
    if ([string]::IsNullOrWhiteSpace($target)) {
        Write-Host "Traceroute cancelled: no target entered." -ForegroundColor Yellow
        return
    }

    $maxHopsInput = (Read-Host "Maximum hops (default: 30)").Trim()
    $maxHops = 30
    if (-not [string]::IsNullOrWhiteSpace($maxHopsInput)) {
        if (-not [int]::TryParse($maxHopsInput, [ref]$maxHops) -or $maxHops -lt 1 -or $maxHops -gt 255) {
            Write-Host "Invalid maximum hops. Using 30." -ForegroundColor Yellow
            $maxHops = 30
        }
    }

    # An address decides the IP version itself; for a name, ask.
    $version = if (Test-ValidIPv6Address -IPAddress $target) { "-6" } elseif (Test-ValidIPAddress -IPAddress $target) { "-4" }
        elseif ((Read-Host "IP version for this name (4 or 6, default: 4)").Trim() -eq "6") { "-6" } else { "-4" }
    $resolveInput = (Read-Host "Resolve hop hostnames? (y/n, default: n)").Trim().ToLower()
    $tracertArgs = @($version, "-h", $maxHops.ToString())
    if ($resolveInput -ne "y") {
        $tracertArgs += "-d"
    }
    $tracertArgs += $target

    try {
        Write-Host ""
        Write-Host "Tracing route to $target" -ForegroundColor Yellow
        Write-LogMessage -Message "Traceroute started for $target with max hops $maxHops" -Level "INFO"
        & tracert.exe @tracertArgs
        Write-LogMessage -Message "Traceroute completed for $target" -Level "INFO"
    } catch {
        Write-Host "Traceroute failed: $_" -ForegroundColor Red
        Write-LogMessage -Message "Traceroute failed for ${target}: $_" -Level "ERROR"
    }
}

function Get-HostIPAddresses {
    <# .SYNOPSIS
        The IPv4 and IPv6 addresses of a host name, or the address itself. Empty when it does not resolve.
    #>
    param ([Parameter(Mandatory=$true)][string]$ComputerName)
    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($ComputerName, [ref]$parsed)) { return $parsed }
    try {
        return @([System.Net.Dns]::GetHostAddresses($ComputerName) | Where-Object {
            $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -or $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 })
    } catch {
        Write-LogMessage -Message "Could not resolve ${ComputerName}: $($_.Exception.Message)" -Level "DEBUG"
        return
    }
}

function Test-TcpPort {
    <# .SYNOPSIS
        Whether a TCP port accepts connections. Tries the host's IPv6 and IPv4 addresses in the
        order DNS gives them, within one timeout: a TcpClient made without an address family is
        IPv4-only in Windows PowerShell 5.1.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$ComputerName,

        [Parameter(Mandatory=$true)]
        [ValidateRange(1,65535)]
        [int]$Port,

        [ValidateRange(100,30000)]
        [int]$TimeoutMs = 2000
    )

    $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
    foreach ($address in @(Get-HostIPAddresses -ComputerName $ComputerName | Select-Object -First 4)) {
        $remaining = [int]($deadline - [DateTime]::UtcNow).TotalMilliseconds
        if ($remaining -le 0) { break }
        $tcpClient = New-Object System.Net.Sockets.TcpClient -ArgumentList $address.AddressFamily
        try {
            $connectTask = $tcpClient.ConnectAsync($address, $Port)
            if ($connectTask.Wait($remaining) -and $tcpClient.Connected) { return $true }
        } catch {
            Write-LogMessage -Message "TCP connect to ${address}:$Port failed: $($_.Exception.Message)" -Level "DEBUG"
        } finally {
            $tcpClient.Close()
            $tcpClient.Dispose()
        }
    }
    return $false
}

function Invoke-PortCheck {
    [CmdletBinding()]
    param ()

    Write-Host ""
    Write-Host "=== TCP Port Check ===" -ForegroundColor Cyan
    Write-Host ""

    $target = Read-ToolInput -Prompt "Enter hostname or IP" -Kind Host
    if ([string]::IsNullOrWhiteSpace($target)) {
        Write-Host "Port check cancelled: no target entered." -ForegroundColor Yellow
        return
    }

    $portsInput = (Read-Host "Ports (comma-separated, default: 22,80,443,3389)").Trim()
    if ([string]::IsNullOrWhiteSpace($portsInput)) {
        $portsInput = "22,80,443,3389"
    }

    $ports = @()
    foreach ($portText in ($portsInput -split ",")) {
        $port = 0
        if ([int]::TryParse($portText.Trim(), [ref]$port) -and $port -ge 1 -and $port -le 65535) {
            $ports += $port
        } else {
            Write-Host "Skipping invalid port: $portText" -ForegroundColor Yellow
        }
    }

    if ($ports.Count -eq 0) {
        Write-Host "No valid ports entered." -ForegroundColor Red
        return
    }

    Write-Host ""
    Write-Host "Checking TCP ports on $target" -ForegroundColor Yellow
    foreach ($port in ($ports | Sort-Object -Unique)) {
        $isOpen = Test-TcpPort -ComputerName $target -Port $port -TimeoutMs 2000
        if ($isOpen) {
            Write-Host "[OPEN]   $target`:$port" -ForegroundColor Green
        } else {
            Write-Host "[CLOSED] $target`:$port" -ForegroundColor Red
        }
    }

    Write-LogMessage -Message "TCP port check completed for $target ($($ports -join ', '))" -Level "INFO"
}

function Get-NeighborEntries {
    <#
    .SYNOPSIS
        The IPv4 (ARP) and IPv6 neighbors Windows knows, without multicast, broadcast and empty
        entries. Family is IPv4, IPv6 or Both.
    #>
    param ([string]$InterfaceName, [ValidateSet('IPv4', 'IPv6', 'Both')][string]$Family = 'Both')
    $families = if ($Family -eq 'Both') { @('IPv4', 'IPv6') } else { @($Family) }
    $entries = foreach ($addressFamily in $families) {
        Get-NetNeighbor -AddressFamily $addressFamily -ErrorAction SilentlyContinue | Where-Object {
            $ip = [string]$_.IPAddress
            $mac = [string]$_.LinkLayerAddress
            $mac -and $mac -notmatch '^(00-?){5}00$' -and $mac -notmatch '^(FF-?){5}FF$' -and
            $ip -notmatch '^(22[4-9]|23\d)\.' -and $ip -ne '255.255.255.255' -and $ip -notmatch '^ff[0-9a-f]{2}:' -and
            [string]$_.State -ne 'Unreachable'
        }
    }
    if ($InterfaceName) { $entries = @($entries | Where-Object { $_.InterfaceAlias -eq $InterfaceName }) }
    $sortKey = {
        $parsed = $null
        if ([System.Net.IPAddress]::TryParse((([string]$_.IPAddress) -split '%')[0], [ref]$parsed)) { ($parsed.GetAddressBytes() | ForEach-Object { '{0:x2}' -f $_ }) -join '' } else { [string]$_.IPAddress }
    }
    return @($entries | Sort-Object InterfaceAlias, @{ Expression = { [int]([string]$_.IPAddress -match ':') } }, @{ Expression = $sortKey })
}

function Show-ARPTable {
    [CmdletBinding()]
    param (
        [string]$InterfaceName = $null
    )

    Write-Host ""
    Write-Host "=== ARP / Neighbor Table ===" -ForegroundColor Cyan
    Write-Host ""

    try {
        $neighbors = @(Get-NeighborEntries -InterfaceName $InterfaceName -Family Both)
        if ($InterfaceName) {
            Write-Host "Interface: $InterfaceName" -ForegroundColor Yellow
            Write-Host ""
        }

        if (-not $neighbors.Count) {
            Write-Host "No IPv4 or IPv6 neighbor entries found." -ForegroundColor Yellow
            return
        }

        $neighbors |
            Select-Object InterfaceAlias, IPAddress, LinkLayerAddress, State |
            Format-Table -AutoSize

        $scopeText = if ($InterfaceName) { " for $InterfaceName" } else { "" }
        Write-LogMessage -Message "ARP table displayed$scopeText" -Level "INFO"
    } catch {
        Write-Host "Failed to read ARP table: $_" -ForegroundColor Red
        Write-LogMessage -Message "Failed to read ARP table: $_" -Level "ERROR"
    }
}

function Invoke-MACVendorLookup {
    <#
    .SYNOPSIS
        Interactive MAC address vendor lookup tool.
    
    .DESCRIPTION
        Prompts user for a MAC address and displays manufacturer information.
        Includes comprehensive validation and error handling.
    #>
    [CmdletBinding()]
    param()
    
    Write-Host "`n" -NoNewline
    Write-Host ("="*60) -ForegroundColor Cyan
    Write-Host "MAC Address Vendor Lookup" -ForegroundColor Cyan
    Write-Host ("="*60) -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  Supported formats:" -ForegroundColor Gray
    Write-Host "    - XX:XX:XX:XX:XX:XX  (colon separated)" -ForegroundColor DarkGray
    Write-Host "    - XX-XX-XX-XX-XX-XX  (dash separated)" -ForegroundColor DarkGray
    Write-Host "    - XXXXXXXXXXXX       (no separators)" -ForegroundColor DarkGray
    Write-Host ""
    
    $attempts = 0
    $maxAttempts = 3
    
    while ($attempts -lt $maxAttempts) {
        $macInput = Read-Host "  Enter MAC address (or 'q' to cancel)"
        
        # Check for cancel
        if ($macInput.ToLower() -eq 'q') {
            Write-Host "`n[CANCELLED] MAC lookup cancelled" -ForegroundColor Yellow
            Write-LogMessage -Message "MAC vendor lookup cancelled by user" -Level "DEBUG"
            return
        }
        
        # Validate format
        $normalizedMAC = $macInput -replace '[:\-\.\s]', ''
        
        if ([string]::IsNullOrWhiteSpace($macInput)) {
            Write-Host "`n[ERROR] MAC address cannot be empty" -ForegroundColor Red
            $attempts++
            continue
        }
        
        if ($normalizedMAC.Length -ne 12) {
            Write-Host "`n[ERROR] Invalid MAC address length" -ForegroundColor Red
            Write-Host "  Expected: 12 hex digits (6 bytes)" -ForegroundColor Yellow
            Write-Host "  Received: $($normalizedMAC.Length) characters" -ForegroundColor Yellow
            $attempts++
            continue
        }
        
        if ($normalizedMAC -notmatch '^[0-9A-Fa-f]{12}$') {
            Write-Host "`n[ERROR] Invalid characters in MAC address" -ForegroundColor Red
            Write-Host "  Only hexadecimal digits (0-9, A-F) are allowed" -ForegroundColor Yellow
            $attempts++
            continue
        }
        
        # Valid MAC - proceed with lookup
        Write-Host ""
        Write-Host "  Normalized MAC: " -NoNewline -ForegroundColor Gray
        $formattedMAC = ($normalizedMAC.ToUpper() -split '(.{2})' | Where-Object { $_ }) -join ':'
        Write-Host "$formattedMAC" -ForegroundColor White
        Write-Host ""
        Write-Host "  Looking up vendor information..." -NoNewline -ForegroundColor Cyan
        
        try {
            $vendor = Get-MACVendor -MACAddress $macInput
            
            Write-Host "`r                                    `r" -NoNewline  # Clear the line
            
            if ($vendor -eq 'Locally administered') {
                Write-Host "  [i] " -NoNewline -ForegroundColor Cyan
                Write-Host "Locally administered address" -ForegroundColor White
                Write-Host "  Windows or software chose it (a random Wi-Fi address, or a virtual or VPN adapter)," -ForegroundColor DarkGray
                Write-Host "  so no vendor is registered for it. Nothing was looked up online." -ForegroundColor DarkGray
                Write-LogMessage -Message "MAC vendor lookup: locally administered address, not looked up" -Level "DEBUG"
                return
            }
            if ($vendor -in @("Unknown", "Lookup Failed", "Invalid MAC", "Unknown Vendor")) {
                Write-Host "  [!] " -NoNewline -ForegroundColor Yellow
                Write-Host "Vendor: " -NoNewline -ForegroundColor Gray
                
                switch ($vendor) {
                    "Unknown Vendor" { 
                        Write-Host "Not found in database" -ForegroundColor Yellow 
                        Write-Host "  The OUI ($($normalizedMAC.Substring(0,6).ToUpper())) may be unregistered or recently assigned" -ForegroundColor DarkGray
                    }
                    "Lookup Failed" { 
                        Write-Host "API request failed" -ForegroundColor Red 
                        Write-Host "  Please check internet connectivity" -ForegroundColor DarkGray
                    }
                    "Invalid MAC" { 
                        Write-Host "Invalid format" -ForegroundColor Red 
                    }
                    default { 
                        Write-Host "Unknown" -ForegroundColor Gray 
                    }
                }
            } else {
                Write-Host "  [OK] " -NoNewline -ForegroundColor Green
                Write-Host "Vendor: " -NoNewline -ForegroundColor Gray
                Write-Host "$vendor" -ForegroundColor Cyan
                
                # Show OUI info
                $oui = $normalizedMAC.Substring(0, 6).ToUpper()
                Write-Host "  OUI: $($oui.Insert(2,':').Insert(5,':'))" -ForegroundColor DarkGray
            }
            
            Write-Host ""
            Write-LogMessage -Message "MAC vendor lookup: $macInput -> $vendor" -Level "INFO"
            return
            
        } catch {
            Write-Host "`r" -NoNewline
            Write-Host "`n[ERROR] Unexpected error during lookup" -ForegroundColor Red
            Write-Host "  $($_.Exception.Message)" -ForegroundColor Yellow
            Write-LogMessage -Message "MAC vendor lookup error: $($_.Exception.Message)" -Level "ERROR"
            return
        }
    }
    
    # Max attempts reached
    Write-Host "`n[ERROR] Maximum attempts ($maxAttempts) exceeded" -ForegroundColor Red
    Write-Host "  Returning to main menu" -ForegroundColor Yellow
    Write-LogMessage -Message "MAC vendor lookup failed: max attempts exceeded" -Level "WARN"
}

#endregion

#region Tool input history

function Test-ToolHistoryValue {
    <# .SYNOPSIS
        Whether a text can go into the tool history: one line of at most 255 characters. Pure function.
    #>
    param ($Value)
    return ($Value -is [string] -and $Value -match '^[^\x00-\x1f]{1,255}$' -and $Value.Trim() -eq $Value)
}

function Get-ToolHistory {
    <#
    .SYNOPSIS
        The values typed earlier in the network tools, most recent first. Kind is Host (host names
        and addresses), DnsServer or Ports. Empty when there are none or the file cannot be read.
    .DESCRIPTION
        The history stays on this PC (tool_history.json in the data folder). Deleting all local
        data removes it, and the data export includes it.
    #>
    param (
        [Parameter(Mandatory=$true)][ValidateSet('Host', 'DnsServer', 'Ports')][string]$Kind,
        [string]$Path = $script:ToolHistoryPath
    )
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return @() }
    try { $stored = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch {
        Write-LogMessage -Message "Tool history could not be read: $($_.Exception.Message)" -Level "DEBUG"
        return @()
    }
    if (-not $stored -or -not $stored.PSObject.Properties[$Kind]) { return @() }
    return @(@($stored.$Kind) | Where-Object { Test-ToolHistoryValue -Value $_ } | Select-Object -First 10)
}

function Add-ToolHistory {
    <# .SYNOPSIS
        Puts a value first in the tool history of its kind, which keeps the last 10 different ones.
        Never fails: the history is a convenience.
    #>
    param (
        [Parameter(Mandatory=$true)][ValidateSet('Host', 'DnsServer', 'Ports')][string]$Kind,
        [string]$Value,
        [string]$Path = $script:ToolHistoryPath
    )
    $Value = ([string]$Value).Trim()
    if (-not $Path -or -not (Test-ToolHistoryValue -Value $Value)) { return }
    try {
        $history = [ordered]@{}
        foreach ($name in @('Host', 'DnsServer', 'Ports')) { $history[$name] = @(Get-ToolHistory -Kind $name -Path $Path) }
        $history[$Kind] = @(@($Value) + @($history[$Kind] | Where-Object { $_ -ine $Value }) | Select-Object -First 10)
        $json = ConvertTo-Json -InputObject ([pscustomobject]$history) -Depth 3
        Write-IPProfileFile -Path $Path -Json $json
    } catch {
        Write-LogMessage -Message "Tool history not saved: $($_.Exception.Message)" -Level "DEBUG"
    }
}

function Resolve-ToolHistoryChoice {
    <# .SYNOPSIS
        A console answer, where 1 to 9 picks that recent value when there is one. Pure function.
    #>
    param ([string]$Text, [string[]]$History = @())
    $answer = ([string]$Text).Trim()
    if ($answer -match '^[1-9]$' -and [int]$answer -le @($History).Count) { return @($History)[[int]$answer - 1] }
    return $answer
}

function Read-ToolInput {
    <#
    .SYNOPSIS
        Asks for a host name, address or DNS server in the console and lists the recent ones,
        which a number picks. Returns the answer (empty when nothing was entered) and remembers it.
    #>
    param ([Parameter(Mandatory=$true)][string]$Prompt, [Parameter(Mandatory=$true)][ValidateSet('Host', 'DnsServer')][string]$Kind)
    $recent = @(Get-ToolHistory -Kind $Kind | Select-Object -First 5)
    if ($recent.Count) {
        $list = for ($i = 0; $i -lt $recent.Count; $i++) { "[$($i + 1)] $($recent[$i])" }
        Write-Host "Recent: $($list -join '  ')" -ForegroundColor DarkGray
        $Prompt += " (or 1-$($recent.Count) for a recent one)"
    }
    $answer = Resolve-ToolHistoryChoice -Text (Read-Host $Prompt) -History $recent
    if ($answer) { Add-ToolHistory -Kind $Kind -Value $answer }
    return $answer
}
#endregion

#region IPv6 adapter state and connectivity

function ConvertTo-IPv6AdapterInfo {
    <#
    .SYNOPSIS
        The IPv6 state of one adapter from what Windows reports. Pure function.
    .DESCRIPTION
        Interface is the IPv6 Get-NetIPInterface object; $null means IPv6 is turned off for the
        adapter (no binding). Addresses come from Get-NetIPAddress, Routes are its ::/0 routes,
        DnsServers its IPv6 DNS servers and Connectivity Windows' own IPv6 check
        (Get-NetConnectionProfile IPv6Connectivity).

        Quirks handled here:
        - Windows lists fec0:0:0:ffff::1, ::2 and ::3 as DNS servers when none is set. These are
          placeholders from an obsolete standard, not servers, so they are left out.
        - Link-local addresses and gateways end in %<interface index>. The text leaves it out;
          the ping targets keep it, because a link-local address means nothing without it.
        - A temporary (privacy) address is one whose prefix came from a router advertisement and
          whose suffix is random, which is how ipconfig decides it too.
    #>
    param ($Interface, [object[]]$Addresses = @(), [object[]]$Routes = @(), [object[]]$DnsServers = @(), [string]$Connectivity)
    $placeholders = @('fec0:0:0:ffff::1', 'fec0:0:0:ffff::2', 'fec0:0:0:ffff::3')
    $list = @(foreach ($entry in @($Addresses | Where-Object { $_ -and $_.IPAddress })) {
        $raw = [string]$entry.IPAddress
        $text = ($raw -split '%')[0]
        $lower = $text.ToLowerInvariant()
        $scope = if ($lower -match '^fe[89ab][0-9a-f]:') { 'Link-local' } elseif ($lower -match '^f[cd][0-9a-f]{2}:') { 'Unique local' }
            elseif ($lower -eq '::1') { 'Loopback' } else { 'Global' }
        $prefixOrigin = [string]$entry.PrefixOrigin
        $origin = switch ($prefixOrigin) {
            'RouterAdvertisement' { 'Router advertisement' }
            'Dhcp' { 'DHCPv6' }
            'Manual' { 'Manual' }
            'WellKnown' { 'Automatic' }
            default { $prefixOrigin }
        }
        [pscustomobject]@{
            Address = $text
            Raw = $raw
            PrefixLength = [int]$entry.PrefixLength
            Scope = $scope
            Origin = $origin
            PrefixOrigin = $prefixOrigin
            Temporary = ($scope -ne 'Link-local' -and $prefixOrigin -eq 'RouterAdvertisement' -and [string]$entry.SuffixOrigin -eq 'Random')
            State = if ($entry.AddressState) { [string]$entry.AddressState } else { 'Preferred' }
            SkipAsSource = [bool]$entry.SkipAsSource
        }
    })
    $order = @{ 'Global' = 0; 'Unique local' = 1; 'Link-local' = 2; 'Loopback' = 3 }
    $list = @($list | Sort-Object { $order[$_.Scope] }, Temporary, Address)
    $routable = @($list | Where-Object { $_.Scope -in @('Global', 'Unique local') })
    $mode = if (-not $Interface) { 'Off' }
        elseif (@($routable | Where-Object PrefixOrigin -eq 'Manual').Count) { 'Manual (static)' }
        elseif (@($routable | Where-Object PrefixOrigin -eq 'Dhcp').Count) { 'Automatic (DHCPv6)' }
        elseif (@($routable | Where-Object PrefixOrigin -eq 'RouterAdvertisement').Count) { 'Automatic (router advertisement)' }
        elseif ($routable.Count) { 'Automatic' }
        else { 'Link-local only' }
    $usable = @($list | Where-Object { $_.State -eq 'Preferred' -and -not $_.SkipAsSource })
    # Pings leave from a global address when there is one; temporary ones are what Windows uses
    # for outgoing connections, so they come first.
    $source = @($usable | Where-Object Scope -eq 'Global' | Sort-Object { -not $_.Temporary }) + @($usable | Where-Object Scope -eq 'Unique local')
    $linkLocal = @($usable | Where-Object Scope -eq 'Link-local')
    $gatewayRoute = @($Routes | Where-Object { $_ -and $_.NextHop -and [string]$_.NextHop -ne '::' } | Sort-Object { [int]$_.RouteMetric })
    $index = if ($Interface -and $Interface.InterfaceIndex) { [int]$Interface.InterfaceIndex } else { 0 }
    $gatewayRaw = if ($gatewayRoute.Count) { [string]$gatewayRoute[0].NextHop } else { '' }
    $gatewayText = ($gatewayRaw -split '%')[0]
    $gatewayTarget = if ($gatewayText -match '^fe[89ab]' -and $gatewayRaw -notmatch '%' -and $index) { "$gatewayText%$index" } else { $gatewayRaw }
    $linkLocalSource = if ($linkLocal.Count) {
        if ($linkLocal[0].Raw -match '%') { $linkLocal[0].Raw } elseif ($index) { "$($linkLocal[0].Address)%$index" } else { $linkLocal[0].Address }
    } else { '' }
    $dns = @($DnsServers | Where-Object { $_ } | ForEach-Object { ([string]$_ -split '%')[0] } |
        Where-Object { $_.ToLowerInvariant() -notin $placeholders } | Select-Object -Unique)
    return [pscustomobject]@{
        Enabled = [bool]$Interface
        Mode = $mode
        Addresses = $list
        Gateway = $gatewayText
        GatewayTarget = $gatewayTarget
        DnsServers = $dns
        Source = if ($source.Count) { $source[0].Address } else { '' }
        SourceScope = if ($source.Count) { $source[0].Scope } else { '' }
        LinkLocalSource = $linkLocalSource
        Connectivity = $Connectivity
    }
}

function Get-IPv6AdapterInfo {
    <# .SYNOPSIS
        Reads the IPv6 state of one adapter (see ConvertTo-IPv6AdapterInfo).
    #>
    param ([Parameter(Mandatory=$true)][int]$InterfaceIndex, [string]$Connectivity)
    $interface = @(Get-NetIPInterface -InterfaceIndex $InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue)[0]
    $addresses = @()
    $routes = @()
    $dns = @()
    if ($interface) {
        $addresses = @(Get-NetIPAddress -InterfaceIndex $InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue)
        $routes = @(Get-NetRoute -InterfaceIndex $InterfaceIndex -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)
        $dns = @(Get-DnsClientServerAddress -InterfaceIndex $InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses })
        if (-not $PSBoundParameters.ContainsKey('Connectivity')) {
            $connectionProfile = @(Get-NetConnectionProfile -InterfaceIndex $InterfaceIndex -ErrorAction SilentlyContinue)[0]
            if ($connectionProfile) { $Connectivity = [string]$connectionProfile.IPv6Connectivity }
        }
    }
    return (ConvertTo-IPv6AdapterInfo -Interface $interface -Addresses $addresses -Routes $routes -DnsServers $dns -Connectivity $Connectivity)
}

function Initialize-Icmp6Probe {
    <#
    .SYNOPSIS
        Loads NetworkConfiguration.Icmp6Probe, which pings an IPv6 address from a chosen source
        address (Icmp6SendEcho2), like Initialize-IcmpProbe does for IPv4. Returns $false when it
        cannot be loaded; callers then ping without a source address.
    #>
    if ('NetworkConfiguration.Icmp6Probe' -as [type]) { return $true }
    if ($script:Icmp6ProbeFailed) { return $false }
    $code = @'
using System;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
namespace NetworkConfiguration {
    public static class Icmp6Probe {
        [DllImport("iphlpapi.dll", SetLastError = true)] static extern IntPtr Icmp6CreateFile();
        [DllImport("iphlpapi.dll", SetLastError = true)] static extern bool IcmpCloseHandle(IntPtr handle);
        [DllImport("iphlpapi.dll", SetLastError = true)] static extern uint Icmp6SendEcho2(IntPtr handle, IntPtr evt, IntPtr apcRoutine, IntPtr apcContext,
            byte[] sourceAddress, byte[] destinationAddress, byte[] requestData, ushort requestSize, IntPtr requestOptions, IntPtr replyBuffer, uint replySize, uint timeout);
        // sockaddr_in6: family, port, flow info, 16 address bytes, scope id (28 bytes).
        static byte[] ToSockAddr(IPAddress address) {
            byte[] buffer = new byte[28];
            BitConverter.GetBytes((short)23).CopyTo(buffer, 0);
            address.GetAddressBytes().CopyTo(buffer, 8);
            BitConverter.GetBytes((uint)address.ScopeId).CopyTo(buffer, 24);
            return buffer;
        }
        // The round trip in milliseconds, or -1 without a reply. ICMPV6_ECHO_REPLY starts with a
        // packed 26-byte IPV6_ADDRESS_EX, so Status and RoundTripTime sit at offsets 28 and 32.
        public static long Send(string source, string target, int timeoutMs) {
            IPAddress src, dst;
            if (!IPAddress.TryParse(source, out src) || !IPAddress.TryParse(target, out dst)) { return -1; }
            if (src.AddressFamily != AddressFamily.InterNetworkV6 || dst.AddressFamily != AddressFamily.InterNetworkV6) { return -1; }
            byte[] data = new byte[32];
            int replySize = 36 + data.Length + 8 + 64;
            IntPtr reply = Marshal.AllocHGlobal(replySize);
            IntPtr handle = Icmp6CreateFile();
            try {
                if (handle == IntPtr.Zero || handle == new IntPtr(-1)) { return -1; }
                uint count = Icmp6SendEcho2(handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, ToSockAddr(src), ToSockAddr(dst), data, (ushort)data.Length, IntPtr.Zero, reply, (uint)replySize, (uint)timeoutMs);
                if (count == 0 || Marshal.ReadInt32(reply, 28) != 0) { return -1; }
                return (uint)Marshal.ReadInt32(reply, 32);
            } finally {
                if (handle != IntPtr.Zero && handle != new IntPtr(-1)) { IcmpCloseHandle(handle); }
                Marshal.FreeHGlobal(reply);
            }
        }
        public static long[] SendMany(string source, string[] targets, int timeoutMs) {
            long[] results = new long[targets.Length];
            Task[] tasks = new Task[targets.Length];
            for (int i = 0; i < targets.Length; i++) {
                int k = i;
                tasks[k] = Task.Run(() => { results[k] = Send(source, targets[k], timeoutMs); });
            }
            Task.WaitAll(tasks);
            return results;
        }
    }
}
'@
    try {
        Add-Type -TypeDefinition $code -ErrorAction Stop
        return $true
    } catch {
        $script:Icmp6ProbeFailed = $true
        Write-LogMessage -Message "IPv6 pings from a chosen address are unavailable: $($_.Exception.Message)" -Level "DEBUG"
        return $false
    }
}

function Get-IPv6PingStatistics {
    <#
    .SYNOPSIS
        Pings IPv6 addresses from SourceAddress and returns one result per target, shaped as
        Get-IPv4PingStatistics returns them. Link-local addresses need their %<index>.
    #>
    param (
        [Parameter(Mandatory=$true)][string[]]$Target,
        [ValidateRange(1,10)][int]$Count = 2,
        [ValidateRange(100,5000)][int]$TimeoutMs = 1000,
        [string]$SourceAddress
    )
    $targets = @($Target | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    $times = @{}
    foreach ($name in $targets) { $times[$name] = New-Object System.Collections.Generic.List[long] }
    if ($targets.Count) {
        $bound = $SourceAddress -and (Initialize-Icmp6Probe)
        for ($round = 1; $round -le $Count; $round++) {
            if ($bound) {
                $results = [NetworkConfiguration.Icmp6Probe]::SendMany($SourceAddress, [string[]]$targets, $TimeoutMs)
                for ($i = 0; $i -lt $targets.Count; $i++) { if ($results[$i] -ge 0) { $times[$targets[$i]].Add($results[$i]) } }
                continue
            }
            foreach ($name in $targets) {
                $ping = New-Object System.Net.NetworkInformation.Ping
                try {
                    $reply = $ping.Send([System.Net.IPAddress]::Parse($name), $TimeoutMs)
                    if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) { $times[$name].Add($reply.RoundtripTime) }
                } catch {
                    Write-LogMessage -Message "IPv6 ping to $name failed: $($_.Exception.Message)" -Level "DEBUG"
                } finally { $ping.Dispose() }
            }
        }
    }
    foreach ($name in $targets) {
        $replies = $times[$name]
        $measure = if ($replies.Count) { $replies | Measure-Object -Minimum -Maximum -Average } else { $null }
        [pscustomobject]@{
            Target = $name
            Sent = $Count
            Received = $replies.Count
            Minimum = if ($measure) { [long]$measure.Minimum } else { $null }
            Maximum = if ($measure) { [long]$measure.Maximum } else { $null }
            Average = if ($measure) { [math]::Round($measure.Average, 1) } else { $null }
        }
    }
}

function Test-IPv6Connectivity {
    <#
    .SYNOPSIS
        The IPv6 part of the connection test: the gateway and two public DNS servers, pinged from
        this adapter's own IPv6 addresses. Prints its findings and returns Off, Unavailable,
        LocalOnly, Works or NoInternet. Many networks have no IPv6; that is not a fault.
    #>
    param ([Parameter(Mandatory=$true)][int]$InterfaceIndex, [bool]$QuickTest = $false)
    Write-Host "`nTesting IPv6" -ForegroundColor Yellow
    $info = Get-IPv6AdapterInfo -InterfaceIndex $InterfaceIndex
    if (-not $info.Enabled) {
        Write-Host "[i] IPv6 is turned off for this adapter." -ForegroundColor Gray
        return 'Off'
    }
    if (-not $info.Source) {
        Write-Host "[i] No IPv6 address from the network (link-local only): this network does not offer IPv6." -ForegroundColor Gray
        return 'Unavailable'
    }
    if ($info.SourceScope -eq 'Unique local' -and -not $info.Gateway) {
        Write-Host "[i] Only a local IPv6 address ($($info.Source)) and no IPv6 gateway: IPv6 reaches the local network only." -ForegroundColor Gray
        return 'LocalOnly'
    }
    Write-Host "Using source IPv6 address: $($info.Source)" -ForegroundColor Cyan
    $pingCount = if ($QuickTest) { 2 } else { 3 }
    $gatewayOk = $false
    if ($info.Gateway) {
        $source = if ($info.GatewayTarget -match '%' -and $info.LinkLocalSource) { $info.LinkLocalSource } else { $info.Source }
        $result = @(Get-IPv6PingStatistics -Target $info.GatewayTarget -Count $pingCount -SourceAddress $source)[0]
        if ($result -and $result.Received -gt 0) {
            $gatewayOk = $true
            Write-Host "[OK] Gateway $($info.Gateway) - $($result.Average) ms" -ForegroundColor Green
        } else {
            Write-Host "[WARN] Gateway $($info.Gateway) - No reply" -ForegroundColor Yellow
        }
    } else {
        Write-Host "! No IPv6 default gateway" -ForegroundColor DarkYellow
    }
    $public = @('2606:4700:4700::1111', '2001:4860:4860::8888')
    $answered = 0
    foreach ($result in @(Get-IPv6PingStatistics -Target $public -Count $pingCount -SourceAddress $info.Source)) {
        if ($result.Received -gt 0) {
            $answered++
            Write-Host "[OK] $($result.Target) - $($result.Average) ms" -ForegroundColor Green
        } else {
            Write-Host "[FAIL] $($result.Target) - No reply" -ForegroundColor Red
        }
    }
    Write-LogMessage -Message "IPv6 test: gateway $(if ($gatewayOk) { 'answered' } else { 'no answer' }), $answered of $($public.Count) public servers answered" -Level "INFO"
    if ($answered -gt 0) { return 'Works' }
    return 'NoInternet'
}
#endregion

#region Interface information and selection

function Get-DhcpLeaseInfo {
    <#
    .SYNOPSIS
        Returns the DHCP server and lease times of one adapter from CIM, independent of the display language.
    #>
    param ([Parameter(Mandatory=$true)][uint32]$InterfaceIndex)
    try {
        $configuration = Get-CimInstance -Namespace 'root/cimv2' -ClassName Win32_NetworkAdapterConfiguration `
            -Filter "InterfaceIndex = $InterfaceIndex" -OperationTimeoutSec 5 -ErrorAction Stop | Select-Object -First 1
        if (-not $configuration -or -not $configuration.DHCPEnabled) { return $null }
        return [pscustomobject]@{
            Server = [string]$configuration.DHCPServer
            Obtained = $configuration.DHCPLeaseObtained
            Expires = $configuration.DHCPLeaseExpires
        }
    } catch {
        Write-LogMessage -Message "Could not read DHCP lease details: $($_.Exception.Message)" -Level "DEBUG"
        return $null
    }
}

function Write-AdapterDetails {
    <#
    .SYNOPSIS
        Prints adapter details (from Get-GuiAdapterDetails) in the console: the same sections and
        values as the window.
    #>
    param ([Parameter(Mandatory=$true)]$Details)
    $colors = @{ Success = 'Green'; Warning = 'Yellow'; Error = 'Red'; Muted = 'DarkGray'; Normal = 'White' }
    Write-Host "$($Details.Row.Name)" -ForegroundColor Cyan
    if ($Details.Row.Description) { Write-Host "$($Details.Row.Description)" -ForegroundColor Gray }
    foreach ($section in $Details.Sections) {
        Write-Host ""
        Write-Host $section.Title -ForegroundColor Cyan
        foreach ($entry in $section.Rows) {
            Write-Host ("  {0,-18} " -f $entry.Label) -NoNewline -ForegroundColor Gray
            $color = if ($colors.ContainsKey([string]$entry.Kind)) { $colors[[string]$entry.Kind] } else { 'White' }
            Write-Host $entry.Value -ForegroundColor $color
        }
    }
}

function Show-IPInfo {
    param ([string]$InterfaceName)

    if (-not $InterfaceName) {
        Write-Host "No network interface selected. Please choose one using option 6." -ForegroundColor Red
        return
    }

    try {
        $details = Get-GuiAdapterDetails -InterfaceName $InterfaceName
    } catch {
        Write-Host "Error retrieving IP configuration: $($_.Exception.Message)" -ForegroundColor Red
        Write-LogMessage -Message "Error retrieving IP configuration for ${InterfaceName}: $($_.Exception.Message)" -Level "ERROR"
        return
    }
    Write-AdapterDetails -Details $details

    # The vendor shows only from this session's cache; online lookups happen only on request (V).
    $mac = [string]$details.Row.MacAddress
    $oui = ($mac -replace '[^0-9A-Fa-f]', '').ToUpper()
    if ($oui.Length -ge 6 -and -not (Test-LocallyAdministeredMac -MACAddress $mac) -and -not ($script:MACVendorCache -and $script:MACVendorCache.ContainsKey($oui.Substring(0, 6)))) {
        Write-Host ""
        Write-Host "MAC vendor: press V in the menu to look it up online" -ForegroundColor DarkGray
    }
}

# Function to select network interface with advanced options
function Select-NetworkInterface {
    $showDownInterfaces = $false  # Toggle for showing/hiding down interfaces

    while ($true) {
        # Guest and host virtual NICs are valid configuration targets.
        if ($showDownInterfaces) {
            $interfaces = @(Get-NetAdapter)
        } else {
            $interfaces = @(Get-NetAdapter | Where-Object Status -eq 'Up')
        }

        if ($interfaces.Count -eq 0) {
            if ($showDownInterfaces) {
                Write-Host "Windows reports no network adapters. Check Device Manager for a network card without a driver, or one turned off in the BIOS." -ForegroundColor Red
                return $null
            }
            Write-Host "No connected adapters; showing all adapters." -ForegroundColor Yellow
            $showDownInterfaces = $true  # Automatically show down interfaces in case of no results
            continue
        }

        Write-Host "`nAvailable Network Interfaces:" -ForegroundColor Cyan
        $interfaces | ForEach-Object {
            Write-Host "$($_.InterfaceIndex): $($_.Name) (MAC: $($_.MacAddress)) - Status: $($_.Status)"
        }

        Write-Host "`nOptions:"
        Write-Host "Enter the number corresponding to the desired interface."
        Write-Host "Press 'r' to rescan interfaces."
        Write-Host "Press 't' to toggle hiding/unhiding down interfaces."
        Write-Host "Press 'n' to rename an interface."
        Write-Host "Press 'q' to quit interface selection."

        $userChoice = (Read-Host "Your choice").Trim()

        switch ($userChoice.ToLower()) {
            "r" {
                Write-Host "Rescanning interfaces" -ForegroundColor Yellow
                continue  # Rescan interfaces
            }
            "t" {
                $showDownInterfaces = -not $showDownInterfaces
                Write-Host "Toggled interface visibility. Showing down interfaces: $showDownInterfaces" -ForegroundColor Yellow
                continue  # Refresh list
            }
            "n" {
                # Rename interface
                Write-Host "`nRename Network Interface" -ForegroundColor Cyan
                $interfaceIndex = (Read-Host "Enter the interface number to rename").Trim()
                
                if ($interfaceIndex -match "^\d+$") {
                    $targetInterface = $interfaces | Where-Object { $_.InterfaceIndex -eq [int]$interfaceIndex }
                    
                    if ($targetInterface) {
                        Write-Host "Current name: $($targetInterface.Name)" -ForegroundColor Yellow
                        $newName = (Read-Host "Enter new name for this interface").Trim()
                        
                        $problem = Test-AdapterNewName -NewName $newName -CurrentName $targetInterface.Name -ExistingNames @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
                        if ($problem) {
                            Write-Host "Error: $problem" -ForegroundColor Red
                            continue
                        }

                        try {
                            Rename-NetworkAdapterSafe -Name $targetInterface.Name -NewName $newName
                            Write-Host "Successfully renamed interface to: $newName" -ForegroundColor Green
                            Start-Sleep -Seconds 1
                        } catch {
                            Write-Host "Error renaming interface: $_" -ForegroundColor Red
                            Write-LogMessage -Message "Error renaming interface: $_" -Level "ERROR"
                        }
                    } else {
                        Write-Host "Invalid interface number." -ForegroundColor Red
                    }
                } else {
                    Write-Host "Invalid input. Please enter a valid number." -ForegroundColor Red
                }
                continue
            }
            "q" {
                Write-Host "Exiting interface selection" -ForegroundColor Cyan
                return $null
            }
            default {
                if ($userChoice -match "^\d+$") {
                    $inputInt = [int]$userChoice  # Convert input to integer
                    $selectedInterface = $interfaces | Where-Object { $_.InterfaceIndex -eq $inputInt }
                    if ($null -ne $selectedInterface) {
                        Save-SelectedInterface -InterfaceName $selectedInterface.Name
                        return $selectedInterface.Name
                    } else {
                        Write-Host "Invalid selection. Please try again." -ForegroundColor Red
                    }
                } else {
                    Write-Host "Invalid input. Please enter a valid number." -ForegroundColor Red
                }
            }
        }
    }
}

# Function to get current interface status (lazy-loaded for performance)
function Test-AdapterNewName {
    <#
    .SYNOPSIS
        Checks a new adapter name. Returns what is wrong with it, or an empty string when it can be
        used. Unchanged (the current name) is fine. Pure function.
    #>
    param ([string]$NewName, [string]$CurrentName, [string[]]$ExistingNames = @())
    $name = ([string]$NewName).Trim()
    if (-not $name) { return 'Enter a name.' }
    if ($name.Length -gt 64) { return 'Use at most 64 characters.' }
    if ($name -match '[\\/:*?"<>|]') { return 'A name cannot contain \ / : * ? " < > |' }
    # Windows' network commands read these as a pattern (see Get-AdapterNameProblem).
    if ($name -match '[\[\]`]') { return 'A name cannot contain [ ] or `' }
    if ($name -match '[\x00-\x1F]') { return 'A name cannot contain control characters.' }
    if ($name -eq $CurrentName) { return '' }
    foreach ($existing in $ExistingNames) {
        # Windows compares adapter names without case; renaming only the case of this one is fine.
        if ($existing -eq $name -and $existing -ne $CurrentName) { return "Another adapter is already called '$existing'." }
    }
    return ''
}

function Rename-NetworkAdapterSafe {
    <#
    .SYNOPSIS
        Renames an adapter after checking the name, and keeps the remembered adapter pointing at it.
        Throws when the name cannot be used or Windows refuses.
    #>
    param ([Parameter(Mandatory=$true)][string]$Name, [Parameter(Mandatory=$true)][string]$NewName)
    $NewName = $NewName.Trim()
    $existing = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    $problem = Test-AdapterNewName -NewName $NewName -CurrentName $Name -ExistingNames $existing
    if ($problem) { throw $problem }
    if ($NewName -ceq $Name) { return }
    Rename-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($Name)) -NewName $NewName -ErrorAction Stop
    Write-LogMessage -Message "Interface renamed from '$Name' to '$NewName'" -Level "INFO"
    if ((Get-SavedInterface) -eq $Name) { Save-SelectedInterface -InterfaceName $NewName }
}

function Get-InterfaceStatus {
    param ([string]$InterfaceName)
    
    if ([string]::IsNullOrWhiteSpace($InterfaceName)) {
        return "No interface selected"
    }
    
    try {
        # Get adapter info
        $adapter = Get-NetworkAdapterSafe -InterfaceName $InterfaceName
        if (-not $adapter) {
            return "Status: Not found"
        }
        
        # Get IP and DHCP status
        $ipAddress = (Get-NetIPAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
        if ($ipAddress) {
            $dhcpEnabled = (Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp
            $configType = if ($dhcpEnabled -eq "Enabled") { "DHCP" } else { "Static" }
            
            # Get link speed and state
            $linkSpeed = $adapter.LinkSpeed
            $state = $adapter.Status
            
            return "$state | $linkSpeed | IP: $ipAddress | Type: $configType"
        } else {
            $state = $adapter.Status
            return "$state | No IP configured"
        }
    } catch {
        return "Status: Unknown"
    }
}

function ConvertTo-AdapterExportRecord {
    <# .SYNOPSIS
        One adapter, from its row (see ConvertTo-GuiAdapterRow), as a record for a CSV or JSON
        export. Lists stay lists; Export-AdapterReport joins them for CSV. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Row)
    return [pscustomobject][ordered]@{
        Name = [string]$Row.Name
        Description = [string]$Row.Description
        Kind = [string]$Row.Kind
        Status = [string]$Row.StatusText
        IPv4Mode = [string]$Row.Mode
        IPv4Addresses = @($Row.Addresses)
        Gateway = [string]$Row.Gateway
        DnsServers = @($Row.DnsServers)
        IPv6Addresses = @($Row.IPv6Addresses)
        MacAddress = [string]$Row.MacAddress
        LinkSpeed = [string]$Row.LinkSpeed
        Mtu = $Row.Mtu
    }
}

function Export-AdapterReport {
    <#
    .SYNOPSIS
        Writes the settings of adapters to a CSV or JSON file, with full addresses (Hide addresses
        only changes what the window shows). In CSV, lists are joined with "; ". Returns the number
        of adapters written.
    #>
    param (
        [object[]]$Rows = @(),
        [Parameter(Mandatory=$true)][string]$Path,
        [ValidateSet('Csv', 'Json')][string]$Format = 'Csv'
    )
    $records = @($Rows | Where-Object { $_ } | ForEach-Object { ConvertTo-AdapterExportRecord -Row $_ })
    if ($Format -eq 'Json') {
        $json = ConvertTo-Json -InputObject ([ordered]@{ Exported = (Get-Date).ToString('s'); Adapters = $records }) -Depth 4
        [System.IO.File]::WriteAllText($Path, $json, (New-Object System.Text.UTF8Encoding($false)))
    } else {
        $flat = @($records | ForEach-Object {
            $record = [ordered]@{}
            foreach ($property in $_.PSObject.Properties) {
                $record[$property.Name] = if ($property.Value -is [array]) { ($property.Value -join '; ') } else { $property.Value }
            }
            [pscustomobject]$record
        })
        $lines = [string[]]@($flat | ConvertTo-Csv -NoTypeInformation)
        [System.IO.File]::WriteAllLines($Path, $lines, (New-Object System.Text.UTF8Encoding($true)))
    }
    Write-LogMessage -Message "Exported $($records.Count) adapter(s) as $Format" -Level "INFO"
    return $records.Count
}

function Invoke-AdapterExport {
    <# .SYNOPSIS
        The console's export: all adapters to a CSV or JSON file in Documents.
    #>
    Write-Host ""
    Write-Host "=== Export adapters ===" -ForegroundColor Cyan
    Write-Host "Saves the settings of all adapters, with full addresses, to a file in Documents." -ForegroundColor Gray
    $rows = @(Get-GuiAdapterSnapshot | Where-Object { $_ })
    if (-not $rows.Count) { Write-Host "[WARN] Windows reports no network adapters, so there is nothing to export." -ForegroundColor Yellow; return }
    $choice = (Read-Host "Format: [C]SV for Excel or [J]SON (default: C, 0 to cancel)").Trim()
    if ($choice -eq '0') { Write-Host "Nothing was exported." -ForegroundColor Yellow; return }
    $format = if ($choice -match '^[jJ]') { 'Json' } else { 'Csv' }
    $folder = [Environment]::GetFolderPath('MyDocuments')
    if (-not $folder -or -not (Test-Path -LiteralPath $folder)) { $folder = $script:AppDataDir }
    $path = Join-Path $folder ("NetworkAdapters_{0}.{1}" -f (Get-Date -Format 'yyyyMMdd_HHmmss'), $format.ToLowerInvariant())
    $count = Export-AdapterReport -Rows $rows -Path $path -Format $format
    Write-Host "[OK] $count adapter(s) saved to $path" -ForegroundColor Green
}
#endregion

#region Wi-Fi

function Test-WifiDirectAdapter {
    <# .SYNOPSIS
        Whether an adapter is one of the virtual adapters Windows adds next to a Wi-Fi card for
        Wi-Fi Direct, Mobile hotspot and the hosted network ('Local Area Connection* 1' and the
        like). They report 802.11 too, but connect to no Wi-Fi network themselves. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Adapter)
    return ([string]$Adapter.InterfaceDescription -match 'Wi-?Fi Direct|Hosted Network Virtual|Virtual Wi-?Fi|WiFi Virtual|Wireless Virtual')
}

function Test-WirelessAdapter {
    <# .SYNOPSIS
        Whether an adapter is a Wi-Fi card. Its Wi-Fi Direct and hotspot companions are not (see
        Test-WifiDirectAdapter): they count as virtual adapters. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Adapter)
    if (Test-WifiDirectAdapter -Adapter $Adapter) { return $false }
    # NdisPhysicalMedium 9 is Native 802.11; the description check covers drivers that report otherwise.
    return ($Adapter.NdisPhysicalMedium -eq 9 -or $Adapter.InterfaceDescription -match 'Wireless|Wi-?Fi|802\.11|WLAN')
}

function ConvertFrom-NetshFieldLines {
    <#
    .SYNOPSIS
        The 'Label : value' lines of netsh output as Key and Value, in order. A label needs a
        space before its colon, so MAC addresses and lines such as 'Bss Load:' are not split.
    #>
    param ([AllowEmptyString()][string]$Text)
    return @(foreach ($line in [regex]::Split([string]$Text, '\r?\n')) {
        $match = [regex]::Match($line, '^\s*(?<key>[^:]+?)\s+:\s?(?<value>.*)$')
        if ($match.Success) { [pscustomobject]@{ Key = $match.Groups['key'].Value.Trim(); Value = $match.Groups['value'].Value.Trim() } }
    })
}

function Get-WifiStandardName {
    <#
    .SYNOPSIS
        The Wi-Fi generation of a radio type, such as 'Wi-Fi 6E (802.11ax)'. Wi-Fi 6 on the 6 GHz
        band is Wi-Fi 6E. Returns the radio type itself when it has no generation name. Pure function.
    #>
    param ([string]$RadioType, [string]$Band)
    $radio = ([string]$RadioType).Trim()
    if (-not $radio) { return '' }
    $sixGhz = ([string]$Band) -match '^\s*6(?:[.,]0)?\s*GHz'
    $name = switch -Regex ($radio) {
        '802\.11be$' { 'Wi-Fi 7' }
        '802\.11ax$' { if ($sixGhz) { 'Wi-Fi 6E' } else { 'Wi-Fi 6' } }
        '802\.11ac$' { 'Wi-Fi 5' }
        '802\.11n$' { 'Wi-Fi 4' }
        default { '' }
    }
    if ($name) { return "$name ($radio)" }
    return $radio
}

function ConvertTo-WifiSignalDbm {
    <#
    .SYNOPSIS
        Windows' signal quality (0-100%) as an approximate level in dBm: Windows maps -100 dBm to
        0% and -50 dBm to 100%. Pure function.
    #>
    param ([Parameter(Mandatory=$true)][int]$Quality)
    $bounded = [Math]::Max(0, [Math]::Min(100, $Quality))
    return [int]([Math]::Round($bounded / 2) - 100)
}

function ConvertFrom-NetshWlanInterfaces {
    <#
    .SYNOPSIS
        Reads the Wi-Fi details of one adapter from 'netsh wlan show interfaces' output in any display language.
    .DESCRIPTION
        netsh translates its labels, so the adapter's block is found by its GUID value and each
        detail by the form of its value: SSID (the only label netsh never translates), a
        percentage for the signal, 802.11x for the radio type and GHz for the band. The access
        point (BSSID) is the MAC address after the adapter's own, the channel the number after the
        band, and the rates the two values whose labels end in (Mbps). English labels are used
        where netsh prints them.
        Returns $null when the adapter is not listed, and Connected = $false without an SSID.
    #>
    param (
        [AllowEmptyString()][string]$Text,
        [Parameter(Mandatory=$true)][string]$InterfaceGuid
    )

    $guid = ([string]$InterfaceGuid).Trim('{', '}', ' ').ToLowerInvariant()
    $macPattern = '^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$'
    foreach ($block in [regex]::Split([string]$Text, '(?:\r?\n){2,}')) {
        $fields = @(ConvertFrom-NetshFieldLines -Text $block)
        if (-not ($fields | Where-Object { $_.Value.Trim('{', '}').ToLowerInvariant() -eq $guid })) { continue }

        $find = { param($Test) @($fields | Where-Object $Test | Select-Object -First 1)[0] }
        $indexOf = { param($Field) if ($Field) { [array]::IndexOf($fields, $Field) } else { -1 } }
        $ssid = (& $find { $_.Key -ceq 'SSID' }).Value
        $signalField = & $find { $_.Value -match '^\d{1,3}\s*%$' }
        $bandField = & $find { $_.Value -match '^\d+(?:[.,]\d+)?\s*GHz$' }

        $bssid = (& $find { $_.Key -match 'BSSID' -and $_.Value -match $macPattern }).Value
        if (-not $bssid) { $bssid = @($fields | Where-Object { $_.Value -match $macPattern } | Select-Object -Skip 1 -First 1)[0].Value }

        $channelField = & $find { $_.Key -eq 'Channel' -and $_.Value -match '^\d{1,3}$' }
        if (-not $channelField -and $bandField) {
            $channelField = @($fields | Select-Object -Skip ((& $indexOf $bandField) + 1) | Where-Object { $_.Value -match '^\d{1,3}$' } | Select-Object -First 1)[0]
        }
        $rates = @($fields | Where-Object { $_.Key -match '\(Mbps\)' -and $_.Value -match '^\d+(?:[.,]\d+)?$' })

        $authField = & $find { $_.Key -eq 'Authentication' }
        if (-not $authField) { $authField = & $find { $_.Value -match '^(?:WPA|OWE|WEP)' } }
        $cipherField = & $find { $_.Key -eq 'Cipher' }
        if (-not $cipherField) { $cipherField = & $find { $_.Value -match '^(?:CCMP|GCMP|TKIP|WEP)' -and $_ -ne $authField } }

        $rssiField = & $find { $_.Key -eq 'Rssi' -and $_.Value -match '^-\d{1,3}$' }
        $profileField = & $find { $_.Key -eq 'Profile' }
        if (-not $profileField -and $signalField -and $ssid) {
            # The profile follows the signal (and the RSSI, where netsh shows it).
            $profileField = @($fields | Select-Object -Skip ((& $indexOf $signalField) + 1) | Where-Object { $_.Value -notmatch '^-?\d+$' } | Select-Object -First 1)[0]
            if ($profileField -and $profileField.Value -match '^\d|^(?:Yes|No)$') { $profileField = $null }
        }

        $radioType = (& $find { $_.Value -match '^802\.11\S*$' }).Value
        return [pscustomobject]@{
            Connected = -not [string]::IsNullOrWhiteSpace($ssid)
            SSID = $ssid
            Signal = if ($signalField) { [int]($signalField.Value -replace '\D', '') } else { $null }
            Rssi = if ($rssiField) { [int]$rssiField.Value } else { $null }
            RadioType = $radioType
            Band = $bandField.Value
            Channel = if ($channelField) { [int]$channelField.Value } else { $null }
            Bssid = $bssid
            Authentication = $authField.Value
            Cipher = $cipherField.Value
            ReceiveRate = if ($rates.Count -ge 1) { $rates[0].Value } else { $null }
            TransmitRate = if ($rates.Count -ge 2) { $rates[1].Value } else { $null }
            Profile = $profileField.Value
            Standard = Get-WifiStandardName -RadioType $radioType -Band $bandField.Value
        }
    }
    return $null
}

function Get-WifiStaticAddressWarning {
    <# .SYNOPSIS
        Why a static address on Wi-Fi needs care: Windows keeps IP settings per adapter, not per
        network. Pure function.
    #>
    return 'On Wi-Fi, Windows keeps a static address for the adapter, so it also applies on every other network this adapter joins. For a PC that moves, keep DHCP and reserve the address in the router.'
}

function Get-WlanUnavailableHint {
    <#
    .SYNOPSIS
        Why Windows did not give Wi-Fi details: the WLAN AutoConfig service is stopped, or (since
        Windows 11 24H2) apps have no location access. Empty when neither applies.
    #>
    $service = Get-Service -Name 'wlansvc' -ErrorAction SilentlyContinue
    if ($service -and [string]$service.Status -ne 'Running') { return 'The WLAN AutoConfig service (wlansvc) is not running; Windows needs it for Wi-Fi.' }
    if ((Get-WindowsBuildNumber) -ge 26100) { return 'Windows shares Wi-Fi details only with location access: Settings > Privacy & security > Location.' }
    return ''
}

function Get-WlanInterfaceInfo {
    <#
    .SYNOPSIS
        The Wi-Fi details of one adapter (see ConvertFrom-NetshWlanInterfaces). When netsh lists
        no adapters at all, Windows did not give the details: since Windows 11 24H2 netsh needs
        location access, and it says so when the WLAN AutoConfig service is stopped. That returns
        Unavailable = $true with netsh's own Message and, where it applies, a Hint.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceGuid)
    try {
        $lines = @(& netsh.exe wlan show interfaces 2>&1 | ForEach-Object { [string]$_ })
        $output = $lines -join "`r`n"
        $info = ConvertFrom-NetshWlanInterfaces -Text $output -InterfaceGuid $InterfaceGuid
        if ($info) { return $info }
        # Another adapter is listed: netsh works, and this one is simply not a Wi-Fi interface now.
        if ($output -match '[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}') { return $null }
        $message = @($lines | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -First 1)[0]
        Write-LogMessage -Message "Wi-Fi details not available from netsh: $message" -Level "DEBUG"
        return [pscustomobject]@{ Connected = $null; Unavailable = $true; Message = $message; Hint = (Get-WlanUnavailableHint); SSID = $null; Signal = $null; RadioType = $null; Band = $null }
    } catch {
        Write-LogMessage -Message "Could not read Wi-Fi details: $($_.Exception.Message)" -Level "DEBUG"
        return $null
    }
}

function ConvertFrom-NetshWlanNetworks {
    <#
    .SYNOPSIS
        The access points in 'netsh wlan show networks mode=bssid' output, one object per BSSID,
        in any display language.
    .DESCRIPTION
        'SSID n' and 'BSSID n' are never translated. Under a network, the authentication and
        encryption follow the network type; under an access point, the signal is a percentage, the
        radio type 802.11x, the band in GHz and the channel the first whole number. Lines at the
        left margin other than SSID lines name the adapter; with -InterfaceName only that adapter's
        networks are returned.
    #>
    param ([AllowEmptyString()][string]$Text, [string]$InterfaceName)
    $results = New-Object System.Collections.Generic.List[object]
    $onlyInterface = $InterfaceName
    $currentInterface = ''
    $network = $null
    $access = $null
    $flush = {
        if ($access) {
            if (-not $access.Band -and $access.Channel) { $access.Band = if ($access.Channel -le 14) { '2.4 GHz' } else { '5 GHz' } }
            if (-not $onlyInterface -or -not $currentInterface -or $currentInterface -eq $onlyInterface) { $results.Add([pscustomobject]$access) }
        }
    }
    foreach ($line in [regex]::Split([string]$Text, '\r?\n')) {
        $ssidMatch = [regex]::Match($line, '^SSID\s+\d+\s*:\s?(?<name>.*)$')
        if ($ssidMatch.Success) {
            & $flush; $access = $null
            $network = @{ SSID = $ssidMatch.Groups['name'].Value.Trim(); Fields = New-Object System.Collections.Generic.List[object] }
            continue
        }
        $headerMatch = [regex]::Match($line, '^(?<key>[^\s:][^:]*?)\s*:\s?(?<value>.+)$')
        if ($headerMatch.Success) {
            & $flush; $access = $null; $network = $null
            $currentInterface = $headerMatch.Groups['value'].Value.Trim()
            continue
        }
        if (-not $network) { continue }
        $bssidMatch = [regex]::Match($line, '^\s+BSSID\s+\d+\s*:\s*(?<mac>(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})')
        if ($bssidMatch.Success) {
            & $flush
            $fields = $network.Fields
            $auth = @($fields | Where-Object { $_.Key -eq 'Authentication' } | Select-Object -First 1)[0]
            if (-not $auth) { $auth = @($fields | Where-Object { $_.Value -match '^(?:WPA|OWE|WEP|Open)' } | Select-Object -First 1)[0] }
            if (-not $auth -and $fields.Count -ge 2) { $auth = $fields[1] }
            $cipher = @($fields | Where-Object { $_.Key -eq 'Encryption' } | Select-Object -First 1)[0]
            if (-not $cipher -and $auth) { $cipher = @($fields | Select-Object -Skip ([array]::IndexOf($fields.ToArray(), $auth) + 1) -First 1)[0] }
            $access = [ordered]@{
                SSID = $network.SSID; Hidden = [string]::IsNullOrWhiteSpace($network.SSID)
                Authentication = $auth.Value; Cipher = $cipher.Value
                Bssid = $bssidMatch.Groups['mac'].Value.ToLowerInvariant()
                Signal = $null; RadioType = $null; Band = $null; Channel = $null; Standard = ''
            }
            continue
        }
        $field = @(ConvertFrom-NetshFieldLines -Text $line)[0]
        if (-not $field) { continue }
        if (-not $access) { $network.Fields.Add($field); continue }
        if ($field.Key -eq 'Channel' -and $field.Value -match '^\d{1,3}$') { $access.Channel = [int]$field.Value }
        elseif ($null -eq $access.Signal -and $field.Value -match '^(\d{1,3})\s*%$') { $access.Signal = [int]$Matches[1] }
        elseif (-not $access.RadioType -and $field.Value -match '^802\.11\S*$') { $access.RadioType = $field.Value }
        elseif (-not $access.Band -and $field.Value -match '^\d+(?:[.,]\d+)?\s*GHz$') { $access.Band = $field.Value -replace ',', '.' }
        elseif ($null -eq $access.Channel -and $field.Value -match '^\d{1,3}$') { $access.Channel = [int]$field.Value }
        $access.Standard = Get-WifiStandardName -RadioType $access.RadioType -Band $access.Band
    }
    & $flush
    return @($results | Sort-Object -Property @{ Expression = { [int]$_.Signal }; Descending = $true }, SSID)
}

function Get-WifiChannelSummary {
    <#
    .SYNOPSIS
        How busy each channel is: the number of access points and the strongest signal per band
        and channel, busiest first. Pure function.
    #>
    param ([object[]]$Networks = @())
    return @($Networks | Where-Object { $_.Channel } | Group-Object -Property { "$($_.Band)|$($_.Channel)" } | ForEach-Object {
        $first = $_.Group[0]
        [pscustomobject]@{
            Band = [string]$first.Band
            Channel = [int]$first.Channel
            Count = $_.Count
            Strongest = [int](@($_.Group | ForEach-Object { [int]$_.Signal }) | Measure-Object -Maximum).Maximum
        }
    } | Sort-Object -Property Band, @{ Expression = 'Count'; Descending = $true }, Channel)
}

function Get-WlanScanSource {
    <# .SYNOPSIS
        C# that asks Windows to scan for Wi-Fi networks now (wlanapi WlanScan); Scan returns the
        Win32 error code, 0 when the scan started.
    #>
    return @'
using System;
using System.Runtime.InteropServices;
public static class NetworkConfigWlanScan {
    [DllImport("wlanapi.dll")] static extern uint WlanOpenHandle(uint clientVersion, IntPtr reserved, out uint negotiatedVersion, out IntPtr clientHandle);
    [DllImport("wlanapi.dll")] static extern uint WlanCloseHandle(IntPtr clientHandle, IntPtr reserved);
    [DllImport("wlanapi.dll")] static extern uint WlanScan(IntPtr clientHandle, ref Guid interfaceGuid, IntPtr ssid, IntPtr ie, IntPtr reserved);
    public static uint Scan(Guid interfaceGuid) {
        uint version; IntPtr handle;
        uint result = WlanOpenHandle(2, IntPtr.Zero, out version, out handle);
        if (result != 0) { return result; }
        try { return WlanScan(handle, ref interfaceGuid, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero); }
        finally { WlanCloseHandle(handle, IntPtr.Zero); }
    }
}
'@
}

function Invoke-WlanScan {
    <#
    .SYNOPSIS
        Asks Windows to scan for Wi-Fi networks on one adapter, so the list netsh shows is current.
        Windows lists what it saw at its last scan otherwise. Returns $true when the scan started.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceGuid)
    try {
        if (-not ('NetworkConfigWlanScan' -as [type])) { Add-Type -TypeDefinition (Get-WlanScanSource) -ErrorAction Stop }
        $code = [NetworkConfigWlanScan]::Scan([guid]$InterfaceGuid)
        if ($code -ne 0) { Write-LogMessage -Message "Wi-Fi scan not started (error $code)" -Level "DEBUG" }
        return ($code -eq 0)
    } catch {
        Write-LogMessage -Message "Wi-Fi scan not available: $($_.Exception.Message)" -Level "DEBUG"
        return $false
    }
}

function Get-WlanNetworks {
    <#
    .SYNOPSIS
        The Wi-Fi access points one adapter sees (see ConvertFrom-NetshWlanNetworks). Scans first
        and waits for Windows to finish, unless -NoScan. Returns Networks, Scanned, and
        Unavailable with Message and Hint when Windows did not give the list.
    #>
    param (
        [Parameter(Mandatory=$true)][string]$InterfaceName,
        [string]$InterfaceGuid,
        [switch]$NoScan,
        [int]$ScanWaitSeconds = 4
    )
    $scanned = $false
    if (-not $NoScan -and $InterfaceGuid) {
        $scanned = Invoke-WlanScan -InterfaceGuid $InterfaceGuid
        # Windows reports a finished scan by notification; a few seconds covers all bands.
        if ($scanned -and $ScanWaitSeconds -gt 0) { Start-Sleep -Seconds $ScanWaitSeconds }
    }
    $lines = @(& netsh.exe wlan show networks mode=bssid 2>&1 | ForEach-Object { [string]$_ })
    $output = $lines -join "`r`n"
    $networks = @(ConvertFrom-NetshWlanNetworks -Text $output -InterfaceName $InterfaceName)
    $listed = $output -match '(?m)^SSID\s+\d+\s*:' -or $output -match ([regex]::Escape($InterfaceName))
    if (-not $networks.Count -and -not $listed) {
        $message = @($lines | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -First 1)[0]
        Write-LogMessage -Message "Wi-Fi networks not available from netsh: $message" -Level "DEBUG"
        return [pscustomobject]@{ Networks = @(); Scanned = $scanned; Unavailable = $true; Message = $message; Hint = (Get-WlanUnavailableHint) }
    }
    return [pscustomobject]@{ Networks = $networks; Scanned = $scanned; Unavailable = $false; Message = ''; Hint = '' }
}

function ConvertFrom-NetshWlanDrivers {
    <#
    .SYNOPSIS
        What a Wi-Fi adapter supports, from 'netsh wlan show drivers' output in any display
        language: the radio types (802.11x values), their Wi-Fi generations, the bands (GHz
        values), WPA3 and the driver version (a dotted number). With -InterfaceName, the block
        of that adapter; otherwise the first. $null when there is no driver block.
    #>
    param ([AllowEmptyString()][string]$Text, [string]$InterfaceName)
    $blocks = New-Object System.Collections.Generic.List[object]
    $current = $null
    foreach ($line in [regex]::Split([string]$Text, '\r?\n')) {
        $header = [regex]::Match($line, '^(?<key>[^\s:][^:]*?)\s*:\s?(?<value>.+)$')
        if ($header.Success) { $current = @{ Name = $header.Groups['value'].Value.Trim(); Lines = New-Object System.Collections.Generic.List[string] }; $blocks.Add($current); continue }
        if ($line.Trim()) {
            if (-not $current) { $current = @{ Name = ''; Lines = New-Object System.Collections.Generic.List[string] }; $blocks.Add($current) }
            $current.Lines.Add($line)
        }
    }
    $block = @($blocks | Where-Object { $InterfaceName -and $_.Name -eq $InterfaceName } | Select-Object -First 1)[0]
    if (-not $block) { $block = @($blocks | Where-Object { $_.Lines.Count } | Select-Object -First 1)[0] }
    if (-not $block -or -not $block.Lines.Count) { return $null }

    $body = $block.Lines -join "`n"
    $fields = @(ConvertFrom-NetshFieldLines -Text $body)
    if (-not $fields.Count) { return $null }
    $radioLine = @($fields | Where-Object { $_.Value -match '^(?:802\.11\w+\s*)+$' } | Select-Object -First 1)[0]
    $radioTypes = if ($radioLine) { @([regex]::Matches($radioLine.Value, '802\.11\w+') | ForEach-Object { $_.Value }) } else { @() }
    $bands = @([regex]::Matches($body, '(?m)^\s*(\d+(?:[.,]\d+)?)\s*GHz') | ForEach-Object { ($_.Groups[1].Value -replace ',', '.') + ' GHz' } | Select-Object -Unique)
    $version = @($fields | Where-Object { $_.Key -eq 'Version' } | Select-Object -First 1)[0]
    # A date can also be dotted (02.01.2026); driver versions have four parts, or three at least.
    if (-not $version) { $version = @($fields | Where-Object { $_.Value -match '^\d+(?:\.\d+){3,}$' } | Select-Object -First 1)[0] }
    if (-not $version) { $version = @($fields | Where-Object { $_.Value -match '^\d+(?:\.\d+){2}$' -and $_.Value -notmatch '^\d{1,2}\.\d{1,2}\.\d{4}$' } | Select-Object -First 1)[0] }
    $standards = @(foreach ($radio in @('802.11be', '802.11ax', '802.11ac', '802.11n')) {
        if ($radioTypes -contains $radio) {
            if ($radio -eq '802.11ax' -and $bands -contains '6 GHz') { 'Wi-Fi 6E' } else { (Get-WifiStandardName -RadioType $radio) -replace '\s*\(.*$', '' }
        }
    })
    return [pscustomobject]@{
        Driver = @($fields | Select-Object -First 1)[0].Value
        Version = $version.Value
        RadioTypes = $radioTypes
        Standards = $standards
        Bands = $bands
        Wpa3 = $body -match 'WPA3'
    }
}

function Get-WlanDriverInfo {
    <#
    .SYNOPSIS
        What a Wi-Fi adapter supports (see ConvertFrom-NetshWlanDrivers), read once per adapter
        and session: the driver does not change while the script runs.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName)
    if (-not $script:WlanDriverCache) { $script:WlanDriverCache = @{} }
    if ($script:WlanDriverCache.ContainsKey($InterfaceName)) { return $script:WlanDriverCache[$InterfaceName] }
    $info = $null
    try {
        $output = @(& netsh.exe wlan show drivers 2>&1 | ForEach-Object { [string]$_ }) -join "`r`n"
        $info = ConvertFrom-NetshWlanDrivers -Text $output -InterfaceName $InterfaceName
    } catch {
        Write-LogMessage -Message "Could not read Wi-Fi driver details: $($_.Exception.Message)" -Level "DEBUG"
    }
    $script:WlanDriverCache[$InterfaceName] = $info
    return $info
}

function Get-WifiCapabilityText {
    <# .SYNOPSIS
        One line for what an adapter supports, such as 'Wi-Fi 6, 5, 4; 2.4 and 5 GHz; WPA3'. Pure function.
    #>
    param ($Driver)
    if (-not $Driver) { return '' }
    $parts = @()
    $standards = @($Driver.Standards)
    if ($standards.Count) { $parts += ($standards[0] + $(if ($standards.Count -gt 1) { ', ' + (@($standards | Select-Object -Skip 1 | ForEach-Object { $_ -replace '^Wi-Fi\s*', '' }) -join ', ') })) }
    elseif (@($Driver.RadioTypes).Count) { $parts += (@($Driver.RadioTypes) -join ' ') }
    $bands = @($Driver.Bands | ForEach-Object { $_ -replace '\s*GHz$', '' })
    if ($bands.Count) { $parts += ((($bands[0..([Math]::Max(0, $bands.Count - 2))] -join ', ') + $(if ($bands.Count -gt 1) { " and $($bands[-1])" })) + ' GHz') }
    $parts += $(if ($Driver.Wpa3) { 'WPA3' } else { 'no WPA3' })
    return ($parts -join '; ')
}

function Get-WifiAdapterForTool {
    <#
    .SYNOPSIS
        The Wi-Fi adapter a Wi-Fi tool uses: the named one when it is wireless, otherwise the
        first wireless adapter that is up, then any wireless adapter. $null without one.
    #>
    param ([string]$InterfaceName)
    $wireless = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { Test-WirelessAdapter -Adapter $_ })
    $named = @($wireless | Where-Object { $InterfaceName -and $_.Name -eq $InterfaceName })[0]
    if ($named) { return $named }
    $up = @($wireless | Where-Object { [string]$_.Status -eq 'Up' } | Sort-Object Name)[0]
    if ($up) { return $up }
    return @($wireless | Sort-Object Name)[0]
}

function Write-WlanNetworkList {
    <#
    .SYNOPSIS
        Prints the Wi-Fi networks an adapter sees, strongest first, with the access point it uses
        marked, then how busy each channel is.
    #>
    param ([Parameter(Mandatory=$true)]$Adapter)
    $connected = Get-WlanInterfaceInfo -InterfaceGuid ([string]$Adapter.InterfaceGuid)
    Write-Host "Scanning for Wi-Fi networks with $($Adapter.Name)" -ForegroundColor Cyan
    $result = Get-WlanNetworks -InterfaceName $Adapter.Name -InterfaceGuid ([string]$Adapter.InterfaceGuid)
    if ($result.Unavailable) {
        Write-Host "[WARN] Windows did not list the networks: $($result.Message)" -ForegroundColor Yellow
        if ($result.Hint) { Write-Host $result.Hint -ForegroundColor Gray }
        return
    }
    if (-not $result.Scanned) { Write-Host "Windows did not scan now; the list is from its last scan." -ForegroundColor Gray }
    $networks = @($result.Networks)
    if (-not $networks.Count) { Write-Host '[WARN] No Wi-Fi networks in range.' -ForegroundColor Yellow; return }
    $ssidWidth = [Math]::Min(32, [Math]::Max(14, (@($networks | ForEach-Object { ([string]$_.SSID).Length }) | Measure-Object -Maximum).Maximum))
    $format = "  {0,-$ssidWidth} {1,-17} {2,6} {3,8} {4,4}  {5,-9} {6}"
    Write-Host ($format -f 'Network (SSID)', 'Access point', 'Signal', 'Band', 'Ch', 'Standard', 'Security') -ForegroundColor Cyan
    $connectedBssid = if ($connected -and $connected.Connected) { ([string]$connected.Bssid).ToLowerInvariant() } else { '' }
    foreach ($network in $networks) {
        $name = if ($network.Hidden) { '(hidden)' } else { [string]$network.SSID }
        if ($name.Length -gt $ssidWidth) { $name = $name.Substring(0, $ssidWidth - 3) + '...' }
        $security = @($network.Authentication, $network.Cipher | Where-Object { $_ }) -join ', '
        $signal = if ($null -ne $network.Signal) { "$($network.Signal)%" } else { '' }
        # The generation alone (Wi-Fi 6); older radios by their 802.11 name.
        $standard = ([string]$network.Standard) -replace '^(Wi-Fi \S+) \(.*\)$', '$1'
        $line = $format -f $name, $network.Bssid, $signal, $network.Band, $network.Channel, $standard, $security
        $isConnected = $connectedBssid -and $network.Bssid -eq $connectedBssid
        if ($isConnected) { Write-Host ('*' + $line.Substring(1) + '  (connected)') -ForegroundColor Green }
        elseif ($network.Signal -lt 35) { Write-Host $line -ForegroundColor Gray }
        else { Write-Host $line }
    }
    $networkCount = @($networks | Group-Object -Property SSID).Count
    Write-Host ""
    Write-Host ("{0} access point{1}, {2} network{3}." -f $networks.Count, $(if ($networks.Count -ne 1) { 's' }), $networkCount, $(if ($networkCount -ne 1) { 's' })) -ForegroundColor Cyan

    $summary = @(Get-WifiChannelSummary -Networks $networks)
    if ($summary.Count) {
        Write-Host ""
        Write-Host "Channels in use" -ForegroundColor Cyan
        foreach ($band in @($summary | Group-Object -Property Band)) {
            $text = @($band.Group | ForEach-Object { "$($_.Channel) ($($_.Count))" }) -join ', '
            Write-Host ("  {0,-8} {1}" -f $band.Name, $text)
        }
        $ownChannel = if ($connected -and $connected.Connected) { $connected.Channel } else { $null }
        if ($ownChannel -and $ownChannel -le 14 -and $ownChannel -notin @(1, 6, 11)) {
            Write-Host "  Your network uses channel $ownChannel on 2.4 GHz, which overlaps its neighbors." -ForegroundColor Yellow
            Write-Host "  Channels 1, 6 and 11 do not overlap each other: set the router to one of them." -ForegroundColor Yellow
        }
    }
    Write-LogMessage -Message "Wi-Fi scan: $($networks.Count) access point(s) seen" -Level "INFO"
}

function Invoke-WlanReport {
    <#
    .SYNOPSIS
        Has Windows write its Wi-Fi report (netsh wlan show wlanreport: the connections and
        disconnect reasons of the last three days) and returns the path of the HTML file. The
        report stays on this PC. Needs administrator rights.
    #>
    $lines = @(& netsh.exe wlan show wlanreport 2>&1 | ForEach-Object { [string]$_ })
    $match = [regex]::Match(($lines -join "`n"), '[A-Za-z]:\\[^\r\n"<>|?*]+?\.html')
    $path = if ($match.Success) { $match.Value.Trim() } else { Join-Path $env:ProgramData 'Microsoft\Windows\WlanReport\wlan-report-latest.html' }
    if (-not (Test-Path -LiteralPath $path)) {
        $message = @($lines | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Last 1)[0]
        throw "Windows did not write the Wi-Fi report$(if ($message) { ": $message" })"
    }
    Write-LogMessage -Message "Wi-Fi report written" -Level "INFO"
    return $path
}

function Write-WifiConnectionSummary {
    <# .SYNOPSIS
        Prints the Wi-Fi connection and capabilities of one adapter, as the adapter details show them.
    #>
    param ([Parameter(Mandatory=$true)]$Adapter)
    $wlan = if ([string]$Adapter.Status -eq 'Up') { Get-WlanInterfaceInfo -InterfaceGuid ([string]$Adapter.InterfaceGuid) } else { $null }
    $rows = @(Get-WifiDetailRows -Wlan $wlan -Driver (Get-WlanDriverInfo -InterfaceName $Adapter.Name) -MacAddress ([string]$Adapter.MacAddress))
    $colors = @{ Success = 'Green'; Warning = 'Yellow'; Error = 'Red'; Muted = 'DarkGray'; Normal = 'White' }
    Write-Host "$($Adapter.Name)  ($($Adapter.InterfaceDescription))" -ForegroundColor Cyan
    foreach ($entry in $rows) {
        Write-Host ("  {0,-18} " -f $entry.Label) -NoNewline -ForegroundColor Gray
        Write-Host $entry.Value -ForegroundColor $colors[[string]$entry.Kind]
    }
}

function Get-WifiDetailRows {
    <#
    .SYNOPSIS
        The Wi-Fi rows of the adapter details (Label, Value, Kind) from Get-WlanInterfaceInfo and
        Get-WlanDriverInfo. Pure function.
    .PARAMETER NetworkName
        Windows' name for the network, shown when Wi-Fi details are not available.
    #>
    param ($Wlan, $Driver, [string]$MacAddress, [string]$NetworkName)
    $item = { param($Label, $Value, $Kind = 'Normal') [pscustomobject]@{ Label = $Label; Value = [string]$Value; Kind = $Kind } }
    $rows = @()
    if ($Wlan -and $Wlan.Unavailable) {
        # Windows did not give the details (location access, or the WLAN service stopped).
        if ($NetworkName) { $rows += & $item 'Network' $NetworkName }
        $rows += & $item 'Signal and band' $(if ($Wlan.Message) { "Not available: $($Wlan.Message)" } else { 'Not available' }) 'Muted'
        if ($Wlan.Hint) { $rows += & $item 'Tip' $Wlan.Hint 'Muted' }
    } elseif ($Wlan -and $Wlan.Connected) {
        if ($Wlan.SSID) { $rows += & $item 'Network (SSID)' $Wlan.SSID }
        if ($Wlan.Profile -and $Wlan.Profile -ne $Wlan.SSID) { $rows += & $item 'Profile' $Wlan.Profile }
        if ($null -ne $Wlan.Signal) {
            $signalKind = if ($Wlan.Signal -ge 60) { 'Success' } elseif ($Wlan.Signal -ge 35) { 'Normal' } else { 'Warning' }
            $level = if ($null -ne $Wlan.Rssi) { "$($Wlan.Rssi) dBm" } else { "about $(ConvertTo-WifiSignalDbm -Quality $Wlan.Signal) dBm" }
            $rows += & $item 'Signal' "$($Wlan.Signal)% ($level)" $signalKind
        }
        if ($Wlan.Standard) { $rows += & $item 'Standard' $Wlan.Standard } elseif ($Wlan.RadioType) { $rows += & $item 'Radio type' $Wlan.RadioType }
        if ($Wlan.Band) { $rows += & $item 'Band' $(if ($Wlan.Channel) { "$($Wlan.Band), channel $($Wlan.Channel)" } else { $Wlan.Band }) }
        if ($Wlan.Bssid) { $rows += & $item 'Access point' $Wlan.Bssid }
        $security = @($Wlan.Authentication, $Wlan.Cipher | Where-Object { $_ }) -join ', '
        if ($security) {
            $securityKind = if ($security -match '^(?:Open|WEP)|WEP|TKIP') { 'Warning' } else { 'Normal' }
            $rows += & $item 'Security' $security $securityKind
        }
        if ($Wlan.ReceiveRate -or $Wlan.TransmitRate) {
            $rows += & $item 'Link rate' ("{0} Mbps receive, {1} Mbps send" -f $(if ($Wlan.ReceiveRate) { $Wlan.ReceiveRate } else { '?' }), $(if ($Wlan.TransmitRate) { $Wlan.TransmitRate } else { '?' }))
        }
    } else {
        $rows += & $item 'Network' 'Not connected to a Wi-Fi network' 'Muted'
    }
    if ($MacAddress -and (Test-LocallyAdministeredMac -MACAddress $MacAddress)) {
        $rows += & $item 'Hardware address' 'Random (Windows uses a private address on this network)' 'Muted'
    }
    $capabilities = Get-WifiCapabilityText -Driver $Driver
    if ($capabilities) { $rows += & $item 'Adapter supports' $capabilities }
    return $rows
}

function Invoke-WifiMenu {
    <# .SYNOPSIS
        The console's Wi-Fi menu: the connection of the Wi-Fi adapter, nearby networks, the
        Windows Wi-Fi report and what the adapter supports.
    #>
    param ([string]$InterfaceName)
    while ($true) {
        $adapter = Get-WifiAdapterForTool -InterfaceName $InterfaceName
        Write-Host ""
        Write-Host "=== Wi-Fi ===" -ForegroundColor Cyan
        if (-not $adapter) {
            # The main menu redraws when this returns: wait, or the message is gone at once.
            Write-Host "[WARN] This PC has no Wi-Fi adapter, so there is nothing to show." -ForegroundColor Yellow
            Write-Host "A Wi-Fi adapter without a driver, or one turned off in the BIOS, is not listed; check Device Manager." -ForegroundColor Gray
            Read-Host "`nPress Enter to continue" | Out-Null
            return
        }
        Write-WifiConnectionSummary -Adapter $adapter
        Write-Host ""
        Write-Host "  [1] Nearby networks and channels"
        Write-Host "  [2] Wi-Fi report of the last 3 days (opens in the browser)"
        Write-Host "  [3] Adapter driver and capabilities"
        Write-Host "  [0] Back"
        $choice = (Read-Host "Choice").Trim()
        switch ($choice) {
            '1' { Write-Host ""; Write-WlanNetworkList -Adapter $adapter }
            '2' {
                Write-Host ""
                Write-Host "Writing the Windows Wi-Fi report" -ForegroundColor Cyan
                try {
                    $path = Invoke-WlanReport
                    Write-Host "[OK] Report: $path" -ForegroundColor Green
                    Start-Process -FilePath $path
                } catch { Write-Host "[FAIL] $($_.Exception.Message)" -ForegroundColor Red }
            }
            '3' {
                Write-Host ""
                $driver = Get-WlanDriverInfo -InterfaceName $adapter.Name
                if (-not $driver) { Write-Host "[WARN] Windows did not give the driver details." -ForegroundColor Yellow }
                else {
                    Write-Host ("  {0,-18} {1}" -f 'Driver', $driver.Driver)
                    Write-Host ("  {0,-18} {1}" -f 'Version', $driver.Version)
                    Write-Host ("  {0,-18} {1}" -f 'Radio types', (@($driver.RadioTypes) -join ' '))
                    Write-Host ("  {0,-18} {1}" -f 'Supports', (Get-WifiCapabilityText -Driver $driver))
                }
            }
            '0' { return }
            '' { return }
            default { Write-Host "Choose 1, 2, 3 or 0." -ForegroundColor Yellow }
        }
        if ($choice -in @('1', '2', '3')) { Read-Host "`nPress Enter to continue" | Out-Null }
    }
}
#endregion

#region Live interface monitor

# Live Interface Monitoring
function Start-LiveInterfaceMonitor {
    param ([string]$InterfaceName)
    
    if ([string]::IsNullOrWhiteSpace($InterfaceName)) {
        Write-Host "No interface selected. Please select an interface first (Option 6)." -ForegroundColor Red
        Read-Host "Press Enter to continue"
        return
    }
    
    Clear-Host
    Write-Host "===========================================================================" -ForegroundColor Cyan
    Write-Host "                  LIVE NETWORK MONITORING                                 " -ForegroundColor Cyan
    Write-Host "===========================================================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "Interface: " -NoNewline -ForegroundColor Yellow
    Write-Host $InterfaceName -ForegroundColor White
    Write-Host ""
    Write-Host "Controls: (press key, case-insensitive)" -ForegroundColor Yellow
    Write-Host "  Q / Esc  - Exit monitoring" -ForegroundColor Gray
    Write-Host "  D        - Run network diagnostics" -ForegroundColor Gray
    Write-Host "  S        - Show current status" -ForegroundColor Gray
    Write-Host "  P        - Show traffic statistics" -ForegroundColor Gray
    Write-Host "  C        - Clear event log" -ForegroundColor Gray
    Write-Host ""
    Write-Host "===========================================================================" -ForegroundColor Cyan
    Write-Host ""
    
    # Previous state tracking
    $prev = @{
        Status = $null
        IP = $null
        DHCP = $null
        Gateway = $null
        DNS = $null
        IPv6 = $null
        Speed = $null
        WiFiSignal = $null
        WiFiSSID = $null
        DHCPServer = $null
        DHCPExpires = $null
    }
    
    $running = $true
    $eventCount = 0
    $lastEventTime = Get-Date
    $lastHeartbeat = Get-Date
    
    Write-Host "[$(Get-Date -Format 'HH:mm:ss')] Monitoring started" -ForegroundColor Green
    Write-Host ""
    Write-LogMessage -Message "Started live monitoring for interface '$InterfaceName'" -Level "INFO"
    
    try {
        while ($running) {
            # Get current state
            try {
                $adapter = Get-NetAdapter -Name $InterfaceName -ErrorAction Stop
                $ip = (Get-NetIPAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
                $ipIf = Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue
                $gw = (Get-NetRoute -InterfaceAlias $InterfaceName -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop
                $dns = (Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses -join ", "
                # Stable IPv6 addresses only: link-local ones never change and temporary ones rotate by design.
                $ip6 = @(Get-NetIPAddress -InterfaceAlias $InterfaceName -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object {
                        [string]$_.IPAddress -notmatch '^fe[89ab][0-9a-f]:' -and [string]$_.AddressState -eq 'Preferred' -and
                        -not ([string]$_.PrefixOrigin -eq 'RouterAdvertisement' -and [string]$_.SuffixOrigin -eq 'Random') } |
                    ForEach-Object { [string]$_.IPAddress } | Sort-Object) -join ', '
                
                # Wi-Fi info (netsh output is read language-independently)
                $wifi = $null
                if (Test-WirelessAdapter -Adapter $adapter) {
                    $wlan = Get-WlanInterfaceInfo -InterfaceGuid ([string]$adapter.InterfaceGuid)
                    if ($wlan -and $wlan.Connected) { $wifi = @{ SSID = $wlan.SSID; Signal = $wlan.Signal } }
                }

                # DHCP info from CIM; times use a fixed format so they compare and parse in any culture
                $dhcpServer = $null
                $dhcpExpires = $null
                $dhcpObtained = $null
                if ($ipIf.Dhcp -eq "Enabled") {
                    $lease = Get-DhcpLeaseInfo -InterfaceIndex $adapter.ifIndex
                    if ($lease) {
                        if ($lease.Server) { $dhcpServer = $lease.Server }
                        if ($lease.Obtained) { $dhcpObtained = $lease.Obtained.ToString('yyyy-MM-dd HH:mm:ss') }
                        if ($lease.Expires) { $dhcpExpires = $lease.Expires.ToString('yyyy-MM-dd HH:mm:ss') }
                    }
                }
                
                # Clear IP/Gateway/DNS if adapter is disconnected (Windows caches them)
                if ($adapter.Status -eq 'Disconnected') {
                    $ip = $null
                    $gw = $null
                    $dns = $null
                    $ip6 = ''
                }
                
                $curr = @{
                    Status = $adapter.Status
                    IP = $ip
                    DHCP = $ipIf.Dhcp
                    Gateway = $gw
                    DNS = $dns
                    IPv6 = $ip6
                    Speed = $adapter.LinkSpeed
                    WiFiSignal = $wifi.Signal
                    WiFiSSID = $wifi.SSID
                    DHCPServer = $dhcpServer
                    DHCPExpires = $dhcpExpires
                }
                
                $ts = Get-Date -Format "HH:mm:ss"
                
                # Update window title with live status
                $statusIcon = if ($curr.Status -eq 'Up') { '[UP]' } else { '[DOWN]' }
                $ipDisplay = if ($curr.IP) { $curr.IP } else { 'No IP' }
                $configType = if ($curr.DHCP -eq 'Enabled') { 'DHCP' } else { 'Static' }
                $host.UI.RawUI.WindowTitle = "Monitor: $InterfaceName $statusIcon | $ipDisplay ($configType) | Events: $eventCount"
                
                # Detect changes
                if ($null -ne $prev.Status -and $prev.Status -ne $curr.Status) {
                    if ($curr.Status -eq 'Up') {
                        # Check if this is a WiFi adapter
                        $isWiFi = ($null -ne $curr.WiFiSSID) -or (Test-WirelessAdapter -Adapter $adapter)
                        
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        if ($isWiFi) {
                            Write-Host "NETWORK CONNECTED" -NoNewline -ForegroundColor Green
                            Write-Host " - Link established" -ForegroundColor Green
                        } else {
                            Write-Host "CABLE PLUGGED IN" -NoNewline -ForegroundColor Green
                            Write-Host " - Link established" -ForegroundColor Green
                        }
                        # Show DHCP REQUEST if DHCP is enabled (even if IP already acquired)
                        if ($ipIf.Dhcp -eq "Enabled") {
                            Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                            Write-Host "DHCP REQUEST" -NoNewline -ForegroundColor Yellow
                            Write-Host " - Requesting IP address" -ForegroundColor Yellow
                        }
                    } elseif ($curr.Status -eq 'Disconnected') {
                        # Check if this is a WiFi adapter
                        $isWiFi = ($null -ne $prev.WiFiSSID) -or (Test-WirelessAdapter -Adapter $adapter)
                        
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        if ($isWiFi) {
                            Write-Host "NETWORK DISCONNECTED" -NoNewline -ForegroundColor Red
                            Write-Host " - No link detected" -ForegroundColor Red
                        } else {
                            Write-Host "CABLE UNPLUGGED" -NoNewline -ForegroundColor Red
                            Write-Host " - No link detected" -ForegroundColor Red
                        }
                        # Show IP loss using previous IP (current is already cleared)
                        if ($null -ne $prev.IP) {
                            Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                            Write-Host "IP ADDRESS LOST" -NoNewline -ForegroundColor Red
                            Write-Host " - Was $($prev.IP)" -ForegroundColor Red
                            Write-LogMessage -Message "Interface '$InterfaceName' lost IP due to disconnect: $(Hide-IPAddress $prev.IP)" -Level "WARN"
                        }
                        if ($null -ne $prev.Gateway) {
                            Write-LogMessage -Message "Interface '$InterfaceName' lost gateway due to disconnect: $(Hide-IPAddress $prev.Gateway)" -Level "WARN"
                        }
                        if (-not [string]::IsNullOrWhiteSpace($prev.DNS)) {
                            Write-LogMessage -Message "Interface '$InterfaceName' lost DNS servers due to disconnect" -Level "WARN"
                        }
                    } else {
                        Write-Host "[$ts] STATUS: " -NoNewline -ForegroundColor Gray
                        Write-Host "$($prev.Status) -> $($curr.Status)" -ForegroundColor Yellow
                    }
                    $eventCount++
                    $lastEventTime = Get-Date
                    Write-LogMessage -Message "Interface '$InterfaceName' status: $($prev.Status) -> $($curr.Status)" -Level "INFO"
                }
                
                # IP address lost (separate from cable unplug - for other scenarios like ipconfig /release)
                if ($null -ne $prev.IP -and $null -eq $curr.IP -and $curr.Status -ne 'Disconnected' -and $prev.Status -ne 'Disconnected') {
                    Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                    Write-Host "IP ADDRESS LOST" -NoNewline -ForegroundColor Red
                    Write-Host " - Was $($prev.IP)" -ForegroundColor Red
                    $eventCount++
                    $lastEventTime = Get-Date
                    Write-LogMessage -Message "Interface '$InterfaceName' lost IP: $(Hide-IPAddress $prev.IP)" -Level "WARN"
                }
                
                # IP address acquired/changed
                if ($null -ne $prev.IP -and $prev.IP -ne $curr.IP -and $null -ne $curr.IP) {
                    Write-Host "[$ts] IP ADDRESS CHANGED: " -NoNewline -ForegroundColor Gray
                    if ($curr.IP -match '^169\.254\.') {
                        Write-Host "$($curr.IP) " -NoNewline -ForegroundColor Red
                        Write-Host "(APIPA - No DHCP server)" -ForegroundColor Red
                        Write-LogMessage -Message "Interface '$InterfaceName' APIPA: $($curr.IP)" -Level "WARN"
                    } else {
                        Write-Host "$($prev.IP) -> $($curr.IP)" -ForegroundColor Cyan
                        Write-LogMessage -Message "Interface '$InterfaceName' IP: $(Hide-IPAddress $prev.IP) -> $(Hide-IPAddress $curr.IP)" -Level "INFO"
                    }
                    $eventCount++
                    $lastEventTime = Get-Date
                }
                
                # New IP acquired (only show if this is a real change, not initial state)
                if ($null -eq $prev.IP -and $null -ne $curr.IP -and $null -ne $prev.Status) {
                    Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                    Write-Host "IP ADDRESS ACQUIRED: " -NoNewline -ForegroundColor Green
                    if ($curr.IP -match '^169\.254\.') {
                        Write-Host "$($curr.IP) " -NoNewline -ForegroundColor Yellow
                        Write-Host "(APIPA)" -ForegroundColor Yellow
                    } else {
                        Write-Host "$($curr.IP)" -ForegroundColor Green
                    }
                    $eventCount++
                    $lastEventTime = Get-Date
                    Write-LogMessage -Message "Interface '$InterfaceName' acquired IP: $(Hide-IPAddress $curr.IP)" -Level "INFO"
                }
                
                if ($null -ne $prev.DHCP -and $prev.DHCP -ne $curr.DHCP) {
                    $type = if ($curr.DHCP -eq "Enabled") { "DHCP" } else { "Static IP" }
                    $color = if ($curr.DHCP -eq "Enabled") { "Yellow" } else { "Magenta" }
                    Write-Host "[$ts] CONFIG: " -NoNewline -ForegroundColor Gray
                    Write-Host "Changed to $type" -ForegroundColor $color
                    $eventCount++
                    $lastEventTime = Get-Date
                    Write-LogMessage -Message "Interface '$InterfaceName' config: $type" -Level "INFO"
                }
                
                # Only show DHCP acquired if this is a real change (not initial state)
                if ($null -eq $prev.DHCPServer -and $null -ne $curr.DHCPServer -and $null -ne $prev.Status) {
                    Write-Host "[$ts] DHCP: " -NoNewline -ForegroundColor Gray
                    Write-Host "Acquired from $($curr.DHCPServer)" -ForegroundColor Green
                    if ($curr.DHCPExpires) {
                        Write-Host "[$ts] DHCP LEASE: " -NoNewline -ForegroundColor Gray
                        Write-Host "Expires $($curr.DHCPExpires)" -ForegroundColor Green
                    }
                    $eventCount++
                    $lastEventTime = Get-Date
                    Write-LogMessage -Message "Interface '$InterfaceName' DHCP from $(Hide-IPAddress $curr.DHCPServer)" -Level "INFO"
                }
                
                if ($null -ne $prev.DHCPServer -and $prev.DHCPServer -ne $curr.DHCPServer -and $null -ne $curr.DHCPServer) {
                    Write-Host "[$ts] DHCP SERVER: " -NoNewline -ForegroundColor Gray
                    Write-Host "$($prev.DHCPServer) -> $($curr.DHCPServer)" -ForegroundColor Yellow
                    $eventCount++
                    $lastEventTime = Get-Date
                    Write-LogMessage -Message "Interface '$InterfaceName' DHCP server changed: $(Hide-IPAddress $prev.DHCPServer) -> $(Hide-IPAddress $curr.DHCPServer)" -Level "INFO"
                }
                
                # Only report DHCP renewal if the lease time changed significantly (more than 1 minute)
                # This prevents false positives from clock drift or sub-second variations
                if ($null -ne $prev.DHCPExpires -and $null -ne $curr.DHCPExpires) {
                    try {
                        $prevExpiry = [DateTime]::ParseExact($prev.DHCPExpires, 'yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture)
                        $currExpiry = [DateTime]::ParseExact($curr.DHCPExpires, 'yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture)
                        $timeDiff = ($currExpiry - $prevExpiry).TotalMinutes
                        
                        # Only trigger if lease time increased by more than 1 minute (actual renewal)
                        if ($timeDiff -gt 1) {
                            Write-Host "[$ts] DHCP RENEWED: " -NoNewline -ForegroundColor Gray
                            Write-Host "Expires $($curr.DHCPExpires)" -ForegroundColor Green
                            $eventCount++
                    $lastEventTime = Get-Date
                            Write-LogMessage -Message "Interface '$InterfaceName' DHCP lease renewed, expires: $($curr.DHCPExpires)" -Level "INFO"
                        }
                    } catch {
                        # If we can't parse dates, fall back to string comparison (rare case)
                        if ($prev.DHCPExpires -ne $curr.DHCPExpires) {
                            Write-Host "[$ts] DHCP RENEWED: " -NoNewline -ForegroundColor Gray
                            Write-Host "Expires $($curr.DHCPExpires)" -ForegroundColor Green
                            $eventCount++
                    $lastEventTime = Get-Date
                        }
                    }
                }
                
                if ($prev.IPv6 -ne $curr.IPv6 -and $null -ne $prev.Status) {
                    Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                    if (-not $curr.IPv6) {
                        Write-Host "IPv6 ADDRESS REMOVED" -NoNewline -ForegroundColor Red
                        Write-Host " - Was $($prev.IPv6)" -ForegroundColor Red
                    } elseif (-not $prev.IPv6) {
                        Write-Host "IPv6 ADDRESS: " -NoNewline -ForegroundColor Green
                        Write-Host $curr.IPv6 -ForegroundColor Green
                    } else {
                        Write-Host "IPv6 ADDRESS CHANGED: " -NoNewline -ForegroundColor Yellow
                        Write-Host "$($prev.IPv6) -> $($curr.IPv6)" -ForegroundColor Yellow
                    }
                    $eventCount++
                    $lastEventTime = Get-Date
                    $maskedV6 = @($curr.IPv6 -split ', ' | Where-Object { $_ } | ForEach-Object { Hide-IPAddress $_ }) -join ', '
                    Write-LogMessage -Message "Interface '$InterfaceName' IPv6 addresses now: $(if ($maskedV6) { $maskedV6 } else { 'none' })" -Level "INFO"
                }

                if ($prev.Gateway -ne $curr.Gateway -and $null -ne $prev.Status) {
                    if ($null -eq $curr.Gateway -and $null -ne $prev.Gateway) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "GATEWAY LOST" -NoNewline -ForegroundColor Red
                        Write-Host " - Was $($prev.Gateway)" -ForegroundColor Red
                        $eventCount++
                    $lastEventTime = Get-Date
                    } elseif ($null -eq $prev.Gateway -and $null -ne $curr.Gateway) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "GATEWAY ACQUIRED: " -NoNewline -ForegroundColor Green
                        Write-Host "$($curr.Gateway)" -ForegroundColor Green
                        $eventCount++
                    $lastEventTime = Get-Date
                    } elseif ($null -ne $prev.Gateway -and $null -ne $curr.Gateway) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "GATEWAY CHANGED: " -NoNewline -ForegroundColor Yellow
                        Write-Host "$($prev.Gateway) -> $($curr.Gateway)" -ForegroundColor Yellow
                        $eventCount++
                    $lastEventTime = Get-Date
                    }
                }
                
                if ($prev.DNS -ne $curr.DNS -and $null -ne $prev.Status) {
                    if ([string]::IsNullOrWhiteSpace($curr.DNS) -and -not [string]::IsNullOrWhiteSpace($prev.DNS)) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "DNS SERVERS CLEARED" -NoNewline -ForegroundColor Red
                        Write-Host " - Was $($prev.DNS)" -ForegroundColor Red
                        $eventCount++
                    $lastEventTime = Get-Date
                    } elseif ([string]::IsNullOrWhiteSpace($prev.DNS) -and -not [string]::IsNullOrWhiteSpace($curr.DNS)) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "DNS SERVERS CONFIGURED: " -NoNewline -ForegroundColor Green
                        Write-Host "$($curr.DNS)" -ForegroundColor Green
                        $eventCount++
                    $lastEventTime = Get-Date
                    } elseif (-not [string]::IsNullOrWhiteSpace($prev.DNS) -and -not [string]::IsNullOrWhiteSpace($curr.DNS)) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "DNS SERVERS CHANGED: " -NoNewline -ForegroundColor Yellow
                        Write-Host "$($curr.DNS)" -ForegroundColor Yellow
                        $eventCount++
                    $lastEventTime = Get-Date
                    }
                }
                
                if ($null -ne $prev.Speed -and $prev.Speed -ne $curr.Speed -and $null -ne $prev.Status) {
                    Write-Host "[$ts] LINK SPEED CHANGED: " -NoNewline -ForegroundColor Gray
                    Write-Host "$($prev.Speed) -> $($curr.Speed)" -ForegroundColor Cyan
                    $eventCount++
                    $lastEventTime = Get-Date
                }
                
                if ($prev.WiFiSSID -ne $curr.WiFiSSID -and $null -ne $prev.Status) {
                    if ($null -eq $curr.WiFiSSID -and $null -ne $prev.WiFiSSID) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "WIFI DISCONNECTED" -NoNewline -ForegroundColor Red
                        Write-Host " - Was connected to $($prev.WiFiSSID)" -ForegroundColor Red
                    } elseif ($null -eq $prev.WiFiSSID -and $null -ne $curr.WiFiSSID) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "WIFI CONNECTED: " -NoNewline -ForegroundColor Green
                        Write-Host "$($curr.WiFiSSID)" -ForegroundColor Green
                    } elseif ($null -ne $prev.WiFiSSID -and $null -ne $curr.WiFiSSID) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "WIFI SWITCHED: " -NoNewline -ForegroundColor Yellow
                        Write-Host "$($prev.WiFiSSID) -> $($curr.WiFiSSID)" -ForegroundColor Yellow
                    }
                    $eventCount++
                    $lastEventTime = Get-Date
                }
                
                if ($null -ne $prev.WiFiSignal -and $null -ne $curr.WiFiSignal) {
                    $diff = [int]$curr.WiFiSignal - [int]$prev.WiFiSignal
                    if ([Math]::Abs($diff) -ge 15) {
                        $color = if ($diff -gt 0) { "Green" } else { "Yellow" }
                        $sign = if ($diff -gt 0) { "+" } else { "" }
                        Write-Host "[$ts] WIFI SIGNAL: " -NoNewline -ForegroundColor Gray
                        Write-Host "$($curr.WiFiSignal)% ($sign$diff%)" -ForegroundColor $color
                        $eventCount++
                    $lastEventTime = Get-Date
                        Write-LogMessage -Message "Interface '$InterfaceName' WiFi signal changed: $sign$diff% (now $($curr.WiFiSignal)%)" -Level "INFO"
                    }
                }
                
                $prev = $curr
                
                # Show heartbeat if no events for 60 seconds (only show every 60 seconds)
                $timeSinceLastEvent = (Get-Date) - $lastEventTime
                $timeSinceLastHeartbeat = (Get-Date) - $lastHeartbeat
                
                if ($timeSinceLastEvent.TotalSeconds -ge 60 -and $timeSinceLastHeartbeat.TotalSeconds -ge 60) {
                    $minutes = [Math]::Floor($timeSinceLastEvent.TotalMinutes)
                    if ($minutes -eq 1) {
                        Write-Host "  [Monitoring active - No events for 1 minute]" -ForegroundColor DarkGray
                    } else {
                        Write-Host "  [Monitoring active - No events for $minutes minutes]" -ForegroundColor DarkGray
                    }
                    $lastHeartbeat = Get-Date
                }
                
            } catch {
                Write-Host "[$(Get-Date -Format 'HH:mm:ss')] ERROR: $_" -ForegroundColor Red
                Write-LogMessage -Message "Monitor error for '$InterfaceName': $_" -Level "ERROR"
            }
            
            # Check for keypress
            $elapsed = 0
            while ($elapsed -lt 2 -and $running) {
                Start-Sleep -Milliseconds 100
                $elapsed += 0.1
                
                if ([Console]::KeyAvailable) {
                    $key = [Console]::ReadKey($true)
                    
                    if ($key.Key -eq 'Q' -or $key.Key -eq 'Escape') {
                        $running = $false
                    }
                    elseif ($key.Key -eq 'P') {
                        # Show performance statistics
                        Write-Host "
" -NoNewline
                        Write-Host ("=" * 60) -ForegroundColor Cyan
                        Write-Host "PERFORMANCE STATISTICS - [$(Get-Date -Format 'HH:mm:ss')]" -ForegroundColor Cyan
                        Write-Host ("=" * 60) -ForegroundColor Cyan
                        Write-Host ""
                        
                        $currentPerf = Get-NetworkPerformance -InterfaceName $InterfaceName
                        
                        if ($currentPerf -and $initialPerf) {
                            # Calculate deltas
                            $bytesSentDelta = $currentPerf.BytesSent - $initialPerf.BytesSent
                            $bytesRecvDelta = $currentPerf.BytesReceived - $initialPerf.BytesReceived
                            $packetsSentDelta = $currentPerf.PacketsSent - $initialPerf.PacketsSent
                            $packetsRecvDelta = $currentPerf.PacketsReceived - $initialPerf.PacketsReceived
                            
                            # Format bytes
                            function Format-Bytes([long]$bytes) {
                                if ($bytes -gt 1GB) { return "{0:N2} GB" -f ($bytes / 1GB) }
                                elseif ($bytes -gt 1MB) { return "{0:N2} MB" -f ($bytes / 1MB) }
                                elseif ($bytes -gt 1KB) { return "{0:N2} KB" -f ($bytes / 1KB) }
                                else { return "$bytes bytes" }
                            }
                            
                            Write-Host "Link Speed: " -NoNewline -ForegroundColor Gray
                            Write-Host "$($currentPerf.LinkSpeed)" -ForegroundColor White
                            Write-Host ""
                            
                            Write-Host "Since Monitor Start:" -ForegroundColor Yellow
                            Write-Host "  Sent:     " -NoNewline -ForegroundColor Gray
                            Write-Host "$(Format-Bytes $bytesSentDelta) ($packetsSentDelta packets)" -ForegroundColor Green
                            Write-Host "  Received: " -NoNewline -ForegroundColor Gray
                            Write-Host "$(Format-Bytes $bytesRecvDelta) ($packetsRecvDelta packets)" -ForegroundColor Green
                            Write-Host "  Total:    " -NoNewline -ForegroundColor Gray
                            Write-Host "$(Format-Bytes ($bytesSentDelta + $bytesRecvDelta))" -ForegroundColor Cyan
                            
                            if ($currentPerf.Errors -gt 0 -or $currentPerf.Discards -gt 0) {
                                Write-Host ""
                                Write-Host "Errors: " -NoNewline -ForegroundColor Yellow
                                Write-Host "$($currentPerf.Errors)" -ForegroundColor Red
                                Write-Host "Discards: " -NoNewline -ForegroundColor Yellow
                                Write-Host "$($currentPerf.Discards)" -ForegroundColor Red
                            }
                        } else {
                            Write-Host "Unable to retrieve performance data" -ForegroundColor Red
                        }
                        
                        Write-Host ""
                        Write-Host ("=" * 60) -ForegroundColor Cyan
                        Write-Host ""
                    }
                    elseif ($key.Key -eq 'D') {
                        # Run diagnostics
                        Write-Host "`n" -NoNewline
                        Write-Host ("=" * 60) -ForegroundColor Cyan
                        Write-Host "NETWORK DIAGNOSTICS - [$(Get-Date -Format 'HH:mm:ss')]" -ForegroundColor Cyan
                        Write-Host ("=" * 60) -ForegroundColor Cyan
                        Write-Host ""
                        
                        # Check if adapter is up
                        if ($curr.Status -ne 'Up') {
                            Write-Host "Cannot run diagnostics - Interface is $($curr.Status)" -ForegroundColor Red
                            Write-Host ""
                            Write-Host ("=" * 60) -ForegroundColor Cyan
                            Write-Host ""
                        } else {
                        
                        # Gateway test
                        if ($gw) {
                            Write-Host "[1] Gateway Connectivity Test" -ForegroundColor Yellow
                            Write-Host "    Target: " -NoNewline -ForegroundColor Gray
                            Write-Host "$gw (Default Gateway)" -ForegroundColor White
                            Write-Host "    Test:   " -NoNewline -ForegroundColor Gray
                            $ping = Get-IPv4PingStatistics -Target $gw -Count 2 | Select-Object -First 1
                            if ($ping -and $ping.Received -gt 0) {
                                $avg = $ping.Average; $min = $ping.Minimum; $max = $ping.Maximum
                                $loss = ((2 - $ping.Received) / 2) * 100
                                Write-Host "PASSED" -ForegroundColor Green
                                Write-Host "    Result: Avg=${avg}ms, Min=${min}ms, Max=${max}ms, Loss=${loss}%" -ForegroundColor Green
                            } else {
                                Write-Host "FAILED" -ForegroundColor Red
                                Write-Host "    Result: Gateway unreachable (all packets lost)" -ForegroundColor Red
                            }
                            Write-Host ""
                        } else {
                            Write-Host "[1] Gateway Connectivity Test" -ForegroundColor Yellow
                            Write-Host "    Status: SKIPPED - No gateway configured" -ForegroundColor DarkGray
                            Write-Host ""
                        }
                        
                        # DNS test
                        if ($dns) {
                            $primaryDNS = ($dns -split ",")[0].Trim()
                            Write-Host "[2] DNS Resolution Test" -ForegroundColor Yellow
                            Write-Host "    Server: " -NoNewline -ForegroundColor Gray
                            Write-Host "$primaryDNS" -ForegroundColor White
                            Write-Host "    Domain: " -NoNewline -ForegroundColor Gray
                            Write-Host "google.com" -ForegroundColor White
                            Write-Host "    Test:   " -NoNewline -ForegroundColor Gray
                            try {
                                $dnsResult = Resolve-DnsName -Name "google.com" -Server $primaryDNS -Type A -ErrorAction Stop -DnsOnly
                                Write-Host "PASSED" -ForegroundColor Green
                                Write-Host "    Result: Resolved to $($dnsResult[0].IPAddress)" -ForegroundColor Green
                            } catch {
                                Write-Host "FAILED" -ForegroundColor Red
                                Write-Host "    Result: Cannot resolve google.com" -ForegroundColor Red
                            }
                            Write-Host ""
                        } else {
                            Write-Host "[2] DNS Resolution Test" -ForegroundColor Yellow
                            Write-Host "    Status: SKIPPED - No DNS servers configured" -ForegroundColor DarkGray
                            Write-Host ""
                        }
                        
                        # Internet test
                        Write-Host "[3] Internet Connectivity Test" -ForegroundColor Yellow
                        $internetTestTarget = "1.1.1.1"
                        Write-Host "    Target: " -NoNewline -ForegroundColor Gray
                        Write-Host "$internetTestTarget (Cloudflare DNS)" -ForegroundColor White
                        Write-Host "    Test:   " -NoNewline -ForegroundColor Gray
                        $inet = Get-IPv4PingStatistics -Target $internetTestTarget -Count 2 | Select-Object -First 1
                        if ($inet -and $inet.Received -gt 0) {
                            $avg = $inet.Average; $min = $inet.Minimum; $max = $inet.Maximum
                            $loss = ((2 - $inet.Received) / 2) * 100
                            Write-Host "PASSED" -ForegroundColor Green
                            Write-Host "    Result: Avg=${avg}ms, Min=${min}ms, Max=${max}ms, Loss=${loss}%" -ForegroundColor Green
                        } else {
                            Write-Host "FAILED" -ForegroundColor Red
                            Write-Host "    Result: No internet connectivity" -ForegroundColor Red
                        }
                        
                        Write-Host ""
                        Write-Host ("=" * 60) -ForegroundColor Cyan
                        Write-Host ""
                        }
                    }
                    elseif ($key.Key -eq 'S') {
                        # Show status
                        Write-Host "`n--- STATUS [$(Get-Date -Format 'HH:mm:ss')] ---" -ForegroundColor Cyan
                        Write-Host "Interface:  $InterfaceName"
                        Write-Host "MAC Address: $($adapter.MacAddress)" -ForegroundColor Gray
                        Write-Host "Status:     $($curr.Status)" -ForegroundColor $(if($curr.Status -eq 'Up'){'Green'}else{'Red'})
                        Write-Host "IP:         $(if($curr.IP){$curr.IP}else{'Not configured'})"
                        Write-Host "Config:     $(if($curr.DHCP -eq 'Enabled'){'DHCP'}else{'Static'})" -ForegroundColor $(if($curr.DHCP -eq 'Enabled'){'Yellow'}else{'Magenta'})
                        if ($curr.DHCPServer) {
                            Write-Host "DHCP Server: $($curr.DHCPServer)" -ForegroundColor White
                            if ($dhcpObtained) { 
                                Write-Host "Lease Obtained: $dhcpObtained" -ForegroundColor White
                            }
                            if ($curr.DHCPExpires) { 
                                Write-Host "Lease Expires:  $($curr.DHCPExpires)" -ForegroundColor White
                                $expiryDate = [DateTime]::MinValue
                                if ([DateTime]::TryParseExact($curr.DHCPExpires, 'yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture,
                                        [System.Globalization.DateTimeStyles]::None, [ref]$expiryDate)) {
                                    $timeSpan = $expiryDate - (Get-Date)
                                    if ($timeSpan.TotalSeconds -gt 0) {
                                        $days = [Math]::Floor($timeSpan.TotalDays)
                                        $remaining = if ($days -gt 0) {
                                            "{0}d {1:D2}h {2:D2}m" -f $days, $timeSpan.Hours, $timeSpan.Minutes
                                        } else {
                                            "{0:D2}h {1:D2}m {2:D2}s" -f $timeSpan.Hours, $timeSpan.Minutes, $timeSpan.Seconds
                                        }
                                        Write-Host "Time Remaining: $remaining" -ForegroundColor Green
                                    } else {
                                        Write-Host "Time Remaining: EXPIRED" -ForegroundColor Red
                                    }
                                }
                            }
                        }
                        Write-Host "Gateway:    $(if($curr.Gateway){$curr.Gateway}else{'Not configured'})"
                        Write-Host "DNS:        $(if($curr.DNS){$curr.DNS}else{'Not configured'})"
                        Write-Host "Link Speed: $($curr.Speed)"
                        if ($curr.WiFiSSID) {
                            Write-Host "WiFi SSID:  $($curr.WiFiSSID)"
                            if ($curr.WiFiSignal) {
                                Write-Host "WiFi Signal: $($curr.WiFiSignal)%" -ForegroundColor $(if([int]$curr.WiFiSignal -ge 70){'Green'}elseif([int]$curr.WiFiSignal -ge 40){'Yellow'}else{'Red'})
                            }
                        }
                        Write-Host "--- END STATUS ---`n" -ForegroundColor Cyan
                    }
                    elseif ($key.Key -eq 'C') {
                        Clear-Host
                        Write-Host "===========================================================================" -ForegroundColor Cyan
                        Write-Host "                  LIVE NETWORK MONITORING                                 " -ForegroundColor Cyan
                        Write-Host "===========================================================================" -ForegroundColor Cyan
                        Write-Host ""
                        Write-Host "[$(Get-Date -Format 'HH:mm:ss')] Log cleared - monitoring continues" -ForegroundColor Yellow
                        Write-Host ""
                        $eventCount = 0
                    }
                }
            }
        }
    } finally {
        # Reset window title to normal state
        if ($InterfaceName) {
            $host.UI.RawUI.WindowTitle = "Network Configuration - $InterfaceName"
        } else {
            $host.UI.RawUI.WindowTitle = "Network Configuration - No Interface"
        }
        
        Write-Host ""
        Write-Host "===========================================================================" -ForegroundColor Gray
        Write-Host "Monitoring stopped. Events detected: $eventCount" -ForegroundColor Yellow
        Write-LogMessage -Message "Stopped monitoring for interface '$InterfaceName'" -Level "INFO"
        Read-Host "`nPress Enter to return to main menu"
    }
}
#endregion

#region Main menu

function Write-MenuOption {
    param (
        [Parameter(Mandatory=$true)]
        [string]$Key,

        [Parameter(Mandatory=$true)]
        [string]$Label,

        [string]$Color = "Cyan",

        [int]$Width = 26
    )

    $text = $Label
    if ($text.Length -gt $Width) {
        $text = $text.Substring(0, $Width - 1)
    }

    Write-Host "  [" -NoNewline -ForegroundColor DarkGray
    Write-Host $Key.ToUpper() -NoNewline -ForegroundColor $Color
    Write-Host "] " -NoNewline -ForegroundColor DarkGray
    Write-Host $text.PadRight($Width) -NoNewline -ForegroundColor Gray
}

function Write-MenuSection {
    param (
        [Parameter(Mandatory=$true)]
        [string]$Title,

        [Parameter(Mandatory=$true)]
        [object[]]$Rows
    )

    Write-Host ""
    Write-Host "  $Title" -ForegroundColor DarkCyan
    Write-Host "  $("." * $Title.Length)" -ForegroundColor DarkGray

    foreach ($row in $Rows) {
        foreach ($item in $row) {
            Write-MenuOption -Key $item.Key -Label $item.Label -Color $item.Color
        }
        Write-Host ""
    }
}

function Show-MainMenu {
    param (
        [string]$InterfaceName
    )

    $statusInfo = Get-InterfaceStatus -InterfaceName $InterfaceName
    $adapterText = if ($InterfaceName) { $InterfaceName } else { "No adapter selected" }
    $adapterColor = if ($InterfaceName) { "Cyan" } else { "Yellow" }
    $logText = if ($script:LoggingConsent) { "Logging on" } else { "Logging off" }
    $logColor = if ($script:LoggingConsent) { "Green" } else { "Yellow" }

    Write-Host ""
    Write-Host "  ========================================================================" -ForegroundColor DarkCyan
    Write-Host "  NETWORK CONFIGURATION" -NoNewline -ForegroundColor White
    Write-Host "  v$script:ScriptVersion" -ForegroundColor DarkGray
    Write-Host "  ========================================================================" -ForegroundColor DarkCyan
    Write-Host "  Adapter: " -NoNewline -ForegroundColor DarkGray
    Write-Host $adapterText -NoNewline -ForegroundColor $adapterColor
    Write-Host "    Privacy: " -NoNewline -ForegroundColor DarkGray
    Write-Host $logText -ForegroundColor $logColor
    Write-Host "  Status : " -NoNewline -ForegroundColor DarkGray
    Write-Host $statusInfo -ForegroundColor Yellow
    if (-not $InterfaceName) {
        Write-Host "  Tip    : Select an adapter with [6] before configuring IPv4 or running adapter tests." -ForegroundColor DarkYellow
    }

    Write-MenuSection -Title "Configuration" -Rows @(
        @(
            @{ Key = "1"; Label = "Set static IPv4"; Color = "Cyan" },
            @{ Key = "2"; Label = "Enable DHCP"; Color = "Green" },
            @{ Key = "3"; Label = "View config"; Color = "White" }
        ),
        @(
            @{ Key = "4"; Label = "Save IP profile"; Color = "Cyan" },
            @{ Key = "5"; Label = "IP profiles"; Color = "Cyan" },
            @{ Key = "6"; Label = "Switch adapter"; Color = "Yellow" }
        ),
        @(
            @{ Key = "7"; Label = "IPv6 settings"; Color = "Cyan" }
        )
    )

    Write-MenuSection -Title "Diagnostics" -Rows @(
        @(
            @{ Key = "T"; Label = "Connectivity test"; Color = "Green" },
            @{ Key = "N"; Label = "DNS lookup"; Color = "Cyan" },
            @{ Key = "R"; Label = "Traceroute"; Color = "Cyan" }
        ),
        @(
            @{ Key = "O"; Label = "TCP port check"; Color = "Magenta" },
            @{ Key = "A"; Label = "Neighbor table (ARP)"; Color = "White" },
            @{ Key = "S"; Label = "Subnet calculator"; Color = "Cyan" }
        )
    )

    Write-MenuSection -Title "Tools" -Rows @(
        @(
            @{ Key = "M"; Label = "Live monitor"; Color = "Yellow" },
            @{ Key = "I"; Label = "Adapter details"; Color = "White" },
            @{ Key = "V"; Label = "MAC vendor lookup"; Color = "Magenta" }
        ),
        @(
            @{ Key = "Q"; Label = "Quick DHCP"; Color = "Green" },
            @{ Key = "D"; Label = "Flush DNS"; Color = "Yellow" },
            @{ Key = "L"; Label = "Query logs"; Color = "White" }
        ),
        @(
            @{ Key = "P"; Label = "Privacy"; Color = "Cyan" },
            @{ Key = "U"; Label = "Updates"; Color = "White" },
            @{ Key = "C"; Label = "Refresh"; Color = "White" }
        ),
        @(
            @{ Key = "E"; Label = "Export adapters"; Color = "White" },
            @{ Key = "W"; Label = "Wi-Fi"; Color = "Cyan" }
        )
    )

    Write-Host ""
    Write-Host "  [G] Open the window" -NoNewline -ForegroundColor Cyan
    Write-Host "    [0] Exit" -ForegroundColor Red
    Write-Host ""
    Write-Host "  Choice (Esc refresh): " -NoNewline -ForegroundColor Cyan
}
#endregion

#region Window Host and Preferences

# The window comes in three looks, as in Share Manager:
#   Modern with Windows 11 style - WPF with Fluent theming; needs PowerShell 7.5 or later
#   Modern                       - Windows Forms with visual styles (Explorer look)
#   Classic                      - Windows Forms without visual styles
# The standard (Windows Forms) window runs in Windows PowerShell 5.1, the tested baseline.

function Get-NetworkPreferenceDefaults {
    return [ordered]@{
        PreferredMode = 'Prompt'   # Prompt, GUI or CLI
        Theme = 'Modern'           # Modern or Classic
        FluentStyle = $true        # Windows 11 style for Modern, when PowerShell 7.5+ is available
        PowerShell7Prompt = 'Ask'  # Ask once to install PowerShell 7 for the Windows 11 style, or Declined
        AutoRefresh = $true        # The window watches adapters for changes
        HideAddresses = $false     # The window hides the last part of IP and MAC addresses
        UpdateRepository = (Get-NetworkScriptDefaultRepository)   # GitHub owner/repository for updates
    }
}

function Test-NetworkPreferenceValue {
    <#
    .SYNOPSIS
        Whether a value is allowed for a preference. Pure function.
    #>
    param ([Parameter(Mandatory=$true)][string]$Name, $Value)
    switch ($Name) {
        'PreferredMode' { return ($Value -is [string] -and $Value -in @('Prompt', 'GUI', 'CLI')) }
        'Theme' { return ($Value -is [string] -and $Value -in @('Modern', 'Classic')) }
        'FluentStyle' { return ($Value -is [bool]) }
        'PowerShell7Prompt' { return ($Value -is [string] -and $Value -in @('Ask', 'Declined')) }
        'AutoRefresh' { return ($Value -is [bool]) }
        'HideAddresses' { return ($Value -is [bool]) }
        'UpdateRepository' { return ($Value -is [string] -and (Test-NetworkScriptRepository -Repository $Value)) }
        default { return $false }
    }
}

function Get-NetworkPreferences {
    <#
    .SYNOPSIS
        Reads the preferences. Missing, unknown or invalid values fall back to the defaults, so a
        damaged file never stops the script.
    #>
    param ([string]$Path = $script:PreferencesPath)
    $result = Get-NetworkPreferenceDefaults
    $stored = $null
    if ($Path -and (Test-Path -LiteralPath $Path)) {
        try { $stored = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
        catch { Write-LogMessage -Message "Preferences could not be read; using defaults: $($_.Exception.Message)" -Level "WARN" }
    }
    if ($stored) {
        foreach ($name in @($result.Keys)) {
            $property = $stored.PSObject.Properties[$name]
            if ($property -and (Test-NetworkPreferenceValue -Name $name -Value $property.Value)) { $result[$name] = $property.Value }
        }
    }
    return [pscustomobject]$result
}

function Set-NetworkPreference {
    <#
    .SYNOPSIS
        Changes one preference and saves the file. Throws for an unknown name or invalid value.
    #>
    param (
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)]$Value,
        [string]$Path = $script:PreferencesPath
    )
    if (-not (Test-NetworkPreferenceValue -Name $Name -Value $Value)) { throw "Invalid value for preference ${Name}: $Value" }
    $preferences = Get-NetworkPreferences -Path $Path
    $preferences.$Name = $Value
    Write-IPProfileFile -Path $Path -Json ($preferences | ConvertTo-Json)
    Write-LogMessage -Message "Preference $Name set to $Value" -Level "INFO"
}

function Get-FluentRequirement {
    <# .SYNOPSIS
        Minimum versions for the Windows 11 style: WPF ThemeMode ships with .NET 9 (PowerShell 7.5).
    #>
    return [pscustomobject]@{ PowerShell = [version]'7.5.0'; WindowsBuild = 17763 }
}

function Get-WindowsBuildNumber {
    try {
        $value = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name CurrentBuildNumber -ErrorAction Stop).CurrentBuildNumber
        $build = 0
        if ([int]::TryParse([string]$value, [ref]$build) -and $build -gt 0) { return $build }
    } catch {
        Write-LogMessage -Message "Windows build lookup failed: $($_.Exception.Message)" -Level "DEBUG"
    }
    return [Environment]::OSVersion.Version.Build
}

function Get-PowerShellHostPath {
    <# .SYNOPSIS
        The executable of the PowerShell that runs this script.
    #>
    $exe = if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' }
    return (Join-Path $PSHOME $exe)
}

function Get-WindowsPowerShellPath {
    <# .SYNOPSIS
        Windows PowerShell 5.1, where the standard window and the console menu run. $null when missing.
    #>
    if ($PSVersionTable.PSEdition -ne 'Core') { return (Get-PowerShellHostPath) }
    $root = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
    $path = Join-Path $root 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    return $null
}

function ConvertTo-PowerShellReleaseVersion {
    <# .SYNOPSIS
        Parses a stable pwsh ProductVersion such as '7.5.2 SHA: ...'. Previews return $null. Pure function.
    #>
    param ([string]$ProductVersion)
    if ($ProductVersion -notmatch '^(\d+)\.(\d+)\.(\d+)(?:\s|$)') { return $null }
    return [version]('{0}.{1}.{2}' -f $Matches[1], $Matches[2], $Matches[3])
}

function Get-PowerShell7RegisteredLocations {
    <# .SYNOPSIS
        Install folders that PowerShell 7 MSI installs recorded in the 64-bit and 32-bit registry
        views. This finds custom folders, and a fresh install whose PATH change this process lacks.
    #>
    $locations = New-Object System.Collections.Generic.List[string]
    foreach ($view in @([Microsoft.Win32.RegistryView]::Registry64, [Microsoft.Win32.RegistryView]::Registry32)) {
        $base = $null
        try {
            $base = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $view)
            $versions = $base.OpenSubKey('SOFTWARE\Microsoft\PowerShellCore\InstalledVersions')
            if (-not $versions) { continue }
            foreach ($name in $versions.GetSubKeyNames()) {
                $key = $versions.OpenSubKey($name)
                if (-not $key) { continue }
                $location = [string]$key.GetValue('InstallLocation')
                if (-not $location) { $location = [string]$key.GetValue('InstallDir') }
                if ($location -and -not $locations.Contains($location)) { $locations.Add($location) }
                $key.Close()
            }
            $versions.Close()
        } catch {
            Write-LogMessage -Message "Could not read PowerShell 7 install locations: $($_.Exception.Message)" -Level "DEBUG"
        } finally {
            if ($base) { $base.Close() }
        }
    }
    return $locations.ToArray()
}

function Get-PowerShell7Installation {
    <# .SYNOPSIS
        Finds the newest stable PowerShell 7 without starting it. Returns Path and Version, or $null.
        Covers MSI installs (Program Files, PATH, registry) and the MSIX package that winget installs.
    #>
    $paths = New-Object System.Collections.Generic.List[string]
    if ($PSVersionTable.PSEdition -eq 'Core') { $paths.Add((Join-Path $PSHOME 'pwsh.exe')) }
    foreach ($root in @($env:ProgramFiles, $env:ProgramW6432)) {
        if ($root) { $paths.Add((Join-Path $root 'PowerShell\7\pwsh.exe')) }
    }
    foreach ($command in @(Get-Command -Name 'pwsh.exe' -CommandType Application -All -ErrorAction SilentlyContinue)) {
        if ($command.Source) { $paths.Add($command.Source) }
    }
    foreach ($location in @(Get-PowerShell7RegisteredLocations)) { $paths.Add((Join-Path $location 'pwsh.exe')) }

    $best = $null
    foreach ($path in @($paths | Select-Object -Unique)) {
        try {
            if ($path -like '*\WindowsApps\*') { continue }
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
            $item = Get-Item -LiteralPath $path -ErrorAction Stop
            if ($item.Length -le 0) { continue }
            $itemVersion = ConvertTo-PowerShellReleaseVersion -ProductVersion ([string]$item.VersionInfo.ProductVersion)
            if (-not $itemVersion -or $itemVersion.Major -lt 7) { continue }
            if (-not $best -or $itemVersion -gt $best.Version) { $best = [pscustomobject]@{ Path = $item.FullName; Version = $itemVersion } }
        } catch {
            Write-LogMessage -Message "Skipped PowerShell candidate: $($_.Exception.Message)" -Level "DEBUG"
        }
    }

    # winget installs PowerShell 7.7+ as an MSIX package. Its app execution alias has no version
    # data, so the version comes from the package name.
    if ($env:LOCALAPPDATA) {
        $alias = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\Microsoft.PowerShell_8wekyb3d8bbwe\pwsh.exe'
        if (-not (Test-Path -LiteralPath $alias)) { $alias = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\pwsh.exe' }
        if (Test-Path -LiteralPath $alias) {
            try {
                $packages = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages'
                foreach ($name in @(Get-ChildItem -LiteralPath $packages -ErrorAction Stop | ForEach-Object { $_.PSChildName })) {
                    if ($name -notmatch '^Microsoft\.PowerShell_(\d+)\.(\d+)\.(\d+)\.\d+_[^_]+__8wekyb3d8bbwe$') { continue }
                    $packageVersion = [version]('{0}.{1}.{2}' -f $Matches[1], $Matches[2], $Matches[3])
                    if ($packageVersion.Major -ge 7 -and (-not $best -or $packageVersion -gt $best.Version)) {
                        $best = [pscustomobject]@{ Path = $alias; Version = $packageVersion }
                    }
                }
            } catch {
                Write-LogMessage -Message "Could not read installed packages: $($_.Exception.Message)" -Level "DEBUG"
            }
        }
    }
    return $best
}

function Get-GuiHostPlan {
    <#
    .SYNOPSIS
        Decides where the window runs. Pure function; callers gather the facts.
    .OUTPUTS
        Fluent           - the Windows 11 style window, in this process
        Standard         - the Windows Forms window, in this process
        RelaunchFluent   - start the window in the installed PowerShell 7.5+
        RelaunchStandard - start the window in Windows PowerShell 5.1
        OfferInstall     - the Windows 11 style is chosen but PowerShell 7 is missing: offer to install it
        OfferUpgrade     - the Windows 11 style is chosen but PowerShell 7 is too old: offer to update it
    .PARAMETER PromptState
        Ask, or Declined once the user said no: then the standard window opens without asking.
    #>
    param (
        [string]$Theme,
        [bool]$FluentStyle,
        [string]$Edition,
        [version]$HostVersion,
        [int]$WindowsBuild,
        $PowerShell7,
        [bool]$HasWindowsPowerShell = $true,
        [string]$PromptState = 'Ask',
        [switch]$NoHostSwitch
    )
    $requirement = Get-FluentRequirement
    $wantsFluent = $Theme -eq 'Modern' -and $FluentStyle -and $WindowsBuild -ge $requirement.WindowsBuild
    if ($wantsFluent) {
        if ($Edition -eq 'Core' -and $HostVersion -ge $requirement.PowerShell) { return 'Fluent' }
        $ready = $PowerShell7 -and [version]$PowerShell7.Version -ge $requirement.PowerShell
        if ($ready -and -not $NoHostSwitch) { return 'RelaunchFluent' }
        if (-not $ready -and -not $NoHostSwitch -and $PromptState -ne 'Declined') {
            if ($PowerShell7 -or $Edition -eq 'Core') { return 'OfferUpgrade' }
            return 'OfferInstall'
        }
    }
    if ($Edition -eq 'Core' -and -not $NoHostSwitch -and $HasWindowsPowerShell) { return 'RelaunchStandard' }
    return 'Standard'
}

function Get-FluentAvailability {
    <#
    .SYNOPSIS
        Whether the Windows 11 style can be used on this PC, and why not. For Preferences.
    .OUTPUTS
        Available, Reason, and Action: None, Install or Upgrade (what would make it available).
    #>
    $requirement = Get-FluentRequirement
    if ((Get-WindowsBuildNumber) -lt $requirement.WindowsBuild) {
        return [pscustomobject]@{ Available = $false; Action = 'None'; Reason = 'The Windows 11 style needs Windows 10 version 1809 or later.' }
    }
    if ($PSVersionTable.PSEdition -eq 'Core' -and $PSVersionTable.PSVersion -ge $requirement.PowerShell) {
        return [pscustomobject]@{ Available = $true; Action = 'None'; Reason = "Runs in PowerShell $($PSVersionTable.PSVersion)." }
    }
    $pwsh = Get-PowerShell7Installation
    if ($pwsh -and $pwsh.Version -ge $requirement.PowerShell) {
        return [pscustomobject]@{ Available = $true; Action = 'None'; Reason = "Runs in PowerShell $($pwsh.Version)." }
    }
    $found = if ($pwsh) { " PowerShell $($pwsh.Version) is installed." } else { ' PowerShell 7 is not installed.' }
    return [pscustomobject]@{
        Available = $false
        Action = $(if ($pwsh) { 'Upgrade' } else { 'Install' })
        Reason = "The Windows 11 style needs PowerShell $($requirement.PowerShell.ToString(2)) or later.$found"
    }
}

function Get-WingetExitDescription {
    <# .SYNOPSIS
        Explains common winget and installer exit codes. Pure function.
    #>
    param ($ExitCode)
    if ($null -eq $ExitCode -or "$ExitCode" -eq '') { return 'winget did not report a result.' }
    $code = [int64]$ExitCode
    # 0xFFFFFFFF is -1 in PowerShell; mask with the unsigned value as a 64-bit number instead.
    $hex = '0x{0:X8}' -f ([uint32]($code -band [int64]4294967295))
    $text = switch ($hex) {
        '0x00000000' { 'winget reported success' }
        '0x8A15002B' { 'no newer version was available' }
        '0x8A150061' { 'PowerShell 7 is already installed' }
        '0x8A150109' { 'Windows must restart to finish the installation' }
        '0x8A150011' { 'the installer failed' }
        '0x8A150014' { 'no internet connection, or winget could not reach its source' }
        '0x00000642' { 'the installation was cancelled' }
        '0x000004C7' { 'the installation was cancelled' }
        default { 'winget reported an error' }
    }
    return "$text (code $hex)."
}

function Wait-PowerShell7Installation {
    <# .SYNOPSIS
        Looks for PowerShell 7.5+ until it appears or the timeout ends: installers can still be
        finishing when winget returns. Windows keep responding meanwhile. Returns what it found.
    #>
    param ([int]$TimeoutSeconds = 20)
    $requirement = Get-FluentRequirement
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $installation = Get-PowerShell7Installation
        if ($installation -and $installation.Version -ge $requirement.PowerShell) { return $installation }
        $until = (Get-Date).AddMilliseconds(1000)
        while ((Get-Date) -lt $until) {
            if ('System.Windows.Forms.Application' -as [type]) { [System.Windows.Forms.Application]::DoEvents() }
            Start-Sleep -Milliseconds 50
        }
    } while ((Get-Date) -lt $deadline)
    return (Get-PowerShell7Installation)
}

function Invoke-PowerShell7Installer {
    <# .SYNOPSIS
        Runs winget in a background runspace behind a small progress window. Returns its exit code.
    #>
    param ([Parameter(Mandatory=$true)][string]$WingetPath, [Parameter(Mandatory=$true)][string]$ArgumentLine, [string]$Text)
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $installWorker = [PowerShell]::Create()
    $installDialog = New-Object System.Windows.Forms.Form
    $installTimer = New-Object System.Windows.Forms.Timer
    try {
        $installDialog.Text = 'PowerShell 7'
        $installDialog.Font = New-Object System.Drawing.Font('Segoe UI', 9)
        $installDialog.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::Font
        $installDialog.ClientSize = New-Object System.Drawing.Size(420, 96)
        $installDialog.FormBorderStyle = 'FixedDialog'
        $installDialog.StartPosition = 'CenterScreen'
        $installDialog.ControlBox = $false
        $installDialog.ShowInTaskbar = $true
        $installLabel = New-Object System.Windows.Forms.Label
        $installLabel.Text = $Text
        $installLabel.SetBounds(16, 14, 388, 40)
        $installProgress = New-Object System.Windows.Forms.ProgressBar
        $installProgress.Style = 'Marquee'
        $installProgress.SetBounds(16, 62, 388, 18)
        $installDialog.Controls.AddRange([System.Windows.Forms.Control[]]@($installLabel, $installProgress))
        [void]$installWorker.AddScript({
            param($Path, $Arguments)
            $process = Start-Process -FilePath $Path -ArgumentList $Arguments -Wait -PassThru -WindowStyle Hidden -ErrorAction Stop
            $process.ExitCode
        }.ToString()).AddArgument($WingetPath).AddArgument($ArgumentLine)
        $installPending = $installWorker.BeginInvoke()
        $installTimer.Interval = 200
        $installTimer.Add_Tick({ if ($installPending.IsCompleted) { $installTimer.Stop(); $installDialog.Close() } })
        $installTimer.Start()
        $installDialog.Add_Shown({ [void](Set-GuiForeground -Handle $installDialog.Handle) })
        [void]$installDialog.ShowDialog()
        $installResult = $installWorker.EndInvoke($installPending)
        if ($installWorker.HadErrors -and $installWorker.Streams.Error.Count) { throw $installWorker.Streams.Error[0].Exception }
        return ($installResult | Select-Object -Last 1)
    } finally {
        $installTimer.Stop()
        $installTimer.Dispose()
        $installDialog.Dispose()
        $installWorker.Dispose()
    }
}

function Install-PowerShell7 {
    <# .SYNOPSIS
        Installs or updates PowerShell 7 with winget. Returns Success, Installation (what is
        installed afterwards) and Message.
    #>
    param ([switch]$Upgrade)
    $requirement = Get-FluentRequirement
    $winget = Get-Command -Name 'winget.exe' -CommandType Application -ErrorAction SilentlyContinue | Select-Object -First 1
    if (-not $winget) {
        Write-LogMessage -Message 'PowerShell 7 cannot be installed here: winget is missing' -Level "WARN"
        return [pscustomobject]@{ Success = $false; Installation = $null; Message = 'winget (App Installer) is not available on this PC.' }
    }
    $verb = if ($Upgrade) { 'upgrade' } else { 'install' }
    $arguments = "$verb --id Microsoft.PowerShell --exact --source winget --accept-package-agreements --accept-source-agreements --disable-interactivity"
    Write-LogMessage -Message "PowerShell 7 $verb started" -Level "INFO"
    $exitCode = $null
    try {
        $exitCode = Invoke-PowerShell7Installer -WingetPath $winget.Source -ArgumentLine $arguments `
            -Text "$(if ($Upgrade) { 'Updating' } else { 'Installing' }) PowerShell 7 with winget. This can take a few minutes."
    } catch {
        Write-LogMessage -Message "PowerShell 7 $verb could not start: $($_.Exception.Message)" -Level "WARN"
    }
    # Judge by what is installed, not by the exit code: winget can report an error while the
    # installer succeeded (or had already), and the files can appear a moment later.
    $installation = Wait-PowerShell7Installation -TimeoutSeconds $(if ($null -eq $exitCode) { 3 } else { 20 })
    $success = [bool]($installation -and $installation.Version -ge $requirement.PowerShell)
    $outcome = Get-WingetExitDescription -ExitCode $exitCode
    Write-LogMessage -Message "PowerShell 7 $verb finished: $outcome Found: $(if ($installation) { $installation.Version } else { 'none' })" -Level $(if ($success) { 'INFO' } else { 'WARN' })
    $message = if ($success) { "PowerShell $($installation.Version) is installed." }
        elseif ($installation) { "PowerShell $($installation.Version) is installed, but the Windows 11 style needs $($requirement.PowerShell.ToString(2)) or later: $outcome" }
        else { "PowerShell 7 could not be found after installing: $outcome" }
    return [pscustomobject]@{ Success = $success; Installation = $installation; Message = $message }
}

function Invoke-PowerShell7Setup {
    <# .SYNOPSIS
        Installs or updates PowerShell 7 and explains a failure, with the Microsoft download page
        as a way out. Returns the installation when it is ready, otherwise $null.
    #>
    param ([switch]$Upgrade)
    $result = Install-PowerShell7 -Upgrade:$Upgrade
    if ($result.Success) { return $result.Installation }
    $answer = Show-GuiMessage -Title 'PowerShell 7' -Icon Warning -Buttons YesNo -YesText 'Open the download page' -NoText 'Close' `
        -Message "$($result.Message)`n`nThe standard window works without it. Open the Microsoft download page to install PowerShell 7 yourself?"
    if ($answer -eq 'Yes') {
        try { Start-Process -FilePath 'https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-windows' -ErrorAction Stop }
        catch { Write-LogMessage -Message "Could not open the download page: $($_.Exception.Message)" -Level "WARN" }
    }
    return $null
}

function Show-PowerShell7Offer {
    <# .SYNOPSIS
        Asks whether to install (or update) PowerShell 7 for the Windows 11 style. Returns Install or Decline.
    #>
    param ([ValidateSet('Install', 'Upgrade')][string]$Kind = 'Install', [version]$InstalledVersion)
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $needed = (Get-FluentRequirement).PowerShell.ToString(2)
    $form = New-Object System.Windows.Forms.Form
    $form.Text = 'Network Configuration'
    $form.Font = New-Object System.Drawing.Font('Segoe UI', 9)
    $form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::Font
    $form.ClientSize = New-Object System.Drawing.Size(470, 250)
    $form.FormBorderStyle = 'FixedDialog'
    $form.StartPosition = 'CenterScreen'
    $form.MaximizeBox = $false
    $form.MinimizeBox = $false
    $form.ShowInTaskbar = $true
    $heading = New-Object System.Windows.Forms.Label
    $heading.Text = 'The Windows 11 style needs PowerShell 7'
    $heading.Font = New-Object System.Drawing.Font('Segoe UI Semibold', 13)
    $heading.SetBounds(20, 16, 430, 30)
    $body = New-Object System.Windows.Forms.Label
    $body.Text = $(if ($Kind -eq 'Upgrade') {
        "Your preferences ask for the Windows 11 style (light and dark mode). It needs PowerShell $needed or later; this PC has PowerShell $InstalledVersion.`n`n" +
        "Updating with winget does not change your network settings. It downloads PowerShell from Microsoft."
    } else {
        "Your preferences ask for the Windows 11 style (light and dark mode). It runs on PowerShell 7, Microsoft's free, current PowerShell, which is not installed on this PC.`n`n" +
        "winget installs it next to Windows PowerShell and downloads it from Microsoft. Your network settings do not change."
    })
    $body.SetBounds(20, 54, 430, 112)
    $note = New-Object System.Windows.Forms.Label
    $note.Text = 'Without it the standard window opens. You can install it later under Preferences.'
    $note.ForeColor = [System.Drawing.SystemColors]::GrayText
    $note.SetBounds(20, 170, 430, 34)
    $install = New-Object System.Windows.Forms.Button
    $install.Text = $(if ($Kind -eq 'Upgrade') { 'Update PowerShell 7' } else { 'Install PowerShell 7' })
    $install.SetBounds(156, 208, 160, 30)
    $install.DialogResult = [System.Windows.Forms.DialogResult]::OK
    $standard = New-Object System.Windows.Forms.Button
    $standard.Text = 'Standard window'
    $standard.SetBounds(326, 208, 124, 30)
    $standard.DialogResult = [System.Windows.Forms.DialogResult]::Cancel
    $form.Controls.AddRange([System.Windows.Forms.Control[]]@($heading, $body, $note, $install, $standard))
    $form.AcceptButton = $install
    $form.CancelButton = $standard
    $form.Add_Shown({ [void](Set-GuiForeground -Handle $form.Handle) })
    try { $answer = $form.ShowDialog() } finally { $form.Dispose() }
    if ($answer -eq [System.Windows.Forms.DialogResult]::OK) { return 'Install' }
    return 'Decline'
}

function Resolve-PowerShell7Offer {
    <#
    .SYNOPSIS
        Acts on an OfferInstall or OfferUpgrade plan. Returns the PowerShell 7.5+ installation to
        start the window in, or $null for the standard window. Saying no turns the Windows 11
        style off, so the question does not come back; turning it on under Preferences asks again.
    #>
    param ([ValidateSet('OfferInstall', 'OfferUpgrade')][string]$Plan, $Installed)
    $kind = if ($Plan -eq 'OfferUpgrade') { 'Upgrade' } else { 'Install' }
    $answer = 'Decline'
    try { $answer = Show-PowerShell7Offer -Kind $kind -InstalledVersion $(if ($Installed) { $Installed.Version }) }
    catch { Write-LogMessage -Message "The PowerShell 7 offer could not be shown: $($_.Exception.Message)" -Level "WARN" }
    if ($answer -ne 'Install') {
        try {
            Set-NetworkPreference -Name PowerShell7Prompt -Value 'Declined'
            Set-NetworkPreference -Name FluentStyle -Value $false
        } catch { Write-LogMessage -Message "Could not save the PowerShell 7 choice: $($_.Exception.Message)" -Level "WARN" }
        Write-LogMessage -Message 'PowerShell 7 offer declined; the Windows 11 style is off' -Level "INFO"
        return $null
    }
    try { return (Invoke-PowerShell7Setup -Upgrade:($kind -eq 'Upgrade')) }
    catch {
        Write-LogMessage -Message "PowerShell 7 setup failed: $($_.Exception.Message)" -Level "WARN"
        return $null
    }
}

function Get-NetworkScriptLaunchArguments {
    <# .SYNOPSIS
        Command line for starting this script again. Pure function.
    #>
    param (
        [ValidateSet('GUI', 'CLI')][string]$Mode = 'GUI',
        [Parameter(Mandatory=$true)][string]$ScriptPath,
        [switch]$NoHostSwitch,
        [string]$StartupSignal
    )
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass')
    if ($Mode -eq 'GUI') { $arguments += '-STA' }
    $arguments += @('-File', ('"{0}"' -f $ScriptPath), '-StartupMode', $Mode)
    if ($NoHostSwitch) { $arguments += '-NoHostSwitch' }
    if ($StartupSignal -match '^[A-Za-z0-9\\._-]+$') { $arguments += @('-StartupSignal', $StartupSignal) }
    return ($arguments -join ' ')
}

function Start-NetworkScriptProcess {
    <#
    .SYNOPSIS
        Starts this script again. The window starts without a visible console; the console menu gets
        its own console window. Runs elevated because this process is.
    #>
    param (
        [ValidateSet('GUI', 'CLI')][string]$Mode = 'GUI',
        [string]$HostPath = (Get-PowerShellHostPath),
        [switch]$NoHostSwitch,
        [string]$StartupSignal
    )
    $argumentLine = Get-NetworkScriptLaunchArguments -Mode $Mode -ScriptPath $script:ApplicationPath -NoHostSwitch:$NoHostSwitch -StartupSignal $StartupSignal
    Write-LogMessage -Message "Starting the $Mode in $(Split-Path -Leaf $HostPath)" -Level "INFO"
    $windowStyle = if ($Mode -eq 'GUI') { 'Hidden' } else { 'Normal' }
    # PowerShell 7 passes its module folders to child processes; Windows PowerShell must use its own.
    $modulePath = $env:PSModulePath
    $resetModulePath = $PSVersionTable.PSEdition -eq 'Core' -and (Split-Path -Leaf $HostPath) -ieq 'powershell.exe'
    try {
        if ($resetModulePath) { Remove-Item -Path Env:PSModulePath -ErrorAction SilentlyContinue }
        $process = Start-Process -FilePath $HostPath -ArgumentList $argumentLine -WindowStyle $windowStyle -PassThru -ErrorAction Stop
    } finally {
        if ($resetModulePath) { $env:PSModulePath = $modulePath }
    }
    if ($process) {
        # Holding the handle keeps the exit code readable after the process ends.
        try { $null = $process.Handle } catch { Write-Verbose "No process handle: $_" }
        Grant-NetworkForeground -ProcessId $process.Id
    }
    return $process
}

function Initialize-ConsoleApi {
    if ('NetworkConfigNative' -as [type]) { return $true }
    try {
        Add-Type -ErrorAction Stop -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class NetworkConfigNative {
    [DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
    [DllImport("kernel32.dll", SetLastError = true)] public static extern uint GetConsoleProcessList(uint[] processList, uint processCount);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool AllowSetForegroundWindow(int processId);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, IntPtr processId);
    [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);
    [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
}
"@
        return $true
    } catch {
        Write-LogMessage -Message "Console functions unavailable: $($_.Exception.Message)" -Level "DEBUG"
        return $false
    }
}

function Test-OwnConsole {
    <#
    .SYNOPSIS
        Whether this process is alone in its console window (started by a double-click, the UAC
        prompt or this script). A console shared with the user's own shell is never hidden.
    #>
    if (-not (Initialize-ConsoleApi)) { return $false }
    if ([NetworkConfigNative]::GetConsoleWindow() -eq [IntPtr]::Zero) { return $false }
    $list = New-Object 'uint32[]' 8
    $count = [NetworkConfigNative]::GetConsoleProcessList($list, [uint32]$list.Length)
    return ($count -eq 1)
}

function Set-ConsoleWindowVisible {
    param ([Parameter(Mandatory=$true)][bool]$Visible)
    if (-not (Initialize-ConsoleApi)) { return $false }
    $handle = [NetworkConfigNative]::GetConsoleWindow()
    if ($handle -eq [IntPtr]::Zero) { return $false }
    [void][NetworkConfigNative]::ShowWindow($handle, $(if ($Visible) { 5 } else { 0 }))
    if ($Visible) { [void][NetworkConfigNative]::SetForegroundWindow($handle) }
    return $true
}

function Grant-NetworkForeground {
    <# .SYNOPSIS
        Lets a process this one started bring its window to the front.
    #>
    param ([int]$ProcessId)
    if (Initialize-ConsoleApi) {
        try { [void][NetworkConfigNative]::AllowSetForegroundWindow($ProcessId) } catch { Write-Verbose "Foreground grant failed: $_" }
    }
}

function Get-GuiEnvironment {
    <# .SYNOPSIS
        Facts that decide whether a window can be shown here.
    #>
    $formsError = $null
    try { Add-Type -AssemblyName System.Windows.Forms, System.Drawing -ErrorAction Stop }
    catch { $formsError = $_.Exception.Message }
    return [pscustomobject]@{
        Remote = [bool]$PSSenderInfo
        UserInteractive = [Environment]::UserInteractive
        FormsError = $formsError
    }
}

function Test-GuiAvailability {
    <# .SYNOPSIS
        Whether the window can open here. Returns Available and, when it cannot, a Reason.
    #>
    $environment = Get-GuiEnvironment
    $reason = if ($environment.Remote) { 'this is a remote PowerShell session' }
        elseif (-not $environment.UserInteractive) { 'this session has no desktop (for example SSH or a scheduled task)' }
        elseif ($environment.FormsError) { 'Windows Forms is not installed (for example Server Core)' }
        else { $null }
    return [pscustomobject]@{ Available = -not $reason; Reason = $reason }
}

function Set-GuiVisualStyle {
    <# .SYNOPSIS
        Modern: Windows Forms with visual styles. Classic: the flat, pre-theme look.
    #>
    param ([string]$Theme)
    Add-Type -AssemblyName System.Windows.Forms
    try {
        if ($Theme -eq 'Classic') {
            [System.Windows.Forms.Application]::VisualStyleState = [System.Windows.Forms.VisualStyles.VisualStyleState]::NoneEnabled
        } else {
            [System.Windows.Forms.Application]::EnableVisualStyles()
            [System.Windows.Forms.Application]::VisualStyleState = [System.Windows.Forms.VisualStyles.VisualStyleState]::ClientAndNonClientAreasEnabled
        }
    } catch {
        Write-LogMessage -Message "Could not apply theme '$Theme': $($_.Exception.Message)" -Level "DEBUG"
    }
}

function Test-FluentGuiRuntime {
    <# .SYNOPSIS
        Whether WPF with ThemeMode (Fluent) loads in this process.
    #>
    try {
        if ($PSVersionTable.PSEdition -ne 'Core') { return $false }
        Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase -ErrorAction Stop
        return ($null -ne [System.Windows.Window].GetProperty('ThemeMode'))
    } catch {
        Write-LogMessage -Message "Windows 11 style unavailable: $($_.Exception.Message)" -Level "WARN"
        return $false
    }
}

function Initialize-FluentGuiRuntime {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms, System.Drawing
    try {
        if (-not [System.Windows.Application]::Current) {
            $app = New-Object System.Windows.Application
            $app.ShutdownMode = [System.Windows.ShutdownMode]::OnExplicitShutdown
        }
        [System.Windows.Application]::Current.ThemeMode = [System.Windows.ThemeMode]::System
    } catch {
        Write-LogMessage -Message "Application-wide Fluent theme unavailable: $($_.Exception.Message)" -Level "DEBUG"
    }
    $script:GuiFlavor = 'Fluent'
}

function Initialize-GuiSession {
    <#
    .SYNOPSIS
        First steps of a window session: the privacy choice (asked in a window when it is missing)
        and housekeeping.
    #>
    Write-StartupStep -Text 'Checking the privacy choice'
    if (-not (Import-GDPRConsent)) {
        Complete-StartupSplash
        $answer = Show-GuiMessage -Title 'Privacy and logging' -Icon Question -Buttons YesNo -DefaultButton Second `
            -YesText 'Turn on logging' -NoText 'No logging' -Message (Get-GuiPrivacySummary)
        Set-LoggingConsent -Enabled ($answer -eq 'Yes')
    }
    if (-not $script:HousekeepingDone) {
        Write-StartupStep -Text 'Removing old logs and backups'
        Invoke-StartupHousekeeping
        $script:HousekeepingDone = $true
    }
    Write-LogMessage -Message "Window opened ($script:GuiFlavor, PowerShell $($PSVersionTable.PSVersion))" -Level "INFO"
}

function Get-GuiPrivacySummary {
    return ("Logging helps troubleshoot network changes. When it is on, this script records its actions, errors, " +
        "adapter names and IP settings with the last part of every IP address hidden (192.168.1.xxx).`n`n" +
        "Logs, profiles and backups stay on this PC in $script:AppDataDir. Profiles and backups keep full IP settings " +
        "so they can be applied or restored.`n`n" +
        "Only these actions contact the internet, and only when you choose them: the MAC vendor lookup sends the first " +
        "six digits of a MAC address to api.macvendors.com, the update check reads the latest release from GitHub, and " +
        "installing PowerShell 7 for the Windows 11 style downloads it from Microsoft with winget.`n`n" +
        "The script works the same without logging. You can change this choice and delete your data at any time under Privacy.")
}

function Read-StartupMode {
    <#
    .SYNOPSIS
        Asks in the console: GUI or CLI. Returns GUI or CLI. A fixed choice is set under Preferences.
    #>
    $availability = Test-GuiAvailability
    if (-not $availability.Available) { return 'CLI' }
    Write-Host ""
    Write-Host "  Network Configuration $script:ScriptVersion" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  [1] GUI   a window with your adapters" -ForegroundColor White
    Write-Host "  [2] CLI   the menu in this console" -ForegroundColor White
    Write-Host ""
    $choice = (Read-Host "  Choose (Enter = 1)").Trim()
    if ($choice -eq '2' -or $choice -eq 'CLI') { return 'CLI' }
    return 'GUI'
}

function Get-RelaunchFailure {
    <# .SYNOPSIS
        Why a process started for the window failed, or $null when it did not: it ended with an
        error code before its window showed. A clean exit (it handed over to another process, or
        opened the console menu) is no failure.
    #>
    param ($Process, [bool]$Shown)
    if ($Shown -or -not $Process -or -not $Process.HasExited) { return $null }
    $code = $null
    try { $code = $Process.ExitCode } catch { $code = $null }
    if ($null -eq $code -or $code -eq 0) { return $null }
    return "it stopped with exit code $code before its window opened"
}

function Start-GuiMode {
    <#
    .SYNOPSIS
        Opens the window. Returns Closed, SwitchToCli (show the console menu in this process),
        Relaunched (another process shows the window) or Unavailable.
    #>
    param ([switch]$NoHostSwitch)
    $availability = Test-GuiAvailability
    if (-not $availability.Available) {
        Write-Host "  The window is not available: $($availability.Reason). The console menu opens instead." -ForegroundColor Yellow
        Write-LogMessage -Message "Window not available ($($availability.Reason)); using the console menu" -Level "WARN"
        return 'Unavailable'
    }

    if (Test-NetworkFirstRun) {
        # The setup chooses the look, so it runs before the choice of PowerShell, in this one.
        Set-GuiVisualStyle -Theme 'Modern'
        $script:GuiFlavor = 'WinForms'
        if (-not (Show-WinFormsFirstRunDialog)) {
            Write-LogMessage -Message 'First launch setup cancelled' -Level "INFO"
            return 'Closed'
        }
    }
    # A process started by another one shows that one's startup window until its window is ready.
    if (-not $script:StartupSignalName) { Start-StartupSplash }

    # In a process started by another one, the first step also says that this one is running.
    Write-StartupStep -Text $(if ($script:StartupSignalName) { "PowerShell $($PSVersionTable.PSVersion) is running; reading preferences" } else { 'Reading preferences' })
    $preferences = Get-NetworkPreferences
    $windowsPowerShell = Get-WindowsPowerShellPath
    $pwsh = $null
    if ($preferences.Theme -eq 'Modern' -and $preferences.FluentStyle) {
        $needed = (Get-FluentRequirement).PowerShell
        Write-StartupStep -Text "Looking for PowerShell $($needed.Major).$($needed.Minor) or later"
        $pwsh = Get-PowerShell7Installation
    }
    $hostFacts = @{
        Edition = $PSVersionTable.PSEdition; HostVersion = $PSVersionTable.PSVersion; WindowsBuild = (Get-WindowsBuildNumber)
        HasWindowsPowerShell = [bool]$windowsPowerShell; NoHostSwitch = $NoHostSwitch
    }
    $plan = Get-GuiHostPlan @hostFacts -Theme $preferences.Theme -FluentStyle $preferences.FluentStyle -PowerShell7 $pwsh -PromptState $preferences.PowerShell7Prompt
    Write-LogMessage -Message "Window host plan: $plan (PowerShell 7: $(if ($pwsh) { $pwsh.Version } else { 'not found' }))" -Level "INFO"
    if ($plan -eq 'OfferInstall' -or $plan -eq 'OfferUpgrade') {
        # The Windows 11 style is chosen, but PowerShell 7.5+ is missing: offer it, else the standard window.
        Stop-StartupSplash
        Set-GuiVisualStyle -Theme $preferences.Theme
        $pwsh = Resolve-PowerShell7Offer -Plan $plan -Installed $pwsh
        $preferences = Get-NetworkPreferences
        $plan = Get-GuiHostPlan @hostFacts -Theme $preferences.Theme -FluentStyle $preferences.FluentStyle -PowerShell7 $pwsh -PromptState 'Declined'
        Write-LogMessage -Message "Window host plan after the PowerShell 7 offer: $plan" -Level "INFO"
        Start-StartupSplash
    }
    if ($plan -eq 'RelaunchFluent' -or $plan -eq 'RelaunchStandard') {
        $hostPath = if ($plan -eq 'RelaunchFluent') { $pwsh.Path } else { $windowsPowerShell }
        $stepText = if ($plan -eq 'RelaunchFluent') { "Starting PowerShell $($pwsh.Version) for the Windows 11 style" } else { 'Starting Windows PowerShell 5.1 for the standard window' }
        Write-Host "  $stepText" -ForegroundColor Cyan
        Write-StartupStep -Text $stepText
        # The startup window stays until the new process shows its window (or 30 seconds pass).
        $signal = $null
        $signalName = 'Local\NetworkConfiguration-' + [guid]::NewGuid().ToString('N')
        try { $signal = New-Object System.Threading.EventWaitHandle($false, [System.Threading.EventResetMode]::ManualReset, $signalName) }
        catch { Write-LogMessage -Message "Startup signal unavailable: $($_.Exception.Message)" -Level "DEBUG" }
        $failure = $null
        try {
            $process = Start-NetworkScriptProcess -Mode GUI -HostPath $hostPath -NoHostSwitch -StartupSignal $(if ($signal) { $signalName } else { '' })
            if (-not $process) { $failure = 'it did not start' }
        } catch { $failure = $_.Exception.Message }
        if ($signal) {
            if (-not $failure) {
                # Meanwhile the startup window shows the steps of the new process too.
                $statusPath = Get-StartupStatusPath -SignalName $signalName
                $deadline = (Get-Date).AddSeconds(30)
                while (-not $process.HasExited -and (Get-Date) -lt $deadline -and -not $signal.WaitOne(100)) {
                    [void](Show-StartupChildSteps -Path $statusPath)
                }
                # A process that ended with an error before its window showed failed to start it.
                $failure = Get-RelaunchFailure -Process $process -Shown $signal.WaitOne(0)
                Remove-Item -LiteralPath $statusPath -Force -ErrorAction SilentlyContinue
            }
            $signal.Dispose()
        }
        Complete-StartupStep
        if (-not $failure) {
            Stop-StartupSplash
            return 'Relaunched'
        }
        # No dead end: open the standard window in this process instead.
        Write-LogMessage -Message "Could not open the window in $(if ($hostPath) { Split-Path -Leaf $hostPath } else { 'the other PowerShell' }): $failure. Opening the standard window here." -Level "WARN"
        Write-Host "  That did not work ($failure). The standard window opens instead." -ForegroundColor Yellow
        $plan = 'Standard'
    }

    # A console window of our own is hidden while the window is open. Windows Terminal keeps its
    # tab when asked to hide, so open the window in a new hidden process instead.
    $ownConsole = Test-OwnConsole
    if ($ownConsole -and $env:WT_SESSION) {
        Stop-StartupSplash
        $null = Start-NetworkScriptProcess -Mode GUI -NoHostSwitch
        return 'Relaunched'
    }
    $consoleHidden = $ownConsole -and (Set-ConsoleWindowVisible -Visible $false)

    $result = 'Closed'
    try {
        if ($plan -eq 'Fluent') { Write-StartupStep -Text 'Loading WPF and the Windows 11 theme' }
        $fluent = $plan -eq 'Fluent' -and (Test-FluentGuiRuntime)
        if ($fluent) { Initialize-FluentGuiRuntime }
        else {
            Write-StartupStep -Text 'Loading Windows Forms'
            Set-GuiVisualStyle -Theme $preferences.Theme
            $script:GuiFlavor = 'WinForms'
        }
        Initialize-GuiSession
        Write-StartupStep -Text 'Loading the script in the background runner'
        Start-GuiRunner
        $result = $null
        if ($fluent) { $result = Show-FluentGUI }
        if ($null -eq $result) {
            if ($fluent) {
                Write-LogMessage -Message 'The Windows 11 style window could not load; using the standard window' -Level "WARN"
                $script:GuiFlavor = 'WinForms'
            }
            $result = Show-WinFormsGUI -Theme $preferences.Theme
        }
    } catch {
        Write-LogMessage -Message "The window failed: $($_.Exception.Message)" -Level "ERROR"
        Complete-StartupSplash
        try {
            [void](Show-GuiMessage -Icon Error -Title 'Network Configuration' -Message ("The window could not open:`n`n$($_.Exception.Message)`n`n" +
                "You can still use the console menu: start the script with -StartupMode CLI."))
        } catch { Write-Host "The window could not open: $($_.Exception.Message)" -ForegroundColor Red }
        $result = 'Closed'
    } finally {
        # The main window closes it when shown; this covers errors and early exits.
        Complete-StartupSplash
        Stop-GuiRunner
    }

    if ($result -eq 'Restart') {
        $null = Start-NetworkScriptProcess -Mode GUI
        return 'Relaunched'
    }
    if ($result -eq 'SwitchToCli') {
        # The console menu is written for Windows PowerShell 5.1.
        if ($PSVersionTable.PSEdition -eq 'Core' -and $windowsPowerShell) {
            $null = Start-NetworkScriptProcess -Mode CLI -HostPath $windowsPowerShell
            return 'Relaunched'
        }
        if ($consoleHidden) { [void](Set-ConsoleWindowVisible -Visible $true) }
        return 'SwitchToCli'
    }
    return 'Closed'
}

function Open-NetworkDocumentation {
    <# .SYNOPSIS
        Opens the online documentation. Returns $false when no browser took it.
    #>
    param ([string]$Page = '')
    try {
        Start-Process -FilePath ($script:DocumentationUrl + $Page) -ErrorAction Stop
        return $true
    } catch {
        Write-LogMessage -Message "Could not open the documentation: $($_.Exception.Message)" -Level "WARN"
        return $false
    }
}

#endregion

#region Startup window, desktop shortcut and first launch

function Set-GuiForeground {
    <# .SYNOPSIS
        Brings a window to the front, so the user does not have to find it on the taskbar. When
        Windows refuses (another app has the focus), joins that app's input queue for a moment,
        which Windows accepts.

        A process started hidden (the desktop shortcut, or the elevated copy for -StartupMode GUI)
        can have Windows hide the first window it shows; on a first launch that is the setup. A
        window that is still hidden is shown here.
    #>
    param ([Parameter(Mandatory=$true)][IntPtr]$Handle)
    if ($Handle -eq [IntPtr]::Zero -or -not (Initialize-ConsoleApi)) { return $false }
    try {
        if ([NetworkConfigNative]::IsIconic($Handle)) { [void][NetworkConfigNative]::ShowWindow($Handle, 9) }
        elseif (-not [NetworkConfigNative]::IsWindowVisible($Handle)) { [void][NetworkConfigNative]::ShowWindow($Handle, 5) }
        if ([NetworkConfigNative]::SetForegroundWindow($Handle) -and [NetworkConfigNative]::GetForegroundWindow() -eq $Handle) { return $true }
        $foreground = [NetworkConfigNative]::GetForegroundWindow()
        $foregroundThread = [NetworkConfigNative]::GetWindowThreadProcessId($foreground, [IntPtr]::Zero)
        $thisThread = [NetworkConfigNative]::GetCurrentThreadId()
        $attached = $false
        if ($foregroundThread -ne 0 -and $foregroundThread -ne $thisThread) {
            $attached = [NetworkConfigNative]::AttachThreadInput($thisThread, $foregroundThread, $true)
        }
        try {
            [void][NetworkConfigNative]::BringWindowToTop($Handle)
            [void][NetworkConfigNative]::SetForegroundWindow($Handle)
        } finally {
            if ($attached) { [void][NetworkConfigNative]::AttachThreadInput($thisThread, $foregroundThread, $false) }
        }
        return ([NetworkConfigNative]::GetForegroundWindow() -eq $Handle)
    } catch {
        Write-LogMessage -Message "Could not bring the window to the front: $($_.Exception.Message)" -Level "DEBUG"
        return $false
    }
}

function Get-StartupSplashSource {
    <# .SYNOPSIS
        C# for the startup window. It draws and animates on its own thread without running
        PowerShell, so it keeps moving while PowerShell loads the window, and ends with the process.
        It lists the startup steps: those done with a check mark and their time, the current one
        with a spinner and the time it has taken so far.
    #>
    return @'
using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.Threading;
using System.Windows.Forms;

public sealed class NetworkConfigSplash
{
    private readonly IDictionary sync;
    private readonly bool dark;
    private readonly Color accent;
    private readonly ManualResetEvent closed = new ManualResetEvent(false);

    // sync is shared with PowerShell. Status: the current step; StatusStarted: when it started
    // (UTC ticks); Steps: the steps done, as "text<tab>start<tab>milliseconds"; Version: the
    // script version; Close set to true closes the window.
    public NetworkConfigSplash(IDictionary sync, bool dark, int accentRgb)
    {
        this.sync = sync;
        this.dark = dark;
        this.accent = Color.FromArgb(255, (accentRgb >> 16) & 255, (accentRgb >> 8) & 255, accentRgb & 255);
    }

    public void Start()
    {
        Thread thread = new Thread(Run);
        thread.IsBackground = true;
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
    }

    public bool WaitClosed(int timeoutMilliseconds) { return closed.WaitOne(timeoutMilliseconds); }

    internal bool CloseRequested { get { object value = sync["Close"]; return value is bool && (bool)value; } }

    internal string Status { get { return Convert.ToString(sync["Status"]); } }

    internal string Version { get { return Convert.ToString(sync["Version"]); } }

    internal long StatusStarted
    {
        get
        {
            try { return Convert.ToInt64(sync["StatusStarted"], CultureInfo.InvariantCulture); }
            catch (Exception) { return 0; }
        }
    }

    internal List<string[]> Steps
    {
        get
        {
            List<string[]> steps = new List<string[]>();
            IEnumerable values = sync["Steps"] as IEnumerable;
            if (values == null || values is string) { return steps; }
            foreach (object value in values)
            {
                string text = Convert.ToString(value);
                if (!string.IsNullOrEmpty(text)) { steps.Add(text.Split('\t')); }
            }
            return steps;
        }
    }

    private void Run()
    {
        try
        {
            if (!CloseRequested)
            {
                using (SplashForm form = new SplashForm(this, dark, accent)) { Application.Run(form); }
            }
        }
        catch (Exception exception)
        {
            // The startup window is a courtesy: it never stops the script. The reason goes to the log.
            sync["Error"] = exception.Message;
        }
        finally
        {
            closed.Set();
        }
    }

    private sealed class SplashForm : Form
    {
        private const int MaxRows = 8;
        private readonly NetworkConfigSplash owner;
        private readonly Color textColor;
        private readonly Color mutedColor;
        private readonly Color trackColor;
        private readonly Color borderColor;
        private readonly Color accentColor;
        private readonly Font titleFont = new Font("Segoe UI Semibold", 15F);
        private readonly Font textFont = new Font("Segoe UI", 9.5F);
        private readonly Font currentFont = new Font("Segoe UI Semibold", 9.5F);
        private readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
        private int position;

        public SplashForm(NetworkConfigSplash owner, bool dark, Color accent)
        {
            this.owner = owner;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint, true);
            Text = "Network Configuration";
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleDimensions = new SizeF(96F, 96F);
            AutoScaleMode = AutoScaleMode.Dpi;
            ClientSize = new Size(480, 312);
            ShowInTaskbar = true;
            Icon = SystemIcons.Application;
            BackColor = dark ? Color.FromArgb(32, 32, 32) : Color.FromArgb(243, 243, 243);
            textColor = dark ? Color.White : Color.FromArgb(27, 27, 27);
            mutedColor = dark ? Color.FromArgb(200, 200, 200) : Color.FromArgb(96, 96, 96);
            trackColor = dark ? Color.FromArgb(64, 64, 64) : Color.FromArgb(218, 218, 218);
            borderColor = dark ? Color.FromArgb(60, 60, 60) : Color.FromArgb(205, 205, 205);
            accentColor = accent;
            timer.Interval = 16;
            timer.Tick += OnTick;
            Shown += delegate { timer.Start(); };
        }

        private void OnTick(object sender, EventArgs e)
        {
            if (owner.CloseRequested)
            {
                timer.Stop();
                Close();
                return;
            }
            position += Math.Max(3, ClientSize.Width / 90);
            Invalidate();
        }

        private float GetScale(Graphics graphics)
        {
            // DeviceDpi needs .NET Framework 4.7; older Windows PowerShell 5.1 setups use the drawing DPI.
            System.Reflection.PropertyInfo property = typeof(Control).GetProperty("DeviceDpi");
            if (property != null)
            {
                object value = property.GetValue(this, null);
                if (value is int && (int)value > 0) { return (int)value / 96F; }
            }
            return graphics.DpiX / 96F;
        }

        private static string FormatSeconds(double milliseconds)
        {
            double value = Math.Max(0, milliseconds);
            if (value < 1000) { return Math.Round(value).ToString("0", CultureInfo.InvariantCulture) + " ms"; }
            return (value / 1000.0).ToString("0.0", CultureInfo.InvariantCulture) + " s";
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            float scale = GetScale(g);
            int width = ClientSize.Width;
            int height = ClientSize.Height;
            int left = (int)(24 * scale);
            int right = width - left;
            using (Pen border = new Pen(borderColor)) { g.DrawRectangle(border, 0, 0, width - 1, height - 1); }
            TextRenderer.DrawText(g, "Network Configuration", titleFont, new Point(left, (int)(20 * scale)), textColor, TextFormatFlags.NoPadding);
            string version = owner.Version;
            if (!string.IsNullOrEmpty(version))
            {
                Rectangle versionBox = new Rectangle(left, (int)(20 * scale), right - left, (int)(28 * scale));
                TextRenderer.DrawText(g, "Version " + version, textFont, versionBox, mutedColor, TextFormatFlags.NoPadding | TextFormatFlags.Right | TextFormatFlags.Bottom);
            }

            // The steps: the last few done, then the current one.
            List<string[]> steps = owner.Steps;
            string status = owner.Status;
            bool hasCurrent = !string.IsNullOrEmpty(status);
            int total = steps.Count + (hasCurrent ? 1 : 0);
            int first = Math.Max(0, total - MaxRows);
            int rowHeight = (int)(26 * scale);
            int top = (int)(62 * scale);
            int textLeft = left + (int)(24 * scale);
            int timeWidth = (int)(64 * scale);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            int row = 0;
            for (int i = first; i < steps.Count; i++)
            {
                string[] parts = steps[i];
                int y = top + row * rowHeight;
                DrawCheck(g, left, y, rowHeight, scale);
                TextRenderer.DrawText(g, parts[0], textFont, new Rectangle(textLeft, y, right - textLeft - timeWidth, rowHeight), mutedColor,
                    TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine);
                double milliseconds;
                if (parts.Length >= 3 && double.TryParse(parts[2], NumberStyles.Float, CultureInfo.InvariantCulture, out milliseconds))
                {
                    TextRenderer.DrawText(g, FormatSeconds(milliseconds), textFont, new Rectangle(right - timeWidth, y, timeWidth, rowHeight), mutedColor,
                        TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter | TextFormatFlags.Right);
                }
                row++;
            }
            if (hasCurrent)
            {
                int y = top + row * rowHeight;
                DrawSpinner(g, left, y, rowHeight, scale);
                TextRenderer.DrawText(g, status, currentFont, new Rectangle(textLeft, y, right - textLeft - timeWidth, rowHeight), textColor,
                    TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine);
                long started = owner.StatusStarted;
                if (started > 0)
                {
                    double elapsed = (DateTime.UtcNow.Ticks - started) / 10000.0;
                    TextRenderer.DrawText(g, FormatSeconds(elapsed), textFont, new Rectangle(right - timeWidth, y, timeWidth, rowHeight), textColor,
                        TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter | TextFormatFlags.Right);
                }
            }
            g.SmoothingMode = SmoothingMode.None;

            // An indeterminate bar: a segment that slides along a thin track.
            int barY = height - (int)(22 * scale);
            int barWidth = right - left;
            int barHeight = Math.Max(2, (int)(3 * scale));
            using (SolidBrush track = new SolidBrush(trackColor)) { g.FillRectangle(track, left, barY, barWidth, barHeight); }
            int segment = (int)(barWidth * 0.3);
            int x = left - segment + (position % (barWidth + segment));
            g.SetClip(new Rectangle(left, barY, barWidth, barHeight));
            using (SolidBrush fill = new SolidBrush(accentColor)) { g.FillRectangle(fill, x, barY, segment, barHeight); }
            g.ResetClip();
        }

        private void DrawCheck(Graphics g, int x, int y, int rowHeight, float scale)
        {
            float middle = y + rowHeight / 2F;
            using (Pen pen = new Pen(accentColor, Math.Max(1.5F, 2F * scale)))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                pen.LineJoin = LineJoin.Round;
                g.DrawLines(pen, new PointF[] {
                    new PointF(x + 2 * scale, middle),
                    new PointF(x + 6 * scale, middle + 4 * scale),
                    new PointF(x + 13 * scale, middle - 4 * scale) });
            }
        }

        private void DrawSpinner(Graphics g, int x, int y, int rowHeight, float scale)
        {
            float size = 12 * scale;
            RectangleF box = new RectangleF(x + 1 * scale, y + (rowHeight - size) / 2F, size, size);
            float thickness = Math.Max(1.5F, 2F * scale);
            using (Pen track = new Pen(trackColor, thickness)) { g.DrawEllipse(track, box); }
            using (Pen arc = new Pen(accentColor, thickness))
            {
                arc.StartCap = LineCap.Round;
                arc.EndCap = LineCap.Round;
                g.DrawArc(arc, box, (position * 2) % 360, 100);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                timer.Dispose();
                titleFont.Dispose();
                textFont.Dispose();
                currentFont.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
'@
}

function Start-StartupSplash {
    <# .SYNOPSIS
        Shows the startup window while the window loads: each step (Write-StartupStep) as it
        happens, with its time. Complete-StartupSplash closes it. Where Add-Type is not allowed
        there is no startup window; the script works the same.
    #>
    if ($script:StartupSplash) { return }
    # Compiling the window takes a moment; another thread does it, so this one keeps loading.
    $starter = {
        param($sync, $source)
        if (-not ('NetworkConfigSplash' -as [type])) {
            Add-Type -AssemblyName System.Windows.Forms, System.Drawing
            $references = if ($PSVersionTable.PSEdition -eq 'Core') {
                # The Windows Forms of PowerShell 7 spans several files; take them from its own folder.
                @(Get-ChildItem -Path $PSHOME -Filter '*.dll' | Where-Object { $_.Name -match '^System\.(Windows\.Forms|Drawing|Private\.Windows|ComponentModel)' } | ForEach-Object { $_.FullName }) +
                    @('System.Threading', 'System.Threading.Thread', 'System.Collections', 'System.Collections.NonGeneric')
            } else {
                @('System.Windows.Forms', 'System.Drawing')
            }
            Add-Type -TypeDefinition $source -ReferencedAssemblies $references -ErrorAction Stop
        }
        # Follow the Windows app mode and accent color, as the Windows 11 style does.
        $dark = $false
        try { $dark = (Get-ItemPropertyValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -Name 'AppsUseLightTheme') -eq 0 } catch { $dark = $false }
        $accent = 0x0067C0
        try {
            $abgr = [int64](Get-ItemPropertyValue -Path 'HKCU:\Software\Microsoft\Windows\DWM' -Name 'AccentColor')
            $accent = [int]((($abgr -band 255) -shl 16) -bor ((($abgr -shr 8) -band 255) -shl 8) -bor (($abgr -shr 16) -band 255))
        } catch { $accent = 0x0067C0 }
        $splash = New-Object NetworkConfigSplash -ArgumentList $sync, $dark, $accent
        if (-not $sync.Close) {
            $splash.Start()
            $sync.Window = $splash
        }
    }
    try {
        $sync = [hashtable]::Synchronized(@{ Status = ''; StatusStarted = [long]0; Steps = [string[]]@(); Version = [string]$script:ScriptVersion; Close = $false; Window = $null })
        $runspace = [runspacefactory]::CreateRunspace()
        $runspace.Open()
        $shell = [powershell]::Create()
        $shell.Runspace = $runspace
        [void]$shell.AddScript($starter.ToString()).AddArgument($sync).AddArgument((Get-StartupSplashSource))
        $script:StartupSplash = @{ Sync = $sync; Shell = $shell; Runspace = $runspace; Async = $shell.BeginInvoke() }
        Publish-StartupSteps
    } catch {
        Write-LogMessage -Message "Startup window unavailable: $($_.Exception.Message)" -Level "DEBUG"
        $script:StartupSplash = $null
    }
}

function Get-StartupStatusPath {
    <# .SYNOPSIS
        The file in which a process started by another one reports its startup steps, named after
        the startup signal. $null without one.
    #>
    param ([string]$SignalName)
    if (-not $SignalName) { return $null }
    return (Join-Path ([System.IO.Path]::GetTempPath()) (($SignalName -replace '^Local\\', '') + '.status'))
}

function Write-StartupStep {
    <#
    .SYNOPSIS
        Starts a startup step. The startup window shows it with a spinner and its time so far, and
        the steps before it with a check mark and the time each took; the log records each time.
        A process started by another one writes its steps to a file whose startup window shows them.
    #>
    param ([Parameter(Mandatory=$true)][string]$Text)
    $now = [DateTime]::UtcNow.Ticks
    Complete-StartupStep -Now $now
    $script:StartupCurrentStep = @{ Text = $Text; Started = $now }
    if (-not $script:StartupFirstTicks) { $script:StartupFirstTicks = $now }
    Publish-StartupSteps
}

function Complete-StartupStep {
    <# .SYNOPSIS
        Ends the current startup step and logs its time.
    #>
    param ([long]$Now = [DateTime]::UtcNow.Ticks)
    $current = $script:StartupCurrentStep
    if (-not $current) { return }
    $script:StartupCurrentStep = $null
    $milliseconds = [long][Math]::Max(0, ($Now - $current.Started) / 10000)
    if (-not $script:StartupDoneSteps) { $script:StartupDoneSteps = New-Object System.Collections.Generic.List[string] }
    $script:StartupDoneSteps.Add(('{0}{1}{2}{1}{3}' -f $current.Text, "`t", $current.Started, $milliseconds))
    Write-LogMessage -Message "Startup: $($current.Text) ($milliseconds ms)" -Level "DEBUG"
}

function Get-StartupStepLines {
    <# .SYNOPSIS
        The startup steps as lines: those done as text, start (UTC ticks) and milliseconds, the
        current one as text and start, all separated by tabs.
    #>
    $lines = @()
    if ($script:StartupDoneSteps) { $lines += $script:StartupDoneSteps.ToArray() }
    if ($script:StartupCurrentStep) { $lines += ('{0}{1}{2}' -f $script:StartupCurrentStep.Text, "`t", $script:StartupCurrentStep.Started) }
    return [string[]]$lines
}

function ConvertFrom-StartupStepLines {
    <# .SYNOPSIS
        Reads lines of Get-StartupStepLines: Done (lines of the steps done) and Current (Text and
        Started), or $null without steps. Pure function.
    #>
    param ([string[]]$Lines = @())
    $done = @()
    $current = $null
    foreach ($line in $Lines) {
        $parts = ([string]$line).Split("`t")
        $started = [long]0
        if ($parts.Count -lt 2 -or -not $parts[0] -or -not [long]::TryParse($parts[1], [ref]$started)) { continue }
        if ($parts.Count -ge 3) { $done += [string]$line } else { $current = @{ Text = $parts[0]; Started = $started } }
    }
    if (-not $done.Count -and -not $current) { return $null }
    return @{ Done = [string[]]$done; Current = $current }
}

function Publish-StartupSteps {
    <# .SYNOPSIS
        Shows the startup steps in this process's startup window, and writes them to the status
        file when another process started this one.
    #>
    param ([string[]]$ExtraDone = @(), $Current = $script:StartupCurrentStep)
    if ($script:StartupSplash) {
        $sync = $script:StartupSplash.Sync
        $own = @(Get-StartupStepLines | Where-Object { ([string]$_).Split("`t").Count -ge 3 })
        $sync.Steps = [string[]]@($own + $ExtraDone)
        if ($Current) { $sync.StatusStarted = [long]$Current.Started; $sync.Status = [string]$Current.Text }
        else { $sync.Status = '' }
    }
    $path = Get-StartupStatusPath -SignalName $script:StartupSignalName
    if ($path) {
        try { [System.IO.File]::WriteAllLines($path, (Get-StartupStepLines)) }
        catch { Write-LogMessage -Message "Startup status not written: $($_.Exception.Message)" -Level "DEBUG" }
    }
}

function Show-StartupChildSteps {
    <#
    .SYNOPSIS
        Shows the steps of the process this one started (from its status file) after this
        process's own. This process's current step, starting it, ends when that one's first step
        begins. Returns $true when there were steps.
    #>
    param ([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $false }
    $lines = @()
    try { $lines = [System.IO.File]::ReadAllLines($Path) } catch { return $false }
    $child = ConvertFrom-StartupStepLines -Lines $lines
    if (-not $child) { return $false }
    if ($script:StartupCurrentStep) {
        $firstLine = if ($child.Done.Count) { $child.Done[0] } else { $null }
        $firstStart = if ($firstLine) { [long]($firstLine.Split("`t")[1]) } else { [long]$child.Current.Started }
        Complete-StartupStep -Now ([Math]::Max($firstStart, $script:StartupCurrentStep.Started))
    }
    Publish-StartupSteps -ExtraDone $child.Done -Current $child.Current
    return $true
}

function Stop-StartupSplash {
    if (-not $script:StartupSplash) { return }
    $splash = $script:StartupSplash
    $script:StartupSplash = $null
    $splash.Sync.Close = $true
    try {
        # The starter finishes once the window runs (or could not be made); then the window closes itself.
        if ($splash.Async.AsyncWaitHandle.WaitOne(5000)) {
            if ($splash.Shell.HadErrors -and $splash.Shell.Streams.Error.Count) {
                Write-LogMessage -Message "Startup window unavailable: $($splash.Shell.Streams.Error[0])" -Level "DEBUG"
            }
            $splash.Shell.Dispose()
            $splash.Runspace.Dispose()
        }
        if ($splash.Sync.Window -and -not $splash.Sync.Window.WaitClosed(3000)) {
            Write-LogMessage -Message 'Startup window did not close in time' -Level "DEBUG"
        }
        if ($splash.Sync.Error) { Write-LogMessage -Message "Startup window failed: $($splash.Sync.Error)" -Level "DEBUG" }
    } catch {
        Write-LogMessage -Message "Startup window cleanup failed: $($_.Exception.Message)" -Level "DEBUG"
    }
}

function Complete-StartupSplash {
    <# .SYNOPSIS
        The window is ready: closes this process's startup window, and tells the process that started
        this one (when it moved to another PowerShell) to close its startup window too.
    #>
    Complete-StartupStep
    if ($script:StartupFirstTicks) {
        $total = [long](([DateTime]::UtcNow.Ticks - $script:StartupFirstTicks) / 10000)
        Write-LogMessage -Message "Startup finished in $total ms" -Level "DEBUG"
        $script:StartupFirstTicks = $null
    }
    Stop-StartupSplash
    if ($script:StartupSignalName) {
        $name = $script:StartupSignalName
        $script:StartupSignalName = $null
        try {
            $signal = [System.Threading.EventWaitHandle]::OpenExisting($name)
            [void]$signal.Set()
            $signal.Dispose()
        } catch {
            Write-LogMessage -Message "Startup signal unavailable: $($_.Exception.Message)" -Level "DEBUG"
        }
    }
}

function Get-DesktopShortcutPath {
    return (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Network Configuration.lnk')
}

function Test-HeadlessShortcutSupported {
    <# .SYNOPSIS
        Whether the desktop shortcut can start the script without a console window: conhost --headless
        needs Windows 10 version 2004 (build 19041) or later.
    #>
    return ((Get-WindowsBuildNumber) -ge 19041 -and (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\conhost.exe')))
}

function Get-DesktopShortcutStatus {
    <# .SYNOPSIS
        Missing, Current (opens this copy), Outdated (opens this copy with a console window where it
        could start without one), Other (opens another copy that exists), Broken (its script is gone)
        or Unreadable.
    #>
    param ([string]$ShortcutPath = (Get-DesktopShortcutPath), [string]$ScriptPath = $script:ApplicationPath)
    if (-not (Test-Path -LiteralPath $ShortcutPath)) { return 'Missing' }
    try {
        $shell = New-Object -ComObject WScript.Shell
        $link = $shell.CreateShortcut($ShortcutPath)
        $arguments = [string]$link.Arguments
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
        $target = if ($arguments -match '-File\s+"([^"]+)"') { $Matches[1] } elseif ($arguments -match '-File\s+(\S+)') { $Matches[1] } else { $null }
        if (-not $target -or -not (Test-Path -LiteralPath $target)) { return 'Broken' }
        if ($ScriptPath -and [string]::Equals([IO.Path]::GetFullPath($target), [IO.Path]::GetFullPath($ScriptPath), [StringComparison]::OrdinalIgnoreCase)) {
            if ($arguments -notmatch '(^|\s)-NoConsole(\s|$)' -and (Test-HeadlessShortcutSupported)) { return 'Outdated' }
            return 'Current'
        }
        return 'Other'
    } catch {
        Write-LogMessage -Message "Could not read the desktop shortcut: $($_.Exception.Message)" -Level "DEBUG"
        return 'Unreadable'
    }
}

function Set-DesktopShortcut {
    <# .SYNOPSIS
        Creates or replaces the desktop shortcut so it opens this copy in Windows PowerShell, which
        every supported system has. Where Windows allows it, the shortcut starts through
        conhost --headless with -NoConsole, so no console window shows before the window. The script
        asks for administrator rights itself. Returns $true on success.
    #>
    param ([string]$ShortcutPath = (Get-DesktopShortcutPath), [string]$ScriptPath = $script:ApplicationPath)
    try {
        $hostPath = Get-WindowsPowerShellPath
        if (-not $hostPath) { $hostPath = Get-PowerShellHostPath }
        $shell = New-Object -ComObject WScript.Shell
        $link = $shell.CreateShortcut($ShortcutPath)
        # No startup mode: the shortcut follows the Preferences setting.
        $arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $ScriptPath
        if (Test-HeadlessShortcutSupported) {
            $link.TargetPath = Join-Path $env:SystemRoot 'System32\conhost.exe'
            $link.Arguments = '--headless "{0}" {1} -NoConsole' -f $hostPath, $arguments
        } else {
            $link.TargetPath = $hostPath
            $link.Arguments = $arguments
        }
        $link.WorkingDirectory = Split-Path -Parent $ScriptPath
        $link.IconLocation = (Join-Path $env:SystemRoot 'System32\shell32.dll') + ',17'
        $link.Description = 'Network Configuration - view and change network adapter settings'
        $link.Save()
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
        Write-LogMessage -Message 'Desktop shortcut saved' -Level "INFO"
        return $true
    } catch {
        Write-LogMessage -Message "Could not save the desktop shortcut: $($_.Exception.Message)" -Level "WARN"
        return $false
    }
}

function Remove-DesktopShortcut {
    param ([string]$ShortcutPath = (Get-DesktopShortcutPath))
    try {
        if (Test-Path -LiteralPath $ShortcutPath) { Remove-Item -LiteralPath $ShortcutPath -Force -ErrorAction Stop }
        Write-LogMessage -Message 'Desktop shortcut removed' -Level "INFO"
        return $true
    } catch {
        Write-LogMessage -Message "Could not remove the desktop shortcut: $($_.Exception.Message)" -Level "WARN"
        return $false
    }
}

function Start-NetworkConsoleWindow {
    <# .SYNOPSIS
        Starts the script again in a visible console window, for the console menu or the startup
        question, when this process has none (the desktop shortcut starts it without one).
    #>
    param ([ValidateSet('', 'CLI')][string]$StartupMode = '')
    $argumentLine = '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $script:ApplicationPath
    if ($StartupMode) { $argumentLine += " -StartupMode $StartupMode" }
    Write-LogMessage -Message 'Opening a console window for the console menu' -Level "INFO"
    try {
        Start-Process -FilePath 'cmd.exe' -ArgumentList ('/c start "Network Configuration" "{0}" {1}' -f (Get-PowerShellHostPath), $argumentLine) -WindowStyle Hidden -ErrorAction Stop
    } catch {
        Write-LogMessage -Message "Could not open a console window: $($_.Exception.Message)" -Level "ERROR"
    }
}

function Get-DesktopShortcutAction {
    <# .SYNOPSIS
        What the shortcut command offers for a shortcut state: Label (menu text), Action (Create,
        Update or Remove) and Done (the message afterwards). Pure function.
    #>
    param ([string]$State)
    switch ($State) {
        'Current' { return [pscustomobject]@{ Label = 'Remove desktop shortcut'; Action = 'Remove'; Done = 'Desktop shortcut removed.' } }
        'Missing' { return [pscustomobject]@{ Label = 'Add desktop shortcut'; Action = 'Create'; Done = 'Desktop shortcut added.' } }
        'Outdated' { return [pscustomobject]@{ Label = 'Update desktop shortcut'; Action = 'Update'; Done = 'Desktop shortcut updated. It starts without a console window now.' } }
        default { return [pscustomobject]@{ Label = 'Update desktop shortcut'; Action = 'Update'; Done = 'Desktop shortcut updated. It opens this copy now.' } }
    }
}

function Invoke-DesktopShortcutAction {
    <# .SYNOPSIS
        Runs the shortcut command for the current state. Returns the message for the user.
    #>
    $action = Get-DesktopShortcutAction -State (Get-DesktopShortcutStatus)
    $ok = if ($action.Action -eq 'Remove') { Remove-DesktopShortcut } else { Set-DesktopShortcut }
    if ($ok) { return $action.Done }
    return 'The desktop shortcut could not be changed. The log has the details.'
}

function Test-NetworkFirstRun {
    <# .SYNOPSIS
        A first launch: no logging choice and no preferences saved yet. Users of earlier versions
        have a logging choice, so they do not see the first launch setup.
    #>
    return (-not (Test-Path -LiteralPath $script:ConsentPath) -and -not (Test-Path -LiteralPath $script:PreferencesPath))
}

function Get-FirstRunAdapterChoices {
    <# .SYNOPSIS
        Adapters for the first launch setup, connected ones first. Name and Text for each.
    #>
    $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Disabled' } |
        Sort-Object @{ Expression = { $_.Status -ne 'Up' } }, Name)
    foreach ($adapter in $adapters) {
        $state = if ($adapter.Status -eq 'Up') { 'connected' } else { 'not connected' }
        [pscustomobject]@{ Name = $adapter.Name; Text = "$($adapter.Name)  ($state, $($adapter.InterfaceDescription))" }
    }
}

function Save-FirstRunChoices {
    <# .SYNOPSIS
        Saves the first launch choices. Returns notes for anything that could not be saved.
    #>
    param (
        [Parameter(Mandatory=$true)][bool]$Logging,
        [ValidateSet('Prompt', 'GUI', 'CLI')][string]$PreferredMode = 'Prompt',
        [ValidateSet('Modern', 'Classic')][string]$Theme = 'Modern',
        [bool]$FluentStyle = $true,
        [string]$InterfaceName,
        [bool]$DesktopShortcut = $false
    )
    $notes = @()
    Set-LoggingConsent -Enabled $Logging
    try {
        Set-NetworkPreference -Name PreferredMode -Value $PreferredMode
        Set-NetworkPreference -Name Theme -Value $Theme
        Set-NetworkPreference -Name FluentStyle -Value $FluentStyle
    } catch { $notes += "The preferences could not be saved: $($_.Exception.Message)" }
    if ($InterfaceName) { Save-SelectedInterface -InterfaceName $InterfaceName }
    if ($DesktopShortcut -and -not (Set-DesktopShortcut)) { $notes += 'The desktop shortcut could not be added.' }
    Write-LogMessage -Message "First launch setup finished (start: $PreferredMode, look: $Theme)" -Level "INFO"
    return $notes
}

function Invoke-FirstRunConsole {
    <# .SYNOPSIS
        The first launch setup in the console.
    #>
    Write-Host ""
    Write-Host "  Welcome to Network Configuration $script:ScriptVersion" -ForegroundColor Cyan
    Write-Host "  First a few choices. You can change all of them later." -ForegroundColor Gray
    Write-Host ""
    Write-Host "  1/4  Logging" -ForegroundColor White
    Write-Host "       Records actions and errors, with IP addresses partly hidden (192.168.1.xxx)." -ForegroundColor Gray
    Write-Host "       Stays on this PC. Nothing goes online unless you ask (vendor lookup, update check," -ForegroundColor Gray
    Write-Host "       installing PowerShell 7 for the Windows 11 style)." -ForegroundColor Gray
    Write-Host "       Change it or read more later under P (Privacy)." -ForegroundColor DarkGray
    $logging = Read-YesNo -Prompt "       Keep a log on this PC?" -Default $false
    Write-Host ""
    Write-Host "  2/4  When the script starts" -ForegroundColor White
    Write-Host "       [1] Ask: GUI or CLI   [2] Always the GUI   [3] Always the CLI" -ForegroundColor Gray
    $answer = (Read-Host "       Choose 1, 2 or 3 (Enter = 1)").Trim()
    $mode = switch ($answer) { '2' { 'GUI' } '3' { 'CLI' } default { 'Prompt' } }
    Write-Host ""
    Write-Host "  3/4  Adapter to start with" -ForegroundColor White
    $choices = @(Get-FirstRunAdapterChoices)
    $interfaceName = $null
    if ($choices.Count) {
        for ($i = 0; $i -lt $choices.Count; $i++) { Write-Host ("       [{0}] {1}" -f ($i + 1), $choices[$i].Text) -ForegroundColor Gray }
        $answer = (Read-Host "       Number (Enter = 1)").Trim()
        $number = 1
        if ($answer -and (-not [int]::TryParse($answer, [ref]$number) -or $number -lt 1 -or $number -gt $choices.Count)) { $number = 1 }
        $interfaceName = $choices[$number - 1].Name
    } else {
        Write-Host "       No adapters found. Choose one later with option 6." -ForegroundColor Yellow
    }
    Write-Host ""
    Write-Host "  4/4  Desktop shortcut" -ForegroundColor White
    $shortcut = Read-YesNo -Prompt "       Add a shortcut to the desktop?" -Default $false
    $notes = @(Save-FirstRunChoices -Logging $logging -PreferredMode $mode -InterfaceName $interfaceName -DesktopShortcut $shortcut)
    foreach ($note in $notes) { Write-Host "  [WARN] $note" -ForegroundColor Yellow }
    Write-Host ""
    Write-Host "  [OK] All set." -ForegroundColor Green
}

#endregion

#region Shared Window Logic (used by the Windows Forms and Windows 11 style windows)

# Network work runs on a background runner: a runspace with this script loaded as a library. The
# window keeps painting and responding while it waits; questions to the user stay on the window's
# thread. Without a runner (tests) the same work runs inline. Console output written by the
# existing functions (Write-Host) is captured and shown in the window's activity list.

function Show-GuiMessage {
    <#
    .SYNOPSIS
        Shows a message in the active window style. Returns OK, Yes, No or Cancel.
    .PARAMETER YesText
        Label for the first button in the Windows 11 style, such as 'Apply'.
    #>
    param (
        [Parameter(Mandatory=$true)][string]$Message,
        [string]$Title = 'Network Configuration',
        [ValidateSet('OK', 'OKCancel', 'YesNo', 'YesNoCancel')][string]$Buttons = 'OK',
        [ValidateSet('None', 'Information', 'Warning', 'Error', 'Question')][string]$Icon = 'Information',
        [ValidateSet('First', 'Second')][string]$DefaultButton = 'First',
        [string]$YesText,
        [string]$NoText
    )
    if ($script:GuiFlavor -eq 'Fluent') {
        try { return (Show-FluentMessage @PSBoundParameters) }
        catch { Write-LogMessage -Message "Windows 11 style message failed; using a message box: $($_.Exception.Message)" -Level "DEBUG" }
    }
    Add-Type -AssemblyName System.Windows.Forms
    $default = if ($DefaultButton -eq 'Second') { 'Button2' } else { 'Button1' }
    # Message boxes cannot relabel buttons, so explain custom choices in the text.
    if ($Buttons -ne 'OK' -and ($YesText -or $NoText)) {
        $legend = @()
        if ($YesText) { $legend += "$(if ($Buttons -eq 'OKCancel') { 'OK' } else { 'Yes' }) = $YesText" }
        if ($NoText -and $Buttons -ne 'OKCancel') { $legend += "No = $NoText" }
        $Message = "$Message`n`n" + ($legend -join '   |   ')
    }
    $owner = $script:WinFormsMainWindow
    if ($owner -and -not $owner.IsDisposed) {
        return [string][System.Windows.Forms.MessageBox]::Show($owner, $Message, $Title, $Buttons, $Icon, $default)
    }
    return [string][System.Windows.Forms.MessageBox]::Show($Message, $Title, $Buttons, $Icon, $default)
}

#region Background runner

function New-GuiRunnerInstance {
    <# .SYNOPSIS
        A runspace that starts loading this script's functions. Returns at once; Invoke-GuiRunner
        waits for the loader the first time it uses the runner. Throws when no runspace can be made.
    #>
    $sessionState = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    try { $sessionState.ExecutionPolicy = [Microsoft.PowerShell.ExecutionPolicy]::Bypass } catch { $null = $_ }
    $runspace = [runspacefactory]::CreateRunspace($sessionState)
    $runspace.Open()
    $loader = [PowerShell]::Create()
    $loader.Runspace = $runspace
    [void]$loader.AddScript('param($Path) $NetworkConfigLibraryMode = $true; . $Path').AddArgument($script:ApplicationPath)
    return @{ Runspace = $runspace; Loader = $loader; Pending = $loader.BeginInvoke(); Ready = $false; InUse = $false; Stopped = $false }
}

function Start-GuiRunner {
    <# .SYNOPSIS
        Starts loading the background runner. Returns at once; the first Invoke-GuiRunner waits for it.
    #>
    if ($script:GuiRunnerMode -eq 'Inline' -or $script:GuiRunner) { return }
    if (-not $script:ApplicationPath -or -not (Test-Path -LiteralPath $script:ApplicationPath)) { return }
    try {
        $script:GuiRunner = New-GuiRunnerInstance
    } catch {
        Write-LogMessage -Message "Background runner unavailable; window work runs inline: $($_.Exception.Message)" -Level "WARN"
        $script:GuiRunner = $null
    }
}

function Close-GuiRunnerInstance {
    <# .SYNOPSIS
        Disposes one runner, and takes a spare out of the spares. Returns nothing.
    #>
    param ($Runner)
    if (-not $Runner) { return }
    $Runner.Stopped = $true
    if ($script:GuiRunnerSpares) { $script:GuiRunnerSpares = [object[]]@($script:GuiRunnerSpares | Where-Object { $_ -ne $Runner }) }
    try {
        if ($Runner.Loader) { $Runner.Loader.Dispose() }
        $Runner.Runspace.Dispose()
    } catch {
        Write-LogMessage -Message "Background runner cleanup failed: $($_.Exception.Message)" -Level "DEBUG"
    }
}

function Get-GuiFreeRunner {
    <# .SYNOPSIS
        The runner for new work: the main one, or a spare when the main one is busy. A spare is
        loaded when none is free. $null when none can be made (the work then runs inline).
    #>
    $runner = $script:GuiRunner
    if (-not $runner -or -not $runner.InUse) { return $runner }
    # Every request comes from the window's thread, so a runner in use belongs to an outer request
    # that can only finish after this one returns: waiting for it would never end.
    if ($script:GuiRunnerSpares) {
        foreach ($spare in $script:GuiRunnerSpares) { if (-not $spare.InUse -and -not $spare.Stopped) { return $spare } }
    }
    try {
        $spare = New-GuiRunnerInstance
        $script:GuiRunnerSpares = [object[]]@($script:GuiRunnerSpares | Where-Object { $_ }) + [object[]]@(, $spare)
        Write-LogMessage -Message "Background runner busy; another one is loaded ($(@($script:GuiRunnerSpares).Count) spare)" -Level "DEBUG"
        return $spare
    } catch {
        Write-LogMessage -Message "No spare background runner: $($_.Exception.Message)" -Level "DEBUG"
        return $null
    }
}

function Stop-GuiRunner {
    # Runners left behind by a timeout close without waiting for their stuck work.
    # No @() here: Windows PowerShell 5.1 cannot wrap a generic list that holds hashtables.
    if ($script:GuiAbandonedRunners) {
        foreach ($stuck in $script:GuiAbandonedRunners) {
            try { [void]$stuck.Runspace.CloseAsync() } catch { Write-LogMessage -Message "Stuck runner cleanup failed: $($_.Exception.Message)" -Level "DEBUG" }
        }
    }
    $script:GuiAbandonedRunners = $null
    if ($script:GuiRunnerSpares) {
        foreach ($spare in [object[]]$script:GuiRunnerSpares) { Close-GuiRunnerInstance -Runner $spare }
    }
    $script:GuiRunnerSpares = $null
    $runner = $script:GuiRunner
    $script:GuiRunner = $null
    Close-GuiRunnerInstance -Runner $runner
}

function Wait-GuiAsyncResult {
    <# .SYNOPSIS
        Waits for background work while the window keeps handling input and painting. OnPoll runs
        about every 30 ms while it waits. With TimeoutMs it stops waiting after that time; the
        caller sees from AsyncResult.IsCompleted whether the work finished. Returns nothing.
    #>
    param ([Parameter(Mandatory=$true)][System.IAsyncResult]$AsyncResult, [scriptblock]$OnPoll, [int]$TimeoutMs = 0)
    if ($AsyncResult.IsCompleted) { return }
    $deadline = if ($TimeoutMs -gt 0) { [DateTime]::UtcNow.AddMilliseconds($TimeoutMs) } else { [DateTime]::MaxValue }
    if ($script:GuiFlavor -eq 'Fluent') {
        $frame = New-Object System.Windows.Threading.DispatcherFrame
        $poll = New-Object System.Windows.Threading.DispatcherTimer
        $poll.Interval = [TimeSpan]::FromMilliseconds(30)
        $poll.Add_Tick({
            if ($OnPoll) { try { & $OnPoll } catch { Write-LogMessage -Message "Progress update failed: $($_.Exception.Message)" -Level "DEBUG" } }
            if ($AsyncResult.IsCompleted -or [DateTime]::UtcNow -gt $deadline) { $poll.Stop(); $frame.Continue = $false }
        }.GetNewClosure())
        $poll.Start()
        try { [System.Windows.Threading.Dispatcher]::PushFrame($frame) } finally { $poll.Stop() }
    } elseif ($script:GuiFlavor -eq 'WinForms') {
        while (-not $AsyncResult.AsyncWaitHandle.WaitOne(25) -and [DateTime]::UtcNow -lt $deadline) {
            [System.Windows.Forms.Application]::DoEvents()
            if ($OnPoll) { try { & $OnPoll } catch { Write-LogMessage -Message "Progress update failed: $($_.Exception.Message)" -Level "DEBUG" } }
        }
    } elseif ($TimeoutMs -gt 0) {
        [void]$AsyncResult.AsyncWaitHandle.WaitOne($TimeoutMs)
    } else {
        [void]$AsyncResult.AsyncWaitHandle.WaitOne()
    }
}

function Test-GuiBusy {
    return ([int]$script:GuiRunnerDepth -gt 0)
}

function Update-GuiBusyState {
    if ($script:GuiBusyChanged) {
        try { & $script:GuiBusyChanged (Test-GuiBusy) }
        catch { Write-LogMessage -Message "Busy indicator failed: $($_.Exception.Message)" -Level "DEBUG" }
    }
}

function Invoke-GuiRunner {
    <#
    .SYNOPSIS
        Runs a script block on the background runner. The script block only sees what -ArgumentList gives it.
        Terminating errors reach the caller.
    .PARAMETER CaptureHost
        Return Output and Lines (the console output as window lines) instead of the output alone.
    .PARAMETER OnLines
        Called with new window lines while the work runs, so results appear as they come. Implies
        CaptureHost.
    .PARAMETER Background
        Quiet work, such as an automatic refresh: the window does not show itself as busy.
    .PARAMETER Skip
        Asked once the runner is free. When it returns $true the work is not started and nothing is
        returned: a newer request replaced it while it waited, such as details of another adapter.
    .PARAMETER TimeoutSeconds
        For reads that Windows normally answers at once, such as the adapter list: when the work
        takes longer, it is stopped and a TimeoutException is thrown, so the window does not stay
        busy while Windows hangs (a broken WMI repository can do that). The stuck runner is left
        behind and later work gets a new one.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'The runner runspace reports state through its own globals.')]
    param (
        [Parameter(Mandatory=$true)][scriptblock]$ScriptBlock,
        [object[]]$ArgumentList = @(),
        [switch]$CaptureHost,
        [scriptblock]$OnLines,
        [switch]$Background,
        [scriptblock]$Skip,
        [int]$TimeoutSeconds = 0
    )
    if ($OnLines) { $CaptureHost = [switch]$true }
    $runner = if ($script:GuiRunnerMode -eq 'Inline') { $null } else { Get-GuiFreeRunner }
    if (-not $runner) {
        $inlineResult = Invoke-GuiInline -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -CaptureHost:$CaptureHost
        if ($OnLines -and @($inlineResult.Lines).Count) { & $OnLines @($inlineResult.Lines) }
        return $inlineResult
    }

    if (-not $Background) {
        $script:GuiRunnerDepth = [int]$script:GuiRunnerDepth + 1
        Update-GuiBusyState
    }
    $worker = $null
    $claimed = $false
    $abandoned = $false
    try {
        if (-not $runner.Ready) {
            Wait-GuiAsyncResult -AsyncResult $runner.Pending
            if (-not $script:GuiRunner -or $runner.Stopped) { return (Invoke-GuiInline -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -CaptureHost:$CaptureHost) }
            if (-not $runner.Ready) {
                try {
                    [void]$runner.Loader.EndInvoke($runner.Pending)
                    if ($runner.Loader.HadErrors -and $runner.Loader.Streams.Error.Count) { throw $runner.Loader.Streams.Error[0] }
                    $runner.Ready = $true
                    $runner.Loader.Dispose()
                    $runner.Loader = $null
                    Write-LogMessage -Message 'Background runner ready' -Level "DEBUG"
                    # A click while a read runs needs a second runner (see Get-GuiFreeRunner):
                    # load one now, so it is ready by then.
                    if ($runner -eq $script:GuiRunner -and -not $script:GuiRunnerSpares) {
                        try { $script:GuiRunnerSpares = [object[]]@(, (New-GuiRunnerInstance)) }
                        catch { Write-LogMessage -Message "No spare background runner: $($_.Exception.Message)" -Level "DEBUG" }
                    }
                } catch {
                    Write-LogMessage -Message "Background runner failed to load; window work runs inline: $($_.Exception.Message)" -Level "WARN"
                    if ($runner -eq $script:GuiRunner) { Stop-GuiRunner } else { Close-GuiRunnerInstance -Runner $runner }
                    return (Invoke-GuiInline -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -CaptureHost:$CaptureHost)
                }
            }
        }
        # A runner runs one pipeline at a time. Get-GuiFreeRunner chose a free one, but the wait
        # for its loader let other requests run.
        if ($runner.InUse) {
            $runner = Get-GuiFreeRunner
            if (-not $runner) { return (Invoke-GuiInline -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -CaptureHost:$CaptureHost) }
            if (-not $runner.Ready) {
                Wait-GuiAsyncResult -AsyncResult $runner.Pending
                [void]$runner.Loader.EndInvoke($runner.Pending)
                $runner.Ready = $true
                $runner.Loader.Dispose()
                $runner.Loader = $null
            }
        }
        if ($Skip -and (& $Skip)) { return }
        $runner.InUse = $true
        $claimed = $true
        $worker = [PowerShell]::Create()
        $worker.Runspace = $runner.Runspace
        # The worker reports a terminating error through a variable; EndInvoke does not rethrow it.
        [void]$worker.AddScript({
            param([string]$Code, [object[]]$Arguments, [bool]$Consent, [hashtable]$VendorCache)
            $global:NetworkRunnerError = $null
            $global:LoggingConsent = $Consent
            $global:PseudonymizeData = $true
            if ($VendorCache) { $global:MACVendorCache = $VendorCache }
            try { & ([scriptblock]::Create($Code)) @Arguments }
            catch { $global:NetworkRunnerError = $_ }
        }.ToString()).AddArgument($ScriptBlock.ToString()).AddArgument([object[]]$ArgumentList).AddArgument([bool]$script:LoggingConsent).AddArgument($script:MACVendorCache)
        $pending = $worker.BeginInvoke()
        # Hand over finished lines while the work runs. A line ends at a record without -NoNewline,
        # so a batch never splits one.
        $runnerStream = @{ Taken = 0; Lines = New-Object System.Collections.Generic.List[object] }
        $runnerFlush = {
            param([bool]$Final)
            $info = $worker.Streams.Information
            $end = $info.Count
            if (-not $Final) {
                while ($end -gt $runnerStream.Taken) {
                    $data = $info[$end - 1].MessageData
                    if ($data -is [System.Management.Automation.HostInformationMessage] -and $data.NoNewLine) { $end-- } else { break }
                }
            }
            if ($end -le $runnerStream.Taken) { return }
            $batch = @(for ($i = $runnerStream.Taken; $i -lt $end; $i++) { $info[$i] })
            $runnerStream.Taken = $end
            $newLines = @(ConvertTo-GuiOutputLines -Records $batch)
            if ($newLines.Count) {
                $runnerStream.Lines.AddRange([object[]]$newLines)
                if ($OnLines) { & $OnLines $newLines }
            }
        }
        $waitMs = [Math]::Max(0, $TimeoutSeconds) * 1000
        if ($OnLines) { Wait-GuiAsyncResult -AsyncResult $pending -OnPoll { & $runnerFlush $false } -TimeoutMs $waitMs }
        else { Wait-GuiAsyncResult -AsyncResult $pending -TimeoutMs $waitMs }
        if (-not $pending.IsCompleted) {
            # Windows did not answer: stop waiting, leave this runner to its stuck pipeline and
            # give later work a new one.
            $abandoned = $true
            Write-LogMessage -Message "Background task did not finish within $TimeoutSeconds seconds; a new runner takes over" -Level "WARN"
            try { [void]$worker.BeginStop($null, $null) } catch { Write-LogMessage -Message "Could not stop the background task: $($_.Exception.Message)" -Level "DEBUG" }
            if (-not $script:GuiAbandonedRunners) { $script:GuiAbandonedRunners = New-Object System.Collections.Generic.List[object] }
            $script:GuiAbandonedRunners.Add(@{ Runspace = $runner.Runspace; Worker = $worker })
            if ($script:GuiRunner -eq $runner) { $script:GuiRunner = $null; Start-GuiRunner }
            elseif ($script:GuiRunnerSpares) { $script:GuiRunnerSpares = [object[]]@($script:GuiRunnerSpares | Where-Object { $_ -ne $runner }) }
            throw (New-Object System.TimeoutException("Windows did not answer within $TimeoutSeconds seconds."))
        }
        try { $output = $worker.EndInvoke($pending) }
        catch {
            $inner = $_.Exception
            while ($inner.InnerException -and $inner -is [System.Management.Automation.MethodInvocationException]) { $inner = $inner.InnerException }
            throw $inner
        }
        if ($CaptureHost) { & $runnerFlush $true }
        $errorRecords = @()
        foreach ($record in $worker.Streams.Error) {
            Write-LogMessage -Message "Background task: $record" -Level "DEBUG"
            if ($CaptureHost) { $errorRecords += "[ERROR] $record" }
        }
        if ($errorRecords.Count) {
            $errorLines = @(ConvertTo-GuiOutputLines -Records $errorRecords)
            $runnerStream.Lines.AddRange([object[]]$errorLines)
            if ($OnLines) { & $OnLines $errorLines }
        }
        $failure = $runner.Runspace.SessionStateProxy.GetVariable('NetworkRunnerError')
        if ($failure) { throw $failure.Exception }
        if ($CaptureHost) {
            return [pscustomobject]@{ Output = @($output); Lines = $runnerStream.Lines.ToArray() }
        }
        foreach ($item in $output) { $item }
    } finally {
        # A stopped pipeline that is still stuck would block Dispose; Stop-GuiRunner closes it.
        if ($worker -and -not $abandoned) { $worker.Dispose() }
        if ($claimed) { $runner.InUse = $false }
        if (-not $Background) {
            $script:GuiRunnerDepth = [Math]::Max(0, [int]$script:GuiRunnerDepth - 1)
            Update-GuiBusyState
        }
    }
}

function Invoke-GuiInline {
    <# .SYNOPSIS
        Invoke-GuiRunner without a runner: runs on this thread, with the same results.
    #>
    param ([scriptblock]$ScriptBlock, [object[]]$ArgumentList = @(), [switch]$CaptureHost)
    if (-not $CaptureHost) { return (& $ScriptBlock @ArgumentList) }
    $all = @(& { & $ScriptBlock @ArgumentList } 6>&1)
    $records = @($all | Where-Object { $_ -is [System.Management.Automation.InformationRecord] })
    $output = @($all | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] })
    return [pscustomobject]@{ Output = $output; Lines = @(ConvertTo-GuiOutputLines -Records $records) }
}

#endregion

#region View model (pure functions)

function Get-GuiLineKind {
    <#
    .SYNOPSIS
        Classifies one line of console output for the window: Error, Warning, Success, Heading,
        Muted or Normal. Text markers win over colors. Pure function.
    #>
    param ([string]$Text, [string[]]$Colors = @())
    if ($Text -match '^\s*(\[(FAIL|FAILED|ERROR|X|CRITICAL)\]|ERROR:|Error:|FAILED\b)' -or $Text -match '\[FAIL\]|\bFAILED$') { return 'Error' }
    if ($Text -match '^\s*(\[(WARN|WARNING|ABORT)\]|Warning:|! )') { return 'Warning' }
    if ($Text -match '^\s*\[(OK|PASS|OPEN)\]|\[PASS\]|\bPASSED$|\[NETWORK OK\]') { return 'Success' }
    $rank = @{ Error = 5; Success = 4; Heading = 3; Normal = 2; Muted = 1 }
    $best = $null
    foreach ($color in $Colors) {
        $kind = switch -Regex ($color) {
            '^(Red|DarkRed)$' { 'Error' }
            '^(Green|DarkGreen)$' { 'Success' }
            '^(Cyan|DarkCyan|Yellow|DarkYellow|Magenta|DarkMagenta)$' { 'Heading' }
            '^(Gray|DarkGray)$' { 'Muted' }
            default { 'Normal' }
        }
        if (-not $best -or $rank[$kind] -gt $rank[$best]) { $best = $kind }
    }
    if ($best) { return $best }
    return 'Normal'
}

function ConvertTo-GuiOutputLines {
    <#
    .SYNOPSIS
        Turns captured Write-Host records into window lines (Text, Kind). Joins -NoNewline pieces,
        follows carriage returns that overwrite a line, and drops repeated blank lines. Pure function.
    #>
    param ([object[]]$Records = @())
    $lines = New-Object System.Collections.Generic.List[object]
    $current = ''
    $colors = New-Object System.Collections.Generic.List[string]
    $emit = {
        $text = $current.TrimEnd()
        $isBlank = [string]::IsNullOrWhiteSpace($text)
        $previousBlank = $lines.Count -eq 0 -or [string]::IsNullOrWhiteSpace($lines[$lines.Count - 1].Text)
        if (-not ($isBlank -and $previousBlank)) {
            $lines.Add([pscustomobject]@{ Text = $text; Kind = $(if ($isBlank) { 'Normal' } else { Get-GuiLineKind -Text $text -Colors $colors.ToArray() }) })
        }
    }
    foreach ($record in $Records) {
        if ($null -eq $record) { continue }
        $data = if ($record -is [System.Management.Automation.InformationRecord]) { $record.MessageData } else { $record }
        $noNewLine = $false
        $color = $null
        if ($data -is [System.Management.Automation.HostInformationMessage]) {
            $text = [string]$data.Message
            $noNewLine = [bool]$data.NoNewLine
            if ($null -ne $data.ForegroundColor) { $color = [string]$data.ForegroundColor }
        } else {
            $text = [string]$data
        }
        $parts = $text -split "`n"
        for ($i = 0; $i -lt $parts.Count; $i++) {
            $part = $parts[$i]
            $carriage = $part.LastIndexOf("`r")
            if ($carriage -ge 0) {
                $part = $part.Substring($carriage + 1)
                $current = ''
                $colors.Clear()
            }
            $current += $part
            if ($color -and $part.Trim()) { $colors.Add($color) }
            if ($i -lt $parts.Count - 1) { . $emit; $current = ''; $colors.Clear() }
        }
        if (-not $noNewLine) { . $emit; $current = ''; $colors.Clear() }
    }
    if ($current) { . $emit }
    while ($lines.Count -gt 0 -and [string]::IsNullOrWhiteSpace($lines[$lines.Count - 1].Text)) { $lines.RemoveAt($lines.Count - 1) }
    while ($lines.Count -gt 0 -and [string]::IsNullOrWhiteSpace($lines[0].Text)) { $lines.RemoveAt(0) }
    return $lines.ToArray()
}

function ConvertTo-SubnetMaskText {
    <# .SYNOPSIS
        Prefix length to dotted mask, such as 24 to 255.255.255.0. Pure function.
    #>
    param ([Parameter(Mandatory=$true)][ValidateRange(0,32)][int]$PrefixLength)
    $mask = [uint64]4294967295 - ([uint64][math]::Pow(2, 32 - $PrefixLength) - 1)
    return (ConvertFrom-IPv4UInt32 -Address $mask)
}

function Format-GuiByteCount {
    <# .SYNOPSIS
        1536 to '1.5 KB'. Pure function.
    #>
    param ($Bytes)
    if ($null -eq $Bytes) { return '-' }
    $value = [double]$Bytes
    $units = @('bytes', 'KB', 'MB', 'GB', 'TB')
    $unit = 0
    while ($value -ge 1024 -and $unit -lt $units.Count - 1) { $value = $value / 1024; $unit++ }
    if ($unit -eq 0) { return ('{0} bytes' -f [long]$value) }
    return ('{0} {1}' -f $value.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture), $units[$unit])
}

function ConvertTo-GuiAdapterRow {
    <#
    .SYNOPSIS
        Builds the display row for one adapter from what Windows reports. Pure function.
    .PARAMETER Addresses
        The adapter's IPv4 addresses (objects with IPAddress, PrefixLength and, from Windows,
        AddressState: Duplicate means another device uses the address and Windows does not).
    .PARAMETER Gateways
        The adapter's default routes (objects with NextHop and RouteMetric).
    .PARAMETER IPv6Addresses
        The adapter's IPv6 addresses. The row keeps the global and unique local ones that are in
        use and not temporary, for Copy IPv6 address.
    #>
    param (
        [Parameter(Mandatory=$true)]$Adapter,
        [object[]]$Addresses = @(),
        [object[]]$Gateways = @(),
        [string[]]$DnsServers = @(),
        $IPInterface,
        [object[]]$IPv6Addresses = @()
    )
    $status = [string]$Adapter.Status
    $state = switch ($status) { 'Up' { 'Up' } 'Disabled' { 'Disabled' } default { 'Down' } }
    $statusText = switch ($status) {
        'Up' { 'Connected' }
        'Disconnected' { 'Not connected' }
        'Disabled' { 'Disabled' }
        default { if ($status) { $status } else { 'Unknown' } }
    }
    $description = [string]$Adapter.InterfaceDescription
    # NdisPhysicalMedium: 8 mobile broadband (WWAN), 10 Bluetooth. Bluetooth and phone tethering
    # adapters report Virtual, so they are checked first.
    $medium = [int]$Adapter.NdisPhysicalMedium
    $kind = if (Test-WirelessAdapter -Adapter $Adapter) { 'Wi-Fi' }
        elseif ($medium -eq 10 -or $description -match 'Bluetooth') { 'Bluetooth' }
        elseif ($medium -eq 8 -or $description -cmatch '\b(Mobile Broadband|WWAN|Cellular|LTE|5G)\b') { 'Mobile broadband' }
        elseif ($description -match 'Remote NDIS|RNDIS|USB Tethering|Apple Mobile Device Ethernet') { 'USB tethering' }
        elseif ($Adapter.Virtual -or $description -match 'Virtual|Hyper-V|VPN|TAP-|Tunnel|Loopback|WAN Miniport|vEthernet|VMware|VirtualBox|WireGuard|Tailscale|ZeroTier|Wintun|OpenVPN|Npcap') { 'Virtual' }
        else { 'Ethernet' }
    $addressList = @($Addresses | Where-Object { $_ -and $_.IPAddress } | Sort-Object { $_.IPAddress -like '169.254.*' }, IPAddress |
        ForEach-Object { '{0}/{1}' -f $_.IPAddress, $_.PrefixLength })
    $isApipa = $addressList.Count -gt 0 -and @($addressList | Where-Object { $_ -notlike '169.254.*' }).Count -eq 0
    $conflicts = @($Addresses | Where-Object { $_ -and $_.IPAddress -and [string]$_.AddressState -eq 'Duplicate' } | ForEach-Object { [string]$_.IPAddress })
    $gateway = @($Gateways | Where-Object { $_ -and $_.NextHop -and $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric |
        ForEach-Object { [string]$_.NextHop } | Select-Object -Unique)
    $dns = @($DnsServers | Where-Object { $_ } | Select-Object -Unique)
    $v6List = @($IPv6Addresses | Where-Object {
            $_ -and $_.IPAddress -and ([string]$_.IPAddress) -notmatch '^(fe[89ab][0-9a-f]:|::1$)' -and
            [string]$_.AddressState -in @('', 'Preferred') -and
            -not ([string]$_.PrefixOrigin -eq 'RouterAdvertisement' -and [string]$_.SuffixOrigin -eq 'Random') } |
        Sort-Object { ([string]$_.IPAddress) -match '^f[cd]' }, IPAddress | ForEach-Object { '{0}/{1}' -f $_.IPAddress, $_.PrefixLength })
    $mode = if (-not $IPInterface) { 'IPv4 off' } elseif ([string]$IPInterface.Dhcp -eq 'Enabled') { 'DHCP' } else { 'Static' }
    $addressText = if ($addressList.Count) { $addressList -join ', ' } else { 'No IPv4 address' }
    $summary = if ($state -ne 'Up') { $statusText } elseif ($conflicts.Count) { "$addressText (address conflict)" } elseif ($isApipa) { "$addressText (no DHCP answer)" } else { $addressText }
    return [pscustomobject]@{
        Name = [string]$Adapter.Name
        Description = $description
        Index = [int]$Adapter.ifIndex
        Guid = [string]$Adapter.InterfaceGuid
        Status = $status
        State = $state
        StatusText = $statusText
        Kind = $kind
        Mode = $mode
        Addresses = $addressList
        AddressText = $addressText
        IsApipa = $isApipa
        Conflicts = $conflicts
        HasConflict = ($state -eq 'Up' -and $conflicts.Count -gt 0)
        Gateway = if ($gateway.Count) { $gateway[0] } else { '' }
        GatewayText = if ($gateway.Count) { $gateway -join ', ' } else { 'None' }
        DnsServers = $dns
        DnsText = if ($dns.Count) { $dns -join ', ' } else { 'None' }
        IPv6Addresses = $v6List
        # An address from a DHCPv6 server: Renew lease renews that lease too.
        IPv6FromDhcp = (@($IPv6Addresses | Where-Object { $_ -and [string]$_.PrefixOrigin -eq 'Dhcp' }).Count -gt 0)
        MacAddress = [string]$Adapter.MacAddress
        LinkSpeed = [string]$Adapter.LinkSpeed
        Mtu = if ($Adapter.MtuSize) { [int]$Adapter.MtuSize } else { $null }
        Summary = $summary
        ModeText = if ($state -eq 'Up') { $mode } else { '' }
    }
}

function Compare-GuiAdapterRows {
    <#
    .SYNOPSIS
        Describes what changed between two adapter lists, as events with Adapter, Text and Kind.
        Pure function.
    #>
    param ([object[]]$Previous = @(), [object[]]$Current = @())
    $before = @{}
    foreach ($row in $Previous) { if ($row) { $before[$row.Name] = $row } }
    $after = @{}
    foreach ($row in $Current) { if ($row) { $after[$row.Name] = $row } }
    $newEvent = { param($Adapter, $Text, $Kind) [pscustomobject]@{ Adapter = $Adapter; Text = $Text; Kind = $Kind } }

    foreach ($name in @($after.Keys | Sort-Object)) {
        $new = $after[$name]
        if (-not $before.ContainsKey($name)) { & $newEvent $name "New adapter: $name ($($new.StatusText))" 'Heading'; continue }
        $old = $before[$name]
        if ($old.Status -ne $new.Status) {
            $kind = if ($new.State -eq 'Up') { 'Success' } else { 'Warning' }
            & $newEvent $name "${name}: $($old.StatusText) -> $($new.StatusText)" $kind
        }
        if ($old.Mode -ne $new.Mode -and $new.State -eq 'Up' -and $old.State -eq 'Up') {
            & $newEvent $name "${name}: $($old.Mode) -> $($new.Mode)" 'Heading'
        }
        if (($old.Addresses -join ',') -ne ($new.Addresses -join ',')) {
            $kind = if ($new.IsApipa) { 'Warning' } elseif ($new.Addresses.Count) { 'Success' } else { 'Warning' }
            $text = if ($new.IsApipa) { "${name}: IPv4 $($old.AddressText) -> $($new.AddressText) (no DHCP answer)" }
                else { "${name}: IPv4 $($old.AddressText) -> $($new.AddressText)" }
            & $newEvent $name $text $kind
        }
        foreach ($address in @($new.Conflicts | Where-Object { $_ -notin @($old.Conflicts) })) {
            & $newEvent $name "${name}: another device uses $address (address conflict); Windows does not use it" 'Error'
        }
        if ($old.GatewayText -ne $new.GatewayText) { & $newEvent $name "${name}: gateway $($old.GatewayText) -> $($new.GatewayText)" 'Normal' }
        if ($old.DnsText -ne $new.DnsText) { & $newEvent $name "${name}: DNS $($old.DnsText) -> $($new.DnsText)" 'Normal' }
    }
    foreach ($name in @($before.Keys | Sort-Object)) {
        if (-not $after.ContainsKey($name)) { & $newEvent $name "Adapter removed: $name" 'Warning' }
    }
}

function Test-GuiStaticInput {
    <#
    .SYNOPSIS
        Checks static IPv4 settings as Set-StaticIP will. Returns Errors (field to message), Warnings
        (to confirm before applying) and Values (normalized). Pure function apart from the validators.
    #>
    param (
        [string]$IPAddress,
        [string]$SubnetMask,
        [string]$Gateway,
        [string]$PrimaryDNS,
        [string]$SecondaryDNS
    )
    $errors = [ordered]@{}
    $warnings = @()
    $values = @{
        IPAddress = ([string]$IPAddress).Trim()
        SubnetMask = ([string]$SubnetMask).Trim()
        Gateway = ([string]$Gateway).Trim()
        PrimaryDNS = ([string]$PrimaryDNS).Trim()
        SecondaryDNS = ([string]$SecondaryDNS).Trim()
    }
    if (-not $values.IPAddress) { $errors.IPAddress = 'Enter an IPv4 address.' }
    elseif (-not (Test-ValidIPAddress -IPAddress $values.IPAddress)) { $errors.IPAddress = 'This is not a usable IPv4 address.' }
    if (-not $values.SubnetMask) { $errors.SubnetMask = 'Enter a subnet mask or prefix length.' }
    elseif (-not (Test-ValidSubnetMask -SubnetInput $values.SubnetMask)) { $errors.SubnetMask = 'Use a mask such as 255.255.255.0 or a prefix such as 24.' }
    if ($values.Gateway -and -not (Test-ValidIPAddress -IPAddress $values.Gateway)) { $errors.Gateway = 'This is not a usable IPv4 address.' }
    if (-not $values.PrimaryDNS) { $errors.PrimaryDNS = 'Enter a DNS server.' }
    elseif (-not (Test-ValidDNSServer -DNSServer $values.PrimaryDNS)) { $errors.PrimaryDNS = 'This is not a usable IPv4 address.' }
    if ($values.SecondaryDNS -and -not (Test-ValidDNSServer -DNSServer $values.SecondaryDNS)) { $errors.SecondaryDNS = 'This is not a usable IPv4 address.' }

    if (-not $errors.Contains('IPAddress') -and -not $errors.Contains('SubnetMask')) {
        $prefix = Get-PrefixLength -SubnetInput $values.SubnetMask
        $values.PrefixLength = $prefix
        $ip = Get-IPv4NetworkDetails -IPAddress $values.IPAddress -PrefixLength $prefix
        if ($prefix -lt 31 -and $ip.IPValue -eq $ip.NetworkValue) { $errors.IPAddress = "This is the network address of $($ip.NetworkAddress)/$prefix." }
        elseif ($prefix -lt 31 -and $ip.IPValue -eq $ip.BroadcastValue) { $errors.IPAddress = "This is the broadcast address of $($ip.NetworkAddress)/$prefix." }
        if ($values.Gateway -and -not $errors.Contains('Gateway')) {
            $gw = Get-IPv4NetworkDetails -IPAddress $values.Gateway -PrefixLength $prefix
            if ($values.Gateway -eq $values.IPAddress) { $errors.Gateway = 'The gateway cannot be this computer''s own address.' }
            elseif ($gw.NetworkValue -ne $ip.NetworkValue) { $errors.Gateway = "The gateway must be in $($ip.NetworkAddress)/$prefix." }
            elseif ($prefix -lt 31 -and $gw.IPValue -in @($ip.NetworkValue, $ip.BroadcastValue)) { $errors.Gateway = 'The gateway cannot be the network or broadcast address.' }
        }
        $octets = $values.IPAddress -split '\.'
        if (-not $errors.Contains('IPAddress') -and $octets[3] -eq '1' -and $values.Gateway -and $values.Gateway -ne (($octets[0..2] -join '.') + '.1')) {
            $warnings += "$($values.IPAddress) ends in .1, which is usually the router, while the gateway is $($values.Gateway)."
        }
    }
    return [pscustomobject]@{ Errors = $errors; Warnings = $warnings; Values = $values; IsValid = ($errors.Count -eq 0) }
}

function Get-GuiAdapterSummary {
    <# .SYNOPSIS
        One line for the window header, such as '3 adapters, 2 connected'. Pure function.
    #>
    param ([object[]]$Rows = @())
    $rows = @($Rows | Where-Object { $_ })
    $connected = @($rows | Where-Object { $_.State -eq 'Up' }).Count
    $noun = if ($rows.Count -eq 1) { 'adapter' } else { 'adapters' }
    return "$($rows.Count) $noun, $connected connected"
}

function Get-GuiEmptyListText {
    <#
    .SYNOPSIS
        What the adapter list (List) and the details (Details) say when the list shows no adapter,
        or $null when it shows some. Rows is $null until the adapters were read once; LoadError is
        why reading them failed. Pure function.
    #>
    param ($Rows, [int]$VisibleCount = 0, [string]$LoadError)
    if ($null -eq $Rows) {
        if ($LoadError) {
            return [pscustomobject]@{ List = 'The network adapters could not be read.'
                Details = "Windows did not list the network adapters: $LoadError`n`nRefresh (F5) tries again. If it keeps failing, run Get-NetAdapter in PowerShell as administrator to see what Windows reports, or switch to the console menu." }
        }
        return [pscustomobject]@{ List = 'Reading the network adapters'; Details = 'Reading the network adapters' }
    }
    if (-not @($Rows | Where-Object { $_ }).Count) {
        return [pscustomobject]@{ List = 'No network adapters found.'
            Details = "Windows reports no network adapters. Check Device Manager for a network card without a driver, or one that is turned off in the BIOS. Refresh (F5) reads them again." }
    }
    if ($VisibleCount -le 0) {
        return [pscustomobject]@{ List = 'No connected adapters. Turn off "Connected only" to see all.'; Details = 'Select an adapter to see its settings.' }
    }
    return $null
}

function Get-GuiDetailKey {
    <# .SYNOPSIS
        What the details of an adapter row depend on, as one string: when it changes, the details
        are read again. Pure function.
    #>
    param ($Row)
    if (-not $Row) { return '' }
    return (@($Row.Name, $Row.Status, $Row.Mode, (@($Row.Addresses) -join ','), (@($Row.Conflicts) -join ','), $Row.GatewayText,
        $Row.DnsText, $Row.MacAddress, $Row.LinkSpeed, $Row.Description, $Row.Index) -join '|')
}

function ConvertTo-GuiAdapterDetails {
    <#
    .SYNOPSIS
        The details of one adapter as sections (Title, Rows of Label, Value, Kind). The row alone
        is enough for most of them, so the window shows those at once, with Pending set while
        Get-GuiAdapterDetails reads the rest. Pure function.
    .PARAMETER Extra
        What only Windows can tell: Vendor, NetworkName, NetworkCategory (Public, Private,
        DomainAuthenticated), Connectivity (Windows' own check: Internet, LocalNetwork, Subnet,
        NoTraffic), Lease (Server, Obtained, Expires), Wlan (ConvertFrom-NetshWlanInterfaces;
        $null when not connected; Unavailable with Message and Hint when Windows did not say),
        WlanDriver (ConvertFrom-NetshWlanDrivers), Stats (ReceivedBytes, SentBytes, Errors) and
        IPv6 (ConvertTo-IPv6AdapterInfo).
    #>
    param ([Parameter(Mandatory=$true)]$Row, [hashtable]$Extra = @{}, [switch]$Pending)
    $item = { param($Label, $Value, $Kind = 'Normal') [pscustomobject]@{ Label = $Label; Value = [string]$Value; Kind = $Kind } }
    $up = $Row.State -eq 'Up'
    $sections = New-Object System.Collections.Generic.List[object]

    $statusKind = if ($up) { 'Success' } elseif ($Row.State -eq 'Disabled') { 'Muted' } else { 'Warning' }
    $mac = [string]$Row.MacAddress
    if ($mac -and $Extra.Vendor) { $mac = "$mac ($($Extra.Vendor))" }
    $general = @(
        (& $item 'Status' $Row.StatusText $statusKind),
        (& $item 'Type' $Row.Kind),
        (& $item 'Description' $Row.Description),
        $(if ($mac) { & $item 'MAC address' $mac } else { & $item 'MAC address' 'None' 'Muted' })
    )
    if ($up -and $Row.LinkSpeed) { $general += & $item 'Link speed' $Row.LinkSpeed }
    if ($Row.Mtu) { $general += & $item 'MTU' "$($Row.Mtu) bytes" }
    $general += & $item 'Interface index' $Row.Index
    if ($up -and $Extra.NetworkName) { $general += & $item 'Network' $Extra.NetworkName }
    if ($up -and $Extra.NetworkCategory) {
        $category = switch ([string]$Extra.NetworkCategory) { 'DomainAuthenticated' { 'Domain' } default { [string]$Extra.NetworkCategory } }
        $general += & $item 'Network category' $category
    }
    if ($up -and $Extra.Connectivity) {
        $connectivity = switch ([string]$Extra.Connectivity) {
            'Internet' { @('Internet', 'Success') }
            'LocalNetwork' { @('Local network only (no internet)', 'Warning') }
            'Subnet' { @('Own subnet only (no internet)', 'Warning') }
            'NoTraffic' { @('No traffic', 'Warning') }
            default { @([string]$Extra.Connectivity, 'Normal') }
        }
        $general += & $item 'IPv4 connectivity' $connectivity[0] $connectivity[1]
    }
    $sections.Add([pscustomobject]@{ Title = 'Adapter'; Rows = $general })

    $ipv4 = @((& $item 'Configuration' $(if ($Row.Mode -eq 'DHCP') { 'Automatic (DHCP)' } elseif ($Row.Mode -eq 'Static') { 'Manual (static)' } else { 'IPv4 is turned off' })))
    if (@($Row.Addresses).Count) {
        foreach ($address in $Row.Addresses) {
            $parts = $address -split '/'
            $kind = if ($parts[0] -in @($Row.Conflicts)) { 'Error' } elseif ($address -like '169.254.*') { 'Warning' } else { 'Normal' }
            $ipv4 += & $item 'IPv4 address' $parts[0] $kind
            $ipv4 += & $item 'Subnet mask' ("{0} (/{1})" -f (ConvertTo-SubnetMaskText -PrefixLength ([int]$parts[1])), $parts[1])
        }
        foreach ($conflict in @($Row.Conflicts)) {
            $ipv4 += & $item 'Address conflict' "Another device on the network uses $conflict, so Windows does not use it. Choose another address, or find that device." 'Error'
        }
        if ($Row.IsApipa) { $ipv4 += & $item 'Note' 'No DHCP server answered; Windows chose a temporary 169.254 address.' 'Warning' }
    } else {
        $ipv4 += & $item 'IPv4 address' 'None' 'Muted'
    }
    $ipv4 += & $item 'Default gateway' $Row.GatewayText
    $ipv4 += & $item 'DNS servers' $Row.DnsText
    $lease = $Extra.Lease
    if ($up -and $Row.Mode -eq 'DHCP' -and $lease) {
        if ($lease.Server) { $ipv4 += & $item 'DHCP server' $lease.Server }
        if ($lease.Obtained -is [datetime]) { $ipv4 += & $item 'Lease obtained' $lease.Obtained.ToString('yyyy-MM-dd HH:mm') }
        if ($lease.Expires -is [datetime]) { $ipv4 += & $item 'Lease expires' $lease.Expires.ToString('yyyy-MM-dd HH:mm') }
    }
    $sections.Add([pscustomobject]@{ Title = 'IPv4'; Rows = $ipv4 })

    $v6 = $Extra.IPv6
    if ($up -and $v6) {
        $ipv6 = @()
        if (-not $v6.Enabled) {
            $ipv6 += & $item 'Configuration' 'IPv6 is turned off for this adapter' 'Muted'
        } else {
            $ipv6 += & $item 'Configuration' $(if ($v6.Mode -eq 'Link-local only') { 'Link-local only (the network offers no IPv6)' } else { $v6.Mode })
            foreach ($address in @($v6.Addresses | Where-Object { $_.Scope -ne 'Loopback' })) {
                $label = if ($address.Scope -eq 'Link-local') { 'Link-local address' } elseif ($address.Scope -eq 'Unique local') { 'Unique local address' }
                    elseif ($address.Temporary) { 'Temporary IPv6 address' } else { 'IPv6 address' }
                $value = "$($address.Address)/$($address.PrefixLength)"
                $kind = if ($address.Scope -eq 'Link-local') { 'Muted' } else { 'Normal' }
                switch ($address.State) {
                    'Duplicate' { $value += ' (in use by another device, so Windows does not use it)'; $kind = 'Error' }
                    'Deprecated' { $value += ' (expiring, not used for new connections)'; $kind = 'Muted' }
                    'Tentative' { $value += ' (being checked)'; $kind = 'Muted' }
                    'Invalid' { $value += ' (invalid)'; $kind = 'Warning' }
                }
                $ipv6 += & $item $label $value $kind
            }
            $ipv6 += & $item 'Default gateway' $(if ($v6.Gateway) { $v6.Gateway } else { 'None' })
            $ipv6 += & $item 'DNS servers' $(if (@($v6.DnsServers).Count) { @($v6.DnsServers) -join ', ' } else { 'None' })
            if ($v6.Connectivity) {
                $v6Connectivity = switch ([string]$v6.Connectivity) {
                    'Internet' { @('Internet', 'Success') }
                    'LocalNetwork' { @('Local network only', 'Normal') }
                    'Subnet' { @('Own subnet only', 'Normal') }
                    'NoTraffic' { @('No IPv6 traffic', 'Muted') }
                    default { @([string]$v6.Connectivity, 'Normal') }
                }
                $ipv6 += & $item 'IPv6 connectivity' $v6Connectivity[0] $v6Connectivity[1]
            }
        }
        $sections.Add([pscustomobject]@{ Title = 'IPv6'; Rows = $ipv6 })
    }

    if ($up -and $Row.Kind -eq 'Wi-Fi' -and $Extra.ContainsKey('Wlan')) {
        $wifi = @(Get-WifiDetailRows -Wlan $Extra.Wlan -Driver $Extra.WlanDriver -MacAddress ([string]$Row.MacAddress) -NetworkName ([string]$Extra.NetworkName))
        $sections.Add([pscustomobject]@{ Title = 'Wi-Fi'; Rows = $wifi })
    }

    $stats = $Extra.Stats
    if ($up -and $stats) {
        $errors = [long]$stats.Errors
        $sections.Add([pscustomobject]@{ Title = 'Traffic'; Rows = @(
            (& $item 'Received' (Format-GuiByteCount $stats.ReceivedBytes)),
            (& $item 'Sent' (Format-GuiByteCount $stats.SentBytes)),
            (& $item 'Packet errors' $errors $(if ($errors -gt 0) { 'Warning' } else { 'Normal' }))
        ) })
    }
    return [pscustomobject]@{ Row = $Row; Sections = $sections.ToArray(); Pending = [bool]$Pending }
}

#endregion

#region Actions that run on the background runner

function Get-GuiAdapterSnapshot {
    <#
    .SYNOPSIS
        Reads all adapters, or one with -InterfaceName, with their IPv4 settings in a few calls.
        Runs on the runner.
    #>
    param ([string]$InterfaceName)
    $scope = @{}
    if ($InterfaceName) {
        $adapters = @(Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ErrorAction Stop)
        if (-not $adapters.Count) { return }
        $scope.InterfaceIndex = $adapters[0].ifIndex
    } else {
        $adapters = @(Get-NetAdapter -ErrorAction Stop | Sort-Object @{ Expression = { $_.Status -ne 'Up' } }, Name)
    }
    $addresses = @(Get-NetIPAddress -AddressFamily IPv4 @scope -ErrorAction SilentlyContinue)
    $routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' @scope -ErrorAction SilentlyContinue)
    $dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 @scope -ErrorAction SilentlyContinue)
    $interfaces = @(Get-NetIPInterface -AddressFamily IPv4 @scope -ErrorAction SilentlyContinue)
    $v6Addresses = @(Get-NetIPAddress -AddressFamily IPv6 @scope -ErrorAction SilentlyContinue)
    foreach ($adapter in $adapters) {
        $index = $adapter.ifIndex
        ConvertTo-GuiAdapterRow -Adapter $adapter `
            -Addresses @($addresses | Where-Object { $_.InterfaceIndex -eq $index }) `
            -IPv6Addresses @($v6Addresses | Where-Object { $_.InterfaceIndex -eq $index }) `
            -Gateways @($routes | Where-Object { $_.InterfaceIndex -eq $index }) `
            -DnsServers @($dns | Where-Object { $_.InterfaceIndex -eq $index } | ForEach-Object { $_.ServerAddresses }) `
            -IPInterface ($interfaces | Where-Object { $_.InterfaceIndex -eq $index } | Select-Object -First 1)
    }
}

function Get-GuiAdapterDetails {
    <#
    .SYNOPSIS
        Details of one adapter (see ConvertTo-GuiAdapterDetails): the row with what only Windows
        can tell, such as the DHCP lease, Wi-Fi signal and traffic counters. Runs on the runner.
    .PARAMETER Row
        The adapter row the window already has. Without it the adapter is read first.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName, $Row)
    if (-not $Row) { $Row = @(Get-GuiAdapterSnapshot -InterfaceName $InterfaceName)[0] }
    if (-not $Row) { throw "The adapter '$InterfaceName' was not found." }
    $extra = @{}
    $oui = ([string]$Row.MacAddress -replace '[^0-9A-Fa-f]', '')
    $oui = if ($oui.Length -ge 6) { $oui.Substring(0, 6).ToUpper() } else { '' }
    if ($oui -and $script:MACVendorCache -and $script:MACVendorCache.ContainsKey($oui)) { $extra.Vendor = $script:MACVendorCache[$oui] }
    if ($Row.State -eq 'Up') {
        # Windows can list more than one profile for an adapter; the first is the one it shows.
        $connectionProfile = @(Get-NetConnectionProfile -InterfaceIndex ([int]$Row.Index) -ErrorAction SilentlyContinue)[0]
        if ($connectionProfile) {
            $extra.NetworkName = [string]$connectionProfile.Name
            $extra.NetworkCategory = [string]$connectionProfile.NetworkCategory
            $extra.Connectivity = [string]$connectionProfile.IPv4Connectivity
        }
        $v6Connectivity = if ($connectionProfile) { [string]$connectionProfile.IPv6Connectivity } else { '' }
        try { $extra.IPv6 = Get-IPv6AdapterInfo -InterfaceIndex ([int]$Row.Index) -Connectivity $v6Connectivity }
        catch { Write-LogMessage -Message "IPv6 details unavailable: $($_.Exception.Message)" -Level "DEBUG" }
        if ($Row.Mode -eq 'DHCP') { $extra.Lease = Get-DhcpLeaseInfo -InterfaceIndex ([uint32]$Row.Index) }
        if ($Row.Kind -eq 'Wi-Fi') {
            $extra.Wlan = Get-WlanInterfaceInfo -InterfaceGuid ([string]$Row.Guid)
            $extra.WlanDriver = Get-WlanDriverInfo -InterfaceName ([string]$Row.Name)
        }
        $stats = Get-NetAdapterStatistics -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ErrorAction SilentlyContinue
        if ($stats) {
            $extra.Stats = @{ ReceivedBytes = $stats.ReceivedBytes; SentBytes = $stats.SentBytes
                Errors = [long]$stats.ReceivedPacketErrors + [long]$stats.OutboundPacketErrors }
        }
    }
    return (ConvertTo-GuiAdapterDetails -Row $Row -Extra $extra)
}

function Get-GuiToolDefinitions {
    <#
    .SYNOPSIS
        The network tools the window offers. Each has fields that the window shows as inputs; the
        window runs Invoke-GuiTool with their values. Pure function.

        Direct: no inputs and a one-line result, so the menu runs it at once and reports in the
        status bar and Activity. Live: quick and local, so the result follows the inputs without a
        button. RunOnOpen: the dialog runs it as it opens; Run repeats it. Height: a smaller
        dialog for a short result.
    #>
    # History: the kind of tool history (see Get-ToolHistory) the field offers and adds to.
    $field = { param($Name, $Label, $Default = '', $Kind = 'Text', $Choices = @(), $Hint = '', $History = '')
        [pscustomobject]@{ Name = $Name; Label = $Label; Default = $Default; Kind = $Kind; Choices = $Choices; Hint = $Hint; History = $History } }
    return @(
        [pscustomobject]@{ Id = 'Ping'; Title = 'Ping'; RunText = 'Ping'; Fields = @(
            (& $field 'Target' 'Host name or IP address' '' 'Text' @() 'For example 192.168.1.1, 2001:db8::1 or example.com' 'Host'),
            (& $field 'Count' 'Number of pings' '4' 'Choice' @('1', '4', '10', '20')))
            Description = 'Sends ICMP echo requests and shows each reply with its response time.' },
        [pscustomobject]@{ Id = 'DnsLookup'; Title = 'DNS lookup'; RunText = 'Look up'; Fields = @(
            (& $field 'Name' 'Host name or IP address' '' 'Text' @() 'For example example.com, or an address for PTR' 'Host'),
            (& $field 'Type' 'Record type' 'A' 'Choice' @('A', 'AAAA', 'CNAME', 'MX', 'NS', 'PTR', 'SOA', 'SRV', 'TXT')),
            (& $field 'Server' 'DNS server (optional)' '' 'Text' @() 'An IPv4 or IPv6 address; empty uses the system DNS servers' 'DnsServer'))
            Description = 'Resolves a name with the system DNS servers or one you choose.' },
        [pscustomobject]@{ Id = 'Traceroute'; Title = 'Traceroute'; RunText = 'Trace'; Fields = @(
            (& $field 'Target' 'Host name or IP address' '' 'Text' @() 'For example 1.1.1.1 or 2606:4700:4700::1111' 'Host'),
            (& $field 'Version' 'IP version for a host name' 'IPv4' 'Choice' @('IPv4', 'IPv6')),
            (& $field 'MaxHops' 'Maximum hops' '30' 'Choice' @('10', '20', '30', '64')),
            (& $field 'Resolve' 'Show host names of the hops (slower)' $false 'Check'))
            Description = 'Shows the routers between this PC and a destination. This can take a minute.' },
        [pscustomobject]@{ Id = 'PortCheck'; Title = 'TCP port check'; RunText = 'Check'; Fields = @(
            (& $field 'Target' 'Host name or IP address' '' 'Text' @() 'For example 192.168.1.10 or 2001:db8::10' 'Host'),
            (& $field 'Ports' 'Ports (comma-separated)' '22,80,443,3389' 'Text' @() '' 'Ports'))
            Description = 'Tries to open a TCP connection to each port. Closed can also mean a firewall drops it.' },
        [pscustomobject]@{ Id = 'Arp'; Title = 'Neighbor table (ARP)'; RunText = 'Show'; Fields = @(
            (& $field 'Family' 'Addresses' 'Both' 'Choice' @('Both', 'IPv4', 'IPv6')),
            (& $field 'SelectedOnly' 'Only the selected adapter' $true 'Check'))
            Description = 'Lists the IPv4 (ARP) and IPv6 neighbors Windows knows, with their MAC addresses.' },
        [pscustomobject]@{ Id = 'Subnet'; Title = 'Subnet calculator'; RunText = 'Calculate'; Fields = @(
            (& $field 'Address' 'IPv4 or IPv6 address' '192.168.1.10'),
            (& $field 'Mask' 'Subnet mask or prefix' '24' 'Text' @() 'For example 255.255.255.0 or 24; for IPv6 a prefix such as 64'))
            Description = 'Shows the network, range and size of an IPv4 or IPv6 network.'; Live = $true; Height = 440 },
        [pscustomobject]@{ Id = 'Vendor'; Title = 'MAC vendor lookup'; RunText = 'Look up'; Fields = @(
            (& $field 'Mac' 'MAC address' '' 'Text' @() 'For example 00-11-22-33-44-55'))
            Description = 'Finds the manufacturer of a network card. Sends the first six digits of the MAC address to api.macvendors.com.'; Height = 380 },
        [pscustomobject]@{ Id = 'FlushDns'; Title = 'Flush DNS cache'; RunText = 'Flush'; Fields = @(); Direct = $true
            Description = 'Clears the Windows DNS cache, so names are looked up again.' },
        [pscustomobject]@{ Id = 'WifiNetworks'; Title = 'Wi-Fi networks'; RunText = 'Scan again'; Fields = @(); RunOnOpen = $true
            Description = 'Scans with the Wi-Fi adapter: the signal, channel, standard and security of each access point nearby, and how busy each channel is.' },
        [pscustomobject]@{ Id = 'WlanReport'; Title = 'Wi-Fi report'; RunText = 'Write'; Fields = @(); Direct = $true
            Description = 'Writes the Windows Wi-Fi report of the last three days, with each connection and why it ended, and opens it in the browser.' }
    )
}

function Invoke-GuiTool {
    <#
    .SYNOPSIS
        Runs one of the window's network tools and writes its result to the console output, which
        the window shows. Runs on the runner.
    #>
    param (
        [Parameter(Mandatory=$true)][string]$Id,
        [hashtable]$Values = @{},
        [string]$InterfaceName
    )
    $text = { param($Name) ([string]$Values[$Name]).Trim() }
    switch ($Id) {
        'Ping' {
            $target = & $text 'Target'
            if (-not $target) { Write-Host '[ERROR] Enter a host name or IP address.' -ForegroundColor Red; return }
            $count = 4
            if (-not [int]::TryParse((& $text 'Count'), [ref]$count) -or $count -lt 1 -or $count -gt 100) { $count = 4 }
            Write-Host "Pinging $target ($count times)" -ForegroundColor Cyan
            $received = 0; $times = @()
            for ($i = 1; $i -le $count; $i++) {
                $result = Get-IPv4PingStatistics -Target $target -Count 1 -TimeoutMs 1000 | Select-Object -First 1
                if ($result -and $result.Received) {
                    $received++; $times += $result.Average
                    Write-Host "[OK] Reply from ${target}: time $($result.Average) ms" -ForegroundColor Green
                } else {
                    Write-Host "[FAIL] No reply from $target" -ForegroundColor Red
                }
                if ($i -lt $count) { Start-Sleep -Milliseconds 400 }
            }
            $loss = [math]::Round((($count - $received) / $count) * 100)
            $summary = "Sent $count, received $received ($loss% loss)"
            if ($times.Count) {
                $measure = $times | Measure-Object -Minimum -Maximum -Average
                $summary += ", min $($measure.Minimum) ms, max $($measure.Maximum) ms, average $([math]::Round($measure.Average, 1)) ms"
            }
            Write-Host $summary -ForegroundColor $(if ($received -eq $count) { 'Green' } elseif ($received) { 'Yellow' } else { 'Red' })
            Write-LogMessage -Message "Ping to $target from the window: $received/$count replies" -Level "INFO"
        }
        'DnsLookup' {
            $name = & $text 'Name'
            $type = & $text 'Type'
            $server = & $text 'Server'
            if (-not $name) { Write-Host '[ERROR] Enter a host name or address.' -ForegroundColor Red; return }
            if ($type -notin @('A', 'AAAA', 'CNAME', 'MX', 'NS', 'PTR', 'SOA', 'SRV', 'TXT')) { $type = 'A' }
            $parameters = @{ Name = $name; Type = $type; ErrorAction = 'Stop' }
            if ($server) {
                if (-not (Test-ValidDnsServerAddress -Address $server)) { Write-Host "[ERROR] $server is not a usable DNS server address (IPv4 or IPv6)." -ForegroundColor Red; return }
                $parameters.Server = $server
            }
            Write-Host "Resolving $name ($type)$(if ($server) { " with $server" })" -ForegroundColor Cyan
            try {
                $records = @(Resolve-DnsName @parameters)
                if (-not $records.Count) { Write-Host '[WARN] No records returned.' -ForegroundColor Yellow; return }
                foreach ($record in $records) {
                    $value = switch ($record.Type) {
                        'A' { $record.IPAddress } 'AAAA' { $record.IPAddress } 'CNAME' { $record.NameHost } 'NS' { $record.NameHost }
                        'PTR' { $record.NameHost } 'MX' { "$($record.NameExchange) (preference $($record.Preference))" }
                        'TXT' { ($record.Strings -join ' ') } 'SRV' { "$($record.NameTarget):$($record.Port) (priority $($record.Priority), weight $($record.Weight))" }
                        'SOA' { "$($record.PrimaryServer), admin $($record.NameAdministrator), serial $($record.SerialNumber)" }
                        default { [string]$record.Type }
                    }
                    if ($record.Section -and [string]$record.Section -ne 'Answer') { continue }
                    Write-Host ("[OK] {0,-6} {1}  ->  {2}   (TTL {3})" -f $record.Type, $record.Name, $value, $record.TTL) -ForegroundColor Green
                }
                Write-LogMessage -Message "DNS lookup from the window: $name ($type)" -Level "INFO"
            } catch {
                Write-Host "[FAIL] $($_.Exception.Message)" -ForegroundColor Red
            }
        }
        'Traceroute' {
            $target = & $text 'Target'
            if (-not $target) { Write-Host '[ERROR] Enter a host name or IP address.' -ForegroundColor Red; return }
            if ($target -notmatch '^[A-Za-z0-9.\-:%]+$') { Write-Host '[ERROR] Use a host name or IP address without spaces.' -ForegroundColor Red; return }
            $hops = 30
            if (-not [int]::TryParse((& $text 'MaxHops'), [ref]$hops) -or $hops -lt 1 -or $hops -gt 255) { $hops = 30 }
            # An address decides the IP version itself; for a name, the chosen one.
            $version = if (Test-ValidIPv6Address -IPAddress $target) { '-6' } elseif (Test-ValidIPAddress -IPAddress $target) { '-4' } elseif ((& $text 'Version') -eq 'IPv6') { '-6' } else { '-4' }
            $arguments = @($version, '-w', '1000', '-h', [string]$hops)
            if (-not [bool]$Values['Resolve']) { $arguments += '-d' }
            Write-Host "Tracing the route to $target (at most $hops hops)" -ForegroundColor Cyan
            # Through the pipeline, so each hop shows as soon as tracert prints it.
            & tracert.exe @arguments $target 2>&1 | ForEach-Object {
                $lineText = ([string]$_).TrimEnd()
                if ($lineText -match '^\s*\d+\s') { Write-Host $lineText }
                elseif ($lineText) { Write-Host $lineText -ForegroundColor Gray }
            }
            Write-LogMessage -Message "Traceroute from the window to $target" -Level "INFO"
        }
        'PortCheck' {
            $target = & $text 'Target'
            if (-not $target) { Write-Host '[ERROR] Enter a host name or IP address.' -ForegroundColor Red; return }
            $ports = @()
            foreach ($portText in ((& $text 'Ports') -split ',')) {
                $port = 0
                if ([int]::TryParse($portText.Trim(), [ref]$port) -and $port -ge 1 -and $port -le 65535) { $ports += $port }
                elseif ($portText.Trim()) { Write-Host "[WARN] Skipped '$($portText.Trim())': not a port number." -ForegroundColor Yellow }
            }
            if (-not $ports.Count) { Write-Host '[ERROR] Enter one or more ports, such as 80,443.' -ForegroundColor Red; return }
            Write-Host "Checking TCP ports on $target" -ForegroundColor Cyan
            foreach ($port in ($ports | Sort-Object -Unique)) {
                if (Test-TcpPort -ComputerName $target -Port $port -TimeoutMs 2000) { Write-Host "[OPEN]   ${target}:$port" -ForegroundColor Green }
                else { Write-Host "[CLOSED] ${target}:$port" -ForegroundColor Gray }
            }
            Write-LogMessage -Message "TCP port check from the window: $target ($($ports -join ', '))" -Level "INFO"
        }
        'Arp' {
            $family = & $text 'Family'
            if ($family -notin @('IPv4', 'IPv6')) { $family = 'Both' }
            $adapter = if ([bool]$Values['SelectedOnly']) { $InterfaceName } else { '' }
            $neighbors = @(Get-NeighborEntries -InterfaceName $adapter -Family $family)
            if (-not $neighbors.Count) { Write-Host "[WARN] No neighbors found." -ForegroundColor Yellow; return }
            $width = [Math]::Max(16, (@($neighbors | ForEach-Object { ([string]$_.IPAddress).Length }) | Measure-Object -Maximum).Maximum)
            Write-Host ("{0,-22} {1,-$width} {2,-18} {3}" -f 'Adapter', 'IP address', 'MAC address', 'State') -ForegroundColor Cyan
            foreach ($neighbor in $neighbors) {
                Write-Host ("{0,-22} {1,-$width} {2,-18} {3}" -f $neighbor.InterfaceAlias, $neighbor.IPAddress, $neighbor.LinkLayerAddress, $neighbor.State)
            }
        }
        'Subnet' {
            $address = & $text 'Address'
            $mask = & $text 'Mask'
            if (Test-ValidIPv6Address -IPAddress $address) {
                $v6Prefix = if ($mask) { Get-IPv6PrefixLength -Text $mask } else { 64 }
                if ($null -eq $v6Prefix) { Write-Host '[ERROR] For IPv6, use a prefix length from 0 to 128, such as 64.' -ForegroundColor Red; return }
                Write-IPv6SubnetDetails -IPAddress $address -PrefixLength $v6Prefix
                return
            }
            if (-not (Test-ValidIPAddress -IPAddress $address)) { Write-Host '[ERROR] Enter a valid IPv4 or IPv6 address.' -ForegroundColor Red; return }
            if (-not (Test-ValidSubnetMask -SubnetInput $mask)) { Write-Host '[ERROR] Use a mask such as 255.255.255.0 or a prefix such as 24.' -ForegroundColor Red; return }
            $prefix = Get-PrefixLength -SubnetInput $mask
            $details = Get-IPv4NetworkDetails -IPAddress $address -PrefixLength $prefix
            $hostCount = if ($prefix -ge 31) { [math]::Pow(2, 32 - $prefix) } else { [math]::Pow(2, 32 - $prefix) - 2 }
            $first = if ($prefix -ge 31) { $details.NetworkAddress } else { ConvertFrom-IPv4UInt32 -Address ($details.NetworkValue + 1) }
            $last = if ($prefix -ge 31) { $details.BroadcastAddress } else { ConvertFrom-IPv4UInt32 -Address ($details.BroadcastValue - 1) }
            $wildcard = ConvertFrom-IPv4UInt32 -Address ([uint64]4294967295 - (ConvertTo-IPv4UInt32 -IPAddress (ConvertTo-SubnetMaskText -PrefixLength $prefix)))
            Write-Host "$address/$prefix" -ForegroundColor Cyan
            Write-Host ("Network          {0}/{1}" -f $details.NetworkAddress, $prefix)
            Write-Host ("Subnet mask      {0}" -f (ConvertTo-SubnetMaskText -PrefixLength $prefix))
            Write-Host ("Wildcard mask    {0}" -f $wildcard)
            if ($prefix -lt 31) { Write-Host ("Broadcast        {0}" -f $details.BroadcastAddress) }
            Write-Host ("Usable hosts     {0} - {1}" -f $first, $last)
            Write-Host ("Number of hosts  {0:N0}" -f $hostCount)
        }
        'Vendor' {
            $mac = & $text 'Mac'
            if (($mac -replace '[:\-\.\s]', '') -notmatch '^[0-9A-Fa-f]{12}$') { Write-Host '[ERROR] Enter a MAC address with 12 hexadecimal digits.' -ForegroundColor Red; return }
            if (Test-LocallyAdministeredMac -MACAddress $mac) {
                Write-Host "$mac is a locally administered address: Windows or software chose it (a random Wi-Fi address, or a virtual or VPN adapter), so no vendor is registered. Nothing was looked up online."
                return
            }
            Write-Host "Looking up the vendor of $mac online" -ForegroundColor Cyan
            $vendor = Get-MACVendor -MACAddress $mac
            if ($vendor -and $vendor -notmatch '^(Unknown|Invalid|Lookup failed|Error)') { Write-Host "[OK] $vendor" -ForegroundColor Green }
            else { Write-Host "[WARN] $vendor" -ForegroundColor Yellow }
        }
        'WifiNetworks' {
            $adapter = Get-WifiAdapterForTool -InterfaceName $InterfaceName
            if (-not $adapter) { Write-Host '[WARN] This PC has no Wi-Fi adapter.' -ForegroundColor Yellow; return }
            Write-WlanNetworkList -Adapter $adapter
        }
        'WlanReport' {
            $path = Invoke-WlanReport
            Start-Process -FilePath $path
            Write-Host "[OK] Wi-Fi report opened: $path" -ForegroundColor Green
        }
        'FlushDns' {
            Clear-DnsClientCache -ErrorAction Stop
            Write-Host '[OK] The DNS cache was flushed.' -ForegroundColor Green
            Write-LogMessage -Message 'DNS cache flushed from the window' -Level "INFO"
        }
        default { throw "Unknown tool: $Id" }
    }
}

function Get-GuiToolHistory {
    <# .SYNOPSIS
        The recent values a tool field offers. None while Hide addresses is on, because the list
        would show earlier addresses in full.
    #>
    param ([Parameter(Mandatory=$true)]$Field)
    if (-not $Field.History -or $script:GuiHideAddresses) { return @() }
    return @(Get-ToolHistory -Kind $Field.History)
}

function Save-GuiToolHistory {
    <# .SYNOPSIS
        Remembers the values of a tool run in the tool history (see Get-ToolHistory).
    #>
    param ([Parameter(Mandatory=$true)]$Tool, [hashtable]$Values = @{})
    foreach ($field in @($Tool.Fields | Where-Object { $_.History })) {
        $value = ([string]$Values[$field.Name]).Trim()
        if ($value) { Add-ToolHistory -Kind $field.History -Value $value }
    }
}

function Show-GuiSaveFileDialog {
    <# .SYNOPSIS
        The Save as dialog of the current window, starting in Documents. Returns the chosen path or $null.
    #>
    param ([Parameter(Mandatory=$true)][string]$Title, [Parameter(Mandatory=$true)][string]$FileName, [Parameter(Mandatory=$true)][string]$Filter)
    $saveDialog = if ($script:GuiFlavor -eq 'Fluent') { New-Object Microsoft.Win32.SaveFileDialog } else { New-Object System.Windows.Forms.SaveFileDialog }
    try {
        $saveDialog.Title = $Title
        $saveDialog.FileName = $FileName
        $saveDialog.Filter = $Filter
        $saveDialog.AddExtension = $true
        $saveDialog.OverwritePrompt = $true
        $documents = [Environment]::GetFolderPath('MyDocuments')
        if ($documents) { $saveDialog.InitialDirectory = $documents }
        $shown = $saveDialog.ShowDialog()
        if ([string]$shown -eq 'OK' -or ($shown -is [bool] -and $shown)) { return $saveDialog.FileName }
        return $null
    } finally { if ($saveDialog -is [System.IDisposable]) { $saveDialog.Dispose() } }
}

function Save-GuiToolOutput {
    <# .SYNOPSIS
        Saves the result of a tool as a text file the user picks. Returns the path, or $null.
    #>
    param ([Parameter(Mandatory=$true)]$Tool, [string[]]$Lines = @())
    $name = '{0}_{1}' -f ($Tool.Title -replace '[^A-Za-z0-9]+', ''), (Get-Date -Format 'yyyyMMdd_HHmmss')
    $path = Show-GuiSaveFileDialog -Title "Save the $($Tool.Title.ToLowerInvariant()) result" -FileName $name -Filter 'Text file (*.txt)|*.txt|All files (*.*)|*.*'
    if (-not $path) { return $null }
    try {
        [System.IO.File]::WriteAllLines($path, $Lines, (New-Object System.Text.UTF8Encoding($true)))
        Set-GuiStatus -Message "Result saved to $path"
        return $path
    } catch {
        [void](Show-GuiMessage -Icon Error -Title 'Not saved' -Message "The result could not be saved: $($_.Exception.Message)")
        return $null
    }
}

function Invoke-GuiExportAdapters {
    <# .SYNOPSIS
        Saves the settings of all adapters as a CSV or JSON file the user picks (see Export-AdapterReport).
    #>
    # Read first: with no adapters there is nothing to ask a file name for.
    $exportRows = @(Invoke-GuiRunner -ScriptBlock { Get-GuiAdapterSnapshot } | Where-Object { $_ })
    if (-not $exportRows.Count) {
        [void](Show-GuiMessage -Icon Warning -Title 'Nothing to export' -Message 'Windows reports no network adapters, so there is nothing to export.')
        return
    }
    $path = Show-GuiSaveFileDialog -Title 'Export adapters' -FileName ('NetworkAdapters_{0}' -f (Get-Date -Format 'yyyyMMdd_HHmmss')) `
        -Filter 'CSV file, for Excel (*.csv)|*.csv|JSON file (*.json)|*.json'
    if (-not $path) { return }
    $format = if ([System.IO.Path]::GetExtension($path) -ieq '.json') { 'Json' } else { 'Csv' }
    Set-GuiStatus -Message 'Exporting the adapters' -DurationMs 0
    try {
        $count = Invoke-GuiRunner -ArgumentList @($exportRows, $path, $format) -ScriptBlock {
            param($Rows, $Path, $Format) Export-AdapterReport -Rows $Rows -Path $Path -Format $Format } | Select-Object -Last 1
    } catch {
        Set-GuiStatus -Message 'The adapters were not exported.'
        [void](Show-GuiMessage -Icon Error -Title 'Export failed' -Message "The adapters could not be exported: $($_.Exception.Message)")
        return
    }
    Set-GuiStatus -Message "$count adapter(s) exported."
    $answer = Show-GuiMessage -Title 'Adapters exported' -Buttons YesNo -YesText 'Show the file' -NoText 'Close' `
        -Message "$count adapter(s) were saved, with full addresses, to:`n$path"
    if ($answer -eq 'Yes') { Start-Process -FilePath 'explorer.exe' -ArgumentList "/select,`"$path`"" }
}

function Get-GuiDnsPresetItems {
    <# .SYNOPSIS
        The entries of a "Fill in public DNS servers" list: a first line to choose, then each
        service with its first server for that IP version. Pure function.
    #>
    param ([ValidateSet('IPv4', 'IPv6')][string]$Family = 'IPv4')
    return @(@('Choose a service') + @(Get-DnsServerPresets | ForEach-Object { $servers = if ($Family -eq 'IPv6') { $_.IPv6 } else { $_.IPv4 }; "$($_.Name) ($(@($servers)[0]))" }))
}

function Get-GuiDnsPresetServers {
    <# .SYNOPSIS
        The two servers of the service at an index of Get-GuiDnsPresetItems (1 is the first
        service), or $null for the first line. Pure function.
    #>
    param ([int]$Index, [ValidateSet('IPv4', 'IPv6')][string]$Family = 'IPv4')
    $presets = @(Get-DnsServerPresets)
    if ($Index -lt 1 -or $Index -gt $presets.Count) { return $null }
    if ($Family -eq 'IPv6') { return @($presets[$Index - 1].IPv6) }
    return @($presets[$Index - 1].IPv4)
}

function Get-GuiToolMenuText {
    <# .SYNOPSIS
        A tool's menu text: '...' only when it opens a dialog that asks for input first. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Tool)
    if ($Tool.Direct -or $Tool.RunOnOpen) { return $Tool.Title }
    return ($Tool.Title + '...')
}

function Invoke-GuiDirectTool {
    <#
    .SYNOPSIS
        Runs a tool without a dialog: its lines go to Activity, the last one to the status bar.
    #>
    param ([Parameter(Mandatory=$true)]$Tool, $Row)
    $interfaceName = if ($Row) { $Row.Name } else { '' }
    Add-GuiActivity -Text $Tool.Title -Kind 'Heading'
    try {
        $result = Invoke-GuiRunner -CaptureHost -ArgumentList @($Tool.Id, @{}, $interfaceName) -ScriptBlock {
            param($Id, $Values, $InterfaceName) Invoke-GuiTool -Id $Id -Values $Values -InterfaceName $InterfaceName }
        $lines = @($result.Lines)
        if ($lines.Count) {
            Add-GuiActivity -Lines $lines
            Set-GuiStatus -Message ($lines[$lines.Count - 1].Text -replace '^\s*\[[A-Z]+\]\s*', '')
        }
    } catch {
        Add-GuiActivity -Text "[ERROR] $($_.Exception.Message)" -Kind 'Error'
        Set-GuiStatus -Message "$($Tool.Title) failed: $($_.Exception.Message)" -DurationMs 6000
    }
}

function Get-GuiTrafficAdapters {
    <#
    .SYNOPSIS
        The adapters the traffic monitor can show: Name (the connection name, as in the list),
        Label and Up. Connected adapters first. Loopback and tunnel interfaces are left out.
    #>
    $adapters = foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ([string]$nic.NetworkInterfaceType -in @('Loopback', 'Tunnel')) { continue }
        $up = [string]$nic.OperationalStatus -eq 'Up'
        [pscustomobject]@{ Name = $nic.Name; Up = $up; Label = $(if ($up) { $nic.Name } else { "$($nic.Name) (not connected)" }) }
    }
    return @($adapters | Sort-Object -Property @{ Expression = 'Up'; Descending = $true }, @{ Expression = 'Name'; Descending = $false })
}

function Read-GuiTrafficCounters {
    <#
    .SYNOPSIS
        Reads the byte counters of an adapter: Time, Received, Sent (bytes since Windows started
        counting) and Up. $null when the adapter is gone. Fast enough to call every second.
    #>
    param ([Parameter(Mandatory=$true)][string]$Name)
    $nic = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.Name -eq $Name })[0]
    if (-not $nic) { return $null }
    $statistics = $nic.GetIPStatistics()
    return [pscustomobject]@{
        Time = [DateTime]::UtcNow
        Received = [long]$statistics.BytesReceived
        Sent = [long]$statistics.BytesSent
        Up = ([string]$nic.OperationalStatus -eq 'Up')
    }
}

function New-GuiTrafficHistory {
    <#
    .SYNOPSIS
        The state of the traffic monitor for one adapter: the last Capacity rates (bits per second),
        peaks and totals since it started. Pure function.
    #>
    param ([string]$Name, [int]$Capacity = 120)
    return @{
        Name = $Name; Capacity = $Capacity; Previous = $null; Paused = $false
        Down = New-Object 'System.Collections.Generic.List[double]'
        Up = New-Object 'System.Collections.Generic.List[double]'
        LastDown = 0.0; LastUp = 0.0; PeakDown = 0.0; PeakUp = 0.0; Received = [long]0; Sent = [long]0
    }
}

function Reset-GuiTrafficHistory {
    <# .SYNOPSIS
        Clears the history and switches it to another adapter. Pure function.
    #>
    param ([Parameter(Mandatory=$true)][hashtable]$History, [string]$Name)
    $History.Name = $Name; $History.Previous = $null
    $History.Down.Clear(); $History.Up.Clear()
    $History.LastDown = 0.0; $History.LastUp = 0.0; $History.PeakDown = 0.0; $History.PeakUp = 0.0
    $History.Received = [long]0; $History.Sent = [long]0
}

function Add-GuiTrafficSample {
    <#
    .SYNOPSIS
        Adds a counter reading. From the second reading on, adds the download and upload rate in
        bits per second and returns $true. A counter that went back (the adapter restarted) counts
        as no traffic. Pure function.
    #>
    param ([Parameter(Mandatory=$true)][hashtable]$History, [Parameter(Mandatory=$true)]$Sample)
    $previous = $History.Previous
    $History.Previous = $Sample
    if (-not $previous) { return $false }
    $seconds = ($Sample.Time - $previous.Time).TotalSeconds
    if ($seconds -le 0) { return $false }
    $received = [Math]::Max([long]0, [long]$Sample.Received - [long]$previous.Received)
    $sent = [Math]::Max([long]0, [long]$Sample.Sent - [long]$previous.Sent)
    $History.LastDown = $received * 8 / $seconds
    $History.LastUp = $sent * 8 / $seconds
    $History.Received += $received
    $History.Sent += $sent
    $History.PeakDown = [Math]::Max($History.PeakDown, $History.LastDown)
    $History.PeakUp = [Math]::Max($History.PeakUp, $History.LastUp)
    $History.Down.Add($History.LastDown)
    $History.Up.Add($History.LastUp)
    while ($History.Down.Count -gt $History.Capacity) { $History.Down.RemoveAt(0) }
    while ($History.Up.Count -gt $History.Capacity) { $History.Up.RemoveAt(0) }
    return $true
}

function Format-GuiTrafficRate {
    <# .SYNOPSIS
        A speed in bits per second as text, such as 840 kbit/s or 12.4 Mbit/s. Pure function.
    #>
    param ([double]$BitsPerSecond)
    $units = @('bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s', 'Tbit/s')
    $value = [Math]::Max(0.0, $BitsPerSecond); $unit = 0
    while ($value -ge 999.5 -and $unit -lt $units.Count - 1) { $value /= 1000; $unit++ }
    $format = if ($unit -eq 0 -or $value -ge 99.95) { '{0:0} {1}' } elseif ($value -ge 9.995) { '{0:0.0} {1}' } else { '{0:0.00} {1}' }
    return [string]::Format([Globalization.CultureInfo]::InvariantCulture, $format, $value, $units[$unit])
}

function Format-GuiTrafficBytes {
    <# .SYNOPSIS
        An amount of data as text, such as 512 B, 3.4 MB or 1.20 GB (1 KB = 1024 bytes). Pure function.
    #>
    param ([double]$Bytes)
    $units = @('B', 'KB', 'MB', 'GB', 'TB')
    $value = [Math]::Max(0.0, $Bytes); $unit = 0
    while ($value -ge 1023.5 -and $unit -lt $units.Count - 1) { $value /= 1024; $unit++ }
    $format = if ($unit -eq 0 -or $value -ge 99.95) { '{0:0} {1}' } elseif ($value -ge 9.995) { '{0:0.0} {1}' } else { '{0:0.00} {1}' }
    return [string]::Format([Globalization.CultureInfo]::InvariantCulture, $format, $value, $units[$unit])
}

function Get-GuiTrafficScale {
    <# .SYNOPSIS
        The top of the graph: the next 1, 2 or 5 times a power of ten above the peak, at least
        10 kbit/s, so the lines never touch the top. Pure function.
    #>
    param ([double]$Peak)
    $target = [Math]::Max($Peak * 1.1, 10000.0)
    $magnitude = [Math]::Pow(10, [Math]::Floor([Math]::Log10($target)))
    foreach ($factor in @(1, 2, 5, 10)) { if ($factor * $magnitude -ge $target) { return [double]($factor * $magnitude) } }
    return [double](10 * $magnitude)
}

function Get-GuiTrafficPoints {
    <#
    .SYNOPSIS
        The points of a graph line: the newest value at the right edge, one step per reading,
        0 at the bottom and Scale at the top. Returns objects with X and Y. Pure function.
    #>
    param ([double[]]$Values, [double]$Width, [double]$Height, [double]$Scale, [int]$Capacity = 120)
    if (-not $Values -or $Values.Count -eq 0 -or $Width -le 0 -or $Height -le 0 -or $Scale -le 0) { return @() }
    $step = $Width / [Math]::Max(1, $Capacity - 1)
    $start = $Width - ($Values.Count - 1) * $step
    $points = for ($index = 0; $index -lt $Values.Count; $index++) {
        $share = [Math]::Min(1.0, [Math]::Max(0.0, $Values[$index] / $Scale))
        [pscustomobject]@{ X = $start + $index * $step; Y = $Height - $share * $Height }
    }
    return @($points)
}

function Get-GuiTrafficView {
    <#
    .SYNOPSIS
        What the traffic monitor draws for a history: Scale and ScaleText, the DownPoints and
        UpPoints of a graph of Width by Height, and the texts under it. Pure function.
    #>
    param ([Parameter(Mandatory=$true)][hashtable]$History, [double]$Width, [double]$Height)
    $down = $History.Down.ToArray(); $up = $History.Up.ToArray()
    $peak = 0.0
    foreach ($value in $down + $up) { if ($value -gt $peak) { $peak = $value } }
    $scale = Get-GuiTrafficScale -Peak $peak
    $summary = if ($History.Down.Count -eq 0) { 'Measuring' } else {
        'Peak {0} down, {1} up. Since opened: {2} received, {3} sent.' -f (Format-GuiTrafficRate $History.PeakDown), (Format-GuiTrafficRate $History.PeakUp),
            (Format-GuiTrafficBytes $History.Received), (Format-GuiTrafficBytes $History.Sent)
    }
    $minutes = [Math]::Round($History.Capacity / 60.0, 1)
    return [pscustomobject]@{
        Scale = $scale
        ScaleText = Format-GuiTrafficRate -BitsPerSecond $scale
        DownText = $(if ($History.Down.Count) { Format-GuiTrafficRate -BitsPerSecond $History.LastDown } else { '-' })
        UpText = $(if ($History.Up.Count) { Format-GuiTrafficRate -BitsPerSecond $History.LastUp } else { '-' })
        Summary = $summary
        SpanText = $(if ($minutes -eq 1) { '1 minute ago' } else { "$minutes minutes ago" })
        DownPoints = @(Get-GuiTrafficPoints -Values $down -Width $Width -Height $Height -Scale $scale -Capacity $History.Capacity)
        UpPoints = @(Get-GuiTrafficPoints -Values $up -Width $Width -Height $Height -Scale $scale -Capacity $History.Capacity)
    }
}

function Get-GuiTrafficInterval {
    <# .SYNOPSIS
        How often the traffic monitor reads the counters, in milliseconds.
    #>
    $interval = [int](Get-Variable -Name GuiTrafficIntervalMs -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
    if ($interval -ge 10) { return $interval }
    return 1000
}

function Show-GuiTrafficMonitor {
    <# .SYNOPSIS
        Opens the traffic monitor in the active window style, on the given adapter when it has one.
    #>
    param ($Row)
    $name = if ($Row) { [string]$Row.Name } else { $null }
    if ($script:GuiFlavor -eq 'Fluent') { Show-FluentTrafficDialog -AdapterName $name } else { Show-WinFormsTrafficDialog -AdapterName $name }
}

function Get-GuiUpdateState {
    <#
    .SYNOPSIS
        Compares this script with the latest release. Returns Status (Available, Current, Newer),
        Current, Latest and Release. Runs on the runner.
    #>
    param ([string]$Repository)
    $release = Get-NetworkScriptRelease -Repository $Repository
    $current = [version]$script:ScriptVersion
    $status = if ($release.Version -gt $current) { 'Available' } elseif ($release.Version -eq $current) { 'Current' } else { 'Newer' }
    return [pscustomobject]@{ Status = $status; Current = $current.ToString(); Latest = $release.Version.ToString(); Release = $release }
}

#endregion

#region Dialog helpers (pure functions) and dispatchers

function Get-GuiIPDialogDefaults {
    <#
    .SYNOPSIS
        The values the Configure IP dialog starts with: a profile or earlier input when given,
        otherwise the adapter's current settings. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Row, $Prefill)
    $fields = @('IPAddress', 'SubnetMask', 'Gateway', 'PrimaryDNS', 'SecondaryDNS')
    $result = @{}
    if ($Prefill) {
        foreach ($field in $fields) {
            $value = if ($Prefill -is [hashtable]) { $Prefill[$field] } elseif ($Prefill.PSObject.Properties[$field]) { $Prefill.$field } else { $null }
            $result[$field] = [string]$value
        }
        return $result
    }
    $address = @($Row.Addresses | Where-Object { $_ -notlike '169.254.*' } | Select-Object -First 1)
    if ($address.Count) {
        $parts = $address[0] -split '/'
        $result.IPAddress = $parts[0]
        $result.SubnetMask = ConvertTo-SubnetMaskText -PrefixLength ([int]$parts[1])
    } else {
        $result.IPAddress = ''
        $result.SubnetMask = '255.255.255.0'
    }
    $result.Gateway = [string]$Row.Gateway
    $dns = @($Row.DnsServers)
    $result.PrimaryDNS = if ($dns.Count) { [string]$dns[0] } else { '' }
    $result.SecondaryDNS = if ($dns.Count -gt 1) { [string]$dns[1] } else { '' }
    return $result
}

function Get-GuiProfileLabel {
    param ([Parameter(Mandatory=$true)]$ipProfile)
    $group = if ($ipProfile.Environment) { $ipProfile.Environment } else { 'General' }
    return "$group / $($ipProfile.Name)  -  $($ipProfile.IPAddress)"
}

function ConvertTo-GuiProfileRow {
    <# .SYNOPSIS
        A saved profile as a list row. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$ipProfile)
    $dns = @($ipProfile.PrimaryDNS, $ipProfile.SecondaryDNS | Where-Object { $_ })
    $v6Text = if ($ipProfile.IPv6Address) { ", $($ipProfile.IPv6Address)/$(if ($ipProfile.IPv6PrefixLength) { $ipProfile.IPv6PrefixLength } else { '64' })" } else { '' }
    return [pscustomobject]@{
        Name = [string]$ipProfile.Name
        Environment = if ($ipProfile.Environment) { [string]$ipProfile.Environment } else { 'General' }
        AddressText = "$($ipProfile.IPAddress) / $($ipProfile.SubnetMask)$v6Text"
        Gateway = if ($ipProfile.Gateway) { [string]$ipProfile.Gateway } else { 'None' }
        DnsText = $dns -join ', '
        Path = [string]$ipProfile.Path
        Profile = $ipProfile
    }
}

function New-GuiProfileRequest {
    <# .SYNOPSIS
        The Save-IPProfile parameters for checked settings. Pure function.
    #>
    param ([string]$Name, [string]$Environment, [string]$InterfaceName, [Parameter(Mandatory=$true)]$Values, [hashtable]$IPv6Values = @{})
    $request = @{
        Name = $Name.Trim(); Environment = ([string]$Environment).Trim(); Description = ''; InterfaceName = $InterfaceName
        IPAddress = $Values.IPAddress; SubnetMask = $Values.SubnetMask; Gateway = $Values.Gateway
        PrimaryDNS = $Values.PrimaryDNS; SecondaryDNS = $Values.SecondaryDNS
    }
    foreach ($key in $IPv6Values.Keys) { $request[$key] = [string]$IPv6Values[$key] }
    return $request
}

function Get-GuiToolDefault {
    <# .SYNOPSIS
        A tool field's starting value, taken from the selected adapter where that helps. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Tool, [Parameter(Mandatory=$true)]$Field, $Row)
    $key = "$($Tool.Id).$($Field.Name)"
    if ($Row) {
        $first = @($Row.Addresses | Where-Object { $_ -notlike '169.254.*' } | Select-Object -First 1)
        switch ($key) {
            'Ping.Target' { if ($Row.Gateway) { return $Row.Gateway } }
            'PortCheck.Target' { if ($Row.Gateway) { return $Row.Gateway } }
            'Vendor.Mac' { if ($Row.MacAddress) { return $Row.MacAddress } }
            'Subnet.Address' { if ($first.Count) { return ($first[0] -split '/')[0] } }
            'Subnet.Mask' { if ($first.Count) { return ($first[0] -split '/')[1] } }
        }
    }
    if ($key -eq 'Traceroute.Target') { return '1.1.1.1' }
    return $Field.Default
}

function Resolve-GuiUpdateRepository {
    <#
    .SYNOPSIS
        Checks the update source typed in Preferences. Returns owner/repository, or $null after
        saying why it was refused or when the user declines a repository that is not the official one.
        Empty text or 'default' means the official repository.
    #>
    param ([AllowEmptyString()][string]$Text, [string]$Current)
    $repository = if (-not $Text -or $Text.Trim() -ieq 'default') { Get-NetworkScriptDefaultRepository } else { ConvertTo-NetworkScriptRepository -Text $Text }
    if (-not $repository) {
        [void](Show-GuiMessage -Icon Warning -Title 'Update source' -Message ("'$($Text.Trim())' is not a GitHub repository.`n`n" +
            "Enter it as owner/repository, for example $(Get-NetworkScriptDefaultRepository), or as its github.com address."))
        return $null
    }
    if ($repository -ine $Current -and -not (Test-NetworkScriptOfficialRepository -Repository $repository)) {
        $answer = Show-GuiMessage -Icon Warning -Title 'Update source' -Buttons YesNo -DefaultButton Second -YesText 'Use this source' -NoText 'Cancel' `
            -Message ("Updates will come from github.com/$repository instead of the official repository.`n`n" +
            "An update replaces this script, which runs as administrator, with the code published there. " +
            "Use only a repository you trust.")
        if ($answer -ne 'Yes') { return $null }
    }
    return $repository
}

function Save-GuiPreferences {
    <#
    .SYNOPSIS
        Saves changed preferences. Returns $true when the window must restart to show them.
    #>
    param ([Parameter(Mandatory=$true)][hashtable]$Changes)
    $current = Get-NetworkPreferences
    $restart = $false
    foreach ($name in @($Changes.Keys)) {
        if ($current.$name -ne $Changes[$name]) {
            Set-NetworkPreference -Name $name -Value $Changes[$name]
            if ($name -in @('Theme', 'FluentStyle')) { $restart = $true }
        }
    }
    # Turning the Windows 11 style back on offers PowerShell 7 again when it is missing.
    if ($Changes['FluentStyle'] -eq $true -and $current.PowerShell7Prompt -ne 'Ask') { Set-NetworkPreference -Name PowerShell7Prompt -Value 'Ask' }
    return $restart
}

function Get-GuiIPDialogNote {
    <# .SYNOPSIS
        The note at the bottom of the Configure IP dialog. Pure function apart from the Remote
        Desktop check.
    #>
    param ($Prefill, $Row)
    $note = "Applying replaces the adapter's IPv4 address, gateway and DNS servers. A backup is made first and restored if something fails."
    if ($Prefill -and $Prefill.IPv6Address) {
        $prefix = if ($Prefill.IPv6PrefixLength) { $Prefill.IPv6PrefixLength } else { '64' }
        $note += " This profile also sets the static IPv6 address $($Prefill.IPv6Address)/$prefix."
    }
    if ($Row -and $Row.Kind -eq 'Wi-Fi') { $note += ' ' + (Get-WifiStaticAddressWarning) }
    return $note + (Get-GuiRemoteSessionWarning)
}

function Get-GuiIPv6DialogDefaults {
    <#
    .SYNOPSIS
        The values the IPv6 settings dialog starts with: earlier input when given, otherwise the
        adapter's current IPv6 settings (see Get-IPv6AdapterInfo). Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Info, $Prefill)
    $fields = @('IPAddress', 'PrefixLength', 'Gateway', 'PrimaryDNS', 'SecondaryDNS')
    $result = @{ Mode = 'Automatic'; IPAddress = ''; PrefixLength = '64'; Gateway = ''; PrimaryDNS = ''; SecondaryDNS = '' }
    if ($Prefill) {
        foreach ($field in $fields) {
            $value = if ($Prefill -is [hashtable]) { $Prefill[$field] } elseif ($Prefill.PSObject.Properties[$field]) { $Prefill.$field } else { $null }
            if ($null -ne $value) { $result[$field] = [string]$value }
        }
        $result.Mode = 'Static'
        return $result
    }
    $manual = @($Info.Addresses | Where-Object { $_.PrefixOrigin -eq 'Manual' -and $_.Scope -ne 'Link-local' })
    if ($manual.Count) {
        $result.Mode = 'Static'
        $result.IPAddress = [string]$manual[0].Address
        $result.PrefixLength = [string]$manual[0].PrefixLength
    }
    $result.Gateway = [string]$Info.Gateway
    $dns = @($Info.DnsServers)
    if ($dns.Count) { $result.PrimaryDNS = [string]$dns[0] }
    if ($dns.Count -gt 1) { $result.SecondaryDNS = [string]$dns[1] }
    return $result
}

function Get-GuiIPv6StateText {
    <# .SYNOPSIS
        One line about an adapter's IPv6 state for the IPv6 settings dialog. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Info)
    if (-not $Info.Enabled) { return 'IPv6 is turned off.' }
    $addresses = @($Info.Addresses | Where-Object { $_.Scope -in @('Global', 'Unique local') -and -not $_.Temporary } | ForEach-Object { "$($_.Address)/$($_.PrefixLength)" })
    if (-not $addresses.Count) { return "Now: $($Info.Mode)" }
    return "Now: $($Info.Mode), $($addresses -join ', ')"
}

function Show-GuiIPv6Dialog {
    param ([Parameter(Mandatory=$true)]$Row, [Parameter(Mandatory=$true)]$Info, $Prefill)
    if ($script:GuiFlavor -eq 'Fluent') { return (Show-FluentIPv6Dialog -Row $Row -Info $Info -Prefill $Prefill) }
    return (Show-WinFormsIPv6Dialog -Row $Row -Info $Info -Prefill $Prefill)
}

function Show-GuiIPDialog {
    param ([Parameter(Mandatory=$true)]$Row, $Prefill)
    $profiles = @(Get-IPProfiles)
    if ($script:GuiFlavor -eq 'Fluent') { return (Show-FluentIPDialog -Row $Row -Prefill $Prefill -Profiles $profiles) }
    return (Show-WinFormsIPDialog -Row $Row -Prefill $Prefill -Profiles $profiles)
}

#endregion

#region Actions shared by both windows

function Add-GuiActivity {
    <#
    .SYNOPSIS
        Adds lines to the window's activity list: either -Text with -Kind, or -Lines (Text, Kind).
    #>
    param ([string]$Text, [string]$Kind = 'Normal', [object[]]$Lines)
    $time = (Get-Date).ToString('HH:mm:ss')
    # @() around the if: an if statement unrolls a one-item array, and in Windows PowerShell 5.1 a
    # single PSCustomObject has no Count.
    $entries = @(if ($PSBoundParameters.ContainsKey('Lines')) {
        $Lines | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Time = $time; Text = [string]$_.Text; Kind = [string]$_.Kind; Raw = [string]$_.Text } }
    } else {
        [pscustomobject]@{ Time = $time; Text = $Text; Kind = $Kind; Raw = $Text }
    })
    if ($script:GuiActivitySink -and $entries.Count) {
        try { & $script:GuiActivitySink $entries }
        catch { Write-LogMessage -Message "Activity list failed: $($_.Exception.Message)" -Level "DEBUG" }
    }
}

function Set-GuiClipboardText {
    <#
    .SYNOPSIS
        Copies text to the clipboard and reports it in the status bar. Another app can hold the
        clipboard for a moment, so it retries and returns $false instead of throwing.
    #>
    param ([string]$Text, [string]$What = 'Text')
    if ([string]::IsNullOrEmpty($Text)) { return $false }
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        [System.Windows.Forms.Clipboard]::SetDataObject($Text, $true, 10, 100)
        Set-GuiStatus -Message "$What copied." -DurationMs 2000
        return $true
    } catch {
        Write-LogMessage -Message "Copy to the clipboard failed: $($_.Exception.Message)" -Level "DEBUG"
        Set-GuiStatus -Message 'The clipboard is in use by another app. Try again.' -DurationMs 4000
        return $false
    }
}

function Set-GuiStatus {
    <# .SYNOPSIS
        Shows a status message; a duration of 0 keeps it until the next one.
    #>
    param ([string]$Message, [int]$DurationMs = 4000)
    if ($script:GuiStatusSink) {
        try { & $script:GuiStatusSink $Message $DurationMs }
        catch { Write-LogMessage -Message "Status bar failed: $($_.Exception.Message)" -Level "DEBUG" }
    }
}

function Get-GuiLastResult {
    <# .SYNOPSIS
        The Boolean a configuration function returned, from output that may hold other objects.
    #>
    param ([object[]]$Output)
    $result = @($Output | Where-Object { $_ -is [bool] } | Select-Object -Last 1)
    return ($result.Count -eq 1 -and $result[0])
}

function Get-GuiFailureText {
    <# .SYNOPSIS
        The error lines from captured output, for a short failure message. Pure function.
    #>
    param ([object[]]$Lines, [int]$Max = 3)
    $errors = @($Lines | Where-Object { $_.Kind -eq 'Error' } | ForEach-Object { $_.Text.Trim() } | Select-Object -Unique -Last $Max)
    if ($errors.Count) { return ($errors -join "`n") }
    return 'The details are in the activity list.'
}

function Get-GuiRemoteSessionWarning {
    if ($env:SESSIONNAME -like 'RDP-*') {
        return "`n`nThis is a Remote Desktop session. If it runs over this adapter, the connection may drop."
    }
    return ''
}

function Test-GuiAdapterPresent {
    <#
    .SYNOPSIS
        Whether the adapter of a row is still there, checked just before an action on it: a USB,
        VPN or virtual adapter can disappear after the list was read. When it is gone, says so in
        Activity and the status bar and sets $script:GuiAdapterGone, so the window reads the list
        again. When Windows cannot be asked, the action goes ahead and reports its own error.
    #>
    param ($Row)
    if (-not $Row -or -not [string]$Row.Name) {
        Set-GuiStatus -Message 'Select an adapter first.' -DurationMs 4000
        return $false
    }
    try {
        $found = Invoke-GuiRunner -Background -ArgumentList @([string]$Row.Name) -ScriptBlock {
            param($Name) [bool](Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($Name)) -ErrorAction SilentlyContinue) } | Select-Object -Last 1
    } catch {
        Write-LogMessage -Message "Could not check the adapter before an action: $($_.Exception.Message)" -Level "DEBUG"
        return $true
    }
    if ($found) { return $true }
    $script:GuiAdapterGone = $true
    Add-GuiActivity -Text "The adapter '$($Row.Name)' is no longer there: unplugged, turned off in Device Manager or removed. Nothing was changed." -Kind 'Warning'
    Set-GuiStatus -Message "The adapter '$($Row.Name)' is no longer there." -DurationMs 6000
    Write-LogMessage -Message "Action skipped: adapter '$($Row.Name)' is gone" -Level "WARN"
    return $false
}

function Test-GuiAdapterNameUsable {
    <# .SYNOPSIS
        Says why an adapter's settings cannot be changed under its current name, if so. Returns $true when they can.
    #>
    param ([Parameter(Mandatory=$true)]$Row)
    $problem = Get-AdapterNameProblem -Name $Row.Name
    if (-not $problem) { return $true }
    [void](Show-GuiMessage -Icon Warning -Title 'Rename the adapter first' -Message "$problem`n`nRight-click the adapter and choose Rename, or press F2.")
    return $false
}

function Invoke-GuiEnableDhcp {
    <# .SYNOPSIS
        Asks, then switches an adapter to DHCP. Returns $true when it worked.
    #>
    param ([Parameter(Mandatory=$true)]$Row, [switch]$Confirmed)
    $name = $Row.Name
    if (-not (Test-GuiAdapterNameUsable -Row $Row)) { return $false }
    if (-not $Confirmed) {
        $answer = Show-GuiMessage -Title 'Use automatic settings (DHCP)' -Icon Question -Buttons YesNo -DefaultButton Second `
            -YesText 'Use DHCP' -NoText 'Cancel' -Message ("'$name' then gets its IPv4 address, gateway and DNS servers from the network. " +
            "Its current settings are replaced; a backup is made first. Getting an address can take up to 30 seconds." + (Get-GuiRemoteSessionWarning))
        if ($answer -ne 'Yes') { return $false }
    }
    Set-GuiStatus -Message "Switching $name to DHCP" -DurationMs 0
    Add-GuiActivity -Text "Switching $name to DHCP" -Kind 'Heading'
    $result = Invoke-GuiRunner -OnLines { param($Lines) Add-GuiActivity -Lines $Lines } -ArgumentList @($name) -ScriptBlock {
        param($Name) Set-DHCP -InterfaceName $Name -Confirm:$false }
    if (Get-GuiLastResult -Output $result.Output) {
        Set-GuiStatus -Message "$name now uses DHCP."
        return $true
    }
    Set-GuiStatus -Message "DHCP was not enabled on $name."
    [void](Show-GuiMessage -Icon Error -Title 'DHCP not enabled' -Message ("DHCP could not be enabled on '$name'.`n`n" + (Get-GuiFailureText -Lines $result.Lines)))
    return $false
}

function Invoke-GuiApplyStatic {
    <#
    .SYNOPSIS
        Applies checked static settings: confirms warnings, checks for an address conflict, then runs
        Set-StaticIP. Returns Applied, Failed or Back (the user wants to change the settings).
    #>
    param ([Parameter(Mandatory=$true)]$Row, [Parameter(Mandatory=$true)]$Check)
    $name = $Row.Name
    $values = $Check.Values
    $warnings = @($Check.Warnings)
    $currentAddresses = @($Row.Addresses | ForEach-Object { ($_ -split '/')[0] })
    if ($values.IPAddress -notin $currentAddresses) {
        Set-GuiStatus -Message "Checking whether $($values.IPAddress) is in use" -DurationMs 0
        $conflict = Invoke-GuiRunner -ArgumentList @($values.IPAddress, $name) -ScriptBlock {
            param($Address, $Name) Test-IPConflict -IPAddress $Address -InterfaceName $Name }
        if (@($conflict | Where-Object { $_ -eq $true }).Count) { $warnings += "Another device seems to use $($values.IPAddress) already." }
    }
    foreach ($warning in $warnings) {
        $answer = Show-GuiMessage -Title 'Check the settings' -Icon Warning -Buttons YesNo -DefaultButton Second `
            -YesText 'Apply anyway' -NoText 'Go back' -Message "$warning`n`nApply these settings anyway?"
        if ($answer -ne 'Yes') { Set-GuiStatus -Message 'Nothing was changed.'; return 'Back' }
    }

    $summary = "$($values.IPAddress)/$($values.PrefixLength)"
    Set-GuiStatus -Message "Applying $summary to $name" -DurationMs 0
    Add-GuiActivity -Text "Applying static IPv4 $summary to $name" -Kind 'Heading'
    $gateway = if ($values.Gateway) { $values.Gateway } else { $null }
    $secondary = if ($values.SecondaryDNS) { $values.SecondaryDNS } else { $null }
    $result = Invoke-GuiRunner -OnLines { param($Lines) Add-GuiActivity -Lines $Lines } `
        -ArgumentList @($name, $values.IPAddress, $values.SubnetMask, $gateway, $values.PrimaryDNS, $secondary) -ScriptBlock {
        param($Name, $Address, $Mask, $Gateway, $Primary, $Secondary)
        Set-StaticIP -InterfaceName $Name -IPAddress $Address -SubnetMask $Mask -Gateway $Gateway -PrimaryDNS $Primary -SecondaryDNS $Secondary -AcceptWarnings -Confirm:$false
    }
    if (Get-GuiLastResult -Output $result.Output) {
        Set-GuiStatus -Message "$name now uses $summary."
        return 'Applied'
    }
    Set-GuiStatus -Message "The settings were not applied to $name."
    [void](Show-GuiMessage -Icon Error -Title 'Settings not applied' -Message ("The static settings could not be applied to '$name'. " +
        "The script tried to restore the previous settings.`n`n" + (Get-GuiFailureText -Lines $result.Lines)))
    return 'Failed'
}

function Save-GuiProfile {
    <#
    .SYNOPSIS
        Saves settings as a profile, asking before it replaces one. With Original (a saved profile),
        the settings replace that profile, also when its name or group changed. Returns $true when saved,
        or with PassThru the saved file's path (or $null).
    #>
    param ([Parameter(Mandatory=$true)][hashtable]$ipProfile, $Original, [switch]$PassThru)
    try {
        $saved = if ($Original) { Save-IPProfileEdit -Original $Original -Settings $ipProfile } else { Save-IPProfile @ipProfile }
        if ($saved.Status -eq 'Exists') {
            $answer = Show-GuiMessage -Title 'Replace profile?' -Icon Question -Buttons YesNo -DefaultButton Second -YesText 'Replace' -NoText 'Keep the old one' `
                -Message "A profile named '$($saved.Name)' in the group '$($saved.Environment)' already exists. Replace it?"
            if ($answer -ne 'Yes') { if ($PassThru) { return $null }; return $false }
            $saved = if ($Original) { Save-IPProfileEdit -Original $Original -Settings $ipProfile -Replace } else { Save-IPProfile @ipProfile -Replace }
        }
        if ($saved.Status -eq 'NameConflict') {
            [void](Show-GuiMessage -Icon Warning -Title 'Profile not saved' -Message 'Another profile already uses this file name. Choose a different name or group.')
            if ($PassThru) { return $null }
            return $false
        }
        Add-GuiActivity -Text "Profile saved: $($saved.Name) ($($saved.Environment))" -Kind 'Success'
        if ($PassThru) { return [string]$saved.Path }
        return $true
    } catch {
        [void](Show-GuiMessage -Icon Error -Title 'Profile not saved' -Message "The profile could not be saved: $($_.Exception.Message)")
        if ($PassThru) { return $null }
        return $false
    }
}

function Test-GuiProfileInput {
    <#
    .SYNOPSIS
        Checks a profile in the profile editor: a name, and settings as Test-GuiStaticInput checks
        them. Returns Errors, Values, IsValid and Request (the Save-IPProfile parameters when valid).
        Pure function apart from the validators.
    #>
    param ([string]$Name, [string]$Environment, [string]$IPAddress, [string]$SubnetMask, [string]$Gateway, [string]$PrimaryDNS, [string]$SecondaryDNS,
        [string]$IPv6Address, [string]$IPv6PrefixLength, [string]$IPv6Gateway, [string]$IPv6PrimaryDNS, [string]$IPv6SecondaryDNS)
    $check = Test-GuiStaticInput -IPAddress $IPAddress -SubnetMask $SubnetMask -Gateway $Gateway -PrimaryDNS $PrimaryDNS -SecondaryDNS $SecondaryDNS
    $v6Check = Test-ProfileIPv6Input -IPv6Address $IPv6Address -IPv6PrefixLength $IPv6PrefixLength -IPv6Gateway $IPv6Gateway -IPv6PrimaryDNS $IPv6PrimaryDNS -IPv6SecondaryDNS $IPv6SecondaryDNS
    $errors = [ordered]@{}
    if ([string]::IsNullOrWhiteSpace($Name)) { $errors.ProfileName = 'Enter a name for the profile.' }
    foreach ($field in $check.Errors.Keys) { $errors[$field] = $check.Errors[$field] }
    foreach ($field in $v6Check.Errors.Keys) { $errors[$field] = $v6Check.Errors[$field] }
    $valid = $errors.Count -eq 0
    $request = if ($valid) { New-GuiProfileRequest -Name $Name -Environment $Environment -Values $check.Values -IPv6Values $v6Check.Values } else { $null }
    return [pscustomobject]@{ Errors = $errors; Values = $check.Values; IsValid = $valid; Request = $request }
}

function Get-GuiProfileEditorDefaults {
    <#
    .SYNOPSIS
        What the profile editor starts with: the profile's values, or for a new profile the
        adapter's current settings and a name made from them. Pure function.
    #>
    param ($IPProfile, $Row)
    $profileV6Fields = @('IPv6Address', 'IPv6PrefixLength', 'IPv6Gateway', 'IPv6PrimaryDNS', 'IPv6SecondaryDNS')
    if ($IPProfile) {
        $values = Get-GuiIPDialogDefaults -Row ([pscustomobject]@{}) -Prefill $IPProfile
        $values.Name = [string]$IPProfile.Name
        $values.Environment = if ([string]$IPProfile.Environment -eq 'General') { '' } else { [string]$IPProfile.Environment }
        foreach ($field in $profileV6Fields) { $values[$field] = if ($IPProfile.PSObject.Properties[$field] -or $IPProfile -is [hashtable]) { [string]$IPProfile.$field } else { '' } }
        return $values
    }
    if ($Row) {
        $values = Get-GuiIPDialogDefaults -Row $Row
        $values.Name = "$($Row.Name) $($values.IPAddress)".Trim()
    } else {
        $values = @{ IPAddress = ''; SubnetMask = '255.255.255.0'; Gateway = ''; PrimaryDNS = ''; SecondaryDNS = ''; Name = '' }
    }
    $values.Environment = ''
    foreach ($field in $profileV6Fields) { $values[$field] = '' }
    return $values
}

function Get-GuiAdapterChoiceLabel {
    <# .SYNOPSIS
        An adapter as an entry in an adapter list: its name and what it shows now. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Row)
    $summary = if ($Row.State -eq 'Up' -and $Row.Mode) { "$($Row.Mode), $($Row.Summary)" } else { [string]$Row.Summary }
    if (-not $summary) { return [string]$Row.Name }
    return "$($Row.Name)  -  $summary"
}

function Show-GuiProfileEditor {
    <# .SYNOPSIS
        The profile editor of the current window. Returns the Save-IPProfile parameters, or $null.
    #>
    param ($IPProfile, $Row, $Values, $Owner)
    $initial = if ($Values) { $Values } else { Get-GuiProfileEditorDefaults -IPProfile $IPProfile -Row $Row }
    $title = if ($IPProfile) { "Edit profile '$($IPProfile.Name)'" } else { 'New profile' }
    if ($script:GuiFlavor -eq 'Fluent') { return (Show-FluentProfileEditor -Title $title -Values $initial -Owner $Owner) }
    return (Show-WinFormsProfileEditor -Title $title -Values $initial -Owner $Owner)
}

function Invoke-GuiEditProfile {
    <#
    .SYNOPSIS
        Edits a saved profile, or makes a new one when IPProfile is not given. Opens the editor
        again with the typed values when saving is declined or refused. Returns the saved file's
        path, or $null when nothing was saved.
    #>
    param ($IPProfile, $Row, $Owner)
    $values = $null
    while ($true) {
        $request = Show-GuiProfileEditor -IPProfile $IPProfile -Row $Row -Values $values -Owner $Owner
        if (-not $request) { return $null }
        $path = Save-GuiProfile -IPProfile $request -Original $IPProfile -PassThru
        if ($path) { return $path }
        $values = @{}
        foreach ($key in @('Name', 'Environment', 'IPAddress', 'SubnetMask', 'Gateway', 'PrimaryDNS', 'SecondaryDNS',
                'IPv6Address', 'IPv6PrefixLength', 'IPv6Gateway', 'IPv6PrimaryDNS', 'IPv6SecondaryDNS')) { $values[$key] = [string]$request[$key] }
    }
}

function Invoke-GuiProfiles {
    <#
    .SYNOPSIS
        The IP profiles window, then Configure IP for the chosen profile on the chosen adapter.
        Returns $null when no profile was chosen, otherwise $true when settings were changed.
    #>
    param ([object[]]$Rows = @(), $Selected, [string]$Theme)
    $adapters = @($Rows | Where-Object { $_ })
    $choice = if ($script:GuiFlavor -eq 'Fluent') { Show-FluentProfilesDialog -Rows $adapters -Selected $Selected }
        else { Show-WinFormsProfilesDialog -Rows $adapters -Selected $Selected -Theme $Theme }
    if (-not $choice) { return $null }
    $target = @($adapters | Where-Object { $_.Name -eq $choice.AdapterName } | Select-Object -First 1)
    if (-not $target.Count) {
        [void](Show-GuiMessage -Icon Warning -Title 'Adapter not found' -Message "The adapter '$($choice.AdapterName)' is no longer there. Refresh and try again.")
        return $false
    }
    return (Invoke-GuiConfigureAdapter -Row $target[0] -Prefill $choice.Profile)
}

function Invoke-GuiConfigureAdapter {
    <#
    .SYNOPSIS
        The Configure IP flow: the settings dialog, then DHCP or static settings. Returns $true
        when something was changed.
    #>
    param ([Parameter(Mandatory=$true)]$Row, $Prefill)
    if (-not (Test-GuiAdapterNameUsable -Row $Row)) { return $false }
    $initial = $Prefill
    # The profile whose IPv6 part goes with the static settings: the one Configure IP was opened
    # with, or the one last chosen in the dialog's profile list.
    $v6Profile = $Prefill
    while ($true) {
        $choice = Show-GuiIPDialog -Row $Row -Prefill $initial
        if (-not $choice) { return $false }
        if ($choice.SaveProfile) { [void](Save-GuiProfile -IPProfile $choice.SaveProfile) }
        if ($choice.Mode -eq 'IPv6') { return (Invoke-GuiIPv6Settings -Row $Row) }
        if ($choice.Mode -eq 'DHCP') { return (Invoke-GuiEnableDhcp -Row $Row -Confirmed) }
        if ($choice.PSObject.Properties['Profile'] -and $choice.Profile) { $v6Profile = $choice.Profile }
        $outcome = Invoke-GuiApplyStatic -Row $Row -Check $choice.Check
        if ($outcome -eq 'Applied' -and $v6Profile -and $v6Profile.IPv6Address) {
            # A profile with IPv6 sets that too, once IPv4 worked.
            $v6 = Test-IPv6StaticInput -IPAddress $v6Profile.IPv6Address -PrefixLength $v6Profile.IPv6PrefixLength -Gateway $v6Profile.IPv6Gateway `
                -PrimaryDNS $v6Profile.IPv6PrimaryDNS -SecondaryDNS $v6Profile.IPv6SecondaryDNS
            if ($v6.IsValid) { [void](Invoke-GuiIPv6Change -Row $Row -Action Static -Values $v6.Values) }
            else { [void](Show-GuiMessage -Icon Warning -Title 'IPv6 not applied' -Message ("The profile's IPv6 settings are not valid: " + (@($v6.Errors.Values) -join ' '))) }
            return $true
        }
        if ($outcome -ne 'Back') { return ($outcome -eq 'Applied') }
        $initial = $choice.Check.Values
    }
}

function Invoke-GuiIPv6Change {
    <#
    .SYNOPSIS
        Runs one IPv6 change on the runner and reports it. Action is Static (with Values),
        Automatic, On or Off. Returns $true when it worked.
    #>
    param ([Parameter(Mandatory=$true)]$Row, [ValidateSet('Static', 'Automatic', 'On', 'Off')][string]$Action, $Values)
    $name = $Row.Name
    $text = switch ($Action) {
        'Static' { @("Applying static IPv6 $($Values.IPAddress)/$($Values.PrefixLength) to $name", "$name now uses $($Values.IPAddress)/$($Values.PrefixLength).") }
        'Automatic' { @("Switching IPv6 on $name to automatic", "$name gets its IPv6 settings from the network.") }
        'On' { @("Turning IPv6 on for $name", "IPv6 is on for $name.") }
        default { @("Turning IPv6 off for $name", "IPv6 is off for $name.") }
    }
    Set-GuiStatus -Message "$($text[0])" -DurationMs 0
    Add-GuiActivity -Text $text[0] -Kind 'Heading'
    $settings = if ($Values) { @($Values.IPAddress, [string]$Values.PrefixLength, $Values.Gateway, $Values.PrimaryDNS, $Values.SecondaryDNS) } else { @('', '', '', '', '') }
    $result = Invoke-GuiRunner -OnLines { param($Lines) Add-GuiActivity -Lines $Lines } -ArgumentList (@($name, $Action) + $settings) -ScriptBlock {
        param($Name, $Action, $Address, $Prefix, $Gateway, $Primary, $Secondary)
        switch ($Action) {
            'Static' { Set-StaticIPv6 -InterfaceName $Name -IPAddress $Address -PrefixLength $Prefix -Gateway $Gateway -PrimaryDNS $Primary -SecondaryDNS $Secondary -AcceptWarnings -Confirm:$false }
            'Automatic' { Set-IPv6Automatic -InterfaceName $Name -Confirm:$false }
            'On' { Set-IPv6Enabled -InterfaceName $Name -Enabled $true -Confirm:$false }
            default { Set-IPv6Enabled -InterfaceName $Name -Enabled $false -Confirm:$false }
        }
    }
    if (Get-GuiLastResult -Output $result.Output) {
        Set-GuiStatus -Message $text[1]
        return $true
    }
    Set-GuiStatus -Message "The IPv6 settings of $name were not changed."
    [void](Show-GuiMessage -Icon Error -Title 'IPv6 not changed' -Message ("The IPv6 settings of '$name' could not be changed. " +
        "The script tried to restore the previous settings.`n`n" + (Get-GuiFailureText -Lines $result.Lines)))
    return $false
}

function Invoke-GuiIPv6Settings {
    <#
    .SYNOPSIS
        The IPv6 settings flow: reads the adapter's IPv6 state, shows the dialog, confirms, then
        applies static or automatic IPv6, or turns IPv6 on or off. Returns $true when something
        was changed.
    #>
    param ([Parameter(Mandatory=$true)]$Row)
    $name = $Row.Name
    if (-not (Test-GuiAdapterNameUsable -Row $Row)) { return $false }
    Set-GuiStatus -Message "Reading the IPv6 settings of $name" -DurationMs 0
    $info = @(Invoke-GuiRunner -ArgumentList @([int]$Row.Index) -ScriptBlock { param($Index) Get-IPv6AdapterInfo -InterfaceIndex $Index -Connectivity '' })[0]
    Set-GuiStatus -Message ''
    if (-not $info) { return $false }
    if (-not $info.Enabled) {
        $answer = Show-GuiMessage -Title 'IPv6 settings' -Icon Question -Buttons YesNo -DefaultButton First -YesText 'Turn on' -NoText 'Cancel' `
            -Message "IPv6 is turned off for '$name'. Turn it on? The adapter then gets its IPv6 settings from the network."
        if ($answer -ne 'Yes') { return $false }
        return (Invoke-GuiIPv6Change -Row $Row -Action On)
    }
    $initial = $null
    while ($true) {
        $choice = Show-GuiIPv6Dialog -Row $Row -Info $info -Prefill $initial
        if (-not $choice) { return $false }
        switch ($choice.Mode) {
            'Off' {
                $answer = Show-GuiMessage -Title 'Turn IPv6 off' -Icon Warning -Buttons YesNo -DefaultButton Second -YesText 'Turn off' -NoText 'Cancel' `
                    -Message ("IPv4 keeps working. Microsoft advises against turning IPv6 off: Windows prefers it and some features expect it. " +
                    "Do it only when IPv6 on this network causes problems." + (Get-GuiRemoteSessionWarning))
                if ($answer -ne 'Yes') { return $false }
                return (Invoke-GuiIPv6Change -Row $Row -Action Off)
            }
            'Automatic' { return (Invoke-GuiIPv6Change -Row $Row -Action Automatic) }
            default {
                $back = $false
                foreach ($warning in @($choice.Check.Warnings)) {
                    $answer = Show-GuiMessage -Title 'Check the settings' -Icon Warning -Buttons YesNo -DefaultButton Second `
                        -YesText 'Apply anyway' -NoText 'Go back' -Message "$warning`n`nApply these settings anyway?"
                    if ($answer -ne 'Yes') { $back = $true; break }
                }
                if (-not $back) { return (Invoke-GuiIPv6Change -Row $Row -Action Static -Values $choice.Check.Values) }
                Set-GuiStatus -Message 'Nothing was changed.'
                $initial = $choice.Check.Values
            }
        }
    }
}

function Invoke-GuiRenewLease {
    <#
    .SYNOPSIS
        Renews the DHCP lease of an adapter that uses DHCP, and the DHCPv6 lease when it has an IPv6
        address from a DHCPv6 server. Returns $true when a lease was renewed.
    #>
    param ([Parameter(Mandatory=$true)]$Row)
    $name = $Row.Name
    $leases = @()
    if ($Row.Mode -eq 'DHCP') { $leases += 'IPv4' }
    if ($Row.IPv6FromDhcp) { $leases += 'IPv6' }
    if (-not $leases.Count) {
        [void](Show-GuiMessage -Title 'Renew lease' -Message "'$name' uses static settings. Renewing a lease only applies to adapters that use DHCP or DHCPv6.")
        return $false
    }
    Set-GuiStatus -Message "Renewing the lease of $name" -DurationMs 0
    Add-GuiActivity -Text "Renewing the lease of $name" -Kind 'Heading'
    $renewed = @()
    $failures = @()
    foreach ($family in $leases) {
        $label = if ($family -eq 'IPv6') { 'DHCPv6' } else { 'DHCP' }
        try {
            [void](Invoke-GuiRunner -ArgumentList @($name, $family) -ScriptBlock {
                param($Name, $Family)
                if ($Family -eq 'IPv6') { Invoke-IPv6DhcpRenewal -InterfaceName $Name } else { Invoke-InterfaceDHCPRenewal -InterfaceName $Name } })
            Add-GuiActivity -Text "[OK] $label lease renewed on $name" -Kind 'Success'
            Write-LogMessage -Message "$label lease renewed on $name from the window" -Level "INFO"
            $renewed += $label
        } catch {
            Add-GuiActivity -Text "[FAIL] ${label}: $($_.Exception.Message)" -Kind 'Error'
            $failures += "The $label lease could not be renewed: $($_.Exception.Message)"
        }
    }
    if ($failures.Count) {
        Set-GuiStatus -Message $(if ($renewed.Count) { "The $($renewed -join ' and ') lease of $name was renewed; see Activity." } else { "The lease of $name was not renewed." })
        [void](Show-GuiMessage -Icon Warning -Title 'Lease not renewed' -Message ($failures -join "`n`n"))
    } else {
        Set-GuiStatus -Message "$($renewed -join ' and ') lease renewed on $name."
    }
    return ($renewed.Count -gt 0)
}

function Invoke-GuiConnectivityTest {
    param ([Parameter(Mandatory=$true)]$Row, [switch]$Quick)
    $name = $Row.Name
    Set-GuiStatus -Message "Testing the connection of $name" -DurationMs 0
    Add-GuiActivity -Text "Connection test for $name" -Kind 'Heading'
    # The function prints a title line first (the activity list already has one) and ===== rules,
    # which only make sense in the console.
    $result = Invoke-GuiRunner -ArgumentList @($name, [bool]$Quick) -ScriptBlock {
        param($Name, $QuickTest) Test-NetworkConnectivity -InterfaceName $Name -QuickTest $QuickTest } -OnLines {
        param($Lines) Add-GuiActivity -Lines @($Lines | Where-Object { $_.Text -notlike 'Performing network connectivity test*' -and $_.Text -notmatch '^\s*=+\s*$' }) }
    $passed = Get-GuiLastResult -Output $result.Output
    Set-GuiStatus -Message $(if ($passed) { "The connection of $name works." } else { "The test found problems on $name; see Activity." })
    return $passed
}

function Invoke-GuiCheckUpdates {
    <#
    .SYNOPSIS
        Checks for a newer release and installs it after asking. Returns Restart when the window
        should restart with the new version.
    #>
    Set-GuiStatus -Message 'Checking for updates' -DurationMs 0
    $repository = Get-NetworkScriptUpdateRepository
    $source = if (Test-NetworkScriptOfficialRepository -Repository $repository) { 'the GitHub release' } else { "the GitHub release of $repository, which is not the official repository" }
    try { $state = Invoke-GuiRunner -ArgumentList @($repository) -ScriptBlock { param($Repository) Get-GuiUpdateState -Repository $Repository } | Select-Object -Last 1 }
    catch {
        Set-GuiStatus -Message 'The update check failed.'
        [void](Show-GuiMessage -Icon Warning -Title 'Updates' -Message "Could not check for updates: $($_.Exception.Message)")
        return $null
    }
    switch ($state.Status) {
        'Current' { Set-GuiStatus -Message "Version $($state.Current) is the latest."; [void](Show-GuiMessage -Title 'Updates' -Message "You have the latest version ($($state.Current))."); return $null }
        'Newer' { Set-GuiStatus -Message 'No update needed.'; [void](Show-GuiMessage -Title 'Updates' -Message "This copy ($($state.Current)) is newer than the latest release ($($state.Latest))."); return $null }
    }
    Set-GuiStatus -Message "Version $($state.Latest) is available."
    $answer = Show-GuiMessage -Title 'Update available' -Icon Question -Buttons YesNoCancel -YesText 'Install' -NoText 'Release notes' `
        -Message ("Version $($state.Latest) is available; you have $($state.Current).`n`nThe update is downloaded from $source and checked " +
        "against its SHA-256 digest before it replaces this script. The current script is backed up first.")
    if ($answer -eq 'No') { try { Start-Process -FilePath $state.Release.ReleaseUrl } catch { Write-LogMessage -Message "Could not open the release notes: $_" -Level "DEBUG" }; return $null }
    if ($answer -ne 'Yes') { return $null }
    Set-GuiStatus -Message "Installing version $($state.Latest)" -DurationMs 0
    try {
        $backup = Invoke-GuiRunner -ArgumentList @($state.Release, $script:ApplicationPath) -ScriptBlock {
            param($Release, $Path) Install-NetworkScriptRelease -Release $Release -CurrentScriptPath $Path } | Select-Object -Last 1
    } catch {
        Set-GuiStatus -Message 'The update failed.'
        [void](Show-GuiMessage -Icon Error -Title 'Update failed' -Message "The update failed and the script was not changed:`n`n$($_.Exception.Message)")
        return $null
    }
    Add-GuiActivity -Text "[OK] Updated to version $($state.Latest). Backup: $backup" -Kind 'Success'
    $restart = Show-GuiMessage -Title 'Update installed' -Icon Information -Buttons YesNo -YesText 'Restart now' -NoText 'Later' `
        -Message "Version $($state.Latest) is installed. Restart the window to use it?"
    if ($restart -eq 'Yes') { return 'Restart' }
    return $null
}

function Invoke-GuiExportData {
    try {
        $path = Export-UserData -NoPrompt 6>$null | Select-Object -Last 1
    } catch {
        [void](Show-GuiMessage -Icon Error -Title 'Export failed' -Message "Your data could not be exported: $($_.Exception.Message)")
        return
    }
    $answer = Show-GuiMessage -Title 'Data exported' -Buttons YesNo -YesText 'Show the file' -NoText 'Close' -Message "Your data was saved to:`n$path"
    if ($answer -eq 'Yes') { Start-Process -FilePath 'explorer.exe' -ArgumentList "/select,`"$path`"" }
}

function Invoke-GuiDeleteLogs {
    $answer = Show-GuiMessage -Title 'Delete logs' -Icon Warning -Buttons YesNo -DefaultButton Second -YesText 'Delete logs' -NoText 'Cancel' `
        -Message 'Delete all log files and the logging choice? Profiles and backups stay. You will be asked about logging again.'
    if ($answer -ne 'Yes') { return $false }
    $count = Clear-NetworkLogFiles 6>$null
    [void](Show-GuiMessage -Title 'Logs deleted' -Message "$count file(s) were deleted. Logging is off until you turn it on again.")
    return $true
}

function Invoke-GuiDeleteAllData {
    $answer = Show-GuiMessage -Title 'Delete all local data' -Icon Warning -Buttons YesNo -DefaultButton Second -YesText 'Delete everything' -NoText 'Cancel' `
        -Message ("Permanently delete everything this script stored on this PC: logs, the logging choice, preferences, the selected adapter, " +
        "saved IP profiles and backups?`n`nThe script itself stays. This cannot be undone.")
    if ($answer -ne 'Yes') { return $false }
    $count = Clear-NetworkLocalData 6>$null
    [void](Show-GuiMessage -Title 'Data deleted' -Message "$count item(s) were deleted. Logging is off until you turn it on again.")
    return $true
}

function Open-GuiLogFile {
    if (Test-Path -LiteralPath $script:LogFile) { Start-Process -FilePath 'notepad.exe' -ArgumentList "`"$script:LogFile`"" }
    else { [void](Show-GuiMessage -Title 'Log' -Message $(if ($script:LoggingConsent) { 'The log is empty so far.' } else { 'Logging is off, so there is no log. Turn it on under Privacy.' })) }
}

function Open-GuiDataFolder {
    Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$script:AppDataDir`""
}

function Show-GuiDocumentation {
    if (-not (Open-NetworkDocumentation)) {
        [void](Show-GuiMessage -Title 'Documentation' -Message "No web browser opened. The documentation is at:`n$script:DocumentationUrl")
    }
}

function Show-GuiAbout {
    [void](Show-GuiMessage -Title 'About Network Configuration' -Message ("Network Configuration $script:ScriptVersion`n" +
        "PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))`n`n" +
        "Manage IPv4 settings, test connections and troubleshoot Windows network adapters.`n`n" +
        "Data folder: $script:AppDataDir`nhttps://github.com/Dantdmnl/Network_Configuration_Script"))
}

#region Hidden addresses, renaming and copying

function Hide-GuiAddressText {
    <#
    .SYNOPSIS
        Hides the last part of IPv4 addresses (192.168.1.xxx, as in the log), the interface part of
        IPv6 addresses (2001:db8:1:2:xxxx:xxxx:xxxx:xxxx, as in the log) and the device part of MAC
        addresses (00-11-22-xx-xx-xx) in a text. Subnet masks stay readable. Pure function.
    #>
    param ([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    # IPv6 first: an IPv4-mapped IPv6 address would otherwise be cut in two.
    $masked = [regex]::Replace($Text, '(?<![0-9A-Za-z:.%])(?=[0-9A-Fa-f:.%]*:)[0-9A-Fa-f:.]+(%[0-9A-Za-z]+)?(?![0-9A-Za-z:.%])', {
        param($match)
        $parsed = $null
        if ($match.Value.Length -lt 3 -or -not [System.Net.IPAddress]::TryParse($match.Value, [ref]$parsed) -or
            $parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) { return $match.Value }
        $bytes = $parsed.GetAddressBytes()
        $network = for ($i = 0; $i -lt 8; $i += 2) { '{0:x}' -f (([int]$bytes[$i] -shl 8) -bor [int]$bytes[$i + 1]) }
        return (($network -join ':') + ':xxxx:xxxx:xxxx:xxxx')
    })
    $masked = [regex]::Replace($masked, '(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})(?![\d.])', {
        param($match)
        if ($match.Value -match '^255\.' -or $match.Value -eq '0.0.0.0') { return $match.Value }
        return $match.Groups[1].Value + 'xxx'
    })
    return [regex]::Replace($masked, '(?<![0-9A-Fa-f])([0-9A-Fa-f]{2}([-:])[0-9A-Fa-f]{2}\2[0-9A-Fa-f]{2})\2[0-9A-Fa-f]{2}\2[0-9A-Fa-f]{2}\2[0-9A-Fa-f]{2}(?![0-9A-Fa-f])', {
        param($match)
        $separator = $match.Groups[2].Value
        return $match.Groups[1].Value + ('{0}xx{0}xx{0}xx' -f $separator)
    })
}

function Get-GuiDisplayText {
    <# .SYNOPSIS
        A text as the window shows it: with addresses hidden when Hide addresses is on.
    #>
    param ([string]$Text)
    if ($script:GuiHideAddresses) { return (Hide-GuiAddressText -Text $Text) }
    return $Text
}

function Set-GuiHideAddresses {
    <# .SYNOPSIS
        Turns Hide addresses on or off for the window and remembers it.
    #>
    param ([Parameter(Mandatory=$true)][bool]$Hidden)
    $script:GuiHideAddresses = $Hidden
    try { Set-NetworkPreference -Name HideAddresses -Value $Hidden }
    catch { Write-LogMessage -Message "Could not remember Hide addresses: $($_.Exception.Message)" -Level "DEBUG" }
    Set-GuiStatus -Message $(if ($Hidden) { 'Addresses are hidden, also after a restart. Copy still gives the full values.' } else { 'Addresses are shown.' }) -DurationMs 4000
}

function Get-GuiAdapterCopyText {
    <# .SYNOPSIS
        What Copy puts on the clipboard for an adapter: its IPv4 or IPv6 addresses, MAC address or
        name. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Row, [ValidateSet('IPv4', 'IPv6', 'MAC', 'Name')][string]$What)
    switch ($What) {
        'IPv4' { return (@($Row.Addresses | ForEach-Object { ($_ -split '/')[0] }) -join [Environment]::NewLine) }
        'IPv6' { return (@($Row.IPv6Addresses | ForEach-Object { ($_ -split '/')[0] }) -join [Environment]::NewLine) }
        'MAC' { return [string]$Row.MacAddress }
        default { return [string]$Row.Name }
    }
}

function Open-GuiNetworkConnections {
    <# .SYNOPSIS
        Opens the Windows Network Connections folder (ncpa.cpl).
    #>
    try { Start-Process -FilePath 'control.exe' -ArgumentList 'ncpa.cpl' -ErrorAction Stop }
    catch { [void](Show-GuiMessage -Icon Warning -Title 'Network Connections' -Message "Network Connections could not be opened: $($_.Exception.Message)") }
}

function Show-GuiInputDialog {
    <#
    .SYNOPSIS
        Asks for one line of text. Validate gets the text and returns an error message, or nothing
        when the text is fine. Returns the text, or $null when cancelled.
    #>
    param ([string]$Title, [string]$Prompt, [string]$Text = '', [string]$OkText = 'OK', [scriptblock]$Validate)
    if ($script:GuiFlavor -eq 'Fluent') { return (Show-FluentInputDialog -Title $Title -Prompt $Prompt -Text $Text -OkText $OkText -Validate $Validate) }
    return (Show-WinFormsInputDialog -Title $Title -Prompt $Prompt -Text $Text -OkText $OkText -Validate $Validate)
}

function Invoke-GuiRenameAdapter {
    <#
    .SYNOPSIS
        Asks for a new name and renames the adapter. Returns $true when it was renamed.
    #>
    param ([Parameter(Mandatory=$true)]$Row)
    $oldName = [string]$Row.Name
    $taken = @(Invoke-GuiRunner -ScriptBlock { @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) })
    # A closure: the dialog runs this with its own variables on the stack.
    $check = { param($Value) Test-AdapterNewName -NewName $Value -CurrentName $oldName -ExistingNames $taken }.GetNewClosure()
    $newName = Show-GuiInputDialog -Title 'Rename adapter' -Prompt "New name for '$oldName':" -Text $oldName -OkText 'Rename' -Validate $check
    if ($null -eq $newName) { return $false }
    $newName = $newName.Trim()
    if ($newName -ceq $oldName) { return $false }
    Set-GuiStatus -Message "Renaming $oldName" -DurationMs 0
    try {
        Invoke-GuiRunner -ArgumentList @($oldName, $newName) -ScriptBlock { param($Name, $NewName) Rename-NetworkAdapterSafe -Name $Name -NewName $NewName }
        Add-GuiActivity -Text "[OK] Adapter renamed: $oldName -> $newName" -Kind 'Success'
        Set-GuiStatus -Message "$oldName is now called $newName."
        return $true
    } catch {
        Add-GuiActivity -Text "[FAIL] $oldName was not renamed: $($_.Exception.Message)" -Kind 'Error'
        Set-GuiStatus -Message "$oldName was not renamed."
        [void](Show-GuiMessage -Icon Warning -Title 'Adapter not renamed' -Message "'$oldName' could not be renamed: $($_.Exception.Message)")
        return $false
    }
}

#endregion

function Get-GuiShortcutList {
    <# .SYNOPSIS
        Keyboard shortcuts of the window, as groups of key and action. Pure function.
    #>
    return [ordered]@{
        'Adapter' = @(@('Ctrl+E', 'Configure IP settings'), @('Ctrl+6', 'IPv6 settings'), @('Ctrl+D', 'Use DHCP (asks first)'), @('Ctrl+R', 'Renew the lease'),
            @('Ctrl+T', 'Test the connection'), @('Ctrl+M', 'Traffic monitor'), @('Ctrl+Shift+C', 'Copy the IPv4 address'), @('F2', 'Rename the adapter'), @('F5', 'Refresh'))
        'Window' = @(@('Ctrl+P', 'IP profiles'), @('Ctrl+K', 'Open the Tools menu'), @('Ctrl+S', 'Export adapters'), @('Ctrl+C', 'Copy the selected Activity lines'),
            @('Ctrl+H', 'Hide or show addresses'), @('Ctrl+,', 'Preferences'), @('Ctrl+L', 'Switch to the console menu'), @('F1', 'Keyboard shortcuts'))
        'IP profiles' = @(@('Enter', 'Apply the profile (shows it first)'), @('Ctrl+N', 'New profile'), @('F2', 'Edit the profile'), @('Delete', 'Delete the profile (asks first)'),
            @('Ctrl+O', 'Open the profiles folder'), @('Esc', 'Close'))
        'Right-click' = @(@('Adapter', 'Commands and copy for that adapter'), @('Details', 'Copy one value or all'), @('Activity', 'Copy lines or clear'))
    }
}

#endregion

#endregion

#region Windows 11 Style Window (WPF, PowerShell 7.5+)

# Windows 11 styling comes from WPF ThemeMode: Mica, accent color, rounded controls and automatic
# light and dark mode. XAML uses XML character references for icons so this file stays ASCII.

function ConvertTo-XmlText {
    param ([string]$Text)
    return [System.Security.SecurityElement]::Escape([string]$Text)
}

function Get-FluentKindStyleXaml {
    <# .SYNOPSIS
        A TextBlock style that colors text by its Kind (Success, Warning, Error, Heading, Muted).
    #>
    param ([string]$Key = 'KindText')
    return @"
<Style x:Key="$Key" TargetType="TextBlock">
  <Setter Property="TextWrapping" Value="Wrap"/>
  <Style.Triggers>
    <DataTrigger Binding="{Binding Kind}" Value="Success"><Setter Property="Foreground" Value="{DynamicResource SystemFillColorSuccessBrush}"/></DataTrigger>
    <DataTrigger Binding="{Binding Kind}" Value="Warning"><Setter Property="Foreground" Value="{DynamicResource SystemFillColorCautionBrush}"/></DataTrigger>
    <DataTrigger Binding="{Binding Kind}" Value="Error"><Setter Property="Foreground" Value="{DynamicResource SystemFillColorCriticalBrush}"/></DataTrigger>
    <DataTrigger Binding="{Binding Kind}" Value="Heading"><Setter Property="Foreground" Value="{DynamicResource AccentTextFillColorPrimaryBrush}"/><Setter Property="FontWeight" Value="SemiBold"/></DataTrigger>
    <DataTrigger Binding="{Binding Kind}" Value="Muted"><Setter Property="Foreground" Value="{DynamicResource TextFillColorSecondaryBrush}"/></DataTrigger>
  </Style.Triggers>
</Style>
"@
}

function Set-FluentWindowFit {
    <#
    .SYNOPSIS
        Keeps a window inside the work area of its screen. Call it when the window is loaded.
    #>
    param ([Parameter(Mandatory=$true)][System.Windows.Window]$Window)
    try {
        $handle = (New-Object System.Windows.Interop.WindowInteropHelper($Window)).Handle
        $screenArea = [System.Windows.Forms.Screen]::FromHandle($handle).WorkingArea
        $dpi = [System.Windows.Media.VisualTreeHelper]::GetDpi($Window)
        $areaLeft = $screenArea.X / $dpi.DpiScaleX; $areaTop = $screenArea.Y / $dpi.DpiScaleY
        $areaWidth = $screenArea.Width / $dpi.DpiScaleX; $areaHeight = $screenArea.Height / $dpi.DpiScaleY
        if ($Window.MinWidth -gt $areaWidth - 16) { $Window.MinWidth = [Math]::Max(0, $areaWidth - 16) }
        if ($Window.MinHeight -gt $areaHeight - 16) { $Window.MinHeight = [Math]::Max(0, $areaHeight - 16) }
        $width = $Window.ActualWidth; $height = $Window.ActualHeight
        if ($width -gt $areaWidth - 16) { $width = $areaWidth - 16; $Window.Width = $width }
        if ($height -gt $areaHeight - 16) {
            $height = $areaHeight - 16
            if ($Window.SizeToContent -eq 'Height' -or $Window.SizeToContent -eq 'WidthAndHeight') { $Window.MaxHeight = $height } else { $Window.Height = $height }
        }
        $Window.Left = [Math]::Min([Math]::Max($Window.Left, $areaLeft), $areaLeft + [Math]::Max(0, $areaWidth - $width))
        $Window.Top = [Math]::Min([Math]::Max($Window.Top, $areaTop), $areaTop + [Math]::Max(0, $areaHeight - $height))
    } catch {
        Write-LogMessage -Message "Could not fit the window to the screen: $($_.Exception.Message)" -Level "DEBUG"
    }
}

function Set-FluentDisabledLook {
    <#
    .SYNOPSIS
        Makes unavailable buttons, check boxes and option buttons clearly faded. The Windows 11 theme
        only dims their text a little, and icon glyphs keep their color. Call it when the window is loaded.
    #>
    param ([Parameter(Mandatory=$true)][System.Windows.DependencyObject]$Root)
    $pending = New-Object System.Collections.Stack
    $pending.Push($Root)
    while ($pending.Count -gt 0) {
        $node = $pending.Pop()
        if ($node -is [System.Windows.Controls.Primitives.ButtonBase]) {
            $node.Opacity = $(if ($node.IsEnabled) { 1.0 } else { 0.4 })
            $node.Add_IsEnabledChanged({
                param($disabledSender)
                $disabledSender.Opacity = $(if ($disabledSender.IsEnabled) { 1.0 } else { 0.4 })
            })
        }
        foreach ($child in [System.Windows.LogicalTreeHelper]::GetChildren($node)) {
            if ($child -is [System.Windows.DependencyObject]) { $pending.Push($child) }
        }
    }
}

function Show-FluentWindowDialog {
    <# .SYNOPSIS
        Shows a dialog over Owner or the main window (or centered on screen before it exists).
    #>
    param ([Parameter(Mandatory=$true)][System.Windows.Window]$Window, $Owner)
    $owner = if ($Owner -is [System.Windows.Window]) { $Owner } else { $script:FluentMainWindow }
    if ($owner -and $owner.IsLoaded -and $owner.IsVisible) { $Window.Owner = $owner }
    else { $Window.WindowStartupLocation = [System.Windows.WindowStartupLocation]::CenterScreen; $Window.ShowInTaskbar = $true }
    $Window.Add_Loaded({ param($windowSender) Set-FluentWindowFit -Window $windowSender; Set-FluentDisabledLook -Root $windowSender })
    return $Window.ShowDialog()
}

function Get-FluentMessageButtonSpec {
    <# .SYNOPSIS
        The buttons of a message: Result (returned value) and Text (label). Pure function.
    #>
    param ([string]$Buttons = 'OK', [string]$YesText, [string]$NoText)
    $yes = [pscustomobject]@{ Result = 'Yes'; Text = $(if ($YesText) { $YesText } else { 'Yes' }) }
    $no = [pscustomobject]@{ Result = 'No'; Text = $(if ($NoText) { $NoText } else { 'No' }) }
    switch ($Buttons) {
        'YesNo' { $yes; $no }
        'YesNoCancel' { $yes; $no; [pscustomobject]@{ Result = 'Cancel'; Text = 'Cancel' } }
        'OKCancel' { [pscustomobject]@{ Result = 'OK'; Text = $(if ($YesText) { $YesText } else { 'OK' }) }; [pscustomobject]@{ Result = 'Cancel'; Text = 'Cancel' } }
        default { [pscustomobject]@{ Result = 'OK'; Text = 'OK' } }
    }
}

function Show-FluentMessage {
    <# .SYNOPSIS
        Windows 11 style message dialog. Returns OK, Yes, No or Cancel.
    #>
    param (
        [Parameter(Mandatory=$true)][string]$Message,
        [string]$Title = 'Network Configuration',
        [ValidateSet('OK', 'OKCancel', 'YesNo', 'YesNoCancel')][string]$Buttons = 'OK',
        [ValidateSet('None', 'Information', 'Warning', 'Error', 'Question')][string]$Icon = 'Information',
        [ValidateSet('First', 'Second')][string]$DefaultButton = 'First',
        [string]$YesText,
        [string]$NoText
    )
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Network Configuration" Width="480" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <Grid Margin="24,20,24,24">
      <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
      <TextBlock x:Name="Glyph" FontFamily="Segoe Fluent Icons, Segoe MDL2 Assets" FontSize="24" Margin="0,4,16,0" VerticalAlignment="Top"/>
      <TextBlock x:Name="Heading" Grid.Column="1" FontSize="20" FontWeight="SemiBold" TextWrapping="Wrap"/>
      <ScrollViewer Grid.Row="1" Grid.Column="1" MaxHeight="380" Margin="0,10,0,0" VerticalScrollBarVisibility="Auto">
        <TextBlock x:Name="Body" TextWrapping="Wrap"/>
      </ScrollViewer>
    </Grid>
    <Border Grid.Row="1" Padding="24,20" BorderThickness="0,1,0,0"
            Background="{DynamicResource SolidBackgroundFillColorBaseBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <StackPanel x:Name="ButtonPanel" Orientation="Horizontal" HorizontalAlignment="Right"/>
    </Border>
  </Grid>
</Window>
'@
    $dialog = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $dialog.Title = $Title
    $dialog.FindName('Heading').Text = $Title
    $dialog.FindName('Body').Text = $Message
    $glyph = $dialog.FindName('Glyph')
    $iconMap = @{
        Information = @([char]0xE946, 'AccentFillColorDefaultBrush')
        Question = @([char]0xE9CE, 'AccentFillColorDefaultBrush')
        Warning = @([char]0xE7BA, 'SystemFillColorCautionBrush')
        Error = @([char]0xEA39, 'SystemFillColorCriticalBrush')
    }
    if ($iconMap.ContainsKey($Icon)) {
        $glyph.Text = [string]$iconMap[$Icon][0]
        $glyph.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, $iconMap[$Icon][1])
    } else {
        $glyph.Visibility = [System.Windows.Visibility]::Collapsed
    }
    $specs = @(Get-FluentMessageButtonSpec -Buttons $Buttons -YesText $YesText -NoText $NoText)
    $defaultIndex = if ($DefaultButton -eq 'Second' -and $specs.Count -gt 1) { 1 } else { 0 }
    $cancelResult = switch ($Buttons) { 'YesNo' { 'No' } 'OK' { 'OK' } default { 'Cancel' } }
    $dialog.Tag = $cancelResult
    $msgPanel = $dialog.FindName('ButtonPanel')
    for ($i = 0; $i -lt $specs.Count; $i++) {
        $button = New-Object System.Windows.Controls.Button
        $button.Content = $specs[$i].Text
        $button.Tag = $specs[$i].Result
        $button.MinWidth = 96
        $button.Margin = [System.Windows.Thickness]::new($(if ($i -gt 0) { 8 } else { 0 }), 0, 0, 0)
        if ($i -eq $defaultIndex) {
            $button.IsDefault = $true
            $button.SetResourceReference([System.Windows.FrameworkElement]::StyleProperty, 'AccentButtonStyle')
        }
        if ($specs[$i].Result -eq $cancelResult) { $button.IsCancel = $true }
        $button.Add_Click({ param($eventSender) $dialog.Tag = [string]$eventSender.Tag; $dialog.Close() })
        [void]$msgPanel.Children.Add($button)
    }
    $dialog.Add_ContentRendered({ $msgPanel.Children[$defaultIndex].Focus() | Out-Null })
    [void](Show-FluentWindowDialog -Window $dialog)
    return [string]$dialog.Tag
}

function Show-FluentShortcuts {
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Keyboard shortcuts" Width="460" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <StackPanel Margin="24,20,24,24">
    <TextBlock Text="Keyboard shortcuts" FontSize="20" FontWeight="SemiBold" Margin="0,0,0,4"/>
    <ScrollViewer MaxHeight="560" VerticalScrollBarVisibility="Auto"><StackPanel x:Name="Groups" Margin="0,0,8,0"/></ScrollViewer>
    <Button x:Name="CloseButton" Content="Close" HorizontalAlignment="Right" MinWidth="96" Margin="0,20,0,0" IsDefault="True" IsCancel="True"/>
  </StackPanel>
</Window>
'@
    $keysWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $groups = Get-GuiShortcutList
    $panel = $keysWindow.FindName('Groups')
    foreach ($groupName in $groups.Keys) {
        $header = New-Object System.Windows.Controls.TextBlock
        $header.Text = $groupName
        $header.FontWeight = [System.Windows.FontWeights]::SemiBold
        $header.Margin = [System.Windows.Thickness]::new(0, 14, 0, 6)
        [void]$panel.Children.Add($header)
        foreach ($entry in $groups[$groupName]) {
            $row = New-Object System.Windows.Controls.Grid
            $row.Margin = [System.Windows.Thickness]::new(0, 2, 0, 2)
            $column = New-Object System.Windows.Controls.ColumnDefinition
            $column.Width = [System.Windows.GridLength]::new(130)
            $row.ColumnDefinitions.Add($column)
            $row.ColumnDefinitions.Add((New-Object System.Windows.Controls.ColumnDefinition))
            $keyCap = New-Object System.Windows.Controls.Border
            $keyCap.CornerRadius = [System.Windows.CornerRadius]::new(4)
            $keyCap.BorderThickness = [System.Windows.Thickness]::new(1)
            $keyCap.Padding = [System.Windows.Thickness]::new(8, 2, 8, 2)
            $keyCap.HorizontalAlignment = [System.Windows.HorizontalAlignment]::Left
            $keyCap.SetResourceReference([System.Windows.Controls.Border]::BackgroundProperty, 'ControlFillColorDefaultBrush')
            $keyCap.SetResourceReference([System.Windows.Controls.Border]::BorderBrushProperty, 'ControlStrokeColorDefaultBrush')
            $keyText = New-Object System.Windows.Controls.TextBlock
            $keyText.Text = $entry[0]
            $keyText.FontSize = 12
            $keyCap.Child = $keyText
            $action = New-Object System.Windows.Controls.TextBlock
            $action.Text = $entry[1]
            $action.VerticalAlignment = [System.Windows.VerticalAlignment]::Center
            $action.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'TextFillColorSecondaryBrush')
            [System.Windows.Controls.Grid]::SetColumn($action, 1)
            [void]$row.Children.Add($keyCap)
            [void]$row.Children.Add($action)
            [void]$panel.Children.Add($row)
        }
    }
    $keysWindow.FindName('CloseButton').Add_Click({ $keysWindow.Close() })
    [void](Show-FluentWindowDialog -Window $keysWindow)
}

function New-FluentFieldXaml {
    <# .SYNOPSIS
        XAML for a labelled text box with a hint and an error line below it.
    #>
    param ([string]$Name, [string]$Label, [string]$Hint)
    $hintXaml = if ($Hint) { "<TextBlock Text=`"$(ConvertTo-XmlText $Hint)`" FontSize=`"12`" Margin=`"0,4,0,0`" TextWrapping=`"Wrap`" Foreground=`"{DynamicResource TextFillColorTertiaryBrush}`"/>" } else { '' }
    return @"
<StackPanel Margin="0,0,12,12">
  <TextBlock Text="$(ConvertTo-XmlText $Label)" Margin="0,0,0,4"/>
  <TextBox x:Name="${Name}Box"/>
  $hintXaml
  <TextBlock x:Name="${Name}Error" Visibility="Collapsed" FontSize="12" Margin="0,4,0,0" TextWrapping="Wrap" Foreground="{DynamicResource SystemFillColorCriticalBrush}"/>
</StackPanel>
"@
}

function New-FluentDnsPresetXaml {
    <# .SYNOPSIS
        XAML for the "Fill in public DNS servers" list (see Register-FluentDnsPresetBox).
    #>
    return @"
<StackPanel Margin="0,0,12,12">
  <TextBlock Text="Fill in public DNS servers" Margin="0,0,0,4"/>
  <ComboBox x:Name="DnsPresetBox" HorizontalAlignment="Stretch"/>
</StackPanel>
"@
}

function Register-FluentDnsPresetBox {
    <# .SYNOPSIS
        Fills the DNS service list; choosing a service fills in both DNS server boxes.
    #>
    param ([Parameter(Mandatory=$true)]$Box, [Parameter(Mandatory=$true)]$Primary, [Parameter(Mandatory=$true)]$Secondary, [ValidateSet('IPv4', 'IPv6')][string]$Family = 'IPv4')
    foreach ($item in @(Get-GuiDnsPresetItems -Family $Family)) { [void]$Box.Items.Add($item) }
    $Box.SelectedIndex = 0
    # The handler runs after this function returned, so it finds its boxes through the sender.
    $Box.Tag = @{ Primary = $Primary; Secondary = $Secondary; Family = $Family }
    $Box.Add_SelectionChanged({
        $presetSender = $args[0]
        $presetServers = Get-GuiDnsPresetServers -Index $presetSender.SelectedIndex -Family $presetSender.Tag.Family
        if (-not $presetServers) { return }
        $presetSender.Tag.Primary.Text = $presetServers[0]
        $presetSender.Tag.Secondary.Text = $presetServers[1]
    })
}

function Show-FluentIPDialog {
    <#
    .SYNOPSIS
        The Configure IP dialog. Returns Mode (DHCP or Static), Check (for static settings) and
        SaveProfile, or $null when cancelled.
    #>
    param ([Parameter(Mandatory=$true)]$Row, $Prefill, [object[]]$Profiles = @())
    $ipProfiles = $Profiles
    $ipRow = $Row
    $fieldXaml = @(
        '<UniformGrid Columns="2">',
        (New-FluentFieldXaml -Name 'IPAddress' -Label 'IPv4 address' -Hint 'For example 192.168.1.25'),
        (New-FluentFieldXaml -Name 'SubnetMask' -Label 'Subnet mask or prefix' -Hint 'For example 255.255.255.0 or 24'),
        (New-FluentFieldXaml -Name 'Gateway' -Label 'Default gateway (optional)' -Hint 'Usually your router'),
        (New-FluentDnsPresetXaml),
        (New-FluentFieldXaml -Name 'PrimaryDNS' -Label 'Preferred DNS server'),
        (New-FluentFieldXaml -Name 'SecondaryDNS' -Label 'Alternate DNS server (optional)'),
        '</UniformGrid>'
    ) -join "`n"
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Configure IP settings" Width="600" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <ScrollViewer VerticalScrollBarVisibility="Auto">
      <StackPanel Margin="24,20,12,8">
        <TextBlock x:Name="Heading" FontSize="20" FontWeight="SemiBold" Margin="0,0,12,0"/>
        <TextBlock x:Name="SubHeading" Margin="0,2,12,16" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
        <RadioButton x:Name="DhcpOption" GroupName="Mode" Content="Get settings automatically (DHCP)"/>
        <RadioButton x:Name="StaticOption" GroupName="Mode" Content="Use these settings" Margin="0,6,0,0"/>
        <StackPanel x:Name="StaticPanel" Margin="28,12,0,0">
          <StackPanel x:Name="ProfileRow" Margin="0,0,12,12">
            <TextBlock Text="Fill in from a saved profile" Margin="0,0,0,4"/>
            <ComboBox x:Name="ProfileBox" HorizontalAlignment="Stretch"/>
          </StackPanel>
          $fieldXaml
          <CheckBox x:Name="SaveProfileCheck" Content="Also save these settings as a profile" Margin="0,0,0,8"/>
          <UniformGrid x:Name="SavePanel" Columns="2" Visibility="Collapsed">
            $(New-FluentFieldXaml -Name 'ProfileName' -Label 'Profile name')
            $(New-FluentFieldXaml -Name 'ProfileGroup' -Label 'Group (optional)' -Hint 'For example home, office or lab')
          </UniformGrid>
        </StackPanel>
        <TextBlock x:Name="Note" Margin="0,12,12,8" TextWrapping="Wrap" FontSize="12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
      </StackPanel>
    </ScrollViewer>
    <Border Grid.Row="1" Padding="24,20" BorderThickness="0,1,0,0"
            Background="{DynamicResource SolidBackgroundFillColorBaseBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <DockPanel LastChildFill="False">
        <Button x:Name="IPv6Button" Content="IPv6 settings..." MinWidth="96" DockPanel.Dock="Left"/>
        <Button x:Name="CancelButton" Content="Cancel" MinWidth="96" Margin="8,0,0,0" IsCancel="True" DockPanel.Dock="Right"/>
        <Button x:Name="ApplyButton" Content="Apply" MinWidth="96" IsDefault="True" Style="{DynamicResource AccentButtonStyle}" DockPanel.Dock="Right"/>
      </DockPanel>
    </Border>
  </Grid>
</Window>
"@
    $ipWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $ipUi = @{}
    foreach ($name in @('Heading', 'SubHeading', 'DhcpOption', 'StaticOption', 'StaticPanel', 'ProfileRow', 'ProfileBox', 'SaveProfileCheck', 'SavePanel',
            'Note', 'ApplyButton', 'CancelButton', 'IPv6Button', 'IPAddressBox', 'SubnetMaskBox', 'GatewayBox', 'PrimaryDNSBox', 'SecondaryDNSBox',
            'IPAddressError', 'SubnetMaskError', 'GatewayError', 'PrimaryDNSError', 'SecondaryDNSError', 'ProfileNameBox', 'ProfileGroupBox', 'ProfileNameError')) {
        $ipUi[$name] = $ipWindow.FindName($name)
    }
    $ipUi.Heading.Text = "IP settings for $($ipRow.Name)"
    $ipUi.SubHeading.Text = "Now: $($ipRow.Mode), $($ipRow.AddressText)"
    $ipUi.Note.Text = Get-GuiIPDialogNote -Prefill $Prefill -Row $ipRow
    Register-FluentDnsPresetBox -Box $ipWindow.FindName('DnsPresetBox') -Primary $ipUi.PrimaryDNSBox -Secondary $ipUi.SecondaryDNSBox

    $initial = Get-GuiIPDialogDefaults -Row $ipRow -Prefill $Prefill
    foreach ($field in @('IPAddress', 'SubnetMask', 'Gateway', 'PrimaryDNS', 'SecondaryDNS')) { $ipUi["${field}Box"].Text = [string]$initial[$field] }
    $ipUi.ProfileNameBox.Text = "$($ipRow.Name) $($initial.IPAddress)".Trim()
    if ($Prefill -or $ipRow.Mode -ne 'DHCP') { $ipUi.StaticOption.IsChecked = $true } else { $ipUi.DhcpOption.IsChecked = $true }

    if ($ipProfiles.Count) {
        [void]$ipUi.ProfileBox.Items.Add('Choose a profile')
        foreach ($ipProfile in $ipProfiles) { [void]$ipUi.ProfileBox.Items.Add((Get-GuiProfileLabel -IPProfile $ipProfile)) }
        $ipUi.ProfileBox.SelectedIndex = 0
        $ipUi.ProfileBox.Add_SelectionChanged({
            $index = $ipUi.ProfileBox.SelectedIndex - 1
            if ($index -lt 0) { return }
            $ipProfile = $ipProfiles[$index]
            # Its IPv6 part is applied after IPv4 (see Invoke-GuiConfigureAdapter).
            $ipUi['ChosenProfile'] = $ipProfile
            foreach ($field in @('IPAddress', 'SubnetMask', 'Gateway', 'PrimaryDNS', 'SecondaryDNS')) { $ipUi["${field}Box"].Text = [string]$ipProfile.$field }
            $ipUi.StaticOption.IsChecked = $true
        })
    } else {
        $ipUi.ProfileRow.Visibility = [System.Windows.Visibility]::Collapsed
    }
    $updateMode = {
        $static = [bool]$ipUi.StaticOption.IsChecked
        $ipUi.StaticPanel.IsEnabled = $static
        $ipUi.StaticPanel.Opacity = $(if ($static) { 1.0 } else { 0.5 })
    }
    $ipUi.DhcpOption.Add_Checked($updateMode)
    $ipUi.StaticOption.Add_Checked($updateMode)
    & $updateMode
    $ipUi.SaveProfileCheck.Add_Click({
        $ipUi.SavePanel.Visibility = $(if ($ipUi.SaveProfileCheck.IsChecked) { 'Visible' } else { 'Collapsed' })
    })

    $script:FluentIPDialogResult = $null
    $ipUi.CancelButton.Add_Click({ $ipWindow.Close() })
    $ipUi.IPv6Button.Add_Click({
        $script:FluentIPDialogResult = [pscustomobject]@{ Mode = 'IPv6'; Check = $null; SaveProfile = $null }
        $ipWindow.Close()
    })
    $ipUi.ApplyButton.Add_Click({
        foreach ($field in @('IPAddress', 'SubnetMask', 'Gateway', 'PrimaryDNS', 'SecondaryDNS', 'ProfileName')) { $ipUi["${field}Error"].Visibility = 'Collapsed' }
        if ($ipUi.DhcpOption.IsChecked) {
            $script:FluentIPDialogResult = [pscustomobject]@{ Mode = 'DHCP'; Check = $null; SaveProfile = $null }
            $ipWindow.Close()
            return
        }
        $check = Test-GuiStaticInput -IPAddress $ipUi.IPAddressBox.Text -SubnetMask $ipUi.SubnetMaskBox.Text -Gateway $ipUi.GatewayBox.Text `
            -PrimaryDNS $ipUi.PrimaryDNSBox.Text -SecondaryDNS $ipUi.SecondaryDNSBox.Text
        $firstError = $null
        foreach ($field in $check.Errors.Keys) {
            $ipUi["${field}Error"].Text = $check.Errors[$field]
            $ipUi["${field}Error"].Visibility = 'Visible'
            if (-not $firstError) { $firstError = $ipUi["${field}Box"] }
        }
        $save = $null
        if ($ipUi.SaveProfileCheck.IsChecked) {
            if ([string]::IsNullOrWhiteSpace($ipUi.ProfileNameBox.Text)) {
                $ipUi.ProfileNameError.Text = 'Enter a name for the profile.'
                $ipUi.ProfileNameError.Visibility = 'Visible'
                if (-not $firstError) { $firstError = $ipUi.ProfileNameBox }
            } elseif ($check.IsValid) {
                $save = New-GuiProfileRequest -Name $ipUi.ProfileNameBox.Text -Environment $ipUi.ProfileGroupBox.Text -InterfaceName $ipRow.Name -Values $check.Values
            }
        }
        if ($firstError) { [void]$firstError.Focus(); $firstError.SelectAll(); return }
        $script:FluentIPDialogResult = [pscustomobject]@{ Mode = 'Static'; Check = $check; SaveProfile = $save; Profile = $ipUi['ChosenProfile'] }
        $ipWindow.Close()
    })
    $ipWindow.Add_ContentRendered({ if ($ipUi.StaticOption.IsChecked) { [void]$ipUi.IPAddressBox.Focus(); $ipUi.IPAddressBox.SelectAll() } })
    [void](Show-FluentWindowDialog -Window $ipWindow)
    return $script:FluentIPDialogResult
}

function Show-FluentIPv6Dialog {
    <#
    .SYNOPSIS
        The IPv6 settings dialog. Returns Mode (Automatic, Static or Off) and Check (for static
        settings), or $null when cancelled.
    #>
    param ([Parameter(Mandatory=$true)]$Row, [Parameter(Mandatory=$true)]$Info, $Prefill)
    $fieldXaml = @(
        '<UniformGrid Columns="2">',
        (New-FluentFieldXaml -Name 'IPAddress' -Label 'IPv6 address' -Hint 'For example fd12:3456:789a:1::10'),
        (New-FluentFieldXaml -Name 'PrefixLength' -Label 'Prefix length' -Hint 'Almost always 64'),
        (New-FluentFieldXaml -Name 'Gateway' -Label 'Default gateway (optional)' -Hint 'Often the router''s link-local address, such as fe80::1'),
        (New-FluentDnsPresetXaml),
        (New-FluentFieldXaml -Name 'PrimaryDNS' -Label 'Preferred DNS server (optional)'),
        (New-FluentFieldXaml -Name 'SecondaryDNS' -Label 'Alternate DNS server (optional)'),
        '</UniformGrid>'
    ) -join "`n"
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="IPv6 settings" Width="600" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <ScrollViewer VerticalScrollBarVisibility="Auto">
      <StackPanel Margin="24,20,12,8">
        <TextBlock x:Name="Heading" FontSize="20" FontWeight="SemiBold" Margin="0,0,12,0"/>
        <TextBlock x:Name="SubHeading" Margin="0,2,12,16" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
        <RadioButton x:Name="AutoOption" GroupName="Mode" Content="Get IPv6 settings automatically"/>
        <RadioButton x:Name="StaticOption" GroupName="Mode" Content="Use these settings" Margin="0,6,0,0"/>
        <StackPanel x:Name="StaticPanel" Margin="28,12,0,0">
          $fieldXaml
        </StackPanel>
        <RadioButton x:Name="OffOption" GroupName="Mode" Content="Turn IPv6 off for this adapter" Margin="0,6,0,0"/>
        <TextBlock x:Name="Note" Margin="0,12,12,8" TextWrapping="Wrap" FontSize="12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
      </StackPanel>
    </ScrollViewer>
    <Border Grid.Row="1" Padding="24,20" BorderThickness="0,1,0,0"
            Background="{DynamicResource SolidBackgroundFillColorBaseBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <Button x:Name="ApplyButton" Content="Apply" MinWidth="96" IsDefault="True" Style="{DynamicResource AccentButtonStyle}"/>
        <Button x:Name="CancelButton" Content="Cancel" MinWidth="96" Margin="8,0,0,0" IsCancel="True"/>
      </StackPanel>
    </Border>
  </Grid>
</Window>
"@
    $v6Window = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $v6Fields = @('IPAddress', 'PrefixLength', 'Gateway', 'PrimaryDNS', 'SecondaryDNS')
    $v6Ui = @{}
    foreach ($name in @('Heading', 'SubHeading', 'AutoOption', 'StaticOption', 'OffOption', 'StaticPanel', 'Note', 'ApplyButton', 'CancelButton')) {
        $v6Ui[$name] = $v6Window.FindName($name)
    }
    foreach ($field in $v6Fields) { $v6Ui["${field}Box"] = $v6Window.FindName("${field}Box"); $v6Ui["${field}Error"] = $v6Window.FindName("${field}Error") }
    $v6Ui.Heading.Text = "IPv6 settings for $($Row.Name)"
    $v6Ui.SubHeading.Text = Get-GuiIPv6StateText -Info $Info
    $v6Ui.Note.Text = "IPv4 does not change. Static settings replace the automatic IPv6 addresses; the link-local address (fe80::) stays. A backup is made first and restored if something fails." + (Get-GuiRemoteSessionWarning)
    $initial = Get-GuiIPv6DialogDefaults -Info $Info -Prefill $Prefill
    foreach ($field in $v6Fields) { $v6Ui["${field}Box"].Text = [string]$initial[$field] }
    Register-FluentDnsPresetBox -Box $v6Window.FindName('DnsPresetBox') -Primary $v6Ui.PrimaryDNSBox -Secondary $v6Ui.SecondaryDNSBox -Family IPv6
    if ($initial.Mode -eq 'Static') { $v6Ui.StaticOption.IsChecked = $true } else { $v6Ui.AutoOption.IsChecked = $true }
    $v6UpdateMode = {
        $v6IsStatic = [bool]$v6Ui.StaticOption.IsChecked
        $v6Ui.StaticPanel.IsEnabled = $v6IsStatic
        $v6Ui.StaticPanel.Opacity = $(if ($v6IsStatic) { 1.0 } else { 0.5 })
    }
    foreach ($option in @($v6Ui.AutoOption, $v6Ui.StaticOption, $v6Ui.OffOption)) { $option.Add_Checked($v6UpdateMode) }
    & $v6UpdateMode

    $script:FluentIPv6DialogResult = $null
    $v6Ui.CancelButton.Add_Click({ $v6Window.Close() })
    $v6Ui.ApplyButton.Add_Click({
        foreach ($field in $v6Fields) { $v6Ui["${field}Error"].Visibility = 'Collapsed' }
        if (-not $v6Ui.StaticOption.IsChecked) {
            $script:FluentIPv6DialogResult = [pscustomobject]@{ Mode = $(if ($v6Ui.OffOption.IsChecked) { 'Off' } else { 'Automatic' }); Check = $null }
            $v6Window.Close()
            return
        }
        $check = Test-IPv6StaticInput -IPAddress $v6Ui.IPAddressBox.Text -PrefixLength $v6Ui.PrefixLengthBox.Text -Gateway $v6Ui.GatewayBox.Text `
            -PrimaryDNS $v6Ui.PrimaryDNSBox.Text -SecondaryDNS $v6Ui.SecondaryDNSBox.Text
        $firstError = $null
        foreach ($field in $check.Errors.Keys) {
            $v6Ui["${field}Error"].Text = $check.Errors[$field]
            $v6Ui["${field}Error"].Visibility = 'Visible'
            if (-not $firstError) { $firstError = $v6Ui["${field}Box"] }
        }
        if ($firstError) { [void]$firstError.Focus(); $firstError.SelectAll(); return }
        $script:FluentIPv6DialogResult = [pscustomobject]@{ Mode = 'Static'; Check = $check }
        $v6Window.Close()
    })
    $v6Window.Add_ContentRendered({ if ($v6Ui.StaticOption.IsChecked) { [void]$v6Ui.IPAddressBox.Focus(); $v6Ui.IPAddressBox.SelectAll() } })
    [void](Show-FluentWindowDialog -Window $v6Window)
    return $script:FluentIPv6DialogResult
}

function Show-FluentInputDialog {
    <# .SYNOPSIS
        Windows 11 style dialog that asks for one line of text. Returns it, or $null when cancelled.
    #>
    param ([string]$Title, [string]$Prompt, [string]$Text = '', [string]$OkText = 'OK', [scriptblock]$Validate)
    $inputValidate = $Validate
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Network Configuration" Width="460" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <StackPanel Margin="24,20,24,24">
      <TextBlock x:Name="Heading" FontSize="20" FontWeight="SemiBold" TextWrapping="Wrap"/>
      <TextBlock x:Name="PromptText" Margin="0,10,0,6" TextWrapping="Wrap"/>
      <TextBox x:Name="InputBox"/>
      <TextBlock x:Name="ErrorText" Margin="0,6,0,0" TextWrapping="Wrap" Foreground="{DynamicResource SystemFillColorCriticalBrush}" Visibility="Collapsed"/>
    </StackPanel>
    <Border Grid.Row="1" Padding="24,20" BorderThickness="0,1,0,0"
            Background="{DynamicResource SolidBackgroundFillColorBaseBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <Button x:Name="OkButton" MinWidth="96" IsDefault="True" Style="{DynamicResource AccentButtonStyle}"/>
        <Button x:Name="CancelButton" Content="Cancel" MinWidth="96" Margin="8,0,0,0" IsCancel="True"/>
      </StackPanel>
    </Border>
  </Grid>
</Window>
'@
    $inputWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $inputWindow.Title = $Title
    $inputWindow.FindName('Heading').Text = $Title
    $inputWindow.FindName('PromptText').Text = $Prompt
    $inputBox = $inputWindow.FindName('InputBox')
    $inputBox.Text = $Text
    $inputError = $inputWindow.FindName('ErrorText')
    $inputOk = $inputWindow.FindName('OkButton')
    $inputOk.Content = $OkText
    $script:GuiInputResult = $null
    $inputCheck = {
        $problem = if ($inputValidate) { [string](& $inputValidate $inputBox.Text) } else { '' }
        $inputError.Text = $problem
        $inputError.Visibility = $(if ($problem) { 'Visible' } else { 'Collapsed' })
        $inputOk.IsEnabled = -not $problem
        return (-not $problem)
    }
    $inputBox.Add_TextChanged({ [void](& $inputCheck) })
    $inputOk.Add_Click({ if (& $inputCheck) { $script:GuiInputResult = $inputBox.Text; $inputWindow.Close() } })
    $inputWindow.Add_ContentRendered({ [void]$inputBox.Focus(); $inputBox.SelectAll() })
    [void](Show-FluentWindowDialog -Window $inputWindow)
    return $script:GuiInputResult
}

function Show-FluentToolDialog {
    <#
    .SYNOPSIS
        Shows one network tool: its inputs, a Run button and the output. A Live tool has no button:
        its result follows the inputs.
    #>
    param ([Parameter(Mandatory=$true)]$Tool, $Row)
    $toolRow = $Row
    $toolDefinition = $Tool
    $toolHeight = if ($toolDefinition.Height) { [int]$toolDefinition.Height } else { 560 }
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="$(ConvertTo-XmlText $toolDefinition.Title)" Width="720" Height="$toolHeight" MinWidth="460" MinHeight="340"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Window.Resources>$(Get-FluentKindStyleXaml)</Window.Resources>
  <Grid Margin="24,20,24,20">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <TextBlock Text="$(ConvertTo-XmlText $toolDefinition.Title)" FontSize="20" FontWeight="SemiBold"/>
    <TextBlock Grid.Row="1" Text="$(ConvertTo-XmlText $toolDefinition.Description)" TextWrapping="Wrap" Margin="0,2,0,12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
    <WrapPanel x:Name="Inputs" Grid.Row="2" Orientation="Horizontal"/>
    <Border Grid.Row="3" Margin="0,8,0,0" CornerRadius="8" BorderThickness="1" Padding="4"
            Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <Grid>
        <ListBox x:Name="Output" BorderThickness="0" Background="Transparent" FontFamily="Cascadia Mono, Consolas" FontSize="13"
                 SelectionMode="Extended" ScrollViewer.HorizontalScrollBarVisibility="Auto">
          <ListBox.ContextMenu>
            <ContextMenu>
              <MenuItem x:Name="OutputCopy" Header="Copy" InputGestureText="Ctrl+C"/>
              <MenuItem x:Name="OutputCopyAll" Header="Copy all"/>
            </ContextMenu>
          </ListBox.ContextMenu>
          <ListBox.ItemTemplate><DataTemplate><TextBlock Text="{Binding Text}" Style="{StaticResource KindText}" TextWrapping="NoWrap"/></DataTemplate></ListBox.ItemTemplate>
        </ListBox>
        <TextBlock x:Name="Placeholder" Text="The result appears here." HorizontalAlignment="Center" VerticalAlignment="Center" Foreground="{DynamicResource TextFillColorTertiaryBrush}"/>
        <ProgressBar x:Name="Busy" IsIndeterminate="True" VerticalAlignment="Top" Height="3" MinHeight="0" Margin="6,0,6,0" Visibility="Collapsed"/>
      </Grid>
    </Border>
    <DockPanel Grid.Row="4" Margin="0,16,0,0" LastChildFill="False">
      <Button x:Name="CopyButton" Content="Copy result" DockPanel.Dock="Left" IsEnabled="False"/>
      <Button x:Name="SaveButton" Content="Save..." DockPanel.Dock="Left" Margin="8,0,0,0" IsEnabled="False" ToolTip="Save the result as a text file"/>
      <Button x:Name="CloseButton" Content="Close" MinWidth="96" Margin="8,0,0,0" DockPanel.Dock="Right" IsCancel="True"/>
      <Button x:Name="RunButton" MinWidth="96" DockPanel.Dock="Right" IsDefault="True" Style="{DynamicResource AccentButtonStyle}"/>
    </DockPanel>
  </Grid>
</Window>
"@
    $toolWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $inputs = $toolWindow.FindName('Inputs')
    $toolOutput = $toolWindow.FindName('Output')
    $placeholder = $toolWindow.FindName('Placeholder')
    $toolBusy = $toolWindow.FindName('Busy')
    $runButton = $toolWindow.FindName('RunButton')
    $copyButton = $toolWindow.FindName('CopyButton')
    $toolSaveButton = $toolWindow.FindName('SaveButton')
    $runButton.Content = $toolDefinition.RunText
    $toolControls = @{}
    $toolFirstInput = $null
    foreach ($field in $toolDefinition.Fields) {
        $default = Get-GuiToolDefault -Tool $toolDefinition -Field $field -Row $toolRow
        $panel = New-Object System.Windows.Controls.StackPanel
        $panel.Margin = [System.Windows.Thickness]::new(0, 0, 12, 8)
        if ($field.Kind -eq 'Check') {
            $box = New-Object System.Windows.Controls.CheckBox
            $box.Content = $field.Label
            $box.IsChecked = [bool]$default
            $box.Margin = [System.Windows.Thickness]::new(0, 26, 0, 0)
            [void]$panel.Children.Add($box)
        } else {
            $label = New-Object System.Windows.Controls.TextBlock
            $label.Text = $field.Label
            $label.Margin = [System.Windows.Thickness]::new(0, 0, 0, 4)
            [void]$panel.Children.Add($label)
            if ($field.Kind -eq 'Choice') {
                $box = New-Object System.Windows.Controls.ComboBox
                $box.IsEditable = $true
                $box.Width = 140
                foreach ($choice in $field.Choices) { [void]$box.Items.Add($choice) }
                $box.Text = [string]$default
            } elseif ($field.History) {
                # Typed like a text box; the list holds what was used before.
                $box = New-Object System.Windows.Controls.ComboBox
                $box.IsEditable = $true
                $box.Width = 240
                foreach ($recent in @(Get-GuiToolHistory -Field $field)) { [void]$box.Items.Add($recent) }
                $box.Text = [string]$default
                if ($field.Hint) { $box.ToolTip = $field.Hint }
                if (-not $toolFirstInput) { $toolFirstInput = $box }
            } else {
                $box = New-Object System.Windows.Controls.TextBox
                $box.Width = 240
                $box.Text = [string]$default
                if ($field.Hint) { $box.ToolTip = $field.Hint }
                if (-not $toolFirstInput) { $toolFirstInput = $box }
            }
            [void]$panel.Children.Add($box)
        }
        $toolControls[$field.Name] = $box
        [void]$inputs.Children.Add($panel)
    }
    if (-not $toolDefinition.Fields.Count) { $inputs.Visibility = 'Collapsed' }
    $toolLines = New-Object System.Collections.ObjectModel.ObservableCollection[object]
    $toolOutput.ItemsSource = $toolLines

    $toolReadValues = {
        $values = @{}
        foreach ($field in $toolDefinition.Fields) {
            $control = $toolControls[$field.Name]
            $values[$field.Name] = if ($field.Kind -eq 'Check') { [bool]$control.IsChecked } else { [string]$control.Text }
        }
        $values
    }
    # Live: the tool is quick and local, so it runs here on every change.
    $toolLiveRun = {
        $result = Invoke-GuiInline -CaptureHost -ArgumentList @($toolDefinition.Id, (& $toolReadValues)) -ScriptBlock {
            param($Id, $Values) Invoke-GuiTool -Id $Id -Values $Values }
        $toolLines.Clear()
        # Half-typed input is not a failure: its message is shown quietly.
        foreach ($line in @($result.Lines)) { if ($line.Kind -eq 'Error') { $line.Kind = 'Muted' }; $toolLines.Add($line) }
        $placeholder.Visibility = $(if ($toolLines.Count) { 'Collapsed' } else { 'Visible' })
        $copyButton.IsEnabled = $toolLines.Count -gt 0
        $toolSaveButton.IsEnabled = $copyButton.IsEnabled
    }
    if ($toolDefinition.Live) {
        $runButton.Visibility = 'Collapsed'
        $runButton.IsDefault = $false
        foreach ($control in $toolControls.Values) {
            if ($control -is [System.Windows.Controls.TextBox]) { $control.Add_TextChanged({ & $toolLiveRun }) }
            elseif ($control -is [System.Windows.Controls.CheckBox]) { $control.Add_Click({ & $toolLiveRun }) }
        }
    }
    $runButton.Add_Click({
        if (Test-GuiBusy) { return }
        $values = & $toolReadValues
        Save-GuiToolHistory -Tool $toolDefinition -Values $values
        $toolLines.Clear()
        $placeholder.Visibility = 'Collapsed'
        $toolBusy.Visibility = 'Visible'
        $runButton.IsEnabled = $false
        try {
            $interfaceName = if ($toolRow) { $toolRow.Name } else { '' }
            # Lines appear as the tool prints them.
            [void](Invoke-GuiRunner -ArgumentList @($toolDefinition.Id, $values, $interfaceName) -ScriptBlock {
                param($Id, $Values, $InterfaceName) Invoke-GuiTool -Id $Id -Values $Values -InterfaceName $InterfaceName } -OnLines {
                param($Lines)
                foreach ($line in $Lines) { $toolLines.Add($line) }
                if ($toolLines.Count) { $toolOutput.ScrollIntoView($toolLines[$toolLines.Count - 1]) }
            })
        } catch {
            $toolLines.Add([pscustomobject]@{ Text = "[ERROR] $($_.Exception.Message)"; Kind = 'Error' })
        } finally {
            $toolBusy.Visibility = 'Collapsed'
            $runButton.IsEnabled = $true
        }
        if (-not $toolLines.Count) { $toolLines.Add([pscustomobject]@{ Text = 'No result.'; Kind = 'Muted' }) }
        $copyButton.IsEnabled = $true
        $toolSaveButton.IsEnabled = $true
        $toolOutput.ScrollIntoView($toolLines[$toolLines.Count - 1])
    })
    $copyButton.Add_Click({
        [void](Set-GuiClipboardText -What 'Result' -Text (@($toolLines | ForEach-Object { $_.Text }) -join [Environment]::NewLine))
    })
    $toolSaveButton.Add_Click({ [void](Save-GuiToolOutput -Tool $toolDefinition -Lines @($toolLines | ForEach-Object { [string]$_.Text })) })
    # One result, or a few: select lines, then Ctrl+C or right-click.
    $toolCopySelected = {
        $chosen = @($toolLines | Where-Object { $toolOutput.SelectedItems.Contains($_) })
        if ($chosen.Count) { [void](Set-GuiClipboardText -What $(if ($chosen.Count -eq 1) { 'Line' } else { 'Lines' }) -Text (@($chosen | ForEach-Object { $_.Text }) -join [Environment]::NewLine)) }
    }
    $toolWindow.FindName('OutputCopy').Add_Click({ & $toolCopySelected })
    $toolWindow.FindName('OutputCopyAll').Add_Click({ $copyButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) })
    $toolOutput.Add_PreviewKeyDown({
        $keyEvent = $args[1]
        if ($keyEvent.Key -eq 'C' -and ([System.Windows.Input.Keyboard]::Modifiers -band [System.Windows.Input.ModifierKeys]::Control)) { & $toolCopySelected; $keyEvent.Handled = $true }
    })
    $toolWindow.FindName('CloseButton').Add_Click({ $toolWindow.Close() })
    $toolWindow.Add_Closing({ $closingEvent = $args[1]; if (-not $runButton.IsEnabled) { $closingEvent.Cancel = $true } })
    $toolWindow.Add_ContentRendered({
        if ($toolDefinition.Live) { & $toolLiveRun }
        if ($toolDefinition.RunOnOpen) { $runButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) }
        if ($toolFirstInput) {
            [void]$toolFirstInput.Focus()
            # An editable list selects its text through the text box inside it.
            $toolTextPart = if ($toolFirstInput -is [System.Windows.Controls.ComboBox]) { $toolFirstInput.Template.FindName('PART_EditableTextBox', $toolFirstInput) } else { $toolFirstInput }
            if ($toolTextPart) { $toolTextPart.SelectAll() }
        } else { [void]$runButton.Focus() }
    })
    [void](Show-FluentWindowDialog -Window $toolWindow)
}

function Show-FluentTrafficDialog {
    <#
    .SYNOPSIS
        Traffic monitor: the download and upload speed of an adapter, live, with a graph of the
        last two minutes. The adapter can be changed in the dialog.
    #>
    param ([string]$AdapterName)
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Traffic monitor" Width="700" Height="500" MinWidth="460" MinHeight="380"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid Margin="24,20,24,16">
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>
    <DockPanel>
      <TextBlock Text="Traffic" FontSize="20" FontWeight="SemiBold" VerticalAlignment="Center"/>
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <ComboBox x:Name="AdapterBox" MinWidth="220" DisplayMemberPath="Label" ToolTip="The adapter to show"/>
        <Button x:Name="PauseButton" Content="Pause" MinWidth="88" Margin="8,0,0,0"/>
      </StackPanel>
    </DockPanel>
    <StackPanel Grid.Row="1" Orientation="Horizontal" Margin="0,16,0,12">
      <StackPanel MinWidth="180">
        <StackPanel Orientation="Horizontal">
          <Rectangle x:Name="DownSwatch" Width="10" Height="10" RadiusX="2" RadiusY="2" Margin="0,0,6,0" VerticalAlignment="Center"/>
          <TextBlock Text="Download" FontSize="12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
        </StackPanel>
        <TextBlock x:Name="DownText" Text="-" FontSize="26" FontWeight="SemiBold"/>
      </StackPanel>
      <StackPanel MinWidth="180">
        <StackPanel Orientation="Horizontal">
          <Rectangle x:Name="UpSwatch" Width="10" Height="10" RadiusX="2" RadiusY="2" Margin="0,0,6,0" VerticalAlignment="Center"/>
          <TextBlock Text="Upload" FontSize="12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
        </StackPanel>
        <TextBlock x:Name="UpText" Text="-" FontSize="26" FontWeight="SemiBold"/>
      </StackPanel>
    </StackPanel>
    <Border Grid.Row="2" CornerRadius="8" BorderThickness="1" Padding="12,8,12,6"
            BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}" Background="{DynamicResource CardBackgroundFillColorDefaultBrush}">
      <Grid>
        <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
        <Canvas x:Name="Graph" ClipToBounds="True"/>
        <TextBlock x:Name="ScaleText" HorizontalAlignment="Left" VerticalAlignment="Top" FontSize="12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
        <DockPanel Grid.Row="1" Margin="0,4,0,0">
          <TextBlock x:Name="SpanText" FontSize="12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
          <TextBlock Text="now" FontSize="12" HorizontalAlignment="Right" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
        </DockPanel>
      </Grid>
    </Border>
    <TextBlock x:Name="SummaryText" Grid.Row="3" Margin="0,10,0,0" FontSize="12" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
    <DockPanel Grid.Row="4" Margin="0,12,0,0" LastChildFill="False">
      <Button x:Name="CloseButton" Content="Close" MinWidth="96" DockPanel.Dock="Right" IsCancel="True"/>
    </DockPanel>
  </Grid>
</Window>
'@
    $trafficWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $trafficUi = @{}
    foreach ($controlName in @('AdapterBox', 'PauseButton', 'DownSwatch', 'UpSwatch', 'DownText', 'UpText', 'Graph', 'ScaleText', 'SpanText', 'SummaryText', 'CloseButton')) {
        $trafficUi[$controlName] = $trafficWindow.FindName($controlName)
    }
    $trafficState = New-GuiTrafficHistory -Name $null

    # Download in the accent color, upload in orange; both readable in light and dark mode.
    $trafficUpBrush = New-Object System.Windows.Media.SolidColorBrush([System.Windows.Media.Color]::FromRgb(0xF7, 0x63, 0x0C))
    $trafficShapes = @{
        Grid = @(1..3 | ForEach-Object { $gridLine = New-Object System.Windows.Shapes.Line; $gridLine.StrokeThickness = 1; $gridLine.Opacity = 0.2; $gridLine.SetResourceReference([System.Windows.Shapes.Shape]::StrokeProperty, 'TextFillColorSecondaryBrush'); $gridLine })
        DownFill = New-Object System.Windows.Shapes.Polygon
        DownLine = New-Object System.Windows.Shapes.Polyline
        UpLine = New-Object System.Windows.Shapes.Polyline
    }
    $trafficShapes.DownFill.SetResourceReference([System.Windows.Shapes.Shape]::FillProperty, 'AccentFillColorDefaultBrush')
    $trafficShapes.DownFill.Opacity = 0.18
    $trafficShapes.DownLine.SetResourceReference([System.Windows.Shapes.Shape]::StrokeProperty, 'AccentFillColorDefaultBrush')
    $trafficShapes.DownLine.StrokeThickness = 2
    $trafficShapes.DownLine.StrokeLineJoin = 'Round'
    $trafficShapes.UpLine.Stroke = $trafficUpBrush
    $trafficShapes.UpLine.StrokeThickness = 2
    $trafficShapes.UpLine.StrokeLineJoin = 'Round'
    $trafficUi.DownSwatch.SetResourceReference([System.Windows.Shapes.Shape]::FillProperty, 'AccentFillColorDefaultBrush')
    $trafficUi.UpSwatch.Fill = $trafficUpBrush
    foreach ($shape in @($trafficShapes.Grid) + @($trafficShapes.DownFill, $trafficShapes.DownLine, $trafficShapes.UpLine)) { [void]$trafficUi.Graph.Children.Add($shape) }

    $trafficShow = {
        $trafficWidth = $trafficUi.Graph.ActualWidth; $trafficHeight = $trafficUi.Graph.ActualHeight
        $trafficView = Get-GuiTrafficView -History $trafficState -Width $trafficWidth -Height $trafficHeight
        $trafficUi.DownText.Text = $trafficView.DownText
        $trafficUi.UpText.Text = $trafficView.UpText
        $trafficUi.ScaleText.Text = $trafficView.ScaleText
        $trafficUi.SpanText.Text = $trafficView.SpanText
        $trafficUi.SummaryText.Text = $(if ($trafficState.Paused) { 'Paused. ' + $trafficView.Summary } else { $trafficView.Summary })
        for ($trafficIndex = 0; $trafficIndex -lt 3; $trafficIndex++) {
            $trafficLine = $trafficShapes.Grid[$trafficIndex]
            $trafficLine.X1 = 0; $trafficLine.X2 = $trafficWidth
            $trafficLine.Y1 = $trafficLine.Y2 = [Math]::Round($trafficHeight * ($trafficIndex + 1) / 4) + 0.5
        }
        $trafficDown = New-Object System.Windows.Media.PointCollection
        foreach ($trafficPoint in $trafficView.DownPoints) { $trafficDown.Add((New-Object System.Windows.Point($trafficPoint.X, $trafficPoint.Y))) }
        $trafficUp = New-Object System.Windows.Media.PointCollection
        foreach ($trafficPoint in $trafficView.UpPoints) { $trafficUp.Add((New-Object System.Windows.Point($trafficPoint.X, $trafficPoint.Y))) }
        $trafficFill = New-Object System.Windows.Media.PointCollection
        if ($trafficDown.Count -ge 2) {
            foreach ($trafficPoint in $trafficDown) { $trafficFill.Add($trafficPoint) }
            $trafficFill.Add((New-Object System.Windows.Point($trafficDown[$trafficDown.Count - 1].X, $trafficHeight)))
            $trafficFill.Add((New-Object System.Windows.Point($trafficDown[0].X, $trafficHeight)))
        }
        $trafficShapes.DownLine.Points = $trafficDown
        $trafficShapes.UpLine.Points = $trafficUp
        $trafficShapes.DownFill.Points = $trafficFill
    }
    $trafficRead = {
        if (-not $trafficState.Name) { return }
        try {
            $trafficSample = Read-GuiTrafficCounters -Name $trafficState.Name
            if (-not $trafficSample) { $trafficState.Previous = $null; $trafficUi.SummaryText.Text = "$($trafficState.Name) is no longer available."; return }
            [void](Add-GuiTrafficSample -History $trafficState -Sample $trafficSample)
            & $trafficShow
        } catch {
            Write-LogMessage -Message "Traffic monitor could not read $($trafficState.Name): $($_.Exception.Message)" -Level "DEBUG"
        }
    }

    $trafficAdapters = @(Get-GuiTrafficAdapters)
    foreach ($trafficAdapter in $trafficAdapters) { [void]$trafficUi.AdapterBox.Items.Add($trafficAdapter) }
    $trafficStart = @($trafficAdapters | Where-Object { $_.Name -eq $AdapterName })[0]
    if (-not $trafficStart) { $trafficStart = @($trafficAdapters | Where-Object { $_.Up })[0] }
    if (-not $trafficStart) { $trafficStart = $trafficAdapters[0] }
    $trafficUi.AdapterBox.Add_SelectionChanged({
        $trafficChosen = $trafficUi.AdapterBox.SelectedItem
        Reset-GuiTrafficHistory -History $trafficState -Name $(if ($trafficChosen) { $trafficChosen.Name } else { $null })
        & $trafficRead
        & $trafficShow
    })
    if ($trafficStart) { $trafficUi.AdapterBox.SelectedItem = $trafficStart } else { $trafficUi.SummaryText.Text = 'No network adapters found.' }

    $trafficTimer = New-Object System.Windows.Threading.DispatcherTimer
    $trafficTimer.Interval = [TimeSpan]::FromMilliseconds((Get-GuiTrafficInterval))
    $trafficTimer.Add_Tick({ if (-not $trafficState.Paused) { & $trafficRead } })
    $trafficUi.PauseButton.Add_Click({
        $trafficState.Paused = -not $trafficState.Paused
        $trafficUi.PauseButton.Content = $(if ($trafficState.Paused) { 'Resume' } else { 'Pause' })
        # Resuming starts a new measurement: the pause is not counted as a quiet period.
        if (-not $trafficState.Paused) { $trafficState.Previous = $null; & $trafficRead }
        & $trafficShow
    })
    $trafficUi.Graph.Add_SizeChanged({ & $trafficShow })
    $trafficUi.CloseButton.Add_Click({ $trafficWindow.Close() })
    $trafficWindow.Add_Loaded({ $trafficTimer.Start(); & $trafficShow })
    $trafficWindow.Add_Closed({ $trafficTimer.Stop() })
    [void](Show-FluentWindowDialog -Window $trafficWindow)
}

function Show-FluentProfileEditor {
    <#
    .SYNOPSIS
        Edits a profile's name, group and settings. Returns the Save-IPProfile parameters, or $null
        when cancelled.
    #>
    param ([string]$Title, [Parameter(Mandatory=$true)][hashtable]$Values, $Owner)
    $fieldXaml = @(
        '<UniformGrid Columns="2">',
        (New-FluentFieldXaml -Name 'ProfileName' -Label 'Profile name'),
        (New-FluentFieldXaml -Name 'ProfileGroup' -Label 'Group (optional)' -Hint 'For example home, office or lab'),
        (New-FluentFieldXaml -Name 'IPAddress' -Label 'IPv4 address' -Hint 'For example 192.168.1.25'),
        (New-FluentFieldXaml -Name 'SubnetMask' -Label 'Subnet mask or prefix' -Hint 'For example 255.255.255.0 or 24'),
        (New-FluentFieldXaml -Name 'Gateway' -Label 'Default gateway (optional)' -Hint 'Usually your router'),
        '<Border/>',
        (New-FluentFieldXaml -Name 'PrimaryDNS' -Label 'Preferred DNS server'),
        (New-FluentFieldXaml -Name 'SecondaryDNS' -Label 'Alternate DNS server (optional)'),
        '</UniformGrid>',
        '<TextBlock Text="IPv6 (optional)" FontWeight="SemiBold" Margin="0,4,12,2"/>',
        '<TextBlock Text="Leave the address empty to keep the adapter''s IPv6 as it is." FontSize="12" Margin="0,0,12,10" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>',
        '<UniformGrid Columns="2">',
        (New-FluentFieldXaml -Name 'IPv6Address' -Label 'IPv6 address' -Hint 'For example fd12:3456:789a:1::10'),
        (New-FluentFieldXaml -Name 'IPv6PrefixLength' -Label 'Prefix length' -Hint 'Empty means 64'),
        (New-FluentFieldXaml -Name 'IPv6Gateway' -Label 'IPv6 gateway (optional)'),
        '<Border/>',
        (New-FluentFieldXaml -Name 'IPv6PrimaryDNS' -Label 'IPv6 preferred DNS (optional)'),
        (New-FluentFieldXaml -Name 'IPv6SecondaryDNS' -Label 'IPv6 alternate DNS (optional)'),
        '</UniformGrid>'
    ) -join "`n"
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="IP profile" Width="600" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <ScrollViewer VerticalScrollBarVisibility="Auto" MaxHeight="720">
    <StackPanel Margin="24,20,12,8">
      <TextBlock x:Name="Heading" FontSize="20" FontWeight="SemiBold" Margin="0,0,12,0" TextWrapping="Wrap"/>
      <TextBlock Margin="0,2,12,16" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"
                 Text="Saving changes only the profile. Apply it to an adapter from the IP profiles list."/>
      $fieldXaml
    </StackPanel>
    </ScrollViewer>
    <Border Grid.Row="1" Padding="24,20" BorderThickness="0,1,0,0"
            Background="{DynamicResource SolidBackgroundFillColorBaseBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <Button x:Name="SaveButton" Content="Save" MinWidth="96" IsDefault="True" Style="{DynamicResource AccentButtonStyle}"/>
        <Button x:Name="CancelButton" Content="Cancel" MinWidth="96" Margin="8,0,0,0" IsCancel="True"/>
      </StackPanel>
    </Border>
  </Grid>
</Window>
"@
    $profEdWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $profEdWindow.Title = $Title
    $profEdWindow.FindName('Heading').Text = $Title
    $profEdFields = @('ProfileName', 'ProfileGroup', 'IPAddress', 'SubnetMask', 'Gateway', 'PrimaryDNS', 'SecondaryDNS',
        'IPv6Address', 'IPv6PrefixLength', 'IPv6Gateway', 'IPv6PrimaryDNS', 'IPv6SecondaryDNS')
    $profEdUi = @{}
    foreach ($field in $profEdFields) {
        $profEdUi["${field}Box"] = $profEdWindow.FindName("${field}Box")
        $profEdUi["${field}Error"] = $profEdWindow.FindName("${field}Error")
    }
    $profEdUi.ProfileNameBox.Text = [string]$Values.Name
    $profEdUi.ProfileGroupBox.Text = [string]$Values.Environment
    foreach ($field in ($profEdFields | Select-Object -Skip 2)) { $profEdUi["${field}Box"].Text = [string]$Values[$field] }

    $script:FluentProfileEditorResult = $null
    $profEdWindow.FindName('CancelButton').Add_Click({ $profEdWindow.Close() })
    $profEdWindow.FindName('SaveButton').Add_Click({
        foreach ($field in $profEdFields) { $profEdUi["${field}Error"].Visibility = 'Collapsed' }
        $profEdCheck = Test-GuiProfileInput -Name $profEdUi.ProfileNameBox.Text -Environment $profEdUi.ProfileGroupBox.Text `
            -IPAddress $profEdUi.IPAddressBox.Text -SubnetMask $profEdUi.SubnetMaskBox.Text -Gateway $profEdUi.GatewayBox.Text `
            -PrimaryDNS $profEdUi.PrimaryDNSBox.Text -SecondaryDNS $profEdUi.SecondaryDNSBox.Text `
            -IPv6Address $profEdUi.IPv6AddressBox.Text -IPv6PrefixLength $profEdUi.IPv6PrefixLengthBox.Text -IPv6Gateway $profEdUi.IPv6GatewayBox.Text `
            -IPv6PrimaryDNS $profEdUi.IPv6PrimaryDNSBox.Text -IPv6SecondaryDNS $profEdUi.IPv6SecondaryDNSBox.Text
        if (-not $profEdCheck.IsValid) {
            $profEdFirst = $null
            foreach ($field in $profEdCheck.Errors.Keys) {
                $profEdUi["${field}Error"].Text = $profEdCheck.Errors[$field]
                $profEdUi["${field}Error"].Visibility = 'Visible'
                if (-not $profEdFirst) { $profEdFirst = $profEdUi["${field}Box"] }
            }
            [void]$profEdFirst.Focus(); $profEdFirst.SelectAll()
            return
        }
        $script:FluentProfileEditorResult = $profEdCheck.Request
        $profEdWindow.Close()
    })
    $profEdWindow.Add_ContentRendered({ [void]$profEdUi.ProfileNameBox.Focus(); $profEdUi.ProfileNameBox.SelectAll() })
    [void](Show-FluentWindowDialog -Window $profEdWindow -Owner $Owner)
    return $script:FluentProfileEditorResult
}

function Show-FluentProfilesDialog {
    <#
    .SYNOPSIS
        Lists saved IP profiles to apply, make, edit or delete. Returns the profile and the name of
        the adapter to apply it to, or $null.
    #>
    param ([object[]]$Rows = @(), $Selected)
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="IP profiles" Width="780" Height="520" MinWidth="600" MinHeight="360"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid Margin="24,20,24,20">
    <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/><RowDefinition Height="*"/><RowDefinition Height="Auto"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <TextBlock Text="IP profiles" FontSize="20" FontWeight="SemiBold"/>
    <TextBlock Grid.Row="1" Margin="0,2,0,12" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"
               Text="Saved static IPv4 settings. Choose a profile and an adapter, then Apply: the settings are shown before anything changes."/>
    <Border Grid.Row="2" CornerRadius="8" BorderThickness="1" Padding="4"
            Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <Grid>
        <ListView x:Name="ProfileList" BorderThickness="0" Background="Transparent" SelectionMode="Single">
          <ListView.View>
            <GridView>
              <GridViewColumn Header="Group" Width="110" DisplayMemberBinding="{Binding Environment}"/>
              <GridViewColumn Header="Name" Width="190" DisplayMemberBinding="{Binding Name}"/>
              <GridViewColumn Header="Address" Width="160" DisplayMemberBinding="{Binding AddressText}"/>
              <GridViewColumn Header="Gateway" Width="120" DisplayMemberBinding="{Binding Gateway}"/>
              <GridViewColumn Header="DNS" Width="140" DisplayMemberBinding="{Binding DnsText}"/>
            </GridView>
          </ListView.View>
        </ListView>
        <TextBlock x:Name="Empty" Text="No profiles yet. Choose New, or save one from Configure IP." HorizontalAlignment="Center" VerticalAlignment="Center"
                   TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}" Visibility="Collapsed"/>
      </Grid>
    </Border>
    <Grid Grid.Row="3" Margin="0,12,0,0">
      <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/></Grid.ColumnDefinitions>
      <TextBlock Text="Apply to" VerticalAlignment="Center" Margin="0,0,12,0"/>
      <ComboBox x:Name="AdapterBox" Grid.Column="1" HorizontalAlignment="Stretch"/>
    </Grid>
    <DockPanel Grid.Row="4" Margin="0,16,0,0" LastChildFill="False">
      <Button x:Name="NewButton" Content="New..." DockPanel.Dock="Left" ToolTip="New profile (Ctrl+N)"/>
      <Button x:Name="EditButton" Content="Edit..." DockPanel.Dock="Left" Margin="8,0,0,0" IsEnabled="False" ToolTip="Edit the profile (F2)"/>
      <Button x:Name="DeleteButton" Content="Delete" DockPanel.Dock="Left" Margin="8,0,0,0" IsEnabled="False" ToolTip="Delete the profile (Delete)"/>
      <Button x:Name="FolderButton" Content="Open folder" DockPanel.Dock="Left" Margin="8,0,0,0" ToolTip="Open the profiles folder (Ctrl+O)"/>
      <Button x:Name="CloseButton" Content="Close" MinWidth="96" Margin="8,0,0,0" DockPanel.Dock="Right" IsCancel="True"/>
      <Button x:Name="ApplyButton" Content="Apply..." MinWidth="96" DockPanel.Dock="Right" IsEnabled="False" IsDefault="True" Style="{DynamicResource AccentButtonStyle}"/>
    </DockPanel>
  </Grid>
</Window>
"@
    $profWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $profList = $profWindow.FindName('ProfileList')
    $profEmpty = $profWindow.FindName('Empty')
    $profApply = $profWindow.FindName('ApplyButton')
    $profEdit = $profWindow.FindName('EditButton')
    $profDelete = $profWindow.FindName('DeleteButton')
    $profAdapterBox = $profWindow.FindName('AdapterBox')
    $profRows = @($Rows | Where-Object { $_ })
    $profSelectedRow = $Selected
    foreach ($adapterRow in $profRows) { [void]$profAdapterBox.Items.Add((Get-GuiAdapterChoiceLabel -Row $adapterRow)) }
    if ($profRows.Count) {
        $profAdapterBox.SelectedIndex = 0
        for ($index = 0; $index -lt $profRows.Count; $index++) {
            if ($Selected -and $profRows[$index].Name -eq $Selected.Name) { $profAdapterBox.SelectedIndex = $index; break }
        }
    } else {
        $profAdapterBox.IsEnabled = $false
    }
    $profUpdateButtons = {
        $profHas = $null -ne $profList.SelectedItem
        $profApply.IsEnabled = $profHas -and $profAdapterBox.SelectedIndex -ge 0
        $profEdit.IsEnabled = $profHas
        $profDelete.IsEnabled = $profHas
    }
    $profReload = {
        param([string]$SelectPath)
        $profItems = @(Get-IPProfiles | ForEach-Object { ConvertTo-GuiProfileRow -IPProfile $_ })
        $profList.ItemsSource = $profItems
        $profEmpty.Visibility = $(if ($profItems.Count) { 'Collapsed' } else { 'Visible' })
        if ($SelectPath) {
            $profMatch = @($profItems | Where-Object { $_.Path -eq $SelectPath } | Select-Object -First 1)
            if ($profMatch.Count) { $profList.SelectedItem = $profMatch[0]; $profList.ScrollIntoView($profMatch[0]) }
        }
        & $profUpdateButtons
    }
    & $profReload
    $profList.Add_SelectionChanged($profUpdateButtons)
    $profAdapterBox.Add_SelectionChanged($profUpdateButtons)
    $script:FluentProfileChoice = $null
    $profChoose = {
        if (-not $profList.SelectedItem -or $profAdapterBox.SelectedIndex -lt 0) { return }
        $script:FluentProfileChoice = [pscustomobject]@{ Profile = $profList.SelectedItem.Profile; AdapterName = $profRows[$profAdapterBox.SelectedIndex].Name }
        $profWindow.Close()
    }
    $profApply.Add_Click($profChoose)
    $profList.Add_MouseDoubleClick({
        $listArgs = $args[1]
        if ($listArgs.OriginalSource -is [System.Windows.FrameworkElement] -and $listArgs.OriginalSource.DataContext -is [pscustomobject]) { & $profChoose } })
    $profCreate = {
        $profSaved = Invoke-GuiEditProfile -Row $profSelectedRow -Owner $profWindow
        if ($profSaved) { & $profReload $profSaved }
    }
    $profChange = {
        if (-not $profList.SelectedItem) { return }
        $profSaved = Invoke-GuiEditProfile -IPProfile $profList.SelectedItem.Profile -Owner $profWindow
        if ($profSaved) { & $profReload $profSaved }
    }
    $profWindow.FindName('NewButton').Add_Click($profCreate)
    $profEdit.Add_Click($profChange)
    $profRemove = {
        $profItem = $profList.SelectedItem
        if (-not $profItem) { return }
        $answer = Show-GuiMessage -Title 'Delete profile' -Icon Warning -Buttons YesNo -DefaultButton Second -YesText 'Delete' -NoText 'Cancel' `
            -Message "Delete the profile '$($profItem.Name)' ($($profItem.Environment))?"
        if ($answer -ne 'Yes') { return }
        try { [void](Remove-IPProfile -Path $profItem.Path 6>$null) } catch { [void](Show-GuiMessage -Icon Error -Title 'Profile' -Message $_.Exception.Message) }
        & $profReload
    }
    $profDelete.Add_Click($profRemove)
    $profList.Add_KeyDown({ if ($args[1].Key -eq 'Delete') { $args[1].Handled = $true; & $profRemove } })
    $profOpenFolder = {
        if (-not (Test-Path -LiteralPath $script:ProfilesPath)) { New-Item -Path $script:ProfilesPath -ItemType Directory -Force | Out-Null }
        Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$script:ProfilesPath`"" }
    $profWindow.FindName('FolderButton').Add_Click($profOpenFolder)
    $profWindow.Add_PreviewKeyDown({
        $profKeyEvent = $args[1]
        $profCtrl = ([System.Windows.Input.Keyboard]::Modifiers -band [System.Windows.Input.ModifierKeys]::Control) -ne 0
        $profHandled = $true
        if ($profCtrl -and $profKeyEvent.Key -eq 'N') { & $profCreate }
        elseif (($profKeyEvent.Key -eq 'F2' -and -not $profCtrl) -or ($profCtrl -and $profKeyEvent.Key -eq 'E')) { & $profChange }
        elseif ($profCtrl -and $profKeyEvent.Key -eq 'O') { & $profOpenFolder }
        else { $profHandled = $false }
        if ($profHandled) { $profKeyEvent.Handled = $true }
    })
    $profWindow.FindName('CloseButton').Add_Click({ $profWindow.Close() })
    [void](Show-FluentWindowDialog -Window $profWindow)
    return $script:FluentProfileChoice
}

function Show-FluentPreferencesDialog {
    <#
    .SYNOPSIS
        Preferences. Returns $true when a change needs a restart of the window.
    #>
    $prefCurrent = Get-NetworkPreferences
    $fluent = Get-FluentAvailability
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Preferences" Width="520" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <Grid>
    <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="Auto"/></Grid.RowDefinitions>
    <StackPanel Margin="24,20,24,16">
      <TextBlock Text="Preferences" FontSize="20" FontWeight="SemiBold" Margin="0,0,0,12"/>
      <TextBlock Text="When the script starts" FontWeight="SemiBold" Margin="0,4,0,6"/>
      <RadioButton x:Name="ModePrompt" GroupName="StartMode" Content="Ask whether to open the window or the console menu"/>
      <RadioButton x:Name="ModeGui" GroupName="StartMode" Content="Open this window" Margin="0,4,0,0"/>
      <RadioButton x:Name="ModeCli" GroupName="StartMode" Content="Open the console menu" Margin="0,4,0,0"/>
      <TextBlock Text="Look" FontWeight="SemiBold" Margin="0,18,0,6"/>
      <RadioButton x:Name="ThemeModern" GroupName="Theme" Content="Modern"/>
      <CheckBox x:Name="FluentStyle" Content="Windows 11 style (follows light and dark mode)" Margin="28,6,0,0"/>
      <TextBlock x:Name="FluentNote" Margin="28,2,0,0" FontSize="12" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
      <RadioButton x:Name="ThemeClassic" GroupName="Theme" Content="Classic" Margin="0,8,0,0"/>
      <TextBlock Text="Monitoring" FontWeight="SemiBold" Margin="0,18,0,6"/>
      <CheckBox x:Name="AutoRefresh" Content="Watch adapters and report changes in Activity"/>
      <TextBlock Text="On screen" FontWeight="SemiBold" Margin="0,18,0,6"/>
      <CheckBox x:Name="HideAddresses" Content="Hide addresses: mask IP and MAC addresses, for screen sharing"/>
      <TextBlock Margin="28,2,0,0" FontSize="12" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"
                 Text="Stays on until you turn it off. Copy still gives the full values. Ctrl+H switches it in the window."/>
      <TextBlock Text="Updates" FontWeight="SemiBold" Margin="0,18,0,6"/>
      <TextBlock Text="Update source (GitHub owner/repository)" Margin="0,0,0,4"/>
      <Grid>
        <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
        <TextBox x:Name="UpdateRepository" ToolTip="For example Dantdmnl/Network_Configuration_Script, or the repository's github.com address"/>
        <Button x:Name="UpdateDefault" Grid.Column="1" Content="Official" Margin="8,0,0,0" ToolTip="Use the official repository"/>
      </Grid>
      <TextBlock x:Name="UpdateNote" Margin="0,4,0,0" FontSize="12" TextWrapping="Wrap" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
    </StackPanel>
    <Border Grid.Row="1" Padding="24,20" BorderThickness="0,1,0,0"
            Background="{DynamicResource SolidBackgroundFillColorBaseBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <StackPanel Orientation="Horizontal" HorizontalAlignment="Right">
        <Button x:Name="SaveButton" Content="Save" MinWidth="96" IsDefault="True" Style="{DynamicResource AccentButtonStyle}"/>
        <Button x:Name="CancelButton" Content="Cancel" MinWidth="96" Margin="8,0,0,0" IsCancel="True"/>
      </StackPanel>
    </Border>
  </Grid>
</Window>
'@
    $prefWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $get = { param($Name) $prefWindow.FindName($Name) }
    (& $get "Mode$(if ($prefCurrent.PreferredMode -eq 'GUI') { 'Gui' } elseif ($prefCurrent.PreferredMode -eq 'CLI') { 'Cli' } else { 'Prompt' })").IsChecked = $true
    (& $get "Theme$($prefCurrent.Theme)").IsChecked = $true
    (& $get 'FluentStyle').IsChecked = $prefCurrent.FluentStyle
    (& $get 'FluentNote').Text = $fluent.Reason
    (& $get 'AutoRefresh').IsChecked = $prefCurrent.AutoRefresh
    (& $get 'HideAddresses').IsChecked = $prefCurrent.HideAddresses
    (& $get 'UpdateRepository').Text = $prefCurrent.UpdateRepository
    $prefSyncSource = {
        $prefTyped = ConvertTo-NetworkScriptRepository -Text (& $get 'UpdateRepository').Text
        (& $get 'UpdateNote').Text = $(if (-not $prefTyped) { 'Enter owner/repository. Only stable releases with a SHA-256 digest are installed.' }
            elseif (Test-NetworkScriptOfficialRepository -Repository $prefTyped) { 'The official repository. Only stable releases with a SHA-256 digest are installed.' }
            else { 'Not the official repository: use only a source you trust. Only stable releases with a SHA-256 digest are installed.' })
        (& $get 'UpdateDefault').IsEnabled = -not (Test-NetworkScriptOfficialRepository -Repository $prefTyped)
    }
    (& $get 'UpdateRepository').Add_TextChanged($prefSyncSource)
    (& $get 'UpdateDefault').Add_Click({ (& $get 'UpdateRepository').Text = Get-NetworkScriptDefaultRepository })
    & $prefSyncSource
    $syncFluent = { (& $get 'FluentStyle').IsEnabled = [bool](& $get 'ThemeModern').IsChecked }
    (& $get 'ThemeModern').Add_Checked($syncFluent)
    (& $get 'ThemeClassic').Add_Checked($syncFluent)
    & $syncFluent
    $script:FluentPreferencesRestart = $false
    (& $get 'CancelButton').Add_Click({ $prefWindow.Close() })
    (& $get 'SaveButton').Add_Click({
        $mode = if ((& $get 'ModeGui').IsChecked) { 'GUI' } elseif ((& $get 'ModeCli').IsChecked) { 'CLI' } else { 'Prompt' }
        $theme = if ((& $get 'ThemeClassic').IsChecked) { 'Classic' } else { 'Modern' }
        $prefRepository = Resolve-GuiUpdateRepository -Text (& $get 'UpdateRepository').Text -Current $prefCurrent.UpdateRepository
        if (-not $prefRepository) { (& $get 'UpdateRepository').Focus() | Out-Null; return }
        $changes = @{ PreferredMode = $mode; Theme = $theme; FluentStyle = [bool](& $get 'FluentStyle').IsChecked; AutoRefresh = [bool](& $get 'AutoRefresh').IsChecked; HideAddresses = [bool](& $get 'HideAddresses').IsChecked; UpdateRepository = $prefRepository }
        try { $script:FluentPreferencesRestart = Save-GuiPreferences -Changes $changes }
        catch { [void](Show-GuiMessage -Icon Error -Title 'Preferences' -Message "The preferences could not be saved: $($_.Exception.Message)"); return }
        $prefWindow.Close()
    })
    [void](Show-FluentWindowDialog -Window $prefWindow)
    return $script:FluentPreferencesRestart
}

function Show-FluentPrivacyDialog {
    $xaml = @'
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Privacy and data" Width="560" SizeToContent="Height" ResizeMode="NoResize"
        ShowInTaskbar="False" WindowStartupLocation="CenterOwner" ThemeMode="System" FontSize="14">
  <StackPanel Margin="24,20,24,24">
    <TextBlock Text="Privacy and data" FontSize="20" FontWeight="SemiBold" Margin="0,0,0,12"/>
    <CheckBox x:Name="LoggingCheck" Content="Keep a log (IP addresses are masked)"/>
    <TextBlock x:Name="Summary" Margin="0,12,0,0" TextWrapping="Wrap" FontSize="12" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
    <TextBlock Text="Your data" FontWeight="SemiBold" Margin="0,18,0,8"/>
    <WrapPanel>
      <Button x:Name="OpenLog" Content="Open log" Margin="0,0,8,8"/>
      <Button x:Name="OpenFolder" Content="Open data folder" Margin="0,0,8,8"/>
      <Button x:Name="Export" Content="Export my data..." Margin="0,0,8,8"/>
    </WrapPanel>
    <WrapPanel>
      <Button x:Name="DeleteLogs" Content="Delete logs..." Margin="0,0,8,8"/>
      <Button x:Name="DeleteAll" Content="Delete all local data..." Margin="0,0,8,8"/>
    </WrapPanel>
    <Button x:Name="CloseButton" Content="Close" HorizontalAlignment="Right" MinWidth="96" Margin="0,12,0,0" IsDefault="True" IsCancel="True"/>
  </StackPanel>
</Window>
'@
    $privWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
    $privLogging = $privWindow.FindName('LoggingCheck')
    $privLogging.IsChecked = [bool]$script:LoggingConsent
    $privWindow.FindName('Summary').Text = Get-GuiPrivacySummary
    $privLogging.Add_Click({
        Set-LoggingConsent -Enabled ([bool]$privLogging.IsChecked)
        Set-GuiStatus -Message $(if ($privLogging.IsChecked) { 'Logging is on.' } else { 'Logging is off.' })
    })
    $privWindow.FindName('OpenLog').Add_Click({ Open-GuiLogFile })
    $privWindow.FindName('OpenFolder').Add_Click({ Open-GuiDataFolder })
    $privWindow.FindName('Export').Add_Click({ Invoke-GuiExportData })
    $privWindow.FindName('DeleteLogs').Add_Click({ if (Invoke-GuiDeleteLogs) { $privLogging.IsChecked = $false } })
    $privWindow.FindName('DeleteAll').Add_Click({ if (Invoke-GuiDeleteAllData) { $privLogging.IsChecked = $false } })
    $privWindow.FindName('CloseButton').Add_Click({ $privWindow.Close() })
    [void](Show-FluentWindowDialog -Window $privWindow)
}

function Show-FluentGUI {
    <#
    .SYNOPSIS
        Shows the Windows 11 style main window. Returns Closed, SwitchToCli or Restart, or $null
        (before showing anything) when the window cannot be built.
    #>
    $xaml = @"
<Window xmlns="http://schemas.microsoft.com/winfx/2006/xaml/presentation"
        xmlns:x="http://schemas.microsoft.com/winfx/2006/xaml"
        Title="Network Configuration" Width="1120" Height="740" MinWidth="480" MinHeight="420"
        WindowStartupLocation="CenterScreen" ThemeMode="System" FontSize="14">
  <Window.Resources>
    <FontFamily x:Key="IconFont">Segoe Fluent Icons, Segoe MDL2 Assets</FontFamily>
    <Style x:Key="Icon" TargetType="TextBlock">
      <Setter Property="FontFamily" Value="{StaticResource IconFont}"/>
      <Setter Property="FontSize" Value="14"/>
      <Setter Property="VerticalAlignment" Value="Center"/>
    </Style>
    <Style x:Key="MenuIcon" TargetType="TextBlock" BasedOn="{StaticResource Icon}"><Setter Property="FontSize" Value="16"/></Style>
    $(Get-FluentKindStyleXaml)
  </Window.Resources>
  <Grid>
    <Grid.RowDefinitions>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition Height="*" MinHeight="160"/>
      <RowDefinition Height="Auto"/>
      <RowDefinition x:Name="ActivityRow" Height="190" MinHeight="70"/>
      <RowDefinition Height="Auto"/>
    </Grid.RowDefinitions>

    <Grid Grid.Row="0" Margin="24,16,24,12">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
      <StackPanel VerticalAlignment="Center">
        <TextBlock x:Name="TitleText" Text="Network adapters" FontSize="28" FontWeight="SemiBold"/>
        <TextBlock x:Name="SummaryText" Margin="0,2,0,0" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
      </StackPanel>
      <ToggleButton x:Name="HideDownToggle" Grid.Column="1" VerticalAlignment="Center" ToolTip="Show only connected adapters">
        <StackPanel Orientation="Horizontal">
          <TextBlock Style="{StaticResource Icon}" Text="&#xE71C;" Margin="0,0,8,0"/>
          <TextBlock Text="Connected only"/>
        </StackPanel>
      </ToggleButton>
    </Grid>

    <Grid Grid.Row="1" Margin="24,0,24,12">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
      <WrapPanel x:Name="CommandPanel" Orientation="Horizontal">
        <Button x:Name="ConfigureButton" Style="{StaticResource AccentButtonStyle}" Margin="0,0,8,4" ToolTip="Change the IPv4 settings of the selected adapter (Ctrl+E)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE713;" Margin="0,0,8,0"/><TextBlock Text="Configure IP"/></StackPanel>
        </Button>
        <Button x:Name="DhcpButton" Margin="0,0,8,4" ToolTip="Get IPv4 settings automatically from the network (Ctrl+D)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE8AB;" Margin="0,0,8,0"/><TextBlock Text="Use DHCP"/></StackPanel>
        </Button>
        <Button x:Name="RenewButton" Margin="0,0,8,4" ToolTip="Ask the DHCP server for a new lease (Ctrl+R)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE895;" Margin="0,0,8,0"/><TextBlock Text="Renew lease"/></StackPanel>
        </Button>
        <Button x:Name="TestButton" Margin="0,0,8,4" ToolTip="Test the gateway, DNS and internet connection (Ctrl+T)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE9D9;" Margin="0,0,8,0"/><TextBlock Text="Test connection"/></StackPanel>
        </Button>
        <Button x:Name="RefreshButton" Margin="0,0,8,4" ToolTip="Refresh (F5)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE72C;" Margin="0,0,8,0"/><TextBlock Text="Refresh"/></StackPanel>
        </Button>
      </WrapPanel>
      <StackPanel Grid.Column="1" Orientation="Horizontal" VerticalAlignment="Top">
        <Button x:Name="ToolsButton" Margin="0,0,8,0" ToolTip="Network tools (Ctrl+K)">
          <StackPanel Orientation="Horizontal"><TextBlock Style="{StaticResource Icon}" Text="&#xE90F;" Margin="0,0,8,0"/><TextBlock Text="Tools"/><TextBlock Style="{StaticResource Icon}" Text="&#xE70D;" FontSize="10" Margin="8,0,0,0"/></StackPanel>
          <Button.ContextMenu><ContextMenu x:Name="ToolsMenu"/></Button.ContextMenu>
        </Button>
        <Button x:Name="MoreButton" ToolTip="More options">
          <TextBlock Style="{StaticResource Icon}" Text="&#xE712;" Margin="2,3,2,3"/>
          <Button.ContextMenu>
            <ContextMenu>
              <MenuItem x:Name="MoreProfiles" Header="IP profiles..." InputGestureText="Ctrl+P">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8F1;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreExport" Header="Export adapters..." InputGestureText="Ctrl+S">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xEDE1;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MorePrivacy" Header="Privacy and data...">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE72E;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MorePreferences" Header="Preferences..." InputGestureText="Ctrl+,">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE713;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreHide" Header="Hide addresses" IsCheckable="True" InputGestureText="Ctrl+H">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xED1A;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreShortcut" Header="Add desktop shortcut">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8A7;"/></MenuItem.Icon>
              </MenuItem>
              <Separator/>
              <MenuItem x:Name="MoreDocs" Header="Documentation">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE897;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreShortcuts" Header="Keyboard shortcuts" InputGestureText="F1">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE765;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreUpdates" Header="Check for updates">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE896;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="MoreAbout" Header="About">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE946;"/></MenuItem.Icon>
              </MenuItem>
              <Separator/>
              <MenuItem x:Name="MoreCli" Header="Switch to the console menu" InputGestureText="Ctrl+L">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE756;"/></MenuItem.Icon>
              </MenuItem>
            </ContextMenu>
          </Button.ContextMenu>
        </Button>
      </StackPanel>
    </Grid>

    <Grid x:Name="ContentGrid" Grid.Row="2" Margin="24,0,24,0">
      <Grid.ColumnDefinitions><ColumnDefinition Width="340" MinWidth="240"/><ColumnDefinition Width="12"/><ColumnDefinition Width="*" MinWidth="300"/></Grid.ColumnDefinitions>
      <Grid.RowDefinitions><RowDefinition Height="*"/><RowDefinition Height="0"/><RowDefinition Height="0"/></Grid.RowDefinitions>
      <Border x:Name="ListCard" CornerRadius="8" BorderThickness="1" Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
        <Grid>
          <ListView x:Name="AdapterList" BorderThickness="0" Background="Transparent" Margin="4" SelectionMode="Single"
                    ScrollViewer.HorizontalScrollBarVisibility="Disabled">
            <ListView.ContextMenu>
              <ContextMenu x:Name="AdapterMenu">
                <MenuItem x:Name="CtxConfigure" Header="Configure IP..." InputGestureText="Ctrl+E">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE713;"/></MenuItem.Icon>
                </MenuItem>
                <MenuItem x:Name="CtxIPv6" Header="IPv6 settings..." InputGestureText="Ctrl+6"/>
                <MenuItem x:Name="CtxDhcp" Header="Use DHCP" InputGestureText="Ctrl+D">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8AB;"/></MenuItem.Icon>
                </MenuItem>
                <MenuItem x:Name="CtxRenew" Header="Renew lease" InputGestureText="Ctrl+R">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE895;"/></MenuItem.Icon>
                </MenuItem>
                <MenuItem x:Name="CtxTest" Header="Test connection" InputGestureText="Ctrl+T">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE9D9;"/></MenuItem.Icon>
                </MenuItem>
                <MenuItem x:Name="CtxTraffic" Header="Traffic monitor" InputGestureText="Ctrl+M">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE9D2;"/></MenuItem.Icon>
                </MenuItem>
                <Separator/>
                <MenuItem x:Name="CtxRename" Header="Rename..." InputGestureText="F2">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8AC;"/></MenuItem.Icon>
                </MenuItem>
                <Separator/>
                <MenuItem x:Name="CtxCopyIp" Header="Copy IPv4 address" InputGestureText="Ctrl+Shift+C">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8C8;"/></MenuItem.Icon>
                </MenuItem>
                <MenuItem x:Name="CtxCopyIPv6" Header="Copy IPv6 address"/>
                <MenuItem x:Name="CtxCopyMac" Header="Copy MAC address"/>
                <MenuItem x:Name="CtxCopyName" Header="Copy name"/>
                <Separator/>
                <MenuItem x:Name="CtxConnections" Header="Open Network Connections">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8A7;"/></MenuItem.Icon>
                </MenuItem>
              </ContextMenu>
            </ListView.ContextMenu>
            <ListView.ItemTemplate>
              <DataTemplate>
                <Grid Margin="2,6,2,6">
                  <Grid.ColumnDefinitions><ColumnDefinition Width="Auto"/><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
                  <TextBlock FontFamily="Segoe Fluent Icons, Segoe MDL2 Assets" FontSize="20" VerticalAlignment="Center" Margin="2,0,12,0">
                    <TextBlock.Style>
                      <Style TargetType="TextBlock">
                        <Setter Property="Text" Value="&#xE839;"/>
                        <Setter Property="Foreground" Value="{DynamicResource TextFillColorDisabledBrush}"/>
                        <Style.Triggers>
                          <DataTrigger Binding="{Binding Kind}" Value="Wi-Fi"><Setter Property="Text" Value="&#xE701;"/></DataTrigger>
                          <DataTrigger Binding="{Binding Kind}" Value="Virtual"><Setter Property="Text" Value="&#xE977;"/></DataTrigger>
                          <DataTrigger Binding="{Binding Kind}" Value="Bluetooth"><Setter Property="Text" Value="&#xE702;"/></DataTrigger>
                          <DataTrigger Binding="{Binding Kind}" Value="Mobile broadband"><Setter Property="Text" Value="&#xEC05;"/></DataTrigger>
                          <DataTrigger Binding="{Binding Kind}" Value="USB tethering"><Setter Property="Text" Value="&#xE8EA;"/></DataTrigger>
                          <DataTrigger Binding="{Binding State}" Value="Up"><Setter Property="Foreground" Value="{DynamicResource SystemFillColorSuccessBrush}"/></DataTrigger>
                          <DataTrigger Binding="{Binding IsApipa}" Value="True"><Setter Property="Foreground" Value="{DynamicResource SystemFillColorCautionBrush}"/></DataTrigger>
                          <DataTrigger Binding="{Binding HasConflict}" Value="True"><Setter Property="Foreground" Value="{DynamicResource SystemFillColorCriticalBrush}"/></DataTrigger>
                        </Style.Triggers>
                      </Style>
                    </TextBlock.Style>
                  </TextBlock>
                  <StackPanel Grid.Column="1" VerticalAlignment="Center">
                    <TextBlock Text="{Binding Name}" FontWeight="SemiBold" TextTrimming="CharacterEllipsis"/>
                    <TextBlock Text="{Binding DisplaySummary}" FontSize="12" TextTrimming="CharacterEllipsis" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
                  </StackPanel>
                  <Border Grid.Column="2" CornerRadius="4" Padding="6,1" Margin="8,0,0,0" VerticalAlignment="Center"
                          Background="{DynamicResource ControlFillColorSecondaryBrush}">
                    <Border.Style>
                      <Style TargetType="Border">
                        <Style.Triggers><DataTrigger Binding="{Binding ModeText}" Value=""><Setter Property="Visibility" Value="Collapsed"/></DataTrigger></Style.Triggers>
                      </Style>
                    </Border.Style>
                    <TextBlock Text="{Binding ModeText}" FontSize="12"/>
                  </Border>
                </Grid>
              </DataTemplate>
            </ListView.ItemTemplate>
          </ListView>
          <TextBlock x:Name="ListEmpty" HorizontalAlignment="Center" VerticalAlignment="Center" TextWrapping="Wrap" TextAlignment="Center" Margin="24"
                     Foreground="{DynamicResource TextFillColorSecondaryBrush}" Text="Reading the network adapters"/>
        </Grid>
      </Border>
      <GridSplitter x:Name="ContentSplitter" Grid.Column="1" Width="12" HorizontalAlignment="Stretch" VerticalAlignment="Stretch" Background="Transparent" ResizeBehavior="PreviousAndNext"/>
      <Border x:Name="DetailsCard" Grid.Column="2" CornerRadius="8" BorderThickness="1" Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
        <Grid>
          <ScrollViewer x:Name="DetailsScroll" VerticalScrollBarVisibility="Auto" Padding="20,16,20,16">
            <ScrollViewer.ContextMenu>
              <ContextMenu>
                <MenuItem x:Name="DetailsCopyValue" Header="Copy value">
                  <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8C8;"/></MenuItem.Icon>
                </MenuItem>
                <MenuItem x:Name="DetailsCopyAll" Header="Copy all details"/>
              </ContextMenu>
            </ScrollViewer.ContextMenu>
            <StackPanel x:Name="DetailsPanel"/>
          </ScrollViewer>
          <Button x:Name="CopyDetailsButton" HorizontalAlignment="Right" VerticalAlignment="Top" Margin="0,12,12,0" ToolTip="Copy these details" Visibility="Collapsed">
            <TextBlock Style="{StaticResource Icon}" Text="&#xE8C8;" Margin="2"/>
          </Button>
        </Grid>
      </Border>
    </Grid>

    <GridSplitter Grid.Row="3" Height="12" HorizontalAlignment="Stretch" Background="Transparent" ResizeDirection="Rows" ResizeBehavior="PreviousAndNext"/>

    <Border Grid.Row="4" Margin="24,0,24,0" CornerRadius="8" BorderThickness="1"
            Background="{DynamicResource CardBackgroundFillColorDefaultBrush}" BorderBrush="{DynamicResource CardStrokeColorDefaultBrush}">
      <Grid>
        <Grid.RowDefinitions><RowDefinition Height="Auto"/><RowDefinition Height="*"/></Grid.RowDefinitions>
        <DockPanel Margin="16,8,8,0" LastChildFill="False">
          <TextBlock Text="Activity" FontWeight="SemiBold" VerticalAlignment="Center" DockPanel.Dock="Left"/>
          <Button x:Name="ClearActivityButton" Content="Clear" DockPanel.Dock="Right" Padding="10,2"/>
          <Button x:Name="CopyActivityButton" Content="Copy" DockPanel.Dock="Right" Padding="10,2" Margin="0,0,8,0"/>
        </DockPanel>
        <ListBox x:Name="ActivityList" Grid.Row="1" BorderThickness="0" Background="Transparent" Margin="4,2,4,4"
                 FontFamily="Cascadia Mono, Consolas" FontSize="12.5" SelectionMode="Extended" ScrollViewer.HorizontalScrollBarVisibility="Auto">
          <ListBox.ContextMenu>
            <ContextMenu>
              <MenuItem x:Name="ActivityCopy" Header="Copy" InputGestureText="Ctrl+C">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE8C8;"/></MenuItem.Icon>
              </MenuItem>
              <MenuItem x:Name="ActivityCopyAll" Header="Copy all"/>
              <Separator/>
              <MenuItem x:Name="ActivityClear" Header="Clear">
                <MenuItem.Icon><TextBlock Style="{StaticResource MenuIcon}" Text="&#xE894;"/></MenuItem.Icon>
              </MenuItem>
            </ContextMenu>
          </ListBox.ContextMenu>
          <ListBox.ItemContainerStyle>
            <Style TargetType="ListBoxItem" BasedOn="{StaticResource {x:Type ListBoxItem}}">
              <Setter Property="Padding" Value="8,1"/>
              <Setter Property="MinHeight" Value="0"/>
            </Style>
          </ListBox.ItemContainerStyle>
          <ListBox.ItemTemplate>
            <DataTemplate>
              <StackPanel Orientation="Horizontal">
                <TextBlock Text="{Binding Time}" Margin="0,0,12,0" Foreground="{DynamicResource TextFillColorTertiaryBrush}"/>
                <TextBlock Text="{Binding Text}" Style="{StaticResource KindText}" TextWrapping="NoWrap"/>
              </StackPanel>
            </DataTemplate>
          </ListBox.ItemTemplate>
        </ListBox>
      </Grid>
    </Border>

    <Grid Grid.Row="5" Margin="24,8,24,10">
      <Grid.ColumnDefinitions><ColumnDefinition Width="*"/><ColumnDefinition Width="Auto"/><ColumnDefinition Width="Auto"/></Grid.ColumnDefinitions>
      <TextBlock x:Name="StatusText" FontSize="12" VerticalAlignment="Center" TextTrimming="CharacterEllipsis" Foreground="{DynamicResource TextFillColorSecondaryBrush}"/>
      <ProgressBar x:Name="BusyBar" Grid.Column="1" IsIndeterminate="True" Width="120" Height="3" MinHeight="0" Margin="12,0" VerticalAlignment="Center" Visibility="Collapsed"/>
      <TextBlock x:Name="VersionText" Grid.Column="2" FontSize="12" VerticalAlignment="Center" Foreground="{DynamicResource TextFillColorTertiaryBrush}"/>
    </Grid>
  </Grid>
</Window>
"@
    try {
        Write-StartupStep -Text 'Building the window from XAML'
        $mainWindow = [System.Windows.Markup.XamlReader]::Parse($xaml)
        $mainUi = @{}
        foreach ($name in @('SummaryText', 'HideDownToggle', 'CommandPanel', 'ConfigureButton', 'DhcpButton', 'RenewButton', 'TestButton', 'RefreshButton',
                'ToolsButton', 'ToolsMenu', 'MoreButton', 'MoreProfiles', 'MoreExport', 'MorePrivacy', 'MorePreferences', 'MoreDocs', 'MoreShortcuts', 'MoreUpdates',
                'MoreAbout', 'MoreCli', 'MoreShortcut', 'MoreHide', 'AdapterMenu', 'CtxConfigure', 'CtxIPv6', 'CtxCopyIPv6', 'CtxDhcp', 'CtxRenew', 'CtxTest', 'CtxTraffic', 'CtxRename', 'CtxCopyIp',
                'CtxCopyMac', 'CtxCopyName', 'CtxConnections', 'DetailsScroll', 'DetailsCopyValue', 'DetailsCopyAll', 'ActivityCopy', 'ActivityCopyAll', 'ActivityClear', 'TitleText', 'ActivityRow', 'ContentGrid', 'ListCard', 'ContentSplitter', 'DetailsCard', 'AdapterList', 'ListEmpty', 'DetailsPanel', 'CopyDetailsButton', 'ClearActivityButton', 'CopyActivityButton',
                'ActivityList', 'StatusText', 'BusyBar', 'VersionText')) {
            $mainUi[$name] = $mainWindow.FindName($name)
            if ($null -eq $mainUi[$name]) { throw "Window element '$name' is missing." }
        }
    } catch {
        Write-LogMessage -Message "The Windows 11 style window could not be built: $($_.Exception.Message)" -Level "ERROR"
        return $null
    }

    $script:FluentMainWindow = $mainWindow
    $script:GuiExitResult = 'Closed'
    $mainPreferences = Get-NetworkPreferences
    $mainState = @{ Rows = $null; Selected = $null; Generation = 0; DetailGeneration = 0; DetailKey = ''; DetailText = ''; DetailCache = @{}; StatusSummary = 'Ready'; LoadError = '' }
    $mainUi.VersionText.Text = "v$script:ScriptVersion  |  PowerShell $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)"
    $script:GuiHideAddresses = [bool]$mainPreferences.HideAddresses
    $mainUi.MoreHide.IsChecked = $script:GuiHideAddresses

    # ---- Activity and status ------------------------------------------------------------
    $mainActivity = New-Object System.Collections.ObjectModel.ObservableCollection[object]
    $mainUi.ActivityList.ItemsSource = $mainActivity
    $script:GuiActivitySink = {
        param($Entries)
        foreach ($entry in $Entries) {
            if ($entry.PSObject.Properties['Raw']) { $entry.Text = Get-GuiDisplayText -Text $entry.Raw }
            $mainActivity.Add($entry)
        }
        while ($mainActivity.Count -gt 1000) { $mainActivity.RemoveAt(0) }
        if ($mainActivity.Count) { $mainUi.ActivityList.ScrollIntoView($mainActivity[$mainActivity.Count - 1]) }
    }
    $mainStatusTimer = New-Object System.Windows.Threading.DispatcherTimer
    $mainStatusTimer.Add_Tick({ $mainStatusTimer.Stop(); $mainUi.StatusText.Text = $mainState.StatusSummary })
    $script:GuiStatusSink = {
        param($Message, $DurationMs)
        $mainStatusTimer.Stop()
        $mainUi.StatusText.Text = $Message
        if ($DurationMs -gt 0) { $mainStatusTimer.Interval = [TimeSpan]::FromMilliseconds($DurationMs); $mainStatusTimer.Start() }
    }
    $mainUpdateCommands = {
        $row = $mainState.Selected
        $busy = Test-GuiBusy
        $usable = $row -and $row.State -ne 'Disabled'
        $mainUi.ConfigureButton.IsEnabled = -not $busy -and $usable
        $mainUi.DhcpButton.IsEnabled = -not $busy -and $usable -and $row.Mode -ne 'DHCP'
        $mainUi.RenewButton.IsEnabled = -not $busy -and $usable -and ($row.Mode -eq 'DHCP' -or $row.IPv6FromDhcp) -and $row.State -eq 'Up'
        $mainUi.TestButton.IsEnabled = -not $busy -and $row -and $row.State -eq 'Up'
        $mainUi.RefreshButton.IsEnabled = -not $busy
        $mainUi.ToolsButton.IsEnabled = -not $busy
    }
    $script:GuiBusyChanged = {
        param($Busy)
        $mainUi.BusyBar.Visibility = $(if ($Busy) { 'Visible' } else { 'Collapsed' })
        & $mainUpdateCommands
    }

    # ---- Adapter list and details -------------------------------------------------------
    $mainShowRows = {
        $rows = @($mainState.Rows | Where-Object { $_ })
        $visible = @(if ($mainUi.HideDownToggle.IsChecked) { $rows | Where-Object { $_.State -eq 'Up' -or ($mainState.Selected -and $_.Name -eq $mainState.Selected.Name) } } else { $rows })
        $selectedName = if ($mainState.Selected) { $mainState.Selected.Name } else { $null }
        $mainState.Rendering = $true
        try {
            foreach ($row in $visible) { $row | Add-Member -NotePropertyName DisplaySummary -NotePropertyValue (Get-GuiDisplayText -Text $row.Summary) -Force }
            $mainUi.AdapterList.ItemsSource = $visible
            $match = @($visible | Where-Object { $_.Name -eq $selectedName })
            if ($match.Count) { $mainUi.AdapterList.SelectedItem = $match[0] }
        } finally { $mainState.Rendering = $false }
        $empty = Get-GuiEmptyListText -Rows $mainState.Rows -VisibleCount $visible.Count -LoadError $mainState.LoadError
        if ($empty) { $mainUi.ListEmpty.Text = $empty.List }
        $mainUi.ListEmpty.Visibility = $(if ($empty) { 'Visible' } else { 'Collapsed' })
        $mainState.StatusSummary = if ($null -eq $mainState.Rows -and $mainState.LoadError) { 'Adapters not read' } else { Get-GuiAdapterSummary -Rows $rows }
        $mainUi.SummaryText.Text = $mainState.StatusSummary
        if (-not $mainStatusTimer.IsEnabled -and -not (Test-GuiBusy)) { $mainUi.StatusText.Text = $mainState.StatusSummary }
    }
    $addDetailText = {
        param($Panel, $Text, $Size, $Weight, $Brush, $Margin)
        $block = New-Object System.Windows.Controls.TextBlock
        $block.Text = $Text
        $block.TextWrapping = 'Wrap'
        if ($Size) { $block.FontSize = $Size }
        if ($Weight) { $block.FontWeight = $Weight }
        if ($Brush) { $block.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, $Brush) }
        if ($Margin) { $block.Margin = $Margin }
        [void]$Panel.Children.Add($block)
        return $block
    }
    $kindBrush = @{ Success = 'SystemFillColorSuccessBrush'; Warning = 'SystemFillColorCautionBrush'; Error = 'SystemFillColorCriticalBrush'; Muted = 'TextFillColorSecondaryBrush' }
    $mainRenderDetails = {
        param($Details, [string]$Message)
        $previous = $mainState.Details
        # The same adapter again (newer values): keep the scroll position.
        $offset = if ($Details -and $previous -and $previous.Row.Name -eq $Details.Row.Name) { $mainUi.DetailsScroll.VerticalOffset } else { 0 }
        $mainState.Details = $Details
        $panel = $mainUi.DetailsPanel
        $panel.Children.Clear()
        if (-not $Details) {
            [void](& $addDetailText $panel $(if ($Message) { $Message } else { 'Select an adapter to see its settings.' }) 0 $null 'TextFillColorSecondaryBrush' ([System.Windows.Thickness]::new(0, 8, 0, 0)))
            $mainUi.CopyDetailsButton.Visibility = 'Collapsed'
            $mainState.DetailText = ''
            return
        }
        $row = $Details.Row
        $copy = New-Object System.Text.StringBuilder
        [void](& $addDetailText $panel $row.Name 22 ([System.Windows.FontWeights]::SemiBold) $null $null)
        [void](& $addDetailText $panel $row.Description 0 $null 'TextFillColorSecondaryBrush' ([System.Windows.Thickness]::new(0, 2, 40, 0)))
        [void]$copy.AppendLine($row.Name).AppendLine($row.Description)
        foreach ($section in $Details.Sections) {
            [void](& $addDetailText $panel $section.Title 0 ([System.Windows.FontWeights]::SemiBold) $null ([System.Windows.Thickness]::new(0, 18, 0, 6)))
            [void]$copy.AppendLine().AppendLine($section.Title)
            $grid = New-Object System.Windows.Controls.Grid
            $labelColumn = New-Object System.Windows.Controls.ColumnDefinition
            $labelColumn.Width = [System.Windows.GridLength]::new(170)
            $grid.ColumnDefinitions.Add($labelColumn)
            $grid.ColumnDefinitions.Add((New-Object System.Windows.Controls.ColumnDefinition))
            $index = 0
            foreach ($item in $section.Rows) {
                $grid.RowDefinitions.Add((New-Object System.Windows.Controls.RowDefinition))
                $label = New-Object System.Windows.Controls.TextBlock
                $label.Text = $item.Label
                $label.Margin = [System.Windows.Thickness]::new(0, 3, 12, 3)
                $label.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, 'TextFillColorSecondaryBrush')
                $value = New-Object System.Windows.Controls.TextBlock
                # The full value stays in Tag, for Copy value.
                $value.Text = Get-GuiDisplayText -Text ([string]$item.Value)
                $value.Tag = [string]$item.Value
                $label.Tag = $value.Tag
                $value.TextWrapping = 'Wrap'
                $value.Margin = [System.Windows.Thickness]::new(0, 3, 0, 3)
                if ($kindBrush.ContainsKey($item.Kind)) { $value.SetResourceReference([System.Windows.Controls.TextBlock]::ForegroundProperty, $kindBrush[$item.Kind]) }
                [System.Windows.Controls.Grid]::SetRow($label, $index)
                [System.Windows.Controls.Grid]::SetRow($value, $index)
                [System.Windows.Controls.Grid]::SetColumn($value, 1)
                [void]$grid.Children.Add($label)
                [void]$grid.Children.Add($value)
                [void]$copy.AppendLine(('  {0}: {1}' -f $item.Label, $item.Value))
                $index++
            }
            [void]$panel.Children.Add($grid)
        }
        if ($Details.Pending) {
            [void](& $addDetailText $panel 'Reading the lease, network and traffic details' 12 $null 'TextFillColorTertiaryBrush' ([System.Windows.Thickness]::new(0, 14, 0, 0)))
        }
        $mainState.DetailText = $copy.ToString()
        $mainUi.CopyDetailsButton.Visibility = 'Visible'
        if ($offset -gt 0) { $mainUi.DetailsScroll.UpdateLayout(); $mainUi.DetailsScroll.ScrollToVerticalOffset($offset) }
        else { $mainUi.DetailsScroll.ScrollToTop() }
    }
    # What the list already knows shows at once (or the last full details of this adapter); the
    # rest is read in the background. A newer selection skips reads that are still waiting.
    $mainLoadDetails = {
        param([switch]$Force)
        $row = $mainState.Selected
        if (-not $row) {
            $empty = Get-GuiEmptyListText -Rows $mainState.Rows -LoadError $mainState.LoadError
            & $mainRenderDetails $null $(if ($empty) { $empty.Details } else { '' })
            $mainState.DetailKey = ''
            return
        }
        $key = Get-GuiDetailKey -Row $row
        if (-not $Force -and $key -eq $mainState.DetailKey) { return }
        $mainState.DetailKey = $key
        $mainState.DetailGeneration++
        $generation = $mainState.DetailGeneration
        $cached = $mainState.DetailCache[$row.Name]
        $shown = $mainState.Details
        if ($cached -and $cached.Key -eq $key) { & $mainRenderDetails $cached.Details }
        elseif (-not ($shown -and -not $shown.Pending -and $shown.Row.Name -eq $row.Name -and (Get-GuiDetailKey -Row $shown.Row) -eq $key)) {
            & $mainRenderDetails (ConvertTo-GuiAdapterDetails -Row $row -Pending)
        }
        # GetNewClosure copies only this scope's variables, so $mainState gets a local name first;
        # without it the check saw no state and skipped every read.
        $detailState = $mainState
        $stale = { $generation -ne $detailState.DetailGeneration }.GetNewClosure()
        try {
            $details = Invoke-GuiRunner -Background -Skip $stale -ArgumentList @($row.Name, $row) -ScriptBlock {
                param($Name, $Row) Get-GuiAdapterDetails -InterfaceName $Name -Row $Row } | Select-Object -Last 1
        } catch {
            if ($generation -ne $mainState.DetailGeneration) { return }
            $mainState.Details = $null
            $mainUi.DetailsPanel.Children.Clear()
            [void](& $addDetailText $mainUi.DetailsPanel $row.Name 22 ([System.Windows.FontWeights]::SemiBold) $null $null)
            [void](& $addDetailText $mainUi.DetailsPanel "The details could not be read: $($_.Exception.Message)" 0 $null 'SystemFillColorCriticalBrush' ([System.Windows.Thickness]::new(0, 8, 0, 0)))
            $mainState.DetailKey = ''
            return
        }
        if ($generation -ne $mainState.DetailGeneration -or -not $details) { return }
        $mainState.DetailCache[$row.Name] = @{ Key = $key; Details = $details }
        & $mainRenderDetails $details
    }
    $mainRefresh = {
        param([switch]$Quiet, [switch]$ForceDetails)
        # An automatic refresh is quiet: the buttons stay as they are, so nothing flickers.
        if ($Quiet -and $mainState.Refreshing) { return }
        $mainState.Generation++
        $generation = $mainState.Generation
        try {
            $mainState.Refreshing = $true
            $rows = @(Invoke-GuiRunner -Background:$Quiet -TimeoutSeconds 30 -ScriptBlock { Get-GuiAdapterSnapshot })
        } catch {
            $reason = $_.Exception.Message
            if (-not $Quiet) { Set-GuiStatus -Message "The adapters could not be read: $reason" -DurationMs 8000 }
            Write-LogMessage -Message "Adapter refresh failed: $reason" -Level "WARN"
            # Report a new failure once, not at every automatic refresh.
            if ($mainState.LoadError -ne $reason) { Add-GuiActivity -Text "[ERROR] The network adapters could not be read: $reason" -Kind 'Error' }
            $mainState.LoadError = $reason
            # Never read: the list and details say why, instead of staying empty.
            if ($null -eq $mainState.Rows) { & $mainShowRows; & $mainUpdateCommands; & $mainLoadDetails -Force }
            return
        } finally { $mainState.Refreshing = $false }
        # A newer refresh (after a change) started while this one waited: keep its result.
        if ($generation -ne $mainState.Generation) { return }
        if ($mainState.LoadError) { Add-GuiActivity -Text 'The network adapters were read again.' -Kind 'Success' }
        $mainState.LoadError = ''
        if ($null -ne $mainState.Rows) {
            foreach ($change in @(Compare-GuiAdapterRows -Previous $mainState.Rows -Current $rows)) {
                Add-GuiActivity -Text $change.Text -Kind $change.Kind
                Write-LogMessage -Message "Change detected: $($change.Text)" -Level "INFO"
            }
        }
        $mainState.Rows = $rows
        if ($mainState.Selected) {
            $match = @($rows | Where-Object { $_.Name -eq $mainState.Selected.Name })
            $mainState.Selected = if ($match.Count) { $match[0] } else { $null }
        }
        if (-not $mainState.Selected -and $rows.Count) {
            $saved = Get-SavedInterface
            $match = @($rows | Where-Object { $_.Name -eq $saved })
            $mainState.Selected = if ($match.Count) { $match[0] } else { @($rows | Where-Object { $_.State -eq 'Up' } | Select-Object -First 1) + @($rows[0]) | Select-Object -First 1 }
        }
        & $mainShowRows
        & $mainUpdateCommands
        & $mainLoadDetails -Force:$ForceDetails
    }
    $mainAfterChange = { & $mainRefresh -ForceDetails }

    $mainUi.AdapterList.Add_SelectionChanged({
        if ($mainState.Rendering) { return }
        $item = $mainUi.AdapterList.SelectedItem
        if (-not $item -and $mainState.Selected) {
            # Commands act on the current adapter, so keep it visibly selected.
            $current = @($mainUi.AdapterList.Items | Where-Object { $_.Name -eq $mainState.Selected.Name }) | Select-Object -First 1
            if ($current) { $mainUi.AdapterList.SelectedItem = $current }
            return
        }
        if (-not $item -or ($mainState.Selected -and $item.Name -eq $mainState.Selected.Name)) { return }
        $mainState.Selected = $item
        try { Save-SelectedInterface -InterfaceName $item.Name } catch { Write-LogMessage -Message "Could not remember the adapter: $($_.Exception.Message)" -Level "DEBUG" }
        & $mainUpdateCommands
        & $mainLoadDetails
    })
    $mainUi.HideDownToggle.IsChecked = $false
    $mainUi.HideDownToggle.Add_Click({ & $mainShowRows })

    # ---- Commands ---------------------------------------------------------------------------
    $mainRunAction = {
        param([scriptblock]$Action)
        if (Test-GuiBusy) { Set-GuiStatus -Message 'Wait until the current task finishes.'; return }
        try { & $Action }
        catch {
            Write-LogMessage -Message "Window action failed: $($_.Exception.Message)" -Level "ERROR"
            Add-GuiActivity -Text "[ERROR] $($_.Exception.Message)" -Kind 'Error'
            [void](Show-GuiMessage -Icon Error -Title 'Something went wrong' -Message $_.Exception.Message)
        }
        # The adapter disappeared before the action: show the list as it is now.
        if ($script:GuiAdapterGone) { $script:GuiAdapterGone = $false; & $mainRefresh -ForceDetails }
        & $mainUpdateCommands
    }
    # An action on the selected adapter runs only while that adapter is still there.
    $mainAdapterAction = {
        param([scriptblock]$AdapterAction)
        # A name of its own: inside mainRunAction, $Action is the block below.
        $adapterWork = $AdapterAction
        & $mainRunAction { if (Test-GuiAdapterPresent -Row $mainState.Selected) { & $adapterWork } }
    }
    $configure = { & $mainAdapterAction { if ($mainState.Selected) { [void](Invoke-GuiConfigureAdapter -Row $mainState.Selected); & $mainAfterChange } } }
    $mainUi.ConfigureButton.Add_Click({ & $configure })
    $mainUi.DhcpButton.Add_Click({ & $mainAdapterAction { if ($mainState.Selected -and (Invoke-GuiEnableDhcp -Row $mainState.Selected)) { & $mainAfterChange } } })
    $mainUi.RenewButton.Add_Click({ & $mainAdapterAction { if ($mainState.Selected) { [void](Invoke-GuiRenewLease -Row $mainState.Selected); & $mainAfterChange } } })
    $mainUi.TestButton.Add_Click({ & $mainAdapterAction { if ($mainState.Selected) { [void](Invoke-GuiConnectivityTest -Row $mainState.Selected) } } })
    $mainUi.RefreshButton.Add_Click({ & $mainRunAction { & $mainRefresh -ForceDetails; Set-GuiStatus -Message 'Refreshed.' -DurationMs 2000 } })

    $trafficItem = New-Object System.Windows.Controls.MenuItem
    $trafficItem.Header = 'Traffic monitor'
    $trafficItem.InputGestureText = 'Ctrl+M'
    $mainShowTraffic = { & $mainRunAction { Show-GuiTrafficMonitor -Row $mainState.Selected } }
    $trafficItem.Add_Click($mainShowTraffic)
    [void]$mainUi.ToolsMenu.Items.Add($trafficItem)
    [void]$mainUi.ToolsMenu.Items.Add((New-Object System.Windows.Controls.Separator))
    foreach ($tool in @(Get-GuiToolDefinitions)) {
        $item = New-Object System.Windows.Controls.MenuItem
        $item.Header = Get-GuiToolMenuText -Tool $tool
        $item.Tag = $tool
        $item.Add_Click({ param($itemSender) $chosen = $itemSender.Tag; & $mainRunAction {
            if ($chosen.Direct) { Invoke-GuiDirectTool -Tool $chosen -Row $mainState.Selected } else { Show-FluentToolDialog -Tool $chosen -Row $mainState.Selected } } })
        [void]$mainUi.ToolsMenu.Items.Add($item)
    }
    $openMenu = { param($Button) $Button.ContextMenu.PlacementTarget = $Button; $Button.ContextMenu.Placement = 'Bottom'; $Button.ContextMenu.IsOpen = $true }
    $mainUi.ToolsButton.Add_Click({ & $openMenu $mainUi.ToolsButton })
    $mainUi.MoreButton.Add_Click({ & $openMenu $mainUi.MoreButton })
    $mainShowProfiles = { & $mainRunAction {
        if ($null -ne (Invoke-GuiProfiles -Rows $mainState.Rows -Selected $mainState.Selected)) { & $mainAfterChange }
    } }
    $mainUi.MoreProfiles.Add_Click($mainShowProfiles)
    $mainUi.MorePrivacy.Add_Click({ & $mainRunAction { Show-FluentPrivacyDialog } })
    $showPreferences = {
        & $mainRunAction {
            if (Show-FluentPreferencesDialog) {
                $answer = Show-GuiMessage -Title 'Restart the window?' -Icon Question -Buttons YesNo -YesText 'Restart now' -NoText 'Later' `
                    -Message 'The new look is used after the window restarts.'
                if ($answer -eq 'Yes') { $script:GuiExitResult = 'Restart'; $mainWindow.Close() }
            }
            $mainPreferences = Get-NetworkPreferences
            if ($mainPreferences.AutoRefresh) { $mainWatchTimer.Start() } else { $mainWatchTimer.Stop() }
            if ([bool]$mainPreferences.HideAddresses -ne [bool]$script:GuiHideAddresses) { & $mainToggleHide }
        }
    }
    $mainUi.MorePreferences.Add_Click($showPreferences)
    $mainUi.MoreDocs.Add_Click({ Show-GuiDocumentation })
    $mainUi.MoreShortcuts.Add_Click({ Show-FluentShortcuts })
    $mainUi.MoreUpdates.Add_Click({ & $mainRunAction { if ((Invoke-GuiCheckUpdates) -eq 'Restart') { $script:GuiExitResult = 'Restart'; $mainWindow.Close() } } })
    $mainUi.MoreAbout.Add_Click({ Show-GuiAbout })
    $mainExportAdapters = { & $mainRunAction { Invoke-GuiExportAdapters } }
    $mainUi.MoreExport.Add_Click($mainExportAdapters)
    $mainUi.MoreShortcut.Add_Click({ Set-GuiStatus -Message (Invoke-DesktopShortcutAction) -DurationMs 5000 })
    $mainUi.MoreButton.ContextMenu.Add_Opened({ $mainUi.MoreShortcut.Header = (Get-DesktopShortcutAction -State (Get-DesktopShortcutStatus)).Label })
    $switchToCli = { if (-not (Test-GuiBusy)) { $script:GuiExitResult = 'SwitchToCli'; $mainWindow.Close() } }
    $mainUi.MoreCli.Add_Click($switchToCli)
    $mainUi.CopyDetailsButton.Add_Click({ [void](Set-GuiClipboardText -What 'Details' -Text $mainState.DetailText) })
    $mainUi.ClearActivityButton.Add_Click({ $mainActivity.Clear() })
    $mainUi.ActivityClear.Add_Click({ $mainActivity.Clear() })
    $mainUi.ActivityCopyAll.Add_Click({ $mainUi.CopyActivityButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) })
    # One result, or a few: select lines, then Ctrl+C or right-click. Copy gives the full addresses.
    $mainCopyActivity = {
        $chosen = @($mainActivity | Where-Object { $mainUi.ActivityList.SelectedItems.Contains($_) })
        if ($chosen.Count) {
            [void](Set-GuiClipboardText -What $(if ($chosen.Count -eq 1) { 'Line' } else { 'Lines' }) -Text (@($chosen | ForEach-Object { "$($_.Time)  $($_.Raw)" }) -join [Environment]::NewLine))
        }
    }
    $mainUi.ActivityCopy.Add_Click({ & $mainCopyActivity })
    $mainUi.ActivityList.ContextMenu.Add_Opened({ $mainUi.ActivityCopy.IsEnabled = $mainUi.ActivityList.SelectedItems.Count -gt 0 })
    $mainUi.ActivityList.Add_PreviewKeyDown({
        $keyEvent = $args[1]
        if ($keyEvent.Key -eq 'C' -and ([System.Windows.Input.Keyboard]::Modifiers -band [System.Windows.Input.ModifierKeys]::Control)) { & $mainCopyActivity; $keyEvent.Handled = $true }
    })

    # Details: right-click a value to copy just that value.
    $mainState.DetailValue = $null
    $mainUi.DetailsScroll.Add_ContextMenuOpening({
        $source = $args[1].OriginalSource
        $mainState.DetailValue = if ($source -is [System.Windows.Controls.TextBlock] -and $null -ne $source.Tag) { [string]$source.Tag } else { $null }
        $mainUi.DetailsCopyValue.IsEnabled = $null -ne $mainState.DetailValue
        $mainUi.DetailsCopyAll.IsEnabled = [bool]$mainState.DetailText
    })
    $mainUi.DetailsCopyValue.Add_Click({ if ($null -ne $mainState.DetailValue) { [void](Set-GuiClipboardText -What 'Value' -Text $mainState.DetailValue) } })
    $mainUi.DetailsCopyAll.Add_Click({ [void](Set-GuiClipboardText -What 'Details' -Text $mainState.DetailText) })

    # Adapter list: the commands, rename and copy for the adapter that was right-clicked.
    $mainRename = { & $mainAdapterAction { if ($mainState.Selected -and (Invoke-GuiRenameAdapter -Row $mainState.Selected)) { $mainState.Selected = $null; & $mainAfterChange } } }
    $mainUi.AdapterMenu.Add_Opened({
        $row = $mainState.Selected
        $mainUi.CtxConfigure.IsEnabled = $mainUi.ConfigureButton.IsEnabled
        $mainUi.CtxIPv6.IsEnabled = $mainUi.ConfigureButton.IsEnabled
        $mainUi.CtxCopyIPv6.IsEnabled = $row -and @($row.IPv6Addresses).Count -gt 0
        $mainUi.CtxDhcp.IsEnabled = $mainUi.DhcpButton.IsEnabled
        $mainUi.CtxRenew.IsEnabled = $mainUi.RenewButton.IsEnabled
        $mainUi.CtxTest.IsEnabled = $mainUi.TestButton.IsEnabled
        $mainUi.CtxRename.IsEnabled = $row -and -not (Test-GuiBusy)
        $mainUi.CtxTraffic.IsEnabled = $row -and -not (Test-GuiBusy)
        $mainUi.CtxCopyIp.IsEnabled = $row -and @($row.Addresses).Count -gt 0
        $mainUi.CtxCopyMac.IsEnabled = $row -and [bool]$row.MacAddress
        $mainUi.CtxCopyName.IsEnabled = [bool]$row
    })
    $mainUi.CtxConfigure.Add_Click({ & $configure })
    $mainShowIPv6 = { & $mainAdapterAction { if ($mainState.Selected) { [void](Invoke-GuiIPv6Settings -Row $mainState.Selected); & $mainAfterChange } } }
    $mainUi.CtxIPv6.Add_Click($mainShowIPv6)
    $mainUi.CtxCopyIPv6.Add_Click({ if ($mainState.Selected) { [void](Set-GuiClipboardText -What 'IPv6 address' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What IPv6)) } })
    $mainUi.CtxDhcp.Add_Click({ $mainUi.DhcpButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) })
    $mainUi.CtxRenew.Add_Click({ $mainUi.RenewButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) })
    $mainUi.CtxTest.Add_Click({ $mainUi.TestButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) })
    $mainUi.CtxRename.Add_Click({ & $mainRename })
    $mainUi.CtxTraffic.Add_Click($mainShowTraffic)
    $mainCopyIPv4 = { if ($mainState.Selected -and @($mainState.Selected.Addresses).Count) { [void](Set-GuiClipboardText -What 'IPv4 address' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What IPv4)) } }
    $mainUi.CtxCopyIp.Add_Click($mainCopyIPv4)
    $mainUi.CtxCopyMac.Add_Click({ if ($mainState.Selected) { [void](Set-GuiClipboardText -What 'MAC address' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What MAC)) } })
    $mainUi.CtxCopyName.Add_Click({ if ($mainState.Selected) { [void](Set-GuiClipboardText -What 'Name' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What Name)) } })
    $mainUi.CtxConnections.Add_Click({ Open-GuiNetworkConnections })

    # Hide addresses: for screen sharing and screenshots. Copy still gives the full values.
    $mainToggleHide = {
        Set-GuiHideAddresses -Hidden (-not $script:GuiHideAddresses)
        $mainUi.MoreHide.IsChecked = $script:GuiHideAddresses
        foreach ($entry in $mainActivity) { if ($entry.PSObject.Properties['Raw']) { $entry.Text = Get-GuiDisplayText -Text $entry.Raw } }
        $mainUi.ActivityList.Items.Refresh()
        & $mainShowRows
        if ($mainState.Details) { & $mainRenderDetails $mainState.Details }
    }
    $mainUi.MoreHide.Add_Click({ & $mainToggleHide })
    $mainUi.CopyActivityButton.Add_Click({
        if ($mainActivity.Count) {
            [void](Set-GuiClipboardText -What 'Activity' -Text (@($mainActivity | ForEach-Object { "$($_.Time)  $($_.Text)" }) -join [Environment]::NewLine))
        }
    })

    $mainWindow.Add_PreviewKeyDown({
        $keyEvent = $args[1]
        $ctrl = ([System.Windows.Input.Keyboard]::Modifiers -band [System.Windows.Input.ModifierKeys]::Control) -ne 0
        $shift = ([System.Windows.Input.Keyboard]::Modifiers -band [System.Windows.Input.ModifierKeys]::Shift) -ne 0
        $key = $keyEvent.Key
        $handled = $true
        $mainPress = { param($Button) if ($Button.IsEnabled) { $Button.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) } }
        if ($ctrl -and $shift -and $key -eq 'C') { & $mainCopyIPv4 }
        elseif ($ctrl -and $shift) { $handled = $false }
        elseif ($ctrl -and $key -eq 'P') { if (-not (Test-GuiBusy)) { & $mainShowProfiles } }
        elseif ($ctrl -and $key -eq 'D') { & $mainPress $mainUi.DhcpButton }
        elseif ($ctrl -and $key -eq 'R') { & $mainPress $mainUi.RenewButton }
        elseif ($ctrl -and ($key -eq 'D6' -or $key -eq 'NumPad6')) { if ($mainUi.ConfigureButton.IsEnabled) { & $mainShowIPv6 } }
        elseif ($ctrl -and $key -eq 'M') { if (-not (Test-GuiBusy) -and $mainState.Selected) { & $mainShowTraffic } }
        elseif ($ctrl -and $key -eq 'K') { if ($mainUi.ToolsButton.IsEnabled) { & $openMenu $mainUi.ToolsButton } }
        elseif ($ctrl -and $key -eq 'S') { if (-not (Test-GuiBusy)) { & $mainExportAdapters } }
        elseif ($key -eq 'F5') { if ($mainUi.RefreshButton.IsEnabled) { $mainUi.RefreshButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) } }
        elseif ($key -eq 'F1') { Show-FluentShortcuts }
        elseif ($ctrl -and $key -eq 'E') { if ($mainUi.ConfigureButton.IsEnabled) { & $configure } }
        elseif ($ctrl -and $key -eq 'T') { if ($mainUi.TestButton.IsEnabled) { $mainUi.TestButton.RaiseEvent((New-Object System.Windows.RoutedEventArgs([System.Windows.Controls.Button]::ClickEvent))) } }
        elseif ($ctrl -and $key -eq 'L') { & $switchToCli }
        elseif ($ctrl -and $key -eq 'H') { & $mainToggleHide }
        elseif ($key -eq 'F2' -and -not $ctrl) { if ($mainState.Selected -and -not (Test-GuiBusy)) { & $mainRename } }
        elseif ($ctrl -and $key -eq 'OemComma') { & $showPreferences }
        else { $handled = $false }
        if ($handled) { $keyEvent.Handled = $true }
    })

    # ---- Watching for changes -----------------------------------------------------------
    $mainWatchTimer = New-Object System.Windows.Threading.DispatcherTimer
    $mainWatchTimer.Interval = [TimeSpan]::FromSeconds(5)
    $mainWatchTimer.Add_Tick({ if (-not (Test-GuiBusy) -and $mainWindow.IsVisible) { & $mainRefresh -Quiet } })

    $mainWindow.Add_Closing({
        $closingEvent = $args[1];
        # Closing during a change would stop it halfway; the backup restore needs it to finish.
        if (Test-GuiBusy) {
            $closingEvent.Cancel = $true
            $script:GuiExitResult = 'Closed'
            Set-GuiStatus -Message 'Wait until the current task finishes, then close the window.' -DurationMs 6000
            return
        }
        $mainWatchTimer.Stop()
    })
    $mainWindow.Add_ContentRendered({
        & $mainRenderDetails $null 'Reading the network adapters'
        Complete-StartupSplash
        [void](Set-GuiForeground -Handle (New-Object System.Windows.Interop.WindowInteropHelper($mainWindow)).Handle)
        Set-GuiStatus -Message 'Reading the network adapters' -DurationMs 0
        & $mainRefresh -ForceDetails
        Set-GuiStatus -Message $mainState.StatusSummary -DurationMs 1
        if ($mainPreferences.AutoRefresh) { $mainWatchTimer.Start() }
        Add-GuiActivity -Text "Network Configuration $script:ScriptVersion started. Logging is $(if ($script:LoggingConsent) { 'on' } else { 'off' })." -Kind 'Muted'
    })
    # ---- Smaller screens --------------------------------------------------------------------
    # Narrow: the command buttons show only their icon (the tooltip names them); narrower still,
    # the details move below the list. Low: the Activity pane gets smaller.
    $mainLayout = @{ Compact = $null; Stacked = $null; Short = $null }
    $mainUpdateLayout = {
        $width = $mainWindow.ActualWidth
        $height = $mainWindow.ActualHeight
        if ($width -le 0) { return }
        $compact = $width -lt 980
        if ($compact -ne $mainLayout.Compact) {
            $mainLayout.Compact = $compact
            foreach ($button in @($mainUi.ConfigureButton, $mainUi.DhcpButton, $mainUi.RenewButton, $mainUi.TestButton, $mainUi.RefreshButton, $mainUi.ToolsButton)) {
                $parts = $button.Content.Children
                $parts[0].Margin = $(if ($compact) { [System.Windows.Thickness]::new(0) } else { [System.Windows.Thickness]::new(0, 0, 8, 0) })
                $parts[1].Visibility = $(if ($compact) { 'Collapsed' } else { 'Visible' })
            }
            $mainUi.TitleText.FontSize = $(if ($compact) { 22 } else { 28 })
        }
        $stacked = $width -lt 760
        if ($stacked -ne $mainLayout.Stacked) {
            $mainLayout.Stacked = $stacked
            $columns = $mainUi.ContentGrid.ColumnDefinitions
            $rows = $mainUi.ContentGrid.RowDefinitions
            if ($stacked) {
                $columns[0].Width = [System.Windows.GridLength]::new(1, 'Star'); $columns[0].MinWidth = 0
                $columns[1].Width = [System.Windows.GridLength]::new(0); $columns[2].Width = [System.Windows.GridLength]::new(0); $columns[2].MinWidth = 0
                $rows[0].Height = [System.Windows.GridLength]::new(1, 'Star'); $rows[0].MinHeight = 80
                $rows[1].Height = [System.Windows.GridLength]::new(12)
                $rows[2].Height = [System.Windows.GridLength]::new(1.4, 'Star'); $rows[2].MinHeight = 80
            } else {
                $columns[0].Width = [System.Windows.GridLength]::new(340); $columns[0].MinWidth = 240
                $columns[1].Width = [System.Windows.GridLength]::new(12)
                $columns[2].Width = [System.Windows.GridLength]::new(1, 'Star'); $columns[2].MinWidth = 300
                $rows[0].Height = [System.Windows.GridLength]::new(1, 'Star'); $rows[0].MinHeight = 0
                $rows[1].Height = [System.Windows.GridLength]::new(0); $rows[2].Height = [System.Windows.GridLength]::new(0); $rows[2].MinHeight = 0
            }
            [System.Windows.Controls.Grid]::SetRow($mainUi.ContentSplitter, $(if ($stacked) { 1 } else { 0 }))
            [System.Windows.Controls.Grid]::SetColumn($mainUi.ContentSplitter, $(if ($stacked) { 0 } else { 1 }))
            [System.Windows.Controls.Grid]::SetRow($mainUi.DetailsCard, $(if ($stacked) { 2 } else { 0 }))
            [System.Windows.Controls.Grid]::SetColumn($mainUi.DetailsCard, $(if ($stacked) { 0 } else { 2 }))
            $mainUi.ContentSplitter.ResizeDirection = $(if ($stacked) { 'Rows' } else { 'Columns' })
            if ($stacked) { $mainUi.ContentSplitter.Width = [double]::NaN; $mainUi.ContentSplitter.Height = 12 }
            else { $mainUi.ContentSplitter.Height = [double]::NaN; $mainUi.ContentSplitter.Width = 12 }
        }
        $short = $height -lt 640
        if ($short -ne $mainLayout.Short) {
            $mainLayout.Short = $short
            $mainUi.ActivityRow.Height = [System.Windows.GridLength]::new($(if ($short) { 110 } else { 190 }))
        }
    }
    $mainWindow.Add_SizeChanged({ & $mainUpdateLayout })
    $mainWindow.Add_Loaded({ Set-FluentWindowFit -Window $mainWindow; Set-FluentDisabledLook -Root $mainWindow; & $mainUpdateLayout })

    Write-LogMessage -Message 'Entering window mode (Windows 11 style)' -Level "INFO"
    Write-StartupStep -Text 'Drawing the window'
    [void]$mainWindow.ShowDialog()
    $script:FluentMainWindow = $null
    $script:GuiActivitySink = $null
    $script:GuiStatusSink = $null
    $script:GuiBusyChanged = $null
    return $script:GuiExitResult
}

#endregion

#region Standard Window (Windows Forms: Modern and Classic)

# Modern uses visual styles and the Explorer look for lists; Classic keeps the flat look with grid
# lines and colored rows. Both offer the same commands as the Windows 11 style window.

function Set-ExplorerControlTheme {
    <# .SYNOPSIS
        Gives a list the native Explorer look (hover, selection, flat header) where available.
    #>
    param ([Parameter(Mandatory=$true)][System.Windows.Forms.Control]$Control)
    try {
        if (-not ('NetworkConfigUxTheme' -as [type])) {
            Add-Type -ErrorAction Stop -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class NetworkConfigUxTheme {
    [DllImport("uxtheme.dll", CharSet = CharSet.Unicode)]
    public static extern int SetWindowTheme(IntPtr hWnd, string appName, string idList);
}
"@
        }
        [void][NetworkConfigUxTheme]::SetWindowTheme($Control.Handle, 'Explorer', $null)
    } catch {
        Write-LogMessage -Message "Explorer list style unavailable: $($_.Exception.Message)" -Level "DEBUG"
    }
}

function Get-WinFormsKindColor {
    <# .SYNOPSIS
        Text color for a line kind in the standard window.
    #>
    param ([string]$Kind)
    switch ($Kind) {
        'Success' { return [System.Drawing.Color]::FromArgb(0, 120, 40) }
        'Warning' { return [System.Drawing.Color]::FromArgb(150, 90, 0) }
        'Error' { return [System.Drawing.Color]::FromArgb(190, 20, 20) }
        'Heading' { return [System.Drawing.Color]::FromArgb(0, 84, 153) }
        'Muted' { return [System.Drawing.SystemColors]::GrayText }
        default { return [System.Drawing.SystemColors]::WindowText }
    }
}

function New-WinFormsDialog {
    <# .SYNOPSIS
        A fixed dialog with the standard font, centered on the main window.
    #>
    param ([string]$Title, [int]$Width = 480, [int]$Height = 400, [switch]$Resizable)
    $form = New-Object System.Windows.Forms.Form
    $form.Text = $Title
    $form.Font = $script:WinFormsFont
    $form.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::Font
    $form.ClientSize = New-Object System.Drawing.Size($Width, $Height)
    $form.StartPosition = if ($script:WinFormsMainWindow) { 'CenterParent' } else { 'CenterScreen' }
    $form.ShowInTaskbar = -not $script:WinFormsMainWindow
    $form.MinimizeBox = $false
    if ($Resizable) {
        $form.FormBorderStyle = 'Sizable'
        $form.MinimumSize = New-Object System.Drawing.Size([Math]::Min($Width, 460), [Math]::Min($Height, 320))
    } else {
        $form.FormBorderStyle = 'FixedDialog'
        $form.MaximizeBox = $false
    }
    return $form
}

function Set-WinFormsDialogFit {
    <# .SYNOPSIS
        Sizes a dialog to its stacked (docked top or bottom) content. Form.AutoSize ignores docked
        controls and shrinks the dialog to nothing, so the size is measured here instead.
    #>
    param ([Parameter(Mandatory=$true)][System.Windows.Forms.Form]$Form)
    $width = 0
    $height = 0
    foreach ($control in $Form.Controls) {
        $size = $control.GetPreferredSize([System.Drawing.Size]::Empty)
        $width = [Math]::Max($width, $size.Width)
        $height += $size.Height
    }
    $Form.ClientSize = New-Object System.Drawing.Size([Math]::Max($width, 360), [Math]::Max($height, 160))
}

function Show-WinFormsDialog {
    param ([Parameter(Mandatory=$true)][System.Windows.Forms.Form]$Form, $Owner)
    $owner = if ($Owner -is [System.Windows.Forms.Form]) { $Owner } else { $script:WinFormsMainWindow }
    if ($owner -and -not $owner.IsDisposed -and $owner.Visible) { return $Form.ShowDialog($owner) }
    return $Form.ShowDialog()
}

function New-WinFormsLabel {
    param ([string]$Text, [switch]$Muted, [switch]$Bold, [int]$Width = 0)
    $label = New-Object System.Windows.Forms.Label
    $label.Text = $Text
    $label.AutoSize = $true
    if ($Width -gt 0) { $label.MaximumSize = New-Object System.Drawing.Size($Width, 0) }
    if ($Muted) { $label.ForeColor = [System.Drawing.SystemColors]::GrayText }
    if ($Bold) { $label.Font = New-Object System.Drawing.Font($script:WinFormsFont, [System.Drawing.FontStyle]::Bold) }
    $label.Margin = New-Object System.Windows.Forms.Padding(0, 3, 0, 3)
    return $label
}

function New-WinFormsButton {
    param ([string]$Text, [int]$Width = 96)
    $button = New-Object System.Windows.Forms.Button
    $button.Text = $Text
    $button.AutoSize = $true
    $button.MinimumSize = New-Object System.Drawing.Size($Width, 28)
    $button.Margin = New-Object System.Windows.Forms.Padding(6, 0, 0, 0)
    return $button
}

function New-WinFormsButtonBar {
    <# .SYNOPSIS
        A right-aligned row of buttons for the bottom of a dialog.
    #>
    param ([System.Windows.Forms.Control[]]$Buttons)
    $bar = New-Object System.Windows.Forms.FlowLayoutPanel
    $bar.FlowDirection = 'RightToLeft'
    $bar.Dock = 'Bottom'
    $bar.AutoSize = $true
    $bar.Padding = New-Object System.Windows.Forms.Padding(12, 10, 12, 12)
    foreach ($button in $Buttons) { [void]$bar.Controls.Add($button) }
    return $bar
}

function New-WinFormsDnsPresetBox {
    <# .SYNOPSIS
        The "Fill in public DNS servers" list; choosing a service fills in both DNS server boxes.
    #>
    param ([Parameter(Mandatory=$true)]$Primary, [Parameter(Mandatory=$true)]$Secondary, [ValidateSet('IPv4', 'IPv6')][string]$Family = 'IPv4')
    $presetBox = New-Object System.Windows.Forms.ComboBox
    $presetBox.DropDownStyle = 'DropDownList'
    $presetBox.Width = 290
    foreach ($item in @(Get-GuiDnsPresetItems -Family $Family)) { [void]$presetBox.Items.Add($item) }
    $presetBox.SelectedIndex = 0
    # The handler runs after this function returned, so it finds its boxes through the sender.
    $presetBox.Tag = @{ Primary = $Primary; Secondary = $Secondary; Family = $Family }
    $presetBox.Add_SelectedIndexChanged({
        $presetSender = $args[0]
        $presetServers = Get-GuiDnsPresetServers -Index $presetSender.SelectedIndex -Family $presetSender.Tag.Family
        if (-not $presetServers) { return }
        $presetSender.Tag.Primary.Text = $presetServers[0]
        $presetSender.Tag.Secondary.Text = $presetServers[1]
    })
    return $presetBox
}

function Show-WinFormsIPDialog {
    <#
    .SYNOPSIS
        The Configure IP dialog. Returns Mode, Check and SaveProfile, or $null when cancelled.
    #>
    param ([Parameter(Mandatory=$true)]$Row, $Prefill, [object[]]$Profiles = @())
    $ipProfiles = $Profiles
    $ipRow = $Row
    $ipForm = New-WinFormsDialog -Title "IP settings for $($ipRow.Name)" -Width 560 -Height 596
    $ipErrors = New-Object System.Windows.Forms.ErrorProvider
    $ipErrors.BlinkStyle = 'NeverBlink'

    $ipLayout = New-Object System.Windows.Forms.TableLayoutPanel
    $ipLayout.ColumnCount = 2
    $ipLayout.AutoSize = $true
    $ipLayout.Dock = 'Top'
    $ipLayout.Padding = New-Object System.Windows.Forms.Padding(16, 14, 28, 4)
    [void]$ipLayout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 190)))
    [void]$ipLayout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 300)))
    $addRow = {
        param($Left, $Right)
        if ($Left) { $ipLayout.Controls.Add($Left) } else { $ipLayout.Controls.Add((New-Object System.Windows.Forms.Label)) }
        if ($Right) { $ipLayout.Controls.Add($Right) } else { $ipLayout.Controls.Add((New-Object System.Windows.Forms.Label)) }
    }
    $now = New-WinFormsLabel -Text "Now: $($ipRow.Mode), $($ipRow.AddressText)" -Muted -Width 480
    $ipLayout.Controls.Add($now)
    $ipLayout.SetColumnSpan($now, 2)
    $dhcp = New-Object System.Windows.Forms.RadioButton
    $dhcp.Text = 'Get settings automatically (DHCP)'
    $dhcp.AutoSize = $true
    $static = New-Object System.Windows.Forms.RadioButton
    $static.Text = 'Use these settings:'
    $static.AutoSize = $true
    foreach ($radio in @($dhcp, $static)) { $ipLayout.Controls.Add($radio); $ipLayout.SetColumnSpan($radio, 2) }

    $profileBox = New-Object System.Windows.Forms.ComboBox
    $profileBox.DropDownStyle = 'DropDownList'
    $profileBox.Width = 290
    if ($ipProfiles.Count) {
        [void]$profileBox.Items.Add('Choose a profile')
        foreach ($ipProfile in $ipProfiles) { [void]$profileBox.Items.Add((Get-GuiProfileLabel -IPProfile $ipProfile)) }
        $profileBox.SelectedIndex = 0
        & $addRow (New-WinFormsLabel -Text 'Fill in from a profile') $profileBox
    }
    $boxes = @{}
    $fieldLabels = [ordered]@{ IPAddress = 'IPv4 address'; SubnetMask = 'Subnet mask or prefix'; Gateway = 'Default gateway (optional)'; PrimaryDNS = 'Preferred DNS server'; SecondaryDNS = 'Alternate DNS server (optional)' }
    foreach ($field in $fieldLabels.Keys) {
        $box = New-Object System.Windows.Forms.TextBox
        $box.Width = 290
        $boxes[$field] = $box
        & $addRow (New-WinFormsLabel -Text $fieldLabels[$field]) $box
    }
    $ipDnsPreset = New-WinFormsDnsPresetBox -Primary $boxes.PrimaryDNS -Secondary $boxes.SecondaryDNS
    & $addRow (New-WinFormsLabel -Text 'Fill in public DNS servers') $ipDnsPreset
    $saveCheck = New-Object System.Windows.Forms.CheckBox
    $saveCheck.Text = 'Also save these settings as a profile'
    $saveCheck.AutoSize = $true
    $ipLayout.Controls.Add($saveCheck)
    $ipLayout.SetColumnSpan($saveCheck, 2)
    $nameBox = New-Object System.Windows.Forms.TextBox
    $nameBox.Width = 290
    $groupBox = New-Object System.Windows.Forms.TextBox
    $groupBox.Width = 290
    $nameLabel = New-WinFormsLabel -Text 'Profile name'
    $groupLabel = New-WinFormsLabel -Text 'Group (optional)'
    & $addRow $nameLabel $nameBox
    & $addRow $groupLabel $groupBox
    $note = New-WinFormsLabel -Text (Get-GuiIPDialogNote -Prefill $Prefill -Row $ipRow) -Muted -Width 480
    $note.Margin = New-Object System.Windows.Forms.Padding(0, 10, 0, 0)
    $ipLayout.Controls.Add($note)
    $ipLayout.SetColumnSpan($note, 2)

    $initial = Get-GuiIPDialogDefaults -Row $ipRow -Prefill $Prefill
    foreach ($field in $fieldLabels.Keys) { $boxes[$field].Text = [string]$initial[$field] }
    $nameBox.Text = "$($ipRow.Name) $($initial.IPAddress)".Trim()
    if ($Prefill -or $ipRow.Mode -ne 'DHCP') { $static.Checked = $true } else { $dhcp.Checked = $true }
    $syncMode = {
        $enabled = $static.Checked
        foreach ($box in $boxes.Values) { $box.Enabled = $enabled }
        $ipDnsPreset.Enabled = $enabled
        $profileBox.Enabled = $enabled
        $saveCheck.Enabled = $enabled
        $showSave = $enabled -and $saveCheck.Checked
        foreach ($control in @($nameBox, $groupBox, $nameLabel, $groupLabel)) { $control.Visible = $showSave }
    }
    $dhcp.Add_CheckedChanged($syncMode)
    $static.Add_CheckedChanged($syncMode)
    $saveCheck.Add_CheckedChanged($syncMode)
    & $syncMode
    $ipPickedProfile = @{ Profile = $null }
    $profileBox.Add_SelectedIndexChanged({
        $index = $profileBox.SelectedIndex - 1
        if ($index -lt 0) { return }
        foreach ($field in $fieldLabels.Keys) { $boxes[$field].Text = [string]$ipProfiles[$index].$field }
        # Its IPv6 part is applied after IPv4 (see Invoke-GuiConfigureAdapter).
        $ipPickedProfile.Profile = $ipProfiles[$index]
    })

    $apply = New-WinFormsButton -Text 'Apply'
    $cancel = New-WinFormsButton -Text 'Cancel'
    $cancel.DialogResult = 'Cancel'
    $ipForm.AcceptButton = $apply
    $ipForm.CancelButton = $cancel
    $script:WinFormsIPDialogResult = $null
    $apply.Add_Click({
        foreach ($box in @($boxes.Values) + @($nameBox)) { $ipErrors.SetError($box, '') }
        if ($dhcp.Checked) {
            $script:WinFormsIPDialogResult = [pscustomobject]@{ Mode = 'DHCP'; Check = $null; SaveProfile = $null }
            $ipForm.DialogResult = 'OK'
            return
        }
        $check = Test-GuiStaticInput -IPAddress $boxes.IPAddress.Text -SubnetMask $boxes.SubnetMask.Text -Gateway $boxes.Gateway.Text `
            -PrimaryDNS $boxes.PrimaryDNS.Text -SecondaryDNS $boxes.SecondaryDNS.Text
        $first = $null
        foreach ($field in $check.Errors.Keys) {
            $ipErrors.SetError($boxes[$field], $check.Errors[$field])
            if (-not $first) { $first = $boxes[$field] }
        }
        $save = $null
        if ($saveCheck.Checked) {
            if ([string]::IsNullOrWhiteSpace($nameBox.Text)) {
                $ipErrors.SetError($nameBox, 'Enter a name for the profile.')
                if (-not $first) { $first = $nameBox }
            } elseif ($check.IsValid) {
                $save = New-GuiProfileRequest -Name $nameBox.Text -Environment $groupBox.Text -InterfaceName $ipRow.Name -Values $check.Values
            }
        }
        if ($first) {
            [void]$first.Focus(); $first.SelectAll()
            if ($check.Errors.Count) { [void](Show-GuiMessage -Icon Warning -Title 'Check the settings' -Message (@($check.Errors.Values) -join "`n")) }
            return
        }
        $script:WinFormsIPDialogResult = [pscustomobject]@{ Mode = 'Static'; Check = $check; SaveProfile = $save; Profile = $ipPickedProfile.Profile }
        $ipForm.DialogResult = 'OK'
    })
    $ipv6Button = New-WinFormsButton -Text 'IPv6 settings...'
    $ipv6Button.Add_Click({
        $script:WinFormsIPDialogResult = [pscustomobject]@{ Mode = 'IPv6'; Check = $null; SaveProfile = $null }
        $ipForm.DialogResult = 'OK'
    })
    $ipForm.Controls.Add($ipLayout)
    $ipForm.Controls.Add((New-WinFormsButtonBar -Buttons @($cancel, $apply, $ipv6Button)))
    $ipForm.Add_Shown({ if ($static.Checked) { [void]$boxes.IPAddress.Focus(); $boxes.IPAddress.SelectAll() } })
    Set-WinFormsDialogFit -Form $ipForm
    try { $answer = Show-WinFormsDialog -Form $ipForm } finally { $ipErrors.Dispose(); $ipForm.Dispose() }
    if ($answer -ne 'OK') { return $null }
    return $script:WinFormsIPDialogResult
}

function Show-WinFormsIPv6Dialog {
    <#
    .SYNOPSIS
        The IPv6 settings dialog. Returns Mode (Automatic, Static or Off) and Check, or $null when
        cancelled.
    #>
    param ([Parameter(Mandatory=$true)]$Row, [Parameter(Mandatory=$true)]$Info, $Prefill)
    $v6Form = New-WinFormsDialog -Title "IPv6 settings for $($Row.Name)" -Width 560 -Height 516
    $v6Errors = New-Object System.Windows.Forms.ErrorProvider
    $v6Errors.BlinkStyle = 'NeverBlink'
    $v6Layout = New-Object System.Windows.Forms.TableLayoutPanel
    $v6Layout.ColumnCount = 2
    $v6Layout.AutoSize = $true
    $v6Layout.Dock = 'Top'
    $v6Layout.Padding = New-Object System.Windows.Forms.Padding(16, 14, 28, 4)
    [void]$v6Layout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 190)))
    [void]$v6Layout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 300)))
    $addWide = { param($Control) $v6Layout.Controls.Add($Control); $v6Layout.SetColumnSpan($Control, 2) }
    & $addWide (New-WinFormsLabel -Text (Get-GuiIPv6StateText -Info $Info) -Muted -Width 480)
    $v6Auto = New-Object System.Windows.Forms.RadioButton
    $v6Auto.Text = 'Get IPv6 settings automatically'
    $v6Static = New-Object System.Windows.Forms.RadioButton
    $v6Static.Text = 'Use these settings:'
    $v6Off = New-Object System.Windows.Forms.RadioButton
    $v6Off.Text = 'Turn IPv6 off for this adapter'
    foreach ($radio in @($v6Auto, $v6Static)) { $radio.AutoSize = $true; & $addWide $radio }
    $v6Boxes = [ordered]@{}
    $v6Labels = [ordered]@{ IPAddress = 'IPv6 address'; PrefixLength = 'Prefix length'; Gateway = 'Default gateway (optional)'; PrimaryDNS = 'Preferred DNS server (optional)'; SecondaryDNS = 'Alternate DNS server (optional)' }
    foreach ($field in $v6Labels.Keys) {
        $box = New-Object System.Windows.Forms.TextBox
        $box.Width = if ($field -eq 'PrefixLength') { 60 } else { 290 }
        $v6Boxes[$field] = $box
        $v6Layout.Controls.Add((New-WinFormsLabel -Text $v6Labels[$field]))
        $v6Layout.Controls.Add($box)
    }
    $v6DnsPreset = New-WinFormsDnsPresetBox -Primary $v6Boxes.PrimaryDNS -Secondary $v6Boxes.SecondaryDNS -Family IPv6
    $v6Layout.Controls.Add((New-WinFormsLabel -Text 'Fill in public DNS servers'))
    $v6Layout.Controls.Add($v6DnsPreset)
    $v6Off.AutoSize = $true
    & $addWide $v6Off
    $note = New-WinFormsLabel -Text ("IPv4 does not change. Static settings replace the automatic IPv6 addresses; the link-local address (fe80::) stays. A backup is made first and restored if something fails." + (Get-GuiRemoteSessionWarning)) -Muted -Width 480
    $note.Margin = New-Object System.Windows.Forms.Padding(0, 10, 0, 0)
    & $addWide $note

    $initial = Get-GuiIPv6DialogDefaults -Info $Info -Prefill $Prefill
    foreach ($field in $v6Labels.Keys) { $v6Boxes[$field].Text = [string]$initial[$field] }
    if ($initial.Mode -eq 'Static') { $v6Static.Checked = $true } else { $v6Auto.Checked = $true }
    $v6Sync = { foreach ($box in $v6Boxes.Values) { $box.Enabled = $v6Static.Checked }; $v6DnsPreset.Enabled = $v6Static.Checked }
    foreach ($radio in @($v6Auto, $v6Static, $v6Off)) { $radio.Add_CheckedChanged($v6Sync) }
    & $v6Sync

    $v6Apply = New-WinFormsButton -Text 'Apply'
    $cancel = New-WinFormsButton -Text 'Cancel'
    $cancel.DialogResult = 'Cancel'
    $v6Form.AcceptButton = $v6Apply
    $v6Form.CancelButton = $cancel
    $script:WinFormsIPv6DialogResult = $null
    $v6Apply.Add_Click({
        foreach ($box in $v6Boxes.Values) { $v6Errors.SetError($box, '') }
        if (-not $v6Static.Checked) {
            $script:WinFormsIPv6DialogResult = [pscustomobject]@{ Mode = $(if ($v6Off.Checked) { 'Off' } else { 'Automatic' }); Check = $null }
            $v6Form.DialogResult = 'OK'
            return
        }
        $check = Test-IPv6StaticInput -IPAddress $v6Boxes.IPAddress.Text -PrefixLength $v6Boxes.PrefixLength.Text -Gateway $v6Boxes.Gateway.Text `
            -PrimaryDNS $v6Boxes.PrimaryDNS.Text -SecondaryDNS $v6Boxes.SecondaryDNS.Text
        if (-not $check.IsValid) {
            $first = $null
            foreach ($field in $check.Errors.Keys) {
                $v6Errors.SetError($v6Boxes[$field], $check.Errors[$field])
                if (-not $first) { $first = $v6Boxes[$field] }
            }
            [void]$first.Focus(); $first.SelectAll()
            [void](Show-GuiMessage -Icon Warning -Title 'Check the settings' -Message (@($check.Errors.Values) -join "`n"))
            return
        }
        $script:WinFormsIPv6DialogResult = [pscustomobject]@{ Mode = 'Static'; Check = $check }
        $v6Form.DialogResult = 'OK'
    })
    $v6Form.Controls.Add($v6Layout)
    $v6Form.Controls.Add((New-WinFormsButtonBar -Buttons @($cancel, $v6Apply)))
    $v6Form.Add_Shown({ if ($v6Static.Checked) { [void]$v6Boxes.IPAddress.Focus(); $v6Boxes.IPAddress.SelectAll() } })
    Set-WinFormsDialogFit -Form $v6Form
    try { $answer = Show-WinFormsDialog -Form $v6Form } finally { $v6Errors.Dispose(); $v6Form.Dispose() }
    if ($answer -ne 'OK') { return $null }
    return $script:WinFormsIPv6DialogResult
}

function Add-WinFormsOutputLine {
    param ([System.Windows.Forms.RichTextBox]$Box, [string]$Text, [string]$Kind, [string]$Prefix = '')
    $Box.SelectionStart = $Box.TextLength
    $Box.SelectionLength = 0
    if ($Prefix) {
        $Box.SelectionColor = [System.Drawing.SystemColors]::GrayText
        $Box.AppendText($Prefix)
    }
    $Box.SelectionColor = Get-WinFormsKindColor -Kind $Kind
    $Box.AppendText($Text + [Environment]::NewLine)
    $Box.SelectionColor = $Box.ForeColor
}

function Show-WinFormsToolDialog {
    param ([Parameter(Mandatory=$true)]$Tool, $Row)
    $toolRow = $Row
    $toolDefinition = $Tool
    $form = New-WinFormsDialog -Title $toolDefinition.Title -Width 720 -Height $(if ($toolDefinition.Height) { [int]$toolDefinition.Height - 40 } else { 520 }) -Resizable
    $description = New-WinFormsLabel -Text $toolDefinition.Description -Muted -Width 680
    $description.Dock = 'Top'
    $description.Padding = New-Object System.Windows.Forms.Padding(12, 10, 12, 6)
    $inputs = New-Object System.Windows.Forms.FlowLayoutPanel
    $inputs.Dock = 'Top'
    $inputs.AutoSize = $true
    $inputs.Padding = New-Object System.Windows.Forms.Padding(10, 0, 10, 4)
    $toolControls = @{}
    $toolFirstInput = $null
    foreach ($field in $toolDefinition.Fields) {
        $default = Get-GuiToolDefault -Tool $toolDefinition -Field $field -Row $toolRow
        $panel = New-Object System.Windows.Forms.FlowLayoutPanel
        $panel.FlowDirection = 'TopDown'
        $panel.AutoSize = $true
        $panel.Margin = New-Object System.Windows.Forms.Padding(0, 0, 12, 4)
        if ($field.Kind -eq 'Check') {
            $control = New-Object System.Windows.Forms.CheckBox
            $control.Text = $field.Label
            $control.AutoSize = $true
            $control.Checked = [bool]$default
            $control.Margin = New-Object System.Windows.Forms.Padding(0, 22, 0, 0)
        } else {
            [void]$panel.Controls.Add((New-WinFormsLabel -Text $field.Label))
            if ($field.Kind -eq 'Choice') {
                $control = New-Object System.Windows.Forms.ComboBox
                $control.Width = 120
                foreach ($choice in $field.Choices) { [void]$control.Items.Add($choice) }
                $control.Text = [string]$default
            } elseif ($field.History) {
                # Typed like a text box; the list holds what was used before.
                $control = New-Object System.Windows.Forms.ComboBox
                $control.DropDownStyle = 'DropDown'
                $control.Width = 240
                foreach ($recent in @(Get-GuiToolHistory -Field $field)) { [void]$control.Items.Add($recent) }
                $control.Text = [string]$default
                if (-not $toolFirstInput) { $toolFirstInput = $control }
            } else {
                $control = New-Object System.Windows.Forms.TextBox
                $control.Width = 240
                $control.Text = [string]$default
                if (-not $toolFirstInput) { $toolFirstInput = $control }
            }
        }
        [void]$panel.Controls.Add($control)
        $toolControls[$field.Name] = $control
        [void]$inputs.Controls.Add($panel)
    }
    $toolOutput = New-Object System.Windows.Forms.RichTextBox
    $toolOutput.ReadOnly = $true
    $toolOutput.BackColor = [System.Drawing.SystemColors]::Window
    $toolOutput.Font = New-Object System.Drawing.Font('Consolas', 9.5)
    $toolOutput.WordWrap = $false
    $toolOutput.Dock = 'Fill'
    $toolOutput.Text = ''
    $outputPanel = New-Object System.Windows.Forms.Panel
    $outputPanel.Dock = 'Fill'
    $outputPanel.Padding = New-Object System.Windows.Forms.Padding(12, 4, 12, 0)
    $outputPanel.Controls.Add($toolOutput)
    $progress = New-Object System.Windows.Forms.ProgressBar
    $progress.Style = 'Marquee'
    $progress.Dock = 'Top'
    $progress.Height = 4
    $progress.Visible = $false
    $outputPanel.Controls.Add($progress)

    $run = New-WinFormsButton -Text $toolDefinition.RunText
    $toolClose = New-WinFormsButton -Text 'Close'
    $toolClose.DialogResult = 'Cancel'
    $toolCopy = New-WinFormsButton -Text 'Copy result'
    $toolCopy.Enabled = $false
    $toolSave = New-WinFormsButton -Text 'Save...'
    $toolSave.Enabled = $false
    $form.AcceptButton = $run
    $form.CancelButton = $toolClose
    $toolReadValues = {
        $values = @{}
        foreach ($field in $toolDefinition.Fields) {
            $control = $toolControls[$field.Name]
            $values[$field.Name] = if ($field.Kind -eq 'Check') { [bool]$control.Checked } else { [string]$control.Text }
        }
        $values
    }
    # Live: the tool is quick and local, so it runs here on every change.
    $toolLiveRun = {
        $result = Invoke-GuiInline -CaptureHost -ArgumentList @($toolDefinition.Id, (& $toolReadValues)) -ScriptBlock {
            param($Id, $Values) Invoke-GuiTool -Id $Id -Values $Values }
        $toolOutput.Clear()
        # Half-typed input is not a failure: its message is shown quietly.
        foreach ($line in @($result.Lines)) { Add-WinFormsOutputLine -Box $toolOutput -Text $line.Text -Kind $(if ($line.Kind -eq 'Error') { 'Muted' } else { $line.Kind }) }
        $toolCopy.Enabled = $toolOutput.TextLength -gt 0
        $toolSave.Enabled = $toolCopy.Enabled
    }
    if ($toolDefinition.Live) {
        $run.Visible = $false
        foreach ($control in $toolControls.Values) {
            if ($control -is [System.Windows.Forms.CheckBox]) { $control.Add_CheckedChanged({ & $toolLiveRun }) }
            else { $control.Add_TextChanged({ & $toolLiveRun }) }
        }
    }
    $run.Add_Click({
        if (Test-GuiBusy) { return }
        $values = & $toolReadValues
        Save-GuiToolHistory -Tool $toolDefinition -Values $values
        $toolOutput.Clear()
        $run.Enabled = $false
        $toolClose.Enabled = $false
        $progress.Visible = $true
        try {
            $interfaceName = if ($toolRow) { $toolRow.Name } else { '' }
            # Lines appear as the tool prints them.
            [void](Invoke-GuiRunner -ArgumentList @($toolDefinition.Id, $values, $interfaceName) -ScriptBlock {
                param($Id, $Values, $InterfaceName) Invoke-GuiTool -Id $Id -Values $Values -InterfaceName $InterfaceName } -OnLines {
                param($Lines)
                foreach ($line in $Lines) { Add-WinFormsOutputLine -Box $toolOutput -Text $line.Text -Kind $line.Kind }
                $toolOutput.ScrollToCaret()
            })
            if (-not $toolOutput.TextLength) { Add-WinFormsOutputLine -Box $toolOutput -Text 'No result.' -Kind 'Muted' }
        } catch {
            Add-WinFormsOutputLine -Box $toolOutput -Text "[ERROR] $($_.Exception.Message)" -Kind 'Error'
        } finally {
            $progress.Visible = $false
            $run.Enabled = $true
            $toolClose.Enabled = $true
            $toolCopy.Enabled = $true
            $toolSave.Enabled = $true
        }
    })
    $toolCopy.Add_Click({ [void](Set-GuiClipboardText -What 'Result' -Text $toolOutput.Text) })
    $toolSave.Add_Click({ [void](Save-GuiToolOutput -Tool $toolDefinition -Lines @($toolOutput.Lines)) })
    # One result, or a few: select text, then Ctrl+C or right-click.
    $outputMenu = New-Object System.Windows.Forms.ContextMenuStrip
    $outputCopy = $outputMenu.Items.Add('Copy')
    $outputCopy.ShortcutKeyDisplayString = 'Ctrl+C'
    $outputCopy.Add_Click({ if ($toolOutput.SelectionLength) { [void](Set-GuiClipboardText -What 'Selection' -Text $toolOutput.SelectedText) } })
    [void]$outputMenu.Items.Add('Copy all').Add_Click({ [void](Set-GuiClipboardText -What 'Result' -Text $toolOutput.Text) })
    $outputMenu.Add_Opening({ $outputCopy.Enabled = $toolOutput.SelectionLength -gt 0 })
    $toolOutput.ContextMenuStrip = $outputMenu
    $form.Add_FormClosing({ $closingEvent = $args[1]; if (-not $run.Enabled) { $closingEvent.Cancel = $true } })
    $bar = New-WinFormsButtonBar -Buttons @($toolClose, $run)
    $copyHost = New-Object System.Windows.Forms.FlowLayoutPanel
    $copyHost.AutoSize = $true
    $copyHost.Dock = 'Left'
    [void]$copyHost.Controls.Add($toolCopy)
    [void]$copyHost.Controls.Add($toolSave)
    $bar.Controls.Add($copyHost)
    $form.Controls.Add($outputPanel)
    $form.Controls.Add($inputs)
    $form.Controls.Add($description)
    $form.Controls.Add($bar)
    if ($toolDefinition.Live) { $form.AcceptButton = $null }
    $form.Add_Shown({
        if ($toolDefinition.Live) { & $toolLiveRun }
        if ($toolDefinition.RunOnOpen) { $run.PerformClick() }
        if ($toolFirstInput) { [void]$toolFirstInput.Focus(); $toolFirstInput.SelectAll() } else { [void]$run.Focus() }
    })
    try { [void](Show-WinFormsDialog -Form $form) } finally { $form.Dispose() }
}

function Show-WinFormsProfileEditor {
    <#
    .SYNOPSIS
        Edits a profile's name, group and settings. Returns the Save-IPProfile parameters, or $null
        when cancelled.
    #>
    param ([string]$Title, [Parameter(Mandatory=$true)][hashtable]$Values, $Owner)
    $profEdForm = New-WinFormsDialog -Title $Title -Width 540 -Height 400
    $profEdErrors = New-Object System.Windows.Forms.ErrorProvider
    $profEdErrors.BlinkStyle = 'NeverBlink'
    $profEdLayout = New-Object System.Windows.Forms.TableLayoutPanel
    $profEdLayout.ColumnCount = 2
    $profEdLayout.AutoSize = $true
    $profEdLayout.Dock = 'Top'
    $profEdLayout.Padding = New-Object System.Windows.Forms.Padding(16, 14, 28, 4)
    [void]$profEdLayout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 190)))
    [void]$profEdLayout.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Absolute, 300)))
    $intro = New-WinFormsLabel -Text 'Saving changes only the profile. Apply it to an adapter from the IP profiles list.' -Muted -Width 480
    $intro.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 8)
    $profEdLayout.Controls.Add($intro)
    $profEdLayout.SetColumnSpan($intro, 2)
    $labels = [ordered]@{ ProfileName = 'Profile name'; ProfileGroup = 'Group (optional)'; IPAddress = 'IPv4 address'; SubnetMask = 'Subnet mask or prefix'
        Gateway = 'Default gateway (optional)'; PrimaryDNS = 'Preferred DNS server'; SecondaryDNS = 'Alternate DNS server (optional)'
        IPv6Address = 'IPv6 address (optional)'; IPv6PrefixLength = 'IPv6 prefix length'; IPv6Gateway = 'IPv6 gateway (optional)'
        IPv6PrimaryDNS = 'IPv6 preferred DNS (optional)'; IPv6SecondaryDNS = 'IPv6 alternate DNS (optional)' }
    $profEdBoxes = @{}
    foreach ($field in $labels.Keys) {
        if ($field -eq 'IPv6Address') {
            $v6Intro = New-WinFormsLabel -Text 'IPv6 is optional: leave the address empty to keep the adapter''s IPv6 as it is.' -Muted -Width 480
            $v6Intro.Margin = New-Object System.Windows.Forms.Padding(0, 10, 0, 4)
            $profEdLayout.Controls.Add($v6Intro)
            $profEdLayout.SetColumnSpan($v6Intro, 2)
        }
        $box = New-Object System.Windows.Forms.TextBox
        $box.Width = if ($field -eq 'IPv6PrefixLength') { 60 } else { 290 }
        $profEdBoxes[$field] = $box
        $profEdLayout.Controls.Add((New-WinFormsLabel -Text $labels[$field]))
        $profEdLayout.Controls.Add($box)
    }
    $profEdBoxes.ProfileName.Text = [string]$Values.Name
    $profEdBoxes.ProfileGroup.Text = [string]$Values.Environment
    foreach ($field in @($labels.Keys | Select-Object -Skip 2)) { $profEdBoxes[$field].Text = [string]$Values[$field] }

    $save = New-WinFormsButton -Text 'Save'
    $cancel = New-WinFormsButton -Text 'Cancel'
    $cancel.DialogResult = 'Cancel'
    $profEdForm.AcceptButton = $save
    $profEdForm.CancelButton = $cancel
    $script:WinFormsProfileEditorResult = $null
    $save.Add_Click({
        foreach ($profEdBox in $profEdBoxes.Values) { $profEdErrors.SetError($profEdBox, '') }
        $profEdCheck = Test-GuiProfileInput -Name $profEdBoxes.ProfileName.Text -Environment $profEdBoxes.ProfileGroup.Text `
            -IPAddress $profEdBoxes.IPAddress.Text -SubnetMask $profEdBoxes.SubnetMask.Text -Gateway $profEdBoxes.Gateway.Text `
            -PrimaryDNS $profEdBoxes.PrimaryDNS.Text -SecondaryDNS $profEdBoxes.SecondaryDNS.Text `
            -IPv6Address $profEdBoxes.IPv6Address.Text -IPv6PrefixLength $profEdBoxes.IPv6PrefixLength.Text -IPv6Gateway $profEdBoxes.IPv6Gateway.Text `
            -IPv6PrimaryDNS $profEdBoxes.IPv6PrimaryDNS.Text -IPv6SecondaryDNS $profEdBoxes.IPv6SecondaryDNS.Text
        if (-not $profEdCheck.IsValid) {
            $profEdFirst = $null
            foreach ($profEdField in $profEdCheck.Errors.Keys) {
                $profEdErrors.SetError($profEdBoxes[$profEdField], $profEdCheck.Errors[$profEdField])
                if (-not $profEdFirst) { $profEdFirst = $profEdBoxes[$profEdField] }
            }
            [void]$profEdFirst.Focus(); $profEdFirst.SelectAll()
            [void](Show-GuiMessage -Icon Warning -Title 'Check the profile' -Message (@($profEdCheck.Errors.Values) -join "`n"))
            return
        }
        $script:WinFormsProfileEditorResult = $profEdCheck.Request
        $profEdForm.DialogResult = 'OK'
    })
    $profEdForm.Controls.Add($profEdLayout)
    $profEdForm.Controls.Add((New-WinFormsButtonBar -Buttons @($cancel, $save)))
    $profEdForm.Add_Shown({ [void]$profEdBoxes.ProfileName.Focus(); $profEdBoxes.ProfileName.SelectAll() })
    Set-WinFormsDialogFit -Form $profEdForm
    try { $answer = Show-WinFormsDialog -Form $profEdForm -Owner $Owner } finally { $profEdErrors.Dispose(); $profEdForm.Dispose() }
    if ($answer -ne 'OK') { return $null }
    return $script:WinFormsProfileEditorResult
}

function Show-WinFormsProfilesDialog {
    <#
    .SYNOPSIS
        Lists saved IP profiles to apply, make, edit or delete. Returns the profile and the name of
        the adapter to apply it to, or $null.
    #>
    param ([object[]]$Rows = @(), $Selected, [string]$Theme)
    $profForm = New-WinFormsDialog -Title 'IP profiles' -Width 760 -Height 460 -Resizable
    $intro = New-WinFormsLabel -Text 'Saved static IPv4 settings. Choose a profile and an adapter, then Apply: the settings are shown before anything changes.' -Muted -Width 720
    $intro.Dock = 'Top'
    $intro.Padding = New-Object System.Windows.Forms.Padding(12, 10, 12, 8)
    $profList = New-Object System.Windows.Forms.ListView
    $profList.View = 'Details'
    $profList.FullRowSelect = $true
    $profList.MultiSelect = $false
    $profList.HideSelection = $false
    $profList.GridLines = ($Theme -eq 'Classic')
    $profList.Dock = 'Fill'
    foreach ($column in @(@('Group', 100), @('Name', 170), @('Address', 160), @('Gateway', 110), @('DNS', 160))) { [void]$profList.Columns.Add($column[0], $column[1]) }
    $listHost = New-Object System.Windows.Forms.Panel
    $listHost.Dock = 'Fill'
    $listHost.Padding = New-Object System.Windows.Forms.Padding(12, 0, 12, 0)
    $listHost.Controls.Add($profList)

    $adapterPanel = New-Object System.Windows.Forms.TableLayoutPanel
    $adapterPanel.ColumnCount = 2
    $adapterPanel.Dock = 'Bottom'
    $adapterPanel.AutoSize = $true
    $adapterPanel.Padding = New-Object System.Windows.Forms.Padding(12, 10, 12, 0)
    [void]$adapterPanel.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::AutoSize)))
    [void]$adapterPanel.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle([System.Windows.Forms.SizeType]::Percent, 100)))
    $adapterLabel = New-WinFormsLabel -Text 'Apply to'
    $adapterLabel.Anchor = 'Left'
    $adapterLabel.Margin = New-Object System.Windows.Forms.Padding(0, 3, 12, 3)
    $profAdapterBox = New-Object System.Windows.Forms.ComboBox
    $profAdapterBox.DropDownStyle = 'DropDownList'
    $profAdapterBox.Dock = 'Fill'
    $adapterPanel.Controls.Add($adapterLabel)
    $adapterPanel.Controls.Add($profAdapterBox)
    $profRows = @($Rows | Where-Object { $_ })
    $profSelectedRow = $Selected
    foreach ($adapterRow in $profRows) { [void]$profAdapterBox.Items.Add((Get-GuiAdapterChoiceLabel -Row $adapterRow)) }
    if ($profRows.Count) {
        $profAdapterBox.SelectedIndex = 0
        for ($index = 0; $index -lt $profRows.Count; $index++) {
            if ($Selected -and $profRows[$index].Name -eq $Selected.Name) { $profAdapterBox.SelectedIndex = $index; break }
        }
    } else {
        $profAdapterBox.Enabled = $false
    }

    $profApply = New-WinFormsButton -Text 'Apply...'
    $profNew = New-WinFormsButton -Text 'New...'
    $profEdit = New-WinFormsButton -Text 'Edit...'
    $profDelete = New-WinFormsButton -Text 'Delete'
    $folder = New-WinFormsButton -Text 'Open folder'
    $close = New-WinFormsButton -Text 'Close'
    $close.DialogResult = 'Cancel'
    $profForm.CancelButton = $close
    $profUpdateButtons = {
        $profHas = $profList.SelectedItems.Count -gt 0
        $profApply.Enabled = $profHas -and $profAdapterBox.SelectedIndex -ge 0
        $profEdit.Enabled = $profHas
        $profDelete.Enabled = $profHas
    }
    $profReload = {
        param([string]$SelectPath)
        $profList.BeginUpdate()
        $profList.Items.Clear()
        foreach ($profEntry in @(Get-IPProfiles)) {
            $profRowItem = ConvertTo-GuiProfileRow -IPProfile $profEntry
            $profItem = New-Object System.Windows.Forms.ListViewItem($profRowItem.Environment)
            foreach ($profValue in @($profRowItem.Name, $profRowItem.AddressText, $profRowItem.Gateway, $profRowItem.DnsText)) { [void]$profItem.SubItems.Add([string]$profValue) }
            $profItem.Tag = $profRowItem
            [void]$profList.Items.Add($profItem)
            if ($SelectPath -and $profRowItem.Path -eq $SelectPath) { $profItem.Selected = $true; $profItem.Focused = $true; $profItem.EnsureVisible() }
        }
        $profList.EndUpdate()
        & $profUpdateButtons
    }
    & $profReload
    $profList.Add_SelectedIndexChanged($profUpdateButtons)
    $profAdapterBox.Add_SelectedIndexChanged($profUpdateButtons)
    $script:WinFormsProfileChoice = $null
    $profChoose = {
        if (-not $profList.SelectedItems.Count -or $profAdapterBox.SelectedIndex -lt 0) { return }
        $script:WinFormsProfileChoice = [pscustomobject]@{ Profile = $profList.SelectedItems[0].Tag.Profile; AdapterName = $profRows[$profAdapterBox.SelectedIndex].Name }
        $profForm.DialogResult = 'OK'
    }
    $profApply.Add_Click($profChoose)
    $profList.Add_ItemActivate($profChoose)
    $profCreate = {
        $profSaved = Invoke-GuiEditProfile -Row $profSelectedRow -Owner $profForm
        if ($profSaved) { & $profReload $profSaved }
    }
    $profChange = {
        if (-not $profList.SelectedItems.Count) { return }
        $profSaved = Invoke-GuiEditProfile -IPProfile $profList.SelectedItems[0].Tag.Profile -Owner $profForm
        if ($profSaved) { & $profReload $profSaved }
    }
    $profNew.Add_Click($profCreate)
    $profEdit.Add_Click($profChange)
    $profRemove = {
        if (-not $profList.SelectedItems.Count) { return }
        $profTarget = $profList.SelectedItems[0].Tag
        $answer = Show-GuiMessage -Title 'Delete profile' -Icon Warning -Buttons YesNo -DefaultButton Second -YesText 'Delete' -NoText 'Cancel' `
            -Message "Delete the profile '$($profTarget.Name)' ($($profTarget.Environment))?"
        if ($answer -ne 'Yes') { return }
        try { [void](Remove-IPProfile -Path $profTarget.Path 6>$null) } catch { [void](Show-GuiMessage -Icon Error -Title 'Profile' -Message $_.Exception.Message) }
        & $profReload
    }
    $profDelete.Add_Click($profRemove)
    $profList.Add_KeyDown({ if ($args[1].KeyCode -eq 'Delete') { $args[1].Handled = $true; & $profRemove } })
    $profOpenFolder = {
        if (-not (Test-Path -LiteralPath $script:ProfilesPath)) { New-Item -Path $script:ProfilesPath -ItemType Directory -Force | Out-Null }
        Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$script:ProfilesPath`"" }
    $folder.Add_Click($profOpenFolder)
    $profTips = New-Object System.Windows.Forms.ToolTip
    $profTips.SetToolTip($profNew, 'New profile (Ctrl+N)')
    $profTips.SetToolTip($profEdit, 'Edit the profile (F2)')
    $profTips.SetToolTip($profDelete, 'Delete the profile (Delete)')
    $profTips.SetToolTip($folder, 'Open the profiles folder (Ctrl+O)')
    $profForm.KeyPreview = $true
    $profForm.Add_KeyDown({
        $profKeyEvent = $args[1]
        $profHandled = $true
        if ($profKeyEvent.Control -and $profKeyEvent.KeyCode -eq 'N') { & $profCreate }
        elseif (($profKeyEvent.KeyCode -eq 'F2' -and -not $profKeyEvent.Control) -or ($profKeyEvent.Control -and $profKeyEvent.KeyCode -eq 'E')) { & $profChange }
        elseif ($profKeyEvent.Control -and $profKeyEvent.KeyCode -eq 'O') { & $profOpenFolder }
        else { $profHandled = $false }
        if ($profHandled) { $profKeyEvent.SuppressKeyPress = $true; $profKeyEvent.Handled = $true }
    })
    $bar = New-WinFormsButtonBar -Buttons @($close, $profApply, $folder, $profDelete, $profEdit, $profNew)
    $profForm.Controls.Add($listHost)
    $profForm.Controls.Add($intro)
    $profForm.Controls.Add($adapterPanel)
    $profForm.Controls.Add($bar)
    if ($Theme -ne 'Classic') { $profForm.Add_Shown({ Set-ExplorerControlTheme -Control $profList }) }
    try { [void](Show-WinFormsDialog -Form $profForm) } finally { $profTips.Dispose(); $profForm.Dispose() }
    return $script:WinFormsProfileChoice
}

function Show-WinFormsTrafficDialog {
    <#
    .SYNOPSIS
        Traffic monitor: the download and upload speed of an adapter, live, with a graph of the
        last two minutes. The adapter can be changed in the dialog.
    #>
    param ([string]$AdapterName)
    $trafficForm = New-WinFormsDialog -Title 'Traffic monitor' -Width 680 -Height 470 -Resizable
    $trafficState = New-GuiTrafficHistory -Name $null
    $trafficDownColor = [System.Drawing.Color]::FromArgb(0, 120, 215)
    $trafficUpColor = [System.Drawing.Color]::FromArgb(218, 84, 10)
    $trafficPens = @{
        Down = New-Object System.Drawing.Pen($trafficDownColor, 2)
        Up = New-Object System.Drawing.Pen($trafficUpColor, 2)
        Grid = New-Object System.Drawing.Pen([System.Drawing.SystemColors]::ControlLight, 1)
        Fill = New-Object System.Drawing.SolidBrush([System.Drawing.Color]::FromArgb(40, $trafficDownColor))
        Text = New-Object System.Drawing.SolidBrush([System.Drawing.SystemColors]::GrayText)
    }
    $trafficPens.Down.LineJoin = 'Round'; $trafficPens.Up.LineJoin = 'Round'

    $trafficLayout = New-Object System.Windows.Forms.TableLayoutPanel
    $trafficLayout.Dock = 'Fill'
    $trafficLayout.ColumnCount = 1
    $trafficLayout.RowCount = 5
    $trafficLayout.Padding = New-Object System.Windows.Forms.Padding(12, 10, 12, 0)
    foreach ($trafficRowStyle in @('AutoSize', 'AutoSize', 'Percent', 'AutoSize', 'AutoSize')) {
        [void]$trafficLayout.RowStyles.Add($(if ($trafficRowStyle -eq 'Percent') { New-Object System.Windows.Forms.RowStyle('Percent', 100) } else { New-Object System.Windows.Forms.RowStyle('AutoSize') }))
    }

    $trafficTop = New-Object System.Windows.Forms.FlowLayoutPanel
    $trafficTop.AutoSize = $true
    $trafficTop.WrapContents = $false
    $trafficTop.Margin = New-Object System.Windows.Forms.Padding(0, 0, 0, 6)
    $trafficAdapterLabel = New-WinFormsLabel -Text 'Adapter:'
    $trafficAdapterLabel.Margin = New-Object System.Windows.Forms.Padding(0, 6, 6, 0)
    $trafficAdapterBox = New-Object System.Windows.Forms.ComboBox
    $trafficAdapterBox.DropDownStyle = 'DropDownList'
    $trafficAdapterBox.Width = 260
    $trafficAdapterBox.DisplayMember = 'Label'
    $trafficPause = New-WinFormsButton -Text 'Pause'
    $trafficPause.Margin = New-Object System.Windows.Forms.Padding(8, 0, 0, 0)
    [void]$trafficTop.Controls.AddRange(@($trafficAdapterLabel, $trafficAdapterBox, $trafficPause))

    $trafficValues = New-Object System.Windows.Forms.FlowLayoutPanel
    $trafficValues.AutoSize = $true
    $trafficValues.WrapContents = $false
    $trafficBigFont = New-Object System.Drawing.Font($script:WinFormsFont.FontFamily, [float]($script:WinFormsFont.Size * 1.8), [System.Drawing.FontStyle]::Bold)
    $trafficNewValue = {
        param($Caption, $Color)
        $panel = New-Object System.Windows.Forms.FlowLayoutPanel
        $panel.FlowDirection = 'TopDown'; $panel.AutoSize = $true; $panel.WrapContents = $false
        $panel.Margin = New-Object System.Windows.Forms.Padding(0, 0, 40, 4)
        $caption = New-WinFormsLabel -Text $Caption -Muted
        $value = New-Object System.Windows.Forms.Label
        $value.AutoSize = $true; $value.Text = '-'; $value.Font = $trafficBigFont; $value.ForeColor = $Color
        $value.MinimumSize = New-Object System.Drawing.Size(170, 0)
        [void]$panel.Controls.AddRange(@($caption, $value))
        [void]$trafficValues.Controls.Add($panel)
        return $value
    }
    $trafficDownLabel = & $trafficNewValue 'Download' $trafficDownColor
    $trafficUpLabel = & $trafficNewValue 'Upload' $trafficUpColor

    $trafficGraph = New-Object System.Windows.Forms.PictureBox
    $trafficGraph.Dock = 'Fill'
    $trafficGraph.BackColor = [System.Drawing.SystemColors]::Window
    $trafficGraph.BorderStyle = 'FixedSingle'
    $trafficGraph.MinimumSize = New-Object System.Drawing.Size(200, 120)
    $trafficSpan = New-Object System.Windows.Forms.TableLayoutPanel
    $trafficSpan.Dock = 'Fill'; $trafficSpan.AutoSize = $true; $trafficSpan.ColumnCount = 2
    [void]$trafficSpan.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 50)))
    [void]$trafficSpan.ColumnStyles.Add((New-Object System.Windows.Forms.ColumnStyle('Percent', 50)))
    $trafficSpanLeft = New-WinFormsLabel -Text '' -Muted
    $trafficSpanRight = New-WinFormsLabel -Text 'now' -Muted
    $trafficSpanRight.Anchor = 'Right'
    $trafficSpan.Controls.Add($trafficSpanLeft, 0, 0)
    $trafficSpan.Controls.Add($trafficSpanRight, 1, 0)
    $trafficSummary = New-WinFormsLabel -Text '' -Muted -Width 640
    $trafficSummary.Margin = New-Object System.Windows.Forms.Padding(0, 4, 0, 4)

    $trafficLayout.Controls.Add($trafficTop, 0, 0)
    $trafficLayout.Controls.Add($trafficValues, 0, 1)
    $trafficLayout.Controls.Add($trafficGraph, 0, 2)
    $trafficLayout.Controls.Add($trafficSpan, 0, 3)
    $trafficLayout.Controls.Add($trafficSummary, 0, 4)

    $trafficGraph.Add_Paint({
        param($paintSender, $paintArgs)
        $trafficCanvas = $paintArgs.Graphics
        $trafficCanvas.SmoothingMode = [System.Drawing.Drawing2D.SmoothingMode]::AntiAlias
        $trafficWidth = [double]($paintSender.ClientSize.Width - 1); $trafficHeight = [double]($paintSender.ClientSize.Height - 1)
        if ($trafficWidth -le 0 -or $trafficHeight -le 0) { return }
        $trafficView = Get-GuiTrafficView -History $trafficState -Width $trafficWidth -Height $trafficHeight
        for ($trafficIndex = 1; $trafficIndex -le 3; $trafficIndex++) {
            $trafficY = [float][Math]::Round($trafficHeight * $trafficIndex / 4)
            $trafficCanvas.DrawLine($trafficPens.Grid, [float]0, $trafficY, [float]$trafficWidth, $trafficY)
        }
        $trafficDown = [System.Drawing.PointF[]]@($trafficView.DownPoints | ForEach-Object { New-Object System.Drawing.PointF([float]$_.X, [float]$_.Y) })
        $trafficUp = [System.Drawing.PointF[]]@($trafficView.UpPoints | ForEach-Object { New-Object System.Drawing.PointF([float]$_.X, [float]$_.Y) })
        if ($trafficDown.Count -ge 2) {
            $trafficArea = [System.Drawing.PointF[]](@($trafficDown) + @((New-Object System.Drawing.PointF($trafficDown[-1].X, [float]$trafficHeight)), (New-Object System.Drawing.PointF($trafficDown[0].X, [float]$trafficHeight))))
            $trafficCanvas.FillPolygon($trafficPens.Fill, $trafficArea)
            $trafficCanvas.DrawLines($trafficPens.Down, $trafficDown)
        }
        if ($trafficUp.Count -ge 2) { $trafficCanvas.DrawLines($trafficPens.Up, $trafficUp) }
        $trafficCanvas.DrawString($trafficView.ScaleText, $script:WinFormsFont, $trafficPens.Text, [float]4, [float]2)
    })
    $trafficShow = {
        $trafficView = Get-GuiTrafficView -History $trafficState -Width 0 -Height 0
        $trafficDownLabel.Text = $trafficView.DownText
        $trafficUpLabel.Text = $trafficView.UpText
        $trafficSpanLeft.Text = $trafficView.SpanText
        $trafficSummary.Text = $(if ($trafficState.Paused) { 'Paused. ' + $trafficView.Summary } else { $trafficView.Summary })
        $trafficGraph.Invalidate()
    }
    $trafficRead = {
        if (-not $trafficState.Name) { return }
        try {
            $trafficSample = Read-GuiTrafficCounters -Name $trafficState.Name
            if (-not $trafficSample) { $trafficState.Previous = $null; $trafficSummary.Text = "$($trafficState.Name) is no longer available."; return }
            [void](Add-GuiTrafficSample -History $trafficState -Sample $trafficSample)
            & $trafficShow
        } catch {
            Write-LogMessage -Message "Traffic monitor could not read $($trafficState.Name): $($_.Exception.Message)" -Level "DEBUG"
        }
    }

    $trafficAdapters = @(Get-GuiTrafficAdapters)
    foreach ($trafficAdapter in $trafficAdapters) { [void]$trafficAdapterBox.Items.Add($trafficAdapter) }
    $trafficStart = @($trafficAdapters | Where-Object { $_.Name -eq $AdapterName })[0]
    if (-not $trafficStart) { $trafficStart = @($trafficAdapters | Where-Object { $_.Up })[0] }
    if (-not $trafficStart) { $trafficStart = $trafficAdapters[0] }
    $trafficAdapterBox.Add_SelectedIndexChanged({
        $trafficChosen = $trafficAdapterBox.SelectedItem
        Reset-GuiTrafficHistory -History $trafficState -Name $(if ($trafficChosen) { $trafficChosen.Name } else { $null })
        & $trafficRead
        & $trafficShow
    })
    if ($trafficStart) { $trafficAdapterBox.SelectedItem = $trafficStart } else { $trafficSummary.Text = 'No network adapters found.' }

    $trafficTimer = New-Object System.Windows.Forms.Timer
    $trafficTimer.Interval = Get-GuiTrafficInterval
    $trafficTimer.Add_Tick({ if (-not $trafficState.Paused) { & $trafficRead } })
    $trafficPause.Add_Click({
        $trafficState.Paused = -not $trafficState.Paused
        $trafficPause.Text = $(if ($trafficState.Paused) { 'Resume' } else { 'Pause' })
        # Resuming starts a new measurement: the pause is not counted as a quiet period.
        if (-not $trafficState.Paused) { $trafficState.Previous = $null; & $trafficRead }
        & $trafficShow
    })
    $trafficGraph.Add_Resize({ $trafficGraph.Invalidate() })
    $trafficClose = New-WinFormsButton -Text 'Close'
    $trafficClose.DialogResult = 'Cancel'
    $trafficForm.CancelButton = $trafficClose
    $trafficForm.Controls.Add($trafficLayout)
    $trafficForm.Controls.Add((New-WinFormsButtonBar -Buttons @($trafficClose)))
    $trafficForm.Add_Shown({ $trafficTimer.Start(); & $trafficShow })
    $trafficForm.Add_FormClosed({ $trafficTimer.Stop() })
    Set-WinFormsDialogFit -Form $trafficForm
    try { [void](Show-WinFormsDialog -Form $trafficForm) }
    finally {
        $trafficTimer.Dispose()
        foreach ($trafficResource in $trafficPens.Values) { $trafficResource.Dispose() }
        $trafficBigFont.Dispose()
        $trafficForm.Dispose()
    }
}

function Show-WinFormsPreferencesDialog {
    <# .SYNOPSIS
        Preferences. Returns $true when a change needs a restart of the window.
    #>
    $prefCurrent = Get-NetworkPreferences
    $prefFluent = Get-FluentAvailability
    $prefForm = New-WinFormsDialog -Title 'Preferences' -Width 500 -Height 600
    $prefLayout = New-Object System.Windows.Forms.FlowLayoutPanel
    $prefLayout.FlowDirection = 'TopDown'
    $prefLayout.WrapContents = $false
    $prefLayout.AutoSize = $true
    $prefLayout.Dock = 'Top'
    $prefLayout.Padding = New-Object System.Windows.Forms.Padding(16, 12, 16, 4)
    $newGroup = {
        param($Title)
        $group = New-Object System.Windows.Forms.GroupBox
        $group.Text = $Title
        $group.AutoSize = $true
        $group.AutoSizeMode = 'GrowAndShrink'
        $group.MinimumSize = New-Object System.Drawing.Size(460, 0)
        $group.Padding = New-Object System.Windows.Forms.Padding(10, 6, 10, 8)
        $inner = New-Object System.Windows.Forms.FlowLayoutPanel
        $inner.FlowDirection = 'TopDown'
        $inner.WrapContents = $false
        $inner.AutoSize = $true
        $inner.Dock = 'Fill'
        $group.Controls.Add($inner)
        [void]$prefLayout.Controls.Add($group)
        return $inner
    }
    $newRadio = { param($Panel, $Text, $Checked) $radio = New-Object System.Windows.Forms.RadioButton; $radio.Text = $Text; $radio.AutoSize = $true; $radio.Checked = $Checked; [void]$Panel.Controls.Add($radio); return $radio }
    $start = & $newGroup 'When the script starts'
    $modePrompt = & $newRadio $start 'Ask whether to open the window or the console menu' ($prefCurrent.PreferredMode -eq 'Prompt')
    $modeGui = & $newRadio $start 'Open this window' ($prefCurrent.PreferredMode -eq 'GUI')
    $modeCli = & $newRadio $start 'Open the console menu' ($prefCurrent.PreferredMode -eq 'CLI')
    $look = & $newGroup 'Look'
    $modern = & $newRadio $look 'Modern' ($prefCurrent.Theme -eq 'Modern')
    $fluentCheck = New-Object System.Windows.Forms.CheckBox
    $fluentCheck.Text = 'Windows 11 style (follows light and dark mode)'
    $fluentCheck.AutoSize = $true
    $fluentCheck.Checked = $prefCurrent.FluentStyle
    $fluentCheck.Margin = New-Object System.Windows.Forms.Padding(20, 2, 0, 0)
    [void]$look.Controls.Add($fluentCheck)
    $prefFluentNote = New-WinFormsLabel -Text $prefFluent.Reason -Muted -Width 420
    $prefFluentNote.Margin = New-Object System.Windows.Forms.Padding(20, 0, 0, 4)
    [void]$look.Controls.Add($prefFluentNote)
    # Without PowerShell 7.5+ the Windows 11 style cannot run: offer to install or update it here.
    $pwshButton = New-Object System.Windows.Forms.Button
    $pwshButton.Text = $(if ($prefFluent.Action -eq 'Upgrade') { 'Update PowerShell 7...' } else { 'Install PowerShell 7...' })
    $pwshButton.AutoSize = $true
    $pwshButton.Margin = New-Object System.Windows.Forms.Padding(20, 0, 0, 6)
    $pwshButton.Visible = $prefFluent.Action -in @('Install', 'Upgrade')
    [void]$look.Controls.Add($pwshButton)
    $pwshButton.Add_Click({
        $pwshButton.Enabled = $false
        try { $ready = Invoke-PowerShell7Setup -Upgrade:($prefFluent.Action -eq 'Upgrade') }
        catch { $ready = $null; Write-LogMessage -Message "PowerShell 7 setup failed: $($_.Exception.Message)" -Level "WARN" }
        $pwshButton.Enabled = $true
        if ($ready) {
            $script:WinFormsPowerShell7Ready = $true
            $pwshButton.Visible = $false
            $prefFluentNote.Text = "PowerShell $($ready.Version) is ready. Save, and the window restarts in the Windows 11 style."
            $modern.Checked = $true
            $fluentCheck.Checked = $true
        }
    })
    $classic = & $newRadio $look 'Classic' ($prefCurrent.Theme -eq 'Classic')
    $monitor = & $newGroup 'Monitoring'
    $autoRefresh = New-Object System.Windows.Forms.CheckBox
    $autoRefresh.Text = 'Watch adapters and report changes in Activity'
    $autoRefresh.AutoSize = $true
    $autoRefresh.Checked = $prefCurrent.AutoRefresh
    [void]$monitor.Controls.Add($autoRefresh)
    $prefScreen = & $newGroup 'On screen'
    $prefHide = New-Object System.Windows.Forms.CheckBox
    $prefHide.Text = 'Hide addresses: mask IP and MAC addresses, for screen sharing'
    $prefHide.AutoSize = $true
    $prefHide.Checked = $prefCurrent.HideAddresses
    [void]$prefScreen.Controls.Add($prefHide)
    $prefHideNote = New-WinFormsLabel -Text 'Stays on until you turn it off. Copy still gives the full values. Ctrl+H switches it in the window.' -Muted -Width 420
    $prefHideNote.Margin = New-Object System.Windows.Forms.Padding(18, 0, 0, 4)
    [void]$prefScreen.Controls.Add($prefHideNote)
    $updates = & $newGroup 'Updates'
    $prefSourceLabel = New-WinFormsLabel -Text 'Update source (GitHub owner/repository)' -Width 420
    [void]$updates.Controls.Add($prefSourceLabel)
    $prefSourceRow = New-Object System.Windows.Forms.FlowLayoutPanel
    $prefSourceRow.FlowDirection = 'LeftToRight'
    $prefSourceRow.WrapContents = $false
    $prefSourceRow.AutoSize = $true
    $prefSourceRow.Margin = New-Object System.Windows.Forms.Padding(0)
    $prefSourceBox = New-Object System.Windows.Forms.TextBox
    $prefSourceBox.Width = 330
    $prefSourceBox.Text = $prefCurrent.UpdateRepository
    $prefSourceDefault = New-Object System.Windows.Forms.Button
    $prefSourceDefault.Text = 'Official'
    $prefSourceDefault.AutoSize = $true
    $prefSourceDefault.Margin = New-Object System.Windows.Forms.Padding(6, 0, 0, 0)
    [void]$prefSourceRow.Controls.Add($prefSourceBox)
    [void]$prefSourceRow.Controls.Add($prefSourceDefault)
    [void]$updates.Controls.Add($prefSourceRow)
    $prefSourceNote = New-WinFormsLabel -Text '' -Muted -Width 420
    [void]$updates.Controls.Add($prefSourceNote)
    $prefSyncSource = {
        $prefTyped = ConvertTo-NetworkScriptRepository -Text $prefSourceBox.Text
        $prefSourceNote.Text = $(if (-not $prefTyped) { 'Enter owner/repository. Only stable releases with a SHA-256 digest are installed.' }
            elseif (Test-NetworkScriptOfficialRepository -Repository $prefTyped) { 'The official repository. Only stable releases with a SHA-256 digest are installed.' }
            else { 'Not the official repository: use only a source you trust. Only stable releases with a SHA-256 digest are installed.' })
        $prefSourceDefault.Enabled = -not (Test-NetworkScriptOfficialRepository -Repository $prefTyped)
    }
    $prefSourceBox.Add_TextChanged($prefSyncSource)
    $prefSourceDefault.Add_Click({ $prefSourceBox.Text = Get-NetworkScriptDefaultRepository })
    & $prefSyncSource
    $syncFluent = { $fluentCheck.Enabled = $modern.Checked }
    $modern.Add_CheckedChanged($syncFluent)
    & $syncFluent

    $save = New-WinFormsButton -Text 'Save'
    $cancel = New-WinFormsButton -Text 'Cancel'
    $cancel.DialogResult = 'Cancel'
    $prefForm.AcceptButton = $save
    $prefForm.CancelButton = $cancel
    $script:WinFormsPreferencesRestart = $false
    $script:WinFormsPowerShell7Ready = $false
    $save.Add_Click({
        $mode = if ($modeGui.Checked) { 'GUI' } elseif ($modeCli.Checked) { 'CLI' } else { 'Prompt' }
        $theme = if ($classic.Checked) { 'Classic' } else { 'Modern' }
        $prefRepository = Resolve-GuiUpdateRepository -Text $prefSourceBox.Text -Current $prefCurrent.UpdateRepository
        if (-not $prefRepository) { [void]$prefSourceBox.Focus(); return }
        try { $script:WinFormsPreferencesRestart = Save-GuiPreferences -Changes @{ PreferredMode = $mode; Theme = $theme; FluentStyle = $fluentCheck.Checked; AutoRefresh = $autoRefresh.Checked; HideAddresses = $prefHide.Checked; UpdateRepository = $prefRepository } }
        catch { [void](Show-GuiMessage -Icon Error -Title 'Preferences' -Message "The preferences could not be saved: $($_.Exception.Message)"); return }
        # PowerShell 7 was just installed: restart to move to the Windows 11 style.
        if ($script:WinFormsPowerShell7Ready -and $modern.Checked -and $fluentCheck.Checked) { $script:WinFormsPreferencesRestart = $true }
        $prefForm.DialogResult = 'OK'
    })
    [void]$modePrompt
    $prefForm.Controls.Add($prefLayout)
    $prefForm.Controls.Add((New-WinFormsButtonBar -Buttons @($cancel, $save)))
    Set-WinFormsDialogFit -Form $prefForm
    try { [void](Show-WinFormsDialog -Form $prefForm) } finally { $prefForm.Dispose() }
    return $script:WinFormsPreferencesRestart
}

function Show-WinFormsPrivacyDialog {
    $form = New-WinFormsDialog -Title 'Privacy and data' -Width 520 -Height 400
    $layout = New-Object System.Windows.Forms.FlowLayoutPanel
    $layout.FlowDirection = 'TopDown'
    $layout.WrapContents = $false
    $layout.AutoSize = $true
    $layout.Dock = 'Top'
    $layout.Padding = New-Object System.Windows.Forms.Padding(16, 12, 16, 4)
    $privLogging = New-Object System.Windows.Forms.CheckBox
    $privLogging.Text = 'Keep a log (IP addresses are masked)'
    $privLogging.AutoSize = $true
    $privLogging.Checked = [bool]$script:LoggingConsent
    [void]$layout.Controls.Add($privLogging)
    [void]$layout.Controls.Add((New-WinFormsLabel -Text (Get-GuiPrivacySummary) -Muted -Width 480))
    $privButtons = New-Object System.Windows.Forms.FlowLayoutPanel
    $privButtons.AutoSize = $true
    $privButtons.Margin = New-Object System.Windows.Forms.Padding(0, 10, 0, 0)
    $make = { param($Text, $Action) $button = New-WinFormsButton -Text $Text; $button.Margin = New-Object System.Windows.Forms.Padding(0, 0, 6, 6); $button.Add_Click($Action); [void]$privButtons.Controls.Add($button) }
    & $make 'Open log' { Open-GuiLogFile }
    & $make 'Open data folder' { Open-GuiDataFolder }
    & $make 'Export my data...' { Invoke-GuiExportData }
    & $make 'Delete logs...' { if (Invoke-GuiDeleteLogs) { $privLogging.Checked = $false } }
    & $make 'Delete all local data...' { if (Invoke-GuiDeleteAllData) { $privLogging.Checked = $false } }
    $privButtons.MaximumSize = New-Object System.Drawing.Size(490, 0)
    [void]$layout.Controls.Add($privButtons)
    $privLogging.Add_Click({
        Set-LoggingConsent -Enabled $privLogging.Checked
        Set-GuiStatus -Message $(if ($privLogging.Checked) { 'Logging is on.' } else { 'Logging is off.' })
    })
    $close = New-WinFormsButton -Text 'Close'
    $close.DialogResult = 'Cancel'
    $form.CancelButton = $close
    $form.Controls.Add($layout)
    $form.Controls.Add((New-WinFormsButtonBar -Buttons @($close)))
    Set-WinFormsDialogFit -Form $form
    try { [void](Show-WinFormsDialog -Form $form) } finally { $form.Dispose() }
}

function Show-WinFormsInputDialog {
    <# .SYNOPSIS
        Asks for one line of text. Returns it, or $null when cancelled.
    #>
    param ([string]$Title, [string]$Prompt, [string]$Text = '', [string]$OkText = 'OK', [scriptblock]$Validate)
    $entryValidate = $Validate
    $entryForm = New-WinFormsDialog -Title $Title -Width 420 -Height 160
    $entryLayout = New-Object System.Windows.Forms.FlowLayoutPanel
    $entryLayout.FlowDirection = 'TopDown'
    $entryLayout.WrapContents = $false
    $entryLayout.AutoSize = $true
    $entryLayout.Dock = 'Top'
    $entryLayout.Padding = New-Object System.Windows.Forms.Padding(14, 12, 14, 4)
    [void]$entryLayout.Controls.Add((New-WinFormsLabel -Text $Prompt -Width 380))
    $entryBox = New-Object System.Windows.Forms.TextBox
    $entryBox.Width = 380
    $entryBox.Text = $Text
    [void]$entryLayout.Controls.Add($entryBox)
    $entryError = New-WinFormsLabel -Text '' -Width 380
    $entryError.ForeColor = Get-WinFormsKindColor -Kind 'Error'
    [void]$entryLayout.Controls.Add($entryError)
    $entryOk = New-WinFormsButton -Text $OkText
    $cancel = New-WinFormsButton -Text 'Cancel'
    $cancel.DialogResult = 'Cancel'
    $entryForm.AcceptButton = $entryOk
    $entryForm.CancelButton = $cancel
    $script:GuiInputResult = $null
    $entryCheck = {
        $problem = if ($entryValidate) { [string](& $entryValidate $entryBox.Text) } else { '' }
        $entryError.Text = $problem
        $entryOk.Enabled = -not $problem
        return (-not $problem)
    }
    $entryBox.Add_TextChanged({ [void](& $entryCheck) })
    $entryOk.Add_Click({ if (& $entryCheck) { $script:GuiInputResult = $entryBox.Text; $entryForm.DialogResult = 'OK' } })
    $entryForm.Controls.Add($entryLayout)
    $entryForm.Controls.Add((New-WinFormsButtonBar -Buttons @($cancel, $entryOk)))
    Set-WinFormsDialogFit -Form $entryForm
    $entryForm.Add_Shown({ [void]$entryBox.Focus(); $entryBox.SelectAll() })
    try { [void](Show-WinFormsDialog -Form $entryForm) } finally { $entryForm.Dispose() }
    return $script:GuiInputResult
}

function Show-WinFormsFirstRunDialog {
    <#
    .SYNOPSIS
        The first launch setup: logging, how the script starts, the look, the adapter to start with
        and a desktop shortcut. Returns $true when the choices were saved, $false when cancelled.
    #>
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    if (-not $script:WinFormsFont) { $script:WinFormsFont = New-Object System.Drawing.Font('Segoe UI', 9) }
    $fluent = Get-FluentAvailability
    $firstForm = New-WinFormsDialog -Title 'Welcome to Network Configuration' -Width 520 -Height 560
    $firstForm.ShowInTaskbar = $true
    $firstLayout = New-Object System.Windows.Forms.FlowLayoutPanel
    $firstLayout.FlowDirection = 'TopDown'
    $firstLayout.WrapContents = $false
    $firstLayout.AutoSize = $true
    $firstLayout.Dock = 'Top'
    $firstLayout.Padding = New-Object System.Windows.Forms.Padding(16, 14, 16, 4)
    $title = New-WinFormsLabel -Text 'Welcome' -Bold
    $title.Font = New-Object System.Drawing.Font($script:WinFormsFont.FontFamily, ($script:WinFormsFont.Size + 5), [System.Drawing.FontStyle]::Bold)
    [void]$firstLayout.Controls.Add($title)
    [void]$firstLayout.Controls.Add((New-WinFormsLabel -Text 'A few choices to get started. You can change all of them later under Preferences and Privacy.' -Muted -Width 470))
    $newGroup = {
        param($Title)
        $group = New-Object System.Windows.Forms.GroupBox
        $group.Text = $Title
        $group.AutoSize = $true
        $group.AutoSizeMode = 'GrowAndShrink'
        $group.MinimumSize = New-Object System.Drawing.Size(480, 0)
        $group.Margin = New-Object System.Windows.Forms.Padding(0, 10, 0, 0)
        $group.Padding = New-Object System.Windows.Forms.Padding(10, 6, 10, 8)
        $panel = New-Object System.Windows.Forms.FlowLayoutPanel
        $panel.FlowDirection = 'TopDown'
        $panel.WrapContents = $false
        $panel.AutoSize = $true
        $panel.Dock = 'Fill'
        $group.Controls.Add($panel)
        [void]$firstLayout.Controls.Add($group)
        return $panel
    }
    $newRadio = { param($Panel, $Text, $Checked) $radio = New-Object System.Windows.Forms.RadioButton; $radio.Text = $Text; $radio.AutoSize = $true; $radio.Checked = $Checked; [void]$Panel.Controls.Add($radio); return $radio }
    $newCheck = { param($Panel, $Text, $Checked) $box = New-Object System.Windows.Forms.CheckBox; $box.Text = $Text; $box.AutoSize = $true; $box.Checked = $Checked; [void]$Panel.Controls.Add($box); return $box }

    $logging = & $newGroup 'Logging'
    $firstLogging = & $newCheck $logging 'Keep a log on this PC (IP addresses are masked)' $false
    [void]$logging.Controls.Add((New-WinFormsLabel -Text 'A log helps to find out what happened after a change. It stays on this PC. The script works the same without it.' -Muted -Width 440))
    $privacyLink = New-Object System.Windows.Forms.LinkLabel
    $privacyLink.Text = 'What is logged, and what leaves this PC?'
    $privacyLink.AutoSize = $true
    $privacyLink.Add_LinkClicked({ [void](Show-GuiMessage -Title 'Privacy and logging' -Message (Get-GuiPrivacySummary)) })
    [void]$logging.Controls.Add($privacyLink)

    $start = & $newGroup 'When the script starts'
    $firstAsk = & $newRadio $start 'Ask: GUI or CLI' $true
    $firstGui = & $newRadio $start 'Always open this window (GUI)' $false
    $firstCli = & $newRadio $start 'Always open the console menu (CLI)' $false

    $look = & $newGroup 'Look'
    $firstModern = & $newRadio $look 'Modern' $true
    $firstFluent = New-Object System.Windows.Forms.CheckBox
    $firstFluent.Text = 'Windows 11 style (follows light and dark mode)'
    $firstFluent.AutoSize = $true
    # On by default where Windows supports it: without PowerShell 7.5+ the script offers to install
    # it right after this setup, and the standard window opens when the user says no.
    $firstFluent.Checked = [bool]$fluent.Available -or $fluent.Action -in @('Install', 'Upgrade')
    $firstFluent.Margin = New-Object System.Windows.Forms.Padding(20, 2, 0, 0)
    [void]$look.Controls.Add($firstFluent)
    $firstFluentText = if ($fluent.Action -in @('Install', 'Upgrade')) { "$($fluent.Reason) Next you can $(if ($fluent.Action -eq 'Upgrade') { 'update' } else { 'install' }) it, or use the standard window." } else { $fluent.Reason }
    $fluentNote = New-WinFormsLabel -Text $firstFluentText -Muted -Width 420
    $fluentNote.Margin = New-Object System.Windows.Forms.Padding(20, 0, 0, 4)
    [void]$look.Controls.Add($fluentNote)
    $firstClassic = & $newRadio $look 'Classic' $false
    $firstModern.Add_CheckedChanged({ $firstFluent.Enabled = $firstModern.Checked })

    $adapter = & $newGroup 'Adapter to start with'
    $firstAdapters = @(Get-FirstRunAdapterChoices)
    $firstAdapter = New-Object System.Windows.Forms.ComboBox
    $firstAdapter.DropDownStyle = 'DropDownList'
    $firstAdapter.Width = 456
    foreach ($choice in $firstAdapters) { [void]$firstAdapter.Items.Add($choice.Text) }
    if ($firstAdapters.Count) { $firstAdapter.SelectedIndex = 0 }
    else { [void]$firstAdapter.Items.Add('No adapters found'); $firstAdapter.SelectedIndex = 0; $firstAdapter.Enabled = $false }
    [void]$adapter.Controls.Add($firstAdapter)

    $desktop = & $newGroup 'Desktop'
    $firstShortcut = & $newCheck $desktop 'Add a shortcut to the desktop' $false

    $go = New-WinFormsButton -Text 'Get started' -Width 112
    $cancel = New-WinFormsButton -Text 'Cancel'
    $cancel.DialogResult = 'Cancel'
    $firstForm.AcceptButton = $go
    $firstForm.CancelButton = $cancel
    $script:WinFormsFirstRunSaved = $false
    $go.Add_Click({
        $mode = if ($firstGui.Checked) { 'GUI' } elseif ($firstCli.Checked) { 'CLI' } else { 'Prompt' }
        $theme = if ($firstClassic.Checked) { 'Classic' } else { 'Modern' }
        $name = if ($firstAdapters.Count -and $firstAdapter.SelectedIndex -ge 0) { $firstAdapters[$firstAdapter.SelectedIndex].Name } else { $null }
        try {
            $notes = @(Save-FirstRunChoices -Logging $firstLogging.Checked -PreferredMode $mode -Theme $theme -FluentStyle $firstFluent.Checked `
                -InterfaceName $name -DesktopShortcut $firstShortcut.Checked)
        } catch {
            [void](Show-GuiMessage -Icon Error -Title 'Setup' -Message "The choices could not be saved: $($_.Exception.Message)")
            return
        }
        if ($notes.Count) { [void](Show-GuiMessage -Icon Warning -Title 'Setup' -Message ($notes -join "`n")) }
        $script:WinFormsFirstRunSaved = $true
        $firstForm.DialogResult = 'OK'
    })
    [void]$firstAsk
    # The choices scroll on a small screen; the buttons stay visible.
    $firstLayout.Dock = 'None'
    $firstLayout.Location = New-Object System.Drawing.Point(0, 0)
    $scroll = New-Object System.Windows.Forms.Panel
    $scroll.Dock = 'Fill'
    $scroll.AutoScroll = $true
    $scroll.Controls.Add($firstLayout)
    $bar = New-WinFormsButtonBar -Buttons @($cancel, $go)
    $firstForm.Controls.Add($scroll)
    $firstForm.Controls.Add($bar)
    $layoutSize = $firstLayout.GetPreferredSize([System.Drawing.Size]::Empty)
    $barSize = $bar.GetPreferredSize([System.Drawing.Size]::Empty)
    $workArea = [System.Windows.Forms.Screen]::PrimaryScreen.WorkingArea
    $frame = $firstForm.Height - $firstForm.ClientSize.Height
    $height = [Math]::Min($layoutSize.Height + $barSize.Height, $workArea.Height - $frame - 16)
    $width = $layoutSize.Width + $(if ($height -lt $layoutSize.Height + $barSize.Height) { [System.Windows.Forms.SystemInformation]::VerticalScrollBarWidth } else { 0 })
    $firstForm.ClientSize = New-Object System.Drawing.Size([Math]::Max($width, 360), $height)
    $firstForm.Add_Shown({ Complete-StartupSplash; [void](Set-GuiForeground -Handle $firstForm.Handle); [void]$go.Focus() })
    try { [void]$firstForm.ShowDialog() } finally { $firstForm.Dispose() }
    return [bool]$script:WinFormsFirstRunSaved
}

function Show-WinFormsShortcuts {
    <# .SYNOPSIS
        The keyboard shortcuts in a list with a column for the keys, grouped as in the Windows 11 style.
    #>
    if (-not $script:WinFormsFont) { $script:WinFormsFont = New-Object System.Drawing.Font('Segoe UI', 9) }
    $keysForm = New-WinFormsDialog -Title 'Keyboard shortcuts' -Width 460 -Height 680 -Resizable
    $keysList = New-Object System.Windows.Forms.ListView
    $keysList.View = 'Details'
    $keysList.FullRowSelect = $true
    $keysList.HeaderStyle = 'Nonclickable'
    $keysList.Dock = 'Fill'
    [void]$keysList.Columns.Add('Key', 130)
    [void]$keysList.Columns.Add('Action', 290)
    $groups = Get-GuiShortcutList
    foreach ($groupName in $groups.Keys) {
        $keysGroup = New-Object System.Windows.Forms.ListViewGroup($groupName, $groupName)
        [void]$keysList.Groups.Add($keysGroup)
        foreach ($entry in $groups[$groupName]) {
            $keysItem = New-Object System.Windows.Forms.ListViewItem([string]$entry[0], $keysGroup)
            [void]$keysItem.SubItems.Add([string]$entry[1])
            [void]$keysList.Items.Add($keysItem)
        }
    }
    $keysHost = New-Object System.Windows.Forms.Panel
    $keysHost.Dock = 'Fill'
    $keysHost.Padding = New-Object System.Windows.Forms.Padding(12, 12, 12, 0)
    $keysHost.Controls.Add($keysList)
    $keysClose = New-WinFormsButton -Text 'Close'
    $keysClose.DialogResult = 'Cancel'
    $keysForm.AcceptButton = $keysClose
    $keysForm.CancelButton = $keysClose
    $keysForm.Controls.Add($keysHost)
    $keysForm.Controls.Add((New-WinFormsButtonBar -Buttons @($keysClose)))
    $keysForm.Add_Shown({ $keysList.Columns[1].Width = [Math]::Max(200, $keysList.ClientSize.Width - $keysList.Columns[0].Width - 4); if ([System.Windows.Forms.Application]::RenderWithVisualStyles) { Set-ExplorerControlTheme -Control $keysList } })
    try { [void](Show-WinFormsDialog -Form $keysForm) } finally { $keysForm.Dispose() }
}

function Show-WinFormsGUI {
    <#
    .SYNOPSIS
        Shows the standard main window. Returns Closed, SwitchToCli or Restart.
    #>
    param ([string]$Theme = 'Modern')
    $mainTheme = $Theme
    Write-StartupStep -Text 'Building the window'
    Add-Type -AssemblyName System.Windows.Forms, System.Drawing
    $classicLook = $mainTheme -eq 'Classic'
    $script:WinFormsFont = if ($classicLook) { New-Object System.Drawing.Font('Tahoma', 8.25) } else { New-Object System.Drawing.Font('Segoe UI', 9) }
    $script:GuiExitResult = 'Closed'
    $mainPreferences = Get-NetworkPreferences
    $mainState = @{ Rows = $null; Selected = $null; Generation = 0; DetailGeneration = 0; DetailKey = ''; DetailCache = @{}; StatusSummary = 'Ready'; Rendering = $false; Details = $null; LoadError = '' }
    $script:GuiHideAddresses = [bool]$mainPreferences.HideAddresses

    $mainForm = New-Object System.Windows.Forms.Form
    $mainForm.Text = 'Network Configuration'
    $mainForm.Font = $script:WinFormsFont
    $mainForm.AutoScaleMode = [System.Windows.Forms.AutoScaleMode]::Font
    $mainForm.ClientSize = New-Object System.Drawing.Size(1080, 700)
    $mainForm.MinimumSize = New-Object System.Drawing.Size(560, 420)
    $mainForm.StartPosition = 'CenterScreen'
    $mainForm.KeyPreview = $true
    try { $mainForm.Icon = [System.Drawing.Icon]::ExtractAssociatedIcon((Join-Path $env:SystemRoot 'System32\ncpa.cpl')) } catch { Write-Verbose "No icon: $_" }
    $script:WinFormsMainWindow = $mainForm

    # ---- Menu and toolbar ------------------------------------------------------------------
    $menu = New-Object System.Windows.Forms.MenuStrip
    $addMenu = { param($Parent, $Text, $Action, $Keys, $Display)
        $item = New-Object System.Windows.Forms.ToolStripMenuItem($Text)
        if ($Action) { $item.Add_Click($Action) }
        if ($Keys) { $item.ShortcutKeys = $Keys }
        if ($Display) { $item.ShortcutKeyDisplayString = $Display }
        [void]$Parent.DropDownItems.Add($item)
        return $item }
    $fileMenu = New-Object System.Windows.Forms.ToolStripMenuItem('&File')
    $adapterMenu = New-Object System.Windows.Forms.ToolStripMenuItem('&Adapter')
    $viewMenu = New-Object System.Windows.Forms.ToolStripMenuItem('&View')
    $toolsMenu = New-Object System.Windows.Forms.ToolStripMenuItem('&Tools')
    $helpMenu = New-Object System.Windows.Forms.ToolStripMenuItem('&Help')
    [void]$menu.Items.AddRange(@($fileMenu, $adapterMenu, $viewMenu, $toolsMenu, $helpMenu))

    $toolbar = New-Object System.Windows.Forms.ToolStrip
    $toolbar.GripStyle = 'Hidden'
    $toolbar.Padding = New-Object System.Windows.Forms.Padding(6, 2, 6, 2)
    $newToolButton = { param($Text, $Tip) $button = New-Object System.Windows.Forms.ToolStripButton($Text); $button.ToolTipText = $Tip; $button.Margin = New-Object System.Windows.Forms.Padding(0, 1, 4, 2); [void]$toolbar.Items.Add($button); return $button }
    $configureButton = & $newToolButton 'Configure IP' 'Change the IPv4 settings of the selected adapter (Ctrl+E)'
    $configureButton.Font = New-Object System.Drawing.Font($script:WinFormsFont, [System.Drawing.FontStyle]::Bold)
    $dhcpButton = & $newToolButton 'Use DHCP' 'Get IPv4 settings automatically from the network (Ctrl+D)'
    $renewButton = & $newToolButton 'Renew lease' 'Ask the DHCP server for a new lease (Ctrl+R)'
    $testButton = & $newToolButton 'Test connection' 'Test the gateway, DNS and internet connection (Ctrl+T)'
    [void]$toolbar.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    $refreshButton = & $newToolButton 'Refresh' 'Refresh (F5)'
    $connectedOnly = New-Object System.Windows.Forms.ToolStripButton('Connected only')
    $connectedOnly.CheckOnClick = $true
    $connectedOnly.Alignment = 'Right'
    $connectedOnly.ToolTipText = 'Show only connected adapters'
    [void]$toolbar.Items.Add($connectedOnly)

    # ---- Adapter list, details and activity ----------------------------------------------
    $outer = New-Object System.Windows.Forms.SplitContainer
    $outer.Dock = 'Fill'
    $outer.Orientation = 'Horizontal'
    # A new SplitContainer is 150x100; minimum sizes larger than that throw until it has a real size.
    $outer.Size = New-Object System.Drawing.Size(1080, 640)
    $outer.Panel1MinSize = 160
    $outer.Panel2MinSize = 70
    $mainInner = New-Object System.Windows.Forms.SplitContainer
    $mainInner.Dock = 'Fill'
    $mainInner.Size = New-Object System.Drawing.Size(1080, 420)
    $mainInner.Panel1MinSize = 160
    $mainInner.Panel2MinSize = 160
    $outer.Panel1.Controls.Add($mainInner)

    $adapterList = New-Object System.Windows.Forms.ListView
    $adapterList.View = 'Details'
    $adapterList.FullRowSelect = $true
    $adapterList.MultiSelect = $false
    $adapterList.HideSelection = $false
    $adapterList.Dock = 'Fill'
    $adapterList.GridLines = $classicLook
    foreach ($column in @(@('Status', 100), @('Adapter', 150), @('IPv4', 150), @('Mode', 60))) { [void]$adapterList.Columns.Add($column[0], $column[1]) }
    $mainInner.Panel1.Controls.Add($adapterList)

    $mainDetails = New-Object System.Windows.Forms.ListView
    $mainDetails.View = 'Details'
    $mainDetails.FullRowSelect = $true
    $mainDetails.HeaderStyle = 'Nonclickable'
    $mainDetails.Dock = 'Fill'
    $mainDetails.GridLines = $classicLook
    [void]$mainDetails.Columns.Add('Setting', 180)
    [void]$mainDetails.Columns.Add('Value', 420)
    # Value fills the rest, with room for a vertical scroll bar, so no horizontal one appears.
    $mainDetails.Add_Resize({ $mainDetails.Columns[1].Width = [Math]::Max(160, $mainDetails.ClientSize.Width - $mainDetails.Columns[0].Width - [System.Windows.Forms.SystemInformation]::VerticalScrollBarWidth - 4) })
    # A note over an empty list (why it is empty), wrapped instead of cut off by a column.
    $mainNoteBounds = {
        param($List, $Label)
        $top = [int]($List.Font.Height * 1.8) + 8
        $Label.SetBounds(12, $top, [Math]::Max(60, $List.ClientSize.Width - 24), [Math]::Max(40, $List.ClientSize.Height - $top - 8))
    }
    $listNote = New-Object System.Windows.Forms.Label
    $listNote.AutoSize = $false
    $listNote.TextAlign = 'TopCenter'
    $listNote.ForeColor = [System.Drawing.SystemColors]::GrayText
    $listNote.BackColor = [System.Drawing.SystemColors]::Window
    $listNote.Visible = $false
    $adapterList.Controls.Add($listNote)
    $adapterList.Add_Resize({ & $mainNoteBounds $adapterList $listNote })
    $detailsNote = New-Object System.Windows.Forms.Label
    $detailsNote.AutoSize = $false
    $detailsNote.ForeColor = [System.Drawing.SystemColors]::GrayText
    $detailsNote.BackColor = [System.Drawing.SystemColors]::Window
    $detailsNote.Visible = $false
    $mainDetails.Controls.Add($detailsNote)
    $mainDetails.Add_Resize({ & $mainNoteBounds $mainDetails $detailsNote })
    $detailsMenu = New-Object System.Windows.Forms.ContextMenuStrip
    $copyValue = $detailsMenu.Items.Add('Copy value')
    $copyAll = $detailsMenu.Items.Add('Copy all details')
    $mainDetails.ContextMenuStrip = $detailsMenu
    $mainInner.Panel2.Controls.Add($mainDetails)

    $activityHeader = New-Object System.Windows.Forms.Panel
    $activityHeader.Dock = 'Top'
    $activityHeader.Height = 26
    $activityTitle = New-WinFormsLabel -Text 'Activity' -Bold
    $activityTitle.Location = New-Object System.Drawing.Point(4, 5)
    $clearActivity = New-Object System.Windows.Forms.LinkLabel
    $clearActivity.Text = 'Clear'
    $clearActivity.AutoSize = $true
    $clearActivity.Anchor = 'Top, Right'
    $copyActivity = New-Object System.Windows.Forms.LinkLabel
    $copyActivity.Text = 'Copy'
    $copyActivity.AutoSize = $true
    $copyActivity.Anchor = 'Top, Right'
    $activityHeader.Controls.AddRange(@($activityTitle, $clearActivity, $copyActivity))
    $activityHeader.Add_Resize({
        $clearActivity.Location = New-Object System.Drawing.Point(($activityHeader.Width - $clearActivity.Width - 8), 5)
        $copyActivity.Location = New-Object System.Drawing.Point(($clearActivity.Left - $copyActivity.Width - 12), 5)
    })
    $mainActivity = New-Object System.Windows.Forms.RichTextBox
    $mainActivity.ReadOnly = $true
    $mainActivity.BackColor = [System.Drawing.SystemColors]::Window
    $mainActivity.Font = New-Object System.Drawing.Font('Consolas', 9)
    $mainActivity.WordWrap = $false
    $mainActivity.Dock = 'Fill'
    $mainActivity.BorderStyle = if ($classicLook) { 'Fixed3D' } else { 'FixedSingle' }
    $outer.Panel2.Controls.Add($mainActivity)
    $outer.Panel2.Controls.Add($activityHeader)

    $status = New-Object System.Windows.Forms.StatusStrip
    $statusLabel = New-Object System.Windows.Forms.ToolStripStatusLabel('Ready')
    $statusLabel.Spring = $true
    $statusLabel.TextAlign = 'MiddleLeft'
    $busyBar = New-Object System.Windows.Forms.ToolStripProgressBar
    $busyBar.Style = 'Marquee'
    $busyBar.Visible = $false
    $versionLabel = New-Object System.Windows.Forms.ToolStripStatusLabel("v$script:ScriptVersion  |  PowerShell $($PSVersionTable.PSVersion.Major).$($PSVersionTable.PSVersion.Minor)")
    $versionLabel.ForeColor = [System.Drawing.SystemColors]::GrayText
    [void]$status.Items.AddRange(@($statusLabel, $busyBar, $versionLabel))

    $mainForm.Controls.Add($outer)
    $mainForm.Controls.Add($toolbar)
    $mainForm.Controls.Add($menu)
    $mainForm.Controls.Add($status)
    $mainForm.MainMenuStrip = $menu

    # ---- Activity and status sinks --------------------------------------------------------
    $mainActivityEntries = New-Object System.Collections.Generic.List[object]
    $mainRenderActivity = {
        param([object[]]$Entries, [switch]$All)
        if ($All) { $mainActivity.Clear(); $Entries = $mainActivityEntries.ToArray() }
        foreach ($entry in $Entries) {
            $raw = if ($entry.PSObject.Properties['Raw']) { $entry.Raw } else { $entry.Text }
            Add-WinFormsOutputLine -Box $mainActivity -Text (Get-GuiDisplayText -Text $raw) -Kind $entry.Kind -Prefix ("{0}  " -f $entry.Time)
        }
        $mainActivity.SelectionStart = $mainActivity.TextLength
        $mainActivity.ScrollToCaret()
    }
    $script:GuiActivitySink = {
        param($Entries)
        $mainActivityEntries.AddRange([object[]]@($Entries))
        if ($mainActivityEntries.Count -gt 2000) {
            $mainActivityEntries.RemoveRange(0, $mainActivityEntries.Count - 1000)
            & $mainRenderActivity -All
        } else {
            & $mainRenderActivity -Entries @($Entries)
        }
    }
    $mainStatusTimer = New-Object System.Windows.Forms.Timer
    $mainStatusTimer.Add_Tick({ $mainStatusTimer.Stop(); $statusLabel.Text = $mainState.StatusSummary })
    $script:GuiStatusSink = {
        param($Message, $DurationMs)
        $mainStatusTimer.Stop()
        $statusLabel.Text = $Message
        if ($DurationMs -gt 0) { $mainStatusTimer.Interval = [Math]::Max(1, $DurationMs); $mainStatusTimer.Start() }
    }

    # ---- Commands ----------------------------------------------------------------------------
    $menuItems = @{}
    $mainUpdateCommands = {
        $row = $mainState.Selected
        $busy = Test-GuiBusy
        $usable = $row -and $row.State -ne 'Disabled'
        $flags = @{
            Configure = -not $busy -and $usable
            IPv6 = -not $busy -and $usable
            Dhcp = -not $busy -and $usable -and $row.Mode -ne 'DHCP'
            Renew = -not $busy -and $usable -and ($row.Mode -eq 'DHCP' -or $row.IPv6FromDhcp) -and $row.State -eq 'Up'
            Test = -not $busy -and $row -and $row.State -eq 'Up'
            Refresh = -not $busy
            Rename = -not $busy -and [bool]$row
            Traffic = -not $busy -and [bool]$row
        }
        $configureButton.Enabled = $flags.Configure; $dhcpButton.Enabled = $flags.Dhcp; $renewButton.Enabled = $flags.Renew
        $testButton.Enabled = $flags.Test; $refreshButton.Enabled = $flags.Refresh
        foreach ($name in $flags.Keys) { if ($menuItems[$name]) { $menuItems[$name].Enabled = $flags[$name] } }
        $toolsMenu.Enabled = -not $busy
    }
    $script:GuiBusyChanged = {
        param($Busy)
        $busyBar.Visible = $Busy
        $mainForm.UseWaitCursor = $false
        & $mainUpdateCommands
    }

    $mainShowRows = {
        $rows = @($mainState.Rows | Where-Object { $_ })
        $visible = @(if ($connectedOnly.Checked) { $rows | Where-Object { $_.State -eq 'Up' -or ($mainState.Selected -and $_.Name -eq $mainState.Selected.Name) } } else { $rows })
        $mainState.Rendering = $true
        $adapterList.BeginUpdate()
        try {
            $adapterList.Items.Clear()
            foreach ($row in $visible) {
                $item = New-Object System.Windows.Forms.ListViewItem($row.StatusText)
                [void]$item.SubItems.Add($row.Name)
                [void]$item.SubItems.Add((Get-GuiDisplayText -Text $row.Summary))
                [void]$item.SubItems.Add($row.ModeText)
                $item.Tag = $row
                $item.ToolTipText = "$($row.Description)`n$($row.Kind)"
                $kind = if ($row.HasConflict) { 'Error' } elseif ($row.State -eq 'Up' -and $row.IsApipa) { 'Warning' } elseif ($row.State -eq 'Up') { 'Success' } elseif ($row.State -eq 'Disabled') { 'Muted' } else { 'Normal' }
                $item.UseItemStyleForSubItems = $classicLook
                $item.ForeColor = Get-WinFormsKindColor -Kind $kind
                if ($classicLook -and $row.State -ne 'Up') { $item.BackColor = [System.Drawing.SystemColors]::Control }
                [void]$adapterList.Items.Add($item)
                if ($mainState.Selected -and $row.Name -eq $mainState.Selected.Name) { $item.Selected = $true; $item.Focused = $true }
            }
            # Nothing to show: a note says why.
            $empty = Get-GuiEmptyListText -Rows $mainState.Rows -VisibleCount $visible.Count -LoadError $mainState.LoadError
            if ($empty) { $listNote.Text = $empty.List; & $mainNoteBounds $adapterList $listNote }
            $listNote.Visible = [bool]$empty
        } finally {
            $adapterList.EndUpdate()
            $mainState.Rendering = $false
        }
        $adapterList.ShowItemToolTips = $true
        $mainState.StatusSummary = if ($null -eq $mainState.Rows -and $mainState.LoadError) { 'Adapters not read' } else { Get-GuiAdapterSummary -Rows $rows }
        $mainForm.Text = "Network Configuration - $($mainState.StatusSummary)"
        if (-not $mainStatusTimer.Enabled -and -not (Test-GuiBusy)) { $statusLabel.Text = $mainState.StatusSummary }
    }
    $mainRenderDetails = {
        param($Data, [string]$Message)
        $previous = $mainState.Details
        $sameAdapter = $Data -and $previous -and $previous.Row.Name -eq $Data.Row.Name
        $topIndex = if ($sameAdapter -and $mainDetails.TopItem) { $mainDetails.TopItem.Index } else { 0 }
        $mainState.Details = $Data
        $mainDetails.BeginUpdate()
        try {
            $mainDetails.Items.Clear()
            $detailsNote.Visible = -not $Data
            if (-not $Data) {
                $detailsNote.Text = if ($Message) { $Message } else { 'Select an adapter to see its settings.' }
                & $mainNoteBounds $mainDetails $detailsNote
                return
            }
            $bold = New-Object System.Drawing.Font($script:WinFormsFont, [System.Drawing.FontStyle]::Bold)
            $title = New-Object System.Windows.Forms.ListViewItem($Data.Row.Name)
            [void]$title.SubItems.Add($Data.Row.Description)
            $title.Font = $bold
            [void]$mainDetails.Items.Add($title)
            foreach ($section in $Data.Sections) {
                [void]$mainDetails.Items.Add((New-Object System.Windows.Forms.ListViewItem('')))
                $header = New-Object System.Windows.Forms.ListViewItem($section.Title)
                $header.Font = $bold
                $header.ForeColor = Get-WinFormsKindColor -Kind 'Heading'
                [void]$mainDetails.Items.Add($header)
                foreach ($entry in $section.Rows) {
                    $item = New-Object System.Windows.Forms.ListViewItem("    $($entry.Label)")
                    # The full value stays in Tag, for Copy value.
                    $value = $item.SubItems.Add((Get-GuiDisplayText -Text ([string]$entry.Value)))
                    $value.Tag = [string]$entry.Value
                    $item.UseItemStyleForSubItems = $false
                    $value.ForeColor = Get-WinFormsKindColor -Kind $entry.Kind
                    [void]$mainDetails.Items.Add($item)
                }
            }
            if ($Data.Pending) {
                [void]$mainDetails.Items.Add((New-Object System.Windows.Forms.ListViewItem('')))
                $note = New-Object System.Windows.Forms.ListViewItem('Reading the lease, network and traffic details')
                $note.ForeColor = [System.Drawing.SystemColors]::GrayText
                [void]$mainDetails.Items.Add($note)
            }
            # The same adapter again (newer values): keep the scroll position.
            if ($sameAdapter -and $topIndex -gt 0 -and $topIndex -lt $mainDetails.Items.Count) { $mainDetails.TopItem = $mainDetails.Items[$topIndex] }
        } finally { $mainDetails.EndUpdate() }
    }
    # What the list already knows shows at once (or the last full details of this adapter); the
    # rest is read in the background. A newer selection skips reads that are still waiting.
    $mainLoadDetails = {
        param([switch]$Force)
        $row = $mainState.Selected
        if (-not $row) {
            $empty = Get-GuiEmptyListText -Rows $mainState.Rows -LoadError $mainState.LoadError
            & $mainRenderDetails $null $(if ($empty) { $empty.Details } else { '' })
            $mainState.DetailKey = ''
            return
        }
        $key = Get-GuiDetailKey -Row $row
        if (-not $Force -and $key -eq $mainState.DetailKey) { return }
        $mainState.DetailKey = $key
        $mainState.DetailGeneration++
        $generation = $mainState.DetailGeneration
        $cached = $mainState.DetailCache[$row.Name]
        $shown = $mainState.Details
        if ($cached -and $cached.Key -eq $key) { & $mainRenderDetails $cached.Details }
        elseif (-not ($shown -and -not $shown.Pending -and $shown.Row.Name -eq $row.Name -and (Get-GuiDetailKey -Row $shown.Row) -eq $key)) {
            & $mainRenderDetails (ConvertTo-GuiAdapterDetails -Row $row -Pending)
        }
        # GetNewClosure copies only this scope's variables, so $mainState gets a local name first;
        # without it the check saw no state and skipped every read.
        $detailState = $mainState
        $stale = { $generation -ne $detailState.DetailGeneration }.GetNewClosure()
        try {
            $data = Invoke-GuiRunner -Background -Skip $stale -ArgumentList @($row.Name, $row) -ScriptBlock {
                param($Name, $Row) Get-GuiAdapterDetails -InterfaceName $Name -Row $Row } | Select-Object -Last 1
        } catch {
            if ($generation -eq $mainState.DetailGeneration -and -not $mainForm.IsDisposed) { & $mainRenderDetails $null "The details could not be read: $($_.Exception.Message)"; $mainState.DetailKey = '' }
            return
        }
        if ($generation -ne $mainState.DetailGeneration -or -not $data -or $mainForm.IsDisposed) { return }
        $mainState.DetailCache[$row.Name] = @{ Key = $key; Details = $data }
        & $mainRenderDetails $data
    }
    $mainRefresh = {
        param([switch]$Quiet, [switch]$ForceDetails)
        # An automatic refresh is quiet: the buttons stay as they are, so nothing flickers.
        if ($Quiet -and $mainState.Refreshing) { return }
        $mainState.Generation++
        $generation = $mainState.Generation
        try {
            $mainState.Refreshing = $true
            $rows = @(Invoke-GuiRunner -Background:$Quiet -TimeoutSeconds 30 -ScriptBlock { Get-GuiAdapterSnapshot })
        } catch {
            $reason = $_.Exception.Message
            if (-not $Quiet) { Set-GuiStatus -Message "The adapters could not be read: $reason" -DurationMs 8000 }
            Write-LogMessage -Message "Adapter refresh failed: $reason" -Level "WARN"
            # Report a new failure once, not at every automatic refresh.
            if ($mainState.LoadError -ne $reason) { Add-GuiActivity -Text "[ERROR] The network adapters could not be read: $reason" -Kind 'Error' }
            $mainState.LoadError = $reason
            # Never read: the list and details say why, instead of staying empty.
            if ($null -eq $mainState.Rows -and -not $mainForm.IsDisposed) { & $mainShowRows; & $mainUpdateCommands; & $mainLoadDetails -Force }
            return
        } finally { $mainState.Refreshing = $false }
        if ($generation -ne $mainState.Generation -or $mainForm.IsDisposed) { return }
        if ($mainState.LoadError) { Add-GuiActivity -Text 'The network adapters were read again.' -Kind 'Success' }
        $mainState.LoadError = ''
        if ($null -ne $mainState.Rows) {
            foreach ($change in @(Compare-GuiAdapterRows -Previous $mainState.Rows -Current $rows)) {
                Add-GuiActivity -Text $change.Text -Kind $change.Kind
                Write-LogMessage -Message "Change detected: $($change.Text)" -Level "INFO"
            }
        }
        $mainState.Rows = $rows
        if ($mainState.Selected) {
            $match = @($rows | Where-Object { $_.Name -eq $mainState.Selected.Name })
            $mainState.Selected = if ($match.Count) { $match[0] } else { $null }
        }
        if (-not $mainState.Selected -and $rows.Count) {
            $saved = Get-SavedInterface
            $match = @($rows | Where-Object { $_.Name -eq $saved })
            $mainState.Selected = if ($match.Count) { $match[0] } else { @(@($rows | Where-Object { $_.State -eq 'Up' }) + @($rows))[0] }
        }
        & $mainShowRows
        & $mainUpdateCommands
        & $mainLoadDetails -Force:$ForceDetails
    }
    $mainAfterChange = { & $mainRefresh -ForceDetails }
    $mainRunAction = {
        param([scriptblock]$Action)
        if (Test-GuiBusy) { Set-GuiStatus -Message 'Wait until the current task finishes.'; return }
        try { & $Action }
        catch {
            Write-LogMessage -Message "Window action failed: $($_.Exception.Message)" -Level "ERROR"
            Add-GuiActivity -Text "[ERROR] $($_.Exception.Message)" -Kind 'Error'
            [void](Show-GuiMessage -Icon Error -Title 'Something went wrong' -Message $_.Exception.Message)
        }
        # The adapter disappeared before the action: show the list as it is now.
        if ($script:GuiAdapterGone -and -not $mainForm.IsDisposed) { $script:GuiAdapterGone = $false; & $mainRefresh -ForceDetails }
        if (-not $mainForm.IsDisposed) { & $mainUpdateCommands }
    }
    # An action on the selected adapter runs only while that adapter is still there.
    $mainAdapterAction = {
        param([scriptblock]$AdapterAction)
        # A name of its own: inside mainRunAction, $Action is the block below.
        $adapterWork = $AdapterAction
        & $mainRunAction { if (Test-GuiAdapterPresent -Row $mainState.Selected) { & $adapterWork } }
    }
    $doConfigure = { & $mainAdapterAction { if ($mainState.Selected) { [void](Invoke-GuiConfigureAdapter -Row $mainState.Selected); & $mainAfterChange } } }
    $doDhcp = { & $mainAdapterAction { if ($mainState.Selected -and (Invoke-GuiEnableDhcp -Row $mainState.Selected)) { & $mainAfterChange } } }
    $doIPv6 = { & $mainAdapterAction { if ($mainState.Selected) { [void](Invoke-GuiIPv6Settings -Row $mainState.Selected); & $mainAfterChange } } }
    $doRenew = { & $mainAdapterAction { if ($mainState.Selected) { [void](Invoke-GuiRenewLease -Row $mainState.Selected); & $mainAfterChange } } }
    $doTest = { & $mainAdapterAction { if ($mainState.Selected -and $mainState.Selected.State -eq 'Up') { [void](Invoke-GuiConnectivityTest -Row $mainState.Selected) } } }
    $doRefresh = { & $mainRunAction { & $mainRefresh -ForceDetails; Set-GuiStatus -Message 'Refreshed.' -DurationMs 2000 } }
    $doProfiles = { & $mainRunAction {
        if ($null -ne (Invoke-GuiProfiles -Rows $mainState.Rows -Selected $mainState.Selected -Theme $mainTheme)) { & $mainAfterChange }
    } }
    $doPreferences = { & $mainRunAction {
        if (Show-WinFormsPreferencesDialog) {
            $answer = Show-GuiMessage -Title 'Restart the window?' -Icon Question -Buttons YesNo -YesText 'Restart now' -NoText 'Later' -Message 'The new look is used after the window restarts.'
            if ($answer -eq 'Yes') { $script:GuiExitResult = 'Restart'; $mainForm.Close() }
        }
        $mainSaved = Get-NetworkPreferences
        if ($mainSaved.AutoRefresh) { $mainWatchTimer.Start() } else { $mainWatchTimer.Stop() }
        if ([bool]$mainSaved.HideAddresses -ne [bool]$script:GuiHideAddresses) { & $doToggleHide }
    } }
    $doSwitchCli = { if (-not (Test-GuiBusy)) { $script:GuiExitResult = 'SwitchToCli'; $mainForm.Close() } }
    $doRename = { & $mainAdapterAction { if ($mainState.Selected -and (Invoke-GuiRenameAdapter -Row $mainState.Selected)) { $mainState.Selected = $null; & $mainAfterChange } } }
    # Hide addresses: for screen sharing and screenshots. Copy still gives the full values.
    $doToggleHide = {
        Set-GuiHideAddresses -Hidden (-not $script:GuiHideAddresses)
        $hideItem.Checked = $script:GuiHideAddresses
        & $mainShowRows
        & $mainRenderDetails $mainState.Details
        & $mainRenderActivity -All
    }

    $configureButton.Add_Click($doConfigure)
    $dhcpButton.Add_Click($doDhcp)
    $renewButton.Add_Click($doRenew)
    $testButton.Add_Click($doTest)
    $refreshButton.Add_Click($doRefresh)
    $connectedOnly.Add_Click({ & $mainShowRows })

    [void](& $addMenu $fileMenu 'IP &profiles...' $doProfiles ([System.Windows.Forms.Keys]'Control, P'))
    [void](& $addMenu $fileMenu 'Export &adapters...' { & $mainRunAction { Invoke-GuiExportAdapters } } ([System.Windows.Forms.Keys]'Control, S'))
    [void](& $addMenu $fileMenu '&Preferences...' $doPreferences $null 'Ctrl+,')
    $shortcutItem = & $addMenu $fileMenu 'Add desktop &shortcut' { Set-GuiStatus -Message (Invoke-DesktopShortcutAction) -DurationMs 5000 }
    $fileMenu.Add_DropDownOpening({ $shortcutItem.Text = (Get-DesktopShortcutAction -State (Get-DesktopShortcutStatus)).Label })
    [void]$fileMenu.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    [void](& $addMenu $fileMenu 'Switch to the &console menu' $doSwitchCli ([System.Windows.Forms.Keys]'Control, L'))
    [void](& $addMenu $fileMenu 'E&xit' { $mainForm.Close() })
    $menuItems.Configure = & $addMenu $adapterMenu '&Configure IP...' $doConfigure ([System.Windows.Forms.Keys]'Control, E')
    $menuItems.IPv6 = & $addMenu $adapterMenu 'IPv&6 settings...' $doIPv6 ([System.Windows.Forms.Keys]'Control, D6') 'Ctrl+6'
    $menuItems.Dhcp = & $addMenu $adapterMenu 'Use &DHCP' $doDhcp ([System.Windows.Forms.Keys]'Control, D')
    $menuItems.Renew = & $addMenu $adapterMenu '&Renew lease' $doRenew ([System.Windows.Forms.Keys]'Control, R')
    $menuItems.Test = & $addMenu $adapterMenu '&Test connection' $doTest ([System.Windows.Forms.Keys]'Control, T')
    [void]$adapterMenu.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    $menuItems.Refresh = & $addMenu $adapterMenu 'Re&fresh' $doRefresh ([System.Windows.Forms.Keys]'F5')
    [void]$adapterMenu.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    $menuItems.Rename = & $addMenu $adapterMenu 'Re&name...' $doRename ([System.Windows.Forms.Keys]'F2')
    [void](& $addMenu $adapterMenu 'Open &Network Connections' { Open-GuiNetworkConnections })
    $hideItem = & $addMenu $viewMenu '&Hide addresses' $doToggleHide ([System.Windows.Forms.Keys]'Control, H')
    $hideItem.Checked = $script:GuiHideAddresses
    $connectedItem = & $addMenu $viewMenu '&Connected adapters only' { $connectedOnly.Checked = -not $connectedOnly.Checked; & $mainShowRows }
    $viewMenu.Add_DropDownOpening({ $connectedItem.Checked = $connectedOnly.Checked })
    $menuItems.Traffic = & $addMenu $toolsMenu '&Traffic monitor' { & $mainRunAction { if ($mainState.Selected) { Show-GuiTrafficMonitor -Row $mainState.Selected } } } ([System.Windows.Forms.Keys]'Control, M')
    [void]$toolsMenu.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    foreach ($tool in @(Get-GuiToolDefinitions)) {
        $item = & $addMenu $toolsMenu (Get-GuiToolMenuText -Tool $tool) $null
        $item.Tag = $tool
        $item.Add_Click({ param($itemSender) $chosen = $itemSender.Tag; & $mainRunAction {
            if ($chosen.Direct) { Invoke-GuiDirectTool -Tool $chosen -Row $mainState.Selected } else { Show-WinFormsToolDialog -Tool $chosen -Row $mainState.Selected } } })
    }
    [void](& $addMenu $helpMenu '&Documentation' { Show-GuiDocumentation })
    [void](& $addMenu $helpMenu '&Keyboard shortcuts' { Show-WinFormsShortcuts } ([System.Windows.Forms.Keys]'F1'))
    [void](& $addMenu $helpMenu '&Privacy and data...' { & $mainRunAction { Show-WinFormsPrivacyDialog } })
    [void](& $addMenu $helpMenu 'Check for &updates' { & $mainRunAction { if ((Invoke-GuiCheckUpdates) -eq 'Restart') { $script:GuiExitResult = 'Restart'; $mainForm.Close() } } })
    [void]$helpMenu.DropDownItems.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    [void](& $addMenu $helpMenu '&About' { Show-GuiAbout })

    $mainForm.Add_KeyDown({
        $keyEvent = $args[1]
        if ($keyEvent.Control -and $keyEvent.KeyCode -eq 'Oemcomma') { $keyEvent.SuppressKeyPress = $true; & $doPreferences }
        elseif ($keyEvent.Control -and $keyEvent.Shift -and $keyEvent.KeyCode -eq 'C') {
            $keyEvent.SuppressKeyPress = $true
            if ($mainState.Selected -and @($mainState.Selected.Addresses).Count) { [void](Set-GuiClipboardText -What 'IPv4 address' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What IPv4)) }
        }
        elseif ($keyEvent.Control -and -not $keyEvent.Shift -and ($keyEvent.KeyCode -eq 'K') -and $toolsMenu.Enabled) { $keyEvent.SuppressKeyPress = $true; $toolsMenu.ShowDropDown() }
    })
    $adapterList.Add_SelectedIndexChanged({
        if ($mainState.Rendering) { return }
        if (-not $adapterList.SelectedItems.Count) {
            # Clicking empty space clears the selection, but commands still act on the current
            # adapter, so select it again once the click is handled.
            if ($mainState.Selected) {
                $adapterList.BeginInvoke([Action]{
                    if ($adapterList.SelectedItems.Count -or -not $mainState.Selected) { return }
                    foreach ($listItem in $adapterList.Items) { if ($listItem.Tag.Name -eq $mainState.Selected.Name) { $listItem.Selected = $true; $listItem.Focused = $true; break } }
                }) | Out-Null
            }
            return
        }
        $row = $adapterList.SelectedItems[0].Tag
        if (-not $row) { return }
        if ($mainState.Selected -and $row.Name -eq $mainState.Selected.Name) { return }
        $mainState.Selected = $row
        try { Save-SelectedInterface -InterfaceName $row.Name } catch { Write-LogMessage -Message "Could not remember the adapter: $($_.Exception.Message)" -Level "DEBUG" }
        & $mainUpdateCommands
        & $mainLoadDetails
    })
    $adapterList.Add_DoubleClick($doConfigure)
    $mainFullValue = { param($SubItem) if ($null -ne $SubItem.Tag) { [string]$SubItem.Tag } else { $SubItem.Text } }
    $copyValue.Add_Click({ if ($mainDetails.SelectedItems.Count) { $item = $mainDetails.SelectedItems[0]; $text = if ($item.SubItems.Count -gt 1) { & $mainFullValue $item.SubItems[1] } else { $item.Text }; [void](Set-GuiClipboardText -What 'Value' -Text $text) } })
    $copyAll.Add_Click({
        $text = @($mainDetails.Items | ForEach-Object { if ($_.SubItems.Count -gt 1) { "$($_.Text.Trim()): $(& $mainFullValue $_.SubItems[1])" } else { $_.Text } }) -join [Environment]::NewLine
        if ($text.Trim()) { [void](Set-GuiClipboardText -What 'Details' -Text $text) }
    })
    $detailsMenu.Add_Opening({ $copyValue.Enabled = $mainDetails.SelectedItems.Count -gt 0 -and $mainDetails.SelectedItems[0].SubItems.Count -gt 1 })

    # Activity: copy the selected lines (or the line with the cursor) with full addresses, or all.
    $mainClearActivity = { $mainActivityEntries.Clear(); $mainActivity.Clear() }
    $mainCopyActivityAll = { if ($mainActivityEntries.Count) { [void](Set-GuiClipboardText -What 'Activity' -Text (@($mainActivityEntries | ForEach-Object { "$($_.Time)  $($_.Raw)" }) -join [Environment]::NewLine)) } }
    $mainCopyActivityLines = {
        if (-not $mainActivityEntries.Count) { return }
        $first = $mainActivity.GetLineFromCharIndex($mainActivity.SelectionStart)
        $last = $mainActivity.GetLineFromCharIndex($mainActivity.SelectionStart + [Math]::Max(0, $mainActivity.SelectionLength - 1))
        $first = [Math]::Min($first, $mainActivityEntries.Count - 1); $last = [Math]::Min([Math]::Max($first, $last), $mainActivityEntries.Count - 1)
        $chosen = @($mainActivityEntries.GetRange($first, $last - $first + 1))
        [void](Set-GuiClipboardText -What $(if ($chosen.Count -eq 1) { 'Line' } else { 'Lines' }) -Text (@($chosen | ForEach-Object { "$($_.Time)  $($_.Raw)" }) -join [Environment]::NewLine))
    }
    $clearActivity.Add_LinkClicked($mainClearActivity)
    $copyActivity.Add_LinkClicked($mainCopyActivityAll)
    $activityMenu = New-Object System.Windows.Forms.ContextMenuStrip
    $activityCopy = $activityMenu.Items.Add('Copy line')
    $activityCopy.ShortcutKeyDisplayString = 'Ctrl+C'
    $activityCopy.Add_Click($mainCopyActivityLines)
    [void]$activityMenu.Items.Add('Copy all').Add_Click($mainCopyActivityAll)
    [void]$activityMenu.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    [void]$activityMenu.Items.Add('Clear').Add_Click($mainClearActivity)
    $activityMenu.Add_Opening({ $activityCopy.Text = $(if ($mainActivity.SelectionLength -gt 0 -and $mainActivity.SelectedText.Contains("`n")) { 'Copy lines' } else { 'Copy line' }) })
    $mainActivity.ContextMenuStrip = $activityMenu
    $mainActivity.Add_KeyDown({
        $keyEvent = $args[1]
        if ($keyEvent.Control -and $keyEvent.KeyCode -eq 'C') { $keyEvent.SuppressKeyPress = $true; & $mainCopyActivityLines }
    })

    # Adapter list: the commands, rename and copy for the adapter that was right-clicked.
    $adapterContext = New-Object System.Windows.Forms.ContextMenuStrip
    $newContextItem = { param($Text, $Action, $Keys) $entry = New-Object System.Windows.Forms.ToolStripMenuItem($Text); if ($Action) { $entry.Add_Click($Action) }; if ($Keys) { $entry.ShortcutKeyDisplayString = $Keys }; [void]$adapterContext.Items.Add($entry); return $entry }
    $contextItems = @{}
    $contextItems.Configure = & $newContextItem 'Configure IP...' $doConfigure 'Ctrl+E'
    $contextItems.IPv6 = & $newContextItem 'IPv6 settings...' $doIPv6 'Ctrl+6'
    $contextItems.Dhcp = & $newContextItem 'Use DHCP' $doDhcp 'Ctrl+D'
    $contextItems.Renew = & $newContextItem 'Renew lease' $doRenew 'Ctrl+R'
    $contextItems.Test = & $newContextItem 'Test connection' $doTest 'Ctrl+T'
    $contextItems.Traffic = & $newContextItem 'Traffic monitor' { & $mainRunAction { Show-GuiTrafficMonitor -Row $mainState.Selected } } 'Ctrl+M'
    [void]$adapterContext.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    $contextItems.Rename = & $newContextItem 'Rename...' $doRename 'F2'
    [void]$adapterContext.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    $contextItems.CopyIp = & $newContextItem 'Copy IPv4 address' $null 'Ctrl+Shift+C'
    $contextItems.CopyIp.Add_Click({ if ($mainState.Selected) { [void](Set-GuiClipboardText -What 'IPv4 address' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What IPv4)) } })
    $contextItems.CopyIPv6 = & $newContextItem 'Copy IPv6 address' { if ($mainState.Selected) { [void](Set-GuiClipboardText -What 'IPv6 address' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What IPv6)) } }
    $contextItems.CopyMac = & $newContextItem 'Copy MAC address' { if ($mainState.Selected) { [void](Set-GuiClipboardText -What 'MAC address' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What MAC)) } }
    $contextItems.CopyName = & $newContextItem 'Copy name' { if ($mainState.Selected) { [void](Set-GuiClipboardText -What 'Name' -Text (Get-GuiAdapterCopyText -Row $mainState.Selected -What Name)) } }
    [void]$adapterContext.Items.Add((New-Object System.Windows.Forms.ToolStripSeparator))
    [void](& $newContextItem 'Open Network Connections' { Open-GuiNetworkConnections })
    $adapterContext.Add_Opening({
        $row = $mainState.Selected
        $contextItems.Configure.Enabled = $configureButton.Enabled
        $contextItems.IPv6.Enabled = $configureButton.Enabled
        $contextItems.CopyIPv6.Enabled = $row -and @($row.IPv6Addresses).Count -gt 0
        $contextItems.Dhcp.Enabled = $dhcpButton.Enabled
        $contextItems.Renew.Enabled = $renewButton.Enabled
        $contextItems.Test.Enabled = $testButton.Enabled
        $contextItems.Rename.Enabled = $row -and -not (Test-GuiBusy)
        $contextItems.Traffic.Enabled = $row -and -not (Test-GuiBusy)
        $contextItems.CopyIp.Enabled = $row -and @($row.Addresses).Count -gt 0
        $contextItems.CopyMac.Enabled = $row -and [bool]$row.MacAddress
        $contextItems.CopyName.Enabled = [bool]$row
    })
    $adapterList.ContextMenuStrip = $adapterContext

    $mainWatchTimer = New-Object System.Windows.Forms.Timer
    $mainWatchTimer.Interval = 5000
    $mainWatchTimer.Add_Tick({ if (-not (Test-GuiBusy) -and $mainForm.Visible -and $mainForm.WindowState -ne 'Minimized') { & $mainRefresh -Quiet } })

    $mainForm.Add_FormClosing({
        $closingEvent = $args[1];
        if (Test-GuiBusy) {
            $closingEvent.Cancel = $true
            $script:GuiExitResult = 'Closed'
            Set-GuiStatus -Message 'Wait until the current task finishes, then close the window.' -DurationMs 6000
            return
        }
        $mainWatchTimer.Stop()
        $mainStatusTimer.Stop()
    })
    # ---- Smaller screens --------------------------------------------------------------------
    # The window fits the work area of its screen; when narrow, the details move below the list.
    $mainSetSplit = {
        param($Split, [int]$Distance)
        $size = if ($Split.Orientation -eq 'Vertical') { $Split.Width } else { $Split.Height }
        $maximum = $size - $Split.Panel2MinSize - $Split.SplitterWidth
        if ($maximum -ge $Split.Panel1MinSize) { $Split.SplitterDistance = [Math]::Max($Split.Panel1MinSize, [Math]::Min($Distance, $maximum)) }
    }
    $mainUpdateLayout = {
        if ($mainForm.WindowState -eq 'Minimized' -or $mainForm.ClientSize.Width -le 0) { return }
        $stacked = $mainForm.ClientSize.Width -lt 760
        $orientation = if ($stacked) { 'Horizontal' } else { 'Vertical' }
        if ($mainInner.Orientation -ne $orientation) {
            try {
                $mainInner.Orientation = $orientation
                $distance = if ($stacked) { [int]($mainInner.Height * 0.42) } else { [int]($mainInner.Width * 0.45) }
                & $mainSetSplit $mainInner $distance
            } catch { Write-LogMessage -Message "Layout change failed: $($_.Exception.Message)" -Level "DEBUG" }
        }
    }
    $mainForm.Add_Load({
        $workArea = [System.Windows.Forms.Screen]::FromControl($mainForm).WorkingArea
        $width = [Math]::Min($mainForm.Width, $workArea.Width - 16)
        $height = [Math]::Min($mainForm.Height, $workArea.Height - 16)
        $mainForm.Size = New-Object System.Drawing.Size($width, $height)
        $mainForm.Location = New-Object System.Drawing.Point(($workArea.X + [int](($workArea.Width - $width) / 2)), ($workArea.Y + [int](($workArea.Height - $height) / 2)))
    })
    $mainForm.Add_Resize({ & $mainUpdateLayout })
    $mainForm.Add_Shown({
        & $mainSetSplit $outer ($outer.Height - [Math]::Max(90, [Math]::Min(210, [int]($outer.Height * 0.3))))
        & $mainSetSplit $mainInner 470
        & $mainUpdateLayout
        if (-not $classicLook) { Set-ExplorerControlTheme -Control $adapterList; Set-ExplorerControlTheme -Control $mainDetails }
        $adapterList.Columns[2].Width = [Math]::Max(120, $mainInner.Panel1.ClientSize.Width - 330)
        & $mainRenderDetails $null 'Reading the network adapters'
        Complete-StartupSplash
        if (-not (Set-GuiForeground -Handle $mainForm.Handle)) { $mainForm.Activate() }
        Set-GuiStatus -Message 'Reading the network adapters' -DurationMs 0
        & $mainRefresh -ForceDetails
        Set-GuiStatus -Message $mainState.StatusSummary -DurationMs 1
        if ($mainPreferences.AutoRefresh) { $mainWatchTimer.Start() }
        Add-GuiActivity -Text "Network Configuration $script:ScriptVersion started. Logging is $(if ($script:LoggingConsent) { 'on' } else { 'off' })." -Kind 'Muted'
    })

    Write-LogMessage -Message "Entering window mode ($mainTheme)" -Level "INFO"
    Write-StartupStep -Text 'Drawing the window'
    try { [void]$mainForm.ShowDialog() }
    finally {
        $mainWatchTimer.Dispose()
        $mainStatusTimer.Dispose()
        $mainForm.Dispose()
        $script:WinFormsMainWindow = $null
        $script:GuiActivitySink = $null
        $script:GuiStatusSink = $null
        $script:GuiBusyChanged = $null
    }
    return $script:GuiExitResult
}

#endregion

#region Entry point

# Everything above only defines functions; startup runs from here.

# The window's background runner loads this file for its functions only.
if ($script:LibraryMode) { return }

# Open the window or the console menu: -StartupMode, then the saved preference, then ask.
$startMode = if ($StartupMode) { $StartupMode } else { (Get-NetworkPreferences).PreferredMode }
# The desktop shortcut starts the script without a console window. Only the window can run like
# that: the startup question and the console menu open in a console window of their own.
if ($NoConsole -and $startMode -ne 'GUI') {
    Start-NetworkConsoleWindow -StartupMode $(if ($startMode -eq 'CLI') { 'CLI' } else { '' })
    return
}
if ($startMode -eq 'Prompt') { $startMode = Read-StartupMode }
if ($startMode -eq 'GUI') {
    $guiResult = Start-GuiMode -NoHostSwitch:$NoHostSwitch
    if ($guiResult -in @('Closed', 'Relaunched')) { return }
    if ($NoConsole) { Start-NetworkConsoleWindow -StartupMode CLI; return }
}

# The first launch setup (the window has its own), then the logging choice for earlier users.
if (Test-NetworkFirstRun) { Invoke-FirstRunConsole }
Get-GDPRConsent

if (-not $script:HousekeepingDone) {
    Invoke-StartupHousekeeping
    $script:HousekeepingDone = $true
}
Write-LogMessage -Message "Script initialized." -Level "INFO"

# Load and verify the saved adapter
$interfaceName = Get-SavedInterface
if ($interfaceName) {
    $host.UI.RawUI.WindowTitle = "Network Configuration - $interfaceName"
    
    # Show what's actually happening during initialization
    Write-Host "Initializing Network Configuration" -ForegroundColor Cyan
    
    # Step 1: Verify saved interface
    Write-Host -NoNewline "  [...] Verifying saved interface '$interfaceName'" -ForegroundColor Gray
    Start-Sleep -Milliseconds 150
    try {
        $null = Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($interfaceName)) -ErrorAction Stop
        Write-Host "`r  [OK] Verifying saved interface '$interfaceName'                    " -ForegroundColor Green
        Write-LogMessage -Message "Interface '$interfaceName' verified successfully" -Level "INFO"
        
        # Step 2: Check interface status
        Write-Host -NoNewline "  [...] Checking interface status" -ForegroundColor Gray
        Start-Sleep -Milliseconds 150
        $adapterStatus = (Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($interfaceName))).Status
        Write-Host "`r  [OK] Checking interface status ($adapterStatus)                    " -ForegroundColor Green
        
        # Step 3: Load IP configuration
        Write-Host -NoNewline "  [...] Loading IP configuration" -ForegroundColor Gray
        Start-Sleep -Milliseconds 150
        $null = Get-NetIPAddress -InterfaceAlias $interfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue
        Write-Host "`r  [OK] Loading IP configuration                    " -ForegroundColor Green
        
    } catch {
        Write-Host "`r  [FAIL] Verifying saved interface '$interfaceName'                    " -ForegroundColor Red
        Write-Host "         Previously selected interface no longer exists." -ForegroundColor Yellow
        Write-Host "         Please select a new interface using option 6." -ForegroundColor Yellow
        Write-LogMessage -Message "Previously selected interface '$interfaceName' no longer exists: $_" -Level "ERROR"
        $interfaceName = $null
    }
} else {
    # Show what's actually happening during first-time setup
    Write-Host "Initializing Network Configuration" -ForegroundColor Cyan
    
    Write-Host -NoNewline "  [...] Detecting network adapters" -ForegroundColor Gray
    Start-Sleep -Milliseconds 150
    $adapters = @()
    $adapterError = $null
    try { $adapters = @(Get-NetAdapter -ErrorAction Stop | Where-Object { $_.Status -ne 'Disabled' }) }
    catch { $adapterError = $_.Exception.Message }
    if ($adapterError) {
        Write-Host "`r  [FAIL] Detecting network adapters: $adapterError" -ForegroundColor Red
        Write-LogMessage -Message "Adapters could not be read at startup: $adapterError" -Level "ERROR"
    } else {
        Write-Host "`r  [OK] Detecting network adapters (Found: $($adapters.Count))                    " -ForegroundColor Green
    }
    
    Write-Host -NoNewline "  [...] Loading configuration environment" -ForegroundColor Gray
    Start-Sleep -Milliseconds 150
    Write-Host "`r  [OK] Loading configuration environment                    " -ForegroundColor Green
    
    Write-Host ""
    if ($adapterError) {
        Write-Host "Windows did not list the network adapters. Option 6 tries again; the tools that need no adapter still work." -ForegroundColor Yellow
    } elseif (-not $adapters.Count) {
        Write-Host "No network adapters found. Check Device Manager for a network card without a driver; option 6 looks again." -ForegroundColor Yellow
    } else {
        Write-Host "No interface configured. Select one using option 6 to get started." -ForegroundColor Yellow
    }
    Write-LogMessage -Message "First time setup detected - no interface configured" -Level "INFO"
}

if (-not $interfaceName) {
    $host.UI.RawUI.WindowTitle = "Network Configuration - No Interface"
}

# Main menu loop
while ($true) {
    Clear-Host

    Show-MainMenu -InterfaceName $interfaceName
    
    $choice = Read-MenuChoice -AllowEscape
    if ($choice -eq [char]27) { continue }  # ESC pressed
    $choice = $choice.ToLower()
    if ([string]::IsNullOrWhiteSpace($choice)) { continue }

    # Block actions that require a valid interface
    $requiresInterface = @("1","2","3","4","5","7","t","m","q","i")
    if ($requiresInterface -contains $choice -and -not $interfaceName) {
        Write-Host "`n[ERROR] No network adapter selected" -ForegroundColor Red
        Write-Host "  Please select an adapter using option 6 first" -ForegroundColor Yellow
        Start-Sleep -Seconds 2
        continue
    }
    # A USB, VPN or virtual adapter can disappear while the menu is open: check before acting on it.
    if ($requiresInterface -contains $choice -and -not (Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($interfaceName)) -ErrorAction SilentlyContinue)) {
        Write-Host "`n[ERROR] The adapter '$interfaceName' is no longer there: unplugged, turned off in Device Manager or removed." -ForegroundColor Red
        Write-Host "  Nothing was changed. Choose another adapter with option 6." -ForegroundColor Yellow
        Write-LogMessage -Message "Menu action skipped: adapter '$interfaceName' is gone" -Level "WARN"
        $interfaceName = $null
        $host.UI.RawUI.WindowTitle = "Network Configuration - No Interface"
        Read-Host "`nPress Enter to continue"
        continue
    }
    # Changes need an adapter name without pattern characters; say so before asking for settings.
    if (@("1","2","q") -contains $choice -and (Get-AdapterNameProblem -Name $interfaceName)) {
        Write-Host "`n[ERROR] $(Get-AdapterNameProblem -Name $interfaceName)" -ForegroundColor Red
        Write-Host "  Rename it under [6] Switch adapter, then N." -ForegroundColor Yellow
        Read-Host "`nPress Enter to continue"
        continue
    }

    switch ($choice) {
        "1" {
            try {
                $consoleAdapter = Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape([string]$interfaceName)) -ErrorAction SilentlyContinue
                if ($consoleAdapter -and (Test-WirelessAdapter -Adapter $consoleAdapter)) {
                    Write-Host "`n[NOTE] $(Get-WifiStaticAddressWarning)" -ForegroundColor Yellow
                }
                $settings = Read-IPConfigurationSettings -InterfaceName $interfaceName
                if ($settings) {
                    $null = Set-StaticIP -InterfaceName $interfaceName `
                                -IPAddress $settings.IPAddress `
                                -SubnetMask $settings.SubnetMask `
                                -Gateway $settings.Gateway `
                                -PrimaryDNS $settings.PrimaryDNS `
                                -SecondaryDNS $settings.SecondaryDNS
                } else {
                    Write-Host "`n[WARN] Configuration cancelled by user" -ForegroundColor Yellow
                }
            } catch {
                Write-Host "Error during static IP configuration: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during static IP configuration: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "2" {
            try {
                if (-not (Confirm-NetworkChange -InterfaceName $interfaceName -Action 'Enabling DHCP')) {
                    Write-Host "`n[WARN] DHCP not enabled" -ForegroundColor Yellow
                    Read-Host "`nPress Enter to continue"
                    continue
                }
                $result = Set-DHCP -InterfaceName $interfaceName
                if (-not $result) {
                    Write-Host "`n[FAIL] DHCP configuration failed" -ForegroundColor Red
                    Write-Host "  Please verify:" -ForegroundColor Yellow
                    Write-Host "    - Network cable is connected (Ethernet)" -ForegroundColor Gray
                    Write-Host "    - Wi-Fi is connected to a network" -ForegroundColor Gray
                    Write-Host "    - Router/DHCP server is functioning" -ForegroundColor Gray
                    Write-Host "    - Check logs for details (L)" -ForegroundColor Gray
                }
            } catch {
                Write-Host "Error during DHCP configuration: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during DHCP configuration: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "3" {
            try {
                Show-IPInfo -InterfaceName $interfaceName
            } catch {
                Write-Host "Error displaying IP information: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error displaying IP information: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "4" {
            try {
                $settings = $null
                if (Read-YesNo -Prompt "Save current static adapter configuration?" -Default $true) {
                    $settings = Get-CurrentIPProfileSettings -InterfaceName $interfaceName
                    if (-not $settings) {
                        if (Read-YesNo -Prompt "Enter profile settings manually instead?" -Default $false) {
                            $settings = Read-IPConfigurationSettings -InterfaceName $interfaceName
                        }
                    }
                } else {
                    $settings = Read-IPConfigurationSettings -InterfaceName $interfaceName
                }

                if ($settings) {
                    Save-StaticIPConfig -IPAddress $settings.IPAddress `
                                        -SubnetMask $settings.SubnetMask `
                                        -Gateway $settings.Gateway `
                                        -PrimaryDNS $settings.PrimaryDNS `
                                        -SecondaryDNS $settings.SecondaryDNS `
                                        -InterfaceName $interfaceName `
                                        -IPv6 $settings
                } else {
                    Write-Host "`n[WARN] Save operation cancelled" -ForegroundColor Yellow
                }
            } catch {
                Write-Host "Error saving static IP configuration: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error saving static IP configuration: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "5" {
            try {
                $config = Get-SavedIPConfig
                if ($config) {
                    Write-Host "Loaded Profile:" -ForegroundColor Green
                    if ($config.Name) {
                        Write-Host "Name: $($config.Name)" -ForegroundColor White
                    }
                    if ($config.Environment) {
                        Write-Host "Group: $($config.Environment)" -ForegroundColor White
                    }
                    if ($config.Description) {
                        Write-Host "Note: $($config.Description)" -ForegroundColor Gray
                    }
                    Write-Host "IP Address: $($config.IPAddress)" -ForegroundColor White
                    Write-Host "Subnet Mask: $($config.SubnetMask)" -ForegroundColor White
                    Write-Host "Gateway: $(if($config.Gateway) { $config.Gateway } else { '(none)' })" -ForegroundColor White
                    Write-Host "Primary DNS: $($config.PrimaryDNS)" -ForegroundColor White
                    Write-Host "Secondary DNS: $(if($config.SecondaryDNS) { $config.SecondaryDNS } else { '(none)' })" -ForegroundColor White
                    if ($config.IPv6Address) {
                        Write-Host "IPv6 Address: $($config.IPv6Address)/$($config.IPv6PrefixLength)" -ForegroundColor White
                        Write-Host "IPv6 Gateway: $(if($config.IPv6Gateway) { $config.IPv6Gateway } else { '(none)' })" -ForegroundColor White
                        $v6DnsText = @($config.IPv6PrimaryDNS, $config.IPv6SecondaryDNS | Where-Object { $_ }) -join ', '
                        Write-Host "IPv6 DNS: $(if ($v6DnsText) { $v6DnsText } else { '(none)' })" -ForegroundColor White
                    }

                    $target = Read-ProfileTargetAdapter -CurrentName $interfaceName -ProfileAdapter $config.InterfaceName
                    $targetProblem = if ($target) { Get-AdapterNameProblem -Name $target } else { $null }
                    if (-not $target) {
                        Write-Host "`n[WARN] Configuration not applied" -ForegroundColor Yellow
                    } elseif ($targetProblem) {
                        Write-Host "`n[ERROR] $targetProblem" -ForegroundColor Red
                        Write-Host "  Rename it under [6] Switch adapter, then N." -ForegroundColor Yellow
                    } else {
                        if ($config.InterfaceName -and $config.InterfaceName -ne $target) {
                            Write-Host "[i] This profile was saved from '$($config.InterfaceName)'; it is applied to '$target'." -ForegroundColor Yellow
                        }
                        if (Read-YesNo -Prompt "Apply this configuration to '$target'?" -Default $false) {
                            $applied = Set-StaticIP -InterfaceName $target `
                                         -IPAddress $config.IPAddress `
                                         -SubnetMask $config.SubnetMask `
                                         -Gateway $config.Gateway `
                                         -PrimaryDNS $config.PrimaryDNS `
                                         -SecondaryDNS $config.SecondaryDNS
                            if ($applied -and $config.IPv6Address) {
                                Write-Host ""
                                $null = Set-StaticIPv6 -InterfaceName $target -IPAddress $config.IPv6Address -PrefixLength $config.IPv6PrefixLength `
                                    -Gateway $config.IPv6Gateway -PrimaryDNS $config.IPv6PrimaryDNS -SecondaryDNS $config.IPv6SecondaryDNS
                            }
                        } else {
                            Write-Host "`n[WARN] Configuration not applied" -ForegroundColor Yellow
                        }
                    }
                }
            } catch {
                Write-Host "Error loading static IP configuration: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error loading static IP configuration: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "7" {
            try {
                Invoke-IPv6Settings -InterfaceName $interfaceName
            } catch {
                Write-Host "Error during IPv6 configuration: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during IPv6 configuration: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "6" {
            try {
                $newInterface = Select-NetworkInterface
                if ($newInterface) {
                    $interfaceName = $newInterface
                    $host.UI.RawUI.WindowTitle = "Network Configuration - $interfaceName"
                    Write-Host "`n[OK] Network adapter switched successfully" -ForegroundColor Green
                    Write-Host "  Active adapter: $interfaceName" -ForegroundColor Cyan
                } else {
                    Write-Host "`n[WARN] No adapter selected - keeping current adapter" -ForegroundColor Yellow
                }
            } catch {
                Write-Host "Error selecting network interface: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error selecting network interface: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "t" {
            try {
                $isQuickTest = Read-YesNo -Prompt "Run quick test?" -Default $false
                
                $result = Test-NetworkConnectivity -InterfaceName $interfaceName -QuickTest $isQuickTest
                if ($result) {
                    Write-Host "`nNetwork connectivity test completed successfully." -ForegroundColor Green
                } else {
                    Write-Host "`nNetwork connectivity issues detected. Check the results above." -ForegroundColor Yellow
                }
            } catch {
                Write-Host "Error during network connectivity test: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during network connectivity test: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "s" {
            try {
                # Subnet Calculator - no interface required
                Invoke-SubnetCalculator
            } catch {
                Write-Host "Error during subnet calculation: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during subnet calculation: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "n" {
            try {
                Invoke-DNSLookup
            } catch {
                Write-Host "Error during DNS lookup: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during DNS lookup: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "r" {
            try {
                Invoke-Traceroute
            } catch {
                Write-Host "Error during traceroute: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during traceroute: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "o" {
            try {
                Invoke-PortCheck
            } catch {
                Write-Host "Error during port check: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during port check: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "a" {
            try {
                Show-ARPTable -InterfaceName $interfaceName
            } catch {
                Write-Host "Error displaying ARP table: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error displaying ARP table: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "m" {
            # Live Interface Monitoring
            Start-LiveInterfaceMonitor -InterfaceName $interfaceName
        }
        "p" {
            # Privacy & Data Management (GDPR)
            Show-GDPRMenu
        }
        "l" {
            # Query current and rotated logs
            try {
                Show-LogViewer
            } catch {
                Write-Host "Error viewing logs: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error viewing logs: $_" -Level "ERROR"
            }
        }
        "u" {
            # Check for updates or change the update source
            Invoke-NetworkScriptUpdateMenu
            Read-Host "`nPress Enter to continue"
        }
        "w" {
            try {
                Invoke-WifiMenu -InterfaceName $interfaceName
            } catch {
                Write-Host "Error in the Wi-Fi menu: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error in the Wi-Fi menu: $_" -Level "ERROR"
                Read-Host "`nPress Enter to continue"
            }
        }
        "e" {
            try {
                Invoke-AdapterExport
            } catch {
                Write-Host "Error exporting adapters: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error exporting adapters: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "v" {
            # MAC Vendor Lookup
            try {
                Invoke-MACVendorLookup
            } catch {
                Write-Host "`nError during MAC vendor lookup: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during MAC vendor lookup: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "q" {
            # Quick DHCP configuration
            if (-not (Confirm-NetworkChange -InterfaceName $interfaceName -Action 'Quick DHCP')) {
                Write-Host "`n[WARN] DHCP not enabled" -ForegroundColor Yellow
                Read-Host "`nPress Enter to continue"
                continue
            }
            Write-Host "`n[>] Enabling DHCP (Quick Mode)" -ForegroundColor Cyan
            try {
                $result = Set-DHCP -InterfaceName $interfaceName -MaxRetries 1
                if ($result) {
                    Write-Host "  [OK] DHCP enabled successfully" -ForegroundColor Green
                } else {
                    Write-Host "  [FAIL] DHCP setup failed" -ForegroundColor Red
                }
            } catch {
                Write-Host "Error during quick DHCP: $_" -ForegroundColor Red
            }
            Read-Host "`nPress Enter to continue"
        }
        "c" {
            # Clear screen
            Clear-Host
            continue
        }
        "d" {
            # DNS flush
            Write-Host "`n[>] Flushing DNS cache" -ForegroundColor Cyan
            try {
                $result = & ipconfig /flushdns 2>&1
                if ($LASTEXITCODE -eq 0) {
                    Write-Host "  [OK] DNS cache flushed successfully" -ForegroundColor Green
                    Write-LogMessage -Message "DNS cache flushed successfully" -Level "INFO"
                } else {
                    Write-Host "  [FAIL] Failed to flush DNS cache" -ForegroundColor Red
                    Write-LogMessage -Message "DNS flush failed: $result" -Level "ERROR"
                }
            } catch {
                Write-Host "Error flushing DNS: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error flushing DNS: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "i" {
            # Interface info
            Write-Host "Interface Information" -ForegroundColor Cyan
            try {
                $adapter = Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($interfaceName)) -ErrorAction Stop
                Write-Host ""
                Write-Host "=== Interface Details ===" -ForegroundColor Yellow
                Write-Host "Name:          $($adapter.Name)" -ForegroundColor White
                Write-Host "Description:   $($adapter.InterfaceDescription)" -ForegroundColor White
                Write-Host "Status:        $($adapter.Status)" -ForegroundColor $(if ($adapter.Status -eq 'Up') { 'Green' } else { 'Red' })
                Write-Host "MAC Address:   $($adapter.MacAddress)" -ForegroundColor White
                Write-Host "Link Speed:    $($adapter.LinkSpeed)" -ForegroundColor White
                Write-Host "Media Type:    $($adapter.MediaType)" -ForegroundColor White
                Write-Host "Interface ID:  $($adapter.InterfaceIndex)" -ForegroundColor White
                Write-Host ""
                Write-LogMessage -Message "Interface info displayed for '$interfaceName'" -Level "INFO"
            } catch {
                Write-Host "Error getting interface info: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error getting interface info: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "g" {
            $guiResult = Start-GuiMode
            if ($guiResult -in @('Closed', 'Relaunched')) { return }
            if ($guiResult -eq 'Unavailable') { Read-Host "`nPress Enter to continue" | Out-Null }
            # The window may have selected another adapter.
            $savedInterface = Get-SavedInterface
            if ($savedInterface -and (Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($savedInterface)) -ErrorAction SilentlyContinue)) {
                $interfaceName = $savedInterface
                $host.UI.RawUI.WindowTitle = "Network Configuration - $interfaceName"
            }
        }
        "0" {
            Write-Host "`n[OK] Exiting Network Configuration Manager" -ForegroundColor Cyan
            Write-Host "  Thank you for using this tool!" -ForegroundColor Gray
            Write-LogMessage "Script exited by user."
            
            # Pause if launched from context menu (Run with PowerShell)
            if ($Host.Name -eq 'ConsoleHost') {
                Read-Host "`nPress Enter to close"
            }
            exit
        }
        default {
            Write-Host "`n[ERROR] Invalid option: '$choice'" -ForegroundColor Red
            Write-Host "  Please select a valid option" -ForegroundColor Yellow
            Start-Sleep -Seconds 2
        }
    }
}
#endregion
