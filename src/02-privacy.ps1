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
