#region Script updates

function Install-ValidatedScriptUpdate {
    param (
        [Parameter(Mandatory=$true)][string]$CurrentScriptPath,
        [Parameter(Mandatory=$true)][string]$Content,
        [Parameter(Mandatory=$true)][string]$BackupPath
    )

    $scriptDirectory = Split-Path -Parent $CurrentScriptPath
    $stagedPath = Join-Path $scriptDirectory (".{0}.{1}.update" -f (Split-Path -Leaf $CurrentScriptPath), [guid]::NewGuid().ToString('N'))
    $replaceBackupPath = Join-Path $scriptDirectory (".{0}.{1}.backup" -f (Split-Path -Leaf $CurrentScriptPath), [guid]::NewGuid().ToString('N'))
    try {
        $utf8NoBom = New-Object System.Text.UTF8Encoding($false)
        [System.IO.File]::WriteAllText($stagedPath, $Content, $utf8NoBom)

        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseFile($stagedPath, [ref]$null, [ref]$parseErrors)
        if ($parseErrors -and $parseErrors.Count -gt 0) {
            throw "Staged update did not pass PowerShell parser validation: $($parseErrors[0].Message)"
        }

        Copy-Item -LiteralPath $CurrentScriptPath -Destination $BackupPath -ErrorAction Stop
        # Both files are in the script directory, so replacement does not expose a partial write.
        [System.IO.File]::Replace($stagedPath, $CurrentScriptPath, $replaceBackupPath)
    } finally {
        if (Test-Path -LiteralPath $stagedPath) {
            Remove-Item -LiteralPath $stagedPath -Force -ErrorAction SilentlyContinue
        }
        if (Test-Path -LiteralPath $replaceBackupPath) {
            Remove-Item -LiteralPath $replaceBackupPath -Force -ErrorAction SilentlyContinue
        }
    }
}

function Update-NetworkScript {
    param (
        [string]$RemoteScriptURL = "https://raw.githubusercontent.com/Dantdmnl/Network_Configuration_Script/refs/heads/main/Network_Configuration.ps1",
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

    Write-Host "Checking for script updates..." -ForegroundColor Yellow
    Write-LogMessage -Message "Checking for script updates..." -Level "INFO"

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
        try {
            [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12
        } catch {
            Write-LogMessage -Message "Could not enable TLS 1.2 for update check: $_" -Level "DEBUG"
        }

        # Fetch the remote script content
        $RemoteScriptContent = Invoke-WebRequest -Uri $RemoteScriptURL -UseBasicParsing -TimeoutSec 15 -ErrorAction Stop
        if (-not $RemoteScriptContent -or -not $RemoteScriptContent.Content) {
            Write-Host "Failed to fetch the remote script. Please check the URL." -ForegroundColor Red
            Write-LogMessage -Message "Failed to fetch the remote script. Please check the URL." -Level "ERROR"
            return
        }

        # Validate the downloaded script parses before offering to replace the local copy
        $tokens = $null
        $parseErrors = $null
        $null = [System.Management.Automation.Language.Parser]::ParseInput($RemoteScriptContent.Content, [ref]$tokens, [ref]$parseErrors)
        if ($parseErrors -and $parseErrors.Count -gt 0) {
            Write-Host "Downloaded update did not pass PowerShell parser validation. Update cancelled." -ForegroundColor Red
            Write-LogMessage -Message "Remote update parser validation failed: $($parseErrors[0].Message)" -Level "CRITICAL"
            return
        }

        # Extract the version line from the remote script
        $versionMatch = [regex]::Match($RemoteScriptContent.Content, '\A# Version: ([0-9]+(?:\.[0-9]+){1,3})\s*(?:\r?\n|$)')
        if (-not $versionMatch.Success) {
            Write-Host "Downloaded script is missing a valid version header. Update cancelled." -ForegroundColor Red
            Write-LogMessage -Message "Remote update is missing a valid version header." -Level "ERROR"
            return
        }
        $RemoteVersion = $versionMatch.Groups[1].Value

        # Compare versions
        try {
            $remoteVer = [version]$RemoteVersion
            $currentVer = [version]$currentVersion
            
            if ($remoteVer -gt $currentVer) {
                Write-Host "An updated version of the script is available (Current: $currentVersion, Remote: $RemoteVersion)." -ForegroundColor Cyan
                Write-LogMessage -Message "An updated version of the script is available (Current: $currentVersion, Remote: $RemoteVersion)." -Level "WARN"

                # Ask the user if they want to update
                if (Read-YesNo -Prompt "Would you like to update to the latest version?" -Default $false) {
                    # Backup the current script in the managed backup folder.
                    $BackupPath = New-ManagedBackupPath -BaseName "script_update" -Extension "ps1"
                    Install-ValidatedScriptUpdate -CurrentScriptPath $CurrentScriptPath -Content $RemoteScriptContent.Content -BackupPath $BackupPath
                    Invoke-BackupRetention -Filter "script_update_*.ps1"
                    Write-Host "A backup of the current script has been saved as $BackupPath." -ForegroundColor Yellow
                    Write-LogMessage -Message "A backup of the current script has been saved as $BackupPath." -Level "INFO"

                    Set-Content -Path $versionFilePath -Value $RemoteVersion
                    Write-Host "The script has been updated successfully to version $RemoteVersion. Rerun the script to apply the update." -ForegroundColor Green
                    Write-LogMessage -Message "The script has been updated successfully to version $RemoteVersion." -Level "INFO"
                } else {
                    Write-Host "The script was not updated." -ForegroundColor Yellow
                    Write-LogMessage -Message "Update skipped by user." -Level "INFO"
                }
            } elseif ($remoteVer -eq $currentVer) {
                Write-Host "The script is up-to-date (Version: $currentVersion)." -ForegroundColor Green
                Write-LogMessage -Message "The script is up-to-date (Version: $currentVersion)." -Level "INFO"
            } else {
                Write-Host "Your version ($currentVersion) is newer than the remote version ($RemoteVersion)." -ForegroundColor Yellow
                Write-LogMessage -Message "Local version ($currentVersion) is newer than remote ($RemoteVersion)." -Level "INFO"
            }
        } catch {
            Write-Host "Update failed: $_" -ForegroundColor Red
            Write-LogMessage -Message "Update failed (Current: $currentVersion, Remote: $RemoteVersion): $_" -Level "ERROR"
            return
        }
    } catch {
        Write-Host "An error occurred while checking for updates: $_" -ForegroundColor Red
        Write-LogMessage -Message "An error occurred while checking for updates: $_" -Level "CRITICAL"
    }
}
#endregion
