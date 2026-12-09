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
