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
