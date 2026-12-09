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
    Write-Host "Checking for script updates from github.com/$updateRepository..." -ForegroundColor Yellow
    if (-not (Test-NetworkScriptOfficialRepository -Repository $updateRepository)) {
        Write-Host "This is not the official repository. Change it with [S] in the Updates menu." -ForegroundColor Yellow
    }
    Write-LogMessage -Message "Checking for script updates from $updateRepository..." -Level "INFO"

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
        Write-Host "Downloading and verifying the release..." -ForegroundColor Yellow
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
