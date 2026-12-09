#Requires -Version 5.1
# Test the release updater with local files and a mocked GitHub API and download; no network or adapter changes.
$ErrorActionPreference = 'Stop'
$sourcePath = Join-Path $PSScriptRoot '..\Network_Configuration.ps1'
$parseErrors = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile($sourcePath, [ref]$null, [ref]$parseErrors)
if ($parseErrors) { throw 'Network script has parse errors.' }

foreach ($name in @('New-ManagedBackupPath', 'ConvertTo-NetworkScriptReleaseInfo', 'Get-NetworkScriptRelease',
        'Get-NetworkScriptDefaultRepository', 'ConvertTo-NetworkScriptRepository', 'Test-NetworkScriptRepository', 'Test-NetworkScriptOfficialRepository',
        'Get-NetworkScriptFileVersion', 'Install-NetworkScriptUpdate', 'Install-NetworkScriptRelease', 'Update-NetworkScript')) {
    $definition = $ast.FindAll({
        param($node)
        $node -is [System.Management.Automation.Language.FunctionDefinitionAst]
    }, $true) | Where-Object Name -eq $name | Select-Object -First 1
    if (-not $definition) { throw "Missing function: $name" }
    . ([scriptblock]::Create($definition.Extent.Text))
}

$utf8 = New-Object System.Text.UTF8Encoding($false)
function New-ScriptText([string]$Version, [string]$Marker, [switch]$Incomplete) {
    $functions = if ($Incomplete) { "function Set-StaticIP {}`r`n" } else { "function Set-StaticIP {}`r`nfunction Set-DHCP {}`r`nfunction Update-NetworkScript {}`r`n" }
    return "# Version: $Version`r`n$functions" + "Write-Output '$Marker'`r`n"
}
function New-TestRelease([string]$Tag, [string]$Content, [string]$Digest, [long]$Size = -1) {
    $bytes = $utf8.GetBytes($Content)
    if (-not $Digest) {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try { $Digest = 'sha256:' + (($sha.ComputeHash($bytes) | ForEach-Object { $_.ToString('x2') }) -join '') } finally { $sha.Dispose() }
    }
    if ($Size -lt 0) { $Size = $bytes.Length }
    [pscustomobject]@{
        tag_name = $Tag; draft = $false; prerelease = $false
        assets = @([pscustomobject]@{
            name = 'Network_Configuration.ps1'; state = 'uploaded'; digest = $Digest; size = $Size
            browser_download_url = "https://github.com/$($script:UpdateRepository)/releases/download/$Tag/Network_Configuration.ps1"
        })
    }
}

function Invoke-RestMethod {
    param($Uri, $Headers, $TimeoutSec)
    if ($Uri -cne "https://api.github.com/repos/$($script:UpdateRepository)/releases/latest") { throw "Unexpected API URL $Uri" }
    if ($script:ApiFailure) { throw 'Injected API failure' }
    return $script:MockRelease
}
function Invoke-WebRequest {
    param($Uri, [switch]$UseBasicParsing, $TimeoutSec, $OutFile)
    $script:Downloads += $Uri
    if ($script:ChangeCurrentDuringDownload) { [System.IO.File]::WriteAllText($script:CurrentPath, 'changed locally') }
    [System.IO.File]::WriteAllBytes($OutFile, $utf8.GetBytes($script:MockDownload))
}
function Read-YesNo { return $script:Answer }
# The chosen update source; the preference file itself is covered by the core tests.
function Get-NetworkScriptUpdateRepository { return $script:UpdateRepository }
$script:UpdateRepository = 'Dantdmnl/Network_Configuration_Script'
function Write-LogMessage {}
function Invoke-BackupRetention {}
function Write-Host {}

function Assert-True($Condition, $Message) { if (-not $Condition) { throw $Message } }
function Reset-Case([string]$InstalledVersion = '1.0') {
    Get-ChildItem -LiteralPath $script:BackupsPath -File | Remove-Item -Force
    $script:OldContent = New-ScriptText -Version $InstalledVersion -Marker 'old'
    [System.IO.File]::WriteAllText($script:CurrentPath, $script:OldContent, $utf8)
    Set-Content -LiteralPath $script:VersionPath -Value $InstalledVersion
    $script:ScriptVersion = $InstalledVersion
    $script:Downloads = @(); $script:Answer = $true; $script:ApiFailure = $false; $script:ChangeCurrentDuringDownload = $false
}
function Assert-Unchanged([string]$Case, [switch]$NoDownload) {
    Assert-True ([System.IO.File]::ReadAllText($script:CurrentPath) -ceq $script:OldContent) "${Case}: the script was changed."
    Assert-True ((Get-Content -LiteralPath $script:VersionPath -Raw).Trim() -eq $script:ScriptVersion) "${Case}: version.txt was changed."
    Assert-True (@(Get-ChildItem -LiteralPath $script:BackupsPath -File).Count -eq 0) "${Case}: a backup was created for a rejected update."
    Assert-True (@(Get-ChildItem -LiteralPath $script:TestRoot -File -Force | Where-Object { $_.Name.StartsWith('.') }).Count -eq 0) "${Case}: staged files were left behind."
    if ($NoDownload) { Assert-True ($script:Downloads.Count -eq 0) "${Case}: the asset was downloaded." }
}

$script:TestRoot = Join-Path $PSScriptRoot ("update_test_{0}" -f [guid]::NewGuid().ToString('N'))
$script:BackupsPath = Join-Path $script:TestRoot 'Backups'
$script:VersionPath = Join-Path $script:TestRoot 'version.txt'
$script:CurrentPath = Join-Path $script:TestRoot 'Network_Configuration.ps1'

try {
    New-Item -ItemType Directory -Path $script:BackupsPath -Force | Out-Null

    # A verified newer release replaces the script and keeps a backup.
    Reset-Case
    $script:MockDownload = New-ScriptText -Version '1.1' -Marker 'new'
    $script:MockRelease = New-TestRelease -Tag 'v1.1' -Content $script:MockDownload
    Update-NetworkScript -CurrentScriptPath $script:CurrentPath
    Assert-True ([System.IO.File]::ReadAllText($script:CurrentPath) -ceq $script:MockDownload) 'Valid update did not replace the script.'
    Assert-True ((Get-Content -LiteralPath $script:VersionPath -Raw).Trim() -eq '1.1') 'Version file did not update.'
    Assert-True ($script:Downloads.Count -eq 1 -and $script:Downloads[0] -ceq 'https://github.com/Dantdmnl/Network_Configuration_Script/releases/download/v1.1/Network_Configuration.ps1') 'Unexpected download URL.'
    $backups = @(Get-ChildItem -LiteralPath $script:BackupsPath -Filter 'script_update_*.ps1')
    Assert-True ($backups.Count -eq 1 -and [System.IO.File]::ReadAllText($backups[0].FullName) -ceq $script:OldContent) 'Updater did not retain the original script.'
    Assert-True (@(Get-ChildItem -LiteralPath $script:TestRoot -File -Force | Where-Object { $_.Name.StartsWith('.') }).Count -eq 0) 'Staged files were left behind after a successful update.'

    # Downloads that do not match the release are rejected after download.
    $newScript = New-ScriptText -Version '1.1' -Marker 'new'
    $downloadCases = @(
        @{ Case = 'digest mismatch'; Download = (New-ScriptText -Version '1.1' -Marker 'wen'); Release = (New-TestRelease -Tag 'v1.1' -Content $newScript) }
        @{ Case = 'size mismatch'; Download = $newScript; Release = (New-TestRelease -Tag 'v1.1' -Content $newScript -Size 10) }
        @{ Case = 'header differs from tag'; Download = (New-ScriptText -Version '1.2' -Marker 'new'); Release = (New-TestRelease -Tag 'v1.1' -Content (New-ScriptText -Version '1.2' -Marker 'new')) }
        @{ Case = 'incomplete script'; Download = (New-ScriptText -Version '1.1' -Marker 'new' -Incomplete); Release = (New-TestRelease -Tag 'v1.1' -Content (New-ScriptText -Version '1.1' -Marker 'new' -Incomplete)) }
        @{ Case = 'parse error'; Download = "# Version: 1.1`r`nfunction Broken {`r`n"; Release = (New-TestRelease -Tag 'v1.1' -Content "# Version: 1.1`r`nfunction Broken {`r`n") }
    )
    foreach ($case in $downloadCases) {
        Reset-Case
        $script:MockDownload = $case.Download; $script:MockRelease = $case.Release
        Update-NetworkScript -CurrentScriptPath $script:CurrentPath
        Assert-True ($script:Downloads.Count -eq 1) "$($case.Case): expected one download."
        Assert-Unchanged -Case $case.Case
    }

    # A local change during the download stops the replacement.
    Reset-Case
    $script:MockDownload = $newScript; $script:MockRelease = New-TestRelease -Tag 'v1.1' -Content $newScript
    $script:ChangeCurrentDuringDownload = $true
    Update-NetworkScript -CurrentScriptPath $script:CurrentPath
    Assert-True ([System.IO.File]::ReadAllText($script:CurrentPath) -ceq 'changed locally') 'A locally changed script was replaced.'
    Assert-True (@(Get-ChildItem -LiteralPath $script:BackupsPath -File).Count -eq 0) 'A backup was created although the script changed during download.'

    # Releases that are not acceptable, or not newer, are never downloaded.
    $releaseCases = @(
        @{ Case = 'same version'; Release = (New-TestRelease -Tag 'v1.0' -Content (New-ScriptText -Version '1.0' -Marker 'x')) }
        @{ Case = 'older version'; Release = (New-TestRelease -Tag 'v0.9' -Content (New-ScriptText -Version '0.9' -Marker 'x')) }
        @{ Case = 'draft'; Release = (New-TestRelease -Tag 'v1.1' -Content $newScript | ForEach-Object { $_.draft = $true; $_ }) }
        @{ Case = 'prerelease'; Release = (New-TestRelease -Tag 'v1.1' -Content $newScript | ForEach-Object { $_.prerelease = $true; $_ }) }
        @{ Case = 'unsupported tag'; Release = (New-TestRelease -Tag 'v1.1-beta' -Content $newScript) }
        @{ Case = 'missing digest'; Release = (New-TestRelease -Tag 'v1.1' -Content $newScript | ForEach-Object { $_.assets[0].digest = $null; $_ }) }
        @{ Case = 'missing asset'; Release = (New-TestRelease -Tag 'v1.1' -Content $newScript | ForEach-Object { $_.assets = @(); $_ }) }
        @{ Case = 'unexpected URL'; Release = (New-TestRelease -Tag 'v1.1' -Content $newScript | ForEach-Object { $_.assets[0].browser_download_url = 'https://example.invalid/Network_Configuration.ps1'; $_ }) }
        @{ Case = 'oversized asset'; Release = (New-TestRelease -Tag 'v1.1' -Content $newScript -Size 6MB) }
    )
    foreach ($case in $releaseCases) {
        Reset-Case
        $script:MockDownload = $newScript; $script:MockRelease = $case.Release
        Update-NetworkScript -CurrentScriptPath $script:CurrentPath
        Assert-Unchanged -Case $case.Case -NoDownload
    }

    # Declining, or an unreachable API, changes nothing.
    Reset-Case
    $script:MockDownload = $newScript; $script:MockRelease = New-TestRelease -Tag 'v1.1' -Content $newScript
    $script:Answer = $false
    Update-NetworkScript -CurrentScriptPath $script:CurrentPath
    Assert-Unchanged -Case 'declined' -NoDownload
    Reset-Case
    $script:ApiFailure = $true
    Update-NetworkScript -CurrentScriptPath $script:CurrentPath
    Assert-Unchanged -Case 'API failure' -NoDownload

    # A backup that cannot be written leaves the script and no staged files.
    Reset-Case
    $script:MockDownload = $newScript
    $info = ConvertTo-NetworkScriptReleaseInfo -Release (New-TestRelease -Tag 'v1.1' -Content $newScript)
    $failed = $false
    try { Install-NetworkScriptUpdate -Release $info -CurrentScriptPath $script:CurrentPath -BackupPath (Join-Path $script:TestRoot 'missing\backup.ps1') } catch { $failed = $true }
    Assert-True $failed 'Missing backup directory did not fail.'
    Assert-Unchanged -Case 'backup failure'

    # Another update source: the API, the download and the backup check all use that repository.
    $script:UpdateRepository = 'example-org/Network_Configuration_Fork'
    Reset-Case
    $script:MockDownload = $newScript; $script:MockRelease = New-TestRelease -Tag 'v1.1' -Content $newScript
    Update-NetworkScript -CurrentScriptPath $script:CurrentPath
    Assert-True ([System.IO.File]::ReadAllText($script:CurrentPath) -ceq $newScript) 'Update from another repository did not replace the script.'
    Assert-True ($script:Downloads.Count -eq 1 -and $script:Downloads[0] -ceq 'https://github.com/example-org/Network_Configuration_Fork/releases/download/v1.1/Network_Configuration.ps1') 'Unexpected download URL for another repository.'
    Get-ChildItem -LiteralPath $script:BackupsPath -File | Remove-Item -Force

    # A release whose asset lives in a different repository than the update source is refused.
    Reset-Case
    $script:MockRelease = New-TestRelease -Tag 'v1.1' -Content $newScript | ForEach-Object {
        $_.assets[0].browser_download_url = 'https://github.com/Dantdmnl/Network_Configuration_Script/releases/download/v1.1/Network_Configuration.ps1'; $_ }
    Update-NetworkScript -CurrentScriptPath $script:CurrentPath
    Assert-Unchanged -Case 'asset from another repository' -NoDownload

    # Owner and repository names ignore case, as on GitHub; the tag must still match exactly.
    $caseInfo = ConvertTo-NetworkScriptReleaseInfo -Repository 'Example-Org/network_configuration_fork' -Release (New-TestRelease -Tag 'v1.1' -Content $newScript)
    Assert-True ($caseInfo.DownloadUrl -ceq 'https://github.com/Example-Org/network_configuration_fork/releases/download/v1.1/Network_Configuration.ps1') 'Repository case was not accepted.'
    $tagCaseFailed = $false
    try { $null = ConvertTo-NetworkScriptReleaseInfo -Repository $script:UpdateRepository -Release (New-TestRelease -Tag 'v1.1' -Content $newScript | ForEach-Object {
        $_.assets[0].browser_download_url = "https://github.com/$($script:UpdateRepository)/releases/download/V1.1/Network_Configuration.ps1"; $_ }) } catch { $tagCaseFailed = $true }
    Assert-True $tagCaseFailed 'A download URL with a different tag was accepted.'

    # An invalid update source is refused before any request.
    $script:UpdateRepository = 'not a repository'
    Reset-Case
    Update-NetworkScript -CurrentScriptPath $script:CurrentPath
    Assert-Unchanged -Case 'invalid update source' -NoDownload
    $script:UpdateRepository = 'Dantdmnl/Network_Configuration_Script'

    Write-Output 'Updater tests passed.'
} finally {
    $resolvedRoot = [System.IO.Path]::GetFullPath($script:TestRoot)
    $resolvedDebug = [System.IO.Path]::GetFullPath($PSScriptRoot).TrimEnd('\') + '\'
    if ($resolvedRoot.StartsWith($resolvedDebug, [System.StringComparison]::OrdinalIgnoreCase) -and (Test-Path -LiteralPath $resolvedRoot)) {
        Remove-Item -LiteralPath $resolvedRoot -Recurse -Force
    }
}
