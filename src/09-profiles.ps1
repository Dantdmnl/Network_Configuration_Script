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
