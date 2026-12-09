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

        return @{
            IPAddress = $ipv4Address.IPAddress
            SubnetMask = [string]$ipv4Address.PrefixLength
            Gateway = if ($ipConfig.IPv4DefaultGateway) { $ipConfig.IPv4DefaultGateway.NextHop } else { $null }
            PrimaryDNS = $dnsServers[0]
            SecondaryDNS = if ($dnsServers.Count -gt 1) { $dnsServers[1] } else { $null }
        }
    } catch {
        Write-Host "Could not read current adapter configuration: $_" -ForegroundColor Red
        Write-LogMessage -Message "Could not read current adapter configuration for profile save: $_" -Level "ERROR"
        return $null
    }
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
        [switch]$Replace
    )

    $Name = $Name.Trim()
    $Environment = if ([string]::IsNullOrWhiteSpace($Environment)) { 'General' } else { $Environment.Trim() }
    if (-not (Test-Path $profilesPath)) {
        New-Item -Path $profilesPath -ItemType Directory -Force | Out-Null
    }
    $safeName = Get-SafeProfileFileName -Name "$Environment-$Name"
    $profilePath = Join-Path $profilesPath "$safeName.json"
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
        [string]$InterfaceName = $null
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

# Function to load static IP configuration
function Get-SavedIPConfig {
    $profiles = @(Get-IPProfiles)
    if ($profiles.Count -gt 0) {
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
        }

        Write-Host ""
        Write-Host "  [D] Delete a profile" -ForegroundColor Yellow
        Write-Host "  [B] Back" -ForegroundColor DarkGray
        Write-Host ""

        $selection = (Read-Host "Select profile").Trim().ToLower()
        if ($selection -eq "b" -or [string]::IsNullOrWhiteSpace($selection)) {
            return $null
        }

        if ($selection -eq "d") {
            $deleteSelection = (Read-Host "Profile number to delete").Trim()
            $deleteIndex = 0
            if ([int]::TryParse($deleteSelection, [ref]$deleteIndex) -and $deleteIndex -ge 1 -and $deleteIndex -le $profiles.Count) {
                $profileToDelete = $profiles[$deleteIndex - 1]
                if (Read-YesNo -Prompt "Delete '$($profileToDelete.Name)'?" -Default $false) {
                    if (Remove-LocalItemSafe -Path $profileToDelete.Path -DisplayName "profile '$($profileToDelete.Name)'") {
                        Write-LogMessage -Message "IP profile deleted: $($profileToDelete.Name)" -Level "INFO"
                    }
                } else {
                    Write-Host "Delete cancelled." -ForegroundColor Yellow
                }
            } else {
                Write-Host "Invalid profile number." -ForegroundColor Red
            }
            return $null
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
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            $PrimaryDNSInput = (Read-Host "Enter Primary DNS (default: 1.1.1.1)").Trim()
            if ([string]::IsNullOrWhiteSpace($PrimaryDNSInput)) {
                $PrimaryDNSInput = "1.1.1.1"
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
            $suggestedSecondary = "1.0.0.1"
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
