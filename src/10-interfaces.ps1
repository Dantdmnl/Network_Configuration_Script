#region Interface information and selection

function Test-WirelessAdapter {
    param ([Parameter(Mandatory=$true)]$Adapter)
    # NdisPhysicalMedium 9 is Native 802.11; the description check covers drivers that report otherwise.
    return ($Adapter.NdisPhysicalMedium -eq 9 -or $Adapter.InterfaceDescription -match 'Wireless|Wi-?Fi|802\.11|WLAN')
}

function ConvertFrom-NetshWlanInterfaces {
    <#
    .SYNOPSIS
        Reads the Wi-Fi details of one adapter from 'netsh wlan show interfaces' output in any display language.
    .DESCRIPTION
        netsh translates its labels, so the adapter's block is found by its GUID value and each
        detail by the form of its value: SSID (the only label netsh never translates), a
        percentage for the signal, 802.11x for the radio type and GHz for the band.
        Returns $null when the adapter is not listed, and Connected = $false without an SSID.
    #>
    param (
        [AllowEmptyString()][string]$Text,
        [Parameter(Mandatory=$true)][string]$InterfaceGuid
    )

    $guid = ([string]$InterfaceGuid).Trim('{', '}', ' ').ToLowerInvariant()
    foreach ($block in [regex]::Split([string]$Text, '(?:\r?\n){2,}')) {
        $fields = @(foreach ($line in [regex]::Split($block, '\r?\n')) {
            $match = [regex]::Match($line, '^\s*(?<key>[^:]+?)\s+:\s?(?<value>.*)$')
            if ($match.Success) { [pscustomobject]@{ Key = $match.Groups['key'].Value.Trim(); Value = $match.Groups['value'].Value.Trim() } }
        })
        if (-not ($fields | Where-Object { $_.Value.Trim('{', '}').ToLowerInvariant() -eq $guid })) { continue }

        $ssid = ($fields | Where-Object { $_.Key -ceq 'SSID' } | Select-Object -First 1).Value
        $signalText = ($fields | Where-Object { $_.Value -match '^\d{1,3}\s*%$' } | Select-Object -First 1).Value
        return [pscustomobject]@{
            Connected = -not [string]::IsNullOrWhiteSpace($ssid)
            SSID = $ssid
            Signal = if ($signalText) { [int]($signalText -replace '\D', '') } else { $null }
            RadioType = ($fields | Where-Object { $_.Value -match '^802\.11\S*$' } | Select-Object -First 1).Value
            Band = ($fields | Where-Object { $_.Value -match '^\d+(?:[.,]\d+)?\s*GHz$' } | Select-Object -First 1).Value
        }
    }
    return $null
}

function Get-WlanInterfaceInfo {
    param ([Parameter(Mandatory=$true)][string]$InterfaceGuid)
    try {
        $output = (& netsh.exe wlan show interfaces 2>$null) -join "`r`n"
        return ConvertFrom-NetshWlanInterfaces -Text $output -InterfaceGuid $InterfaceGuid
    } catch {
        Write-LogMessage -Message "Could not read Wi-Fi details: $($_.Exception.Message)" -Level "DEBUG"
        return $null
    }
}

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

# Function to show IP configuration
function Show-IPInfo {
    param ([string]$InterfaceName)

    if (-not $InterfaceName) {
        Write-Host "No network interface selected. Please choose one using option 6." -ForegroundColor Red
        return
    }

    try {
        $config = Get-NetIPConfiguration -InterfaceAlias $InterfaceName -ErrorAction Stop
        $adapter = Get-NetAdapter -Name $InterfaceName -ErrorAction Stop
        $ipv4 = $config.IPv4Address
        $gateway = $config.IPv4DefaultGateway
        
        Write-Host "Current IP configuration for interface: $InterfaceName" -ForegroundColor Cyan
        Write-Host ("="*60) -ForegroundColor Gray
        
        # Show adapter status and type
        Write-Host "Status: " -NoNewline -ForegroundColor Gray
        $statusColor = if ($adapter.Status -eq 'Up') { 'Green' } else { 'Yellow' }
        Write-Host "$($adapter.Status)" -ForegroundColor $statusColor
        
        if ($adapter.LinkSpeed -and $adapter.Status -eq 'Up') {
            Write-Host "Link Speed: $($adapter.LinkSpeed)" -ForegroundColor White
        }
        
        # Show network profile (Public/Private/Domain)
        $netProfile = Get-NetworkProfile -InterfaceAlias $InterfaceName
        if ($netProfile -ne "Unknown") {
            $profileColor = switch ($netProfile) {
                'Public' { 'Yellow' }
                'Private' { 'Green' }
                'DomainAuthenticated' { 'Cyan' }
                default { 'Gray' }
            }
            Write-Host "Network Profile: " -NoNewline -ForegroundColor Gray
            Write-Host "$netProfile" -ForegroundColor $profileColor
        }
        
        # Show MAC address and vendor
        if ($adapter.MacAddress) {
            Write-Host "MAC Address: " -NoNewline -ForegroundColor Gray
            Write-Host "$($adapter.MacAddress)" -NoNewline -ForegroundColor White
            
            # Show the vendor only from this session's cache; online lookups happen only on request (V).
            $oui = ($adapter.MacAddress -replace '[:\-\.\s]', '').ToUpper()
            $vendor = if ($oui.Length -ge 6 -and $script:MACVendorCache -and $script:MACVendorCache.ContainsKey($oui.Substring(0, 6))) {
                $script:MACVendorCache[$oui.Substring(0, 6)]
            } else { $null }
            if ($vendor) {
                Write-Host " ($vendor)" -ForegroundColor DarkCyan
            } else {
                Write-Host "  (vendor: press V to look it up online)" -ForegroundColor DarkGray
            }
        }
        
        Write-Host ("="*60) -ForegroundColor Gray
        
        if ($ipv4 -and $ipv4.IPAddress) {
            # Handle case where multiple IPs exist - show only the primary (non-APIPA) one
            $displayIP = if ($ipv4.IPAddress -is [array]) {
                ($ipv4 | Where-Object { $_.IPAddress -notlike "169.254.*" } | Select-Object -First 1).IPAddress
            } else {
                $ipv4.IPAddress
            }
            
            $displayPrefix = if ($ipv4.PrefixLength -is [array]) {
                ($ipv4 | Where-Object { $_.IPAddress -notlike "169.254.*" } | Select-Object -First 1).PrefixLength
            } else {
                $ipv4.PrefixLength
            }
            
            Write-Host "IP Address: $displayIP" -ForegroundColor White
            Write-Host "Subnet Mask: /$displayPrefix" -ForegroundColor White
            
            # Show DHCP status
            $dhcpStatus = (Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp
            Write-Host "DHCP: " -NoNewline -ForegroundColor Gray
            if ($dhcpStatus -eq 'Enabled') {
                Write-Host "Enabled" -ForegroundColor Green
            } else {
                Write-Host "Disabled (Static)" -ForegroundColor Cyan
            }
        } else {
            Write-Host "IP Address: (not configured)" -ForegroundColor DarkYellow
        }
        
        if ($gateway) {
            Write-Host "Default Gateway: $($gateway.NextHop)" -ForegroundColor White
        } else {
            Write-Host "Default Gateway: (not set)" -ForegroundColor DarkYellow
        }
        
        # Filter DNS servers to show only IPv4 addresses
        if ($config.DnsServer -and $config.DnsServer.ServerAddresses) {
            $ipv4DnsServers = $config.DnsServer.ServerAddresses | Where-Object { $_ -match "^\d+\.\d+\.\d+\.\d+$" }
            if ($ipv4DnsServers) {
                Write-Host "DNS Servers (IPv4): $($ipv4DnsServers -join ', ')" -ForegroundColor White
            } else {
                Write-Host "DNS Servers (IPv4): (none configured)" -ForegroundColor DarkYellow
            }
        } else {
            Write-Host "DNS Servers (IPv4): (none configured)" -ForegroundColor DarkYellow
        }
        
        # Show IPv6 DNS servers separately if any exist
        if ($config.DnsServer -and $config.DnsServer.ServerAddresses) {
            $ipv6DnsServers = $config.DnsServer.ServerAddresses | Where-Object { $_ -notmatch "^\d+\.\d+\.\d+\.\d+$" -and $_ -ne "" }
            if ($ipv6DnsServers) {
                Write-Host "DNS Servers (IPv6): $($ipv6DnsServers -join ', ')" -ForegroundColor Gray
            }
        }
        
        # Show MTU if available
        if ($adapter.MtuSize) {
            Write-Host "MTU Size: $($adapter.MtuSize) bytes" -ForegroundColor Gray
        }
        
        # Enhanced Wi-Fi information
        if (Test-WirelessAdapter -Adapter $adapter) {
            Write-Host ("="*60) -ForegroundColor Gray
            Write-Host "Wi-Fi Information:" -ForegroundColor Cyan

            $wifi = Get-WlanInterfaceInfo -InterfaceGuid ([string]$adapter.InterfaceGuid)
            if (-not $wifi) {
                Write-Host "  Unable to retrieve Wi-Fi details" -ForegroundColor DarkGray
            } elseif (-not $wifi.Connected) {
                Write-Host "  Status: Not connected to any network" -ForegroundColor Yellow
            } else {
                Write-Host "  SSID: $($wifi.SSID)" -ForegroundColor White
                if ($null -ne $wifi.Signal) {
                    $signalColor = if ($wifi.Signal -ge 70) { 'Green' } elseif ($wifi.Signal -ge 50) { 'Yellow' } else { 'Red' }
                    Write-Host "  Signal Strength: " -NoNewline -ForegroundColor Gray
                    Write-Host "$($wifi.Signal)%" -ForegroundColor $signalColor
                    Write-Host "  Signal Quality: $('|' * [math]::Max(1, [math]::Floor($wifi.Signal / 20)))" -ForegroundColor $signalColor
                }
                if ($wifi.RadioType) { Write-Host "  Radio Type: $($wifi.RadioType)" -ForegroundColor Gray }
                if ($wifi.Band) { Write-Host "  Band: $($wifi.Band)" -ForegroundColor Gray }
            }
        }

    } catch {
        Write-Host "Error retrieving IP configuration: $_" -ForegroundColor Red
        Write-LogMessage -Message "Error retrieving IP configuration for ${InterfaceName}: $_" -Level "ERROR"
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
            Write-Host "No network interfaces found with the current filter." -ForegroundColor Red
            if ($showDownInterfaces) { return $null }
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
                Write-Host "Rescanning interfaces..." -ForegroundColor Yellow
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
                Write-Host "Exiting interface selection..." -ForegroundColor Cyan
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
#endregion
