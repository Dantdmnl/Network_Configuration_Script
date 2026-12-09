#region Interface information and selection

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
            
            # Lookup vendor
            $vendor = Get-MACVendor -MACAddress $adapter.MacAddress
            if ($vendor -and $vendor -notin @("Unknown", "Lookup Failed", "Invalid MAC", "Unknown Vendor")) {
                Write-Host " ($vendor)" -ForegroundColor DarkCyan
            } else {
                Write-Host ""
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
        if ($adapter.InterfaceDescription -match 'Wireless' -or $adapter.InterfaceDescription -match '802.11') {
            Write-Host ("="*60) -ForegroundColor Gray
            Write-Host "Wi-Fi Information:" -ForegroundColor Cyan
            
            try {
                $wifiOutput = netsh wlan show interfaces | Out-String
                
                if ($wifiOutput -match $InterfaceName -or $wifiOutput -match 'State\s+:\s+connected') {
                    if ($wifiOutput -match 'SSID\s+:\s+(.+)') { 
                        $ssid = $matches[1].Trim()
                        Write-Host "  SSID: $ssid" -ForegroundColor White
                    }
                    
                    if ($wifiOutput -match 'Signal\s+:\s+(\d+)%') { 
                        $signal = [int]$matches[1]
                        $signalColor = if ($signal -ge 70) { 'Green' } elseif ($signal -ge 50) { 'Yellow' } else { 'Red' }
                        Write-Host "  Signal Strength: " -NoNewline -ForegroundColor Gray
                        Write-Host "$signal%" -ForegroundColor $signalColor
                        
                        # Signal quality indicator
                        $bars = [math]::Floor($signal / 20)
                        $signalBars = "|" * [math]::Max(1, $bars)
                        Write-Host "  Signal Quality: $signalBars" -ForegroundColor $signalColor
                    }
                    
                    if ($wifiOutput -match 'Authentication\s+:\s+(.+)') { 
                        $auth = $matches[1].Trim()
                        Write-Host "  Security: $auth" -ForegroundColor Gray
                    }
                    
                    if ($wifiOutput -match 'Radio type\s+:\s+(.+)') { 
                        $radioType = $matches[1].Trim()
                        Write-Host "  Radio Type: $radioType" -ForegroundColor Gray
                    }
                    
                    if ($wifiOutput -match 'Channel\s+:\s+(\d+)') { 
                        $channel = $matches[1].Trim()
                        Write-Host "  Channel: $channel" -ForegroundColor Gray
                    }
                } else {
                    Write-Host "  Status: Not connected to any network" -ForegroundColor Yellow
                }
            } catch {
                Write-Host "  Unable to retrieve Wi-Fi details" -ForegroundColor DarkGray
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
                        
                        if ([string]::IsNullOrWhiteSpace($newName)) {
                            Write-Host "Error: Interface name cannot be empty." -ForegroundColor Red
                            continue
                        }
                        
                        # Check if name already exists
                        $existingInterface = Get-NetAdapter | Where-Object { $_.Name -eq $newName }
                        if ($existingInterface) {
                            Write-Host "Error: An interface with the name '$newName' already exists." -ForegroundColor Red
                            continue
                        }
                        
                        try {
                            Rename-NetAdapter -Name $targetInterface.Name -NewName $newName -ErrorAction Stop
                            Write-Host "Successfully renamed interface to: $newName" -ForegroundColor Green
                            Write-LogMessage -Message "Interface renamed from '$($targetInterface.Name)' to '$newName'" -Level "INFO"
                            
                            # Update saved interface if it was the renamed one
                            $savedInterface = Get-SavedInterface
                            if ($savedInterface -eq $targetInterface.Name) {
                                Save-SelectedInterface -InterfaceName $newName
                                Write-Host "Updated saved interface selection to new name." -ForegroundColor Green
                            }
                            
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
