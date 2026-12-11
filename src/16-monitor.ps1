#region Live interface monitor

# Live Interface Monitoring
function Start-LiveInterfaceMonitor {
    param ([string]$InterfaceName)
    
    if ([string]::IsNullOrWhiteSpace($InterfaceName)) {
        Write-Host "No interface selected. Please select an interface first (Option 6)." -ForegroundColor Red
        Read-Host "Press Enter to continue"
        return
    }
    
    Clear-Host
    Write-Host "===========================================================================" -ForegroundColor Cyan
    Write-Host "                  LIVE NETWORK MONITORING                                 " -ForegroundColor Cyan
    Write-Host "===========================================================================" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "Interface: " -NoNewline -ForegroundColor Yellow
    Write-Host $InterfaceName -ForegroundColor White
    Write-Host ""
    Write-Host "Controls: (press key, case-insensitive)" -ForegroundColor Yellow
    Write-Host "  Q / Esc  - Exit monitoring" -ForegroundColor Gray
    Write-Host "  D        - Run network diagnostics" -ForegroundColor Gray
    Write-Host "  S        - Show current status" -ForegroundColor Gray
    Write-Host "  P        - Show traffic statistics" -ForegroundColor Gray
    Write-Host "  C        - Clear event log" -ForegroundColor Gray
    Write-Host ""
    Write-Host "===========================================================================" -ForegroundColor Cyan
    Write-Host ""
    
    # Previous state tracking
    $prev = @{
        Status = $null
        IP = $null
        DHCP = $null
        Gateway = $null
        DNS = $null
        IPv6 = $null
        Speed = $null
        WiFiSignal = $null
        WiFiSSID = $null
        DHCPServer = $null
        DHCPExpires = $null
    }
    
    $running = $true
    $eventCount = 0
    $lastEventTime = Get-Date
    $lastHeartbeat = Get-Date
    
    Write-Host "[$(Get-Date -Format 'HH:mm:ss')] Monitoring started" -ForegroundColor Green
    Write-Host ""
    Write-LogMessage -Message "Started live monitoring for interface '$InterfaceName'" -Level "INFO"
    
    try {
        while ($running) {
            # Get current state
            try {
                $adapter = Get-NetAdapter -Name $InterfaceName -ErrorAction Stop
                $ip = (Get-NetIPAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
                $ipIf = Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue
                $gw = (Get-NetRoute -InterfaceAlias $InterfaceName -DestinationPrefix "0.0.0.0/0" -ErrorAction SilentlyContinue | Select-Object -First 1).NextHop
                $dns = (Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue).ServerAddresses -join ", "
                # Stable IPv6 addresses only: link-local ones never change and temporary ones rotate by design.
                $ip6 = @(Get-NetIPAddress -InterfaceAlias $InterfaceName -AddressFamily IPv6 -ErrorAction SilentlyContinue | Where-Object {
                        [string]$_.IPAddress -notmatch '^fe[89ab][0-9a-f]:' -and [string]$_.AddressState -eq 'Preferred' -and
                        -not ([string]$_.PrefixOrigin -eq 'RouterAdvertisement' -and [string]$_.SuffixOrigin -eq 'Random') } |
                    ForEach-Object { [string]$_.IPAddress } | Sort-Object) -join ', '
                
                # Wi-Fi info (netsh output is read language-independently)
                $wifi = $null
                if (Test-WirelessAdapter -Adapter $adapter) {
                    $wlan = Get-WlanInterfaceInfo -InterfaceGuid ([string]$adapter.InterfaceGuid)
                    if ($wlan -and $wlan.Connected) { $wifi = @{ SSID = $wlan.SSID; Signal = $wlan.Signal } }
                }

                # DHCP info from CIM; times use a fixed format so they compare and parse in any culture
                $dhcpServer = $null
                $dhcpExpires = $null
                $dhcpObtained = $null
                if ($ipIf.Dhcp -eq "Enabled") {
                    $lease = Get-DhcpLeaseInfo -InterfaceIndex $adapter.ifIndex
                    if ($lease) {
                        if ($lease.Server) { $dhcpServer = $lease.Server }
                        if ($lease.Obtained) { $dhcpObtained = $lease.Obtained.ToString('yyyy-MM-dd HH:mm:ss') }
                        if ($lease.Expires) { $dhcpExpires = $lease.Expires.ToString('yyyy-MM-dd HH:mm:ss') }
                    }
                }
                
                # Clear IP/Gateway/DNS if adapter is disconnected (Windows caches them)
                if ($adapter.Status -eq 'Disconnected') {
                    $ip = $null
                    $gw = $null
                    $dns = $null
                    $ip6 = ''
                }
                
                $curr = @{
                    Status = $adapter.Status
                    IP = $ip
                    DHCP = $ipIf.Dhcp
                    Gateway = $gw
                    DNS = $dns
                    IPv6 = $ip6
                    Speed = $adapter.LinkSpeed
                    WiFiSignal = $wifi.Signal
                    WiFiSSID = $wifi.SSID
                    DHCPServer = $dhcpServer
                    DHCPExpires = $dhcpExpires
                }
                
                $ts = Get-Date -Format "HH:mm:ss"
                
                # Update window title with live status
                $statusIcon = if ($curr.Status -eq 'Up') { '[UP]' } else { '[DOWN]' }
                $ipDisplay = if ($curr.IP) { $curr.IP } else { 'No IP' }
                $configType = if ($curr.DHCP -eq 'Enabled') { 'DHCP' } else { 'Static' }
                $host.UI.RawUI.WindowTitle = "Monitor: $InterfaceName $statusIcon | $ipDisplay ($configType) | Events: $eventCount"
                
                # Detect changes
                if ($null -ne $prev.Status -and $prev.Status -ne $curr.Status) {
                    if ($curr.Status -eq 'Up') {
                        # Check if this is a WiFi adapter
                        $isWiFi = ($null -ne $curr.WiFiSSID) -or (Test-WirelessAdapter -Adapter $adapter)
                        
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        if ($isWiFi) {
                            Write-Host "NETWORK CONNECTED" -NoNewline -ForegroundColor Green
                            Write-Host " - Link established" -ForegroundColor Green
                        } else {
                            Write-Host "CABLE PLUGGED IN" -NoNewline -ForegroundColor Green
                            Write-Host " - Link established" -ForegroundColor Green
                        }
                        # Show DHCP REQUEST if DHCP is enabled (even if IP already acquired)
                        if ($ipIf.Dhcp -eq "Enabled") {
                            Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                            Write-Host "DHCP REQUEST" -NoNewline -ForegroundColor Yellow
                            Write-Host " - Requesting IP address" -ForegroundColor Yellow
                        }
                    } elseif ($curr.Status -eq 'Disconnected') {
                        # Check if this is a WiFi adapter
                        $isWiFi = ($null -ne $prev.WiFiSSID) -or (Test-WirelessAdapter -Adapter $adapter)
                        
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        if ($isWiFi) {
                            Write-Host "NETWORK DISCONNECTED" -NoNewline -ForegroundColor Red
                            Write-Host " - No link detected" -ForegroundColor Red
                        } else {
                            Write-Host "CABLE UNPLUGGED" -NoNewline -ForegroundColor Red
                            Write-Host " - No link detected" -ForegroundColor Red
                        }
                        # Show IP loss using previous IP (current is already cleared)
                        if ($null -ne $prev.IP) {
                            Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                            Write-Host "IP ADDRESS LOST" -NoNewline -ForegroundColor Red
                            Write-Host " - Was $($prev.IP)" -ForegroundColor Red
                            Write-LogMessage -Message "Interface '$InterfaceName' lost IP due to disconnect: $(Hide-IPAddress $prev.IP)" -Level "WARN"
                        }
                        if ($null -ne $prev.Gateway) {
                            Write-LogMessage -Message "Interface '$InterfaceName' lost gateway due to disconnect: $(Hide-IPAddress $prev.Gateway)" -Level "WARN"
                        }
                        if (-not [string]::IsNullOrWhiteSpace($prev.DNS)) {
                            Write-LogMessage -Message "Interface '$InterfaceName' lost DNS servers due to disconnect" -Level "WARN"
                        }
                    } else {
                        Write-Host "[$ts] STATUS: " -NoNewline -ForegroundColor Gray
                        Write-Host "$($prev.Status) -> $($curr.Status)" -ForegroundColor Yellow
                    }
                    $eventCount++
                    $lastEventTime = Get-Date
                    Write-LogMessage -Message "Interface '$InterfaceName' status: $($prev.Status) -> $($curr.Status)" -Level "INFO"
                }
                
                # IP address lost (separate from cable unplug - for other scenarios like ipconfig /release)
                if ($null -ne $prev.IP -and $null -eq $curr.IP -and $curr.Status -ne 'Disconnected' -and $prev.Status -ne 'Disconnected') {
                    Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                    Write-Host "IP ADDRESS LOST" -NoNewline -ForegroundColor Red
                    Write-Host " - Was $($prev.IP)" -ForegroundColor Red
                    $eventCount++
                    $lastEventTime = Get-Date
                    Write-LogMessage -Message "Interface '$InterfaceName' lost IP: $(Hide-IPAddress $prev.IP)" -Level "WARN"
                }
                
                # IP address acquired/changed
                if ($null -ne $prev.IP -and $prev.IP -ne $curr.IP -and $null -ne $curr.IP) {
                    Write-Host "[$ts] IP ADDRESS CHANGED: " -NoNewline -ForegroundColor Gray
                    if ($curr.IP -match '^169\.254\.') {
                        Write-Host "$($curr.IP) " -NoNewline -ForegroundColor Red
                        Write-Host "(APIPA - No DHCP server)" -ForegroundColor Red
                        Write-LogMessage -Message "Interface '$InterfaceName' APIPA: $($curr.IP)" -Level "WARN"
                    } else {
                        Write-Host "$($prev.IP) -> $($curr.IP)" -ForegroundColor Cyan
                        Write-LogMessage -Message "Interface '$InterfaceName' IP: $(Hide-IPAddress $prev.IP) -> $(Hide-IPAddress $curr.IP)" -Level "INFO"
                    }
                    $eventCount++
                    $lastEventTime = Get-Date
                }
                
                # New IP acquired (only show if this is a real change, not initial state)
                if ($null -eq $prev.IP -and $null -ne $curr.IP -and $null -ne $prev.Status) {
                    Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                    Write-Host "IP ADDRESS ACQUIRED: " -NoNewline -ForegroundColor Green
                    if ($curr.IP -match '^169\.254\.') {
                        Write-Host "$($curr.IP) " -NoNewline -ForegroundColor Yellow
                        Write-Host "(APIPA)" -ForegroundColor Yellow
                    } else {
                        Write-Host "$($curr.IP)" -ForegroundColor Green
                    }
                    $eventCount++
                    $lastEventTime = Get-Date
                    Write-LogMessage -Message "Interface '$InterfaceName' acquired IP: $(Hide-IPAddress $curr.IP)" -Level "INFO"
                }
                
                if ($null -ne $prev.DHCP -and $prev.DHCP -ne $curr.DHCP) {
                    $type = if ($curr.DHCP -eq "Enabled") { "DHCP" } else { "Static IP" }
                    $color = if ($curr.DHCP -eq "Enabled") { "Yellow" } else { "Magenta" }
                    Write-Host "[$ts] CONFIG: " -NoNewline -ForegroundColor Gray
                    Write-Host "Changed to $type" -ForegroundColor $color
                    $eventCount++
                    $lastEventTime = Get-Date
                    Write-LogMessage -Message "Interface '$InterfaceName' config: $type" -Level "INFO"
                }
                
                # Only show DHCP acquired if this is a real change (not initial state)
                if ($null -eq $prev.DHCPServer -and $null -ne $curr.DHCPServer -and $null -ne $prev.Status) {
                    Write-Host "[$ts] DHCP: " -NoNewline -ForegroundColor Gray
                    Write-Host "Acquired from $($curr.DHCPServer)" -ForegroundColor Green
                    if ($curr.DHCPExpires) {
                        Write-Host "[$ts] DHCP LEASE: " -NoNewline -ForegroundColor Gray
                        Write-Host "Expires $($curr.DHCPExpires)" -ForegroundColor Green
                    }
                    $eventCount++
                    $lastEventTime = Get-Date
                    Write-LogMessage -Message "Interface '$InterfaceName' DHCP from $(Hide-IPAddress $curr.DHCPServer)" -Level "INFO"
                }
                
                if ($null -ne $prev.DHCPServer -and $prev.DHCPServer -ne $curr.DHCPServer -and $null -ne $curr.DHCPServer) {
                    Write-Host "[$ts] DHCP SERVER: " -NoNewline -ForegroundColor Gray
                    Write-Host "$($prev.DHCPServer) -> $($curr.DHCPServer)" -ForegroundColor Yellow
                    $eventCount++
                    $lastEventTime = Get-Date
                    Write-LogMessage -Message "Interface '$InterfaceName' DHCP server changed: $(Hide-IPAddress $prev.DHCPServer) -> $(Hide-IPAddress $curr.DHCPServer)" -Level "INFO"
                }
                
                # Only report DHCP renewal if the lease time changed significantly (more than 1 minute)
                # This prevents false positives from clock drift or sub-second variations
                if ($null -ne $prev.DHCPExpires -and $null -ne $curr.DHCPExpires) {
                    try {
                        $prevExpiry = [DateTime]::ParseExact($prev.DHCPExpires, 'yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture)
                        $currExpiry = [DateTime]::ParseExact($curr.DHCPExpires, 'yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture)
                        $timeDiff = ($currExpiry - $prevExpiry).TotalMinutes
                        
                        # Only trigger if lease time increased by more than 1 minute (actual renewal)
                        if ($timeDiff -gt 1) {
                            Write-Host "[$ts] DHCP RENEWED: " -NoNewline -ForegroundColor Gray
                            Write-Host "Expires $($curr.DHCPExpires)" -ForegroundColor Green
                            $eventCount++
                    $lastEventTime = Get-Date
                            Write-LogMessage -Message "Interface '$InterfaceName' DHCP lease renewed, expires: $($curr.DHCPExpires)" -Level "INFO"
                        }
                    } catch {
                        # If we can't parse dates, fall back to string comparison (rare case)
                        if ($prev.DHCPExpires -ne $curr.DHCPExpires) {
                            Write-Host "[$ts] DHCP RENEWED: " -NoNewline -ForegroundColor Gray
                            Write-Host "Expires $($curr.DHCPExpires)" -ForegroundColor Green
                            $eventCount++
                    $lastEventTime = Get-Date
                        }
                    }
                }
                
                if ($prev.IPv6 -ne $curr.IPv6 -and $null -ne $prev.Status) {
                    Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                    if (-not $curr.IPv6) {
                        Write-Host "IPv6 ADDRESS REMOVED" -NoNewline -ForegroundColor Red
                        Write-Host " - Was $($prev.IPv6)" -ForegroundColor Red
                    } elseif (-not $prev.IPv6) {
                        Write-Host "IPv6 ADDRESS: " -NoNewline -ForegroundColor Green
                        Write-Host $curr.IPv6 -ForegroundColor Green
                    } else {
                        Write-Host "IPv6 ADDRESS CHANGED: " -NoNewline -ForegroundColor Yellow
                        Write-Host "$($prev.IPv6) -> $($curr.IPv6)" -ForegroundColor Yellow
                    }
                    $eventCount++
                    $lastEventTime = Get-Date
                    $maskedV6 = @($curr.IPv6 -split ', ' | Where-Object { $_ } | ForEach-Object { Hide-IPAddress $_ }) -join ', '
                    Write-LogMessage -Message "Interface '$InterfaceName' IPv6 addresses now: $(if ($maskedV6) { $maskedV6 } else { 'none' })" -Level "INFO"
                }

                if ($prev.Gateway -ne $curr.Gateway -and $null -ne $prev.Status) {
                    if ($null -eq $curr.Gateway -and $null -ne $prev.Gateway) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "GATEWAY LOST" -NoNewline -ForegroundColor Red
                        Write-Host " - Was $($prev.Gateway)" -ForegroundColor Red
                        $eventCount++
                    $lastEventTime = Get-Date
                    } elseif ($null -eq $prev.Gateway -and $null -ne $curr.Gateway) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "GATEWAY ACQUIRED: " -NoNewline -ForegroundColor Green
                        Write-Host "$($curr.Gateway)" -ForegroundColor Green
                        $eventCount++
                    $lastEventTime = Get-Date
                    } elseif ($null -ne $prev.Gateway -and $null -ne $curr.Gateway) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "GATEWAY CHANGED: " -NoNewline -ForegroundColor Yellow
                        Write-Host "$($prev.Gateway) -> $($curr.Gateway)" -ForegroundColor Yellow
                        $eventCount++
                    $lastEventTime = Get-Date
                    }
                }
                
                if ($prev.DNS -ne $curr.DNS -and $null -ne $prev.Status) {
                    if ([string]::IsNullOrWhiteSpace($curr.DNS) -and -not [string]::IsNullOrWhiteSpace($prev.DNS)) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "DNS SERVERS CLEARED" -NoNewline -ForegroundColor Red
                        Write-Host " - Was $($prev.DNS)" -ForegroundColor Red
                        $eventCount++
                    $lastEventTime = Get-Date
                    } elseif ([string]::IsNullOrWhiteSpace($prev.DNS) -and -not [string]::IsNullOrWhiteSpace($curr.DNS)) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "DNS SERVERS CONFIGURED: " -NoNewline -ForegroundColor Green
                        Write-Host "$($curr.DNS)" -ForegroundColor Green
                        $eventCount++
                    $lastEventTime = Get-Date
                    } elseif (-not [string]::IsNullOrWhiteSpace($prev.DNS) -and -not [string]::IsNullOrWhiteSpace($curr.DNS)) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "DNS SERVERS CHANGED: " -NoNewline -ForegroundColor Yellow
                        Write-Host "$($curr.DNS)" -ForegroundColor Yellow
                        $eventCount++
                    $lastEventTime = Get-Date
                    }
                }
                
                if ($null -ne $prev.Speed -and $prev.Speed -ne $curr.Speed -and $null -ne $prev.Status) {
                    Write-Host "[$ts] LINK SPEED CHANGED: " -NoNewline -ForegroundColor Gray
                    Write-Host "$($prev.Speed) -> $($curr.Speed)" -ForegroundColor Cyan
                    $eventCount++
                    $lastEventTime = Get-Date
                }
                
                if ($prev.WiFiSSID -ne $curr.WiFiSSID -and $null -ne $prev.Status) {
                    if ($null -eq $curr.WiFiSSID -and $null -ne $prev.WiFiSSID) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "WIFI DISCONNECTED" -NoNewline -ForegroundColor Red
                        Write-Host " - Was connected to $($prev.WiFiSSID)" -ForegroundColor Red
                    } elseif ($null -eq $prev.WiFiSSID -and $null -ne $curr.WiFiSSID) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "WIFI CONNECTED: " -NoNewline -ForegroundColor Green
                        Write-Host "$($curr.WiFiSSID)" -ForegroundColor Green
                    } elseif ($null -ne $prev.WiFiSSID -and $null -ne $curr.WiFiSSID) {
                        Write-Host "[$ts] " -NoNewline -ForegroundColor Gray
                        Write-Host "WIFI SWITCHED: " -NoNewline -ForegroundColor Yellow
                        Write-Host "$($prev.WiFiSSID) -> $($curr.WiFiSSID)" -ForegroundColor Yellow
                    }
                    $eventCount++
                    $lastEventTime = Get-Date
                }
                
                if ($null -ne $prev.WiFiSignal -and $null -ne $curr.WiFiSignal) {
                    $diff = [int]$curr.WiFiSignal - [int]$prev.WiFiSignal
                    if ([Math]::Abs($diff) -ge 15) {
                        $color = if ($diff -gt 0) { "Green" } else { "Yellow" }
                        $sign = if ($diff -gt 0) { "+" } else { "" }
                        Write-Host "[$ts] WIFI SIGNAL: " -NoNewline -ForegroundColor Gray
                        Write-Host "$($curr.WiFiSignal)% ($sign$diff%)" -ForegroundColor $color
                        $eventCount++
                    $lastEventTime = Get-Date
                        Write-LogMessage -Message "Interface '$InterfaceName' WiFi signal changed: $sign$diff% (now $($curr.WiFiSignal)%)" -Level "INFO"
                    }
                }
                
                $prev = $curr
                
                # Show heartbeat if no events for 60 seconds (only show every 60 seconds)
                $timeSinceLastEvent = (Get-Date) - $lastEventTime
                $timeSinceLastHeartbeat = (Get-Date) - $lastHeartbeat
                
                if ($timeSinceLastEvent.TotalSeconds -ge 60 -and $timeSinceLastHeartbeat.TotalSeconds -ge 60) {
                    $minutes = [Math]::Floor($timeSinceLastEvent.TotalMinutes)
                    if ($minutes -eq 1) {
                        Write-Host "  [Monitoring active - No events for 1 minute]" -ForegroundColor DarkGray
                    } else {
                        Write-Host "  [Monitoring active - No events for $minutes minutes]" -ForegroundColor DarkGray
                    }
                    $lastHeartbeat = Get-Date
                }
                
            } catch {
                Write-Host "[$(Get-Date -Format 'HH:mm:ss')] ERROR: $_" -ForegroundColor Red
                Write-LogMessage -Message "Monitor error for '$InterfaceName': $_" -Level "ERROR"
            }
            
            # Check for keypress
            $elapsed = 0
            while ($elapsed -lt 2 -and $running) {
                Start-Sleep -Milliseconds 100
                $elapsed += 0.1
                
                if ([Console]::KeyAvailable) {
                    $key = [Console]::ReadKey($true)
                    
                    if ($key.Key -eq 'Q' -or $key.Key -eq 'Escape') {
                        $running = $false
                    }
                    elseif ($key.Key -eq 'P') {
                        # Show performance statistics
                        Write-Host "
" -NoNewline
                        Write-Host ("=" * 60) -ForegroundColor Cyan
                        Write-Host "PERFORMANCE STATISTICS - [$(Get-Date -Format 'HH:mm:ss')]" -ForegroundColor Cyan
                        Write-Host ("=" * 60) -ForegroundColor Cyan
                        Write-Host ""
                        
                        $currentPerf = Get-NetworkPerformance -InterfaceName $InterfaceName
                        
                        if ($currentPerf -and $initialPerf) {
                            # Calculate deltas
                            $bytesSentDelta = $currentPerf.BytesSent - $initialPerf.BytesSent
                            $bytesRecvDelta = $currentPerf.BytesReceived - $initialPerf.BytesReceived
                            $packetsSentDelta = $currentPerf.PacketsSent - $initialPerf.PacketsSent
                            $packetsRecvDelta = $currentPerf.PacketsReceived - $initialPerf.PacketsReceived
                            
                            # Format bytes
                            function Format-Bytes([long]$bytes) {
                                if ($bytes -gt 1GB) { return "{0:N2} GB" -f ($bytes / 1GB) }
                                elseif ($bytes -gt 1MB) { return "{0:N2} MB" -f ($bytes / 1MB) }
                                elseif ($bytes -gt 1KB) { return "{0:N2} KB" -f ($bytes / 1KB) }
                                else { return "$bytes bytes" }
                            }
                            
                            Write-Host "Link Speed: " -NoNewline -ForegroundColor Gray
                            Write-Host "$($currentPerf.LinkSpeed)" -ForegroundColor White
                            Write-Host ""
                            
                            Write-Host "Since Monitor Start:" -ForegroundColor Yellow
                            Write-Host "  Sent:     " -NoNewline -ForegroundColor Gray
                            Write-Host "$(Format-Bytes $bytesSentDelta) ($packetsSentDelta packets)" -ForegroundColor Green
                            Write-Host "  Received: " -NoNewline -ForegroundColor Gray
                            Write-Host "$(Format-Bytes $bytesRecvDelta) ($packetsRecvDelta packets)" -ForegroundColor Green
                            Write-Host "  Total:    " -NoNewline -ForegroundColor Gray
                            Write-Host "$(Format-Bytes ($bytesSentDelta + $bytesRecvDelta))" -ForegroundColor Cyan
                            
                            if ($currentPerf.Errors -gt 0 -or $currentPerf.Discards -gt 0) {
                                Write-Host ""
                                Write-Host "Errors: " -NoNewline -ForegroundColor Yellow
                                Write-Host "$($currentPerf.Errors)" -ForegroundColor Red
                                Write-Host "Discards: " -NoNewline -ForegroundColor Yellow
                                Write-Host "$($currentPerf.Discards)" -ForegroundColor Red
                            }
                        } else {
                            Write-Host "Unable to retrieve performance data" -ForegroundColor Red
                        }
                        
                        Write-Host ""
                        Write-Host ("=" * 60) -ForegroundColor Cyan
                        Write-Host ""
                    }
                    elseif ($key.Key -eq 'D') {
                        # Run diagnostics
                        Write-Host "`n" -NoNewline
                        Write-Host ("=" * 60) -ForegroundColor Cyan
                        Write-Host "NETWORK DIAGNOSTICS - [$(Get-Date -Format 'HH:mm:ss')]" -ForegroundColor Cyan
                        Write-Host ("=" * 60) -ForegroundColor Cyan
                        Write-Host ""
                        
                        # Check if adapter is up
                        if ($curr.Status -ne 'Up') {
                            Write-Host "Cannot run diagnostics - Interface is $($curr.Status)" -ForegroundColor Red
                            Write-Host ""
                            Write-Host ("=" * 60) -ForegroundColor Cyan
                            Write-Host ""
                        } else {
                        
                        # Gateway test
                        if ($gw) {
                            Write-Host "[1] Gateway Connectivity Test" -ForegroundColor Yellow
                            Write-Host "    Target: " -NoNewline -ForegroundColor Gray
                            Write-Host "$gw (Default Gateway)" -ForegroundColor White
                            Write-Host "    Test:   " -NoNewline -ForegroundColor Gray
                            $ping = Get-IPv4PingStatistics -Target $gw -Count 2 | Select-Object -First 1
                            if ($ping -and $ping.Received -gt 0) {
                                $avg = $ping.Average; $min = $ping.Minimum; $max = $ping.Maximum
                                $loss = ((2 - $ping.Received) / 2) * 100
                                Write-Host "PASSED" -ForegroundColor Green
                                Write-Host "    Result: Avg=${avg}ms, Min=${min}ms, Max=${max}ms, Loss=${loss}%" -ForegroundColor Green
                            } else {
                                Write-Host "FAILED" -ForegroundColor Red
                                Write-Host "    Result: Gateway unreachable (all packets lost)" -ForegroundColor Red
                            }
                            Write-Host ""
                        } else {
                            Write-Host "[1] Gateway Connectivity Test" -ForegroundColor Yellow
                            Write-Host "    Status: SKIPPED - No gateway configured" -ForegroundColor DarkGray
                            Write-Host ""
                        }
                        
                        # DNS test
                        if ($dns) {
                            $primaryDNS = ($dns -split ",")[0].Trim()
                            Write-Host "[2] DNS Resolution Test" -ForegroundColor Yellow
                            Write-Host "    Server: " -NoNewline -ForegroundColor Gray
                            Write-Host "$primaryDNS" -ForegroundColor White
                            Write-Host "    Domain: " -NoNewline -ForegroundColor Gray
                            Write-Host "google.com" -ForegroundColor White
                            Write-Host "    Test:   " -NoNewline -ForegroundColor Gray
                            try {
                                $dnsResult = Resolve-DnsName -Name "google.com" -Server $primaryDNS -Type A -ErrorAction Stop -DnsOnly
                                Write-Host "PASSED" -ForegroundColor Green
                                Write-Host "    Result: Resolved to $($dnsResult[0].IPAddress)" -ForegroundColor Green
                            } catch {
                                Write-Host "FAILED" -ForegroundColor Red
                                Write-Host "    Result: Cannot resolve google.com" -ForegroundColor Red
                            }
                            Write-Host ""
                        } else {
                            Write-Host "[2] DNS Resolution Test" -ForegroundColor Yellow
                            Write-Host "    Status: SKIPPED - No DNS servers configured" -ForegroundColor DarkGray
                            Write-Host ""
                        }
                        
                        # Internet test
                        Write-Host "[3] Internet Connectivity Test" -ForegroundColor Yellow
                        $internetTestTarget = "1.1.1.1"
                        Write-Host "    Target: " -NoNewline -ForegroundColor Gray
                        Write-Host "$internetTestTarget (Cloudflare DNS)" -ForegroundColor White
                        Write-Host "    Test:   " -NoNewline -ForegroundColor Gray
                        $inet = Get-IPv4PingStatistics -Target $internetTestTarget -Count 2 | Select-Object -First 1
                        if ($inet -and $inet.Received -gt 0) {
                            $avg = $inet.Average; $min = $inet.Minimum; $max = $inet.Maximum
                            $loss = ((2 - $inet.Received) / 2) * 100
                            Write-Host "PASSED" -ForegroundColor Green
                            Write-Host "    Result: Avg=${avg}ms, Min=${min}ms, Max=${max}ms, Loss=${loss}%" -ForegroundColor Green
                        } else {
                            Write-Host "FAILED" -ForegroundColor Red
                            Write-Host "    Result: No internet connectivity" -ForegroundColor Red
                        }
                        
                        Write-Host ""
                        Write-Host ("=" * 60) -ForegroundColor Cyan
                        Write-Host ""
                        }
                    }
                    elseif ($key.Key -eq 'S') {
                        # Show status
                        Write-Host "`n--- STATUS [$(Get-Date -Format 'HH:mm:ss')] ---" -ForegroundColor Cyan
                        Write-Host "Interface:  $InterfaceName"
                        Write-Host "MAC Address: $($adapter.MacAddress)" -ForegroundColor Gray
                        Write-Host "Status:     $($curr.Status)" -ForegroundColor $(if($curr.Status -eq 'Up'){'Green'}else{'Red'})
                        Write-Host "IP:         $(if($curr.IP){$curr.IP}else{'Not configured'})"
                        Write-Host "Config:     $(if($curr.DHCP -eq 'Enabled'){'DHCP'}else{'Static'})" -ForegroundColor $(if($curr.DHCP -eq 'Enabled'){'Yellow'}else{'Magenta'})
                        if ($curr.DHCPServer) {
                            Write-Host "DHCP Server: $($curr.DHCPServer)" -ForegroundColor White
                            if ($dhcpObtained) { 
                                Write-Host "Lease Obtained: $dhcpObtained" -ForegroundColor White
                            }
                            if ($curr.DHCPExpires) { 
                                Write-Host "Lease Expires:  $($curr.DHCPExpires)" -ForegroundColor White
                                $expiryDate = [DateTime]::MinValue
                                if ([DateTime]::TryParseExact($curr.DHCPExpires, 'yyyy-MM-dd HH:mm:ss', [System.Globalization.CultureInfo]::InvariantCulture,
                                        [System.Globalization.DateTimeStyles]::None, [ref]$expiryDate)) {
                                    $timeSpan = $expiryDate - (Get-Date)
                                    if ($timeSpan.TotalSeconds -gt 0) {
                                        $days = [Math]::Floor($timeSpan.TotalDays)
                                        $remaining = if ($days -gt 0) {
                                            "{0}d {1:D2}h {2:D2}m" -f $days, $timeSpan.Hours, $timeSpan.Minutes
                                        } else {
                                            "{0:D2}h {1:D2}m {2:D2}s" -f $timeSpan.Hours, $timeSpan.Minutes, $timeSpan.Seconds
                                        }
                                        Write-Host "Time Remaining: $remaining" -ForegroundColor Green
                                    } else {
                                        Write-Host "Time Remaining: EXPIRED" -ForegroundColor Red
                                    }
                                }
                            }
                        }
                        Write-Host "Gateway:    $(if($curr.Gateway){$curr.Gateway}else{'Not configured'})"
                        Write-Host "DNS:        $(if($curr.DNS){$curr.DNS}else{'Not configured'})"
                        Write-Host "Link Speed: $($curr.Speed)"
                        if ($curr.WiFiSSID) {
                            Write-Host "WiFi SSID:  $($curr.WiFiSSID)"
                            if ($curr.WiFiSignal) {
                                Write-Host "WiFi Signal: $($curr.WiFiSignal)%" -ForegroundColor $(if([int]$curr.WiFiSignal -ge 70){'Green'}elseif([int]$curr.WiFiSignal -ge 40){'Yellow'}else{'Red'})
                            }
                        }
                        Write-Host "--- END STATUS ---`n" -ForegroundColor Cyan
                    }
                    elseif ($key.Key -eq 'C') {
                        Clear-Host
                        Write-Host "===========================================================================" -ForegroundColor Cyan
                        Write-Host "                  LIVE NETWORK MONITORING                                 " -ForegroundColor Cyan
                        Write-Host "===========================================================================" -ForegroundColor Cyan
                        Write-Host ""
                        Write-Host "[$(Get-Date -Format 'HH:mm:ss')] Log cleared - monitoring continues" -ForegroundColor Yellow
                        Write-Host ""
                        $eventCount = 0
                    }
                }
            }
        }
    } finally {
        # Reset window title to normal state
        if ($InterfaceName) {
            $host.UI.RawUI.WindowTitle = "Network Configuration - $InterfaceName"
        } else {
            $host.UI.RawUI.WindowTitle = "Network Configuration - No Interface"
        }
        
        Write-Host ""
        Write-Host "===========================================================================" -ForegroundColor Gray
        Write-Host "Monitoring stopped. Events detected: $eventCount" -ForegroundColor Yellow
        Write-LogMessage -Message "Stopped monitoring for interface '$InterfaceName'" -Level "INFO"
        Read-Host "`nPress Enter to return to main menu"
    }
}
#endregion
