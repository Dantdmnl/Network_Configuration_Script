#region Static IPv4 and DHCP configuration

# Function to set static IP
function Set-StaticIP {
    <#
    .SYNOPSIS
        Configures a static IP address on a network interface.
    
    .DESCRIPTION
        Sets a static IP configuration including IP address, subnet mask, gateway, and DNS servers
        with extensive validation, retry logic, and rollback capability.
    
    .PARAMETER InterfaceName
        The name of the network interface to configure.
    
    .PARAMETER IPAddress
        The static IP address to assign.
    
    .PARAMETER SubnetMask
        The subnet mask in dotted decimal or CIDR notation (e.g., 255.255.255.0 or 24).
    
    .PARAMETER Gateway
        The default gateway IP address (optional).
    
    .PARAMETER PrimaryDNS
        The primary DNS server IP address.
    
    .PARAMETER SecondaryDNS
        The secondary DNS server IP address (optional).
    
    .PARAMETER MaxRetries
        Maximum number of retry attempts for each operation (default: 2).
    
    .PARAMETER RetryDelaySeconds
        Delay in seconds between retry attempts (default: 3).

    .PARAMETER AcceptWarnings
        Continue past the "address may be in use" and "address ends in .1" warnings without asking.
        For callers that already showed these warnings to the user (the window).

    .OUTPUTS
        $true when the configuration was applied and verified, otherwise $false.

    .EXAMPLE
        Set-StaticIP -InterfaceName "Ethernet0" -IPAddress "192.168.1.100" -SubnetMask "24" -Gateway "192.168.1.1" -PrimaryDNS "1.1.1.1"
    
    .NOTES
        Requires administrative privileges.
    #>
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='Medium')]
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$InterfaceName,
        
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$IPAddress,
        
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$SubnetMask,
        
        [string]$Gateway = $null,
        
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$PrimaryDNS,
        
        [string]$SecondaryDNS = $null,
        
        [ValidateRange(1,10)]
        [int]$MaxRetries = 2,
        
        [ValidateRange(1,30)]
        [int]$RetryDelaySeconds = 3,

        [switch]$AcceptWarnings
    )

    Write-Host "Configuring static IP" -ForegroundColor Cyan
    Write-LogMessage -Message "Setting static IP configuration for interface: $InterfaceName" -Level "INFO"
    
    # Backup current configuration for rollback capability
    $backupConfig = $null
    $configurationChanged = $false

    try {
        # === PRE-FLIGHT VALIDATION ===
        Write-Host "  Running pre-flight checks" -ForegroundColor Gray
        
        # 1. Parameter validation
        if ([string]::IsNullOrWhiteSpace($InterfaceName)) {
            throw "Interface name cannot be empty"
        }
        if ([string]::IsNullOrWhiteSpace($IPAddress)) {
            throw "IP address cannot be empty"
        }
        if ([string]::IsNullOrWhiteSpace($SubnetMask)) {
            throw "Subnet mask cannot be empty"
        }
        if ([string]::IsNullOrWhiteSpace($PrimaryDNS)) {
            throw "Primary DNS cannot be empty"
        }
        
        # 2. Validate IP address values
        if (-not (Test-ValidIPAddress -IPAddress $IPAddress)) {
            throw "Invalid IP address: $IPAddress"
        }
        
        # 3. Validate DNS values
        if (-not (Test-ValidDNSServer -DNSServer $PrimaryDNS)) {
            throw "Invalid Primary DNS address: $PrimaryDNS"
        }
        if ($SecondaryDNS -and -not (Test-ValidDNSServer -DNSServer $SecondaryDNS)) {
            throw "Invalid Secondary DNS address: $SecondaryDNS"
        }
        
        # 4. Validate Gateway value if provided
        if ($Gateway -and -not (Test-ValidIPAddress -IPAddress $Gateway)) {
            throw "Invalid Gateway address: $Gateway"
        }
        
        Write-LogMessage -Message "Parameter validation passed" -Level "DEBUG"
        
        # 5. Verify interface exists and is operational
        $adapter = Get-NetworkAdapterSafe -InterfaceName $InterfaceName
        if (-not $adapter) {
            throw "Interface '$InterfaceName' not found"
        }
        $nameProblem = Get-AdapterNameProblem -Name $InterfaceName
        if ($nameProblem) { throw $nameProblem }
        Write-LogMessage -Message "Interface verification successful: $InterfaceName" -Level "INFO"
        
        # 6. Check adapter status
        if ($adapter.Status -ne "Up") {
            Write-Host "  [WARN] Interface '$InterfaceName' status is: $($adapter.Status)" -ForegroundColor Yellow
            Write-Host "  Configuration may fail if the adapter is not connected" -ForegroundColor Yellow
            Write-LogMessage -Message "Warning: Interface status is $($adapter.Status), not Up" -Level "WARN"
        }

        if (-not $PSCmdlet.ShouldProcess($InterfaceName, "Configure static IPv4 address $IPAddress/$SubnetMask")) {
            Write-Host "Static IP configuration cancelled." -ForegroundColor Yellow
            Write-LogMessage -Message "Static IP configuration cancelled by ShouldProcess for $InterfaceName" -Level "WARN"
            return $false
        }
        
        # 7. Check for IP conflicts
        Write-Host "  Checking for IP conflicts" -ForegroundColor Gray
        if (Test-IPConflict -IPAddress $IPAddress -InterfaceName $InterfaceName) {
            Write-Host "  [WARNING] IP address $IPAddress may already be in use." -ForegroundColor Yellow
            if (-not $AcceptWarnings -and -not (Read-YesNo -Prompt "Continue anyway?" -Default $false)) {
                Write-Host "  Configuration cancelled by user due to IP conflict" -ForegroundColor Yellow
                Write-LogMessage -Message "Configuration cancelled by user after IP conflict was detected for $IPAddress" -Level "INFO"
                return $false
            }
        }
        
        # Backup current configuration for potential rollback
        Write-Host "  Creating configuration backup" -ForegroundColor Gray
        $backupConfig = Backup-NetworkConfiguration -InterfaceName $InterfaceName
        if ($backupConfig) {
            Write-LogMessage -Message "Current configuration backed up successfully" -Level "DEBUG"
        } else {
            throw "Cannot safely proceed without a configuration backup"
        }

        # Convert subnet mask to prefix length
        $prefixLength = Get-PrefixLength -SubnetInput $SubnetMask
        Write-LogMessage -Message "Subnet mask processed: $SubnetMask = /$prefixLength" -Level "INFO"
        
        # 7. Validate Gateway is in same subnet as IP (critical check!)
        $ipDetails = Get-IPv4NetworkDetails -IPAddress $IPAddress -PrefixLength $prefixLength
        if ($Gateway) {
            Write-Host "  Validating gateway subnet" -ForegroundColor Gray
            
            $gwDetails = Get-IPv4NetworkDetails -IPAddress $Gateway -PrefixLength $prefixLength
            
            # Compare networks
            if ($ipDetails.NetworkAddress -ne $gwDetails.NetworkAddress) {
                Write-Host "`n[ERROR] Gateway $Gateway is not in the same subnet as IP $IPAddress/$prefixLength" -ForegroundColor Red
                Write-Host "  IP Network: $($ipDetails.NetworkAddress)/$prefixLength" -ForegroundColor Yellow
                Write-Host "  Gateway Network: $($gwDetails.NetworkAddress)/$prefixLength" -ForegroundColor Yellow
                Write-LogMessage -Message "Gateway validation failed: Gateway $Gateway not in same subnet as IP $IPAddress (IP network: $($ipDetails.NetworkAddress), Gateway network: $($gwDetails.NetworkAddress))" -Level "ERROR"
                throw "Gateway must be in the same subnet as the IP address"
            }
            
            Write-LogMessage -Message "Gateway $Gateway validated successfully (network: $($ipDetails.NetworkAddress)/$prefixLength)" -Level "DEBUG"
            if ($prefixLength -lt 31 -and $gwDetails.IPValue -in @($ipDetails.NetworkValue, $ipDetails.BroadcastValue)) {
                throw 'Gateway cannot be the subnet network or broadcast address'
            }
        }

        # Validate IP is not gateway, broadcast, or network address
        Write-Host "  Validating IP configuration" -ForegroundColor Gray
        
        $ipOctets = $IPAddress -split '\.'
        $base = ($ipOctets[0..2] -join '.')
        
        # Check if IP matches gateway
        if ($Gateway -and $IPAddress -eq $Gateway) {
            Write-Host "`n[ERROR] Cannot set IP address to the gateway address ($Gateway)" -ForegroundColor Red
            Write-LogMessage -Message "Invalid configuration: IP address ($IPAddress) matches gateway address ($Gateway)" -Level "ERROR"
            return $false
        }
        
        # Check if IP is the network address for this subnet
        if ($prefixLength -lt 31 -and $ipDetails.IPValue -eq $ipDetails.NetworkValue) {
            Write-Host "`n[ERROR] Cannot set IP to network address ($($ipDetails.NetworkAddress)/$prefixLength)" -ForegroundColor Red
            Write-LogMessage -Message "Invalid configuration: IP address ($IPAddress) is the network address for /$prefixLength" -Level "ERROR"
            return $false
        }
        
        # Check if IP is the broadcast address for this subnet
        if ($prefixLength -lt 31 -and $ipDetails.IPValue -eq $ipDetails.BroadcastValue) {
            Write-Host "`n[ERROR] Cannot set IP to broadcast address ($($ipDetails.BroadcastAddress)/$prefixLength)" -ForegroundColor Red
            Write-LogMessage -Message "Invalid configuration: IP address ($IPAddress) is the broadcast address for /$prefixLength" -Level "ERROR"
            return $false
        }
        
        # Check if IP is .1 when it shouldn't be (common mistake - user enters gateway by accident)
        $lastOctet = [int]$ipOctets[3]
        if ($lastOctet -eq 1 -and $Gateway -and $Gateway -ne "$base.1") {
            Write-Host "`n[WARN] IP ends in .1 but gateway is $Gateway - is this intentional?" -ForegroundColor Yellow
            if (-not $AcceptWarnings -and -not (Read-YesNo -Prompt "Continue with IP $IPAddress and gateway $($Gateway)?" -Default $false)) {
                Write-Host "`n[ABORT] Configuration cancelled by user" -ForegroundColor Yellow
                Write-LogMessage -Message "Configuration cancelled by user after .1 IP confirmation prompt for $IPAddress" -Level "INFO"
                return $false
            }
        }

        # Disable DHCP before address changes so a lease cannot race the static apply.
        $configurationChanged = $true
        Set-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -Dhcp Disabled -ErrorAction Stop
        if ((Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction Stop).Dhcp -ne 'Disabled') {
            throw 'DHCP did not become disabled'
        }

        Write-Host "  Applying IP configuration" -ForegroundColor Gray
        # Manage the route independently. Never pass DefaultGateway to New-NetIPAddress.
        # Re-read on retry: a CIM error can occur after an address was created.
        $ipConfigured = $false
        for ($ipAttempt = 1; $ipAttempt -le $MaxRetries; $ipAttempt++) {
            try {
                $addresses = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address)
                $matching = @($addresses | Where-Object { $_.IPAddress -eq $IPAddress -and $_.PrefixLength -eq $prefixLength -and $_.PrefixOrigin -eq 'Manual' })
                $persistentAddresses = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore PersistentStore)
                $persistentMatch = @($persistentAddresses | Where-Object { $_.IPAddress -eq $IPAddress -and $_.PrefixLength -eq $prefixLength })
                if (-not $matching -or -not $persistentMatch) {
                    $oldTarget = @(@($addresses) + @($persistentAddresses) | Where-Object IPAddress -eq $IPAddress | Sort-Object IPAddress -Unique)
                    foreach ($address in $oldTarget) {
                        if (-not (Remove-IPv4AddressSafe -InterfaceName $InterfaceName -IPAddress $address.IPAddress)) {
                            throw "Could not remove old prefix or DHCP address for $IPAddress"
                        }
                    }
                    New-NetIPAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -IPAddress $IPAddress -PrefixLength $prefixLength -ErrorAction Stop | Out-Null
                } else {
                    Set-NetIPAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -IPAddress $IPAddress -SkipAsSource $false -ErrorAction Stop
                }
                Wait-IPv4AddressReady -InterfaceName $InterfaceName -IPAddress $IPAddress -PrefixLength $prefixLength
                if (-not (Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore PersistentStore |
                    Where-Object { $_.IPAddress -eq $IPAddress -and $_.PrefixLength -eq $prefixLength })) {
                    throw 'Static address was not saved in PersistentStore'
                }
                $ipConfigured = $true
                break
            } catch {
                if ($ipAttempt -eq $MaxRetries -or $_.Exception.Message -like 'Windows detected a duplicate*') { throw }
                Write-LogMessage -Message "Address attempt $ipAttempt failed: $_" -Level 'WARN'
                Start-Sleep -Seconds $RetryDelaySeconds
            }
        }
        if (-not $ipConfigured) { throw 'Static address did not become usable' }

        Write-Host "  Managing gateway route" -ForegroundColor Gray
        if (-not (Set-IPv4DefaultGatewaySafe -InterfaceName $InterfaceName -Gateway $Gateway)) {
            throw 'Failed to configure the default gateway'
        }
        # Keep old addresses until the replacement address and route are ready.
        $superseded = @(@(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address) + @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore PersistentStore) |
            Where-Object IPAddress -ne $IPAddress | Sort-Object IPAddress -Unique)
        foreach ($address in $superseded) {
            if (-not (Remove-IPv4AddressSafe -InterfaceName $InterfaceName -IPAddress $address.IPAddress)) {
                throw "Could not remove superseded address $($address.IPAddress)"
            }
        }

        # CRITICAL STEP 3: Configure DNS with retry mechanism
        Write-Host "  Configuring DNS" -ForegroundColor Gray
        $dnsServers = @()
        if ($PrimaryDNS) { $dnsServers += $PrimaryDNS }
        if ($SecondaryDNS) { $dnsServers += $SecondaryDNS }

        if ($dnsServers.Count -gt 0) {
            $dnsConfigured = $false
            
            for ($dnsAttempt = 1; $dnsAttempt -le $MaxRetries; $dnsAttempt++) {
                try {
                    Write-LogMessage -Message "Configuring DNS servers (attempt $dnsAttempt/$MaxRetries)" -Level "INFO"
                    
                    if (Set-IPv4DnsServersSafe -InterfaceName $InterfaceName -DNSServers $dnsServers) {
                        $dnsConfigured = $true
                        Write-LogMessage -Message "DNS servers configured and verified: $($dnsServers -join ', ')" -Level "INFO"
                        break
                    } else {
                        Write-LogMessage -Message "DNS verification failed on attempt $dnsAttempt" -Level "WARN"
                        if ($dnsAttempt -lt $MaxRetries) {
                            Start-Sleep -Seconds 1
                        }
                    }
                } catch {
                    Write-LogMessage -Message "Attempt $dnsAttempt to set DNS failed: $_" -Level "WARN"
                    if ($dnsAttempt -lt $MaxRetries) {
                        Start-Sleep -Seconds 1
                    }
                }
            }
            
            if (-not $dnsConfigured) {
                throw "DNS configuration did not verify"
            }
        } else {
            Write-LogMessage -Message "No DNS servers specified. Skipping DNS configuration." -Level "WARN"
        }

        # Clear DNS cache for immediate effect
        Write-Host "  Clearing DNS cache" -ForegroundColor Gray
        try {
            Clear-DnsClientCache -ErrorAction SilentlyContinue
            Write-LogMessage -Message "DNS cache cleared successfully" -Level "DEBUG"
        } catch {
            Write-LogMessage -Message "Could not clear DNS cache: $_" -Level "DEBUG"
        }
        
        # === FINAL STATE VERIFICATION ===
        Write-Host "  Performing final state verification" -ForegroundColor Gray
        Start-Sleep -Milliseconds 1500  # Give Windows time to settle (increased from 1000ms)
        Wait-IPv4AddressReady -InterfaceName $InterfaceName -IPAddress $IPAddress -PrefixLength $prefixLength
        
        $ipConfig = Get-NetIPConfiguration -InterfaceAlias $InterfaceName -ErrorAction Stop
        $verificationPassed = $true
        $verificationIssues = @()
        
        # Get IPv4Address (handle array or single object)
        $ipv4Info = if ($ipConfig.IPv4Address -is [array]) { 
            $ipConfig.IPv4Address | Where-Object { $_.IPAddress -eq $IPAddress } | Select-Object -First 1
        } else { 
            $ipConfig.IPv4Address 
        }
        
        # If we didn't find it by matching IP, try getting any IPv4 address
        if (-not $ipv4Info -and $ipConfig.IPv4Address) {
            $ipv4Info = if ($ipConfig.IPv4Address -is [array]) {
                $ipConfig.IPv4Address | Select-Object -First 1
            } else {
                $ipConfig.IPv4Address
            }
        }
        
        # Verify IP address
        if (-not $ipv4Info -or $ipv4Info.IPAddress -ne $IPAddress) {
            $actualIP = if ($ipv4Info) { $ipv4Info.IPAddress } else { "(none)" }
            $verificationIssues += "IP address mismatch (expected: $IPAddress, actual: $actualIP)"
            $verificationPassed = $false
        }
        
        # Verify prefix length
        if (-not $ipv4Info -or $ipv4Info.PrefixLength -ne $prefixLength) {
            $actualPrefix = if ($ipv4Info) { $ipv4Info.PrefixLength } else { "(none)" }
            $verificationIssues += "Prefix length mismatch (expected: /$prefixLength, actual: /$actualPrefix)"
            $verificationPassed = $false
        }
        
        # Verify gateway (if specified)
        if ($Gateway) {
            if (-not $ipConfig.IPv4DefaultGateway -or $ipConfig.IPv4DefaultGateway.NextHop -ne $Gateway) {
                $actualGw = if ($ipConfig.IPv4DefaultGateway) { $ipConfig.IPv4DefaultGateway.NextHop } else { "(none)" }
                $verificationIssues += "Gateway mismatch (expected: $Gateway, actual: $actualGw)"
                $verificationPassed = $false
            }
        }
        
        # Verify DNS
        $currentDNS = (Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses
        if (($currentDNS -join ',') -ne ($dnsServers -join ',')) {
            $verificationIssues += "DNS server order or values differ from the requested configuration"
            $verificationPassed = $false
        }
        
        # Verify DHCP is disabled
        $dhcpStatus = (Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4).Dhcp
        if ($dhcpStatus -ne 'Disabled') {
            $verificationIssues += "DHCP is still enabled (status: $dhcpStatus)"
            $verificationPassed = $false
        }
        
        if (-not $verificationPassed) { throw ($verificationIssues -join "; ") }

        # Keep DNS reachability as a quiet diagnostic; the apply step verifies configuration state.
        if ($verificationPassed -and $Gateway -and $currentDNS) {
            $reachableDns = @()
            foreach ($dnsServer in ($currentDNS | Where-Object { Test-ValidDNSServer -DNSServer $_ })) {
                if (Test-DNSConnectivity -DNSServer $dnsServer) {
                    $reachableDns += $dnsServer
                }
            }

            if ($reachableDns.Count -gt 0) {
                Write-LogMessage -Message "Post-configuration DNS diagnostic passed for: $($reachableDns -join ', ')" -Level "DEBUG"
            } elseif (Test-SystemDNSResolution) {
                Write-LogMessage -Message "Post-configuration DNS diagnostic passed via system resolver using configured DNS settings." -Level "DEBUG"
            } else {
                Write-LogMessage -Message "Post-configuration DNS diagnostic could not confirm reachability for configured DNS servers: $($currentDNS -join ', ')" -Level "DEBUG"
            }
        } elseif (-not $Gateway) {
            Write-LogMessage -Message "Skipped DNS reachability test because no gateway is configured" -Level "DEBUG"
        }
        
        # Show summary
        Write-Host "`n[OK] Static IP configuration successful" -ForegroundColor Green
        if ($verificationPassed) {
            Write-Host "  All parameters verified successfully" -ForegroundColor Green
        }
        
        Show-IPv4ConfigurationSummary -InterfaceName $InterfaceName -IPConfig $ipConfig -IPv4Address $ipv4Info -DHCPStatus $dhcpStatus
        
        Write-LogMessage -Message "Static IP configuration verified for ${InterfaceName}: $IPAddress/$prefixLength, gateway=$(if($Gateway){$Gateway}else{'none'}), dns=$($dnsServers -join ', ')" -Level "INFO"
        return $true
    } catch {
        $errorMessage = "Error: Unable to set static IP configuration. $_"
        Write-Host ""
        Write-Host "[FAIL] Configuration failed: $errorMessage" -ForegroundColor Red
        Write-LogMessage -Message $errorMessage -Level "CRITICAL"
        
        if ($configurationChanged -and $backupConfig) {
            Write-Host "`nRestoring previous network configuration" -ForegroundColor Yellow
            if (Restore-NetworkConfiguration -Backup $backupConfig) {
                Write-Host "[OK] Previous network settings restored" -ForegroundColor Green
            } else {
                Write-Host "[FAIL] Recovery incomplete. Use the saved backup and VM console to restore settings." -ForegroundColor Red
            }
        }
        return $false
    }
}

# Function to set DHCP configuration (optimized for speed and robustness)
function Set-DHCP {
    <#
    .SYNOPSIS
        Enables DHCP configuration on a network interface.
    
    .DESCRIPTION
        Switches a network interface to DHCP mode with automatic IP address assignment,
        including retry logic and validation.
    
    .PARAMETER InterfaceName
        The name of the network interface to configure.
    
    .PARAMETER MaxRetries
        Maximum number of attempts (default: 2).

    .PARAMETER RetryDelaySeconds
        Delay in seconds between retry attempts (default: 2).

    .PARAMETER LeaseTimeoutSeconds
        How long each attempt waits for a usable lease (default: 30). Switch ports running
        spanning tree without PortFast often need about 30 seconds before DHCP traffic passes.

    .EXAMPLE
        Set-DHCP -InterfaceName "Ethernet0"

    .NOTES
        Requires administrative privileges.
    #>
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='Medium')]
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$InterfaceName,

        [ValidateRange(1,10)]
        [int]$MaxRetries = 2,

        [ValidateRange(1,30)]
        [int]$RetryDelaySeconds = 2,

        [ValidateRange(5,120)]
        [int]$LeaseTimeoutSeconds = 30
    )

    # Input validation
    if ([string]::IsNullOrWhiteSpace($InterfaceName)) {
        Write-Host "Error: No interface name provided." -ForegroundColor Red
        Write-LogMessage -Message "Error: No interface name provided for DHCP configuration." -Level "ERROR"
        return $false
    }

    Write-LogMessage -Message "Switching to DHCP for interface: $InterfaceName" -Level "INFO"

    $nameProblem = Get-AdapterNameProblem -Name $InterfaceName
    if ($nameProblem) {
        Write-Host "[ERROR] $nameProblem" -ForegroundColor Red
        Write-LogMessage -Message "DHCP not enabled: the adapter name contains pattern characters" -Level "ERROR"
        return $false
    }

    # Validate interface exists and is operational
    try {
        $interface = Get-NetworkAdapterSafe -InterfaceName $InterfaceName
        if (-not $interface) {
            throw "Interface '$InterfaceName' not found"
        }
        if ($interface.Status -ne "Up") {
            Write-Host "Warning: Interface '$InterfaceName' is not 'Up' (status: $($interface.Status))" -ForegroundColor Yellow
            Write-LogMessage -Message "Interface '$InterfaceName' status: $($interface.Status)" -Level "WARN"
        }
    } catch {
        Write-Host "Error: Interface '$InterfaceName' not found." -ForegroundColor Red
        Write-LogMessage -Message "Interface '$InterfaceName' not found: $_" -Level "ERROR"
        return $false
    }

    if (-not $PSCmdlet.ShouldProcess($InterfaceName, "Enable DHCP and reset IPv4 DNS server addresses")) {
        Write-Host "DHCP configuration cancelled." -ForegroundColor Yellow
        Write-LogMessage -Message "DHCP configuration cancelled by ShouldProcess for $InterfaceName" -Level "WARN"
        return $false
    }

    $backupConfig = Backup-NetworkConfiguration -InterfaceName $InterfaceName
    if (-not $backupConfig) {
        Write-Host '[FAIL] Cannot safely proceed without a configuration backup.' -ForegroundColor Red
        return $false
    }
    # Retry mechanism for DHCP configuration
    for ($attempt = 1; $attempt -le $MaxRetries; $attempt++) {
        try {
            if ($MaxRetries -gt 1) {
                Write-Host "Configuring DHCP (attempt $attempt/$MaxRetries)" -ForegroundColor Cyan
            } else {
                Write-Host "Configuring DHCP" -ForegroundColor Cyan
            }
            
            # Step 1: Clear existing IP configuration (parallel operations where possible)
            Write-Host "  Releasing existing configuration" -ForegroundColor Gray
            Set-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -Dhcp Disabled -ErrorAction Stop
            if (-not (Set-IPv4DefaultGatewaySafe -InterfaceName $InterfaceName)) { throw 'Could not clear static default routes' }
            
            # Remove ALL existing IP addresses (IPv4 only for speed)
            # This ensures we clear both static IPs and APIPA addresses (169.254.x.x) left from previous configs
            $existingIPs = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address)
            if ($existingIPs) {
                foreach ($ip in $existingIPs) {
                    if (-not (Remove-IPv4AddressSafe -InterfaceName $InterfaceName -IPAddress $ip.IPAddress -PrefixLength $ip.PrefixLength)) {
                        throw "Could not remove old address $($ip.IPAddress)"
                    }
                }
            }

            # Step 2: Enable DHCP and reset DNS
            Write-Host "  Enabling DHCP" -ForegroundColor Gray

            Set-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -Dhcp Enabled -ErrorAction Stop
            if (-not (Reset-IPv4DnsServersSafe -InterfaceName $InterfaceName)) {
                throw "Failed to reset DNS server addresses"
            }

            Start-Sleep -Milliseconds 500
            $dhcpStatus = (Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction Stop).Dhcp
            if ($dhcpStatus -ne "Enabled") {
                throw "DHCP enable verification failed. Current DHCP status: $dhcpStatus"
            }

            # Step 3: Trigger DHCP renewal without disconnecting (important for Wi-Fi)
            Write-Host "  Renewing DHCP lease" -ForegroundColor Gray
            
            # DHCP is already enabled, so the Windows DHCP client keeps trying on its own. A renewal
            # that fails early (for example while a switch port is still blocking) is not final:
            # only a missing lease at the end of the wait fails this attempt.
            try {
                Invoke-InterfaceDHCPRenewal -InterfaceName $InterfaceName
            } catch {
                Write-Host "  DHCP renewal not confirmed yet; waiting for a lease" -ForegroundColor DarkYellow
                Write-LogMessage -Message "DHCP renewal on attempt $attempt not confirmed: $($_.Exception.Message)" -Level "WARN"
            }

            # Step 4: Wait for DHCP lease
            $maxWait = $LeaseTimeoutSeconds
            $waitInterval = 0.5 # Check every 500ms
            $waitTime = 0
            $dhcpSuccess = $false

            Write-Host "  Waiting for DHCP lease (timeout: ${maxWait}s)" -NoNewline -ForegroundColor Gray

            while ($waitTime -lt $maxWait -and -not $dhcpSuccess) {
                Start-Sleep -Milliseconds ($waitInterval * 1000)
                $waitTime += $waitInterval

                try {
                    $ipConfig = Get-NetIPConfiguration -InterfaceAlias $InterfaceName -ErrorAction SilentlyContinue
                    if ($ipConfig -and $ipConfig.IPv4Address -and $ipConfig.IPv4Address.IPAddress) {
                        
                        # Check if we got a valid DHCP address (not APIPA)
                        $lease = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address |
                            Where-Object { $_.PrefixOrigin -eq 'Dhcp' -and $_.AddressState -eq 'Preferred' -and
                                $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '0.0.0.0' })
                        if ($lease.Count -gt 0) {
                            $dhcpSuccess = $true
                            break
                        }
                    }
                } catch {
                    # Continue waiting - interface may not be ready yet
                    Write-LogMessage -Message "Waiting for DHCP address assignment: $_" -Level "DEBUG"
                }
                
                Write-Host "." -NoNewline -ForegroundColor Gray
            }
            Write-Host "" # New line after dots

            # Step 5: Clean up any APIPA addresses that may have been assigned during DHCP wait
            if ($dhcpSuccess) {
                # Remove any APIPA (169.254.x.x) or other stray IP addresses
                $allIPs = Get-NetIPAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue
                foreach ($ip in $allIPs) {
                    # Remove APIPA addresses or multiple IPs, keeping only the DHCP-assigned one
                    if ($ip.IPAddress -like "169.254.*" -or ($allIPs.Count -gt 1 -and $ip.PrefixOrigin -eq "WellKnown")) {
                        if (Remove-IPv4AddressSafe -InterfaceName $InterfaceName -IPAddress $ip.IPAddress -Quiet) {
                            Write-LogMessage -Message "Removed stray IP address: $($ip.IPAddress)" -Level "DEBUG"
                        }
                    }
                }
                
                # Re-fetch clean config
                Start-Sleep -Milliseconds 500
                $ipConfig = Get-NetIPConfiguration -InterfaceAlias $InterfaceName -ErrorAction Stop
                $dhcpStatus = (Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp
                
                Write-Host "`n[OK] DHCP configuration successful" -ForegroundColor Green
                Show-IPv4ConfigurationSummary -InterfaceName $InterfaceName -IPConfig $ipConfig -DHCPStatus $dhcpStatus
                
                Write-LogMessage -Message "DHCP configuration applied successfully for $InterfaceName in attempt $attempt." -Level "INFO"
                
                # Clear DNS cache for immediate effect
                Clear-DnsClientCache -ErrorAction SilentlyContinue
                
                return $true
            } else {
                # Check if we got APIPA address
                $ipConfig = Get-NetIPConfiguration -InterfaceAlias $InterfaceName -ErrorAction SilentlyContinue
                if ($ipConfig -and $ipConfig.IPv4Address.IPAddress -like "169.254.*") {
                    Write-Host "Warning: Received APIPA address ($($ipConfig.IPv4Address.IPAddress)). Network may have DHCP issues." -ForegroundColor Yellow
                    Write-LogMessage -Message "APIPA address assigned on attempt $attempt. Possible network DHCP issue." -Level "WARN"
                } else {
                    Write-Host "Warning: No valid IP address received within timeout period." -ForegroundColor Yellow
                    Write-LogMessage -Message "No valid IP address received on attempt $attempt." -Level "WARN"
                }

                if ($attempt -lt $MaxRetries) {
                    Write-Host "Retrying in $RetryDelaySeconds seconds" -ForegroundColor Yellow
                    Start-Sleep -Seconds $RetryDelaySeconds
                }
            }

        } catch {
            $errorMessage = "Attempt $attempt failed: $_"
            Write-Host $errorMessage -ForegroundColor Red
            Write-LogMessage -Message $errorMessage -Level "ERROR"
            
            if ($attempt -lt $MaxRetries) {
                Write-Host "Retrying in $RetryDelaySeconds seconds" -ForegroundColor Yellow
                Start-Sleep -Seconds $RetryDelaySeconds
            }
        }
    }

    # If we get here, all attempts failed
    Write-Host "Failed to configure DHCP after $MaxRetries attempts." -ForegroundColor Red
    Write-Host "Available interfaces:" -ForegroundColor Yellow
    Get-NetAdapter | Select-Object Name, Status, LinkSpeed | Format-Table -AutoSize | Out-Host
    Write-LogMessage -Message "Failed to configure DHCP for $InterfaceName after $MaxRetries attempts." -Level "CRITICAL"
    if (Restore-NetworkConfiguration -Backup $backupConfig) {
        Write-Host '[OK] Previous network settings restored.' -ForegroundColor Green
    } else {
        Write-Host '[FAIL] Recovery incomplete. Restore settings using the saved backup and local console.' -ForegroundColor Red
    }
    return $false
}
#endregion
