#region Diagnostics

function Test-DNSConnectivity {
    <#
    .SYNOPSIS
        Tests if a DNS server is reachable and can resolve names.
    
    .PARAMETER DNSServer
        The DNS server IP address to test.
    
    .PARAMETER TestDomains
        Domains to try for resolution tests.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory=$true)]
        [string]$DNSServer,
        
        [string[]]$TestDomains = @("dns.msftncsi.com", "www.msftconnecttest.com", "one.one.one.one"),

        [ValidateRange(1,3)]
        [int]$Attempts = 2
    )

    for ($attempt = 1; $attempt -le $Attempts; $attempt++) {
        foreach ($domain in $TestDomains) {
            try {
                $result = Resolve-DnsName -Name $domain -Server $DNSServer -Type A -QuickTimeout -ErrorAction Stop
                if ($result) { return $true }
            } catch {
                Write-LogMessage -Message "DNS connectivity test failed for $DNSServer resolving ${domain} (attempt $attempt/$Attempts): $($_.Exception.Message)" -Level "DEBUG"
            }
        }

        if ($attempt -lt $Attempts) {
            Start-Sleep -Milliseconds 500
        }
    }

    return $false
}

function Test-SystemDNSResolution {
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [string[]]$TestDomains = @("dns.msftncsi.com", "www.msftconnecttest.com", "one.one.one.one")
    )

    foreach ($domain in $TestDomains) {
        try {
            $result = Resolve-DnsName -Name $domain -Type A -QuickTimeout -ErrorAction Stop
            if ($result) { return $true }
        } catch {
            Write-LogMessage -Message "System DNS resolution test failed for ${domain}: $($_.Exception.Message)" -Level "DEBUG"
        }
    }

    return $false
}

function Get-IPv4PingStatistics {
    <#
    .SYNOPSIS
        Pings one or more IPv4 hosts and returns one result per target: Target, Sent, Received,
        Minimum, Maximum and Average (milliseconds; $null when nothing came back).

    .DESCRIPTION
        Uses System.Net.NetworkInformation.Ping, which behaves the same in Windows PowerShell 5.1
        and PowerShell 7 (Test-Connection returns different objects in each). All targets are
        pinged at the same time, once per round.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory=$true)][string[]]$Target,
        [ValidateRange(1,10)][int]$Count = 2,
        [ValidateRange(100,5000)][int]$TimeoutMs = 1000
    )

    $targets = @($Target | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    $times = @{}
    foreach ($name in $targets) { $times[$name] = New-Object System.Collections.Generic.List[long] }
    for ($round = 1; $round -le $Count; $round++) {
        $pending = @()
        foreach ($name in $targets) {
            $ping = New-Object System.Net.NetworkInformation.Ping
            try { $pending += [pscustomobject]@{ Target = $name; Ping = $ping; Task = $ping.SendPingAsync($name, $TimeoutMs) } }
            catch {
                $ping.Dispose()
                Write-LogMessage -Message "Ping to $name could not start: $($_.Exception.Message)" -Level "DEBUG"
            }
        }
        foreach ($item in $pending) {
            try {
                # The timeout covers name resolution as well; a reply never takes longer than this.
                if ($item.Task.Wait($TimeoutMs + 2000) -and $item.Task.Result.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) {
                    $times[$item.Target].Add($item.Task.Result.RoundtripTime)
                }
            } catch {
                Write-LogMessage -Message "Ping to $($item.Target) failed: $($_.Exception.InnerException.Message)" -Level "DEBUG"
            } finally {
                $item.Ping.Dispose()
            }
        }
    }

    foreach ($name in $targets) {
        $replies = $times[$name]
        $measure = if ($replies.Count) { $replies | Measure-Object -Minimum -Maximum -Average } else { $null }
        [pscustomobject]@{
            Target = $name
            Sent = $Count
            Received = $replies.Count
            Minimum = if ($measure) { [long]$measure.Minimum } else { $null }
            Maximum = if ($measure) { [long]$measure.Maximum } else { $null }
            Average = if ($measure) { [math]::Round($measure.Average, 1) } else { $null }
        }
    }
}

function Invoke-DontFragmentPing {
    <#
    .SYNOPSIS
        Sends one IPv4 ping with the Don't Fragment flag; returns $true only for an echo reply.
    .DESCRIPTION
        Windows PowerShell 5.1 Test-Connection has no Don't Fragment option, so this uses ping.exe.
        Its text is translated, but every echo reply line contains 'TTL='; errors such as
        "needs to be fragmented" or "unreachable" do not.
    #>
    param (
        [Parameter(Mandatory=$true)][string]$Target,
        [Parameter(Mandatory=$true)][int]$PayloadSize,
        [string]$SourceAddress = $null,
        [int]$TimeoutMs = 1000
    )

    $pingArgs = @('-n', '1', '-f', '-w', $TimeoutMs, '-l', $PayloadSize)
    if ($SourceAddress) { $pingArgs += @('-S', $SourceAddress) }
    $output = & ping.exe @($pingArgs + $Target) 2>&1
    return ($LASTEXITCODE -eq 0 -and (($output | Out-String) -match 'TTL='))
}

function Test-MTUSize {
    <#
    .SYNOPSIS
        Detects the largest IPv4 MTU that reaches a target without fragmentation.

    .DESCRIPTION
        Binary search between 576 and 1500 bytes with Don't Fragment pings: at most about
        twelve pings of up to one second each. Returns $null when even the smallest packet
        gets no reply, because then the path MTU cannot be measured.

    .PARAMETER Target
        Target host to test against (default: 8.8.8.8).

    .PARAMETER InterfaceAlias
        Network interface to test (optional).
    #>
    [CmdletBinding()]
    param (
        [string]$Target = "8.8.8.8",
        [string]$InterfaceAlias = $null
    )

    $maxMTU = 1500
    $minMTU = 576
    $headerBytes = 28  # IPv4 + ICMP headers

    Write-LogMessage -Message "Testing MTU size to $Target" -Level "DEBUG"
    
    $sourceAddress = $null
    if ($InterfaceAlias) {
        try {
            $sourceAddress = (Get-NetIPAddress -InterfaceAlias $InterfaceAlias -AddressFamily IPv4 -ErrorAction Stop |
                Where-Object { $_.IPAddress -notlike "169.254.*" } |
                Select-Object -First 1).IPAddress
        } catch {
            Write-LogMessage -Message "Could not determine source address for MTU test on ${InterfaceAlias}: $($_.Exception.Message)" -Level "DEBUG"
        }
    }

    $passes = {
        param ([int]$Mtu)
        try {
            return (Invoke-DontFragmentPing -Target $Target -PayloadSize ($Mtu - $headerBytes) -SourceAddress $sourceAddress)
        } catch {
            Write-LogMessage -Message "MTU probe of $Mtu bytes failed: $($_.Exception.Message)" -Level "DEBUG"
            return $false
        }
    }

    if (& $passes $maxMTU) {
        Write-LogMessage -Message "Optimal MTU detected: $maxMTU bytes" -Level "INFO"
        return $maxMTU
    }
    if (-not (& $passes $minMTU)) {
        Write-LogMessage -Message "MTU could not be measured: no reply to a $minMTU-byte unfragmented ping to $Target" -Level "WARN"
        return $null
    }

    # Invariant: $low passes, $high does not.
    $low = $minMTU
    $high = $maxMTU
    while ($high - $low -gt 1) {
        $middle = [int][math]::Floor(($low + $high) / 2)
        if (& $passes $middle) { $low = $middle } else { $high = $middle }
    }

    Write-LogMessage -Message "Optimal MTU detected: $low bytes" -Level "INFO"
    return $low
}

function Get-NetworkProfile {
    <#
    .SYNOPSIS
        Gets the network profile/category for an interface.
    
    .PARAMETER InterfaceAlias
        The network interface name.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory=$true)]
        [string]$InterfaceAlias
    )
    
    try {
        $adapter = Get-NetAdapter -Name $InterfaceAlias -ErrorAction Stop
        $netProfile = Get-NetConnectionProfile -InterfaceIndex $adapter.ifIndex -ErrorAction Stop
        return $netProfile.NetworkCategory
    } catch {
        Write-LogMessage -Message "Failed to get network profile for $InterfaceAlias - $($_.Exception.Message)" -Level "DEBUG"
        return "Unknown"
    }
}

function Get-NetworkPerformance {
    <#
    .SYNOPSIS
        Gets network performance statistics for an interface.
    
    .PARAMETER InterfaceName
        The network interface name.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory=$true)]
        [string]$InterfaceName
    )
    
    try {
        $adapter = Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ErrorAction Stop
        $stats = Get-NetAdapterStatistics -Name $InterfaceName -ErrorAction Stop
        
        return @{
            BytesSent = $stats.SentBytes
            BytesReceived = $stats.ReceivedBytes
            PacketsSent = $stats.SentUnicastPackets
            PacketsReceived = $stats.ReceivedUnicastPackets
            Errors = $stats.OutboundErrors + $stats.InboundErrors
            Discards = $stats.OutboundDiscardedPackets + $stats.InboundDiscardedPackets
            LinkSpeed = $adapter.LinkSpeed
            Timestamp = Get-Date
        }
    } catch {
        Write-LogMessage -Message "Failed to get network performance for $InterfaceName - $($_.Exception.Message)" -Level "DEBUG"
        return $null
    }
}

function Get-MACVendor {
    <#
    .SYNOPSIS
        Looks up the manufacturer/vendor of a network device by MAC address.
    
    .PARAMETER MACAddress
        The MAC address to lookup (any format: XX:XX:XX:XX:XX:XX, XX-XX-XX-XX-XX-XX, or XXXXXXXXXXXX).
    
    .PARAMETER UseCache
        Use cached results to avoid repeated API calls (default: true).
    
    .EXAMPLE
        Get-MACVendor -MACAddress "00:1A:2B:3C:4D:5E"
        Returns vendor information for the specified MAC address.
    #>
    [CmdletBinding()]
    [OutputType([string])]
    param (
        [Parameter(Mandatory=$true)]
        [string]$MACAddress,
        
        [Parameter(Mandatory=$false)]
        [bool]$UseCache = $true
    )
    
    # Initialize cache at script level if not exists
    if (-not $script:MACVendorCache) {
        $script:MACVendorCache = @{}
    }
    
    try {
        # Validate and normalize MAC address
        if ([string]::IsNullOrWhiteSpace($MACAddress)) {
            Write-LogMessage -Message "Empty MAC address provided" -Level "DEBUG"
            return "Invalid MAC"
        }
        
        # Normalize MAC address (remove separators, uppercase)
        $normalizedMAC = ($MACAddress -replace '[:\-\.\s]', '').ToUpper()
        
        # Validate length (should be 12 hex characters)
        if ($normalizedMAC.Length -ne 12) {
            Write-LogMessage -Message "Invalid MAC address length: $MACAddress (expected 12 hex digits)" -Level "DEBUG"
            return "Invalid MAC"
        }
        
        # Validate hex characters only
        if ($normalizedMAC -notmatch '^[0-9A-F]{12}$') {
            Write-LogMessage -Message "Invalid MAC address format: $MACAddress (must contain only hex digits)" -Level "DEBUG"
            return "Invalid MAC"
        }
        
        # Extract OUI (first 6 characters)
        $oui = $normalizedMAC.Substring(0, 6)
        
        # Check cache first
        if ($UseCache -and $script:MACVendorCache.ContainsKey($oui)) {
            return $script:MACVendorCache[$oui]
        }
        
        # Query API with timeout
        $apiUrl = "https://api.macvendors.com/$oui"
        $vendor = $null
        
        try {
            # Create web request with timeout
            $request = [System.Net.WebRequest]::Create($apiUrl)
            $request.Timeout = 2000  # 2 second timeout
            $response = $request.GetResponse()
            $stream = $response.GetResponseStream()
            $reader = New-Object System.IO.StreamReader($stream)
            $vendor = $reader.ReadToEnd()
            $reader.Close()
            $response.Close()
            
            # Cache the result
            if ($vendor -and $vendor -notmatch "error|not found") {
                $script:MACVendorCache[$oui] = $vendor
                Write-LogMessage -Message "MAC vendor lookup: $oui -> $vendor" -Level "DEBUG"
                return $vendor
            } else {
                # Don't cache - might be a temporary API issue
                return "Unknown Vendor"
            }
        } catch {
            # API failed or timeout - don't cache failures so we can retry when online
            if ($_.Exception.Message -match "404") {
                return "Unknown Vendor"
            } else {
                return "Lookup Failed"
            }
        }
        
    } catch {
        Write-LogMessage -Message "MAC vendor lookup error for $MACAddress - $($_.Exception.Message)" -Level "DEBUG"
        return "Unknown"
    }
}

# Function to test network connectivity using a specific interface (optimized)
function Test-NetworkConnectivity {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$InterfaceName,
        
        [bool]$QuickTest = $false
    )

    Write-Host "Performing network connectivity test on interface: $InterfaceName" -ForegroundColor Cyan
    if ($QuickTest) {
        Write-Host "(Running in quick test mode)" -ForegroundColor Yellow
    }
    Write-LogMessage -Message "Starting network connectivity test for interface: $InterfaceName (Quick: $QuickTest)" -Level "INFO"

    # Input validation
    if ([string]::IsNullOrWhiteSpace($InterfaceName)) {
        Write-Host "ERROR: No network interface is currently loaded." -ForegroundColor Red
        Write-LogMessage -Message "Error: No network interface is currently loaded." -Level "CRITICAL"
        return $false
    }

    # Validate interface exists
    if (-not (Test-ValidInterfaceName -InterfaceName $InterfaceName)) {
        Write-Host "ERROR: Interface '$InterfaceName' not found or inaccessible." -ForegroundColor Red
        Write-LogMessage -Message "Interface '$InterfaceName' not found or inaccessible." -Level "ERROR"
        return $false
    }

    # Fetch IP configuration with better error handling
    try {
        $ipConfig = Get-NetIPConfiguration -InterfaceAlias $InterfaceName -ErrorAction Stop
        if (-not $ipConfig.IPv4Address -or -not $ipConfig.IPv4Address.IPAddress) {
            Write-Host "ERROR: No IPv4 address configured on interface: $InterfaceName" -ForegroundColor Red
            Write-LogMessage -Message "No IPv4 address configured on interface: $InterfaceName" -Level "ERROR"
            return $false
        }
    } catch {
        Write-Host "ERROR: Failed to get network configuration for interface '$InterfaceName': $_" -ForegroundColor Red
        Write-LogMessage -Message "Failed to get network configuration for interface '$InterfaceName': $_" -Level "ERROR"
        return $false
    }

    $sourceIP = $ipConfig.IPv4Address.IPAddress
    Write-Host "Using source IP: $sourceIP" -ForegroundColor Cyan

    # Test results tracking
    $testResults = @{
        Gateway = $null
        PublicDNS = @()
        LocalDNS = @()
        DNSResolution = @()
        OverallSuccess = $true
    }

    # 1. Test Gateway Connection (Priority Test)
    if ($ipConfig.IPv4DefaultGateway -and $ipConfig.IPv4DefaultGateway.NextHop) {
        $gateway = $ipConfig.IPv4DefaultGateway.NextHop
        Write-Host "`nTesting Gateway connectivity..." -ForegroundColor Yellow
        Write-Host "Gateway: $gateway" -ForegroundColor White

        $pingCount = if ($QuickTest) { 2 } else { 4 }
        $gatewayResult = Get-IPv4PingStatistics -Target $gateway -Count $pingCount | Select-Object -First 1
        if ($gatewayResult -and $gatewayResult.Received -gt 0) {
            Write-Host "[OK] Gateway is reachable" -ForegroundColor Green
            Write-Host "  Response time: Min=$($gatewayResult.Minimum) ms, Max=$($gatewayResult.Maximum) ms, Avg=$($gatewayResult.Average) ms ($($gatewayResult.Received)/$pingCount replies)" -ForegroundColor Gray
            $testResults.Gateway = @{ Status = "Success"; IP = $gateway; AvgResponseTime = $gatewayResult.Average }
            Write-LogMessage -Message "Gateway $gateway is reachable. Avg: $($gatewayResult.Average) ms" -Level "INFO"
        } else {
            Write-Host "[FAIL] Gateway is unreachable" -ForegroundColor Red
            $testResults.Gateway = @{ Status = "Failed"; IP = $gateway; Error = 'No reply' }
            $testResults.OverallSuccess = $false
            Write-LogMessage -Message "Gateway $gateway is unreachable" -Level "ERROR"
        }
    } else {
        Write-Host "`n! No default gateway configured" -ForegroundColor DarkYellow
        Write-LogMessage -Message "No default gateway configured for interface $InterfaceName" -Level "WARN"
    }

    # 2. Test Public DNS Servers (Parallel)
    Write-Host "`nTesting Public DNS servers..." -ForegroundColor Yellow
    
    $publicDnsServers = if ($QuickTest) {
        @("1.1.1.1", "8.8.8.8")  # Quick test with only 2 servers
    } else {
        @("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9")
    }
    
    $pingCount = if ($QuickTest) { 2 } else { 3 }
    foreach ($result in @(Get-IPv4PingStatistics -Target $publicDnsServers -Count $pingCount)) {
        if ($result.Received -gt 0) {
            Write-Host "[OK] $($result.Target) - $($result.Average) ms" -ForegroundColor Green
            $testResults.PublicDNS += @{ Server = $result.Target; Status = "Success"; AvgResponseTime = $result.Average }
        } else {
            Write-Host "[FAIL] $($result.Target) - No reply" -ForegroundColor Red
            $testResults.PublicDNS += @{ Server = $result.Target; Status = "Failed"; Error = 'No reply' }
        }
    }

    # 3. Test Local DNS Servers
    if ($ipConfig.DnsServer -and $ipConfig.DnsServer.ServerAddresses) {
        Write-Host "`nTesting Local DNS servers..." -ForegroundColor Yellow
        
        $localServers = @($ipConfig.DnsServer.ServerAddresses | Where-Object { Test-ValidIPAddress -IPAddress $_ })
        if ($localServers.Count) {
            foreach ($result in @(Get-IPv4PingStatistics -Target $localServers -Count $pingCount)) {
                if ($result.Received -gt 0) {
                    Write-Host "[OK] $($result.Target) - $($result.Average) ms" -ForegroundColor Green
                    $testResults.LocalDNS += @{ Server = $result.Target; Status = "Success"; AvgResponseTime = $result.Average }
                } else {
                    # Many DNS servers do not answer pings; the resolution test below is what counts.
                    Write-Host "[FAIL] $($result.Target) - No reply to ping" -ForegroundColor Red
                    $testResults.LocalDNS += @{ Server = $result.Target; Status = "Failed"; Error = 'No reply' }
                }
            }
        }
    }

    # 4. Test DNS Resolution
    if (-not $QuickTest) {
        Write-Host "`nTesting DNS resolution..." -ForegroundColor Yellow
        
        $testDomains = @("google.com", "cloudflare.com")
        foreach ($domain in $testDomains) {
            try {
                $resolveResult = Resolve-DnsName -Name $domain -ErrorAction Stop
                if ($resolveResult) {
                    $resolvedIPs = $resolveResult | Where-Object { $_.Type -eq 'A' } | Select-Object -ExpandProperty IPAddress
                    if ($resolvedIPs) {
                        Write-Host "[OK] $domain -> $($resolvedIPs -join ', ')" -ForegroundColor Green
                        $testResults.DNSResolution += @{ Domain = $domain; Status = "Success"; IPs = $resolvedIPs }
                    }
                }
            } catch {
                Write-Host "[FAIL] $domain - Resolution failed" -ForegroundColor Red
                $testResults.DNSResolution += @{ Domain = $domain; Status = "Failed"; Error = $_.Exception.Message }
                $testResults.OverallSuccess = $false
            }
        }
    }

    # 5. Summary
    Write-Host ""
    Write-Host ("="*50) -ForegroundColor Cyan
    Write-Host "Network Test Summary for $InterfaceName" -ForegroundColor Cyan
    Write-Host ("="*50) -ForegroundColor Cyan

    $successCount = 0
    $totalTests = 0

    # Gateway summary
    if ($testResults.Gateway) {
        $totalTests++
        if ($testResults.Gateway.Status -eq "Success") { 
            $successCount++ 
            Write-Host "Gateway: [PASS]" -ForegroundColor Green
        } else {
            Write-Host "Gateway: [FAIL]" -ForegroundColor Red
        }
    }

    # DNS summary  
    $dnsSuccess = ($testResults.PublicDNS + $testResults.LocalDNS | Where-Object { $_.Status -eq "Success" }).Count
    $dnsTotal = ($testResults.PublicDNS + $testResults.LocalDNS).Count
    if ($dnsTotal -gt 0) {
        $totalTests++
        if ($dnsSuccess -gt 0) { 
            $successCount++
            Write-Host "DNS Connectivity: [PASS] ($dnsSuccess/$dnsTotal servers)" -ForegroundColor Green
        } else {
            Write-Host "DNS Connectivity: [FAIL] (0/$dnsTotal servers)" -ForegroundColor Red
        }
    }

    # DNS Resolution summary
    if ($testResults.DNSResolution.Count -gt 0) {
        $totalTests++
        $resolutionSuccess = ($testResults.DNSResolution | Where-Object { $_.Status -eq "Success" }).Count
        if ($resolutionSuccess -gt 0) {
            $successCount++
            Write-Host "DNS Resolution: [PASS] ($resolutionSuccess/$($testResults.DNSResolution.Count) domains)" -ForegroundColor Green
        } else {
            Write-Host "DNS Resolution: [FAIL]" -ForegroundColor Red
        }
    }
    
    # MTU Detection (if gateway test passed)
    if (-not $QuickTest -and $testResults.Gateway -and $testResults.Gateway.Status -eq "Success") {
        Write-Host ""
        Write-Host "MTU Detection: " -NoNewline
        try {
            $mtu = Test-MTUSize -Target $testResults.Gateway.IP -InterfaceAlias $InterfaceName
            if ($mtu) {
                Write-Host "$mtu bytes" -ForegroundColor Green
                Write-LogMessage -Message "Optimal MTU for ${InterfaceName}: $mtu bytes" -Level "INFO"
            } else {
                Write-Host "Unable to detect (the gateway does not answer unfragmented pings)" -ForegroundColor Gray
            }
        } catch {
            Write-Host "Unable to detect" -ForegroundColor Gray
        }
    }

    # Overall result
    $overallSuccess = $successCount -eq $totalTests -and $testResults.OverallSuccess
    if ($overallSuccess) {
        Write-Host ""
        Write-Host "Overall Result: [NETWORK OK]" -ForegroundColor Green
        Write-LogMessage -Message "Network connectivity test PASSED for interface $InterfaceName" -Level "INFO"
    } else {
        Write-Host ""
        Write-Host "Overall Result: [NETWORK ISSUES DETECTED]" -ForegroundColor Red
        Write-LogMessage -Message "Network connectivity test FAILED for interface $InterfaceName" -Level "WARN"
    }

    Write-Host ("="*50) -ForegroundColor Cyan
    return $overallSuccess
}

function Invoke-DNSLookup {
    [CmdletBinding()]
    param ()

    Write-Host ""
    Write-Host "=== DNS Lookup ===" -ForegroundColor Cyan
    Write-Host ""

    $hostName = (Read-Host "Enter hostname or IP to resolve").Trim()
    if ([string]::IsNullOrWhiteSpace($hostName)) {
        Write-Host "DNS lookup cancelled: no host entered." -ForegroundColor Yellow
        return
    }

    $recordInput = (Read-Host "Record type (A, AAAA, CNAME, MX, NS, PTR, TXT; default: A)").Trim().ToUpper()
    if ([string]::IsNullOrWhiteSpace($recordInput)) {
        $recordInput = "A"
    }

    $validTypes = @("A", "AAAA", "CNAME", "MX", "NS", "PTR", "TXT")
    if ($recordInput -notin $validTypes) {
        Write-Host "Invalid record type '$recordInput'. Using A." -ForegroundColor Yellow
        $recordInput = "A"
    }

    $serverInput = (Read-Host "DNS server [Enter=system default, or IPv4 address]").Trim()

    try {
        $params = @{
            Name = $hostName
            Type = $recordInput
            ErrorAction = "Stop"
        }

        if (-not [string]::IsNullOrWhiteSpace($serverInput)) {
            if (-not (Test-ValidDNSServer -DNSServer $serverInput)) {
                Write-Host "Invalid DNS server IPv4 address: $serverInput" -ForegroundColor Red
                return
            }
            $params["Server"] = $serverInput
        }

        Write-Host ""
        Write-Host "Resolving $hostName ($recordInput)..." -ForegroundColor Yellow
        $results = Resolve-DnsName @params

        if (-not $results) {
            Write-Host "No DNS records returned." -ForegroundColor Yellow
            return
        }

        $results |
            Select-Object Name, Type, TTL, IPAddress, NameHost, NameExchange, Preference, Strings |
            Format-Table -AutoSize

        Write-LogMessage -Message "DNS lookup completed for $hostName ($recordInput)" -Level "INFO"
    } catch {
        Write-Host "DNS lookup failed: $_" -ForegroundColor Red
        Write-LogMessage -Message "DNS lookup failed for ${hostName}: $_" -Level "ERROR"
    }
}

function Invoke-Traceroute {
    [CmdletBinding()]
    param ()

    Write-Host ""
    Write-Host "=== Traceroute ===" -ForegroundColor Cyan
    Write-Host ""

    $target = (Read-Host "Enter hostname or IP to trace").Trim()
    if ([string]::IsNullOrWhiteSpace($target)) {
        Write-Host "Traceroute cancelled: no target entered." -ForegroundColor Yellow
        return
    }

    $maxHopsInput = (Read-Host "Maximum hops (default: 30)").Trim()
    $maxHops = 30
    if (-not [string]::IsNullOrWhiteSpace($maxHopsInput)) {
        if (-not [int]::TryParse($maxHopsInput, [ref]$maxHops) -or $maxHops -lt 1 -or $maxHops -gt 255) {
            Write-Host "Invalid maximum hops. Using 30." -ForegroundColor Yellow
            $maxHops = 30
        }
    }

    $resolveInput = (Read-Host "Resolve hop hostnames? (y/n, default: n)").Trim().ToLower()
    $tracertArgs = @("-h", $maxHops.ToString())
    if ($resolveInput -ne "y") {
        $tracertArgs += "-d"
    }
    $tracertArgs += $target

    try {
        Write-Host ""
        Write-Host "Tracing route to $target..." -ForegroundColor Yellow
        Write-LogMessage -Message "Traceroute started for $target with max hops $maxHops" -Level "INFO"
        & tracert.exe @tracertArgs
        Write-LogMessage -Message "Traceroute completed for $target" -Level "INFO"
    } catch {
        Write-Host "Traceroute failed: $_" -ForegroundColor Red
        Write-LogMessage -Message "Traceroute failed for ${target}: $_" -Level "ERROR"
    }
}

function Test-TcpPort {
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$ComputerName,

        [Parameter(Mandatory=$true)]
        [ValidateRange(1,65535)]
        [int]$Port,

        [ValidateRange(100,30000)]
        [int]$TimeoutMs = 2000
    )

    $tcpClient = New-Object System.Net.Sockets.TcpClient
    try {
        $connectTask = $tcpClient.ConnectAsync($ComputerName, $Port)
        if (-not $connectTask.Wait($TimeoutMs)) {
            return $false
        }

        return $tcpClient.Connected
    } catch {
        return $false
    } finally {
        $tcpClient.Close()
        $tcpClient.Dispose()
    }
}

function Invoke-PortCheck {
    [CmdletBinding()]
    param ()

    Write-Host ""
    Write-Host "=== TCP Port Check ===" -ForegroundColor Cyan
    Write-Host ""

    $target = (Read-Host "Enter hostname or IP").Trim()
    if ([string]::IsNullOrWhiteSpace($target)) {
        Write-Host "Port check cancelled: no target entered." -ForegroundColor Yellow
        return
    }

    $portsInput = (Read-Host "Ports (comma-separated, default: 22,80,443,3389)").Trim()
    if ([string]::IsNullOrWhiteSpace($portsInput)) {
        $portsInput = "22,80,443,3389"
    }

    $ports = @()
    foreach ($portText in ($portsInput -split ",")) {
        $port = 0
        if ([int]::TryParse($portText.Trim(), [ref]$port) -and $port -ge 1 -and $port -le 65535) {
            $ports += $port
        } else {
            Write-Host "Skipping invalid port: $portText" -ForegroundColor Yellow
        }
    }

    if ($ports.Count -eq 0) {
        Write-Host "No valid ports entered." -ForegroundColor Red
        return
    }

    Write-Host ""
    Write-Host "Checking TCP ports on $target..." -ForegroundColor Yellow
    foreach ($port in ($ports | Sort-Object -Unique)) {
        $isOpen = Test-TcpPort -ComputerName $target -Port $port -TimeoutMs 2000
        if ($isOpen) {
            Write-Host "[OPEN]   $target`:$port" -ForegroundColor Green
        } else {
            Write-Host "[CLOSED] $target`:$port" -ForegroundColor Red
        }
    }

    Write-LogMessage -Message "TCP port check completed for $target ($($ports -join ', '))" -Level "INFO"
}

function Show-ARPTable {
    [CmdletBinding()]
    param (
        [string]$InterfaceName = $null
    )

    Write-Host ""
    Write-Host "=== ARP / Neighbor Table ===" -ForegroundColor Cyan
    Write-Host ""

    try {
        $neighbors = Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object {
                $_.IPAddress -notlike "224.*" -and
                $_.IPAddress -ne "255.255.255.255" -and
                -not [string]::IsNullOrWhiteSpace($_.LinkLayerAddress)
            }

        if ($InterfaceName) {
            $neighbors = $neighbors | Where-Object { $_.InterfaceAlias -eq $InterfaceName }
            Write-Host "Interface: $InterfaceName" -ForegroundColor Yellow
            Write-Host ""
        }

        if (-not $neighbors) {
            Write-Host "No IPv4 neighbor entries found." -ForegroundColor Yellow
            return
        }

        $neighbors |
            Sort-Object InterfaceAlias, IPAddress |
            Select-Object InterfaceAlias, IPAddress, LinkLayerAddress, State |
            Format-Table -AutoSize

        $scopeText = if ($InterfaceName) { " for $InterfaceName" } else { "" }
        Write-LogMessage -Message "ARP table displayed$scopeText" -Level "INFO"
    } catch {
        Write-Host "Failed to read ARP table: $_" -ForegroundColor Red
        Write-LogMessage -Message "Failed to read ARP table: $_" -Level "ERROR"
    }
}

function Invoke-MACVendorLookup {
    <#
    .SYNOPSIS
        Interactive MAC address vendor lookup tool.
    
    .DESCRIPTION
        Prompts user for a MAC address and displays manufacturer information.
        Includes comprehensive validation and error handling.
    #>
    [CmdletBinding()]
    param()
    
    Write-Host "`n" -NoNewline
    Write-Host ("="*60) -ForegroundColor Cyan
    Write-Host "MAC Address Vendor Lookup" -ForegroundColor Cyan
    Write-Host ("="*60) -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  Supported formats:" -ForegroundColor Gray
    Write-Host "    - XX:XX:XX:XX:XX:XX  (colon separated)" -ForegroundColor DarkGray
    Write-Host "    - XX-XX-XX-XX-XX-XX  (dash separated)" -ForegroundColor DarkGray
    Write-Host "    - XXXXXXXXXXXX       (no separators)" -ForegroundColor DarkGray
    Write-Host ""
    
    $attempts = 0
    $maxAttempts = 3
    
    while ($attempts -lt $maxAttempts) {
        $macInput = Read-Host "  Enter MAC address (or 'q' to cancel)"
        
        # Check for cancel
        if ($macInput.ToLower() -eq 'q') {
            Write-Host "`n[CANCELLED] MAC lookup cancelled" -ForegroundColor Yellow
            Write-LogMessage -Message "MAC vendor lookup cancelled by user" -Level "DEBUG"
            return
        }
        
        # Validate format
        $normalizedMAC = $macInput -replace '[:\-\.\s]', ''
        
        if ([string]::IsNullOrWhiteSpace($macInput)) {
            Write-Host "`n[ERROR] MAC address cannot be empty" -ForegroundColor Red
            $attempts++
            continue
        }
        
        if ($normalizedMAC.Length -ne 12) {
            Write-Host "`n[ERROR] Invalid MAC address length" -ForegroundColor Red
            Write-Host "  Expected: 12 hex digits (6 bytes)" -ForegroundColor Yellow
            Write-Host "  Received: $($normalizedMAC.Length) characters" -ForegroundColor Yellow
            $attempts++
            continue
        }
        
        if ($normalizedMAC -notmatch '^[0-9A-Fa-f]{12}$') {
            Write-Host "`n[ERROR] Invalid characters in MAC address" -ForegroundColor Red
            Write-Host "  Only hexadecimal digits (0-9, A-F) are allowed" -ForegroundColor Yellow
            $attempts++
            continue
        }
        
        # Valid MAC - proceed with lookup
        Write-Host ""
        Write-Host "  Normalized MAC: " -NoNewline -ForegroundColor Gray
        $formattedMAC = ($normalizedMAC.ToUpper() -split '(.{2})' | Where-Object { $_ }) -join ':'
        Write-Host "$formattedMAC" -ForegroundColor White
        Write-Host ""
        Write-Host "  Looking up vendor information..." -NoNewline -ForegroundColor Cyan
        
        try {
            $vendor = Get-MACVendor -MACAddress $macInput
            
            Write-Host "`r                                    `r" -NoNewline  # Clear the line
            
            if ($vendor -in @("Unknown", "Lookup Failed", "Invalid MAC", "Unknown Vendor")) {
                Write-Host "  [!] " -NoNewline -ForegroundColor Yellow
                Write-Host "Vendor: " -NoNewline -ForegroundColor Gray
                
                switch ($vendor) {
                    "Unknown Vendor" { 
                        Write-Host "Not found in database" -ForegroundColor Yellow 
                        Write-Host "  The OUI ($($normalizedMAC.Substring(0,6).ToUpper())) may be unregistered or recently assigned" -ForegroundColor DarkGray
                    }
                    "Lookup Failed" { 
                        Write-Host "API request failed" -ForegroundColor Red 
                        Write-Host "  Please check internet connectivity" -ForegroundColor DarkGray
                    }
                    "Invalid MAC" { 
                        Write-Host "Invalid format" -ForegroundColor Red 
                    }
                    default { 
                        Write-Host "Unknown" -ForegroundColor Gray 
                    }
                }
            } else {
                Write-Host "  [OK] " -NoNewline -ForegroundColor Green
                Write-Host "Vendor: " -NoNewline -ForegroundColor Gray
                Write-Host "$vendor" -ForegroundColor Cyan
                
                # Show OUI info
                $oui = $normalizedMAC.Substring(0, 6).ToUpper()
                Write-Host "  OUI: $($oui.Insert(2,':').Insert(5,':'))" -ForegroundColor DarkGray
            }
            
            Write-Host ""
            Write-LogMessage -Message "MAC vendor lookup: $macInput -> $vendor" -Level "INFO"
            return
            
        } catch {
            Write-Host "`r" -NoNewline
            Write-Host "`n[ERROR] Unexpected error during lookup" -ForegroundColor Red
            Write-Host "  $($_.Exception.Message)" -ForegroundColor Yellow
            Write-LogMessage -Message "MAC vendor lookup error: $($_.Exception.Message)" -Level "ERROR"
            return
        }
    }
    
    # Max attempts reached
    Write-Host "`n[ERROR] Maximum attempts ($maxAttempts) exceeded" -ForegroundColor Red
    Write-Host "  Returning to main menu" -ForegroundColor Yellow
    Write-LogMessage -Message "MAC vendor lookup failed: max attempts exceeded" -Level "WARN"
}
#endregion
