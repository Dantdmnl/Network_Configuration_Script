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

function Initialize-IcmpProbe {
    <#
    .SYNOPSIS
        Loads NetworkConfiguration.IcmpProbe, which pings from a chosen source address
        (IcmpSendEcho2Ex; System.Net.NetworkInformation.Ping cannot choose one). Returns $false
        when it cannot be loaded, such as in constrained language mode; callers then ping without
        a source address.
    #>
    if ('NetworkConfiguration.IcmpProbe' -as [type]) { return $true }
    if ($script:IcmpProbeFailed) { return $false }
    $code = @'
using System;
using System.Net;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
namespace NetworkConfiguration {
    public static class IcmpProbe {
        [DllImport("iphlpapi.dll", SetLastError = true)] static extern IntPtr IcmpCreateFile();
        [DllImport("iphlpapi.dll", SetLastError = true)] static extern bool IcmpCloseHandle(IntPtr handle);
        [DllImport("iphlpapi.dll", SetLastError = true)] static extern uint IcmpSendEcho2Ex(IntPtr handle, IntPtr evt, IntPtr apcRoutine, IntPtr apcContext,
            uint sourceAddress, uint destinationAddress, byte[] requestData, ushort requestSize, IntPtr requestOptions, IntPtr replyBuffer, uint replySize, uint timeout);
        // The round trip in milliseconds, or -1 without a reply. Status and RoundTripTime sit at
        // offsets 4 and 8 in both ICMP_ECHO_REPLY and ICMP_ECHO_REPLY32.
        public static long Send(string source, string target, int timeoutMs) {
            uint src = BitConverter.ToUInt32(IPAddress.Parse(source).GetAddressBytes(), 0);
            uint dst = BitConverter.ToUInt32(IPAddress.Parse(target).GetAddressBytes(), 0);
            byte[] data = new byte[32];
            int replySize = 64 + data.Length + 8 + 16;
            IntPtr reply = Marshal.AllocHGlobal(replySize);
            IntPtr handle = IcmpCreateFile();
            try {
                if (handle == IntPtr.Zero || handle == new IntPtr(-1)) { return -1; }
                uint count = IcmpSendEcho2Ex(handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, src, dst, data, (ushort)data.Length, IntPtr.Zero, reply, (uint)replySize, (uint)timeoutMs);
                if (count == 0 || Marshal.ReadInt32(reply, 4) != 0) { return -1; }
                return (uint)Marshal.ReadInt32(reply, 8);
            } finally {
                if (handle != IntPtr.Zero && handle != new IntPtr(-1)) { IcmpCloseHandle(handle); }
                Marshal.FreeHGlobal(reply);
            }
        }
        public static long[] SendMany(string source, string[] targets, int timeoutMs) {
            long[] results = new long[targets.Length];
            Task[] tasks = new Task[targets.Length];
            for (int i = 0; i < targets.Length; i++) {
                int k = i;
                tasks[k] = Task.Run(() => { results[k] = Send(source, targets[k], timeoutMs); });
            }
            Task.WaitAll(tasks);
            return results;
        }
    }
}
'@
    try {
        Add-Type -TypeDefinition $code -ErrorAction Stop
        return $true
    } catch {
        $script:IcmpProbeFailed = $true
        Write-LogMessage -Message "Pings from a chosen adapter are not available; using the default route: $($_.Exception.Message)" -Level "WARN"
        return $false
    }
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
        [ValidateRange(100,5000)][int]$TimeoutMs = 1000,
        # Send from this IPv4 address of one adapter, so the pings use that adapter (Windows sends a
        # packet only on the interface that owns its source address). Targets must be IPv4 addresses.
        [string]$SourceAddress
    )

    $targets = @($Target | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    $times = @{}
    foreach ($name in $targets) { $times[$name] = New-Object System.Collections.Generic.List[long] }
    $bound = $false
    if ($SourceAddress -and $targets.Count -and (Initialize-IcmpProbe)) {
        $bound = $true
        $addresses = @($targets | ForEach-Object { $parsed = $null; if ([System.Net.IPAddress]::TryParse($_, [ref]$parsed) -and $parsed.AddressFamily -eq 'InterNetwork') { $parsed.ToString() } else { '0.0.0.0' } })
        for ($round = 1; $round -le $Count; $round++) {
            $results = [NetworkConfiguration.IcmpProbe]::SendMany($SourceAddress, [string[]]$addresses, $TimeoutMs)
            for ($i = 0; $i -lt $targets.Count; $i++) { if ($addresses[$i] -ne '0.0.0.0' -and $results[$i] -ge 0) { $times[$targets[$i]].Add($results[$i]) } }
        }
    }
    for ($round = 1; $round -le $Count -and -not $bound; $round++) {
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
        $adapter = Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceAlias)) -ErrorAction Stop
        $netProfile = @(Get-NetConnectionProfile -InterfaceIndex $adapter.ifIndex -ErrorAction Stop)[0]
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

function Test-LocallyAdministeredMac {
    <#
    .SYNOPSIS
        True for a locally administered MAC address (the second bit of the first byte): Windows'
        random hardware addresses for Wi-Fi, and most virtual, VPN and tunnel adapters. No vendor
        is registered for these. Pure function.
    #>
    param ([string]$MACAddress)
    $digits = ([string]$MACAddress -replace '[:\-\.\s]', '')
    if ($digits -notmatch '^[0-9A-Fa-f]{12}$') { return $false }
    return (([Convert]::ToInt32($digits.Substring(0, 2), 16) -band 2) -ne 0)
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

        # Random Wi-Fi addresses and virtual adapters: no vendor registers these, so they are not
        # sent anywhere.
        if (Test-LocallyAdministeredMac -MACAddress $normalizedMAC) { return 'Locally administered' }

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
            # An IPv6-only adapter is tested over IPv6 alone.
            Write-Host "[i] No IPv4 address on $InterfaceName; testing IPv6 only." -ForegroundColor Yellow
            Write-LogMessage -Message "No IPv4 address configured on interface: $InterfaceName; IPv6 only" -Level "WARN"
            $ipv6Only = if ($ipConfig.InterfaceIndex) { Test-IPv6Connectivity -InterfaceIndex ([int]$ipConfig.InterfaceIndex) -QuickTest $QuickTest } else { $null }
            Write-Host ""
            if ($ipv6Only -eq 'Works') {
                Write-Host "Overall Result: [NETWORK OK] (IPv6 only)" -ForegroundColor Green
                return $true
            }
            Write-Host "Overall Result: [NETWORK ISSUES DETECTED] (no IPv4 address, and IPv6 does not reach the internet)" -ForegroundColor Red
            return $false
        }
    } catch {
        Write-Host "ERROR: Failed to get network configuration for interface '$InterfaceName': $_" -ForegroundColor Red
        Write-LogMessage -Message "Failed to get network configuration for interface '$InterfaceName': $_" -Level "ERROR"
        return $false
    }

    # One address, preferably not a temporary 169.254 one. Pings are sent from it, so they leave
    # through this adapter instead of the one Windows would pick (another adapter's route could
    # otherwise make an adapter without internet access look fine).
    $sourceIP = @(@($ipConfig.IPv4Address) | Sort-Object { $_.IPAddress -like '169.254.*' } | ForEach-Object { [string]$_.IPAddress })[0]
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
    # With more than one default route, the one Windows prefers (lowest metric).
    $gateway = @(@($ipConfig.IPv4DefaultGateway) | Where-Object { $_ -and $_.NextHop -and $_.NextHop -ne '0.0.0.0' } |
        Sort-Object { [int]$_.RouteMetric } | ForEach-Object { [string]$_.NextHop })[0]
    if ($gateway) {
        Write-Host "`nTesting Gateway connectivity" -ForegroundColor Yellow
        Write-Host "Gateway: $gateway" -ForegroundColor White

        $pingCount = if ($QuickTest) { 2 } else { 4 }
        $gatewayResult = Get-IPv4PingStatistics -Target $gateway -Count $pingCount -SourceAddress $sourceIP | Select-Object -First 1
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
    Write-Host "`nTesting Public DNS servers" -ForegroundColor Yellow
    
    $publicDnsServers = if ($QuickTest) {
        @("1.1.1.1", "8.8.8.8")  # Quick test with only 2 servers
    } else {
        @("1.1.1.1", "1.0.0.1", "8.8.8.8", "8.8.4.4", "9.9.9.9")
    }
    
    $pingCount = if ($QuickTest) { 2 } else { 3 }
    foreach ($result in @(Get-IPv4PingStatistics -Target $publicDnsServers -Count $pingCount -SourceAddress $sourceIP)) {
        if ($result.Received -gt 0) {
            Write-Host "[OK] $($result.Target) - $($result.Average) ms" -ForegroundColor Green
            $testResults.PublicDNS += @{ Server = $result.Target; Status = "Success"; AvgResponseTime = $result.Average }
        } else {
            Write-Host "[FAIL] $($result.Target) - No reply" -ForegroundColor Red
            $testResults.PublicDNS += @{ Server = $result.Target; Status = "Failed"; Error = 'No reply' }
        }
    }

    # 3. Test Local DNS Servers
    $localServers = @($ipConfig.DnsServer.ServerAddresses | Where-Object { $_ -and (Test-ValidIPAddress -IPAddress $_) })
    if ($localServers.Count) {
        Write-Host "`nTesting this adapter's DNS servers" -ForegroundColor Yellow
        if ($localServers.Count) {
            foreach ($result in @(Get-IPv4PingStatistics -Target $localServers -Count $pingCount -SourceAddress $sourceIP)) {
                if ($result.Received -gt 0) {
                    Write-Host "[OK] $($result.Target) - $($result.Average) ms" -ForegroundColor Green
                    $testResults.LocalDNS += @{ Server = $result.Target; Status = "Success"; AvgResponseTime = $result.Average }
                } else {
                    # Many DNS servers do not answer pings; the resolution test below is what counts.
                    Write-Host "[WARN] $($result.Target) - No reply to ping (many DNS servers do not answer pings)" -ForegroundColor Yellow
                    $testResults.LocalDNS += @{ Server = $result.Target; Status = "Failed"; Error = 'No reply' }
                }
            }
        }
    }

    # 4. Test DNS Resolution
    if (-not $QuickTest) {
        Write-Host "`nTesting DNS resolution" -ForegroundColor Yellow
        
        # Ask this adapter's own DNS servers, in order, as Windows does; without any, the system resolver.
        $resolvers = @($ipConfig.DnsServer.ServerAddresses | Where-Object { Test-ValidIPAddress -IPAddress $_ })
        if ($resolvers.Count) { Write-Host "Using this adapter's DNS servers: $($resolvers -join ', ')" -ForegroundColor Gray }
        else { Write-Host "This adapter has no DNS servers of its own; using the system resolver." -ForegroundColor Gray }
        $testDomains = @("google.com", "cloudflare.com")
        foreach ($domain in $testDomains) {
            try {
                # -DnsOnly: an answer from the hosts file or NetBIOS does not prove that DNS works.
                $answer = $null
                $lastError = $null
                foreach ($server in @(if ($resolvers.Count) { $resolvers } else { $null })) {
                    $query = @{ Name = $domain; Type = 'A'; DnsOnly = $true; ErrorAction = 'Stop' }
                    if ($server) { $query.Server = $server }
                    try { $answer = @(Resolve-DnsName @query); break } catch { $lastError = $_ }
                }
                if ($null -eq $answer) { throw $lastError }
                $resolvedIPs = @($answer | Where-Object { $_.Type -eq 'A' } | ForEach-Object { $_.IPAddress })
                if ($resolvedIPs.Count) {
                    Write-Host "[OK] $domain -> $($resolvedIPs -join ', ')" -ForegroundColor Green
                    $testResults.DNSResolution += @{ Domain = $domain; Status = "Success"; IPs = $resolvedIPs }
                } else {
                    Write-Host "[FAIL] $domain - No IPv4 address in the answer" -ForegroundColor Red
                    $testResults.DNSResolution += @{ Domain = $domain; Status = "Failed"; Error = 'No A record' }
                    $testResults.OverallSuccess = $false
                }
            } catch {
                Write-Host "[FAIL] $domain - Resolution failed" -ForegroundColor Red
                $testResults.DNSResolution += @{ Domain = $domain; Status = "Failed"; Error = $_.Exception.Message }
                $testResults.OverallSuccess = $false
            }
        }
    }

    # 5. IPv6. Many networks offer none, so it informs but does not decide the overall result.
    $ipv6Status = if ($ipConfig.InterfaceIndex) { Test-IPv6Connectivity -InterfaceIndex ([int]$ipConfig.InterfaceIndex) -QuickTest $QuickTest } else { $null }

    # 6. Summary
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
    # @(): in Windows PowerShell 5.1 one matching hashtable would count its keys instead.
    $dnsSuccess = @(@($testResults.PublicDNS) + @($testResults.LocalDNS) | Where-Object { $_.Status -eq "Success" }).Count
    $dnsTotal = @(@($testResults.PublicDNS) + @($testResults.LocalDNS)).Count
    $resolutionWorks = @($testResults.DNSResolution | Where-Object { $_.Status -eq "Success" }).Count -gt 0
    if ($dnsTotal -gt 0) {
        $totalTests++
        if ($dnsSuccess -gt 0) {
            $successCount++
            Write-Host "DNS Connectivity: [PASS] ($dnsSuccess/$dnsTotal servers)" -ForegroundColor Green
        } elseif ($resolutionWorks) {
            # Networks that block ping still resolve names; that is what DNS is for.
            $successCount++
            Write-Host "DNS Connectivity: [WARN] no server answered a ping, but names resolve (ping is probably blocked)" -ForegroundColor Yellow
        } else {
            Write-Host "DNS Connectivity: [FAIL] (0/$dnsTotal servers)" -ForegroundColor Red
        }
    }

    # DNS Resolution summary
    if ($testResults.DNSResolution.Count -gt 0) {
        $totalTests++
        $resolutionSuccess = @($testResults.DNSResolution | Where-Object { $_.Status -eq "Success" }).Count
        if ($resolutionSuccess -gt 0) {
            $successCount++
            Write-Host "DNS Resolution: [PASS] ($resolutionSuccess/$($testResults.DNSResolution.Count) domains)" -ForegroundColor Green
        } else {
            Write-Host "DNS Resolution: [FAIL]" -ForegroundColor Red
        }
    }
    
    switch ($ipv6Status) {
        'Works' { Write-Host "IPv6: [PASS]" -ForegroundColor Green }
        'NoInternet' { Write-Host "IPv6: [WARN] set up, but the internet is not reachable over IPv6; apps fall back to IPv4, sometimes after a delay" -ForegroundColor Yellow }
        'LocalOnly' { Write-Host "IPv6: [INFO] local network only" -ForegroundColor Gray }
        'Unavailable' { Write-Host "IPv6: [INFO] not offered by this network" -ForegroundColor Gray }
        'Off' { Write-Host "IPv6: [INFO] turned off for this adapter" -ForegroundColor Gray }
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
        if (-not $gateway) {
            # Host-only, direct-cable and some VPN adapters have no gateway on purpose.
            Write-Host "This adapter has no default gateway, so it reaches only its own network. That is normal for" -ForegroundColor Gray
            Write-Host "host-only, direct-cable and some VPN adapters; the internet is then reached through another adapter." -ForegroundColor Gray
        }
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

    $hostName = Read-ToolInput -Prompt "Enter hostname or IP to resolve" -Kind Host
    if ([string]::IsNullOrWhiteSpace($hostName)) {
        Write-Host "DNS lookup cancelled: no host entered." -ForegroundColor Yellow
        return
    }

    $recordInput = (Read-Host "Record type (A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT; default: A)").Trim().ToUpper()
    if ([string]::IsNullOrWhiteSpace($recordInput)) {
        $recordInput = "A"
    }

    $validTypes = @("A", "AAAA", "CNAME", "MX", "NS", "PTR", "SOA", "SRV", "TXT")
    if ($recordInput -notin $validTypes) {
        Write-Host "Invalid record type '$recordInput'. Using A." -ForegroundColor Yellow
        $recordInput = "A"
    }

    $serverInput = Read-ToolInput -Prompt "DNS server [Enter=system default, or an IPv4 or IPv6 address]" -Kind DnsServer

    try {
        $params = @{
            Name = $hostName
            Type = $recordInput
            ErrorAction = "Stop"
        }

        if (-not [string]::IsNullOrWhiteSpace($serverInput)) {
            if (-not (Test-ValidDnsServerAddress -Address $serverInput)) {
                Write-Host "Not a usable DNS server address: $serverInput" -ForegroundColor Red
                return
            }
            $params["Server"] = $serverInput
        }

        Write-Host ""
        Write-Host "Resolving $hostName ($recordInput)" -ForegroundColor Yellow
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

    $target = Read-ToolInput -Prompt "Enter hostname or IP to trace" -Kind Host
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

    # An address decides the IP version itself; for a name, ask.
    $version = if (Test-ValidIPv6Address -IPAddress $target) { "-6" } elseif (Test-ValidIPAddress -IPAddress $target) { "-4" }
        elseif ((Read-Host "IP version for this name (4 or 6, default: 4)").Trim() -eq "6") { "-6" } else { "-4" }
    $resolveInput = (Read-Host "Resolve hop hostnames? (y/n, default: n)").Trim().ToLower()
    $tracertArgs = @($version, "-h", $maxHops.ToString())
    if ($resolveInput -ne "y") {
        $tracertArgs += "-d"
    }
    $tracertArgs += $target

    try {
        Write-Host ""
        Write-Host "Tracing route to $target" -ForegroundColor Yellow
        Write-LogMessage -Message "Traceroute started for $target with max hops $maxHops" -Level "INFO"
        & tracert.exe @tracertArgs
        Write-LogMessage -Message "Traceroute completed for $target" -Level "INFO"
    } catch {
        Write-Host "Traceroute failed: $_" -ForegroundColor Red
        Write-LogMessage -Message "Traceroute failed for ${target}: $_" -Level "ERROR"
    }
}

function Get-HostIPAddresses {
    <# .SYNOPSIS
        The IPv4 and IPv6 addresses of a host name, or the address itself. Empty when it does not resolve.
    #>
    param ([Parameter(Mandatory=$true)][string]$ComputerName)
    $parsed = $null
    if ([System.Net.IPAddress]::TryParse($ComputerName, [ref]$parsed)) { return $parsed }
    try {
        return @([System.Net.Dns]::GetHostAddresses($ComputerName) | Where-Object {
            $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetwork -or $_.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6 })
    } catch {
        Write-LogMessage -Message "Could not resolve ${ComputerName}: $($_.Exception.Message)" -Level "DEBUG"
        return
    }
}

function Test-TcpPort {
    <# .SYNOPSIS
        Whether a TCP port accepts connections. Tries the host's IPv6 and IPv4 addresses in the
        order DNS gives them, within one timeout: a TcpClient made without an address family is
        IPv4-only in Windows PowerShell 5.1.
    #>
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

    $deadline = [DateTime]::UtcNow.AddMilliseconds($TimeoutMs)
    foreach ($address in @(Get-HostIPAddresses -ComputerName $ComputerName | Select-Object -First 4)) {
        $remaining = [int]($deadline - [DateTime]::UtcNow).TotalMilliseconds
        if ($remaining -le 0) { break }
        $tcpClient = New-Object System.Net.Sockets.TcpClient -ArgumentList $address.AddressFamily
        try {
            $connectTask = $tcpClient.ConnectAsync($address, $Port)
            if ($connectTask.Wait($remaining) -and $tcpClient.Connected) { return $true }
        } catch {
            Write-LogMessage -Message "TCP connect to ${address}:$Port failed: $($_.Exception.Message)" -Level "DEBUG"
        } finally {
            $tcpClient.Close()
            $tcpClient.Dispose()
        }
    }
    return $false
}

function Invoke-PortCheck {
    [CmdletBinding()]
    param ()

    Write-Host ""
    Write-Host "=== TCP Port Check ===" -ForegroundColor Cyan
    Write-Host ""

    $target = Read-ToolInput -Prompt "Enter hostname or IP" -Kind Host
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
    Write-Host "Checking TCP ports on $target" -ForegroundColor Yellow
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

function Get-NeighborEntries {
    <#
    .SYNOPSIS
        The IPv4 (ARP) and IPv6 neighbors Windows knows, without multicast, broadcast and empty
        entries. Family is IPv4, IPv6 or Both.
    #>
    param ([string]$InterfaceName, [ValidateSet('IPv4', 'IPv6', 'Both')][string]$Family = 'Both')
    $families = if ($Family -eq 'Both') { @('IPv4', 'IPv6') } else { @($Family) }
    $entries = foreach ($addressFamily in $families) {
        Get-NetNeighbor -AddressFamily $addressFamily -ErrorAction SilentlyContinue | Where-Object {
            $ip = [string]$_.IPAddress
            $mac = [string]$_.LinkLayerAddress
            $mac -and $mac -notmatch '^(00-?){5}00$' -and $mac -notmatch '^(FF-?){5}FF$' -and
            $ip -notmatch '^(22[4-9]|23\d)\.' -and $ip -ne '255.255.255.255' -and $ip -notmatch '^ff[0-9a-f]{2}:' -and
            [string]$_.State -ne 'Unreachable'
        }
    }
    if ($InterfaceName) { $entries = @($entries | Where-Object { $_.InterfaceAlias -eq $InterfaceName }) }
    $sortKey = {
        $parsed = $null
        if ([System.Net.IPAddress]::TryParse((([string]$_.IPAddress) -split '%')[0], [ref]$parsed)) { ($parsed.GetAddressBytes() | ForEach-Object { '{0:x2}' -f $_ }) -join '' } else { [string]$_.IPAddress }
    }
    return @($entries | Sort-Object InterfaceAlias, @{ Expression = { [int]([string]$_.IPAddress -match ':') } }, @{ Expression = $sortKey })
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
        $neighbors = @(Get-NeighborEntries -InterfaceName $InterfaceName -Family Both)
        if ($InterfaceName) {
            Write-Host "Interface: $InterfaceName" -ForegroundColor Yellow
            Write-Host ""
        }

        if (-not $neighbors.Count) {
            Write-Host "No IPv4 or IPv6 neighbor entries found." -ForegroundColor Yellow
            return
        }

        $neighbors |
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
            
            if ($vendor -eq 'Locally administered') {
                Write-Host "  [i] " -NoNewline -ForegroundColor Cyan
                Write-Host "Locally administered address" -ForegroundColor White
                Write-Host "  Windows or software chose it (a random Wi-Fi address, or a virtual or VPN adapter)," -ForegroundColor DarkGray
                Write-Host "  so no vendor is registered for it. Nothing was looked up online." -ForegroundColor DarkGray
                Write-LogMessage -Message "MAC vendor lookup: locally administered address, not looked up" -Level "DEBUG"
                return
            }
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

#region Tool input history

function Test-ToolHistoryValue {
    <# .SYNOPSIS
        Whether a text can go into the tool history: one line of at most 255 characters. Pure function.
    #>
    param ($Value)
    return ($Value -is [string] -and $Value -match '^[^\x00-\x1f]{1,255}$' -and $Value.Trim() -eq $Value)
}

function Get-ToolHistory {
    <#
    .SYNOPSIS
        The values typed earlier in the network tools, most recent first. Kind is Host (host names
        and addresses), DnsServer or Ports. Empty when there are none or the file cannot be read.
    .DESCRIPTION
        The history stays on this PC (tool_history.json in the data folder). Deleting all local
        data removes it, and the data export includes it.
    #>
    param (
        [Parameter(Mandatory=$true)][ValidateSet('Host', 'DnsServer', 'Ports')][string]$Kind,
        [string]$Path = $script:ToolHistoryPath
    )
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return @() }
    try { $stored = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
    catch {
        Write-LogMessage -Message "Tool history could not be read: $($_.Exception.Message)" -Level "DEBUG"
        return @()
    }
    if (-not $stored -or -not $stored.PSObject.Properties[$Kind]) { return @() }
    return @(@($stored.$Kind) | Where-Object { Test-ToolHistoryValue -Value $_ } | Select-Object -First 10)
}

function Add-ToolHistory {
    <# .SYNOPSIS
        Puts a value first in the tool history of its kind, which keeps the last 10 different ones.
        Never fails: the history is a convenience.
    #>
    param (
        [Parameter(Mandatory=$true)][ValidateSet('Host', 'DnsServer', 'Ports')][string]$Kind,
        [string]$Value,
        [string]$Path = $script:ToolHistoryPath
    )
    $Value = ([string]$Value).Trim()
    if (-not $Path -or -not (Test-ToolHistoryValue -Value $Value)) { return }
    try {
        $history = [ordered]@{}
        foreach ($name in @('Host', 'DnsServer', 'Ports')) { $history[$name] = @(Get-ToolHistory -Kind $name -Path $Path) }
        $history[$Kind] = @(@($Value) + @($history[$Kind] | Where-Object { $_ -ine $Value }) | Select-Object -First 10)
        $json = ConvertTo-Json -InputObject ([pscustomobject]$history) -Depth 3
        Write-IPProfileFile -Path $Path -Json $json
    } catch {
        Write-LogMessage -Message "Tool history not saved: $($_.Exception.Message)" -Level "DEBUG"
    }
}

function Resolve-ToolHistoryChoice {
    <# .SYNOPSIS
        A console answer, where 1 to 9 picks that recent value when there is one. Pure function.
    #>
    param ([string]$Text, [string[]]$History = @())
    $answer = ([string]$Text).Trim()
    if ($answer -match '^[1-9]$' -and [int]$answer -le @($History).Count) { return @($History)[[int]$answer - 1] }
    return $answer
}

function Read-ToolInput {
    <#
    .SYNOPSIS
        Asks for a host name, address or DNS server in the console and lists the recent ones,
        which a number picks. Returns the answer (empty when nothing was entered) and remembers it.
    #>
    param ([Parameter(Mandatory=$true)][string]$Prompt, [Parameter(Mandatory=$true)][ValidateSet('Host', 'DnsServer')][string]$Kind)
    $recent = @(Get-ToolHistory -Kind $Kind | Select-Object -First 5)
    if ($recent.Count) {
        $list = for ($i = 0; $i -lt $recent.Count; $i++) { "[$($i + 1)] $($recent[$i])" }
        Write-Host "Recent: $($list -join '  ')" -ForegroundColor DarkGray
        $Prompt += " (or 1-$($recent.Count) for a recent one)"
    }
    $answer = Resolve-ToolHistoryChoice -Text (Read-Host $Prompt) -History $recent
    if ($answer) { Add-ToolHistory -Kind $Kind -Value $answer }
    return $answer
}
#endregion
