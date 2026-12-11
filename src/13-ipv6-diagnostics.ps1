#region IPv6 adapter state and connectivity

function ConvertTo-IPv6AdapterInfo {
    <#
    .SYNOPSIS
        The IPv6 state of one adapter from what Windows reports. Pure function.
    .DESCRIPTION
        Interface is the IPv6 Get-NetIPInterface object; $null means IPv6 is turned off for the
        adapter (no binding). Addresses come from Get-NetIPAddress, Routes are its ::/0 routes,
        DnsServers its IPv6 DNS servers and Connectivity Windows' own IPv6 check
        (Get-NetConnectionProfile IPv6Connectivity).

        Quirks handled here:
        - Windows lists fec0:0:0:ffff::1, ::2 and ::3 as DNS servers when none is set. These are
          placeholders from an obsolete standard, not servers, so they are left out.
        - Link-local addresses and gateways end in %<interface index>. The text leaves it out;
          the ping targets keep it, because a link-local address means nothing without it.
        - A temporary (privacy) address is one whose prefix came from a router advertisement and
          whose suffix is random, which is how ipconfig decides it too.
    #>
    param ($Interface, [object[]]$Addresses = @(), [object[]]$Routes = @(), [object[]]$DnsServers = @(), [string]$Connectivity)
    $placeholders = @('fec0:0:0:ffff::1', 'fec0:0:0:ffff::2', 'fec0:0:0:ffff::3')
    $list = @(foreach ($entry in @($Addresses | Where-Object { $_ -and $_.IPAddress })) {
        $raw = [string]$entry.IPAddress
        $text = ($raw -split '%')[0]
        $lower = $text.ToLowerInvariant()
        $scope = if ($lower -match '^fe[89ab][0-9a-f]:') { 'Link-local' } elseif ($lower -match '^f[cd][0-9a-f]{2}:') { 'Unique local' }
            elseif ($lower -eq '::1') { 'Loopback' } else { 'Global' }
        $prefixOrigin = [string]$entry.PrefixOrigin
        $origin = switch ($prefixOrigin) {
            'RouterAdvertisement' { 'Router advertisement' }
            'Dhcp' { 'DHCPv6' }
            'Manual' { 'Manual' }
            'WellKnown' { 'Automatic' }
            default { $prefixOrigin }
        }
        [pscustomobject]@{
            Address = $text
            Raw = $raw
            PrefixLength = [int]$entry.PrefixLength
            Scope = $scope
            Origin = $origin
            PrefixOrigin = $prefixOrigin
            Temporary = ($scope -ne 'Link-local' -and $prefixOrigin -eq 'RouterAdvertisement' -and [string]$entry.SuffixOrigin -eq 'Random')
            State = if ($entry.AddressState) { [string]$entry.AddressState } else { 'Preferred' }
            SkipAsSource = [bool]$entry.SkipAsSource
        }
    })
    $order = @{ 'Global' = 0; 'Unique local' = 1; 'Link-local' = 2; 'Loopback' = 3 }
    $list = @($list | Sort-Object { $order[$_.Scope] }, Temporary, Address)
    $routable = @($list | Where-Object { $_.Scope -in @('Global', 'Unique local') })
    $mode = if (-not $Interface) { 'Off' }
        elseif (@($routable | Where-Object PrefixOrigin -eq 'Manual').Count) { 'Manual (static)' }
        elseif (@($routable | Where-Object PrefixOrigin -eq 'Dhcp').Count) { 'Automatic (DHCPv6)' }
        elseif (@($routable | Where-Object PrefixOrigin -eq 'RouterAdvertisement').Count) { 'Automatic (router advertisement)' }
        elseif ($routable.Count) { 'Automatic' }
        else { 'Link-local only' }
    $usable = @($list | Where-Object { $_.State -eq 'Preferred' -and -not $_.SkipAsSource })
    # Pings leave from a global address when there is one; temporary ones are what Windows uses
    # for outgoing connections, so they come first.
    $source = @($usable | Where-Object Scope -eq 'Global' | Sort-Object { -not $_.Temporary }) + @($usable | Where-Object Scope -eq 'Unique local')
    $linkLocal = @($usable | Where-Object Scope -eq 'Link-local')
    $gatewayRoute = @($Routes | Where-Object { $_ -and $_.NextHop -and [string]$_.NextHop -ne '::' } | Sort-Object { [int]$_.RouteMetric })
    $index = if ($Interface -and $Interface.InterfaceIndex) { [int]$Interface.InterfaceIndex } else { 0 }
    $gatewayRaw = if ($gatewayRoute.Count) { [string]$gatewayRoute[0].NextHop } else { '' }
    $gatewayText = ($gatewayRaw -split '%')[0]
    $gatewayTarget = if ($gatewayText -match '^fe[89ab]' -and $gatewayRaw -notmatch '%' -and $index) { "$gatewayText%$index" } else { $gatewayRaw }
    $linkLocalSource = if ($linkLocal.Count) {
        if ($linkLocal[0].Raw -match '%') { $linkLocal[0].Raw } elseif ($index) { "$($linkLocal[0].Address)%$index" } else { $linkLocal[0].Address }
    } else { '' }
    $dns = @($DnsServers | Where-Object { $_ } | ForEach-Object { ([string]$_ -split '%')[0] } |
        Where-Object { $_.ToLowerInvariant() -notin $placeholders } | Select-Object -Unique)
    return [pscustomobject]@{
        Enabled = [bool]$Interface
        Mode = $mode
        Addresses = $list
        Gateway = $gatewayText
        GatewayTarget = $gatewayTarget
        DnsServers = $dns
        Source = if ($source.Count) { $source[0].Address } else { '' }
        SourceScope = if ($source.Count) { $source[0].Scope } else { '' }
        LinkLocalSource = $linkLocalSource
        Connectivity = $Connectivity
    }
}

function Get-IPv6AdapterInfo {
    <# .SYNOPSIS
        Reads the IPv6 state of one adapter (see ConvertTo-IPv6AdapterInfo).
    #>
    param ([Parameter(Mandatory=$true)][int]$InterfaceIndex, [string]$Connectivity)
    $interface = @(Get-NetIPInterface -InterfaceIndex $InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue)[0]
    $addresses = @()
    $routes = @()
    $dns = @()
    if ($interface) {
        $addresses = @(Get-NetIPAddress -InterfaceIndex $InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue)
        $routes = @(Get-NetRoute -InterfaceIndex $InterfaceIndex -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue)
        $dns = @(Get-DnsClientServerAddress -InterfaceIndex $InterfaceIndex -AddressFamily IPv6 -ErrorAction SilentlyContinue | ForEach-Object { $_.ServerAddresses })
        if (-not $PSBoundParameters.ContainsKey('Connectivity')) {
            $connectionProfile = @(Get-NetConnectionProfile -InterfaceIndex $InterfaceIndex -ErrorAction SilentlyContinue)[0]
            if ($connectionProfile) { $Connectivity = [string]$connectionProfile.IPv6Connectivity }
        }
    }
    return (ConvertTo-IPv6AdapterInfo -Interface $interface -Addresses $addresses -Routes $routes -DnsServers $dns -Connectivity $Connectivity)
}

function Initialize-Icmp6Probe {
    <#
    .SYNOPSIS
        Loads NetworkConfiguration.Icmp6Probe, which pings an IPv6 address from a chosen source
        address (Icmp6SendEcho2), like Initialize-IcmpProbe does for IPv4. Returns $false when it
        cannot be loaded; callers then ping without a source address.
    #>
    if ('NetworkConfiguration.Icmp6Probe' -as [type]) { return $true }
    if ($script:Icmp6ProbeFailed) { return $false }
    $code = @'
using System;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Threading.Tasks;
namespace NetworkConfiguration {
    public static class Icmp6Probe {
        [DllImport("iphlpapi.dll", SetLastError = true)] static extern IntPtr Icmp6CreateFile();
        [DllImport("iphlpapi.dll", SetLastError = true)] static extern bool IcmpCloseHandle(IntPtr handle);
        [DllImport("iphlpapi.dll", SetLastError = true)] static extern uint Icmp6SendEcho2(IntPtr handle, IntPtr evt, IntPtr apcRoutine, IntPtr apcContext,
            byte[] sourceAddress, byte[] destinationAddress, byte[] requestData, ushort requestSize, IntPtr requestOptions, IntPtr replyBuffer, uint replySize, uint timeout);
        // sockaddr_in6: family, port, flow info, 16 address bytes, scope id (28 bytes).
        static byte[] ToSockAddr(IPAddress address) {
            byte[] buffer = new byte[28];
            BitConverter.GetBytes((short)23).CopyTo(buffer, 0);
            address.GetAddressBytes().CopyTo(buffer, 8);
            BitConverter.GetBytes((uint)address.ScopeId).CopyTo(buffer, 24);
            return buffer;
        }
        // The round trip in milliseconds, or -1 without a reply. ICMPV6_ECHO_REPLY starts with a
        // packed 26-byte IPV6_ADDRESS_EX, so Status and RoundTripTime sit at offsets 28 and 32.
        public static long Send(string source, string target, int timeoutMs) {
            IPAddress src, dst;
            if (!IPAddress.TryParse(source, out src) || !IPAddress.TryParse(target, out dst)) { return -1; }
            if (src.AddressFamily != AddressFamily.InterNetworkV6 || dst.AddressFamily != AddressFamily.InterNetworkV6) { return -1; }
            byte[] data = new byte[32];
            int replySize = 36 + data.Length + 8 + 64;
            IntPtr reply = Marshal.AllocHGlobal(replySize);
            IntPtr handle = Icmp6CreateFile();
            try {
                if (handle == IntPtr.Zero || handle == new IntPtr(-1)) { return -1; }
                uint count = Icmp6SendEcho2(handle, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero, ToSockAddr(src), ToSockAddr(dst), data, (ushort)data.Length, IntPtr.Zero, reply, (uint)replySize, (uint)timeoutMs);
                if (count == 0 || Marshal.ReadInt32(reply, 28) != 0) { return -1; }
                return (uint)Marshal.ReadInt32(reply, 32);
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
        $script:Icmp6ProbeFailed = $true
        Write-LogMessage -Message "IPv6 pings from a chosen address are unavailable: $($_.Exception.Message)" -Level "DEBUG"
        return $false
    }
}

function Get-IPv6PingStatistics {
    <#
    .SYNOPSIS
        Pings IPv6 addresses from SourceAddress and returns one result per target, shaped as
        Get-IPv4PingStatistics returns them. Link-local addresses need their %<index>.
    #>
    param (
        [Parameter(Mandatory=$true)][string[]]$Target,
        [ValidateRange(1,10)][int]$Count = 2,
        [ValidateRange(100,5000)][int]$TimeoutMs = 1000,
        [string]$SourceAddress
    )
    $targets = @($Target | Where-Object { -not [string]::IsNullOrWhiteSpace($_) } | Select-Object -Unique)
    $times = @{}
    foreach ($name in $targets) { $times[$name] = New-Object System.Collections.Generic.List[long] }
    if ($targets.Count) {
        $bound = $SourceAddress -and (Initialize-Icmp6Probe)
        for ($round = 1; $round -le $Count; $round++) {
            if ($bound) {
                $results = [NetworkConfiguration.Icmp6Probe]::SendMany($SourceAddress, [string[]]$targets, $TimeoutMs)
                for ($i = 0; $i -lt $targets.Count; $i++) { if ($results[$i] -ge 0) { $times[$targets[$i]].Add($results[$i]) } }
                continue
            }
            foreach ($name in $targets) {
                $ping = New-Object System.Net.NetworkInformation.Ping
                try {
                    $reply = $ping.Send([System.Net.IPAddress]::Parse($name), $TimeoutMs)
                    if ($reply.Status -eq [System.Net.NetworkInformation.IPStatus]::Success) { $times[$name].Add($reply.RoundtripTime) }
                } catch {
                    Write-LogMessage -Message "IPv6 ping to $name failed: $($_.Exception.Message)" -Level "DEBUG"
                } finally { $ping.Dispose() }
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

function Test-IPv6Connectivity {
    <#
    .SYNOPSIS
        The IPv6 part of the connection test: the gateway and two public DNS servers, pinged from
        this adapter's own IPv6 addresses. Prints its findings and returns Off, Unavailable,
        LocalOnly, Works or NoInternet. Many networks have no IPv6; that is not a fault.
    #>
    param ([Parameter(Mandatory=$true)][int]$InterfaceIndex, [bool]$QuickTest = $false)
    Write-Host "`nTesting IPv6" -ForegroundColor Yellow
    $info = Get-IPv6AdapterInfo -InterfaceIndex $InterfaceIndex
    if (-not $info.Enabled) {
        Write-Host "[i] IPv6 is turned off for this adapter." -ForegroundColor Gray
        return 'Off'
    }
    if (-not $info.Source) {
        Write-Host "[i] No IPv6 address from the network (link-local only): this network does not offer IPv6." -ForegroundColor Gray
        return 'Unavailable'
    }
    if ($info.SourceScope -eq 'Unique local' -and -not $info.Gateway) {
        Write-Host "[i] Only a local IPv6 address ($($info.Source)) and no IPv6 gateway: IPv6 reaches the local network only." -ForegroundColor Gray
        return 'LocalOnly'
    }
    Write-Host "Using source IPv6 address: $($info.Source)" -ForegroundColor Cyan
    $pingCount = if ($QuickTest) { 2 } else { 3 }
    $gatewayOk = $false
    if ($info.Gateway) {
        $source = if ($info.GatewayTarget -match '%' -and $info.LinkLocalSource) { $info.LinkLocalSource } else { $info.Source }
        $result = @(Get-IPv6PingStatistics -Target $info.GatewayTarget -Count $pingCount -SourceAddress $source)[0]
        if ($result -and $result.Received -gt 0) {
            $gatewayOk = $true
            Write-Host "[OK] Gateway $($info.Gateway) - $($result.Average) ms" -ForegroundColor Green
        } else {
            Write-Host "[WARN] Gateway $($info.Gateway) - No reply" -ForegroundColor Yellow
        }
    } else {
        Write-Host "! No IPv6 default gateway" -ForegroundColor DarkYellow
    }
    $public = @('2606:4700:4700::1111', '2001:4860:4860::8888')
    $answered = 0
    foreach ($result in @(Get-IPv6PingStatistics -Target $public -Count $pingCount -SourceAddress $info.Source)) {
        if ($result.Received -gt 0) {
            $answered++
            Write-Host "[OK] $($result.Target) - $($result.Average) ms" -ForegroundColor Green
        } else {
            Write-Host "[FAIL] $($result.Target) - No reply" -ForegroundColor Red
        }
    }
    Write-LogMessage -Message "IPv6 test: gateway $(if ($gatewayOk) { 'answered' } else { 'no answer' }), $answered of $($public.Count) public servers answered" -Level "INFO"
    if ($answered -gt 0) { return 'Works' }
    return 'NoInternet'
}
#endregion
