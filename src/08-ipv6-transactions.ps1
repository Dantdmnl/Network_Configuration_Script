#region IPv6 backup and recovery

function Get-IPv6ConfigurationSnapshot {
    <#
    .SYNOPSIS
        Records the IPv6 settings the IPv6 functions change, as plain values (they go into the
        backup file as they are).
    .DESCRIPTION
        Enabled is the adapter's IPv6 binding (ms_tcpip6). When it is on, the snapshot also holds
        the manually set addresses and ::/0 routes of both stores, router discovery, DHCPv6 and the
        IPv6 DNS servers. DNSAutomatic means no DNS server was set by hand (the Tcpip6 NameServer
        value is empty); Windows' fec0:0:0:ffff:: placeholders are not recorded as servers.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName, [Parameter(Mandatory=$true)]$InterfaceGuid)
    $binding = @(Get-NetAdapterBinding -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ComponentID 'ms_tcpip6' -ErrorAction Stop)
    if ($binding.Count -ne 1) { throw "Could not read the IPv6 binding of $InterfaceName" }
    $snapshot = @{
        Enabled = [bool]$binding[0].Enabled; RouterDiscovery = ''; Dhcp = ''
        Addresses = @(); PersistentAddresses = @(); Routes = @(); PersistentRoutes = @()
        DNSServers = @(); DNSAutomatic = $true
    }
    if (-not $snapshot.Enabled) { return $snapshot }
    $interface = Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv6 -ErrorAction Stop
    $snapshot.RouterDiscovery = [string]$interface.RouterDiscovery
    $snapshot.Dhcp = [string]$interface.Dhcp
    foreach ($store in @('ActiveStore', 'PersistentStore')) {
        $addresses = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore $store -AddressFamily IPv6 |
            Where-Object PrefixOrigin -eq 'Manual' |
            ForEach-Object { @{ IPAddress = [string]$_.IPAddress; PrefixLength = [int]$_.PrefixLength; SkipAsSource = [bool]$_.SkipAsSource } })
        $routes = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Route -PolicyStore $store -AddressFamily IPv6 |
            Where-Object { $_.DestinationPrefix -eq '::/0' -and $_.Protocol -eq 'NetMgmt' } |
            ForEach-Object { @{ NextHop = [string]$_.NextHop; RouteMetric = [int]$_.RouteMetric } })
        if ($store -eq 'ActiveStore') { $snapshot.Addresses = $addresses; $snapshot.Routes = $routes }
        else { $snapshot.PersistentAddresses = $addresses; $snapshot.PersistentRoutes = $routes }
    }
    $dnsPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip6\Parameters\Interfaces\' + ([guid]$InterfaceGuid).ToString('B')
    $override = (Get-ItemProperty -LiteralPath $dnsPath -ErrorAction SilentlyContinue).NameServer
    $snapshot.DNSAutomatic = [string]::IsNullOrWhiteSpace($override)
    $placeholders = @('fec0:0:0:ffff::1', 'fec0:0:0:ffff::2', 'fec0:0:0:ffff::3')
    $snapshot.DNSServers = @((Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -AddressFamily IPv6 -ErrorAction Stop).ServerAddresses |
        Where-Object { $_ -and ([string]$_).ToLowerInvariant() -notin $placeholders } | ForEach-Object { [string]$_ })
    return $snapshot
}

function Wait-IPv6Interface {
    <# .SYNOPSIS
        Waits until Windows lists the IPv6 interface of an adapter, after its binding was turned on.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName, [int]$TimeoutSeconds = 15)
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        if (Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv6 -ErrorAction SilentlyContinue) { return }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)
    throw "IPv6 did not start on $InterfaceName within $TimeoutSeconds seconds"
}

function Restore-IPv6Configuration {
    <#
    .SYNOPSIS
        Puts back the IPv6 settings of a backup made with Backup-NetworkConfiguration -IncludeIPv6.
        Returns $true when they were restored and verified.
    #>
    param ([Parameter(Mandatory=$true)][hashtable]$Backup)
    $name = $Backup.Interface
    $saved = $Backup.IPv6
    try {
        if (-not $saved) { throw 'The backup holds no IPv6 settings' }
        $escaped = [System.Management.Automation.WildcardPattern]::Escape($name)
        $enabled = [bool](@(Get-NetAdapterBinding -Name $escaped -ComponentID 'ms_tcpip6' -ErrorAction Stop)[0].Enabled)
        if (-not $saved.Enabled) {
            if ($enabled) { Disable-NetAdapterBinding -Name $escaped -ComponentID 'ms_tcpip6' -ErrorAction Stop }
            if (@(Get-NetAdapterBinding -Name $escaped -ComponentID 'ms_tcpip6' -ErrorAction Stop)[0].Enabled) { throw 'IPv6 is still on' }
            return $true
        }
        if (-not $enabled) {
            Enable-NetAdapterBinding -Name $escaped -ComponentID 'ms_tcpip6' -ErrorAction Stop
            Wait-IPv6Interface -InterfaceName $name
        }
        $partial = @(@(Get-IPv4StoreState -InterfaceName $name -Kind Address -AddressFamily IPv6) +
            @(Get-IPv4StoreState -InterfaceName $name -Kind Address -PolicyStore PersistentStore -AddressFamily IPv6) |
            Where-Object PrefixOrigin -eq 'Manual' | Sort-Object IPAddress -Unique)
        foreach ($address in $partial) {
            if (-not (Remove-IPv4AddressSafe -InterfaceName $name -IPAddress $address.IPAddress -AddressFamily IPv6)) { throw "Could not remove $($address.IPAddress)" }
        }
        if (-not (Set-IPv4DefaultGatewaySafe -InterfaceName $name -AddressFamily IPv6)) { throw 'Could not clear the IPv6 gateway' }
        # New-NetIPAddress and New-NetRoute create in both stores unless told otherwise; an entry
        # that was only in one store is created in both and then taken out of the other.
        foreach ($address in @($saved.PersistentAddresses)) {
            New-NetIPAddress -InterfaceAlias $name -AddressFamily IPv6 -IPAddress $address.IPAddress -PrefixLength $address.PrefixLength -SkipAsSource ([bool]$address.SkipAsSource) -ErrorAction Stop | Out-Null
            if (-not @($saved.Addresses | Where-Object { $_.IPAddress -eq $address.IPAddress })) {
                Remove-NetIPAddress -InterfaceAlias $name -AddressFamily IPv6 -IPAddress $address.IPAddress -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop
            }
        }
        foreach ($address in @($saved.Addresses | Where-Object { $ip = $_.IPAddress; -not @($saved.PersistentAddresses | Where-Object { $_.IPAddress -eq $ip }) })) {
            New-NetIPAddress -InterfaceAlias $name -AddressFamily IPv6 -IPAddress $address.IPAddress -PrefixLength $address.PrefixLength -SkipAsSource ([bool]$address.SkipAsSource) -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
        }
        foreach ($route in @($saved.PersistentRoutes)) {
            New-NetRoute -InterfaceAlias $name -AddressFamily IPv6 -DestinationPrefix '::/0' -NextHop $route.NextHop -RouteMetric $route.RouteMetric -ErrorAction Stop | Out-Null
            if (-not @($saved.Routes | Where-Object { $_.NextHop -eq $route.NextHop })) {
                Remove-NetRoute -InterfaceAlias $name -AddressFamily IPv6 -DestinationPrefix '::/0' -NextHop $route.NextHop -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop
            }
        }
        foreach ($route in @($saved.Routes | Where-Object { $hop = $_.NextHop; -not @($saved.PersistentRoutes | Where-Object { $_.NextHop -eq $hop }) })) {
            New-NetRoute -InterfaceAlias $name -AddressFamily IPv6 -DestinationPrefix '::/0' -NextHop $route.NextHop -RouteMetric $route.RouteMetric -PolicyStore ActiveStore -ErrorAction Stop | Out-Null
        }
        $interfaceSettings = @{}
        if ($saved.RouterDiscovery) { $interfaceSettings.RouterDiscovery = $saved.RouterDiscovery }
        if ($saved.Dhcp) { $interfaceSettings.Dhcp = $saved.Dhcp }
        if ($interfaceSettings.Count) { Set-NetIPInterface -InterfaceAlias $name -AddressFamily IPv6 @interfaceSettings -ErrorAction Stop }
        $dnsServers = @($saved.DNSServers | Where-Object { $_ })
        if ($saved.DNSAutomatic -or -not $dnsServers.Count) {
            if (-not (Reset-IPv4DnsServersSafe -InterfaceName $name -AddressFamily IPv6)) { throw 'Could not restore automatic IPv6 DNS' }
        } elseif (-not (Set-IPv4DnsServersSafe -InterfaceName $name -DNSServers $dnsServers -AddressFamily IPv6)) { throw 'Could not restore the IPv6 DNS servers' }
        foreach ($store in @('ActiveStore', 'PersistentStore')) {
            $original = if ($store -eq 'ActiveStore') { $saved.Addresses } else { $saved.PersistentAddresses }
            $expected = @($original | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" } | Sort-Object)
            $actual = @(Get-IPv4StoreState -InterfaceName $name -Kind Address -PolicyStore $store -AddressFamily IPv6 | Where-Object PrefixOrigin -eq 'Manual' |
                ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)" } | Sort-Object)
            if (($actual -join ',') -ne ($expected -join ',')) { throw "Restored IPv6 addresses did not verify in $store" }
        }
        Write-LogMessage -Message "IPv6 settings restored for $name" -Level 'INFO'
        return $true
    } catch {
        Write-LogMessage -Message "IPv6 rollback failed for ${name}: $_" -Level 'ERROR'
        return $false
    }
}
#endregion
