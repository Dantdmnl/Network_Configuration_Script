#region IPv4 store operations, backup and recovery

function Test-IPConflict {
    <#
    .SYNOPSIS
        Checks local ownership and exact IPv4 neighbors on the selected interface.
        A negative probe is advisory; Windows DAD is checked during address application.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory=$true)][string]$IPAddress,
        [Parameter(Mandatory=$true)][string]$InterfaceName
    )
    try {
        $adapter = Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ErrorAction Stop
        $local = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction Stop | Where-Object IPAddress -eq $IPAddress)
        if ($local | Where-Object { $_.InterfaceIndex -ne $adapter.ifIndex -or $_.AddressState -eq 'Duplicate' }) {
            Write-Host '    [!] Address belongs to another local interface or is marked Duplicate' -ForegroundColor Yellow
            return $true
        }
        if ($local) { return $false }
        # A regular ping may populate the neighbor cache. It is not a gratuitous ARP probe,
        # and a response through another interface is not evidence on this interface.
        $ping = New-Object System.Net.NetworkInformation.Ping
        try { $null = $ping.Send($IPAddress, 500) } finally { $ping.Dispose() }
        $neighbors = @(Get-NetNeighbor -InterfaceIndex $adapter.ifIndex -AddressFamily IPv4 -ErrorAction Stop |
            Where-Object { $_.IPAddress -eq $IPAddress -and $_.State -in @('Reachable', 'Stale', 'Delay', 'Probe', 'Permanent') -and
                $_.LinkLayerAddress -and $_.LinkLayerAddress -notmatch '^(00[-:]?){5}00$|^(FF[-:]?){5}FF$' })
        if ($neighbors) {
            Write-Host "    [!] Possible conflict: neighbor $($neighbors[0].LinkLayerAddress) on $InterfaceName" -ForegroundColor Yellow
            Write-LogMessage -Message "Possible IP conflict for $IPAddress on ${InterfaceName}: $($neighbors[0].LinkLayerAddress)" -Level 'WARN'
            return $true
        }
        Write-Host '    No conflict observed; Windows will also perform duplicate-address detection.' -ForegroundColor Gray
        return $false
    } catch {
        Write-Host '    Conflict probe inconclusive; Windows duplicate-address detection will be checked.' -ForegroundColor Yellow
        Write-LogMessage -Message "Conflict probe inconclusive for ${IPAddress}: $_" -Level 'WARN'
        return $false
    }
}

function Get-IPv4StoreState {
    [CmdletBinding()]
    param ([string]$InterfaceName, [ValidateSet('Address', 'Route')][string]$Kind, [string]$PolicyStore = 'ActiveStore',
        [ValidateSet('IPv4', 'IPv6')][string]$AddressFamily = 'IPv4')
    # CIM reports an empty filtered store as ObjectNotFound. Other read failures must abort.
    # This and the IPv4 helpers below also take -AddressFamily IPv6, for the IPv6 settings.
    $queryErrors = @()
    $parameters = @{ InterfaceAlias = $InterfaceName; AddressFamily = $AddressFamily; PolicyStore = $PolicyStore; ErrorAction = 'SilentlyContinue'; ErrorVariable = 'queryErrors' }
    $result = if ($Kind -eq 'Address') { @(Get-NetIPAddress @parameters) } else { @(Get-NetRoute @parameters) }
    foreach ($queryError in $queryErrors) {
        if ($queryError.CategoryInfo.Category -ne 'ObjectNotFound') { throw $queryError }
    }
    return $result
}

function Backup-NetworkConfiguration {
    <#
    .SYNOPSIS
        Creates a backup snapshot of network configuration.
    
    .PARAMETER InterfaceName
        The network interface to backup.

    .PARAMETER IncludeIPv6
        Also records the IPv6 settings (see Get-IPv6ConfigurationSnapshot) under the IPv6 key,
        for Restore-IPv6Configuration. The backup fails when they cannot be read.
    #>
    [CmdletBinding()]
    [OutputType([hashtable])]
    param (
        [Parameter(Mandatory=$true)]
        [string]$InterfaceName,

        [switch]$IncludeIPv6
    )
    
    try {
        $adapter = Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ErrorAction Stop
        $dnsRegistryPath = 'HKLM:\SYSTEM\CurrentControlSet\Services\Tcpip\Parameters\Interfaces\' + ([guid]$adapter.InterfaceGuid).ToString('B')
        $dnsOverride = (Get-ItemProperty -LiteralPath $dnsRegistryPath -ErrorAction Stop).NameServer
        # An IPv6 change also works on an adapter whose IPv4 is turned off; the IPv4 part is then empty.
        $ipv4Bound = $true
        if ($IncludeIPv6) {
            $ipv4Binding = @(Get-NetAdapterBinding -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ComponentID 'ms_tcpip' -ErrorAction Stop)
            $ipv4Bound = $ipv4Binding.Count -eq 0 -or [bool]$ipv4Binding[0].Enabled
        }
        $backup = @{
            Timestamp = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
            Interface = $InterfaceName
            IPv4Address = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address)
            PersistentAddresses = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore PersistentStore)
            IPv4Routes = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Route)
            PersistentRoutes = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Route -PolicyStore PersistentStore)
            DNSServers = if ($ipv4Bound) { @((Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction Stop).ServerAddresses) } else { @() }
            DHCPEnabled = if ($ipv4Bound) { (Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction Stop).Dhcp } else { 'IPv4 off' }
            DNSAutomatic = [string]::IsNullOrWhiteSpace($dnsOverride)
        }
        if ($ipv4Bound -and $backup.DHCPEnabled -notin @('Enabled', 'Disabled')) { throw 'Could not determine the original DHCP state' }
        if ($IncludeIPv6) { $backup.IPv6 = Get-IPv6ConfigurationSnapshot -InterfaceName $InterfaceName -InterfaceGuid $adapter.InterfaceGuid }

        try {
            $safeInterfaceName = $InterfaceName -replace '[\\/:*?"<>|]', '_'
            $backupPath = New-ManagedBackupPath -BaseName "network_$safeInterfaceName" -Extension "json"
            $backupFile = [ordered]@{
                FormatVersion = 2
                ScriptVersion = $script:ScriptVersion
                Timestamp = $backup.Timestamp
                Interface = $backup.Interface
                DHCPEnabled = [string]$backup.DHCPEnabled
                DNSServers = @($backup.DNSServers)
                DNSAutomatic = $backup.DNSAutomatic
                PersistentAddresses = @($backup.PersistentAddresses | Select-Object IPAddress, PrefixLength, SkipAsSource)
                PersistentRoutes = @($backup.PersistentRoutes | Select-Object DestinationPrefix, NextHop, RouteMetric, Protocol)
                IPv4Addresses = @(
                    $backup.IPv4Address | ForEach-Object {
                        [ordered]@{
                            IPAddress = $_.IPAddress
                            PrefixLength = $_.PrefixLength
                            PrefixOrigin = [string]$_.PrefixOrigin
                            SuffixOrigin = [string]$_.SuffixOrigin
                            AddressState = [string]$_.AddressState
                            SkipAsSource = $_.SkipAsSource
                        }
                    }
                )
                IPv4Routes = @(
                    $backup.IPv4Routes | ForEach-Object {
                        [ordered]@{
                            DestinationPrefix = $_.DestinationPrefix
                            NextHop = $_.NextHop
                            RouteMetric = $_.RouteMetric
                            Protocol = [string]$_.Protocol
                        }
                    }
                )
            }
            if ($backup.IPv6) { $backupFile.IPv6 = $backup.IPv6 }
            $backupFile | ConvertTo-Json -Depth 5 | Set-Content -Path $backupPath -Encoding UTF8 -ErrorAction Stop
            $backup.BackupPath = $backupPath
            Invoke-BackupRetention -Filter "network_$safeInterfaceName`_*.json"
        } catch {
            Write-LogMessage -Message "Could not write managed network backup for ${InterfaceName}: $_" -Level "WARN"
        }
        
        Write-LogMessage -Message "Network configuration backup created for $InterfaceName" -Level "INFO"
        return $backup
    } catch {
        Write-LogMessage -Message "Failed to backup network configuration: $_" -Level "ERROR"
        return $null
    }
}

function Show-IPv4ConfigurationSummary {
    param (
        [Parameter(Mandatory=$true)]
        [string]$InterfaceName,

        [object]$IPConfig = $null,

        [object]$IPv4Address = $null,

        [string]$DHCPStatus = $null
    )

    if (-not $IPConfig) {
        $IPConfig = Get-NetIPConfiguration -InterfaceAlias $InterfaceName -ErrorAction SilentlyContinue
    }

    if (-not $IPv4Address -and $IPConfig -and $IPConfig.IPv4Address) {
        $IPv4Address = if ($IPConfig.IPv4Address -is [array]) {
            $IPConfig.IPv4Address | Select-Object -First 1
        } else {
            $IPConfig.IPv4Address
        }
    }

    if (-not $DHCPStatus) {
        $DHCPStatus = (Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp
    }

    Write-Host "`nCurrent IP configuration for interface: $InterfaceName" -ForegroundColor Cyan

    if ($IPv4Address -and $IPv4Address.IPAddress) {
        Write-Host "IP Address: $($IPv4Address.IPAddress)" -ForegroundColor White
        Write-Host "Subnet Mask: /$($IPv4Address.PrefixLength)" -ForegroundColor White
    } else {
        Write-Host "IP Address: (not configured)" -ForegroundColor DarkYellow
        Write-Host "Subnet Mask: (not configured)" -ForegroundColor DarkYellow
    }

    if ($IPConfig -and $IPConfig.IPv4DefaultGateway) {
        Write-Host "Default Gateway: $($IPConfig.IPv4DefaultGateway.NextHop)" -ForegroundColor White
    } else {
        Write-Host "Default Gateway: (not set)" -ForegroundColor DarkYellow
    }

    if ($IPConfig -and $IPConfig.DnsServer -and $IPConfig.DnsServer.ServerAddresses) {
        $ipv4DnsServers = $IPConfig.DnsServer.ServerAddresses | Where-Object { $_ -match "^\d+\.\d+\.\d+\.\d+$" }
        if ($ipv4DnsServers) {
            Write-Host "DNS Servers (IPv4): $($ipv4DnsServers -join ', ')" -ForegroundColor White
        } else {
            Write-Host "DNS Servers (IPv4): (none configured)" -ForegroundColor DarkYellow
        }
    } else {
        Write-Host "DNS Servers (IPv4): (none configured)" -ForegroundColor DarkYellow
    }

    if ($DHCPStatus) {
        $dhcpColor = if ($DHCPStatus -eq 'Disabled') { 'White' } else { 'Yellow' }
        Write-Host "DHCP Status: $DHCPStatus" -ForegroundColor $dhcpColor
    }
}

function Remove-IPv4AddressSafe {
    param (
        [Parameter(Mandatory=$true)]
        [string]$InterfaceName,

        [Parameter(Mandatory=$true)]
        [string]$IPAddress,

        [string]$PrefixLength = $null,

        [switch]$Quiet,

        [ValidateSet('IPv4', 'IPv6')][string]$AddressFamily = 'IPv4'
    )

    try {
        foreach ($store in @('PersistentStore', 'ActiveStore')) {
            $existing = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore $store -AddressFamily $AddressFamily | Where-Object IPAddress -eq $IPAddress)
            if ($existing) {
                Remove-NetIPAddress -IPAddress $IPAddress -InterfaceAlias $InterfaceName -AddressFamily $AddressFamily -PolicyStore $store -Confirm:$false -ErrorAction Stop
            }
            if (Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore $store -AddressFamily $AddressFamily | Where-Object IPAddress -eq $IPAddress) {
                throw "Address removal did not verify in $store"
            }
        }
        if (-not $Quiet) {
            $suffix = if ($PrefixLength) { "/$PrefixLength" } else { "" }
            Write-LogMessage -Message "Removed $AddressFamily address from ${InterfaceName}: $IPAddress$suffix" -Level "DEBUG"
        }
        return $true
    } catch {
        if (-not $Quiet) {
            Write-LogMessage -Message "Warning: Could not remove $AddressFamily address $IPAddress from ${InterfaceName}: $_" -Level "WARN"
        }
        return $false
    }
}

function Set-IPv4DefaultGatewaySafe {
    param (
        [Parameter(Mandatory=$true)]
        [string]$InterfaceName,

        [string]$Gateway,

        [ValidateSet('IPv4', 'IPv6')][string]$AddressFamily = 'IPv4'
    )

    try {
        $default = if ($AddressFamily -eq 'IPv6') { '::/0' } else { '0.0.0.0/0' }
        # Routes belong to an interface and store. Never inspect/remove another adapter's routes.
        foreach ($store in @('PersistentStore', 'ActiveStore')) {
            $routes = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Route -PolicyStore $store -AddressFamily $AddressFamily |
                Where-Object DestinationPrefix -eq $default)
            # A learned route (DHCP, or an IPv6 router advertisement) is not a static gateway.
            $setRoutes = @($routes | Where-Object { if ($AddressFamily -eq 'IPv6') { $_.Protocol -eq 'NetMgmt' } else { $_.Protocol -ne 'Dhcp' } })
            foreach ($route in $routes) {
                if (-not $Gateway -or $route.NextHop -ne $Gateway -or $setRoutes -notcontains $route) {
                    Remove-NetRoute -InterfaceAlias $InterfaceName -AddressFamily $AddressFamily -DestinationPrefix $default -NextHop $route.NextHop -PolicyStore $store -Confirm:$false -ErrorAction Stop
                }
            }
            if ($Gateway -and -not ($setRoutes | Where-Object NextHop -eq $Gateway)) {
                $routeParameters = @{ InterfaceAlias = $InterfaceName; AddressFamily = $AddressFamily; DestinationPrefix = $default; NextHop = $Gateway; ErrorAction = 'Stop' }
                if ($store -eq 'PersistentStore') {
                    # New-NetRoute cannot create directly in PersistentStore. Omit
                    # PolicyStore to create both stores, clearing any active collision.
                    $activeMatch = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Route -AddressFamily $AddressFamily |
                        Where-Object { $_.DestinationPrefix -eq $default -and $_.NextHop -eq $Gateway })
                    if ($activeMatch) {
                        Remove-NetRoute -InterfaceAlias $InterfaceName -AddressFamily $AddressFamily -DestinationPrefix $default -NextHop $Gateway -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop
                    }
                } else { $routeParameters.PolicyStore = 'ActiveStore' }
                New-NetRoute @routeParameters | Out-Null
            }
            $verifiedRoutes = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Route -PolicyStore $store -AddressFamily $AddressFamily | Where-Object DestinationPrefix -eq $default)
            if (($Gateway -and -not ($verifiedRoutes | Where-Object NextHop -eq $Gateway)) -or
                ($verifiedRoutes | Where-Object { -not $Gateway -or $_.NextHop -ne $Gateway })) {
                throw "Default route verification failed in $store"
            }
        }
        Write-LogMessage -Message "Updated gateway to $Gateway" -Level "INFO"
        return $true
    } catch {
        Write-Host "  [ERROR] Gateway $Gateway on $InterfaceName ($store): $($_.Exception.Message)" -ForegroundColor Red
        Write-LogMessage -Message "Warning: Could not update gateway $Gateway on $InterfaceName in ${store}: $_" -Level "WARN"
        return $false
    }
}

function Set-IPv4DnsServersSafe {
    param (
        [Parameter(Mandatory=$true)]
        [string]$InterfaceName,

        [Parameter(Mandatory=$true)]
        [string[]]$DNSServers,

        [ValidateSet('IPv4', 'IPv6')][string]$AddressFamily = 'IPv4'
    )

    try {
        Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -AddressFamily $AddressFamily -ErrorAction Stop |
            Set-DnsClientServerAddress -ServerAddresses $DNSServers -ErrorAction Stop
        Start-Sleep -Milliseconds 500
        $verifyDNS = (Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -AddressFamily $AddressFamily -ErrorAction SilentlyContinue).ServerAddresses
        if (($verifyDNS -join ',') -ne ($DNSServers -join ',')) { return $false }

        return $true
    } catch {
        Write-LogMessage -Message "Attempt to set DNS failed: $_" -Level "WARN"
        return $false
    }
}

function Reset-IPv4DnsServersSafe {
    param (
        [Parameter(Mandatory=$true)]
        [string]$InterfaceName,

        [switch]$Quiet,

        [ValidateSet('IPv4', 'IPv6')][string]$AddressFamily = 'IPv4'
    )

    try {
        Get-DnsClientServerAddress -InterfaceAlias $InterfaceName -AddressFamily $AddressFamily -ErrorAction Stop |
            Set-DnsClientServerAddress -ResetServerAddresses -ErrorAction Stop
        if (-not $Quiet) {
            Write-LogMessage -Message "Reset $AddressFamily DNS server addresses for $InterfaceName" -Level "DEBUG"
        }
        return $true
    } catch {
        if (-not $Quiet) {
            Write-LogMessage -Message "Could not reset $AddressFamily DNS server addresses for ${InterfaceName}: $_" -Level "WARN"
        }
        return $false
    }
}

function Wait-IPv4AddressReady {
    param ([string]$InterfaceName, [string]$IPAddress, [int]$PrefixLength, [int]$TimeoutSeconds = 15,
        [ValidateSet('IPv4', 'IPv6')][string]$AddressFamily = 'IPv4')
    $deadline = (Get-Date).AddSeconds($TimeoutSeconds)
    do {
        $address = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -AddressFamily $AddressFamily |
            Where-Object { $_.IPAddress -eq $IPAddress -and $_.PrefixLength -eq $PrefixLength })
        if ($address | Where-Object AddressState -eq 'Duplicate') { throw "Windows detected a duplicate address: $IPAddress" }
        if ($address | Where-Object AddressState -eq 'Preferred') { return }
        Start-Sleep -Milliseconds 250
    } while ((Get-Date) -lt $deadline)
    throw "Address $IPAddress/$PrefixLength did not become Preferred within $TimeoutSeconds seconds"
}

function Invoke-InterfaceDHCPRenewal {
    <#
    .SYNOPSIS
        Renews DHCP on one adapter using the Windows CIM provider and a structured result.
    #>
    [CmdletBinding()]
    param (
        [Parameter(Mandatory=$true)][string]$InterfaceName,
        [ValidateRange(1,120)][int]$OperationTimeoutSeconds = 20
    )
    $adapter = Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ErrorAction Stop
    $interfaceIndex = [uint32]$adapter.ifIndex
    $configuration = @(Get-CimInstance -Namespace 'root/cimv2' -ClassName Win32_NetworkAdapterConfiguration -Filter "InterfaceIndex = $interfaceIndex" -OperationTimeoutSec $OperationTimeoutSeconds -ErrorAction Stop)
    if ($configuration.Count -ne 1 -or [guid]$configuration[0].SettingID -ne [guid]$adapter.InterfaceGuid) {
        throw "Could not uniquely identify the DHCP configuration for $InterfaceName"
    }
    $result = Invoke-CimMethod -InputObject $configuration[0] -MethodName RenewDHCPLease -OperationTimeoutSec $OperationTimeoutSeconds -ErrorAction Stop
    if ($null -eq $result -or $null -eq $result.ReturnValue) { throw 'DHCP renewal provider did not return a result code' }
    switch ([uint32]$result.ReturnValue) {
        0 { return }
        1 { throw "DHCP renewal for $InterfaceName requires a reboot; a usable lease is not confirmed" }
        default { throw "DHCP renewal failed for $InterfaceName (Windows result $($result.ReturnValue))" }
    }
}

function Restore-NetworkConfiguration {
    param ([Parameter(Mandatory=$true)][hashtable]$Backup)
    $name = $Backup.Interface
    try {
        Set-NetIPInterface -InterfaceAlias $name -AddressFamily IPv4 -Dhcp Disabled -ErrorAction Stop
        if (-not (Set-IPv4DefaultGatewaySafe -InterfaceName $name)) { throw 'Could not clear partial gateway configuration' }
        $partialAddresses = @(@(Get-IPv4StoreState -InterfaceName $name -Kind Address) + @(Get-IPv4StoreState -InterfaceName $name -Kind Address -PolicyStore PersistentStore) | Sort-Object IPAddress -Unique)
        foreach ($address in $partialAddresses) {
            if (-not (Remove-IPv4AddressSafe -InterfaceName $name -IPAddress $address.IPAddress)) { throw 'Could not remove partial address' }
        }
        foreach ($address in @($Backup.IPv4Address | Where-Object PrefixOrigin -eq 'Manual')) {
            $addressParams = @{
                InterfaceAlias = $name; AddressFamily = 'IPv4'; IPAddress = $address.IPAddress
                PrefixLength = $address.PrefixLength; SkipAsSource = [bool]$address.SkipAsSource
            }
            if ($null -ne $address.ValidLifetime) { $addressParams.ValidLifetime = $address.ValidLifetime }
            if ($null -ne $address.PreferredLifetime) { $addressParams.PreferredLifetime = $address.PreferredLifetime }
            $persistentOriginal = @($Backup.PersistentAddresses | Where-Object IPAddress -eq $address.IPAddress)
            if (-not $persistentOriginal) {
                $addressParams.PolicyStore = 'ActiveStore'
            } else {
                # Build the persistent version using the documented dual-store create,
                # then adjust only ActiveStore if its original settings differ.
                $addressParams.PrefixLength = $persistentOriginal[0].PrefixLength
                $addressParams.SkipAsSource = [bool]$persistentOriginal[0].SkipAsSource
            }
            New-NetIPAddress @addressParams -ErrorAction Stop | Out-Null
            if ($persistentOriginal -and ($address.PrefixLength -ne $persistentOriginal[0].PrefixLength -or $address.SkipAsSource -ne $persistentOriginal[0].SkipAsSource)) {
                Set-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 -IPAddress $address.IPAddress -PrefixLength $address.PrefixLength -SkipAsSource ([bool]$address.SkipAsSource) -PolicyStore ActiveStore -ErrorAction Stop
            }
            Wait-IPv4AddressReady -InterfaceName $name -IPAddress $address.IPAddress -PrefixLength $address.PrefixLength
        }
        foreach ($address in @($Backup.PersistentAddresses | Where-Object PrefixOrigin -eq 'Manual')) {
            $activeOriginal = @($Backup.IPv4Address | Where-Object { $_.IPAddress -eq $address.IPAddress -and $_.PrefixOrigin -eq 'Manual' })
            if (-not $activeOriginal) {
                # Create using the documented dual-store default, then remove only the
                # temporary ActiveStore entry to recover a saved-only address.
                New-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 -IPAddress $address.IPAddress -PrefixLength $address.PrefixLength -SkipAsSource ([bool]$address.SkipAsSource) -ErrorAction Stop | Out-Null
                Remove-NetIPAddress -InterfaceAlias $name -AddressFamily IPv4 -IPAddress $address.IPAddress -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop
            }
        }
        foreach ($store in @('PersistentStore', 'ActiveStore')) {
            $savedRoutes = if ($store -eq 'PersistentStore') { $Backup.PersistentRoutes } else { $Backup.IPv4Routes }
            foreach ($route in @($savedRoutes | Where-Object { $_.Protocol -eq 'NetMgmt' })) {
                $existing = @(Get-IPv4StoreState -InterfaceName $name -Kind Route -PolicyStore $store |
                    Where-Object { $_.DestinationPrefix -eq $route.DestinationPrefix -and $_.NextHop -eq $route.NextHop })
                if (-not $existing) {
                    $routeParameters = @{ InterfaceAlias = $name; AddressFamily = 'IPv4'; DestinationPrefix = $route.DestinationPrefix; NextHop = $route.NextHop; RouteMetric = $route.RouteMetric; ErrorAction = 'Stop' }
                    if ($store -eq 'PersistentStore') {
                        $activeMatch = @(Get-IPv4StoreState -InterfaceName $name -Kind Route |
                            Where-Object { $_.DestinationPrefix -eq $route.DestinationPrefix -and $_.NextHop -eq $route.NextHop })
                        if ($activeMatch) {
                            Remove-NetRoute -InterfaceAlias $name -AddressFamily IPv4 -DestinationPrefix $route.DestinationPrefix -NextHop $route.NextHop -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop
                        }
                    } else { $routeParameters.PolicyStore = 'ActiveStore' }
                    New-NetRoute @routeParameters | Out-Null
                    if ($store -eq 'PersistentStore' -and -not ($Backup.IPv4Routes | Where-Object { $_.Protocol -eq 'NetMgmt' -and $_.DestinationPrefix -eq $route.DestinationPrefix -and $_.NextHop -eq $route.NextHop })) {
                        Remove-NetRoute -InterfaceAlias $name -AddressFamily IPv4 -DestinationPrefix $route.DestinationPrefix -NextHop $route.NextHop -PolicyStore ActiveStore -Confirm:$false -ErrorAction Stop
                    }
                } elseif ($existing | Where-Object RouteMetric -ne $route.RouteMetric) {
                    Set-NetRoute -InterfaceAlias $name -AddressFamily IPv4 -DestinationPrefix $route.DestinationPrefix -NextHop $route.NextHop -RouteMetric $route.RouteMetric -PolicyStore $store -ErrorAction Stop
                }
                $restored = @(Get-IPv4StoreState -InterfaceName $name -Kind Route -PolicyStore $store |
                    Where-Object { $_.DestinationPrefix -eq $route.DestinationPrefix -and $_.NextHop -eq $route.NextHop -and $_.RouteMetric -eq $route.RouteMetric })
                if (-not $restored) { throw "Restored route did not verify in $store" }
            }
        }
        Set-NetIPInterface -InterfaceAlias $name -AddressFamily IPv4 -Dhcp $Backup.DHCPEnabled -ErrorAction Stop
        if ($Backup.DNSAutomatic) {
            if (-not (Reset-IPv4DnsServersSafe -InterfaceName $name)) { throw 'Could not restore automatic DNS' }
        } elseif ($Backup.DNSServers.Count -gt 0) {
            if (-not (Set-IPv4DnsServersSafe -InterfaceName $name -DNSServers $Backup.DNSServers)) { throw 'Could not restore DNS' }
        } else {
            if (-not (Reset-IPv4DnsServersSafe -InterfaceName $name)) { throw 'Could not restore DNS' }
        }
        if ($Backup.DHCPEnabled -eq 'Enabled') {
            Invoke-InterfaceDHCPRenewal -InterfaceName $name
            $lease = @()
            for ($leaseAttempt = 0; $leaseAttempt -lt 20; $leaseAttempt++) {
                $lease = @(Get-IPv4StoreState -InterfaceName $name -Kind Address | Where-Object {
                    $_.PrefixOrigin -eq 'Dhcp' -and $_.AddressState -eq 'Preferred' -and
                    $_.IPAddress -notlike '169.254.*' -and $_.IPAddress -ne '0.0.0.0'
                })
                if ($lease.Count -gt 0) { break }
                Start-Sleep -Milliseconds 500
            }
            if (-not $lease) { throw 'DHCP settings restored, but no usable lease was observed' }
        }
        if ((Get-NetIPInterface -InterfaceAlias $name -AddressFamily IPv4 -ErrorAction Stop).Dhcp -ne $Backup.DHCPEnabled) { throw 'Restored DHCP state did not verify' }
        foreach ($store in @('ActiveStore', 'PersistentStore')) {
            $original = if ($store -eq 'ActiveStore') { $Backup.IPv4Address } else { $Backup.PersistentAddresses }
            $expected = @($original | Where-Object PrefixOrigin -eq 'Manual' | ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)/$($_.SkipAsSource)" } | Sort-Object)
            $actual = @(Get-IPv4StoreState -InterfaceName $name -Kind Address -PolicyStore $store | Where-Object PrefixOrigin -eq 'Manual' |
                ForEach-Object { "$($_.IPAddress)/$($_.PrefixLength)/$($_.SkipAsSource)" } | Sort-Object)
            if (($actual -join ',') -ne ($expected -join ',')) { throw "Restored addresses did not verify in $store" }
        }
        return $true
    } catch {
        Write-LogMessage -Message "Network rollback failed for ${name}: $_" -Level 'ERROR'
        return $false
    }
}
#endregion
