#region IPv6 configuration

function Write-IPv6ConfigurationSummary {
    <# .SYNOPSIS
        Prints the IPv6 settings of one adapter after a change.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName)
    $adapter = Get-NetworkAdapterSafe -InterfaceName $InterfaceName
    if (-not $adapter) { return }
    $info = Get-IPv6AdapterInfo -InterfaceIndex $adapter.ifIndex -Connectivity ''
    Write-Host "`nIPv6 on ${InterfaceName}: $(if ($info.Enabled) { $info.Mode } else { 'turned off' })" -ForegroundColor Cyan
    if (-not $info.Enabled) { return }
    foreach ($address in @($info.Addresses | Where-Object Scope -ne 'Loopback')) {
        $label = if ($address.Temporary) { 'Temporary' } else { $address.Scope }
        $state = if ($address.State -ne 'Preferred') { " ($($address.State))" } else { '' }
        Write-Host ("  {0,-13} {1}/{2}{3}" -f $label, $address.Address, $address.PrefixLength, $state) -ForegroundColor White
    }
    Write-Host ("  {0,-13} {1}" -f 'Gateway', $(if ($info.Gateway) { $info.Gateway } else { '(none)' })) -ForegroundColor White
    Write-Host ("  {0,-13} {1}" -f 'DNS servers', $(if ($info.DnsServers.Count) { $info.DnsServers -join ', ' } else { '(none; IPv4 DNS answers IPv6 lookups too)' })) -ForegroundColor White
}

function Get-IPv6ChangeTarget {
    <#
    .SYNOPSIS
        Checks the adapter and makes the backup an IPv6 change starts with. Returns the backup, or
        $null after saying why the change cannot go ahead.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName, [switch]$AllowIPv6Off)
    $nameProblem = Get-AdapterNameProblem -Name $InterfaceName
    if ($nameProblem) {
        Write-Host "[ERROR] $nameProblem" -ForegroundColor Red
        Write-LogMessage -Message "IPv6 not changed: the adapter name contains pattern characters" -Level "ERROR"
        return $null
    }
    if (-not (Get-NetworkAdapterSafe -InterfaceName $InterfaceName)) {
        Write-Host "[ERROR] Adapter '$InterfaceName' was not found." -ForegroundColor Red
        Write-LogMessage -Message "IPv6 not changed: adapter '$InterfaceName' not found" -Level "ERROR"
        return $null
    }
    $backup = Backup-NetworkConfiguration -InterfaceName $InterfaceName -IncludeIPv6
    if (-not $backup -or -not $backup.IPv6) {
        Write-Host '[FAIL] Cannot safely proceed without a configuration backup.' -ForegroundColor Red
        return $null
    }
    if (-not $AllowIPv6Off -and -not $backup.IPv6.Enabled) {
        Write-Host "[ERROR] IPv6 is turned off for '$InterfaceName'. Turn it on first." -ForegroundColor Red
        Write-LogMessage -Message "IPv6 not changed: IPv6 is turned off for $InterfaceName" -Level "WARN"
        return $null
    }
    return $backup
}

function Undo-IPv6Change {
    <# .SYNOPSIS
        Reports a failed IPv6 change and puts the previous IPv6 settings back.
    #>
    param ([Parameter(Mandatory=$true)][hashtable]$Backup, [Parameter(Mandatory=$true)][string]$Message)
    Write-Host "[FAIL] $Message" -ForegroundColor Red
    Write-LogMessage -Message "IPv6 change failed on $($Backup.Interface): $Message" -Level "ERROR"
    if (Restore-IPv6Configuration -Backup $Backup) {
        Write-Host '[OK] Previous IPv6 settings restored.' -ForegroundColor Green
    } else {
        Write-Host '[FAIL] Recovery incomplete. Restore the IPv6 settings using the saved backup and local console.' -ForegroundColor Red
    }
}

function Set-StaticIPv6 {
    <#
    .SYNOPSIS
        Gives an adapter a static IPv6 address, with an optional gateway and DNS servers.
    .DESCRIPTION
        Turns off router discovery and DHCPv6, so the adapter stops taking automatic IPv6
        addresses, and removes the other global and unique local IPv6 addresses. The link-local
        address stays. IPv4 is not touched. Makes a backup first and restores the previous IPv6
        settings when something fails.
    .PARAMETER AcceptWarnings
        Continue past the warnings of Test-IPv6StaticInput without asking. For callers that
        already showed them (the window).
    .OUTPUTS
        $true when the settings were applied and verified, otherwise $false.
    #>
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='Medium')]
    param (
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$InterfaceName,
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$IPAddress,
        [string]$PrefixLength = '64',
        [string]$Gateway,
        [string]$PrimaryDNS,
        [string]$SecondaryDNS,
        [switch]$AcceptWarnings
    )
    Write-Host "Configuring static IPv6" -ForegroundColor Cyan
    Write-LogMessage -Message "Setting static IPv6 configuration for interface: $InterfaceName" -Level "INFO"
    $check = Test-IPv6StaticInput -IPAddress $IPAddress -PrefixLength $PrefixLength -Gateway $Gateway -PrimaryDNS $PrimaryDNS -SecondaryDNS $SecondaryDNS
    if (-not $check.IsValid) {
        foreach ($problem in $check.Errors.Values) { Write-Host "[ERROR] $problem" -ForegroundColor Red }
        Write-LogMessage -Message "Static IPv6 not applied: invalid input" -Level "ERROR"
        return $false
    }
    $values = $check.Values
    foreach ($warning in @($check.Warnings)) {
        Write-Host "[WARN] $warning" -ForegroundColor Yellow
        if (-not $AcceptWarnings -and -not (Read-YesNo -Prompt 'Continue anyway?' -Default $false)) {
            Write-Host 'Static IPv6 cancelled.' -ForegroundColor Yellow
            return $false
        }
    }
    $inUse = @(Get-NetIPAddress -AddressFamily IPv6 -ErrorAction SilentlyContinue |
        Where-Object { $_.IPAddress -eq $values.IPAddress -and $_.InterfaceAlias -ne $InterfaceName })
    if ($inUse) {
        Write-Host "[ERROR] $($values.IPAddress) is already used by '$($inUse[0].InterfaceAlias)' on this computer." -ForegroundColor Red
        return $false
    }
    if (-not $PSCmdlet.ShouldProcess($InterfaceName, "Set static IPv6 $($values.IPAddress)/$($values.PrefixLength)")) {
        Write-Host 'Static IPv6 cancelled.' -ForegroundColor Yellow
        return $false
    }
    $backup = Get-IPv6ChangeTarget -InterfaceName $InterfaceName
    if (-not $backup) { return $false }
    try {
        Write-Host "  Turning off automatic IPv6 addresses" -ForegroundColor Gray
        Set-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv6 -RouterDiscovery Disabled -Dhcp Disabled -ErrorAction Stop
        $stores = @{
            ActiveStore = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -AddressFamily IPv6)
            PersistentStore = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore PersistentStore -AddressFamily IPv6)
        }
        $keep = @($stores.ActiveStore + $stores.PersistentStore | Where-Object {
            $_.IPAddress -eq $values.IPAddress -and [int]$_.PrefixLength -eq $values.PrefixLength -and $_.PrefixOrigin -eq 'Manual' })
        $present = @($stores.ActiveStore | Where-Object { $keep -contains $_ }).Count -and @($stores.PersistentStore | Where-Object { $keep -contains $_ }).Count
        $old = @($stores.ActiveStore + $stores.PersistentStore | Where-Object {
            $_.PrefixOrigin -ne 'WellKnown' -and ([string]$_.IPAddress) -notmatch '^fe[89ab][0-9a-f]:' -and -not ($present -and $keep -contains $_) } |
            Sort-Object IPAddress -Unique)
        foreach ($address in $old) {
            if (-not (Remove-IPv4AddressSafe -InterfaceName $InterfaceName -IPAddress $address.IPAddress -AddressFamily IPv6)) { throw "Could not remove $($address.IPAddress)" }
        }
        if (-not $present) {
            Write-Host "  Setting $($values.IPAddress)/$($values.PrefixLength)" -ForegroundColor Gray
            New-NetIPAddress -InterfaceAlias $InterfaceName -AddressFamily IPv6 -IPAddress $values.IPAddress -PrefixLength $values.PrefixLength -ErrorAction Stop | Out-Null
        }
        # Windows checks the network for the same address first (duplicate address detection).
        Wait-IPv4AddressReady -InterfaceName $InterfaceName -IPAddress $values.IPAddress -PrefixLength $values.PrefixLength -AddressFamily IPv6
        Write-Host "  Setting the gateway" -ForegroundColor Gray
        if (-not (Set-IPv4DefaultGatewaySafe -InterfaceName $InterfaceName -Gateway $values.Gateway -AddressFamily IPv6)) { throw 'Could not set the IPv6 gateway' }
        $dns = @(@($values.PrimaryDNS, $values.SecondaryDNS) | Where-Object { $_ })
        if ($dns.Count) {
            if (-not (Set-IPv4DnsServersSafe -InterfaceName $InterfaceName -DNSServers $dns -AddressFamily IPv6)) { throw 'Could not set the IPv6 DNS servers' }
        } elseif (-not (Reset-IPv4DnsServersSafe -InterfaceName $InterfaceName -AddressFamily IPv6)) { throw 'Could not clear the IPv6 DNS servers' }
        Clear-DnsClientCache -ErrorAction SilentlyContinue
    } catch {
        Undo-IPv6Change -Backup $backup -Message $_.Exception.Message
        return $false
    }
    Write-Host "`n[OK] Static IPv6 applied" -ForegroundColor Green
    if (-not $values.Gateway) { Write-Host "  Without a gateway, IPv6 only reaches devices in $($values.IPAddress)/$($values.PrefixLength)." -ForegroundColor Gray }
    Write-IPv6ConfigurationSummary -InterfaceName $InterfaceName
    Write-LogMessage -Message "Static IPv6 $($values.IPAddress)/$($values.PrefixLength) applied to $InterfaceName" -Level "INFO"
    return $true
}

function Set-IPv6Automatic {
    <#
    .SYNOPSIS
        Lets an adapter take its IPv6 settings from the network again (router advertisements and
        DHCPv6), removing static IPv6 addresses, gateway and DNS servers.
    .OUTPUTS
        $true when the settings were changed and verified. A network without IPv6 is not a
        failure: the adapter then keeps only its link-local address.
    #>
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='Medium')]
    param (
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$InterfaceName,
        [ValidateRange(0,60)][int]$WaitSeconds = 10
    )
    Write-Host "Switching IPv6 to automatic" -ForegroundColor Cyan
    Write-LogMessage -Message "Switching IPv6 to automatic for interface: $InterfaceName" -Level "INFO"
    if (-not $PSCmdlet.ShouldProcess($InterfaceName, 'Use automatic IPv6 settings')) {
        Write-Host 'Automatic IPv6 cancelled.' -ForegroundColor Yellow
        return $false
    }
    $backup = Get-IPv6ChangeTarget -InterfaceName $InterfaceName
    if (-not $backup) { return $false }
    try {
        Write-Host "  Removing static IPv6 settings" -ForegroundColor Gray
        $manual = @(@(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -AddressFamily IPv6) +
            @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -PolicyStore PersistentStore -AddressFamily IPv6) |
            Where-Object PrefixOrigin -eq 'Manual' | Sort-Object IPAddress -Unique)
        foreach ($address in $manual) {
            if (-not (Remove-IPv4AddressSafe -InterfaceName $InterfaceName -IPAddress $address.IPAddress -AddressFamily IPv6)) { throw "Could not remove $($address.IPAddress)" }
        }
        if (-not (Set-IPv4DefaultGatewaySafe -InterfaceName $InterfaceName -AddressFamily IPv6)) { throw 'Could not remove the IPv6 gateway' }
        if (-not (Reset-IPv4DnsServersSafe -InterfaceName $InterfaceName -AddressFamily IPv6)) { throw 'Could not reset the IPv6 DNS servers' }
        Write-Host "  Turning on router discovery and DHCPv6" -ForegroundColor Gray
        Set-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv6 -RouterDiscovery Enabled -Dhcp Enabled -ErrorAction Stop
        $interface = Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv6 -ErrorAction Stop
        if ([string]$interface.RouterDiscovery -ne 'Enabled' -or [string]$interface.Dhcp -ne 'Enabled') { throw 'Automatic IPv6 did not verify' }
        Clear-DnsClientCache -ErrorAction SilentlyContinue
    } catch {
        Undo-IPv6Change -Backup $backup -Message $_.Exception.Message
        return $false
    }
    $learned = @()
    $deadline = (Get-Date).AddSeconds($WaitSeconds)
    if ($WaitSeconds) { Write-Host "  Waiting for an address from the network" -NoNewline -ForegroundColor Gray }
    while ($WaitSeconds -and (Get-Date) -lt $deadline) {
        $learned = @(Get-IPv4StoreState -InterfaceName $InterfaceName -Kind Address -AddressFamily IPv6 |
            Where-Object { $_.PrefixOrigin -in @('RouterAdvertisement', 'Dhcp') -and $_.AddressState -eq 'Preferred' })
        if ($learned.Count) { break }
        Write-Host "." -NoNewline -ForegroundColor Gray
        Start-Sleep -Milliseconds 500
    }
    if ($WaitSeconds) { Write-Host "" }
    Write-Host "`n[OK] IPv6 is automatic" -ForegroundColor Green
    if ($WaitSeconds -and -not $learned.Count) {
        Write-Host "  No IPv6 address from the network yet. The network may not offer IPv6; Windows keeps listening." -ForegroundColor Yellow
    }
    Write-IPv6ConfigurationSummary -InterfaceName $InterfaceName
    Write-LogMessage -Message "IPv6 set to automatic on $InterfaceName" -Level "INFO"
    return $true
}

function Set-IPv6Enabled {
    <#
    .SYNOPSIS
        Turns IPv6 on or off for one adapter (its Internet Protocol Version 6 binding).
    .DESCRIPTION
        IPv4 keeps working. Microsoft advises against turning IPv6 off: Windows prefers it, and
        some features expect it. Turning it off for one adapter is still a common way around
        networks with broken IPv6.
    .OUTPUTS
        $true when IPv6 is in the requested state.
    #>
    [CmdletBinding(SupportsShouldProcess=$true, ConfirmImpact='Medium')]
    param (
        [Parameter(Mandatory=$true)][ValidateNotNullOrEmpty()][string]$InterfaceName,
        [Parameter(Mandatory=$true)][bool]$Enabled
    )
    $word = if ($Enabled) { 'on' } else { 'off' }
    Write-Host "Turning IPv6 $word" -ForegroundColor Cyan
    Write-LogMessage -Message "Turning IPv6 $word for interface: $InterfaceName" -Level "INFO"
    if (-not $PSCmdlet.ShouldProcess($InterfaceName, "Turn IPv6 $word")) {
        Write-Host 'Nothing was changed.' -ForegroundColor Yellow
        return $false
    }
    $backup = Get-IPv6ChangeTarget -InterfaceName $InterfaceName -AllowIPv6Off
    if (-not $backup) { return $false }
    if ([bool]$backup.IPv6.Enabled -eq $Enabled) {
        Write-Host "[OK] IPv6 is already $word for '$InterfaceName'." -ForegroundColor Green
        return $true
    }
    $escaped = [System.Management.Automation.WildcardPattern]::Escape($InterfaceName)
    try {
        if ($Enabled) {
            Enable-NetAdapterBinding -Name $escaped -ComponentID 'ms_tcpip6' -ErrorAction Stop
            Wait-IPv6Interface -InterfaceName $InterfaceName
        } else {
            Disable-NetAdapterBinding -Name $escaped -ComponentID 'ms_tcpip6' -ErrorAction Stop
        }
        if ([bool](@(Get-NetAdapterBinding -Name $escaped -ComponentID 'ms_tcpip6' -ErrorAction Stop)[0].Enabled) -ne $Enabled) { throw "IPv6 did not turn $word" }
    } catch {
        Undo-IPv6Change -Backup $backup -Message $_.Exception.Message
        return $false
    }
    Write-Host "`n[OK] IPv6 is $word for '$InterfaceName'" -ForegroundColor Green
    if ($Enabled) { Write-IPv6ConfigurationSummary -InterfaceName $InterfaceName }
    Write-LogMessage -Message "IPv6 turned $word on $InterfaceName" -Level "INFO"
    return $true
}

function Read-IPv6StaticSettings {
    <#
    .SYNOPSIS
        Asks for static IPv6 settings in the console. Enter keeps the value shown; - clears an
        optional one. Returns the checked values, or $null when cancelled.
    #>
    param ([hashtable]$Defaults = @{})
    $current = @{ IPAddress = ''; PrefixLength = '64'; Gateway = ''; PrimaryDNS = ''; SecondaryDNS = '' }
    foreach ($key in @($Defaults.Keys)) { if ($current.ContainsKey($key) -and $Defaults[$key]) { $current[$key] = [string]$Defaults[$key] } }
    $prompts = [ordered]@{
        IPAddress = 'IPv6 address (such as fd12:3456:789a:1::10)'
        PrefixLength = 'Prefix length'
        Gateway = 'Gateway (optional, often fe80::1)'
        PrimaryDNS = "Preferred DNS server (optional; or $(Get-DnsServerPresetNames))"
        SecondaryDNS = 'Alternate DNS server (optional)'
    }
    for ($round = 1; $round -le 3; $round++) {
        foreach ($field in $prompts.Keys) {
            $shown = if ($current[$field]) { " [$($current[$field])]" } else { '' }
            $answer = (Read-Host "  $($prompts[$field])$shown").Trim()
            $preset = if ($field -eq 'PrimaryDNS') { Get-DnsServerPreset -Name $answer } else { $null }
            if ($preset) {
                # A service name fills in both of its servers; the alternate one can still be changed.
                $current.PrimaryDNS = $preset.IPv6[0]
                $current.SecondaryDNS = $preset.IPv6[1]
                Write-Host "    $($preset.Name): $($preset.IPv6 -join ', ')" -ForegroundColor Gray
            }
            elseif ($answer -eq '-' -and $field -ne 'IPAddress') { $current[$field] = '' }
            elseif ($answer) { $current[$field] = $answer }
        }
        $check = Test-IPv6StaticInput @current
        if ($check.IsValid) { return $check.Values }
        foreach ($problem in $check.Errors.GetEnumerator()) { Write-Host "  [ERROR] $($prompts[$problem.Key]): $($problem.Value)" -ForegroundColor Red }
        if (-not (Read-YesNo -Prompt 'Correct the settings?' -Default $true)) { return $null }
    }
    return $null
}

function Invoke-IPv6Settings {
    <#
    .SYNOPSIS
        The console's IPv6 settings: shows the current state, then static, automatic, or IPv6
        on or off for the selected adapter.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName)
    $adapter = Get-NetworkAdapterSafe -InterfaceName $InterfaceName
    if (-not $adapter) { Write-Host "[ERROR] Adapter '$InterfaceName' was not found." -ForegroundColor Red; return }
    $info = Get-IPv6AdapterInfo -InterfaceIndex $adapter.ifIndex -Connectivity ''
    Write-IPv6ConfigurationSummary -InterfaceName $InterfaceName
    Write-Host ""
    # Only an address from a DHCPv6 server has a lease to renew.
    $hasLease = @($info.Addresses | Where-Object PrefixOrigin -eq 'Dhcp').Count -gt 0
    if ($info.Enabled) {
        $renewText = if ($hasLease) { '    [4] Renew DHCPv6' } else { '' }
        Write-Host "  [1] Static IPv6    [2] Automatic    [3] Turn IPv6 off$renewText    [0] Back" -ForegroundColor Cyan
    } else {
        Write-Host "  [3] Turn IPv6 on    [0] Back" -ForegroundColor Cyan
    }
    $choice = (Read-Host "  Choice").Trim()
    $problem = Get-AdapterNameProblem -Name $InterfaceName
    if ($choice -in @('1', '2', '3', '4') -and $problem) {
        Write-Host "[ERROR] $problem" -ForegroundColor Red
        Write-Host "  Rename it under [6] Switch adapter, then N." -ForegroundColor Yellow
        return
    }
    $remote = if ($env:SESSIONNAME -like 'RDP-*') { ' This is a Remote Desktop session; if it runs over IPv6 on this adapter, you may be disconnected.' } else { '' }
    switch ($choice) {
        '1' {
            if (-not $info.Enabled) { return }
            $manual = @($info.Addresses | Where-Object { $_.PrefixOrigin -eq 'Manual' -and $_.Scope -ne 'Link-local' })
            $defaults = @{ Gateway = $info.Gateway }
            if ($manual.Count) { $defaults.IPAddress = $manual[0].Address; $defaults.PrefixLength = [string]$manual[0].PrefixLength }
            if ($info.DnsServers.Count) { $defaults.PrimaryDNS = $info.DnsServers[0] }
            if ($info.DnsServers.Count -gt 1) { $defaults.SecondaryDNS = $info.DnsServers[1] }
            Write-Host "`n  Enter keeps the value in brackets; - clears an optional one." -ForegroundColor Gray
            $values = Read-IPv6StaticSettings -Defaults $defaults
            if (-not $values) { Write-Host "`n[WARN] Configuration cancelled by user" -ForegroundColor Yellow; return }
            Write-Host "`n  Static IPv6 replaces the automatic IPv6 addresses of '$InterfaceName'. IPv4 does not change.$remote" -ForegroundColor Yellow
            if (-not (Read-YesNo -Prompt "  Apply $($values.IPAddress)/$($values.PrefixLength)?" -Default $false)) { Write-Host "`n[WARN] Nothing was changed" -ForegroundColor Yellow; return }
            $null = Set-StaticIPv6 -InterfaceName $InterfaceName -IPAddress $values.IPAddress -PrefixLength $values.PrefixLength `
                -Gateway $values.Gateway -PrimaryDNS $values.PrimaryDNS -SecondaryDNS $values.SecondaryDNS
        }
        '2' {
            if (-not $info.Enabled) { return }
            Write-Host "`n  '$InterfaceName' then takes its IPv6 settings from the network. Static IPv6 settings are removed.$remote" -ForegroundColor Yellow
            if (-not (Read-YesNo -Prompt '  Use automatic IPv6?' -Default $false)) { Write-Host "`n[WARN] Nothing was changed" -ForegroundColor Yellow; return }
            $null = Set-IPv6Automatic -InterfaceName $InterfaceName
        }
        '3' {
            if ($info.Enabled) {
                Write-Host "`n  IPv4 keeps working. Microsoft advises against turning IPv6 off; do it only when IPv6 on this network causes problems.$remote" -ForegroundColor Yellow
                if (-not (Read-YesNo -Prompt "  Turn IPv6 off for '$InterfaceName'?" -Default $false)) { Write-Host "`n[WARN] Nothing was changed" -ForegroundColor Yellow; return }
            } elseif (-not (Read-YesNo -Prompt "  Turn IPv6 on for '$InterfaceName'?" -Default $true)) { Write-Host "`n[WARN] Nothing was changed" -ForegroundColor Yellow; return }
            $null = Set-IPv6Enabled -InterfaceName $InterfaceName -Enabled (-not $info.Enabled)
        }
        '4' {
            if (-not $info.Enabled -or -not $hasLease) { return }
            Write-Host "`nRenewing the DHCPv6 lease of '$InterfaceName'" -ForegroundColor Cyan
            try {
                Invoke-IPv6DhcpRenewal -InterfaceName $InterfaceName
                Write-Host "[OK] DHCPv6 lease renewed" -ForegroundColor Green
                Write-IPv6ConfigurationSummary -InterfaceName $InterfaceName
            } catch {
                Write-Host "[FAIL] $($_.Exception.Message)" -ForegroundColor Red
                Write-LogMessage -Message "DHCPv6 renewal failed on ${InterfaceName}: $($_.Exception.Message)" -Level "WARN"
            }
        }
        default { }
    }
}

function Invoke-IpconfigCommand {
    <# .SYNOPSIS
        Runs ipconfig.exe with the given arguments and waits at most TimeoutSeconds. Returns
        ExitCode, Output (lines) and TimedOut; on a timeout ipconfig is stopped.
    #>
    param ([Parameter(Mandatory=$true)][string]$Arguments, [ValidateRange(1,300)][int]$TimeoutSeconds = 30)
    $start = New-Object System.Diagnostics.ProcessStartInfo
    $start.FileName = Join-Path ([Environment]::GetFolderPath('System')) 'ipconfig.exe'
    $start.Arguments = $Arguments
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    try { $start.StandardOutputEncoding = [System.Text.Encoding]::GetEncoding([System.Globalization.CultureInfo]::CurrentCulture.TextInfo.OEMCodePage) }
    catch { Write-LogMessage -Message "ipconfig output read with the default encoding: $($_.Exception.Message)" -Level "DEBUG" }
    $process = [System.Diagnostics.Process]::Start($start)
    try {
        $outputTask = $process.StandardOutput.ReadToEndAsync()
        $errorTask = $process.StandardError.ReadToEndAsync()
        $timedOut = -not $process.WaitForExit($TimeoutSeconds * 1000)
        if ($timedOut) { try { $process.Kill() } catch { Write-LogMessage -Message "ipconfig could not be stopped: $($_.Exception.Message)" -Level "DEBUG" } }
        [void]$process.WaitForExit(2000)
        $text = if ($outputTask.Wait(2000)) { $outputTask.Result } else { '' }
        if ($errorTask.Wait(2000)) { $text += $errorTask.Result }
        return [pscustomobject]@{
            ExitCode = if ($timedOut) { $null } else { $process.ExitCode }
            Output = @($text -split "`r?`n" | ForEach-Object { $_.TrimEnd() } | Where-Object { $_ })
            TimedOut = $timedOut
        }
    } finally { $process.Dispose() }
}

function Invoke-IPv6DhcpRenewal {
    <#
    .SYNOPSIS
        Renews the DHCPv6 lease of one adapter (ipconfig /renew6). Throws with the reason when it
        did not work. Only adapters that took an IPv6 address from a DHCPv6 server have a lease;
        addresses from router advertisements renew themselves.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName, [ValidateRange(5,120)][int]$TimeoutSeconds = 30)
    # ipconfig reads * in a name as a pattern and the name goes into one quoted argument.
    if ((Get-AdapterNameProblem -Name $InterfaceName) -or $InterfaceName -match '"') { throw "The name '$InterfaceName' cannot be passed to ipconfig. Rename the adapter first." }
    $interface = Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv6 -ErrorAction SilentlyContinue
    if (-not $interface) { throw "IPv6 is turned off for $InterfaceName." }
    if ([string]$interface.Dhcp -ne 'Enabled') { throw "$InterfaceName uses static IPv6 settings, so there is no DHCPv6 lease." }
    $result = Invoke-IpconfigCommand -Arguments "/renew6 `"$InterfaceName`"" -TimeoutSeconds $TimeoutSeconds
    if ($result.TimedOut) { throw "No DHCPv6 server answered within $TimeoutSeconds seconds." }
    if ($result.ExitCode -ne 0) {
        $reason = @($result.Output | Where-Object { $_ -match '\S' } | Select-Object -Last 1)
        throw "ipconfig could not renew the DHCPv6 lease$(if ($reason.Count) { ": $($reason[0].Trim())" })"
    }
    Write-LogMessage -Message "DHCPv6 lease renewed on $InterfaceName" -Level "INFO"
}
#endregion
