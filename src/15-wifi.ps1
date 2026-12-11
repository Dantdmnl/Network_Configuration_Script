#region Wi-Fi

function Test-WifiDirectAdapter {
    <# .SYNOPSIS
        Whether an adapter is one of the virtual adapters Windows adds next to a Wi-Fi card for
        Wi-Fi Direct, Mobile hotspot and the hosted network ('Local Area Connection* 1' and the
        like). They report 802.11 too, but connect to no Wi-Fi network themselves. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Adapter)
    return ([string]$Adapter.InterfaceDescription -match 'Wi-?Fi Direct|Hosted Network Virtual|Virtual Wi-?Fi|WiFi Virtual|Wireless Virtual')
}

function Test-WirelessAdapter {
    <# .SYNOPSIS
        Whether an adapter is a Wi-Fi card. Its Wi-Fi Direct and hotspot companions are not (see
        Test-WifiDirectAdapter): they count as virtual adapters. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Adapter)
    if (Test-WifiDirectAdapter -Adapter $Adapter) { return $false }
    # NdisPhysicalMedium 9 is Native 802.11; the description check covers drivers that report otherwise.
    return ($Adapter.NdisPhysicalMedium -eq 9 -or $Adapter.InterfaceDescription -match 'Wireless|Wi-?Fi|802\.11|WLAN')
}

function ConvertFrom-NetshFieldLines {
    <#
    .SYNOPSIS
        The 'Label : value' lines of netsh output as Key and Value, in order. A label needs a
        space before its colon, so MAC addresses and lines such as 'Bss Load:' are not split.
    #>
    param ([AllowEmptyString()][string]$Text)
    return @(foreach ($line in [regex]::Split([string]$Text, '\r?\n')) {
        $match = [regex]::Match($line, '^\s*(?<key>[^:]+?)\s+:\s?(?<value>.*)$')
        if ($match.Success) { [pscustomobject]@{ Key = $match.Groups['key'].Value.Trim(); Value = $match.Groups['value'].Value.Trim() } }
    })
}

function Get-WifiStandardName {
    <#
    .SYNOPSIS
        The Wi-Fi generation of a radio type, such as 'Wi-Fi 6E (802.11ax)'. Wi-Fi 6 on the 6 GHz
        band is Wi-Fi 6E. Returns the radio type itself when it has no generation name. Pure function.
    #>
    param ([string]$RadioType, [string]$Band)
    $radio = ([string]$RadioType).Trim()
    if (-not $radio) { return '' }
    $sixGhz = ([string]$Band) -match '^\s*6(?:[.,]0)?\s*GHz'
    $name = switch -Regex ($radio) {
        '802\.11be$' { 'Wi-Fi 7' }
        '802\.11ax$' { if ($sixGhz) { 'Wi-Fi 6E' } else { 'Wi-Fi 6' } }
        '802\.11ac$' { 'Wi-Fi 5' }
        '802\.11n$' { 'Wi-Fi 4' }
        default { '' }
    }
    if ($name) { return "$name ($radio)" }
    return $radio
}

function ConvertTo-WifiSignalDbm {
    <#
    .SYNOPSIS
        Windows' signal quality (0-100%) as an approximate level in dBm: Windows maps -100 dBm to
        0% and -50 dBm to 100%. Pure function.
    #>
    param ([Parameter(Mandatory=$true)][int]$Quality)
    $bounded = [Math]::Max(0, [Math]::Min(100, $Quality))
    return [int]([Math]::Round($bounded / 2) - 100)
}

function ConvertFrom-NetshWlanInterfaces {
    <#
    .SYNOPSIS
        Reads the Wi-Fi details of one adapter from 'netsh wlan show interfaces' output in any display language.
    .DESCRIPTION
        netsh translates its labels, so the adapter's block is found by its GUID value and each
        detail by the form of its value: SSID (the only label netsh never translates), a
        percentage for the signal, 802.11x for the radio type and GHz for the band. The access
        point (BSSID) is the MAC address after the adapter's own, the channel the number after the
        band, and the rates the two values whose labels end in (Mbps). English labels are used
        where netsh prints them.
        Returns $null when the adapter is not listed, and Connected = $false without an SSID.
    #>
    param (
        [AllowEmptyString()][string]$Text,
        [Parameter(Mandatory=$true)][string]$InterfaceGuid
    )

    $guid = ([string]$InterfaceGuid).Trim('{', '}', ' ').ToLowerInvariant()
    $macPattern = '^(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2}$'
    foreach ($block in [regex]::Split([string]$Text, '(?:\r?\n){2,}')) {
        $fields = @(ConvertFrom-NetshFieldLines -Text $block)
        if (-not ($fields | Where-Object { $_.Value.Trim('{', '}').ToLowerInvariant() -eq $guid })) { continue }

        $find = { param($Test) @($fields | Where-Object $Test | Select-Object -First 1)[0] }
        $indexOf = { param($Field) if ($Field) { [array]::IndexOf($fields, $Field) } else { -1 } }
        $ssid = (& $find { $_.Key -ceq 'SSID' }).Value
        $signalField = & $find { $_.Value -match '^\d{1,3}\s*%$' }
        $bandField = & $find { $_.Value -match '^\d+(?:[.,]\d+)?\s*GHz$' }

        $bssid = (& $find { $_.Key -match 'BSSID' -and $_.Value -match $macPattern }).Value
        if (-not $bssid) { $bssid = @($fields | Where-Object { $_.Value -match $macPattern } | Select-Object -Skip 1 -First 1)[0].Value }

        $channelField = & $find { $_.Key -eq 'Channel' -and $_.Value -match '^\d{1,3}$' }
        if (-not $channelField -and $bandField) {
            $channelField = @($fields | Select-Object -Skip ((& $indexOf $bandField) + 1) | Where-Object { $_.Value -match '^\d{1,3}$' } | Select-Object -First 1)[0]
        }
        $rates = @($fields | Where-Object { $_.Key -match '\(Mbps\)' -and $_.Value -match '^\d+(?:[.,]\d+)?$' })

        $authField = & $find { $_.Key -eq 'Authentication' }
        if (-not $authField) { $authField = & $find { $_.Value -match '^(?:WPA|OWE|WEP)' } }
        $cipherField = & $find { $_.Key -eq 'Cipher' }
        if (-not $cipherField) { $cipherField = & $find { $_.Value -match '^(?:CCMP|GCMP|TKIP|WEP)' -and $_ -ne $authField } }

        $rssiField = & $find { $_.Key -eq 'Rssi' -and $_.Value -match '^-\d{1,3}$' }
        $profileField = & $find { $_.Key -eq 'Profile' }
        if (-not $profileField -and $signalField -and $ssid) {
            # The profile follows the signal (and the RSSI, where netsh shows it).
            $profileField = @($fields | Select-Object -Skip ((& $indexOf $signalField) + 1) | Where-Object { $_.Value -notmatch '^-?\d+$' } | Select-Object -First 1)[0]
            if ($profileField -and $profileField.Value -match '^\d|^(?:Yes|No)$') { $profileField = $null }
        }

        $radioType = (& $find { $_.Value -match '^802\.11\S*$' }).Value
        return [pscustomobject]@{
            Connected = -not [string]::IsNullOrWhiteSpace($ssid)
            SSID = $ssid
            Signal = if ($signalField) { [int]($signalField.Value -replace '\D', '') } else { $null }
            Rssi = if ($rssiField) { [int]$rssiField.Value } else { $null }
            RadioType = $radioType
            Band = $bandField.Value
            Channel = if ($channelField) { [int]$channelField.Value } else { $null }
            Bssid = $bssid
            Authentication = $authField.Value
            Cipher = $cipherField.Value
            ReceiveRate = if ($rates.Count -ge 1) { $rates[0].Value } else { $null }
            TransmitRate = if ($rates.Count -ge 2) { $rates[1].Value } else { $null }
            Profile = $profileField.Value
            Standard = Get-WifiStandardName -RadioType $radioType -Band $bandField.Value
        }
    }
    return $null
}

function Get-WifiStaticAddressWarning {
    <# .SYNOPSIS
        Why a static address on Wi-Fi needs care: Windows keeps IP settings per adapter, not per
        network. Pure function.
    #>
    return 'On Wi-Fi, Windows keeps a static address for the adapter, so it also applies on every other network this adapter joins. For a PC that moves, keep DHCP and reserve the address in the router.'
}

function Get-WlanUnavailableHint {
    <#
    .SYNOPSIS
        Why Windows did not give Wi-Fi details: the WLAN AutoConfig service is stopped, or (since
        Windows 11 24H2) apps have no location access. Empty when neither applies.
    #>
    $service = Get-Service -Name 'wlansvc' -ErrorAction SilentlyContinue
    if ($service -and [string]$service.Status -ne 'Running') { return 'The WLAN AutoConfig service (wlansvc) is not running; Windows needs it for Wi-Fi.' }
    if ((Get-WindowsBuildNumber) -ge 26100) { return 'Windows shares Wi-Fi details only with location access: Settings > Privacy & security > Location.' }
    return ''
}

function Get-WlanInterfaceInfo {
    <#
    .SYNOPSIS
        The Wi-Fi details of one adapter (see ConvertFrom-NetshWlanInterfaces). When netsh lists
        no adapters at all, Windows did not give the details: since Windows 11 24H2 netsh needs
        location access, and it says so when the WLAN AutoConfig service is stopped. That returns
        Unavailable = $true with netsh's own Message and, where it applies, a Hint.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceGuid)
    try {
        $lines = @(& netsh.exe wlan show interfaces 2>&1 | ForEach-Object { [string]$_ })
        $output = $lines -join "`r`n"
        $info = ConvertFrom-NetshWlanInterfaces -Text $output -InterfaceGuid $InterfaceGuid
        if ($info) { return $info }
        # Another adapter is listed: netsh works, and this one is simply not a Wi-Fi interface now.
        if ($output -match '[0-9A-Fa-f]{8}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{4}-[0-9A-Fa-f]{12}') { return $null }
        $message = @($lines | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -First 1)[0]
        Write-LogMessage -Message "Wi-Fi details not available from netsh: $message" -Level "DEBUG"
        return [pscustomobject]@{ Connected = $null; Unavailable = $true; Message = $message; Hint = (Get-WlanUnavailableHint); SSID = $null; Signal = $null; RadioType = $null; Band = $null }
    } catch {
        Write-LogMessage -Message "Could not read Wi-Fi details: $($_.Exception.Message)" -Level "DEBUG"
        return $null
    }
}

function ConvertFrom-NetshWlanNetworks {
    <#
    .SYNOPSIS
        The access points in 'netsh wlan show networks mode=bssid' output, one object per BSSID,
        in any display language.
    .DESCRIPTION
        'SSID n' and 'BSSID n' are never translated. Under a network, the authentication and
        encryption follow the network type; under an access point, the signal is a percentage, the
        radio type 802.11x, the band in GHz and the channel the first whole number. Lines at the
        left margin other than SSID lines name the adapter; with -InterfaceName only that adapter's
        networks are returned.
    #>
    param ([AllowEmptyString()][string]$Text, [string]$InterfaceName)
    $results = New-Object System.Collections.Generic.List[object]
    $onlyInterface = $InterfaceName
    $currentInterface = ''
    $network = $null
    $access = $null
    $flush = {
        if ($access) {
            if (-not $access.Band -and $access.Channel) { $access.Band = if ($access.Channel -le 14) { '2.4 GHz' } else { '5 GHz' } }
            if (-not $onlyInterface -or -not $currentInterface -or $currentInterface -eq $onlyInterface) { $results.Add([pscustomobject]$access) }
        }
    }
    foreach ($line in [regex]::Split([string]$Text, '\r?\n')) {
        $ssidMatch = [regex]::Match($line, '^SSID\s+\d+\s*:\s?(?<name>.*)$')
        if ($ssidMatch.Success) {
            & $flush; $access = $null
            $network = @{ SSID = $ssidMatch.Groups['name'].Value.Trim(); Fields = New-Object System.Collections.Generic.List[object] }
            continue
        }
        $headerMatch = [regex]::Match($line, '^(?<key>[^\s:][^:]*?)\s*:\s?(?<value>.+)$')
        if ($headerMatch.Success) {
            & $flush; $access = $null; $network = $null
            $currentInterface = $headerMatch.Groups['value'].Value.Trim()
            continue
        }
        if (-not $network) { continue }
        $bssidMatch = [regex]::Match($line, '^\s+BSSID\s+\d+\s*:\s*(?<mac>(?:[0-9A-Fa-f]{2}[:-]){5}[0-9A-Fa-f]{2})')
        if ($bssidMatch.Success) {
            & $flush
            $fields = $network.Fields
            $auth = @($fields | Where-Object { $_.Key -eq 'Authentication' } | Select-Object -First 1)[0]
            if (-not $auth) { $auth = @($fields | Where-Object { $_.Value -match '^(?:WPA|OWE|WEP|Open)' } | Select-Object -First 1)[0] }
            if (-not $auth -and $fields.Count -ge 2) { $auth = $fields[1] }
            $cipher = @($fields | Where-Object { $_.Key -eq 'Encryption' } | Select-Object -First 1)[0]
            if (-not $cipher -and $auth) { $cipher = @($fields | Select-Object -Skip ([array]::IndexOf($fields.ToArray(), $auth) + 1) -First 1)[0] }
            $access = [ordered]@{
                SSID = $network.SSID; Hidden = [string]::IsNullOrWhiteSpace($network.SSID)
                Authentication = $auth.Value; Cipher = $cipher.Value
                Bssid = $bssidMatch.Groups['mac'].Value.ToLowerInvariant()
                Signal = $null; RadioType = $null; Band = $null; Channel = $null; Standard = ''
            }
            continue
        }
        $field = @(ConvertFrom-NetshFieldLines -Text $line)[0]
        if (-not $field) { continue }
        if (-not $access) { $network.Fields.Add($field); continue }
        if ($field.Key -eq 'Channel' -and $field.Value -match '^\d{1,3}$') { $access.Channel = [int]$field.Value }
        elseif ($null -eq $access.Signal -and $field.Value -match '^(\d{1,3})\s*%$') { $access.Signal = [int]$Matches[1] }
        elseif (-not $access.RadioType -and $field.Value -match '^802\.11\S*$') { $access.RadioType = $field.Value }
        elseif (-not $access.Band -and $field.Value -match '^\d+(?:[.,]\d+)?\s*GHz$') { $access.Band = $field.Value -replace ',', '.' }
        elseif ($null -eq $access.Channel -and $field.Value -match '^\d{1,3}$') { $access.Channel = [int]$field.Value }
        $access.Standard = Get-WifiStandardName -RadioType $access.RadioType -Band $access.Band
    }
    & $flush
    return @($results | Sort-Object -Property @{ Expression = { [int]$_.Signal }; Descending = $true }, SSID)
}

function Get-WifiChannelSummary {
    <#
    .SYNOPSIS
        How busy each channel is: the number of access points and the strongest signal per band
        and channel, busiest first. Pure function.
    #>
    param ([object[]]$Networks = @())
    return @($Networks | Where-Object { $_.Channel } | Group-Object -Property { "$($_.Band)|$($_.Channel)" } | ForEach-Object {
        $first = $_.Group[0]
        [pscustomobject]@{
            Band = [string]$first.Band
            Channel = [int]$first.Channel
            Count = $_.Count
            Strongest = [int](@($_.Group | ForEach-Object { [int]$_.Signal }) | Measure-Object -Maximum).Maximum
        }
    } | Sort-Object -Property Band, @{ Expression = 'Count'; Descending = $true }, Channel)
}

function Get-WlanScanSource {
    <# .SYNOPSIS
        C# that asks Windows to scan for Wi-Fi networks now (wlanapi WlanScan); Scan returns the
        Win32 error code, 0 when the scan started.
    #>
    return @'
using System;
using System.Runtime.InteropServices;
public static class NetworkConfigWlanScan {
    [DllImport("wlanapi.dll")] static extern uint WlanOpenHandle(uint clientVersion, IntPtr reserved, out uint negotiatedVersion, out IntPtr clientHandle);
    [DllImport("wlanapi.dll")] static extern uint WlanCloseHandle(IntPtr clientHandle, IntPtr reserved);
    [DllImport("wlanapi.dll")] static extern uint WlanScan(IntPtr clientHandle, ref Guid interfaceGuid, IntPtr ssid, IntPtr ie, IntPtr reserved);
    public static uint Scan(Guid interfaceGuid) {
        uint version; IntPtr handle;
        uint result = WlanOpenHandle(2, IntPtr.Zero, out version, out handle);
        if (result != 0) { return result; }
        try { return WlanScan(handle, ref interfaceGuid, IntPtr.Zero, IntPtr.Zero, IntPtr.Zero); }
        finally { WlanCloseHandle(handle, IntPtr.Zero); }
    }
}
'@
}

function Invoke-WlanScan {
    <#
    .SYNOPSIS
        Asks Windows to scan for Wi-Fi networks on one adapter, so the list netsh shows is current.
        Windows lists what it saw at its last scan otherwise. Returns $true when the scan started.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceGuid)
    try {
        if (-not ('NetworkConfigWlanScan' -as [type])) { Add-Type -TypeDefinition (Get-WlanScanSource) -ErrorAction Stop }
        $code = [NetworkConfigWlanScan]::Scan([guid]$InterfaceGuid)
        if ($code -ne 0) { Write-LogMessage -Message "Wi-Fi scan not started (error $code)" -Level "DEBUG" }
        return ($code -eq 0)
    } catch {
        Write-LogMessage -Message "Wi-Fi scan not available: $($_.Exception.Message)" -Level "DEBUG"
        return $false
    }
}

function Get-WlanNetworks {
    <#
    .SYNOPSIS
        The Wi-Fi access points one adapter sees (see ConvertFrom-NetshWlanNetworks). Scans first
        and waits for Windows to finish, unless -NoScan. Returns Networks, Scanned, and
        Unavailable with Message and Hint when Windows did not give the list.
    #>
    param (
        [Parameter(Mandatory=$true)][string]$InterfaceName,
        [string]$InterfaceGuid,
        [switch]$NoScan,
        [int]$ScanWaitSeconds = 4
    )
    $scanned = $false
    if (-not $NoScan -and $InterfaceGuid) {
        $scanned = Invoke-WlanScan -InterfaceGuid $InterfaceGuid
        # Windows reports a finished scan by notification; a few seconds covers all bands.
        if ($scanned -and $ScanWaitSeconds -gt 0) { Start-Sleep -Seconds $ScanWaitSeconds }
    }
    $lines = @(& netsh.exe wlan show networks mode=bssid 2>&1 | ForEach-Object { [string]$_ })
    $output = $lines -join "`r`n"
    $networks = @(ConvertFrom-NetshWlanNetworks -Text $output -InterfaceName $InterfaceName)
    $listed = $output -match '(?m)^SSID\s+\d+\s*:' -or $output -match ([regex]::Escape($InterfaceName))
    if (-not $networks.Count -and -not $listed) {
        $message = @($lines | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -First 1)[0]
        Write-LogMessage -Message "Wi-Fi networks not available from netsh: $message" -Level "DEBUG"
        return [pscustomobject]@{ Networks = @(); Scanned = $scanned; Unavailable = $true; Message = $message; Hint = (Get-WlanUnavailableHint) }
    }
    return [pscustomobject]@{ Networks = $networks; Scanned = $scanned; Unavailable = $false; Message = ''; Hint = '' }
}

function ConvertFrom-NetshWlanDrivers {
    <#
    .SYNOPSIS
        What a Wi-Fi adapter supports, from 'netsh wlan show drivers' output in any display
        language: the radio types (802.11x values), their Wi-Fi generations, the bands (GHz
        values), WPA3 and the driver version (a dotted number). With -InterfaceName, the block
        of that adapter; otherwise the first. $null when there is no driver block.
    #>
    param ([AllowEmptyString()][string]$Text, [string]$InterfaceName)
    $blocks = New-Object System.Collections.Generic.List[object]
    $current = $null
    foreach ($line in [regex]::Split([string]$Text, '\r?\n')) {
        $header = [regex]::Match($line, '^(?<key>[^\s:][^:]*?)\s*:\s?(?<value>.+)$')
        if ($header.Success) { $current = @{ Name = $header.Groups['value'].Value.Trim(); Lines = New-Object System.Collections.Generic.List[string] }; $blocks.Add($current); continue }
        if ($line.Trim()) {
            if (-not $current) { $current = @{ Name = ''; Lines = New-Object System.Collections.Generic.List[string] }; $blocks.Add($current) }
            $current.Lines.Add($line)
        }
    }
    $block = @($blocks | Where-Object { $InterfaceName -and $_.Name -eq $InterfaceName } | Select-Object -First 1)[0]
    if (-not $block) { $block = @($blocks | Where-Object { $_.Lines.Count } | Select-Object -First 1)[0] }
    if (-not $block -or -not $block.Lines.Count) { return $null }

    $body = $block.Lines -join "`n"
    $fields = @(ConvertFrom-NetshFieldLines -Text $body)
    if (-not $fields.Count) { return $null }
    $radioLine = @($fields | Where-Object { $_.Value -match '^(?:802\.11\w+\s*)+$' } | Select-Object -First 1)[0]
    $radioTypes = if ($radioLine) { @([regex]::Matches($radioLine.Value, '802\.11\w+') | ForEach-Object { $_.Value }) } else { @() }
    $bands = @([regex]::Matches($body, '(?m)^\s*(\d+(?:[.,]\d+)?)\s*GHz') | ForEach-Object { ($_.Groups[1].Value -replace ',', '.') + ' GHz' } | Select-Object -Unique)
    $version = @($fields | Where-Object { $_.Key -eq 'Version' } | Select-Object -First 1)[0]
    # A date can also be dotted (02.01.2026); driver versions have four parts, or three at least.
    if (-not $version) { $version = @($fields | Where-Object { $_.Value -match '^\d+(?:\.\d+){3,}$' } | Select-Object -First 1)[0] }
    if (-not $version) { $version = @($fields | Where-Object { $_.Value -match '^\d+(?:\.\d+){2}$' -and $_.Value -notmatch '^\d{1,2}\.\d{1,2}\.\d{4}$' } | Select-Object -First 1)[0] }
    $standards = @(foreach ($radio in @('802.11be', '802.11ax', '802.11ac', '802.11n')) {
        if ($radioTypes -contains $radio) {
            if ($radio -eq '802.11ax' -and $bands -contains '6 GHz') { 'Wi-Fi 6E' } else { (Get-WifiStandardName -RadioType $radio) -replace '\s*\(.*$', '' }
        }
    })
    return [pscustomobject]@{
        Driver = @($fields | Select-Object -First 1)[0].Value
        Version = $version.Value
        RadioTypes = $radioTypes
        Standards = $standards
        Bands = $bands
        Wpa3 = $body -match 'WPA3'
    }
}

function Get-WlanDriverInfo {
    <#
    .SYNOPSIS
        What a Wi-Fi adapter supports (see ConvertFrom-NetshWlanDrivers), read once per adapter
        and session: the driver does not change while the script runs.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName)
    if (-not $script:WlanDriverCache) { $script:WlanDriverCache = @{} }
    if ($script:WlanDriverCache.ContainsKey($InterfaceName)) { return $script:WlanDriverCache[$InterfaceName] }
    $info = $null
    try {
        $output = @(& netsh.exe wlan show drivers 2>&1 | ForEach-Object { [string]$_ }) -join "`r`n"
        $info = ConvertFrom-NetshWlanDrivers -Text $output -InterfaceName $InterfaceName
    } catch {
        Write-LogMessage -Message "Could not read Wi-Fi driver details: $($_.Exception.Message)" -Level "DEBUG"
    }
    $script:WlanDriverCache[$InterfaceName] = $info
    return $info
}

function Get-WifiCapabilityText {
    <# .SYNOPSIS
        One line for what an adapter supports, such as 'Wi-Fi 6, 5, 4; 2.4 and 5 GHz; WPA3'. Pure function.
    #>
    param ($Driver)
    if (-not $Driver) { return '' }
    $parts = @()
    $standards = @($Driver.Standards)
    if ($standards.Count) { $parts += ($standards[0] + $(if ($standards.Count -gt 1) { ', ' + (@($standards | Select-Object -Skip 1 | ForEach-Object { $_ -replace '^Wi-Fi\s*', '' }) -join ', ') })) }
    elseif (@($Driver.RadioTypes).Count) { $parts += (@($Driver.RadioTypes) -join ' ') }
    $bands = @($Driver.Bands | ForEach-Object { $_ -replace '\s*GHz$', '' })
    if ($bands.Count) { $parts += ((($bands[0..([Math]::Max(0, $bands.Count - 2))] -join ', ') + $(if ($bands.Count -gt 1) { " and $($bands[-1])" })) + ' GHz') }
    $parts += $(if ($Driver.Wpa3) { 'WPA3' } else { 'no WPA3' })
    return ($parts -join '; ')
}

function Get-WifiAdapterForTool {
    <#
    .SYNOPSIS
        The Wi-Fi adapter a Wi-Fi tool uses: the named one when it is wireless, otherwise the
        first wireless adapter that is up, then any wireless adapter. $null without one.
    #>
    param ([string]$InterfaceName)
    $wireless = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { Test-WirelessAdapter -Adapter $_ })
    $named = @($wireless | Where-Object { $InterfaceName -and $_.Name -eq $InterfaceName })[0]
    if ($named) { return $named }
    $up = @($wireless | Where-Object { [string]$_.Status -eq 'Up' } | Sort-Object Name)[0]
    if ($up) { return $up }
    return @($wireless | Sort-Object Name)[0]
}

function Write-WlanNetworkList {
    <#
    .SYNOPSIS
        Prints the Wi-Fi networks an adapter sees, strongest first, with the access point it uses
        marked, then how busy each channel is.
    #>
    param ([Parameter(Mandatory=$true)]$Adapter)
    $connected = Get-WlanInterfaceInfo -InterfaceGuid ([string]$Adapter.InterfaceGuid)
    Write-Host "Scanning for Wi-Fi networks with $($Adapter.Name)" -ForegroundColor Cyan
    $result = Get-WlanNetworks -InterfaceName $Adapter.Name -InterfaceGuid ([string]$Adapter.InterfaceGuid)
    if ($result.Unavailable) {
        Write-Host "[WARN] Windows did not list the networks: $($result.Message)" -ForegroundColor Yellow
        if ($result.Hint) { Write-Host $result.Hint -ForegroundColor Gray }
        return
    }
    if (-not $result.Scanned) { Write-Host "Windows did not scan now; the list is from its last scan." -ForegroundColor Gray }
    $networks = @($result.Networks)
    if (-not $networks.Count) { Write-Host '[WARN] No Wi-Fi networks in range.' -ForegroundColor Yellow; return }
    $ssidWidth = [Math]::Min(32, [Math]::Max(14, (@($networks | ForEach-Object { ([string]$_.SSID).Length }) | Measure-Object -Maximum).Maximum))
    $format = "  {0,-$ssidWidth} {1,-17} {2,6} {3,8} {4,4}  {5,-9} {6}"
    Write-Host ($format -f 'Network (SSID)', 'Access point', 'Signal', 'Band', 'Ch', 'Standard', 'Security') -ForegroundColor Cyan
    $connectedBssid = if ($connected -and $connected.Connected) { ([string]$connected.Bssid).ToLowerInvariant() } else { '' }
    foreach ($network in $networks) {
        $name = if ($network.Hidden) { '(hidden)' } else { [string]$network.SSID }
        if ($name.Length -gt $ssidWidth) { $name = $name.Substring(0, $ssidWidth - 3) + '...' }
        $security = @($network.Authentication, $network.Cipher | Where-Object { $_ }) -join ', '
        $signal = if ($null -ne $network.Signal) { "$($network.Signal)%" } else { '' }
        # The generation alone (Wi-Fi 6); older radios by their 802.11 name.
        $standard = ([string]$network.Standard) -replace '^(Wi-Fi \S+) \(.*\)$', '$1'
        $line = $format -f $name, $network.Bssid, $signal, $network.Band, $network.Channel, $standard, $security
        $isConnected = $connectedBssid -and $network.Bssid -eq $connectedBssid
        if ($isConnected) { Write-Host ('*' + $line.Substring(1) + '  (connected)') -ForegroundColor Green }
        elseif ($network.Signal -lt 35) { Write-Host $line -ForegroundColor Gray }
        else { Write-Host $line }
    }
    $networkCount = @($networks | Group-Object -Property SSID).Count
    Write-Host ""
    Write-Host ("{0} access point{1}, {2} network{3}." -f $networks.Count, $(if ($networks.Count -ne 1) { 's' }), $networkCount, $(if ($networkCount -ne 1) { 's' })) -ForegroundColor Cyan

    $summary = @(Get-WifiChannelSummary -Networks $networks)
    if ($summary.Count) {
        Write-Host ""
        Write-Host "Channels in use" -ForegroundColor Cyan
        foreach ($band in @($summary | Group-Object -Property Band)) {
            $text = @($band.Group | ForEach-Object { "$($_.Channel) ($($_.Count))" }) -join ', '
            Write-Host ("  {0,-8} {1}" -f $band.Name, $text)
        }
        $ownChannel = if ($connected -and $connected.Connected) { $connected.Channel } else { $null }
        if ($ownChannel -and $ownChannel -le 14 -and $ownChannel -notin @(1, 6, 11)) {
            Write-Host "  Your network uses channel $ownChannel on 2.4 GHz, which overlaps its neighbors." -ForegroundColor Yellow
            Write-Host "  Channels 1, 6 and 11 do not overlap each other: set the router to one of them." -ForegroundColor Yellow
        }
    }
    Write-LogMessage -Message "Wi-Fi scan: $($networks.Count) access point(s) seen" -Level "INFO"
}

function Invoke-WlanReport {
    <#
    .SYNOPSIS
        Has Windows write its Wi-Fi report (netsh wlan show wlanreport: the connections and
        disconnect reasons of the last three days) and returns the path of the HTML file. The
        report stays on this PC. Needs administrator rights.
    #>
    $lines = @(& netsh.exe wlan show wlanreport 2>&1 | ForEach-Object { [string]$_ })
    $match = [regex]::Match(($lines -join "`n"), '[A-Za-z]:\\[^\r\n"<>|?*]+?\.html')
    $path = if ($match.Success) { $match.Value.Trim() } else { Join-Path $env:ProgramData 'Microsoft\Windows\WlanReport\wlan-report-latest.html' }
    if (-not (Test-Path -LiteralPath $path)) {
        $message = @($lines | ForEach-Object { $_.Trim() } | Where-Object { $_ } | Select-Object -Last 1)[0]
        throw "Windows did not write the Wi-Fi report$(if ($message) { ": $message" })"
    }
    Write-LogMessage -Message "Wi-Fi report written" -Level "INFO"
    return $path
}

function Write-WifiConnectionSummary {
    <# .SYNOPSIS
        Prints the Wi-Fi connection and capabilities of one adapter, as the adapter details show them.
    #>
    param ([Parameter(Mandatory=$true)]$Adapter)
    $wlan = if ([string]$Adapter.Status -eq 'Up') { Get-WlanInterfaceInfo -InterfaceGuid ([string]$Adapter.InterfaceGuid) } else { $null }
    $rows = @(Get-WifiDetailRows -Wlan $wlan -Driver (Get-WlanDriverInfo -InterfaceName $Adapter.Name) -MacAddress ([string]$Adapter.MacAddress))
    $colors = @{ Success = 'Green'; Warning = 'Yellow'; Error = 'Red'; Muted = 'DarkGray'; Normal = 'White' }
    Write-Host "$($Adapter.Name)  ($($Adapter.InterfaceDescription))" -ForegroundColor Cyan
    foreach ($entry in $rows) {
        Write-Host ("  {0,-18} " -f $entry.Label) -NoNewline -ForegroundColor Gray
        Write-Host $entry.Value -ForegroundColor $colors[[string]$entry.Kind]
    }
}

function Get-WifiDetailRows {
    <#
    .SYNOPSIS
        The Wi-Fi rows of the adapter details (Label, Value, Kind) from Get-WlanInterfaceInfo and
        Get-WlanDriverInfo. Pure function.
    .PARAMETER NetworkName
        Windows' name for the network, shown when Wi-Fi details are not available.
    #>
    param ($Wlan, $Driver, [string]$MacAddress, [string]$NetworkName)
    $item = { param($Label, $Value, $Kind = 'Normal') [pscustomobject]@{ Label = $Label; Value = [string]$Value; Kind = $Kind } }
    $rows = @()
    if ($Wlan -and $Wlan.Unavailable) {
        # Windows did not give the details (location access, or the WLAN service stopped).
        if ($NetworkName) { $rows += & $item 'Network' $NetworkName }
        $rows += & $item 'Signal and band' $(if ($Wlan.Message) { "Not available: $($Wlan.Message)" } else { 'Not available' }) 'Muted'
        if ($Wlan.Hint) { $rows += & $item 'Tip' $Wlan.Hint 'Muted' }
    } elseif ($Wlan -and $Wlan.Connected) {
        if ($Wlan.SSID) { $rows += & $item 'Network (SSID)' $Wlan.SSID }
        if ($Wlan.Profile -and $Wlan.Profile -ne $Wlan.SSID) { $rows += & $item 'Profile' $Wlan.Profile }
        if ($null -ne $Wlan.Signal) {
            $signalKind = if ($Wlan.Signal -ge 60) { 'Success' } elseif ($Wlan.Signal -ge 35) { 'Normal' } else { 'Warning' }
            $level = if ($null -ne $Wlan.Rssi) { "$($Wlan.Rssi) dBm" } else { "about $(ConvertTo-WifiSignalDbm -Quality $Wlan.Signal) dBm" }
            $rows += & $item 'Signal' "$($Wlan.Signal)% ($level)" $signalKind
        }
        if ($Wlan.Standard) { $rows += & $item 'Standard' $Wlan.Standard } elseif ($Wlan.RadioType) { $rows += & $item 'Radio type' $Wlan.RadioType }
        if ($Wlan.Band) { $rows += & $item 'Band' $(if ($Wlan.Channel) { "$($Wlan.Band), channel $($Wlan.Channel)" } else { $Wlan.Band }) }
        if ($Wlan.Bssid) { $rows += & $item 'Access point' $Wlan.Bssid }
        $security = @($Wlan.Authentication, $Wlan.Cipher | Where-Object { $_ }) -join ', '
        if ($security) {
            $securityKind = if ($security -match '^(?:Open|WEP)|WEP|TKIP') { 'Warning' } else { 'Normal' }
            $rows += & $item 'Security' $security $securityKind
        }
        if ($Wlan.ReceiveRate -or $Wlan.TransmitRate) {
            $rows += & $item 'Link rate' ("{0} Mbps receive, {1} Mbps send" -f $(if ($Wlan.ReceiveRate) { $Wlan.ReceiveRate } else { '?' }), $(if ($Wlan.TransmitRate) { $Wlan.TransmitRate } else { '?' }))
        }
    } else {
        $rows += & $item 'Network' 'Not connected to a Wi-Fi network' 'Muted'
    }
    if ($MacAddress -and (Test-LocallyAdministeredMac -MACAddress $MacAddress)) {
        $rows += & $item 'Hardware address' 'Random (Windows uses a private address on this network)' 'Muted'
    }
    $capabilities = Get-WifiCapabilityText -Driver $Driver
    if ($capabilities) { $rows += & $item 'Adapter supports' $capabilities }
    return $rows
}

function Invoke-WifiMenu {
    <# .SYNOPSIS
        The console's Wi-Fi menu: the connection of the Wi-Fi adapter, nearby networks, the
        Windows Wi-Fi report and what the adapter supports.
    #>
    param ([string]$InterfaceName)
    while ($true) {
        $adapter = Get-WifiAdapterForTool -InterfaceName $InterfaceName
        Write-Host ""
        Write-Host "=== Wi-Fi ===" -ForegroundColor Cyan
        if (-not $adapter) {
            # The main menu redraws when this returns: wait, or the message is gone at once.
            Write-Host "[WARN] This PC has no Wi-Fi adapter, so there is nothing to show." -ForegroundColor Yellow
            Write-Host "A Wi-Fi adapter without a driver, or one turned off in the BIOS, is not listed; check Device Manager." -ForegroundColor Gray
            Read-Host "`nPress Enter to continue" | Out-Null
            return
        }
        Write-WifiConnectionSummary -Adapter $adapter
        Write-Host ""
        Write-Host "  [1] Nearby networks and channels"
        Write-Host "  [2] Wi-Fi report of the last 3 days (opens in the browser)"
        Write-Host "  [3] Adapter driver and capabilities"
        Write-Host "  [0] Back"
        $choice = (Read-Host "Choice").Trim()
        switch ($choice) {
            '1' { Write-Host ""; Write-WlanNetworkList -Adapter $adapter }
            '2' {
                Write-Host ""
                Write-Host "Writing the Windows Wi-Fi report" -ForegroundColor Cyan
                try {
                    $path = Invoke-WlanReport
                    Write-Host "[OK] Report: $path" -ForegroundColor Green
                    Start-Process -FilePath $path
                } catch { Write-Host "[FAIL] $($_.Exception.Message)" -ForegroundColor Red }
            }
            '3' {
                Write-Host ""
                $driver = Get-WlanDriverInfo -InterfaceName $adapter.Name
                if (-not $driver) { Write-Host "[WARN] Windows did not give the driver details." -ForegroundColor Yellow }
                else {
                    Write-Host ("  {0,-18} {1}" -f 'Driver', $driver.Driver)
                    Write-Host ("  {0,-18} {1}" -f 'Version', $driver.Version)
                    Write-Host ("  {0,-18} {1}" -f 'Radio types', (@($driver.RadioTypes) -join ' '))
                    Write-Host ("  {0,-18} {1}" -f 'Supports', (Get-WifiCapabilityText -Driver $driver))
                }
            }
            '0' { return }
            '' { return }
            default { Write-Host "Choose 1, 2, 3 or 0." -ForegroundColor Yellow }
        }
        if ($choice -in @('1', '2', '3')) { Read-Host "`nPress Enter to continue" | Out-Null }
    }
}
#endregion
