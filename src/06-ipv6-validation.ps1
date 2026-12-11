#region IPv6 validation and math

function Test-ValidIPv6Address {
    <# .SYNOPSIS
        Whether a text is an IPv6 address, with or without a %zone (as in fe80::1%12). Pure function.
    #>
    param ([string]$IPAddress)
    if ([string]::IsNullOrWhiteSpace($IPAddress) -or $IPAddress.Trim() -notmatch ':') { return $false }
    $parsed = $null
    return ([System.Net.IPAddress]::TryParse($IPAddress.Trim(), [ref]$parsed) -and $parsed.AddressFamily -eq [System.Net.Sockets.AddressFamily]::InterNetworkV6)
}

function Get-IPv6PrefixLength {
    <# .SYNOPSIS
        An IPv6 prefix length from text such as 64 or /64, or $null. Pure function.
    #>
    param ([string]$Text)
    $value = 0
    if ([int]::TryParse(([string]$Text).Trim().TrimStart('/'), [ref]$value) -and $value -ge 0 -and $value -le 128) { return $value }
    return $null
}

function Get-IPv6NetworkDetails {
    <#
    .SYNOPSIS
        The network of an IPv6 address: Network, Last, Expanded, AddressCount, Subnets64 (how many
        /64 networks fit, for a prefix of 64 or shorter) and Type. Pure function.
    #>
    param (
        [Parameter(Mandatory=$true)][string]$IPAddress,
        [Parameter(Mandatory=$true)][ValidateRange(0,128)][int]$PrefixLength
    )
    $address = [System.Net.IPAddress]::Parse(($IPAddress.Trim() -split '%')[0])
    if ($address.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) { throw "Not an IPv6 address: $IPAddress" }
    $bytes = $address.GetAddressBytes()
    $network = New-Object byte[] 16
    $last = New-Object byte[] 16
    for ($i = 0; $i -lt 16; $i++) {
        $bits = [Math]::Max(0, [Math]::Min(8, $PrefixLength - 8 * $i))
        $mask = (0xFF -shl (8 - $bits)) -band 0xFF
        $network[$i] = [byte]($bytes[$i] -band $mask)
        $last[$i] = [byte]($network[$i] -bor ((-bnot $mask) -band 0xFF))
    }
    $hextets = for ($i = 0; $i -lt 16; $i += 2) { '{0:x4}' -f (([int]$bytes[$i] -shl 8) -bor [int]$bytes[$i + 1]) }
    $hex = ($hextets -join '')
    $type = if ($hex -eq ('0' * 32)) { 'Unspecified' }
        elseif ($hex -eq ('0' * 31 + '1')) { 'Loopback' }
        elseif ($hex.StartsWith('00000000000000000000ffff')) { 'IPv4-mapped' }
        elseif ($bytes[0] -eq 0xFF) { 'Multicast' }
        elseif ($bytes[0] -eq 0xFE -and ($bytes[1] -band 0xC0) -eq 0x80) { 'Link-local' }
        elseif (($bytes[0] -band 0xFE) -eq 0xFC) { 'Unique local (private)' }
        elseif ($hex.StartsWith('20010db8')) { 'Documentation (example addresses)' }
        elseif ($hex.StartsWith('20010000')) { 'Teredo' }
        elseif ($hex.StartsWith('2002')) { '6to4' }
        elseif (($bytes[0] -band 0xE0) -eq 0x20) { 'Global unicast (public)' }
        else { 'Reserved' }
    return [pscustomobject]@{
        Address = $address.ToString()
        Expanded = $hextets -join ':'
        PrefixLength = $PrefixLength
        Network = ([System.Net.IPAddress]::new($network)).ToString()
        Last = ([System.Net.IPAddress]::new($last)).ToString()
        AddressCount = [System.Numerics.BigInteger]::Pow(2, 128 - $PrefixLength)
        Subnets64 = if ($PrefixLength -le 64) { [System.Numerics.BigInteger]::Pow(2, 64 - $PrefixLength) } else { $null }
        Type = $type
    }
}

function Write-IPv6SubnetDetails {
    <# .SYNOPSIS
        Prints the IPv6 subnet calculation, for the console and the window's tool alike.
    #>
    param ([Parameter(Mandatory=$true)][string]$IPAddress, [Parameter(Mandatory=$true)][int]$PrefixLength)
    $details = Get-IPv6NetworkDetails -IPAddress $IPAddress -PrefixLength $PrefixLength
    Write-Host "$($details.Address)/$PrefixLength" -ForegroundColor Cyan
    Write-Host ("Network          {0}/{1}" -f $details.Network, $PrefixLength)
    Write-Host ("Full address     {0}" -f $details.Expanded)
    Write-Host ("First address    {0}" -f $details.Network)
    Write-Host ("Last address     {0}" -f $details.Last)
    Write-Host ("Addresses        {0} (2^{1})" -f $details.AddressCount.ToString('N0'), (128 - $PrefixLength))
    if ($null -ne $details.Subnets64 -and $PrefixLength -lt 64) { Write-Host ("/64 networks     {0}" -f $details.Subnets64.ToString('N0')) }
    Write-Host ("Address type     {0}" -f $details.Type)
    if ($PrefixLength -ne 64 -and $PrefixLength -lt 127 -and $details.Type -notin @('Loopback', 'Multicast')) {
        Write-Host "A network with devices is almost always a /64: automatic addresses (SLAAC) need it." -ForegroundColor Gray
    }
    Write-Host "IPv6 has no broadcast address, so every address in the range can be used." -ForegroundColor Gray
    Write-LogMessage -Message "IPv6 subnet calculation: $($details.Network)/$PrefixLength" -Level "INFO"
}

function Test-IPv6StaticInput {
    <#
    .SYNOPSIS
        Checks static IPv6 settings as Set-StaticIPv6 will. Returns Errors (field to message),
        Warnings (to confirm before applying), Values (addresses in their short form,
        PrefixLength as a number) and IsValid. Pure function apart from the validators.
    .DESCRIPTION
        The prefix length defaults to 64. The gateway is optional and must be a link-local address
        (what routers announce) or an address inside the prefix. DNS servers are optional, because
        IPv4 DNS servers answer IPv6 (AAAA) lookups too.
    #>
    param ([string]$IPAddress, [string]$PrefixLength, [string]$Gateway, [string]$PrimaryDNS, [string]$SecondaryDNS)
    $errors = [ordered]@{}
    $warnings = @()
    $values = @{
        IPAddress = ([string]$IPAddress).Trim()
        PrefixLength = ([string]$PrefixLength).Trim()
        Gateway = ([string]$Gateway).Trim()
        PrimaryDNS = ([string]$PrimaryDNS).Trim()
        SecondaryDNS = ([string]$SecondaryDNS).Trim()
    }
    $refused = @{
        'Unspecified' = 'This is the unspecified address (::).'
        'Loopback' = 'This is the loopback address (::1).'
        'IPv4-mapped' = 'This is an IPv4 address written as IPv6. Use static IPv4 for it.'
        'Multicast' = 'This is a multicast address, which a device cannot use as its own.'
        'Link-local' = 'Windows makes the link-local address (fe80::) itself. Use a global or unique local (fd00::/8) address.'
        'Teredo' = 'Teredo addresses come from a tunnel and cannot be set by hand.'
        'Reserved' = 'This range is reserved. Use a global or unique local (fd00::/8) address.'
    }
    if (-not $values.IPAddress) { $errors.IPAddress = 'Enter an IPv6 address.' }
    elseif ($values.IPAddress -match '[%/]' -or -not (Test-ValidIPv6Address -IPAddress $values.IPAddress)) {
        $errors.IPAddress = 'This is not an IPv6 address. Enter the prefix length in its own field.'
    } else {
        $type = (Get-IPv6NetworkDetails -IPAddress $values.IPAddress -PrefixLength 128).Type
        if ($refused.ContainsKey($type)) { $errors.IPAddress = $refused[$type] }
        else { $values.IPAddress = ([System.Net.IPAddress]::Parse($values.IPAddress)).ToString() }
    }
    $prefix = if ($values.PrefixLength) { Get-IPv6PrefixLength -Text $values.PrefixLength } else { 64 }
    if ($null -eq $prefix -or $prefix -lt 1) { $errors.PrefixLength = 'Use a prefix length from 1 to 128, usually 64.' }
    else { $values.PrefixLength = [int]$prefix }

    if ($values.Gateway) {
        $gatewayText = ($values.Gateway -split '%')[0]
        if (-not (Test-ValidIPv6Address -IPAddress $gatewayText)) { $errors.Gateway = 'This is not an IPv6 address.' }
        else {
            $gatewayType = (Get-IPv6NetworkDetails -IPAddress $gatewayText -PrefixLength 128).Type
            $values.Gateway = ([System.Net.IPAddress]::Parse($gatewayText)).ToString()
            if ($gatewayType -in @('Unspecified', 'Loopback', 'Multicast', 'IPv4-mapped')) { $errors.Gateway = 'This address cannot be a gateway.' }
            elseif ($values.Gateway -eq $values.IPAddress) { $errors.Gateway = 'The gateway cannot be this computer''s own address.' }
            elseif ($gatewayType -ne 'Link-local' -and -not $errors.Contains('IPAddress') -and -not $errors.Contains('PrefixLength')) {
                $network = (Get-IPv6NetworkDetails -IPAddress $values.IPAddress -PrefixLength $values.PrefixLength).Network
                if ((Get-IPv6NetworkDetails -IPAddress $values.Gateway -PrefixLength $values.PrefixLength).Network -ne $network) {
                    $errors.Gateway = "The gateway must be in $network/$($values.PrefixLength) or a link-local address (fe80::)."
                }
            }
        }
    }
    foreach ($field in @('PrimaryDNS', 'SecondaryDNS')) {
        if (-not $values[$field]) { continue }
        if ($values[$field] -match '%' -or -not (Test-ValidIPv6Address -IPAddress $values[$field]) -or -not (Test-ValidDnsServerAddress -Address $values[$field])) {
            $errors[$field] = 'This is not a usable IPv6 address.'
        } else { $values[$field] = ([System.Net.IPAddress]::Parse($values[$field])).ToString() }
    }
    if ($values.SecondaryDNS -and -not $values.PrimaryDNS -and -not $errors.Contains('SecondaryDNS')) {
        $values.PrimaryDNS = $values.SecondaryDNS
        $values.SecondaryDNS = ''
    }

    if (-not $errors.Contains('IPAddress') -and -not $errors.Contains('PrefixLength')) {
        $details = Get-IPv6NetworkDetails -IPAddress $values.IPAddress -PrefixLength $values.PrefixLength
        if ($values.PrefixLength -lt 127 -and $details.Network -eq $values.IPAddress) {
            $warnings += "$($values.IPAddress) is the first address of $($details.Network)/$($values.PrefixLength), which routers answer to (subnet-router anycast)."
        }
        if ($values.PrefixLength -ne 64 -and $values.PrefixLength -lt 127) {
            $warnings += "The prefix is /$($values.PrefixLength). A network with devices almost always uses /64."
        }
    }
    return [pscustomobject]@{ Errors = $errors; Warnings = $warnings; Values = $values; IsValid = ($errors.Count -eq 0) }
}

function Test-ProfileIPv6Input {
    <#
    .SYNOPSIS
        Checks the optional IPv6 part of a profile. Errors and Values use the profile's field names
        (IPv6Address, IPv6PrefixLength, IPv6Gateway, IPv6PrimaryDNS, IPv6SecondaryDNS). Without an
        address the profile leaves IPv6 alone and all values are empty. Pure function apart from
        the validators.
    #>
    param ([string]$IPv6Address, [string]$IPv6PrefixLength, [string]$IPv6Gateway, [string]$IPv6PrimaryDNS, [string]$IPv6SecondaryDNS)
    $names = [ordered]@{ IPAddress = 'IPv6Address'; PrefixLength = 'IPv6PrefixLength'; Gateway = 'IPv6Gateway'; PrimaryDNS = 'IPv6PrimaryDNS'; SecondaryDNS = 'IPv6SecondaryDNS' }
    $errors = [ordered]@{}
    $values = @{ IPv6Address = ''; IPv6PrefixLength = ''; IPv6Gateway = ''; IPv6PrimaryDNS = ''; IPv6SecondaryDNS = '' }
    if ([string]::IsNullOrWhiteSpace($IPv6Address)) {
        if (@($IPv6Gateway, $IPv6PrimaryDNS, $IPv6SecondaryDNS | Where-Object { -not [string]::IsNullOrWhiteSpace($_) }).Count) {
            $errors.IPv6Address = 'Enter an IPv6 address, or clear the other IPv6 fields.'
        }
        return [pscustomobject]@{ Errors = $errors; Values = $values; IsValid = ($errors.Count -eq 0); HasIPv6 = $false }
    }
    $check = Test-IPv6StaticInput -IPAddress $IPv6Address -PrefixLength $IPv6PrefixLength -Gateway $IPv6Gateway -PrimaryDNS $IPv6PrimaryDNS -SecondaryDNS $IPv6SecondaryDNS
    foreach ($field in $names.Keys) {
        if ($check.Errors.Contains($field)) { $errors[$names[$field]] = $check.Errors[$field] }
        $values[$names[$field]] = [string]$check.Values[$field]
    }
    return [pscustomobject]@{ Errors = $errors; Values = $values; IsValid = ($errors.Count -eq 0); HasIPv6 = $true }
}
#endregion
