#region Input validation and IPv4 math

# Input validation functions for enhanced robustness
function Test-ValidIPAddress {
    <#
    .SYNOPSIS
        Validates if a string is a valid IPv4 address.
    
    .PARAMETER IPAddress
        The IP address string to validate.
    
    .OUTPUTS
        Boolean indicating if the IP is valid.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory=$true)]
        [AllowEmptyString()]
        [string]$IPAddress
    )
    
    if ([string]::IsNullOrWhiteSpace($IPAddress) -or
        $IPAddress -notmatch '^[0-9]{1,3}(\.[0-9]{1,3}){3}$') { return $false }
    
    try {
        $ip = [System.Net.IPAddress]::Parse($IPAddress)
        # Check if it's IPv4 and not in reserved ranges
        if ($ip.AddressFamily -eq 'InterNetwork') {
            if ($ip.ToString() -ne $IPAddress) { return $false }
            $bytes = $ip.GetAddressBytes()
            # Exclude invalid ranges: 0.x.x.x, 127.x.x.x, 224-255.x.x.x
            if ($bytes[0] -eq 0 -or $bytes[0] -eq 127 -or $bytes[0] -ge 224) {
                return $false
            }
            return $true
        }
        return $false
    } catch {
        return $false
    }
}

function Test-ValidSubnetMask {
    <#
    .SYNOPSIS
        Validates if a string is a valid subnet mask.
    
    .PARAMETER SubnetInput
        The subnet mask to validate (supports dotted decimal, CIDR, or /CIDR notation).
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory=$true)]
        [AllowEmptyString()]
        [string]$SubnetInput
    )
    
    if ([string]::IsNullOrWhiteSpace($SubnetInput)) { return $false }
    
    # Check if it's a prefix length (8-32 or /8-/32)
    if ($SubnetInput -match "^/?([8-9]|[12][0-9]|3[0-2])$") {
        return $true
    }
    
    # Check if it's a valid subnet mask notation
    if ($SubnetInput -match "^\d+(\.\d+){3}$") {
        try {
            $octets = $SubnetInput -split '\.'
            
            # Validate each octet is 0-255
            foreach ($octet in $octets) {
                $num = [int]$octet
                if ($num -lt 0 -or $num -gt 255) {
                    return $false
                }
            }
            
            # Convert to binary and check if it's a valid subnet mask
            $binaryMask = ""
            foreach ($octet in $octets) {
                $binaryMask += [Convert]::ToString([int]$octet, 2).PadLeft(8, '0')
            }
            
            # Valid subnet mask should have consecutive 1s followed by consecutive 0s
            $prefixLength = ($binaryMask.ToCharArray() | Where-Object { $_ -eq '1' }).Count
            if ($binaryMask -match "^1*0*$" -and $prefixLength -ge 8 -and $prefixLength -le 32) {
                return $true
            }
        } catch {
            return $false
        }
    }
    
    return $false
}

function Get-AdapterNameProblem {
    <#
    .SYNOPSIS
        Why the network settings of an adapter with this name cannot be changed safely, or an empty
        string. Windows' network commands read [ ] * ? as a pattern in some places and literally in
        others, so a change could fail halfway or reach another adapter. Renaming the adapter
        removes the problem. Pure function.
    #>
    param ([string]$Name)
    if ([string]$Name -match '[\[\]\*\?`]') {
        return "The name '$Name' contains [ ] * ? or ``, which Windows' network commands read as a pattern. Rename the adapter first (without those characters); then its settings can be changed safely."
    }
    return ''
}

function Test-ValidInterfaceName {
    <#
    .SYNOPSIS
        Validates if a network interface name exists.
    
    .PARAMETER InterfaceName
        The interface name to validate.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory=$true)]
        [AllowEmptyString()]
        [string]$InterfaceName
    )
    
    if ([string]::IsNullOrWhiteSpace($InterfaceName)) { return $false }
    
    return ($null -ne (Get-NetworkAdapterSafe -InterfaceName $InterfaceName))
}

function Get-NetworkAdapterSafe {
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$InterfaceName,

        [switch]$RequireUp
    )

    try {
        # Escaped: Get-NetAdapter reads [ ] * ? in a name as a pattern.
        $adapter = Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ErrorAction Stop | Select-Object -First 1
        if ($RequireUp -and $adapter.Status -ne "Up") {
            return $null
        }

        return $adapter
    } catch {
        return $null
    }
}

function Test-ValidDNSServer {
    <#
    .SYNOPSIS
        Validates if a string is a valid IPv4 DNS server address.
    
    .PARAMETER DNSServer
        The DNS server IPv4 address to validate.
    #>
    [CmdletBinding()]
    [OutputType([bool])]
    param (
        [Parameter(Mandatory=$true)]
        [AllowEmptyString()]
        [string]$DNSServer
    )

    if ([string]::IsNullOrWhiteSpace($DNSServer)) { return $false }

    return (Test-ValidIPAddress -IPAddress $DNSServer)
}

# Function to calculate prefix length from subnet mask
function Get-PrefixLength {
    <#
    .SYNOPSIS
        Converts a subnet mask to CIDR prefix length.
    
    .PARAMETER SubnetInput
        Subnet mask in dotted decimal (e.g., 255.255.255.0), CIDR (24), or /CIDR (/24) notation.
    #>
    [CmdletBinding()]
    [OutputType([int])]
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$SubnetInput
    )

    if (-not (Test-ValidSubnetMask -SubnetInput $SubnetInput)) {
        throw "Invalid subnet mask or prefix length: $SubnetInput"
    }

    if ($SubnetInput -match "^\d+(\.\d+){3}$") {
        # It's a subnet mask like 255.255.255.0
        $binarySubnetMask = [Convert]::ToString([IPAddress]::Parse($SubnetInput).Address, 2).PadLeft(32, '0')
        return ($binarySubnetMask -split '').Where({ $_ -eq '1' }).Count
    } elseif ($SubnetInput -match "^\d+$") {
        # It's a prefix length like 24
        return [int]$SubnetInput
    } elseif ($SubnetInput -match "^/\d+$") {
        # It's a prefix length like /24
        return [int]($SubnetInput -replace "/")
    } else {
        throw "Invalid subnet format. Please enter a valid subnet mask (e.g., 255.255.255.0) or prefix length (e.g., 24 or /24)."
    }
}

function ConvertTo-IPv4UInt32 {
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$IPAddress
    )

    $bytes = [System.Net.IPAddress]::Parse($IPAddress).GetAddressBytes()
    return ([uint64]$bytes[0] * 16777216) + ([uint64]$bytes[1] * 65536) + ([uint64]$bytes[2] * 256) + [uint64]$bytes[3]
}

function ConvertFrom-IPv4UInt32 {
    param (
        [Parameter(Mandatory=$true)]
        [uint64]$Address
    )

    $octet1 = [int]([math]::Floor($Address / 16777216) % 256)
    $octet2 = [int]([math]::Floor($Address / 65536) % 256)
    $octet3 = [int]([math]::Floor($Address / 256) % 256)
    $octet4 = [int]($Address % 256)

    return "$octet1.$octet2.$octet3.$octet4"
}

function Get-IPv4NetworkDetails {
    param (
        [Parameter(Mandatory=$true)]
        [ValidateNotNullOrEmpty()]
        [string]$IPAddress,

        [Parameter(Mandatory=$true)]
        [ValidateRange(0,32)]
        [int]$PrefixLength
    )

    $ipValue = ConvertTo-IPv4UInt32 -IPAddress $IPAddress
    $hostBits = 32 - $PrefixLength
    $blockSize = [uint64][math]::Pow(2, $hostBits)
    $networkValue = if ($PrefixLength -eq 0) { [uint64]0 } else { [uint64]([math]::Floor($ipValue / $blockSize) * $blockSize) }
    $broadcastValue = if ($PrefixLength -eq 32) { $networkValue } else { $networkValue + $blockSize - 1 }

    return @{
        NetworkAddress = ConvertFrom-IPv4UInt32 -Address $networkValue
        BroadcastAddress = ConvertFrom-IPv4UInt32 -Address $broadcastValue
        NetworkValue = $networkValue
        BroadcastValue = $broadcastValue
        IPValue = $ipValue
    }
}

# Function to suggest a default gateway based on IP address and subnet
function Get-SuggestedGateway {
    param (
        [string]$IPAddress,
        [int]$PrefixLength = 24  # Default to /24 if not specified
    )

    if (-not (Test-ValidIPAddress -IPAddress $IPAddress) -or $PrefixLength -lt 8 -or $PrefixLength -gt 32) {
        throw "Invalid IPv4 address or prefix length for gateway suggestions."
    }

    $details = Get-IPv4NetworkDetails -IPAddress $IPAddress -PrefixLength $PrefixLength
    if ($PrefixLength -eq 32) { return @() }
    if ($PrefixLength -eq 31) {
        $peer = if ($details.IPValue -eq $details.NetworkValue) {
            $details.BroadcastValue
        } else {
            $details.NetworkValue
        }
        return @(ConvertFrom-IPv4UInt32 -Address $peer)
    }

    $candidates = @(($details.NetworkValue + 1), ($details.BroadcastValue - 1))
    return @($candidates | Where-Object { $_ -ne $details.IPValue } |
        Select-Object -Unique | ForEach-Object { ConvertFrom-IPv4UInt32 -Address $_ })
}

# Subnet Calculator Function
# Inspired by various PowerShell subnet calculator implementations from the community
# This function provides comprehensive subnet calculations for network planning
function Test-ValidDnsServerAddress {
    <# .SYNOPSIS
        A DNS server for a lookup: a usable IPv4 address or a unicast IPv6 address. Pure function
        apart from the IPv4 validator.
    #>
    param ([string]$Address)
    if (Test-ValidDNSServer -DNSServer $Address) { return $true }
    if (-not (Test-ValidIPv6Address -IPAddress $Address)) { return $false }
    $type = (Get-IPv6NetworkDetails -IPAddress $Address -PrefixLength 128).Type
    return ($type -notin @('Unspecified', 'Multicast'))
}

function Invoke-SubnetCalculator {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory=$false)]
        [string]$IPAddress,
        
        [Parameter(Mandatory=$false)]
        [string]$SubnetMask,
        
        [Parameter(Mandatory=$false)]
        [int]$CIDR
    )
    
    Write-Host ""
    Write-Host ("="*70) -ForegroundColor Cyan
    Write-Host "Subnet Calculator" -ForegroundColor Cyan
    Write-Host ("="*70) -ForegroundColor Cyan
    Write-Host ""
    
    # Helper function to convert IP to binary
    function ConvertTo-Binary {
        param ([string]$IPAddress)
        $octets = $IPAddress -split '\.'
        $binary = ($octets | ForEach-Object {
            [Convert]::ToString([int]$_, 2).PadLeft(8, '0')
        }) -join ''
        return $binary
    }
    
    # Helper function to convert binary to IP
    function ConvertFrom-Binary {
        param ([string]$Binary)
        $ip = @()
        for ($i = 0; $i -lt 32; $i += 8) {
            $ip += [Convert]::ToInt32($Binary.Substring($i, 8), 2)
        }
        return $ip -join '.'
    }
    
    # Helper function to convert CIDR to subnet mask
    function ConvertTo-SubnetMask {
        param ([int]$CIDR)
        if ($CIDR -lt 0 -or $CIDR -gt 32) {
            throw "CIDR must be between 0 and 32"
        }
        $binary = ('1' * $CIDR).PadRight(32, '0')
        return ConvertFrom-Binary -Binary $binary
    }
    
    # Helper function to convert subnet mask to CIDR
    function ConvertTo-CIDR {
        param ([string]$SubnetMask)
        $binary = ConvertTo-Binary -IPAddress $SubnetMask
        return ($binary -replace '0', '').Length
    }
    
    # Interactive mode if parameters not provided
    if (-not $IPAddress) {
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            $IPAddress = (Read-Host "Enter an IPv4 or IPv6 address (blank to cancel, e.g., 192.168.1.10 or 2001:db8::10)").Trim()
            if ([string]::IsNullOrWhiteSpace($IPAddress)) {
                Write-Host "Subnet calculation cancelled." -ForegroundColor Yellow
                return
            }

            if ((Test-ValidIPAddress -IPAddress $IPAddress) -or (Test-ValidIPv6Address -IPAddress $IPAddress)) {
                break
            }

            Write-Host "Invalid IP address. Please enter a valid IPv4 or IPv6 address." -ForegroundColor Red
            if ($attempt -eq 3) {
                Write-Host "Maximum attempts reached. Returning to main menu." -ForegroundColor Yellow
                return
            }
        }
    } elseif (-not (Test-ValidIPAddress -IPAddress $IPAddress) -and -not (Test-ValidIPv6Address -IPAddress $IPAddress)) {
        Write-Host "Invalid IP address. Please enter a valid IPv4 or IPv6 address." -ForegroundColor Red
        return
    }

    if (Test-ValidIPv6Address -IPAddress $IPAddress) {
        $v6Prefix = if ($CIDR) { Get-IPv6PrefixLength -Text ([string]$CIDR) } else { $null }
        for ($attempt = 1; $null -eq $v6Prefix -and $attempt -le 3; $attempt++) {
            $prefixInput = (Read-Host "Enter the prefix length (0-128, default: 64)").Trim()
            $v6Prefix = if ($prefixInput) { Get-IPv6PrefixLength -Text $prefixInput } else { 64 }
            if ($null -eq $v6Prefix) { Write-Host "Use a prefix length from 0 to 128, such as 64 or /48." -ForegroundColor Red }
        }
        if ($null -eq $v6Prefix) { Write-Host "Maximum attempts reached. Returning to main menu." -ForegroundColor Yellow; return }
        Write-IPv6SubnetDetails -IPAddress $IPAddress -PrefixLength $v6Prefix
        Write-Host ""
        Write-Host ("="*70) -ForegroundColor Cyan
        return
    }

    if ($CIDR -ne 0) {
        if ($CIDR -lt 8 -or $CIDR -gt 32) {
            Write-Host "Invalid CIDR value. CIDR must be between 8 and 32." -ForegroundColor Red
            return
        }
    }
    
    if (-not $SubnetMask -and -not $CIDR) {
        for ($attempt = 1; $attempt -le 3; $attempt++) {
            $maskInput = (Read-Host "Enter Subnet Mask or CIDR (blank to cancel, e.g., 255.255.255.0 or 24 or /24)").Trim()
            if ([string]::IsNullOrWhiteSpace($maskInput)) {
                Write-Host "Subnet calculation cancelled." -ForegroundColor Yellow
                return
            }

            # Parse and validate input
            if ($maskInput -match "^/?([8-9]|[12][0-9]|3[0-2])$") {
                # CIDR notation with or without /
                $CIDR = [int]($maskInput -replace "/", "")
                break
            } elseif ($maskInput -match "^\d+\.\d+\.\d+\.\d+$") {
                # Dotted decimal subnet mask
                if (Test-ValidSubnetMask -SubnetInput $maskInput) {
                    $SubnetMask = $maskInput
                    break
                } else {
                    Write-Host "Invalid subnet mask. Please enter a valid subnet mask (e.g., 255.255.255.0)." -ForegroundColor Red
                }
            } else {
                Write-Host "Invalid format. Please enter a subnet mask (255.255.255.0) or CIDR notation (24 or /24)." -ForegroundColor Red
            }

            if ($attempt -eq 3) {
                Write-Host "Maximum attempts reached. Returning to main menu." -ForegroundColor Yellow
                return
            }
        }
    }
    
    # Validate CIDR if provided
    if ($CIDR) {
        if ($CIDR -lt 8 -or $CIDR -gt 32) {
            Write-Host "Invalid CIDR value. CIDR must be between 8 and 32." -ForegroundColor Red
            return
        }
    }
    
    # Convert between CIDR and subnet mask if needed
    if ($CIDR -and -not $SubnetMask) {
        try {
            if ($CIDR -lt 8 -or $CIDR -gt 32) {
                Write-Host "Invalid CIDR value. CIDR must be between 8 and 32." -ForegroundColor Red
                return
            }
            $SubnetMask = ConvertTo-SubnetMask -CIDR $CIDR
        } catch {
            Write-Host "Error converting CIDR to subnet mask: $_" -ForegroundColor Red
            return
        }
    } elseif ($SubnetMask -and -not $CIDR) {
        try {
            if (-not (Test-ValidSubnetMask -SubnetInput $SubnetMask)) {
                Write-Host "Invalid subnet mask format. Please enter a valid subnet mask." -ForegroundColor Red
                return
            }
            $CIDR = ConvertTo-CIDR -SubnetMask $SubnetMask
        } catch {
            Write-Host "Error converting subnet mask to CIDR: $_" -ForegroundColor Red
            return
        }
    }
    
    # Calculate network information
    try {
        $ipBinary = ConvertTo-Binary -IPAddress $IPAddress
        $maskBinary = ConvertTo-Binary -IPAddress $SubnetMask
        
        # Calculate network address (IP AND Mask)
        $networkBinary = ""
        for ($i = 0; $i -lt 32; $i++) {
            if ($ipBinary[$i] -eq '1' -and $maskBinary[$i] -eq '1') {
                $networkBinary += '1'
            } else {
                $networkBinary += '0'
            }
        }
        $networkAddress = ConvertFrom-Binary -Binary $networkBinary
        
        # Calculate broadcast address (Network OR NOT Mask)
        $broadcastBinary = ""
        for ($i = 0; $i -lt 32; $i++) {
            if ($maskBinary[$i] -eq '0') {
                $broadcastBinary += '1'
            } else {
                $broadcastBinary += $networkBinary[$i]
            }
        }
        $broadcastAddress = ConvertFrom-Binary -Binary $broadcastBinary
        
        # Calculate wildcard mask (bitwise NOT of subnet mask)
        $wildcardBinary = $maskBinary -replace '1', 'X' -replace '0', '1' -replace 'X', '0'
        $wildcardMask = ConvertFrom-Binary -Binary $wildcardBinary
        
        # Calculate total hosts
        $hostBits = 32 - $CIDR
        $totalHosts = [Math]::Pow(2, $hostBits)
        $usableHosts = if ($CIDR -eq 32) { 1 } elseif ($CIDR -eq 31) { 2 } else { $totalHosts - 2 }

        # Calculate first and last usable IP
        if ($CIDR -eq 32) {
            $firstUsableIP = $IPAddress
            $lastUsableIP = $IPAddress
        } elseif ($CIDR -eq 31) {
            $firstUsableIP = $networkAddress
            $lastUsableIP = $broadcastAddress
        } else {
            $firstIPOctets = $networkAddress -split '\.'
            $firstIPOctets[3] = [string]([int]$firstIPOctets[3] + 1)
            $firstUsableIP = $firstIPOctets -join '.'

            $lastIPOctets = $broadcastAddress -split '\.'
            $lastIPOctets[3] = [string]([int]$lastIPOctets[3] - 1)
            $lastUsableIP = $lastIPOctets -join '.'
        }
        
        # Determine network class
        $firstOctet = [int]($IPAddress -split '\.')[0]
        $networkClass = if ($firstOctet -ge 1 -and $firstOctet -le 126) { "A" }
                       elseif ($firstOctet -ge 128 -and $firstOctet -le 191) { "B" }
                       elseif ($firstOctet -ge 192 -and $firstOctet -le 223) { "C" }
                       elseif ($firstOctet -ge 224 -and $firstOctet -le 239) { "D (Multicast)" }
                       elseif ($firstOctet -ge 240 -and $firstOctet -le 255) { "E (Reserved)" }
                       else { "Invalid" }
        
        # Check if private IP
        $isPrivate = ($IPAddress -match '^10\.') -or 
                     ($IPAddress -match '^172\.(1[6-9]|2[0-9]|3[0-1])\.') -or 
                     ($IPAddress -match '^192\.168\.')
        
        # Display results
        Write-Host "Network Information:" -ForegroundColor Green
        Write-Host ("-"*70) -ForegroundColor Gray
        Write-Host ("IP Address:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$IPAddress" -ForegroundColor White
        Write-Host ("Subnet Mask:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$SubnetMask" -ForegroundColor White
        Write-Host ("CIDR Notation:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "/$CIDR" -ForegroundColor White
        Write-Host ("Wildcard Mask:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$wildcardMask" -ForegroundColor White
        Write-Host ""
        
        Write-Host ("Network Address:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$networkAddress" -ForegroundColor Cyan
        Write-Host ("Broadcast Address:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$broadcastAddress" -ForegroundColor Cyan
        Write-Host ("First Usable IP:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$firstUsableIP" -ForegroundColor White
        Write-Host ("Last Usable IP:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$lastUsableIP" -ForegroundColor White
        Write-Host ""
        
        Write-Host ("Total Hosts:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$totalHosts" -ForegroundColor White
        Write-Host ("Usable Hosts:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$usableHosts" -ForegroundColor White
        Write-Host ""
        
        Write-Host ("Network Class:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$networkClass" -ForegroundColor White
        Write-Host ("IP Type:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        if ($isPrivate) {
            Write-Host "Private" -ForegroundColor Green
        } else {
            Write-Host "Public" -ForegroundColor Cyan
        }
        Write-Host ""
        
        # Binary representation section
        Write-Host "Binary Representation:" -ForegroundColor Green
        Write-Host ("-"*70) -ForegroundColor Gray
        Write-Host ("IP Address:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$($ipBinary.Substring(0,8)).$($ipBinary.Substring(8,8)).$($ipBinary.Substring(16,8)).$($ipBinary.Substring(24,8))" -ForegroundColor Gray
        Write-Host ("Subnet Mask:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$($maskBinary.Substring(0,8)).$($maskBinary.Substring(8,8)).$($maskBinary.Substring(16,8)).$($maskBinary.Substring(24,8))" -ForegroundColor Gray
        Write-Host ("Network Address:".PadRight(25)) -NoNewline -ForegroundColor Yellow
        Write-Host "$($networkBinary.Substring(0,8)).$($networkBinary.Substring(8,8)).$($networkBinary.Substring(16,8)).$($networkBinary.Substring(24,8))" -ForegroundColor Gray
        Write-Host ""
        
        # Subnetting guide
        if ($CIDR -lt 30) {
            Write-Host "Quick Subnetting Reference:" -ForegroundColor Green
            Write-Host ("-"*70) -ForegroundColor Gray
            Write-Host "To create smaller subnets, increase CIDR (fewer hosts per subnet)" -ForegroundColor White
            Write-Host "Examples for this network:" -ForegroundColor Yellow
            
            $suggestions = @(
                @{ CIDR = $CIDR + 1; Desc = "Split into 2 subnets" },
                @{ CIDR = $CIDR + 2; Desc = "Split into 4 subnets" },
                @{ CIDR = $CIDR + 3; Desc = "Split into 8 subnets" }
            )
            
            foreach ($suggestion in $suggestions) {
                if ($suggestion.CIDR -le 30) {
                    $newHosts = [Math]::Pow(2, (32 - $suggestion.CIDR)) - 2
                    Write-Host "  /$($suggestion.CIDR) - $($suggestion.Desc) with $newHosts usable hosts each" -ForegroundColor White
                }
            }
        }
        
        Write-Host ""
        Write-Host ("="*70) -ForegroundColor Cyan
        
        Write-LogMessage -Message "Subnet calculation performed: $IPAddress/$CIDR" -Level "INFO"
        
    } catch {
        Write-Host "Error during subnet calculation: $_" -ForegroundColor Red
        Write-LogMessage -Message "Error during subnet calculation: $_" -Level "ERROR"
    }
}

function Get-DnsServerPresets {
    <# .SYNOPSIS
        Well-known public DNS services, to fill in DNS servers quickly: Name, IPv4 and IPv6 (two
        servers each). Choosing one sends nothing anywhere; it only fills in the fields. Pure function.
    #>
    return @(
        [pscustomobject]@{ Name = 'Cloudflare'; IPv4 = @('1.1.1.1', '1.0.0.1'); IPv6 = @('2606:4700:4700::1111', '2606:4700:4700::1001') },
        [pscustomobject]@{ Name = 'Google'; IPv4 = @('8.8.8.8', '8.8.4.4'); IPv6 = @('2001:4860:4860::8888', '2001:4860:4860::8844') },
        [pscustomobject]@{ Name = 'Quad9'; IPv4 = @('9.9.9.9', '149.112.112.112'); IPv6 = @('2620:fe::fe', '2620:fe::9') },
        [pscustomobject]@{ Name = 'OpenDNS'; IPv4 = @('208.67.222.222', '208.67.220.220'); IPv6 = @('2620:119:35::35', '2620:119:53::53') }
    )
}

function Get-DnsServerPreset {
    <# .SYNOPSIS
        The DNS service with this name (any case, see Get-DnsServerPresets), or $null. Pure function.
    #>
    param ([string]$Name)
    $wanted = ([string]$Name).Trim()
    if (-not $wanted) { return $null }
    return @(Get-DnsServerPresets | Where-Object { $_.Name -ieq $wanted })[0]
}

function Get-DnsServerPresetNames {
    <# .SYNOPSIS
        The names of the DNS services in lower case, for console prompts. Pure function.
    #>
    return ((Get-DnsServerPresets | ForEach-Object { $_.Name.ToLowerInvariant() }) -join ', ')
}
#endregion
