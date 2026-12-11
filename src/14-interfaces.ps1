#region Interface information and selection

function Get-DhcpLeaseInfo {
    <#
    .SYNOPSIS
        Returns the DHCP server and lease times of one adapter from CIM, independent of the display language.
    #>
    param ([Parameter(Mandatory=$true)][uint32]$InterfaceIndex)
    try {
        $configuration = Get-CimInstance -Namespace 'root/cimv2' -ClassName Win32_NetworkAdapterConfiguration `
            -Filter "InterfaceIndex = $InterfaceIndex" -OperationTimeoutSec 5 -ErrorAction Stop | Select-Object -First 1
        if (-not $configuration -or -not $configuration.DHCPEnabled) { return $null }
        return [pscustomobject]@{
            Server = [string]$configuration.DHCPServer
            Obtained = $configuration.DHCPLeaseObtained
            Expires = $configuration.DHCPLeaseExpires
        }
    } catch {
        Write-LogMessage -Message "Could not read DHCP lease details: $($_.Exception.Message)" -Level "DEBUG"
        return $null
    }
}

function Write-AdapterDetails {
    <#
    .SYNOPSIS
        Prints adapter details (from Get-GuiAdapterDetails) in the console: the same sections and
        values as the window.
    #>
    param ([Parameter(Mandatory=$true)]$Details)
    $colors = @{ Success = 'Green'; Warning = 'Yellow'; Error = 'Red'; Muted = 'DarkGray'; Normal = 'White' }
    Write-Host "$($Details.Row.Name)" -ForegroundColor Cyan
    if ($Details.Row.Description) { Write-Host "$($Details.Row.Description)" -ForegroundColor Gray }
    foreach ($section in $Details.Sections) {
        Write-Host ""
        Write-Host $section.Title -ForegroundColor Cyan
        foreach ($entry in $section.Rows) {
            Write-Host ("  {0,-18} " -f $entry.Label) -NoNewline -ForegroundColor Gray
            $color = if ($colors.ContainsKey([string]$entry.Kind)) { $colors[[string]$entry.Kind] } else { 'White' }
            Write-Host $entry.Value -ForegroundColor $color
        }
    }
}

function Show-IPInfo {
    param ([string]$InterfaceName)

    if (-not $InterfaceName) {
        Write-Host "No network interface selected. Please choose one using option 6." -ForegroundColor Red
        return
    }

    try {
        $details = Get-GuiAdapterDetails -InterfaceName $InterfaceName
    } catch {
        Write-Host "Error retrieving IP configuration: $($_.Exception.Message)" -ForegroundColor Red
        Write-LogMessage -Message "Error retrieving IP configuration for ${InterfaceName}: $($_.Exception.Message)" -Level "ERROR"
        return
    }
    Write-AdapterDetails -Details $details

    # The vendor shows only from this session's cache; online lookups happen only on request (V).
    $mac = [string]$details.Row.MacAddress
    $oui = ($mac -replace '[^0-9A-Fa-f]', '').ToUpper()
    if ($oui.Length -ge 6 -and -not (Test-LocallyAdministeredMac -MACAddress $mac) -and -not ($script:MACVendorCache -and $script:MACVendorCache.ContainsKey($oui.Substring(0, 6)))) {
        Write-Host ""
        Write-Host "MAC vendor: press V in the menu to look it up online" -ForegroundColor DarkGray
    }
}

# Function to select network interface with advanced options
function Select-NetworkInterface {
    $showDownInterfaces = $false  # Toggle for showing/hiding down interfaces

    while ($true) {
        # Guest and host virtual NICs are valid configuration targets.
        if ($showDownInterfaces) {
            $interfaces = @(Get-NetAdapter)
        } else {
            $interfaces = @(Get-NetAdapter | Where-Object Status -eq 'Up')
        }

        if ($interfaces.Count -eq 0) {
            if ($showDownInterfaces) {
                Write-Host "Windows reports no network adapters. Check Device Manager for a network card without a driver, or one turned off in the BIOS." -ForegroundColor Red
                return $null
            }
            Write-Host "No connected adapters; showing all adapters." -ForegroundColor Yellow
            $showDownInterfaces = $true  # Automatically show down interfaces in case of no results
            continue
        }

        Write-Host "`nAvailable Network Interfaces:" -ForegroundColor Cyan
        $interfaces | ForEach-Object {
            Write-Host "$($_.InterfaceIndex): $($_.Name) (MAC: $($_.MacAddress)) - Status: $($_.Status)"
        }

        Write-Host "`nOptions:"
        Write-Host "Enter the number corresponding to the desired interface."
        Write-Host "Press 'r' to rescan interfaces."
        Write-Host "Press 't' to toggle hiding/unhiding down interfaces."
        Write-Host "Press 'n' to rename an interface."
        Write-Host "Press 'q' to quit interface selection."

        $userChoice = (Read-Host "Your choice").Trim()

        switch ($userChoice.ToLower()) {
            "r" {
                Write-Host "Rescanning interfaces" -ForegroundColor Yellow
                continue  # Rescan interfaces
            }
            "t" {
                $showDownInterfaces = -not $showDownInterfaces
                Write-Host "Toggled interface visibility. Showing down interfaces: $showDownInterfaces" -ForegroundColor Yellow
                continue  # Refresh list
            }
            "n" {
                # Rename interface
                Write-Host "`nRename Network Interface" -ForegroundColor Cyan
                $interfaceIndex = (Read-Host "Enter the interface number to rename").Trim()
                
                if ($interfaceIndex -match "^\d+$") {
                    $targetInterface = $interfaces | Where-Object { $_.InterfaceIndex -eq [int]$interfaceIndex }
                    
                    if ($targetInterface) {
                        Write-Host "Current name: $($targetInterface.Name)" -ForegroundColor Yellow
                        $newName = (Read-Host "Enter new name for this interface").Trim()
                        
                        $problem = Test-AdapterNewName -NewName $newName -CurrentName $targetInterface.Name -ExistingNames @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
                        if ($problem) {
                            Write-Host "Error: $problem" -ForegroundColor Red
                            continue
                        }

                        try {
                            Rename-NetworkAdapterSafe -Name $targetInterface.Name -NewName $newName
                            Write-Host "Successfully renamed interface to: $newName" -ForegroundColor Green
                            Start-Sleep -Seconds 1
                        } catch {
                            Write-Host "Error renaming interface: $_" -ForegroundColor Red
                            Write-LogMessage -Message "Error renaming interface: $_" -Level "ERROR"
                        }
                    } else {
                        Write-Host "Invalid interface number." -ForegroundColor Red
                    }
                } else {
                    Write-Host "Invalid input. Please enter a valid number." -ForegroundColor Red
                }
                continue
            }
            "q" {
                Write-Host "Exiting interface selection" -ForegroundColor Cyan
                return $null
            }
            default {
                if ($userChoice -match "^\d+$") {
                    $inputInt = [int]$userChoice  # Convert input to integer
                    $selectedInterface = $interfaces | Where-Object { $_.InterfaceIndex -eq $inputInt }
                    if ($null -ne $selectedInterface) {
                        Save-SelectedInterface -InterfaceName $selectedInterface.Name
                        return $selectedInterface.Name
                    } else {
                        Write-Host "Invalid selection. Please try again." -ForegroundColor Red
                    }
                } else {
                    Write-Host "Invalid input. Please enter a valid number." -ForegroundColor Red
                }
            }
        }
    }
}

# Function to get current interface status (lazy-loaded for performance)
function Test-AdapterNewName {
    <#
    .SYNOPSIS
        Checks a new adapter name. Returns what is wrong with it, or an empty string when it can be
        used. Unchanged (the current name) is fine. Pure function.
    #>
    param ([string]$NewName, [string]$CurrentName, [string[]]$ExistingNames = @())
    $name = ([string]$NewName).Trim()
    if (-not $name) { return 'Enter a name.' }
    if ($name.Length -gt 64) { return 'Use at most 64 characters.' }
    if ($name -match '[\\/:*?"<>|]') { return 'A name cannot contain \ / : * ? " < > |' }
    # Windows' network commands read these as a pattern (see Get-AdapterNameProblem).
    if ($name -match '[\[\]`]') { return 'A name cannot contain [ ] or `' }
    if ($name -match '[\x00-\x1F]') { return 'A name cannot contain control characters.' }
    if ($name -eq $CurrentName) { return '' }
    foreach ($existing in $ExistingNames) {
        # Windows compares adapter names without case; renaming only the case of this one is fine.
        if ($existing -eq $name -and $existing -ne $CurrentName) { return "Another adapter is already called '$existing'." }
    }
    return ''
}

function Rename-NetworkAdapterSafe {
    <#
    .SYNOPSIS
        Renames an adapter after checking the name, and keeps the remembered adapter pointing at it.
        Throws when the name cannot be used or Windows refuses.
    #>
    param ([Parameter(Mandatory=$true)][string]$Name, [Parameter(Mandatory=$true)][string]$NewName)
    $NewName = $NewName.Trim()
    $existing = @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { $_.Name })
    $problem = Test-AdapterNewName -NewName $NewName -CurrentName $Name -ExistingNames $existing
    if ($problem) { throw $problem }
    if ($NewName -ceq $Name) { return }
    Rename-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($Name)) -NewName $NewName -ErrorAction Stop
    Write-LogMessage -Message "Interface renamed from '$Name' to '$NewName'" -Level "INFO"
    if ((Get-SavedInterface) -eq $Name) { Save-SelectedInterface -InterfaceName $NewName }
}

function Get-InterfaceStatus {
    param ([string]$InterfaceName)
    
    if ([string]::IsNullOrWhiteSpace($InterfaceName)) {
        return "No interface selected"
    }
    
    try {
        # Get adapter info
        $adapter = Get-NetworkAdapterSafe -InterfaceName $InterfaceName
        if (-not $adapter) {
            return "Status: Not found"
        }
        
        # Get IP and DHCP status
        $ipAddress = (Get-NetIPAddress -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue | Select-Object -First 1).IPAddress
        if ($ipAddress) {
            $dhcpEnabled = (Get-NetIPInterface -InterfaceAlias $InterfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue).Dhcp
            $configType = if ($dhcpEnabled -eq "Enabled") { "DHCP" } else { "Static" }
            
            # Get link speed and state
            $linkSpeed = $adapter.LinkSpeed
            $state = $adapter.Status
            
            return "$state | $linkSpeed | IP: $ipAddress | Type: $configType"
        } else {
            $state = $adapter.Status
            return "$state | No IP configured"
        }
    } catch {
        return "Status: Unknown"
    }
}

function ConvertTo-AdapterExportRecord {
    <# .SYNOPSIS
        One adapter, from its row (see ConvertTo-GuiAdapterRow), as a record for a CSV or JSON
        export. Lists stay lists; Export-AdapterReport joins them for CSV. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Row)
    return [pscustomobject][ordered]@{
        Name = [string]$Row.Name
        Description = [string]$Row.Description
        Kind = [string]$Row.Kind
        Status = [string]$Row.StatusText
        IPv4Mode = [string]$Row.Mode
        IPv4Addresses = @($Row.Addresses)
        Gateway = [string]$Row.Gateway
        DnsServers = @($Row.DnsServers)
        IPv6Addresses = @($Row.IPv6Addresses)
        MacAddress = [string]$Row.MacAddress
        LinkSpeed = [string]$Row.LinkSpeed
        Mtu = $Row.Mtu
    }
}

function Export-AdapterReport {
    <#
    .SYNOPSIS
        Writes the settings of adapters to a CSV or JSON file, with full addresses (Hide addresses
        only changes what the window shows). In CSV, lists are joined with "; ". Returns the number
        of adapters written.
    #>
    param (
        [object[]]$Rows = @(),
        [Parameter(Mandatory=$true)][string]$Path,
        [ValidateSet('Csv', 'Json')][string]$Format = 'Csv'
    )
    $records = @($Rows | Where-Object { $_ } | ForEach-Object { ConvertTo-AdapterExportRecord -Row $_ })
    if ($Format -eq 'Json') {
        $json = ConvertTo-Json -InputObject ([ordered]@{ Exported = (Get-Date).ToString('s'); Adapters = $records }) -Depth 4
        [System.IO.File]::WriteAllText($Path, $json, (New-Object System.Text.UTF8Encoding($false)))
    } else {
        $flat = @($records | ForEach-Object {
            $record = [ordered]@{}
            foreach ($property in $_.PSObject.Properties) {
                $record[$property.Name] = if ($property.Value -is [array]) { ($property.Value -join '; ') } else { $property.Value }
            }
            [pscustomobject]$record
        })
        $lines = [string[]]@($flat | ConvertTo-Csv -NoTypeInformation)
        [System.IO.File]::WriteAllLines($Path, $lines, (New-Object System.Text.UTF8Encoding($true)))
    }
    Write-LogMessage -Message "Exported $($records.Count) adapter(s) as $Format" -Level "INFO"
    return $records.Count
}

function Invoke-AdapterExport {
    <# .SYNOPSIS
        The console's export: all adapters to a CSV or JSON file in Documents.
    #>
    Write-Host ""
    Write-Host "=== Export adapters ===" -ForegroundColor Cyan
    Write-Host "Saves the settings of all adapters, with full addresses, to a file in Documents." -ForegroundColor Gray
    $rows = @(Get-GuiAdapterSnapshot | Where-Object { $_ })
    if (-not $rows.Count) { Write-Host "[WARN] Windows reports no network adapters, so there is nothing to export." -ForegroundColor Yellow; return }
    $choice = (Read-Host "Format: [C]SV for Excel or [J]SON (default: C, 0 to cancel)").Trim()
    if ($choice -eq '0') { Write-Host "Nothing was exported." -ForegroundColor Yellow; return }
    $format = if ($choice -match '^[jJ]') { 'Json' } else { 'Csv' }
    $folder = [Environment]::GetFolderPath('MyDocuments')
    if (-not $folder -or -not (Test-Path -LiteralPath $folder)) { $folder = $script:AppDataDir }
    $path = Join-Path $folder ("NetworkAdapters_{0}.{1}" -f (Get-Date -Format 'yyyyMMdd_HHmmss'), $format.ToLowerInvariant())
    $count = Export-AdapterReport -Rows $rows -Path $path -Format $format
    Write-Host "[OK] $count adapter(s) saved to $path" -ForegroundColor Green
}
#endregion
