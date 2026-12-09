#region Entry point

# Everything above only defines functions; startup runs from here.

# The window's background runner loads this file for its functions only.
if ($script:LibraryMode) { return }

# Open the window or the console menu: -StartupMode, then the saved preference, then ask.
$startMode = if ($StartupMode) { $StartupMode } else { (Get-NetworkPreferences).PreferredMode }
# The desktop shortcut starts the script without a console window. Only the window can run like
# that: the startup question and the console menu open in a console window of their own.
if ($NoConsole -and $startMode -ne 'GUI') {
    Start-NetworkConsoleWindow -StartupMode $(if ($startMode -eq 'CLI') { 'CLI' } else { '' })
    return
}
if ($startMode -eq 'Prompt') { $startMode = Read-StartupMode -FirstRun:(Test-NetworkFirstRun) }
if ($startMode -eq 'GUI') {
    $guiResult = Start-GuiMode -NoHostSwitch:$NoHostSwitch
    if ($guiResult -in @('Closed', 'Relaunched')) { return }
    if ($NoConsole) { Start-NetworkConsoleWindow -StartupMode CLI; return }
}

# The first launch setup (the window has its own), then the logging choice for earlier users.
if (Test-NetworkFirstRun) { Invoke-FirstRunConsole }
Get-GDPRConsent

if (-not $script:HousekeepingDone) {
    Invoke-StartupHousekeeping
    $script:HousekeepingDone = $true
}
Write-LogMessage -Message "Script initialized." -Level "INFO"

# Load and verify the saved adapter
$interfaceName = Get-SavedInterface
if ($interfaceName) {
    $host.UI.RawUI.WindowTitle = "Network Configuration - $interfaceName"
    
    # Show what's actually happening during initialization
    Write-Host "Initializing Network Configuration..." -ForegroundColor Cyan
    
    # Step 1: Verify saved interface
    Write-Host -NoNewline "  [...] Verifying saved interface '$interfaceName'" -ForegroundColor Gray
    Start-Sleep -Milliseconds 150
    try {
        $null = Get-NetAdapter -Name $interfaceName -ErrorAction Stop
        Write-Host "`r  [OK] Verifying saved interface '$interfaceName'                    " -ForegroundColor Green
        Write-LogMessage -Message "Interface '$interfaceName' verified successfully" -Level "INFO"
        
        # Step 2: Check interface status
        Write-Host -NoNewline "  [...] Checking interface status" -ForegroundColor Gray
        Start-Sleep -Milliseconds 150
        $adapterStatus = (Get-NetAdapter -Name $interfaceName).Status
        Write-Host "`r  [OK] Checking interface status ($adapterStatus)                    " -ForegroundColor Green
        
        # Step 3: Load IP configuration
        Write-Host -NoNewline "  [...] Loading IP configuration" -ForegroundColor Gray
        Start-Sleep -Milliseconds 150
        $null = Get-NetIPAddress -InterfaceAlias $interfaceName -AddressFamily IPv4 -ErrorAction SilentlyContinue
        Write-Host "`r  [OK] Loading IP configuration                    " -ForegroundColor Green
        
    } catch {
        Write-Host "`r  [FAIL] Verifying saved interface '$interfaceName'                    " -ForegroundColor Red
        Write-Host "         Previously selected interface no longer exists." -ForegroundColor Yellow
        Write-Host "         Please select a new interface using option 6." -ForegroundColor Yellow
        Write-LogMessage -Message "Previously selected interface '$interfaceName' no longer exists: $_" -Level "ERROR"
        $interfaceName = $null
    }
} else {
    # Show what's actually happening during first-time setup
    Write-Host "Initializing Network Configuration..." -ForegroundColor Cyan
    
    Write-Host -NoNewline "  [...] Detecting network adapters" -ForegroundColor Gray
    Start-Sleep -Milliseconds 150
    $adapters = Get-NetAdapter | Where-Object { $_.Status -ne 'Disabled' }
    Write-Host "`r  [OK] Detecting network adapters (Found: $($adapters.Count))                    " -ForegroundColor Green
    
    Write-Host -NoNewline "  [...] Loading configuration environment" -ForegroundColor Gray
    Start-Sleep -Milliseconds 150
    Write-Host "`r  [OK] Loading configuration environment                    " -ForegroundColor Green
    
    Write-Host ""
    Write-Host "No interface configured. Select one using option 6 to get started." -ForegroundColor Yellow
    Write-LogMessage -Message "First time setup detected - no interface configured" -Level "INFO"
}

if (-not $interfaceName) {
    $host.UI.RawUI.WindowTitle = "Network Configuration - No Interface"
}

# Main menu loop
while ($true) {
    Clear-Host

    Show-MainMenu -InterfaceName $interfaceName
    
    $choice = Read-MenuChoice -AllowEscape
    if ($choice -eq [char]27) { continue }  # ESC pressed
    $choice = $choice.ToLower()
    if ([string]::IsNullOrWhiteSpace($choice)) { continue }

    # Block actions that require a valid interface
    $requiresInterface = @("1","2","3","4","5","t","m","q","i")
    if ($requiresInterface -contains $choice -and -not $interfaceName) {
        Write-Host "`n[ERROR] No network adapter selected" -ForegroundColor Red
        Write-Host "  Please select an adapter using option 6 first" -ForegroundColor Yellow
        Start-Sleep -Seconds 2
        continue
    }

    switch ($choice) {
        "1" {
            try {
                $settings = Read-IPConfigurationSettings -InterfaceName $interfaceName
                if ($settings) {
                    $null = Set-StaticIP -InterfaceName $interfaceName `
                                -IPAddress $settings.IPAddress `
                                -SubnetMask $settings.SubnetMask `
                                -Gateway $settings.Gateway `
                                -PrimaryDNS $settings.PrimaryDNS `
                                -SecondaryDNS $settings.SecondaryDNS
                } else {
                    Write-Host "`n[WARN] Configuration cancelled by user" -ForegroundColor Yellow
                }
            } catch {
                Write-Host "Error during static IP configuration: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during static IP configuration: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "2" {
            try {
                if (-not (Confirm-NetworkChange -InterfaceName $interfaceName -Action 'Enabling DHCP')) {
                    Write-Host "`n[WARN] DHCP not enabled" -ForegroundColor Yellow
                    Read-Host "`nPress Enter to continue"
                    continue
                }
                $result = Set-DHCP -InterfaceName $interfaceName
                if (-not $result) {
                    Write-Host "`n[FAIL] DHCP configuration failed" -ForegroundColor Red
                    Write-Host "  Please verify:" -ForegroundColor Yellow
                    Write-Host "    - Network cable is connected (Ethernet)" -ForegroundColor Gray
                    Write-Host "    - Wi-Fi is connected to a network" -ForegroundColor Gray
                    Write-Host "    - Router/DHCP server is functioning" -ForegroundColor Gray
                    Write-Host "    - Check logs for details (L)" -ForegroundColor Gray
                }
            } catch {
                Write-Host "Error during DHCP configuration: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during DHCP configuration: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "3" {
            try {
                Show-IPInfo -InterfaceName $interfaceName
            } catch {
                Write-Host "Error displaying IP information: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error displaying IP information: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "4" {
            try {
                $settings = $null
                if (Read-YesNo -Prompt "Save current static adapter configuration?" -Default $true) {
                    $settings = Get-CurrentIPProfileSettings -InterfaceName $interfaceName
                    if (-not $settings) {
                        if (Read-YesNo -Prompt "Enter profile settings manually instead?" -Default $false) {
                            $settings = Read-IPConfigurationSettings -InterfaceName $interfaceName
                        }
                    }
                } else {
                    $settings = Read-IPConfigurationSettings -InterfaceName $interfaceName
                }

                if ($settings) {
                    Save-StaticIPConfig -IPAddress $settings.IPAddress `
                                        -SubnetMask $settings.SubnetMask `
                                        -Gateway $settings.Gateway `
                                        -PrimaryDNS $settings.PrimaryDNS `
                                        -SecondaryDNS $settings.SecondaryDNS `
                                        -InterfaceName $interfaceName
                } else {
                    Write-Host "`n[WARN] Save operation cancelled" -ForegroundColor Yellow
                }
            } catch {
                Write-Host "Error saving static IP configuration: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error saving static IP configuration: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "5" {
            try {
                $config = Get-SavedIPConfig
                if ($config) {
                    Write-Host "Loaded Profile:" -ForegroundColor Green
                    if ($config.Name) {
                        Write-Host "Name: $($config.Name)" -ForegroundColor White
                    }
                    if ($config.Environment) {
                        Write-Host "Group: $($config.Environment)" -ForegroundColor White
                    }
                    if ($config.Description) {
                        Write-Host "Note: $($config.Description)" -ForegroundColor Gray
                    }
                    Write-Host "IP Address: $($config.IPAddress)" -ForegroundColor White
                    Write-Host "Subnet Mask: $($config.SubnetMask)" -ForegroundColor White
                    Write-Host "Gateway: $(if($config.Gateway) { $config.Gateway } else { '(none)' })" -ForegroundColor White
                    Write-Host "Primary DNS: $($config.PrimaryDNS)" -ForegroundColor White
                    Write-Host "Secondary DNS: $(if($config.SecondaryDNS) { $config.SecondaryDNS } else { '(none)' })" -ForegroundColor White

                    if ($config.InterfaceName -and $config.InterfaceName -ne $interfaceName) {
                        Write-Host ""
                        Write-Host "[WARN] This profile was saved from adapter '$($config.InterfaceName)', but the selected adapter is '$interfaceName'." -ForegroundColor Yellow
                    }
                    
                    Write-Host ""
                    if (Read-YesNo -Prompt "Apply this configuration?" -Default $false) {
                        $null = Set-StaticIP -InterfaceName $interfaceName `
                                     -IPAddress $config.IPAddress `
                                     -SubnetMask $config.SubnetMask `
                                     -Gateway $config.Gateway `
                                     -PrimaryDNS $config.PrimaryDNS `
                                     -SecondaryDNS $config.SecondaryDNS
                    } else {
                        Write-Host "`n[WARN] Configuration not applied" -ForegroundColor Yellow
                    }
                }
            } catch {
                Write-Host "Error loading static IP configuration: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error loading static IP configuration: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "6" {
            try {
                $newInterface = Select-NetworkInterface
                if ($newInterface) {
                    $interfaceName = $newInterface
                    $host.UI.RawUI.WindowTitle = "Network Configuration - $interfaceName"
                    Write-Host "`n[OK] Network adapter switched successfully" -ForegroundColor Green
                    Write-Host "  Active adapter: $interfaceName" -ForegroundColor Cyan
                } else {
                    Write-Host "`n[WARN] No adapter selected - keeping current adapter" -ForegroundColor Yellow
                }
            } catch {
                Write-Host "Error selecting network interface: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error selecting network interface: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "t" {
            try {
                $isQuickTest = Read-YesNo -Prompt "Run quick test?" -Default $false
                
                $result = Test-NetworkConnectivity -InterfaceName $interfaceName -QuickTest $isQuickTest
                if ($result) {
                    Write-Host "`nNetwork connectivity test completed successfully." -ForegroundColor Green
                } else {
                    Write-Host "`nNetwork connectivity issues detected. Check the results above." -ForegroundColor Yellow
                }
            } catch {
                Write-Host "Error during network connectivity test: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during network connectivity test: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "s" {
            try {
                # Subnet Calculator - no interface required
                Invoke-SubnetCalculator
            } catch {
                Write-Host "Error during subnet calculation: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during subnet calculation: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "n" {
            try {
                Invoke-DNSLookup
            } catch {
                Write-Host "Error during DNS lookup: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during DNS lookup: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "r" {
            try {
                Invoke-Traceroute
            } catch {
                Write-Host "Error during traceroute: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during traceroute: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "o" {
            try {
                Invoke-PortCheck
            } catch {
                Write-Host "Error during port check: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during port check: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "a" {
            try {
                Show-ARPTable -InterfaceName $interfaceName
            } catch {
                Write-Host "Error displaying ARP table: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error displaying ARP table: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "m" {
            # Live Interface Monitoring
            Start-LiveInterfaceMonitor -InterfaceName $interfaceName
        }
        "p" {
            # Privacy & Data Management (GDPR)
            Show-GDPRMenu
        }
        "l" {
            # Query current and rotated logs
            try {
                Show-LogViewer
            } catch {
                Write-Host "Error viewing logs: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error viewing logs: $_" -Level "ERROR"
            }
        }
        "u" {
            # Check for updates or change the update source
            Invoke-NetworkScriptUpdateMenu
            Read-Host "`nPress Enter to continue"
        }
        "v" {
            # MAC Vendor Lookup
            try {
                Invoke-MACVendorLookup
            } catch {
                Write-Host "`nError during MAC vendor lookup: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error during MAC vendor lookup: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "q" {
            # Quick DHCP configuration
            if (-not (Confirm-NetworkChange -InterfaceName $interfaceName -Action 'Quick DHCP')) {
                Write-Host "`n[WARN] DHCP not enabled" -ForegroundColor Yellow
                Read-Host "`nPress Enter to continue"
                continue
            }
            Write-Host "`n[>] Enabling DHCP (Quick Mode)..." -ForegroundColor Cyan
            try {
                $result = Set-DHCP -InterfaceName $interfaceName -MaxRetries 1
                if ($result) {
                    Write-Host "  [OK] DHCP enabled successfully" -ForegroundColor Green
                } else {
                    Write-Host "  [FAIL] DHCP setup failed" -ForegroundColor Red
                }
            } catch {
                Write-Host "Error during quick DHCP: $_" -ForegroundColor Red
            }
            Read-Host "`nPress Enter to continue"
        }
        "c" {
            # Clear screen
            Clear-Host
            continue
        }
        "d" {
            # DNS flush
            Write-Host "`n[>] Flushing DNS cache..." -ForegroundColor Cyan
            try {
                $result = & ipconfig /flushdns 2>&1
                if ($LASTEXITCODE -eq 0) {
                    Write-Host "  [OK] DNS cache flushed successfully" -ForegroundColor Green
                    Write-LogMessage -Message "DNS cache flushed successfully" -Level "INFO"
                } else {
                    Write-Host "  [FAIL] Failed to flush DNS cache" -ForegroundColor Red
                    Write-LogMessage -Message "DNS flush failed: $result" -Level "ERROR"
                }
            } catch {
                Write-Host "Error flushing DNS: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error flushing DNS: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "i" {
            # Interface info
            Write-Host "Interface Information..." -ForegroundColor Cyan
            try {
                $adapter = Get-NetAdapter -Name $interfaceName -ErrorAction Stop
                Write-Host ""
                Write-Host "=== Interface Details ===" -ForegroundColor Yellow
                Write-Host "Name:          $($adapter.Name)" -ForegroundColor White
                Write-Host "Description:   $($adapter.InterfaceDescription)" -ForegroundColor White
                Write-Host "Status:        $($adapter.Status)" -ForegroundColor $(if ($adapter.Status -eq 'Up') { 'Green' } else { 'Red' })
                Write-Host "MAC Address:   $($adapter.MacAddress)" -ForegroundColor White
                Write-Host "Link Speed:    $($adapter.LinkSpeed)" -ForegroundColor White
                Write-Host "Media Type:    $($adapter.MediaType)" -ForegroundColor White
                Write-Host "Interface ID:  $($adapter.InterfaceIndex)" -ForegroundColor White
                Write-Host ""
                Write-LogMessage -Message "Interface info displayed for '$interfaceName'" -Level "INFO"
            } catch {
                Write-Host "Error getting interface info: $_" -ForegroundColor Red
                Write-LogMessage -Message "Error getting interface info: $_" -Level "ERROR"
            }
            Read-Host "`nPress Enter to continue"
        }
        "g" {
            $guiResult = Start-GuiMode
            if ($guiResult -in @('Closed', 'Relaunched')) { return }
            if ($guiResult -eq 'Unavailable') { Read-Host "`nPress Enter to continue" | Out-Null }
            # The window may have selected another adapter.
            $savedInterface = Get-SavedInterface
            if ($savedInterface -and (Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($savedInterface)) -ErrorAction SilentlyContinue)) {
                $interfaceName = $savedInterface
                $host.UI.RawUI.WindowTitle = "Network Configuration - $interfaceName"
            }
        }
        "0" {
            Write-Host "`n[OK] Exiting Network Configuration Manager..." -ForegroundColor Cyan
            Write-Host "  Thank you for using this tool!" -ForegroundColor Gray
            Write-LogMessage "Script exited by user."
            
            # Pause if launched from context menu (Run with PowerShell)
            if ($Host.Name -eq 'ConsoleHost') {
                Read-Host "`nPress Enter to close"
            }
            exit
        }
        default {
            Write-Host "`n[ERROR] Invalid option: '$choice'" -ForegroundColor Red
            Write-Host "  Please select a valid option" -ForegroundColor Yellow
            Start-Sleep -Seconds 2
        }
    }
}
#endregion
