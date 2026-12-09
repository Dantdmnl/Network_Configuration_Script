#region Shared Window Logic (used by the Windows Forms and Windows 11 style windows)

# Network work runs on a background runner: a runspace with this script loaded as a library. The
# window keeps painting and responding while it waits; questions to the user stay on the window's
# thread. Without a runner (tests) the same work runs inline. Console output written by the
# existing functions (Write-Host) is captured and shown in the window's activity list.

function Show-GuiMessage {
    <#
    .SYNOPSIS
        Shows a message in the active window style. Returns OK, Yes, No or Cancel.
    .PARAMETER YesText
        Label for the first button in the Windows 11 style, such as 'Apply'.
    #>
    param (
        [Parameter(Mandatory=$true)][string]$Message,
        [string]$Title = 'Network Configuration',
        [ValidateSet('OK', 'OKCancel', 'YesNo', 'YesNoCancel')][string]$Buttons = 'OK',
        [ValidateSet('None', 'Information', 'Warning', 'Error', 'Question')][string]$Icon = 'Information',
        [ValidateSet('First', 'Second')][string]$DefaultButton = 'First',
        [string]$YesText,
        [string]$NoText
    )
    if ($script:GuiFlavor -eq 'Fluent') {
        try { return (Show-FluentMessage @PSBoundParameters) }
        catch { Write-LogMessage -Message "Windows 11 style message failed; using a message box: $($_.Exception.Message)" -Level "DEBUG" }
    }
    Add-Type -AssemblyName System.Windows.Forms
    $default = if ($DefaultButton -eq 'Second') { 'Button2' } else { 'Button1' }
    # Message boxes cannot relabel buttons, so explain custom choices in the text.
    if ($Buttons -ne 'OK' -and ($YesText -or $NoText)) {
        $legend = @()
        if ($YesText) { $legend += "$(if ($Buttons -eq 'OKCancel') { 'OK' } else { 'Yes' }) = $YesText" }
        if ($NoText -and $Buttons -ne 'OKCancel') { $legend += "No = $NoText" }
        $Message = "$Message`n`n" + ($legend -join '   |   ')
    }
    $owner = $script:WinFormsMainWindow
    if ($owner -and -not $owner.IsDisposed) {
        return [string][System.Windows.Forms.MessageBox]::Show($owner, $Message, $Title, $Buttons, $Icon, $default)
    }
    return [string][System.Windows.Forms.MessageBox]::Show($Message, $Title, $Buttons, $Icon, $default)
}

#region Background runner

function Start-GuiRunner {
    <# .SYNOPSIS
        Starts loading the background runner. Returns at once; the first Invoke-GuiRunner waits for it.
    #>
    if ($script:GuiRunnerMode -eq 'Inline' -or $script:GuiRunner) { return }
    if (-not $script:ApplicationPath -or -not (Test-Path -LiteralPath $script:ApplicationPath)) { return }
    try {
        $sessionState = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
        try { $sessionState.ExecutionPolicy = [Microsoft.PowerShell.ExecutionPolicy]::Bypass } catch { $null = $_ }
        $runspace = [runspacefactory]::CreateRunspace($sessionState)
        $runspace.Open()
        $loader = [PowerShell]::Create()
        $loader.Runspace = $runspace
        [void]$loader.AddScript('param($Path) $NetworkConfigLibraryMode = $true; . $Path').AddArgument($script:ApplicationPath)
        $script:GuiRunner = @{ Runspace = $runspace; Loader = $loader; Pending = $loader.BeginInvoke(); Ready = $false; InUse = $false }
    } catch {
        Write-LogMessage -Message "Background runner unavailable; window work runs inline: $($_.Exception.Message)" -Level "WARN"
        $script:GuiRunner = $null
    }
}

function Stop-GuiRunner {
    $runner = $script:GuiRunner
    $script:GuiRunner = $null
    if (-not $runner) { return }
    try {
        if ($runner.Loader) { $runner.Loader.Dispose() }
        $runner.Runspace.Dispose()
    } catch {
        Write-LogMessage -Message "Background runner cleanup failed: $($_.Exception.Message)" -Level "DEBUG"
    }
}

function Wait-GuiAsyncResult {
    <# .SYNOPSIS
        Waits for background work while the window keeps handling input and painting. OnPoll runs
        about every 30 ms while it waits.
    #>
    param ([Parameter(Mandatory=$true)][System.IAsyncResult]$AsyncResult, [scriptblock]$OnPoll)
    if ($AsyncResult.IsCompleted) { return }
    if ($script:GuiFlavor -eq 'Fluent') {
        $frame = New-Object System.Windows.Threading.DispatcherFrame
        $poll = New-Object System.Windows.Threading.DispatcherTimer
        $poll.Interval = [TimeSpan]::FromMilliseconds(30)
        $poll.Add_Tick({
            if ($OnPoll) { try { & $OnPoll } catch { Write-LogMessage -Message "Progress update failed: $($_.Exception.Message)" -Level "DEBUG" } }
            if ($AsyncResult.IsCompleted) { $poll.Stop(); $frame.Continue = $false }
        }.GetNewClosure())
        $poll.Start()
        try { [System.Windows.Threading.Dispatcher]::PushFrame($frame) } finally { $poll.Stop() }
    } elseif ($script:GuiFlavor -eq 'WinForms') {
        while (-not $AsyncResult.AsyncWaitHandle.WaitOne(25)) {
            [System.Windows.Forms.Application]::DoEvents()
            if ($OnPoll) { try { & $OnPoll } catch { Write-LogMessage -Message "Progress update failed: $($_.Exception.Message)" -Level "DEBUG" } }
        }
    } else {
        [void]$AsyncResult.AsyncWaitHandle.WaitOne()
    }
}

function Test-GuiBusy {
    return ([int]$script:GuiRunnerDepth -gt 0)
}

function Update-GuiBusyState {
    if ($script:GuiBusyChanged) {
        try { & $script:GuiBusyChanged (Test-GuiBusy) }
        catch { Write-LogMessage -Message "Busy indicator failed: $($_.Exception.Message)" -Level "DEBUG" }
    }
}

function Invoke-GuiRunner {
    <#
    .SYNOPSIS
        Runs a script block on the background runner. The script block only sees what -ArgumentList gives it.
        Terminating errors reach the caller.
    .PARAMETER CaptureHost
        Return Output and Lines (the console output as window lines) instead of the output alone.
    .PARAMETER OnLines
        Called with new window lines while the work runs, so results appear as they come. Implies
        CaptureHost.
    .PARAMETER Background
        Quiet work, such as an automatic refresh: the window does not show itself as busy.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'The runner runspace reports state through its own globals.')]
    param (
        [Parameter(Mandatory=$true)][scriptblock]$ScriptBlock,
        [object[]]$ArgumentList = @(),
        [switch]$CaptureHost,
        [scriptblock]$OnLines,
        [switch]$Background
    )
    if ($OnLines) { $CaptureHost = [switch]$true }
    $runner = $script:GuiRunner
    if (-not $runner -or $script:GuiRunnerMode -eq 'Inline') {
        $inlineResult = Invoke-GuiInline -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -CaptureHost:$CaptureHost
        if ($OnLines -and @($inlineResult.Lines).Count) { & $OnLines @($inlineResult.Lines) }
        return $inlineResult
    }

    if (-not $Background) {
        $script:GuiRunnerDepth = [int]$script:GuiRunnerDepth + 1
        Update-GuiBusyState
    }
    $worker = $null
    $claimed = $false
    try {
        if (-not $runner.Ready) {
            Wait-GuiAsyncResult -AsyncResult $runner.Pending
            if (-not $script:GuiRunner) { return (Invoke-GuiInline -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -CaptureHost:$CaptureHost) }
            if (-not $runner.Ready) {
                try {
                    [void]$runner.Loader.EndInvoke($runner.Pending)
                    if ($runner.Loader.HadErrors -and $runner.Loader.Streams.Error.Count) { throw $runner.Loader.Streams.Error[0] }
                    $runner.Ready = $true
                    $runner.Loader.Dispose()
                    $runner.Loader = $null
                    Write-LogMessage -Message 'Background runner ready' -Level "DEBUG"
                } catch {
                    Write-LogMessage -Message "Background runner failed to load; window work runs inline: $($_.Exception.Message)" -Level "WARN"
                    Stop-GuiRunner
                    return (Invoke-GuiInline -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -CaptureHost:$CaptureHost)
                }
            }
        }
        # One pipeline at a time: a request made while another runs waits its turn.
        while ($runner.InUse) { Wait-GuiAsyncResult -AsyncResult ([System.Threading.Tasks.Task]::Delay(30)) }
        $runner.InUse = $true
        $claimed = $true
        $worker = [PowerShell]::Create()
        $worker.Runspace = $runner.Runspace
        # The worker reports a terminating error through a variable; EndInvoke does not rethrow it.
        [void]$worker.AddScript({
            param([string]$Code, [object[]]$Arguments, [bool]$Consent, [hashtable]$VendorCache)
            $global:NetworkRunnerError = $null
            $global:LoggingConsent = $Consent
            $global:PseudonymizeData = $true
            if ($VendorCache) { $global:MACVendorCache = $VendorCache }
            try { & ([scriptblock]::Create($Code)) @Arguments }
            catch { $global:NetworkRunnerError = $_ }
        }.ToString()).AddArgument($ScriptBlock.ToString()).AddArgument([object[]]$ArgumentList).AddArgument([bool]$script:LoggingConsent).AddArgument($script:MACVendorCache)
        $pending = $worker.BeginInvoke()
        # Hand over finished lines while the work runs. A line ends at a record without -NoNewline,
        # so a batch never splits one.
        $runnerStream = @{ Taken = 0; Lines = New-Object System.Collections.Generic.List[object] }
        $runnerFlush = {
            param([bool]$Final)
            $info = $worker.Streams.Information
            $end = $info.Count
            if (-not $Final) {
                while ($end -gt $runnerStream.Taken) {
                    $data = $info[$end - 1].MessageData
                    if ($data -is [System.Management.Automation.HostInformationMessage] -and $data.NoNewLine) { $end-- } else { break }
                }
            }
            if ($end -le $runnerStream.Taken) { return }
            $batch = @(for ($i = $runnerStream.Taken; $i -lt $end; $i++) { $info[$i] })
            $runnerStream.Taken = $end
            $newLines = @(ConvertTo-GuiOutputLines -Records $batch)
            if ($newLines.Count) {
                $runnerStream.Lines.AddRange([object[]]$newLines)
                if ($OnLines) { & $OnLines $newLines }
            }
        }
        if ($OnLines) { Wait-GuiAsyncResult -AsyncResult $pending -OnPoll { & $runnerFlush $false } }
        else { Wait-GuiAsyncResult -AsyncResult $pending }
        try { $output = $worker.EndInvoke($pending) }
        catch {
            $inner = $_.Exception
            while ($inner.InnerException -and $inner -is [System.Management.Automation.MethodInvocationException]) { $inner = $inner.InnerException }
            throw $inner
        }
        if ($CaptureHost) { & $runnerFlush $true }
        $errorRecords = @()
        foreach ($record in $worker.Streams.Error) {
            Write-LogMessage -Message "Background task: $record" -Level "DEBUG"
            if ($CaptureHost) { $errorRecords += "[ERROR] $record" }
        }
        if ($errorRecords.Count) {
            $errorLines = @(ConvertTo-GuiOutputLines -Records $errorRecords)
            $runnerStream.Lines.AddRange([object[]]$errorLines)
            if ($OnLines) { & $OnLines $errorLines }
        }
        $failure = $runner.Runspace.SessionStateProxy.GetVariable('NetworkRunnerError')
        if ($failure) { throw $failure.Exception }
        if ($CaptureHost) {
            return [pscustomobject]@{ Output = @($output); Lines = $runnerStream.Lines.ToArray() }
        }
        foreach ($item in $output) { $item }
    } finally {
        if ($worker) { $worker.Dispose() }
        if ($claimed) { $runner.InUse = $false }
        if (-not $Background) {
            $script:GuiRunnerDepth = [Math]::Max(0, [int]$script:GuiRunnerDepth - 1)
            Update-GuiBusyState
        }
    }
}

function Invoke-GuiInline {
    <# .SYNOPSIS
        Invoke-GuiRunner without a runner: runs on this thread, with the same results.
    #>
    param ([scriptblock]$ScriptBlock, [object[]]$ArgumentList = @(), [switch]$CaptureHost)
    if (-not $CaptureHost) { return (& $ScriptBlock @ArgumentList) }
    $all = @(& { & $ScriptBlock @ArgumentList } 6>&1)
    $records = @($all | Where-Object { $_ -is [System.Management.Automation.InformationRecord] })
    $output = @($all | Where-Object { $_ -isnot [System.Management.Automation.InformationRecord] })
    return [pscustomobject]@{ Output = $output; Lines = @(ConvertTo-GuiOutputLines -Records $records) }
}

#endregion

#region View model (pure functions)

function Get-GuiLineKind {
    <#
    .SYNOPSIS
        Classifies one line of console output for the window: Error, Warning, Success, Heading,
        Muted or Normal. Text markers win over colors. Pure function.
    #>
    param ([string]$Text, [string[]]$Colors = @())
    if ($Text -match '^\s*(\[(FAIL|FAILED|ERROR|X|CRITICAL)\]|ERROR:|Error:|FAILED\b)' -or $Text -match '\[FAIL\]|\bFAILED$') { return 'Error' }
    if ($Text -match '^\s*(\[(WARN|WARNING|ABORT)\]|Warning:|! )') { return 'Warning' }
    if ($Text -match '^\s*\[(OK|PASS|OPEN)\]|\[PASS\]|\bPASSED$|\[NETWORK OK\]') { return 'Success' }
    $rank = @{ Error = 5; Success = 4; Heading = 3; Normal = 2; Muted = 1 }
    $best = $null
    foreach ($color in $Colors) {
        $kind = switch -Regex ($color) {
            '^(Red|DarkRed)$' { 'Error' }
            '^(Green|DarkGreen)$' { 'Success' }
            '^(Cyan|DarkCyan|Yellow|DarkYellow|Magenta|DarkMagenta)$' { 'Heading' }
            '^(Gray|DarkGray)$' { 'Muted' }
            default { 'Normal' }
        }
        if (-not $best -or $rank[$kind] -gt $rank[$best]) { $best = $kind }
    }
    if ($best) { return $best }
    return 'Normal'
}

function ConvertTo-GuiOutputLines {
    <#
    .SYNOPSIS
        Turns captured Write-Host records into window lines (Text, Kind). Joins -NoNewline pieces,
        follows carriage returns that overwrite a line, and drops repeated blank lines. Pure function.
    #>
    param ([object[]]$Records = @())
    $lines = New-Object System.Collections.Generic.List[object]
    $current = ''
    $colors = New-Object System.Collections.Generic.List[string]
    $emit = {
        $text = $current.TrimEnd()
        $isBlank = [string]::IsNullOrWhiteSpace($text)
        $previousBlank = $lines.Count -eq 0 -or [string]::IsNullOrWhiteSpace($lines[$lines.Count - 1].Text)
        if (-not ($isBlank -and $previousBlank)) {
            $lines.Add([pscustomobject]@{ Text = $text; Kind = $(if ($isBlank) { 'Normal' } else { Get-GuiLineKind -Text $text -Colors $colors.ToArray() }) })
        }
    }
    foreach ($record in $Records) {
        if ($null -eq $record) { continue }
        $data = if ($record -is [System.Management.Automation.InformationRecord]) { $record.MessageData } else { $record }
        $noNewLine = $false
        $color = $null
        if ($data -is [System.Management.Automation.HostInformationMessage]) {
            $text = [string]$data.Message
            $noNewLine = [bool]$data.NoNewLine
            if ($null -ne $data.ForegroundColor) { $color = [string]$data.ForegroundColor }
        } else {
            $text = [string]$data
        }
        $parts = $text -split "`n"
        for ($i = 0; $i -lt $parts.Count; $i++) {
            $part = $parts[$i]
            $carriage = $part.LastIndexOf("`r")
            if ($carriage -ge 0) {
                $part = $part.Substring($carriage + 1)
                $current = ''
                $colors.Clear()
            }
            $current += $part
            if ($color -and $part.Trim()) { $colors.Add($color) }
            if ($i -lt $parts.Count - 1) { . $emit; $current = ''; $colors.Clear() }
        }
        if (-not $noNewLine) { . $emit; $current = ''; $colors.Clear() }
    }
    if ($current) { . $emit }
    while ($lines.Count -gt 0 -and [string]::IsNullOrWhiteSpace($lines[$lines.Count - 1].Text)) { $lines.RemoveAt($lines.Count - 1) }
    while ($lines.Count -gt 0 -and [string]::IsNullOrWhiteSpace($lines[0].Text)) { $lines.RemoveAt(0) }
    return $lines.ToArray()
}

function ConvertTo-SubnetMaskText {
    <# .SYNOPSIS
        Prefix length to dotted mask, such as 24 to 255.255.255.0. Pure function.
    #>
    param ([Parameter(Mandatory=$true)][ValidateRange(0,32)][int]$PrefixLength)
    $mask = [uint64]4294967295 - ([uint64][math]::Pow(2, 32 - $PrefixLength) - 1)
    return (ConvertFrom-IPv4UInt32 -Address $mask)
}

function Format-GuiByteCount {
    <# .SYNOPSIS
        1536 to '1.5 KB'. Pure function.
    #>
    param ($Bytes)
    if ($null -eq $Bytes) { return '-' }
    $value = [double]$Bytes
    $units = @('bytes', 'KB', 'MB', 'GB', 'TB')
    $unit = 0
    while ($value -ge 1024 -and $unit -lt $units.Count - 1) { $value = $value / 1024; $unit++ }
    if ($unit -eq 0) { return ('{0} bytes' -f [long]$value) }
    return ('{0} {1}' -f $value.ToString('0.0', [Globalization.CultureInfo]::InvariantCulture), $units[$unit])
}

function ConvertTo-GuiAdapterRow {
    <#
    .SYNOPSIS
        Builds the display row for one adapter from what Windows reports. Pure function.
    .PARAMETER Addresses
        The adapter's IPv4 addresses (objects with IPAddress and PrefixLength).
    .PARAMETER Gateways
        The adapter's default routes (objects with NextHop and RouteMetric).
    #>
    param (
        [Parameter(Mandatory=$true)]$Adapter,
        [object[]]$Addresses = @(),
        [object[]]$Gateways = @(),
        [string[]]$DnsServers = @(),
        $IPInterface
    )
    $status = [string]$Adapter.Status
    $state = switch ($status) { 'Up' { 'Up' } 'Disabled' { 'Disabled' } default { 'Down' } }
    $statusText = switch ($status) {
        'Up' { 'Connected' }
        'Disconnected' { 'Not connected' }
        'Disabled' { 'Disabled' }
        default { if ($status) { $status } else { 'Unknown' } }
    }
    $description = [string]$Adapter.InterfaceDescription
    $kind = if (Test-WirelessAdapter -Adapter $Adapter) { 'Wi-Fi' }
        elseif ($Adapter.Virtual -or $description -match 'Virtual|Hyper-V|VPN|TAP-|Tunnel|Loopback|WAN Miniport|vEthernet|VMware|VirtualBox|WireGuard|Tailscale|ZeroTier') { 'Virtual' }
        else { 'Ethernet' }
    $addressList = @($Addresses | Where-Object { $_ -and $_.IPAddress } | Sort-Object { $_.IPAddress -like '169.254.*' }, IPAddress |
        ForEach-Object { '{0}/{1}' -f $_.IPAddress, $_.PrefixLength })
    $isApipa = $addressList.Count -gt 0 -and @($addressList | Where-Object { $_ -notlike '169.254.*' }).Count -eq 0
    $gateway = @($Gateways | Where-Object { $_ -and $_.NextHop -and $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric |
        ForEach-Object { [string]$_.NextHop } | Select-Object -Unique)
    $dns = @($DnsServers | Where-Object { $_ } | Select-Object -Unique)
    $mode = if (-not $IPInterface) { 'IPv4 off' } elseif ([string]$IPInterface.Dhcp -eq 'Enabled') { 'DHCP' } else { 'Static' }
    $addressText = if ($addressList.Count) { $addressList -join ', ' } else { 'No IPv4 address' }
    $summary = if ($state -ne 'Up') { $statusText } elseif ($isApipa) { "$addressText (no DHCP answer)" } else { $addressText }
    return [pscustomobject]@{
        Name = [string]$Adapter.Name
        Description = $description
        Index = [int]$Adapter.ifIndex
        Guid = [string]$Adapter.InterfaceGuid
        Status = $status
        State = $state
        StatusText = $statusText
        Kind = $kind
        Mode = $mode
        Addresses = $addressList
        AddressText = $addressText
        IsApipa = $isApipa
        Gateway = if ($gateway.Count) { $gateway[0] } else { '' }
        GatewayText = if ($gateway.Count) { $gateway -join ', ' } else { 'None' }
        DnsServers = $dns
        DnsText = if ($dns.Count) { $dns -join ', ' } else { 'None' }
        MacAddress = [string]$Adapter.MacAddress
        LinkSpeed = [string]$Adapter.LinkSpeed
        Summary = $summary
        ModeText = if ($state -eq 'Up') { $mode } else { '' }
    }
}

function Compare-GuiAdapterRows {
    <#
    .SYNOPSIS
        Describes what changed between two adapter lists, as events with Adapter, Text and Kind.
        Pure function.
    #>
    param ([object[]]$Previous = @(), [object[]]$Current = @())
    $before = @{}
    foreach ($row in $Previous) { if ($row) { $before[$row.Name] = $row } }
    $after = @{}
    foreach ($row in $Current) { if ($row) { $after[$row.Name] = $row } }
    $newEvent = { param($Adapter, $Text, $Kind) [pscustomobject]@{ Adapter = $Adapter; Text = $Text; Kind = $Kind } }

    foreach ($name in @($after.Keys | Sort-Object)) {
        $new = $after[$name]
        if (-not $before.ContainsKey($name)) { & $newEvent $name "New adapter: $name ($($new.StatusText))" 'Heading'; continue }
        $old = $before[$name]
        if ($old.Status -ne $new.Status) {
            $kind = if ($new.State -eq 'Up') { 'Success' } else { 'Warning' }
            & $newEvent $name "${name}: $($old.StatusText) -> $($new.StatusText)" $kind
        }
        if ($old.Mode -ne $new.Mode -and $new.State -eq 'Up' -and $old.State -eq 'Up') {
            & $newEvent $name "${name}: $($old.Mode) -> $($new.Mode)" 'Heading'
        }
        if (($old.Addresses -join ',') -ne ($new.Addresses -join ',')) {
            $kind = if ($new.IsApipa) { 'Warning' } elseif ($new.Addresses.Count) { 'Success' } else { 'Warning' }
            $text = if ($new.IsApipa) { "${name}: IPv4 $($old.AddressText) -> $($new.AddressText) (no DHCP answer)" }
                else { "${name}: IPv4 $($old.AddressText) -> $($new.AddressText)" }
            & $newEvent $name $text $kind
        }
        if ($old.GatewayText -ne $new.GatewayText) { & $newEvent $name "${name}: gateway $($old.GatewayText) -> $($new.GatewayText)" 'Normal' }
        if ($old.DnsText -ne $new.DnsText) { & $newEvent $name "${name}: DNS $($old.DnsText) -> $($new.DnsText)" 'Normal' }
    }
    foreach ($name in @($before.Keys | Sort-Object)) {
        if (-not $after.ContainsKey($name)) { & $newEvent $name "Adapter removed: $name" 'Warning' }
    }
}

function Test-GuiStaticInput {
    <#
    .SYNOPSIS
        Checks static IPv4 settings as Set-StaticIP will. Returns Errors (field to message), Warnings
        (to confirm before applying) and Values (normalized). Pure function apart from the validators.
    #>
    param (
        [string]$IPAddress,
        [string]$SubnetMask,
        [string]$Gateway,
        [string]$PrimaryDNS,
        [string]$SecondaryDNS
    )
    $errors = [ordered]@{}
    $warnings = @()
    $values = @{
        IPAddress = ([string]$IPAddress).Trim()
        SubnetMask = ([string]$SubnetMask).Trim()
        Gateway = ([string]$Gateway).Trim()
        PrimaryDNS = ([string]$PrimaryDNS).Trim()
        SecondaryDNS = ([string]$SecondaryDNS).Trim()
    }
    if (-not $values.IPAddress) { $errors.IPAddress = 'Enter an IPv4 address.' }
    elseif (-not (Test-ValidIPAddress -IPAddress $values.IPAddress)) { $errors.IPAddress = 'This is not a usable IPv4 address.' }
    if (-not $values.SubnetMask) { $errors.SubnetMask = 'Enter a subnet mask or prefix length.' }
    elseif (-not (Test-ValidSubnetMask -SubnetInput $values.SubnetMask)) { $errors.SubnetMask = 'Use a mask such as 255.255.255.0 or a prefix such as 24.' }
    if ($values.Gateway -and -not (Test-ValidIPAddress -IPAddress $values.Gateway)) { $errors.Gateway = 'This is not a usable IPv4 address.' }
    if (-not $values.PrimaryDNS) { $errors.PrimaryDNS = 'Enter a DNS server.' }
    elseif (-not (Test-ValidDNSServer -DNSServer $values.PrimaryDNS)) { $errors.PrimaryDNS = 'This is not a usable IPv4 address.' }
    if ($values.SecondaryDNS -and -not (Test-ValidDNSServer -DNSServer $values.SecondaryDNS)) { $errors.SecondaryDNS = 'This is not a usable IPv4 address.' }

    if (-not $errors.Contains('IPAddress') -and -not $errors.Contains('SubnetMask')) {
        $prefix = Get-PrefixLength -SubnetInput $values.SubnetMask
        $values.PrefixLength = $prefix
        $ip = Get-IPv4NetworkDetails -IPAddress $values.IPAddress -PrefixLength $prefix
        if ($prefix -lt 31 -and $ip.IPValue -eq $ip.NetworkValue) { $errors.IPAddress = "This is the network address of $($ip.NetworkAddress)/$prefix." }
        elseif ($prefix -lt 31 -and $ip.IPValue -eq $ip.BroadcastValue) { $errors.IPAddress = "This is the broadcast address of $($ip.NetworkAddress)/$prefix." }
        if ($values.Gateway -and -not $errors.Contains('Gateway')) {
            $gw = Get-IPv4NetworkDetails -IPAddress $values.Gateway -PrefixLength $prefix
            if ($values.Gateway -eq $values.IPAddress) { $errors.Gateway = 'The gateway cannot be this computer''s own address.' }
            elseif ($gw.NetworkValue -ne $ip.NetworkValue) { $errors.Gateway = "The gateway must be in $($ip.NetworkAddress)/$prefix." }
            elseif ($prefix -lt 31 -and $gw.IPValue -in @($ip.NetworkValue, $ip.BroadcastValue)) { $errors.Gateway = 'The gateway cannot be the network or broadcast address.' }
        }
        $octets = $values.IPAddress -split '\.'
        if (-not $errors.Contains('IPAddress') -and $octets[3] -eq '1' -and $values.Gateway -and $values.Gateway -ne (($octets[0..2] -join '.') + '.1')) {
            $warnings += "$($values.IPAddress) ends in .1, which is usually the router, while the gateway is $($values.Gateway)."
        }
    }
    return [pscustomobject]@{ Errors = $errors; Warnings = $warnings; Values = $values; IsValid = ($errors.Count -eq 0) }
}

function Get-GuiAdapterSummary {
    <# .SYNOPSIS
        One line for the window header, such as '3 adapters, 2 connected'. Pure function.
    #>
    param ([object[]]$Rows = @())
    $rows = @($Rows | Where-Object { $_ })
    $connected = @($rows | Where-Object { $_.State -eq 'Up' }).Count
    $noun = if ($rows.Count -eq 1) { 'adapter' } else { 'adapters' }
    return "$($rows.Count) $noun, $connected connected"
}

#endregion

#region Actions that run on the background runner

function Get-GuiAdapterSnapshot {
    <#
    .SYNOPSIS
        Reads all adapters with their IPv4 settings in a few calls. Runs on the runner.
    #>
    $adapters = @(Get-NetAdapter -ErrorAction Stop | Sort-Object @{ Expression = { $_.Status -ne 'Up' } }, Name)
    $addresses = @(Get-NetIPAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    $routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' -ErrorAction SilentlyContinue)
    $dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    $interfaces = @(Get-NetIPInterface -AddressFamily IPv4 -ErrorAction SilentlyContinue)
    foreach ($adapter in $adapters) {
        $index = $adapter.ifIndex
        ConvertTo-GuiAdapterRow -Adapter $adapter `
            -Addresses @($addresses | Where-Object { $_.InterfaceIndex -eq $index }) `
            -Gateways @($routes | Where-Object { $_.InterfaceIndex -eq $index }) `
            -DnsServers @($dns | Where-Object { $_.InterfaceIndex -eq $index } | ForEach-Object { $_.ServerAddresses }) `
            -IPInterface ($interfaces | Where-Object { $_.InterfaceIndex -eq $index } | Select-Object -First 1)
    }
}

function Get-GuiAdapterDetails {
    <#
    .SYNOPSIS
        Details of one adapter as sections (Title, Rows of Label, Value, Kind). Runs on the runner.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName)
    $adapter = Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ErrorAction Stop
    $row = @(Get-GuiAdapterSnapshot | Where-Object { $_.Name -eq $InterfaceName })[0]
    $item = { param($Label, $Value, $Kind = 'Normal') [pscustomobject]@{ Label = $Label; Value = [string]$Value; Kind = $Kind } }
    $sections = New-Object System.Collections.Generic.List[object]

    $statusKind = if ($row.State -eq 'Up') { 'Success' } elseif ($row.State -eq 'Disabled') { 'Muted' } else { 'Warning' }
    $oui = ($adapter.MacAddress -replace '[^0-9A-Fa-f]', '')
    $oui = if ($oui.Length -ge 6) { $oui.Substring(0, 6).ToUpper() } else { '' }
    $vendor = if ($oui -and $script:MACVendorCache -and $script:MACVendorCache.ContainsKey($oui)) { " ($($script:MACVendorCache[$oui]))" } else { '' }
    $general = @(
        (& $item 'Status' $row.StatusText $statusKind),
        (& $item 'Type' $row.Kind),
        (& $item 'Description' $adapter.InterfaceDescription),
        (& $item 'MAC address' "$($adapter.MacAddress)$vendor")
    )
    if ($row.State -eq 'Up') { $general += & $item 'Link speed' $adapter.LinkSpeed }
    $general += & $item 'Interface index' $adapter.ifIndex
    if ($row.State -eq 'Up') { $general += & $item 'Network category' (Get-NetworkProfile -InterfaceAlias $InterfaceName) }
    $sections.Add([pscustomobject]@{ Title = 'Adapter'; Rows = $general })

    $ipv4 = @((& $item 'Configuration' $(if ($row.Mode -eq 'DHCP') { 'Automatic (DHCP)' } elseif ($row.Mode -eq 'Static') { 'Manual (static)' } else { 'IPv4 is turned off' })))
    if ($row.Addresses.Count) {
        foreach ($address in $row.Addresses) {
            $parts = $address -split '/'
            $kind = if ($address -like '169.254.*') { 'Warning' } else { 'Normal' }
            $ipv4 += & $item 'IPv4 address' $parts[0] $kind
            $ipv4 += & $item 'Subnet mask' ("{0} (/{1})" -f (ConvertTo-SubnetMaskText -PrefixLength ([int]$parts[1])), $parts[1])
        }
        if ($row.IsApipa) { $ipv4 += & $item 'Note' 'No DHCP server answered; Windows chose a temporary 169.254 address.' 'Warning' }
    } else {
        $ipv4 += & $item 'IPv4 address' 'None' 'Muted'
    }
    $ipv4 += & $item 'Default gateway' $row.GatewayText
    $ipv4 += & $item 'DNS servers' $row.DnsText
    if ($row.Mode -eq 'DHCP' -and $row.State -eq 'Up') {
        $lease = Get-DhcpLeaseInfo -InterfaceIndex ([uint32]$adapter.ifIndex)
        if ($lease) {
            if ($lease.Server) { $ipv4 += & $item 'DHCP server' $lease.Server }
            if ($lease.Obtained -is [datetime]) { $ipv4 += & $item 'Lease obtained' $lease.Obtained.ToString('yyyy-MM-dd HH:mm') }
            if ($lease.Expires -is [datetime]) { $ipv4 += & $item 'Lease expires' $lease.Expires.ToString('yyyy-MM-dd HH:mm') }
        }
    }
    $sections.Add([pscustomobject]@{ Title = 'IPv4'; Rows = $ipv4 })

    if ($row.Kind -eq 'Wi-Fi' -and $row.State -eq 'Up') {
        $wlan = Get-WlanInterfaceInfo -InterfaceGuid ([string]$adapter.InterfaceGuid)
        $wifi = @()
        if ($wlan -and $wlan.Connected) {
            if ($wlan.SSID) { $wifi += & $item 'Network (SSID)' $wlan.SSID }
            if ($null -ne $wlan.Signal) {
                $signalKind = if ($wlan.Signal -ge 60) { 'Success' } elseif ($wlan.Signal -ge 35) { 'Normal' } else { 'Warning' }
                $wifi += & $item 'Signal' "$($wlan.Signal)%" $signalKind
            }
            if ($wlan.RadioType) { $wifi += & $item 'Radio type' $wlan.RadioType }
            if ($wlan.Band) { $wifi += & $item 'Band' $wlan.Band }
        } else {
            $wifi += & $item 'Network' 'Not connected to a Wi-Fi network' 'Muted'
        }
        $sections.Add([pscustomobject]@{ Title = 'Wi-Fi'; Rows = $wifi })
    }

    if ($row.State -eq 'Up') {
        $stats = Get-NetAdapterStatistics -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ErrorAction SilentlyContinue
        if ($stats) {
            $errors = [long]$stats.ReceivedPacketErrors + [long]$stats.OutboundPacketErrors
            $sections.Add([pscustomobject]@{ Title = 'Traffic'; Rows = @(
                (& $item 'Received' (Format-GuiByteCount $stats.ReceivedBytes)),
                (& $item 'Sent' (Format-GuiByteCount $stats.SentBytes)),
                (& $item 'Packet errors' $errors $(if ($errors -gt 0) { 'Warning' } else { 'Normal' }))
            ) })
        }
    }
    return [pscustomobject]@{ Row = $row; Sections = $sections.ToArray() }
}

function Get-GuiToolDefinitions {
    <#
    .SYNOPSIS
        The network tools the window offers. Each has fields that the window shows as inputs; the
        window runs Invoke-GuiTool with their values. Pure function.
    #>
    $field = { param($Name, $Label, $Default = '', $Kind = 'Text', $Choices = @(), $Hint = '')
        [pscustomobject]@{ Name = $Name; Label = $Label; Default = $Default; Kind = $Kind; Choices = $Choices; Hint = $Hint } }
    return @(
        [pscustomobject]@{ Id = 'Ping'; Title = 'Ping'; RunText = 'Ping'; Fields = @(
            (& $field 'Target' 'Host name or IPv4 address' '' 'Text' @() 'For example 192.168.1.1 or example.com'),
            (& $field 'Count' 'Number of pings' '4' 'Choice' @('1', '4', '10', '20')))
            Description = 'Sends ICMP echo requests and shows each reply with its response time.' },
        [pscustomobject]@{ Id = 'DnsLookup'; Title = 'DNS lookup'; RunText = 'Look up'; Fields = @(
            (& $field 'Name' 'Host name or IPv4 address' '' 'Text' @() 'For example example.com'),
            (& $field 'Type' 'Record type' 'A' 'Choice' @('A', 'AAAA', 'CNAME', 'MX', 'NS', 'PTR', 'SOA', 'SRV', 'TXT')),
            (& $field 'Server' 'DNS server (optional)' '' 'Text' @() 'Empty uses the system DNS servers'))
            Description = 'Resolves a name with the system DNS servers or one you choose.' },
        [pscustomobject]@{ Id = 'Traceroute'; Title = 'Traceroute'; RunText = 'Trace'; Fields = @(
            (& $field 'Target' 'Host name or IPv4 address' '' 'Text' @() 'For example 1.1.1.1'),
            (& $field 'MaxHops' 'Maximum hops' '30' 'Choice' @('10', '20', '30', '64')),
            (& $field 'Resolve' 'Show host names of the hops (slower)' $false 'Check'))
            Description = 'Shows the routers between this PC and a destination. This can take a minute.' },
        [pscustomobject]@{ Id = 'PortCheck'; Title = 'TCP port check'; RunText = 'Check'; Fields = @(
            (& $field 'Target' 'Host name or IPv4 address' '' 'Text' @() 'For example 192.168.1.10'),
            (& $field 'Ports' 'Ports (comma-separated)' '22,80,443,3389'))
            Description = 'Tries to open a TCP connection to each port. Closed can also mean a firewall drops it.' },
        [pscustomobject]@{ Id = 'Arp'; Title = 'ARP table'; RunText = 'Show'; Fields = @(
            (& $field 'SelectedOnly' 'Only the selected adapter' $true 'Check'))
            Description = 'Lists the IPv4 neighbors Windows knows, with their MAC addresses.' },
        [pscustomobject]@{ Id = 'Subnet'; Title = 'Subnet calculator'; RunText = 'Calculate'; Fields = @(
            (& $field 'Address' 'IPv4 address' '192.168.1.10'),
            (& $field 'Mask' 'Subnet mask or prefix' '24' 'Text' @() 'For example 255.255.255.0 or 24'))
            Description = 'Shows the network, broadcast and host range of an address.' },
        [pscustomobject]@{ Id = 'Vendor'; Title = 'MAC vendor lookup'; RunText = 'Look up'; Fields = @(
            (& $field 'Mac' 'MAC address' '' 'Text' @() 'For example 00-11-22-33-44-55'))
            Description = 'Finds the manufacturer of a network card. Sends the first six digits of the MAC address to api.macvendors.com.' },
        [pscustomobject]@{ Id = 'FlushDns'; Title = 'Flush DNS cache'; RunText = 'Flush'; Fields = @()
            Description = 'Clears the Windows DNS cache, so names are looked up again.' }
    )
}

function Invoke-GuiTool {
    <#
    .SYNOPSIS
        Runs one of the window's network tools and writes its result to the console output, which
        the window shows. Runs on the runner.
    #>
    param (
        [Parameter(Mandatory=$true)][string]$Id,
        [hashtable]$Values = @{},
        [string]$InterfaceName
    )
    $text = { param($Name) ([string]$Values[$Name]).Trim() }
    switch ($Id) {
        'Ping' {
            $target = & $text 'Target'
            if (-not $target) { Write-Host '[ERROR] Enter a host name or IPv4 address.' -ForegroundColor Red; return }
            $count = 4
            if (-not [int]::TryParse((& $text 'Count'), [ref]$count) -or $count -lt 1 -or $count -gt 100) { $count = 4 }
            Write-Host "Pinging $target ($count times)" -ForegroundColor Cyan
            $received = 0; $times = @()
            for ($i = 1; $i -le $count; $i++) {
                $result = Get-IPv4PingStatistics -Target $target -Count 1 -TimeoutMs 1000 | Select-Object -First 1
                if ($result -and $result.Received) {
                    $received++; $times += $result.Average
                    Write-Host "[OK] Reply from ${target}: time $($result.Average) ms" -ForegroundColor Green
                } else {
                    Write-Host "[FAIL] No reply from $target" -ForegroundColor Red
                }
                if ($i -lt $count) { Start-Sleep -Milliseconds 400 }
            }
            $loss = [math]::Round((($count - $received) / $count) * 100)
            $summary = "Sent $count, received $received ($loss% loss)"
            if ($times.Count) {
                $measure = $times | Measure-Object -Minimum -Maximum -Average
                $summary += ", min $($measure.Minimum) ms, max $($measure.Maximum) ms, average $([math]::Round($measure.Average, 1)) ms"
            }
            Write-Host $summary -ForegroundColor $(if ($received -eq $count) { 'Green' } elseif ($received) { 'Yellow' } else { 'Red' })
            Write-LogMessage -Message "Ping to $target from the window: $received/$count replies" -Level "INFO"
        }
        'DnsLookup' {
            $name = & $text 'Name'
            $type = & $text 'Type'
            $server = & $text 'Server'
            if (-not $name) { Write-Host '[ERROR] Enter a host name or address.' -ForegroundColor Red; return }
            if ($type -notin @('A', 'AAAA', 'CNAME', 'MX', 'NS', 'PTR', 'SOA', 'SRV', 'TXT')) { $type = 'A' }
            $parameters = @{ Name = $name; Type = $type; ErrorAction = 'Stop' }
            if ($server) {
                if (-not (Test-ValidDNSServer -DNSServer $server)) { Write-Host "[ERROR] $server is not a usable DNS server address." -ForegroundColor Red; return }
                $parameters.Server = $server
            }
            Write-Host "Resolving $name ($type)$(if ($server) { " with $server" })" -ForegroundColor Cyan
            try {
                $records = @(Resolve-DnsName @parameters)
                if (-not $records.Count) { Write-Host '[WARN] No records returned.' -ForegroundColor Yellow; return }
                foreach ($record in $records) {
                    $value = switch ($record.Type) {
                        'A' { $record.IPAddress } 'AAAA' { $record.IPAddress } 'CNAME' { $record.NameHost } 'NS' { $record.NameHost }
                        'PTR' { $record.NameHost } 'MX' { "$($record.NameExchange) (preference $($record.Preference))" }
                        'TXT' { ($record.Strings -join ' ') } 'SRV' { "$($record.NameTarget):$($record.Port) (priority $($record.Priority), weight $($record.Weight))" }
                        'SOA' { "$($record.PrimaryServer), admin $($record.NameAdministrator), serial $($record.SerialNumber)" }
                        default { [string]$record.Type }
                    }
                    if ($record.Section -and [string]$record.Section -ne 'Answer') { continue }
                    Write-Host ("[OK] {0,-6} {1}  ->  {2}   (TTL {3})" -f $record.Type, $record.Name, $value, $record.TTL) -ForegroundColor Green
                }
                Write-LogMessage -Message "DNS lookup from the window: $name ($type)" -Level "INFO"
            } catch {
                Write-Host "[FAIL] $($_.Exception.Message)" -ForegroundColor Red
            }
        }
        'Traceroute' {
            $target = & $text 'Target'
            if (-not $target) { Write-Host '[ERROR] Enter a host name or IPv4 address.' -ForegroundColor Red; return }
            if ($target -notmatch '^[A-Za-z0-9.\-]+$') { Write-Host '[ERROR] Use a host name or IPv4 address without spaces.' -ForegroundColor Red; return }
            $hops = 30
            if (-not [int]::TryParse((& $text 'MaxHops'), [ref]$hops) -or $hops -lt 1 -or $hops -gt 255) { $hops = 30 }
            $arguments = @('-4', '-w', '1000', '-h', [string]$hops)
            if (-not [bool]$Values['Resolve']) { $arguments += '-d' }
            Write-Host "Tracing the route to $target (at most $hops hops)" -ForegroundColor Cyan
            # Through the pipeline, so each hop shows as soon as tracert prints it.
            & tracert.exe @arguments $target 2>&1 | ForEach-Object {
                $lineText = ([string]$_).TrimEnd()
                if ($lineText -match '^\s*\d+\s') { Write-Host $lineText }
                elseif ($lineText) { Write-Host $lineText -ForegroundColor Gray }
            }
            Write-LogMessage -Message "Traceroute from the window to $target" -Level "INFO"
        }
        'PortCheck' {
            $target = & $text 'Target'
            if (-not $target) { Write-Host '[ERROR] Enter a host name or IPv4 address.' -ForegroundColor Red; return }
            $ports = @()
            foreach ($portText in ((& $text 'Ports') -split ',')) {
                $port = 0
                if ([int]::TryParse($portText.Trim(), [ref]$port) -and $port -ge 1 -and $port -le 65535) { $ports += $port }
                elseif ($portText.Trim()) { Write-Host "[WARN] Skipped '$($portText.Trim())': not a port number." -ForegroundColor Yellow }
            }
            if (-not $ports.Count) { Write-Host '[ERROR] Enter one or more ports, such as 80,443.' -ForegroundColor Red; return }
            Write-Host "Checking TCP ports on $target" -ForegroundColor Cyan
            foreach ($port in ($ports | Sort-Object -Unique)) {
                if (Test-TcpPort -ComputerName $target -Port $port -TimeoutMs 2000) { Write-Host "[OPEN]   ${target}:$port" -ForegroundColor Green }
                else { Write-Host "[CLOSED] ${target}:$port" -ForegroundColor Gray }
            }
            Write-LogMessage -Message "TCP port check from the window: $target ($($ports -join ', '))" -Level "INFO"
        }
        'Arp' {
            $neighbors = @(Get-NetNeighbor -AddressFamily IPv4 -ErrorAction Stop | Where-Object {
                $_.IPAddress -notlike '224.*' -and $_.IPAddress -notlike '239.*' -and $_.IPAddress -ne '255.255.255.255' -and
                $_.LinkLayerAddress -and $_.LinkLayerAddress -notmatch '^(00-?){5}00$' -and $_.LinkLayerAddress -notmatch '^(FF-?){5}FF$' })
            if ([bool]$Values['SelectedOnly'] -and $InterfaceName) { $neighbors = @($neighbors | Where-Object { $_.InterfaceAlias -eq $InterfaceName }) }
            if (-not $neighbors.Count) { Write-Host '[WARN] No IPv4 neighbors found.' -ForegroundColor Yellow; return }
            Write-Host ("{0,-22} {1,-16} {2,-18} {3}" -f 'Adapter', 'IPv4 address', 'MAC address', 'State') -ForegroundColor Cyan
            foreach ($neighbor in ($neighbors | Sort-Object InterfaceAlias, @{ Expression = { [version]$_.IPAddress } })) {
                Write-Host ("{0,-22} {1,-16} {2,-18} {3}" -f $neighbor.InterfaceAlias, $neighbor.IPAddress, $neighbor.LinkLayerAddress, $neighbor.State)
            }
        }
        'Subnet' {
            $address = & $text 'Address'
            $mask = & $text 'Mask'
            if (-not (Test-ValidIPAddress -IPAddress $address)) { Write-Host '[ERROR] Enter a valid IPv4 address.' -ForegroundColor Red; return }
            if (-not (Test-ValidSubnetMask -SubnetInput $mask)) { Write-Host '[ERROR] Use a mask such as 255.255.255.0 or a prefix such as 24.' -ForegroundColor Red; return }
            $prefix = Get-PrefixLength -SubnetInput $mask
            $details = Get-IPv4NetworkDetails -IPAddress $address -PrefixLength $prefix
            $hostCount = if ($prefix -ge 31) { [math]::Pow(2, 32 - $prefix) } else { [math]::Pow(2, 32 - $prefix) - 2 }
            $first = if ($prefix -ge 31) { $details.NetworkAddress } else { ConvertFrom-IPv4UInt32 -Address ($details.NetworkValue + 1) }
            $last = if ($prefix -ge 31) { $details.BroadcastAddress } else { ConvertFrom-IPv4UInt32 -Address ($details.BroadcastValue - 1) }
            $wildcard = ConvertFrom-IPv4UInt32 -Address ([uint64]4294967295 - (ConvertTo-IPv4UInt32 -IPAddress (ConvertTo-SubnetMaskText -PrefixLength $prefix)))
            Write-Host "$address/$prefix" -ForegroundColor Cyan
            Write-Host ("Network          {0}/{1}" -f $details.NetworkAddress, $prefix)
            Write-Host ("Subnet mask      {0}" -f (ConvertTo-SubnetMaskText -PrefixLength $prefix))
            Write-Host ("Wildcard mask    {0}" -f $wildcard)
            if ($prefix -lt 31) { Write-Host ("Broadcast        {0}" -f $details.BroadcastAddress) }
            Write-Host ("Usable hosts     {0} - {1}" -f $first, $last)
            Write-Host ("Number of hosts  {0:N0}" -f $hostCount)
        }
        'Vendor' {
            $mac = & $text 'Mac'
            if (($mac -replace '[:\-\.\s]', '') -notmatch '^[0-9A-Fa-f]{12}$') { Write-Host '[ERROR] Enter a MAC address with 12 hexadecimal digits.' -ForegroundColor Red; return }
            Write-Host "Looking up the vendor of $mac online" -ForegroundColor Cyan
            $vendor = Get-MACVendor -MACAddress $mac
            if ($vendor -and $vendor -notmatch '^(Unknown|Invalid|Lookup failed|Error)') { Write-Host "[OK] $vendor" -ForegroundColor Green }
            else { Write-Host "[WARN] $vendor" -ForegroundColor Yellow }
        }
        'FlushDns' {
            Clear-DnsClientCache -ErrorAction Stop
            Write-Host '[OK] The DNS cache was flushed.' -ForegroundColor Green
            Write-LogMessage -Message 'DNS cache flushed from the window' -Level "INFO"
        }
        default { throw "Unknown tool: $Id" }
    }
}

function Get-GuiTrafficAdapters {
    <#
    .SYNOPSIS
        The adapters the traffic monitor can show: Name (the connection name, as in the list),
        Label and Up. Connected adapters first. Loopback and tunnel interfaces are left out.
    #>
    $adapters = foreach ($nic in [System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces()) {
        if ([string]$nic.NetworkInterfaceType -in @('Loopback', 'Tunnel')) { continue }
        $up = [string]$nic.OperationalStatus -eq 'Up'
        [pscustomobject]@{ Name = $nic.Name; Up = $up; Label = $(if ($up) { $nic.Name } else { "$($nic.Name) (not connected)" }) }
    }
    return @($adapters | Sort-Object -Property @{ Expression = 'Up'; Descending = $true }, @{ Expression = 'Name'; Descending = $false })
}

function Read-GuiTrafficCounters {
    <#
    .SYNOPSIS
        Reads the byte counters of an adapter: Time, Received, Sent (bytes since Windows started
        counting) and Up. $null when the adapter is gone. Fast enough to call every second.
    #>
    param ([Parameter(Mandatory=$true)][string]$Name)
    $nic = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Where-Object { $_.Name -eq $Name })[0]
    if (-not $nic) { return $null }
    $statistics = $nic.GetIPStatistics()
    return [pscustomobject]@{
        Time = [DateTime]::UtcNow
        Received = [long]$statistics.BytesReceived
        Sent = [long]$statistics.BytesSent
        Up = ([string]$nic.OperationalStatus -eq 'Up')
    }
}

function New-GuiTrafficHistory {
    <#
    .SYNOPSIS
        The state of the traffic monitor for one adapter: the last Capacity rates (bits per second),
        peaks and totals since it started. Pure function.
    #>
    param ([string]$Name, [int]$Capacity = 120)
    return @{
        Name = $Name; Capacity = $Capacity; Previous = $null; Paused = $false
        Down = New-Object 'System.Collections.Generic.List[double]'
        Up = New-Object 'System.Collections.Generic.List[double]'
        LastDown = 0.0; LastUp = 0.0; PeakDown = 0.0; PeakUp = 0.0; Received = [long]0; Sent = [long]0
    }
}

function Reset-GuiTrafficHistory {
    <# .SYNOPSIS
        Clears the history and switches it to another adapter. Pure function.
    #>
    param ([Parameter(Mandatory=$true)][hashtable]$History, [string]$Name)
    $History.Name = $Name; $History.Previous = $null
    $History.Down.Clear(); $History.Up.Clear()
    $History.LastDown = 0.0; $History.LastUp = 0.0; $History.PeakDown = 0.0; $History.PeakUp = 0.0
    $History.Received = [long]0; $History.Sent = [long]0
}

function Add-GuiTrafficSample {
    <#
    .SYNOPSIS
        Adds a counter reading. From the second reading on, adds the download and upload rate in
        bits per second and returns $true. A counter that went back (the adapter restarted) counts
        as no traffic. Pure function.
    #>
    param ([Parameter(Mandatory=$true)][hashtable]$History, [Parameter(Mandatory=$true)]$Sample)
    $previous = $History.Previous
    $History.Previous = $Sample
    if (-not $previous) { return $false }
    $seconds = ($Sample.Time - $previous.Time).TotalSeconds
    if ($seconds -le 0) { return $false }
    $received = [Math]::Max([long]0, [long]$Sample.Received - [long]$previous.Received)
    $sent = [Math]::Max([long]0, [long]$Sample.Sent - [long]$previous.Sent)
    $History.LastDown = $received * 8 / $seconds
    $History.LastUp = $sent * 8 / $seconds
    $History.Received += $received
    $History.Sent += $sent
    $History.PeakDown = [Math]::Max($History.PeakDown, $History.LastDown)
    $History.PeakUp = [Math]::Max($History.PeakUp, $History.LastUp)
    $History.Down.Add($History.LastDown)
    $History.Up.Add($History.LastUp)
    while ($History.Down.Count -gt $History.Capacity) { $History.Down.RemoveAt(0) }
    while ($History.Up.Count -gt $History.Capacity) { $History.Up.RemoveAt(0) }
    return $true
}

function Format-GuiTrafficRate {
    <# .SYNOPSIS
        A speed in bits per second as text, such as 840 kbit/s or 12.4 Mbit/s. Pure function.
    #>
    param ([double]$BitsPerSecond)
    $units = @('bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s', 'Tbit/s')
    $value = [Math]::Max(0.0, $BitsPerSecond); $unit = 0
    while ($value -ge 999.5 -and $unit -lt $units.Count - 1) { $value /= 1000; $unit++ }
    $format = if ($unit -eq 0 -or $value -ge 99.95) { '{0:0} {1}' } elseif ($value -ge 9.995) { '{0:0.0} {1}' } else { '{0:0.00} {1}' }
    return [string]::Format([Globalization.CultureInfo]::InvariantCulture, $format, $value, $units[$unit])
}

function Format-GuiTrafficBytes {
    <# .SYNOPSIS
        An amount of data as text, such as 512 B, 3.4 MB or 1.20 GB (1 KB = 1024 bytes). Pure function.
    #>
    param ([double]$Bytes)
    $units = @('B', 'KB', 'MB', 'GB', 'TB')
    $value = [Math]::Max(0.0, $Bytes); $unit = 0
    while ($value -ge 1023.5 -and $unit -lt $units.Count - 1) { $value /= 1024; $unit++ }
    $format = if ($unit -eq 0 -or $value -ge 99.95) { '{0:0} {1}' } elseif ($value -ge 9.995) { '{0:0.0} {1}' } else { '{0:0.00} {1}' }
    return [string]::Format([Globalization.CultureInfo]::InvariantCulture, $format, $value, $units[$unit])
}

function Get-GuiTrafficScale {
    <# .SYNOPSIS
        The top of the graph: the next 1, 2 or 5 times a power of ten above the peak, at least
        10 kbit/s, so the lines never touch the top. Pure function.
    #>
    param ([double]$Peak)
    $target = [Math]::Max($Peak * 1.1, 10000.0)
    $magnitude = [Math]::Pow(10, [Math]::Floor([Math]::Log10($target)))
    foreach ($factor in @(1, 2, 5, 10)) { if ($factor * $magnitude -ge $target) { return [double]($factor * $magnitude) } }
    return [double](10 * $magnitude)
}

function Get-GuiTrafficPoints {
    <#
    .SYNOPSIS
        The points of a graph line: the newest value at the right edge, one step per reading,
        0 at the bottom and Scale at the top. Returns objects with X and Y. Pure function.
    #>
    param ([double[]]$Values, [double]$Width, [double]$Height, [double]$Scale, [int]$Capacity = 120)
    if (-not $Values -or $Values.Count -eq 0 -or $Width -le 0 -or $Height -le 0 -or $Scale -le 0) { return @() }
    $step = $Width / [Math]::Max(1, $Capacity - 1)
    $start = $Width - ($Values.Count - 1) * $step
    $points = for ($index = 0; $index -lt $Values.Count; $index++) {
        $share = [Math]::Min(1.0, [Math]::Max(0.0, $Values[$index] / $Scale))
        [pscustomobject]@{ X = $start + $index * $step; Y = $Height - $share * $Height }
    }
    return @($points)
}

function Get-GuiTrafficView {
    <#
    .SYNOPSIS
        What the traffic monitor draws for a history: Scale and ScaleText, the DownPoints and
        UpPoints of a graph of Width by Height, and the texts under it. Pure function.
    #>
    param ([Parameter(Mandatory=$true)][hashtable]$History, [double]$Width, [double]$Height)
    $down = $History.Down.ToArray(); $up = $History.Up.ToArray()
    $peak = 0.0
    foreach ($value in $down + $up) { if ($value -gt $peak) { $peak = $value } }
    $scale = Get-GuiTrafficScale -Peak $peak
    $summary = if ($History.Down.Count -eq 0) { 'Measuring...' } else {
        'Peak {0} down, {1} up. Since opened: {2} received, {3} sent.' -f (Format-GuiTrafficRate $History.PeakDown), (Format-GuiTrafficRate $History.PeakUp),
            (Format-GuiTrafficBytes $History.Received), (Format-GuiTrafficBytes $History.Sent)
    }
    $minutes = [Math]::Round($History.Capacity / 60.0, 1)
    return [pscustomobject]@{
        Scale = $scale
        ScaleText = Format-GuiTrafficRate -BitsPerSecond $scale
        DownText = $(if ($History.Down.Count) { Format-GuiTrafficRate -BitsPerSecond $History.LastDown } else { '-' })
        UpText = $(if ($History.Up.Count) { Format-GuiTrafficRate -BitsPerSecond $History.LastUp } else { '-' })
        Summary = $summary
        SpanText = $(if ($minutes -eq 1) { '1 minute ago' } else { "$minutes minutes ago" })
        DownPoints = @(Get-GuiTrafficPoints -Values $down -Width $Width -Height $Height -Scale $scale -Capacity $History.Capacity)
        UpPoints = @(Get-GuiTrafficPoints -Values $up -Width $Width -Height $Height -Scale $scale -Capacity $History.Capacity)
    }
}

function Get-GuiTrafficInterval {
    <# .SYNOPSIS
        How often the traffic monitor reads the counters, in milliseconds.
    #>
    $interval = [int](Get-Variable -Name GuiTrafficIntervalMs -Scope Script -ValueOnly -ErrorAction SilentlyContinue)
    if ($interval -ge 10) { return $interval }
    return 1000
}

function Show-GuiTrafficMonitor {
    <# .SYNOPSIS
        Opens the traffic monitor in the active window style, on the given adapter when it has one.
    #>
    param ($Row)
    $name = if ($Row) { [string]$Row.Name } else { $null }
    if ($script:GuiFlavor -eq 'Fluent') { Show-FluentTrafficDialog -AdapterName $name } else { Show-WinFormsTrafficDialog -AdapterName $name }
}

function Get-GuiUpdateState {
    <#
    .SYNOPSIS
        Compares this script with the latest release. Returns Status (Available, Current, Newer),
        Current, Latest and Release. Runs on the runner.
    #>
    param ([string]$Repository)
    $release = Get-NetworkScriptRelease -Repository $Repository
    $current = [version]$script:ScriptVersion
    $status = if ($release.Version -gt $current) { 'Available' } elseif ($release.Version -eq $current) { 'Current' } else { 'Newer' }
    return [pscustomobject]@{ Status = $status; Current = $current.ToString(); Latest = $release.Version.ToString(); Release = $release }
}

#endregion

#region Dialog helpers (pure functions) and dispatchers

function Get-GuiIPDialogDefaults {
    <#
    .SYNOPSIS
        The values the Configure IP dialog starts with: a profile or earlier input when given,
        otherwise the adapter's current settings. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Row, $Prefill)
    $fields = @('IPAddress', 'SubnetMask', 'Gateway', 'PrimaryDNS', 'SecondaryDNS')
    $result = @{}
    if ($Prefill) {
        foreach ($field in $fields) {
            $value = if ($Prefill -is [hashtable]) { $Prefill[$field] } elseif ($Prefill.PSObject.Properties[$field]) { $Prefill.$field } else { $null }
            $result[$field] = [string]$value
        }
        return $result
    }
    $address = @($Row.Addresses | Where-Object { $_ -notlike '169.254.*' } | Select-Object -First 1)
    if ($address.Count) {
        $parts = $address[0] -split '/'
        $result.IPAddress = $parts[0]
        $result.SubnetMask = ConvertTo-SubnetMaskText -PrefixLength ([int]$parts[1])
    } else {
        $result.IPAddress = ''
        $result.SubnetMask = '255.255.255.0'
    }
    $result.Gateway = [string]$Row.Gateway
    $dns = @($Row.DnsServers)
    $result.PrimaryDNS = if ($dns.Count) { [string]$dns[0] } else { '' }
    $result.SecondaryDNS = if ($dns.Count -gt 1) { [string]$dns[1] } else { '' }
    return $result
}

function Get-GuiProfileLabel {
    param ([Parameter(Mandatory=$true)]$ipProfile)
    $group = if ($ipProfile.Environment) { $ipProfile.Environment } else { 'General' }
    return "$group / $($ipProfile.Name)  -  $($ipProfile.IPAddress)"
}

function ConvertTo-GuiProfileRow {
    <# .SYNOPSIS
        A saved profile as a list row. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$ipProfile)
    $dns = @($ipProfile.PrimaryDNS, $ipProfile.SecondaryDNS | Where-Object { $_ })
    return [pscustomobject]@{
        Name = [string]$ipProfile.Name
        Environment = if ($ipProfile.Environment) { [string]$ipProfile.Environment } else { 'General' }
        AddressText = "$($ipProfile.IPAddress) / $($ipProfile.SubnetMask)"
        Gateway = if ($ipProfile.Gateway) { [string]$ipProfile.Gateway } else { 'None' }
        DnsText = $dns -join ', '
        Path = [string]$ipProfile.Path
        Profile = $ipProfile
    }
}

function New-GuiProfileRequest {
    <# .SYNOPSIS
        The Save-IPProfile parameters for checked settings. Pure function.
    #>
    param ([string]$Name, [string]$Environment, [string]$InterfaceName, [Parameter(Mandatory=$true)]$Values)
    return @{
        Name = $Name.Trim(); Environment = ([string]$Environment).Trim(); Description = ''; InterfaceName = $InterfaceName
        IPAddress = $Values.IPAddress; SubnetMask = $Values.SubnetMask; Gateway = $Values.Gateway
        PrimaryDNS = $Values.PrimaryDNS; SecondaryDNS = $Values.SecondaryDNS
    }
}

function Get-GuiToolDefault {
    <# .SYNOPSIS
        A tool field's starting value, taken from the selected adapter where that helps. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Tool, [Parameter(Mandatory=$true)]$Field, $Row)
    $key = "$($Tool.Id).$($Field.Name)"
    if ($Row) {
        $first = @($Row.Addresses | Where-Object { $_ -notlike '169.254.*' } | Select-Object -First 1)
        switch ($key) {
            'Ping.Target' { if ($Row.Gateway) { return $Row.Gateway } }
            'PortCheck.Target' { if ($Row.Gateway) { return $Row.Gateway } }
            'Vendor.Mac' { if ($Row.MacAddress) { return $Row.MacAddress } }
            'Subnet.Address' { if ($first.Count) { return ($first[0] -split '/')[0] } }
            'Subnet.Mask' { if ($first.Count) { return ($first[0] -split '/')[1] } }
        }
    }
    if ($key -eq 'Traceroute.Target') { return '1.1.1.1' }
    return $Field.Default
}

function Resolve-GuiUpdateRepository {
    <#
    .SYNOPSIS
        Checks the update source typed in Preferences. Returns owner/repository, or $null after
        saying why it was refused or when the user declines a repository that is not the official one.
        Empty text or 'default' means the official repository.
    #>
    param ([AllowEmptyString()][string]$Text, [string]$Current)
    $repository = if (-not $Text -or $Text.Trim() -ieq 'default') { Get-NetworkScriptDefaultRepository } else { ConvertTo-NetworkScriptRepository -Text $Text }
    if (-not $repository) {
        [void](Show-GuiMessage -Icon Warning -Title 'Update source' -Message ("'$($Text.Trim())' is not a GitHub repository.`n`n" +
            "Enter it as owner/repository, for example $(Get-NetworkScriptDefaultRepository), or as its github.com address."))
        return $null
    }
    if ($repository -ine $Current -and -not (Test-NetworkScriptOfficialRepository -Repository $repository)) {
        $answer = Show-GuiMessage -Icon Warning -Title 'Update source' -Buttons YesNo -DefaultButton Second -YesText 'Use this source' -NoText 'Cancel' `
            -Message ("Updates will come from github.com/$repository instead of the official repository.`n`n" +
            "An update replaces this script, which runs as administrator, with the code published there. " +
            "Use only a repository you trust.")
        if ($answer -ne 'Yes') { return $null }
    }
    return $repository
}

function Save-GuiPreferences {
    <#
    .SYNOPSIS
        Saves changed preferences. Returns $true when the window must restart to show them.
    #>
    param ([Parameter(Mandatory=$true)][hashtable]$Changes)
    $current = Get-NetworkPreferences
    $restart = $false
    foreach ($name in @($Changes.Keys)) {
        if ($current.$name -ne $Changes[$name]) {
            Set-NetworkPreference -Name $name -Value $Changes[$name]
            if ($name -in @('Theme', 'FluentStyle')) { $restart = $true }
        }
    }
    return $restart
}

function Show-GuiIPDialog {
    param ([Parameter(Mandatory=$true)]$Row, $Prefill)
    $profiles = @(Get-IPProfiles)
    if ($script:GuiFlavor -eq 'Fluent') { return (Show-FluentIPDialog -Row $Row -Prefill $Prefill -Profiles $profiles) }
    return (Show-WinFormsIPDialog -Row $Row -Prefill $Prefill -Profiles $profiles)
}

#endregion

#region Actions shared by both windows

function Add-GuiActivity {
    <#
    .SYNOPSIS
        Adds lines to the window's activity list: either -Text with -Kind, or -Lines (Text, Kind).
    #>
    param ([string]$Text, [string]$Kind = 'Normal', [object[]]$Lines)
    $time = (Get-Date).ToString('HH:mm:ss')
    # @() around the if: an if statement unrolls a one-item array, and in Windows PowerShell 5.1 a
    # single PSCustomObject has no Count.
    $entries = @(if ($PSBoundParameters.ContainsKey('Lines')) {
        $Lines | Where-Object { $_ } | ForEach-Object { [pscustomobject]@{ Time = $time; Text = [string]$_.Text; Kind = [string]$_.Kind; Raw = [string]$_.Text } }
    } else {
        [pscustomobject]@{ Time = $time; Text = $Text; Kind = $Kind; Raw = $Text }
    })
    if ($script:GuiActivitySink -and $entries.Count) {
        try { & $script:GuiActivitySink $entries }
        catch { Write-LogMessage -Message "Activity list failed: $($_.Exception.Message)" -Level "DEBUG" }
    }
}

function Set-GuiClipboardText {
    <#
    .SYNOPSIS
        Copies text to the clipboard and reports it in the status bar. Another app can hold the
        clipboard for a moment, so it retries and returns $false instead of throwing.
    #>
    param ([string]$Text, [string]$What = 'Text')
    if ([string]::IsNullOrEmpty($Text)) { return $false }
    try {
        Add-Type -AssemblyName System.Windows.Forms -ErrorAction Stop
        [System.Windows.Forms.Clipboard]::SetDataObject($Text, $true, 10, 100)
        Set-GuiStatus -Message "$What copied." -DurationMs 2000
        return $true
    } catch {
        Write-LogMessage -Message "Copy to the clipboard failed: $($_.Exception.Message)" -Level "DEBUG"
        Set-GuiStatus -Message 'The clipboard is in use by another app. Try again.' -DurationMs 4000
        return $false
    }
}

function Set-GuiStatus {
    <# .SYNOPSIS
        Shows a status message; a duration of 0 keeps it until the next one.
    #>
    param ([string]$Message, [int]$DurationMs = 4000)
    if ($script:GuiStatusSink) {
        try { & $script:GuiStatusSink $Message $DurationMs }
        catch { Write-LogMessage -Message "Status bar failed: $($_.Exception.Message)" -Level "DEBUG" }
    }
}

function Get-GuiLastResult {
    <# .SYNOPSIS
        The Boolean a configuration function returned, from output that may hold other objects.
    #>
    param ([object[]]$Output)
    $result = @($Output | Where-Object { $_ -is [bool] } | Select-Object -Last 1)
    return ($result.Count -eq 1 -and $result[0])
}

function Get-GuiFailureText {
    <# .SYNOPSIS
        The error lines from captured output, for a short failure message. Pure function.
    #>
    param ([object[]]$Lines, [int]$Max = 3)
    $errors = @($Lines | Where-Object { $_.Kind -eq 'Error' } | ForEach-Object { $_.Text.Trim() } | Select-Object -Unique -Last $Max)
    if ($errors.Count) { return ($errors -join "`n") }
    return 'The details are in the activity list.'
}

function Get-GuiRemoteSessionWarning {
    if ($env:SESSIONNAME -like 'RDP-*') {
        return "`n`nThis is a Remote Desktop session. If it runs over this adapter, the connection may drop."
    }
    return ''
}

function Invoke-GuiEnableDhcp {
    <# .SYNOPSIS
        Asks, then switches an adapter to DHCP. Returns $true when it worked.
    #>
    param ([Parameter(Mandatory=$true)]$Row, [switch]$Confirmed)
    $name = $Row.Name
    if (-not $Confirmed) {
        $answer = Show-GuiMessage -Title 'Use automatic settings (DHCP)' -Icon Question -Buttons YesNo -DefaultButton Second `
            -YesText 'Use DHCP' -NoText 'Cancel' -Message ("'$name' then gets its IPv4 address, gateway and DNS servers from the network. " +
            "Its current settings are replaced; a backup is made first. Getting an address can take up to 30 seconds." + (Get-GuiRemoteSessionWarning))
        if ($answer -ne 'Yes') { return $false }
    }
    Set-GuiStatus -Message "Switching $name to DHCP..." -DurationMs 0
    Add-GuiActivity -Text "Switching $name to DHCP" -Kind 'Heading'
    $result = Invoke-GuiRunner -OnLines { param($Lines) Add-GuiActivity -Lines $Lines } -ArgumentList @($name) -ScriptBlock {
        param($Name) Set-DHCP -InterfaceName $Name -Confirm:$false }
    if (Get-GuiLastResult -Output $result.Output) {
        Set-GuiStatus -Message "$name now uses DHCP."
        return $true
    }
    Set-GuiStatus -Message "DHCP was not enabled on $name."
    [void](Show-GuiMessage -Icon Error -Title 'DHCP not enabled' -Message ("DHCP could not be enabled on '$name'.`n`n" + (Get-GuiFailureText -Lines $result.Lines)))
    return $false
}

function Invoke-GuiApplyStatic {
    <#
    .SYNOPSIS
        Applies checked static settings: confirms warnings, checks for an address conflict, then runs
        Set-StaticIP. Returns Applied, Failed or Back (the user wants to change the settings).
    #>
    param ([Parameter(Mandatory=$true)]$Row, [Parameter(Mandatory=$true)]$Check)
    $name = $Row.Name
    $values = $Check.Values
    $warnings = @($Check.Warnings)
    $currentAddresses = @($Row.Addresses | ForEach-Object { ($_ -split '/')[0] })
    if ($values.IPAddress -notin $currentAddresses) {
        Set-GuiStatus -Message "Checking whether $($values.IPAddress) is in use..." -DurationMs 0
        $conflict = Invoke-GuiRunner -ArgumentList @($values.IPAddress, $name) -ScriptBlock {
            param($Address, $Name) Test-IPConflict -IPAddress $Address -InterfaceName $Name }
        if (@($conflict | Where-Object { $_ -eq $true }).Count) { $warnings += "Another device seems to use $($values.IPAddress) already." }
    }
    foreach ($warning in $warnings) {
        $answer = Show-GuiMessage -Title 'Check the settings' -Icon Warning -Buttons YesNo -DefaultButton Second `
            -YesText 'Apply anyway' -NoText 'Go back' -Message "$warning`n`nApply these settings anyway?"
        if ($answer -ne 'Yes') { Set-GuiStatus -Message 'Nothing was changed.'; return 'Back' }
    }

    $summary = "$($values.IPAddress)/$($values.PrefixLength)"
    Set-GuiStatus -Message "Applying $summary to $name..." -DurationMs 0
    Add-GuiActivity -Text "Applying static IPv4 $summary to $name" -Kind 'Heading'
    $gateway = if ($values.Gateway) { $values.Gateway } else { $null }
    $secondary = if ($values.SecondaryDNS) { $values.SecondaryDNS } else { $null }
    $result = Invoke-GuiRunner -OnLines { param($Lines) Add-GuiActivity -Lines $Lines } `
        -ArgumentList @($name, $values.IPAddress, $values.SubnetMask, $gateway, $values.PrimaryDNS, $secondary) -ScriptBlock {
        param($Name, $Address, $Mask, $Gateway, $Primary, $Secondary)
        Set-StaticIP -InterfaceName $Name -IPAddress $Address -SubnetMask $Mask -Gateway $Gateway -PrimaryDNS $Primary -SecondaryDNS $Secondary -AcceptWarnings -Confirm:$false
    }
    if (Get-GuiLastResult -Output $result.Output) {
        Set-GuiStatus -Message "$name now uses $summary."
        return 'Applied'
    }
    Set-GuiStatus -Message "The settings were not applied to $name."
    [void](Show-GuiMessage -Icon Error -Title 'Settings not applied' -Message ("The static settings could not be applied to '$name'. " +
        "The script tried to restore the previous settings.`n`n" + (Get-GuiFailureText -Lines $result.Lines)))
    return 'Failed'
}

function Save-GuiProfile {
    <#
    .SYNOPSIS
        Saves settings as a profile, asking before it replaces one. Returns $true when saved.
    #>
    param ([Parameter(Mandatory=$true)][hashtable]$ipProfile)
    try {
        $saved = Save-IPProfile @ipProfile
        if ($saved.Status -eq 'Exists') {
            $answer = Show-GuiMessage -Title 'Replace profile?' -Icon Question -Buttons YesNo -DefaultButton Second -YesText 'Replace' -NoText 'Keep the old one' `
                -Message "A profile named '$($saved.Name)' in the group '$($saved.Environment)' already exists. Replace it?"
            if ($answer -ne 'Yes') { return $false }
            $saved = Save-IPProfile @ipProfile -Replace
        }
        if ($saved.Status -eq 'NameConflict') {
            [void](Show-GuiMessage -Icon Warning -Title 'Profile not saved' -Message 'Another profile already uses this file name. Choose a different name or group.')
            return $false
        }
        Add-GuiActivity -Text "Profile saved: $($saved.Name) ($($saved.Environment))" -Kind 'Success'
        return $true
    } catch {
        [void](Show-GuiMessage -Icon Error -Title 'Profile not saved' -Message "The profile could not be saved: $($_.Exception.Message)")
        return $false
    }
}

function Invoke-GuiConfigureAdapter {
    <#
    .SYNOPSIS
        The Configure IP flow: the settings dialog, then DHCP or static settings. Returns $true
        when something was changed.
    #>
    param ([Parameter(Mandatory=$true)]$Row, $Prefill)
    $initial = $Prefill
    while ($true) {
        $choice = Show-GuiIPDialog -Row $Row -Prefill $initial
        if (-not $choice) { return $false }
        if ($choice.SaveProfile) { [void](Save-GuiProfile -IPProfile $choice.SaveProfile) }
        if ($choice.Mode -eq 'DHCP') { return (Invoke-GuiEnableDhcp -Row $Row -Confirmed) }
        $outcome = Invoke-GuiApplyStatic -Row $Row -Check $choice.Check
        if ($outcome -ne 'Back') { return ($outcome -eq 'Applied') }
        $initial = $choice.Check.Values
    }
}

function Invoke-GuiRenewLease {
    param ([Parameter(Mandatory=$true)]$Row)
    $name = $Row.Name
    if ($Row.Mode -ne 'DHCP') {
        [void](Show-GuiMessage -Title 'Renew lease' -Message "'$name' uses static settings. Renewing a lease only applies to adapters that use DHCP.")
        return $false
    }
    Set-GuiStatus -Message "Renewing the DHCP lease of $name..." -DurationMs 0
    Add-GuiActivity -Text "Renewing the DHCP lease of $name" -Kind 'Heading'
    try {
        Invoke-GuiRunner -ArgumentList @($name) -ScriptBlock { param($Name) Invoke-InterfaceDHCPRenewal -InterfaceName $Name }
        Add-GuiActivity -Text "[OK] Lease renewed on $name" -Kind 'Success'
        Write-LogMessage -Message "DHCP lease renewed on $name from the window" -Level "INFO"
        Set-GuiStatus -Message "Lease renewed on $name."
        return $true
    } catch {
        Add-GuiActivity -Text "[FAIL] $($_.Exception.Message)" -Kind 'Error'
        Set-GuiStatus -Message "The lease of $name was not renewed."
        [void](Show-GuiMessage -Icon Warning -Title 'Lease not renewed' -Message "The DHCP lease could not be renewed: $($_.Exception.Message)")
        return $false
    }
}

function Invoke-GuiConnectivityTest {
    param ([Parameter(Mandatory=$true)]$Row, [switch]$Quick)
    $name = $Row.Name
    Set-GuiStatus -Message "Testing the connection of $name..." -DurationMs 0
    Add-GuiActivity -Text "Connection test for $name" -Kind 'Heading'
    # The function prints a title line first; the activity list already has one.
    $result = Invoke-GuiRunner -ArgumentList @($name, [bool]$Quick) -ScriptBlock {
        param($Name, $QuickTest) Test-NetworkConnectivity -InterfaceName $Name -QuickTest $QuickTest } -OnLines {
        param($Lines) Add-GuiActivity -Lines @($Lines | Where-Object { $_.Text -notlike 'Performing network connectivity test*' }) }
    $passed = Get-GuiLastResult -Output $result.Output
    Set-GuiStatus -Message $(if ($passed) { "The connection of $name works." } else { "The test found problems on $name; see Activity." })
    return $passed
}

function Invoke-GuiCheckUpdates {
    <#
    .SYNOPSIS
        Checks for a newer release and installs it after asking. Returns Restart when the window
        should restart with the new version.
    #>
    Set-GuiStatus -Message 'Checking for updates...' -DurationMs 0
    $repository = Get-NetworkScriptUpdateRepository
    $source = if (Test-NetworkScriptOfficialRepository -Repository $repository) { 'the GitHub release' } else { "the GitHub release of $repository, which is not the official repository" }
    try { $state = Invoke-GuiRunner -ArgumentList @($repository) -ScriptBlock { param($Repository) Get-GuiUpdateState -Repository $Repository } | Select-Object -Last 1 }
    catch {
        Set-GuiStatus -Message 'The update check failed.'
        [void](Show-GuiMessage -Icon Warning -Title 'Updates' -Message "Could not check for updates: $($_.Exception.Message)")
        return $null
    }
    switch ($state.Status) {
        'Current' { Set-GuiStatus -Message "Version $($state.Current) is the latest."; [void](Show-GuiMessage -Title 'Updates' -Message "You have the latest version ($($state.Current))."); return $null }
        'Newer' { Set-GuiStatus -Message 'No update needed.'; [void](Show-GuiMessage -Title 'Updates' -Message "This copy ($($state.Current)) is newer than the latest release ($($state.Latest))."); return $null }
    }
    Set-GuiStatus -Message "Version $($state.Latest) is available."
    $answer = Show-GuiMessage -Title 'Update available' -Icon Question -Buttons YesNoCancel -YesText 'Install' -NoText 'Release notes' `
        -Message ("Version $($state.Latest) is available; you have $($state.Current).`n`nThe update is downloaded from $source and checked " +
        "against its SHA-256 digest before it replaces this script. The current script is backed up first.")
    if ($answer -eq 'No') { try { Start-Process -FilePath $state.Release.ReleaseUrl } catch { Write-LogMessage -Message "Could not open the release notes: $_" -Level "DEBUG" }; return $null }
    if ($answer -ne 'Yes') { return $null }
    Set-GuiStatus -Message "Installing version $($state.Latest)..." -DurationMs 0
    try {
        $backup = Invoke-GuiRunner -ArgumentList @($state.Release, $script:ApplicationPath) -ScriptBlock {
            param($Release, $Path) Install-NetworkScriptRelease -Release $Release -CurrentScriptPath $Path } | Select-Object -Last 1
    } catch {
        Set-GuiStatus -Message 'The update failed.'
        [void](Show-GuiMessage -Icon Error -Title 'Update failed' -Message "The update failed and the script was not changed:`n`n$($_.Exception.Message)")
        return $null
    }
    Add-GuiActivity -Text "[OK] Updated to version $($state.Latest). Backup: $backup" -Kind 'Success'
    $restart = Show-GuiMessage -Title 'Update installed' -Icon Information -Buttons YesNo -YesText 'Restart now' -NoText 'Later' `
        -Message "Version $($state.Latest) is installed. Restart the window to use it?"
    if ($restart -eq 'Yes') { return 'Restart' }
    return $null
}

function Invoke-GuiExportData {
    try {
        $path = Export-UserData -NoPrompt 6>$null | Select-Object -Last 1
    } catch {
        [void](Show-GuiMessage -Icon Error -Title 'Export failed' -Message "Your data could not be exported: $($_.Exception.Message)")
        return
    }
    $answer = Show-GuiMessage -Title 'Data exported' -Buttons YesNo -YesText 'Show the file' -NoText 'Close' -Message "Your data was saved to:`n$path"
    if ($answer -eq 'Yes') { Start-Process -FilePath 'explorer.exe' -ArgumentList "/select,`"$path`"" }
}

function Invoke-GuiDeleteLogs {
    $answer = Show-GuiMessage -Title 'Delete logs' -Icon Warning -Buttons YesNo -DefaultButton Second -YesText 'Delete logs' -NoText 'Cancel' `
        -Message 'Delete all log files and the logging choice? Profiles and backups stay. You will be asked about logging again.'
    if ($answer -ne 'Yes') { return $false }
    $count = Clear-NetworkLogFiles 6>$null
    [void](Show-GuiMessage -Title 'Logs deleted' -Message "$count file(s) were deleted. Logging is off until you turn it on again.")
    return $true
}

function Invoke-GuiDeleteAllData {
    $answer = Show-GuiMessage -Title 'Delete all local data' -Icon Warning -Buttons YesNo -DefaultButton Second -YesText 'Delete everything' -NoText 'Cancel' `
        -Message ("Permanently delete everything this script stored on this PC: logs, the logging choice, preferences, the selected adapter, " +
        "saved IP profiles and backups?`n`nThe script itself stays. This cannot be undone.")
    if ($answer -ne 'Yes') { return $false }
    $count = Clear-NetworkLocalData 6>$null
    [void](Show-GuiMessage -Title 'Data deleted' -Message "$count item(s) were deleted. Logging is off until you turn it on again.")
    return $true
}

function Open-GuiLogFile {
    if (Test-Path -LiteralPath $script:LogFile) { Start-Process -FilePath 'notepad.exe' -ArgumentList "`"$script:LogFile`"" }
    else { [void](Show-GuiMessage -Title 'Log' -Message $(if ($script:LoggingConsent) { 'The log is empty so far.' } else { 'Logging is off, so there is no log. Turn it on under Privacy.' })) }
}

function Open-GuiDataFolder {
    Start-Process -FilePath 'explorer.exe' -ArgumentList "`"$script:AppDataDir`""
}

function Show-GuiDocumentation {
    if (-not (Open-NetworkDocumentation)) {
        [void](Show-GuiMessage -Title 'Documentation' -Message "No web browser opened. The documentation is at:`n$script:DocumentationUrl")
    }
}

function Show-GuiAbout {
    [void](Show-GuiMessage -Title 'About Network Configuration' -Message ("Network Configuration $script:ScriptVersion`n" +
        "PowerShell $($PSVersionTable.PSVersion) ($($PSVersionTable.PSEdition))`n`n" +
        "Manage IPv4 settings, test connections and troubleshoot Windows network adapters.`n`n" +
        "Data folder: $script:AppDataDir`nhttps://github.com/Dantdmnl/Network_Configuration_Script"))
}

#region Hidden addresses, renaming and copying

function Hide-GuiAddressText {
    <#
    .SYNOPSIS
        Hides the last part of IPv4 addresses (192.168.1.xxx, as in the log) and the device part of
        MAC addresses (00-11-22-xx-xx-xx) in a text. Subnet masks stay readable. Pure function.
    #>
    param ([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    $masked = [regex]::Replace($Text, '(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})(?![\d.])', {
        param($match)
        if ($match.Value -match '^255\.' -or $match.Value -eq '0.0.0.0') { return $match.Value }
        return $match.Groups[1].Value + 'xxx'
    })
    return [regex]::Replace($masked, '(?<![0-9A-Fa-f])([0-9A-Fa-f]{2}([-:])[0-9A-Fa-f]{2}\2[0-9A-Fa-f]{2})\2[0-9A-Fa-f]{2}\2[0-9A-Fa-f]{2}\2[0-9A-Fa-f]{2}(?![0-9A-Fa-f])', {
        param($match)
        $separator = $match.Groups[2].Value
        return $match.Groups[1].Value + ('{0}xx{0}xx{0}xx' -f $separator)
    })
}

function Get-GuiDisplayText {
    <# .SYNOPSIS
        A text as the window shows it: with addresses hidden when Hide addresses is on.
    #>
    param ([string]$Text)
    if ($script:GuiHideAddresses) { return (Hide-GuiAddressText -Text $Text) }
    return $Text
}

function Set-GuiHideAddresses {
    <# .SYNOPSIS
        Turns Hide addresses on or off for the window and remembers it.
    #>
    param ([Parameter(Mandatory=$true)][bool]$Hidden)
    $script:GuiHideAddresses = $Hidden
    try { Set-NetworkPreference -Name HideAddresses -Value $Hidden }
    catch { Write-LogMessage -Message "Could not remember Hide addresses: $($_.Exception.Message)" -Level "DEBUG" }
    Set-GuiStatus -Message $(if ($Hidden) { 'Addresses are hidden, also after a restart. Copy still gives the full values.' } else { 'Addresses are shown.' }) -DurationMs 4000
}

function Get-GuiAdapterCopyText {
    <# .SYNOPSIS
        What Copy puts on the clipboard for an adapter: its IPv4 addresses, MAC address or name.
        Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Row, [ValidateSet('IPv4', 'MAC', 'Name')][string]$What)
    switch ($What) {
        'IPv4' { return (@($Row.Addresses | ForEach-Object { ($_ -split '/')[0] }) -join [Environment]::NewLine) }
        'MAC' { return [string]$Row.MacAddress }
        default { return [string]$Row.Name }
    }
}

function Open-GuiNetworkConnections {
    <# .SYNOPSIS
        Opens the Windows Network Connections folder (ncpa.cpl).
    #>
    try { Start-Process -FilePath 'control.exe' -ArgumentList 'ncpa.cpl' -ErrorAction Stop }
    catch { [void](Show-GuiMessage -Icon Warning -Title 'Network Connections' -Message "Network Connections could not be opened: $($_.Exception.Message)") }
}

function Show-GuiInputDialog {
    <#
    .SYNOPSIS
        Asks for one line of text. Validate gets the text and returns an error message, or nothing
        when the text is fine. Returns the text, or $null when cancelled.
    #>
    param ([string]$Title, [string]$Prompt, [string]$Text = '', [string]$OkText = 'OK', [scriptblock]$Validate)
    if ($script:GuiFlavor -eq 'Fluent') { return (Show-FluentInputDialog -Title $Title -Prompt $Prompt -Text $Text -OkText $OkText -Validate $Validate) }
    return (Show-WinFormsInputDialog -Title $Title -Prompt $Prompt -Text $Text -OkText $OkText -Validate $Validate)
}

function Invoke-GuiRenameAdapter {
    <#
    .SYNOPSIS
        Asks for a new name and renames the adapter. Returns $true when it was renamed.
    #>
    param ([Parameter(Mandatory=$true)]$Row)
    $oldName = [string]$Row.Name
    $taken = @(Invoke-GuiRunner -ScriptBlock { @(Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue | ForEach-Object { $_.Name }) })
    # A closure: the dialog runs this with its own variables on the stack.
    $check = { param($Value) Test-AdapterNewName -NewName $Value -CurrentName $oldName -ExistingNames $taken }.GetNewClosure()
    $newName = Show-GuiInputDialog -Title 'Rename adapter' -Prompt "New name for '$oldName':" -Text $oldName -OkText 'Rename' -Validate $check
    if ($null -eq $newName) { return $false }
    $newName = $newName.Trim()
    if ($newName -ceq $oldName) { return $false }
    Set-GuiStatus -Message "Renaming $oldName..." -DurationMs 0
    try {
        Invoke-GuiRunner -ArgumentList @($oldName, $newName) -ScriptBlock { param($Name, $NewName) Rename-NetworkAdapterSafe -Name $Name -NewName $NewName }
        Add-GuiActivity -Text "[OK] Adapter renamed: $oldName -> $newName" -Kind 'Success'
        Set-GuiStatus -Message "$oldName is now called $newName."
        return $true
    } catch {
        Add-GuiActivity -Text "[FAIL] $oldName was not renamed: $($_.Exception.Message)" -Kind 'Error'
        Set-GuiStatus -Message "$oldName was not renamed."
        [void](Show-GuiMessage -Icon Warning -Title 'Adapter not renamed' -Message "'$oldName' could not be renamed: $($_.Exception.Message)")
        return $false
    }
}

#endregion

function Get-GuiShortcutList {
    <# .SYNOPSIS
        Keyboard shortcuts of the window, as groups of key and action. Pure function.
    #>
    return [ordered]@{
        'Adapter' = @(@('Ctrl+E', 'Configure IP settings'), @('Ctrl+T', 'Test the connection'), @('F2', 'Rename the adapter'), @('F5', 'Refresh'))
        'Window' = @(@('Ctrl+C', 'Copy the selected Activity lines'), @('Ctrl+H', 'Hide or show addresses'), @('Ctrl+,', 'Preferences'),
            @('Ctrl+L', 'Switch to the console menu'), @('F1', 'Keyboard shortcuts'))
        'Right-click' = @(@('Adapter', 'Commands and copy for that adapter'), @('Details', 'Copy one value or all'), @('Activity', 'Copy lines or clear'))
    }
}

#endregion

#endregion
