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

function New-GuiRunnerInstance {
    <# .SYNOPSIS
        A runspace that starts loading this script's functions. Returns at once; Invoke-GuiRunner
        waits for the loader the first time it uses the runner. Throws when no runspace can be made.
    #>
    $sessionState = [System.Management.Automation.Runspaces.InitialSessionState]::CreateDefault()
    try { $sessionState.ExecutionPolicy = [Microsoft.PowerShell.ExecutionPolicy]::Bypass } catch { $null = $_ }
    $runspace = [runspacefactory]::CreateRunspace($sessionState)
    $runspace.Open()
    $loader = [PowerShell]::Create()
    $loader.Runspace = $runspace
    [void]$loader.AddScript('param($Path) $NetworkConfigLibraryMode = $true; . $Path').AddArgument($script:ApplicationPath)
    return @{ Runspace = $runspace; Loader = $loader; Pending = $loader.BeginInvoke(); Ready = $false; InUse = $false; Stopped = $false }
}

function Start-GuiRunner {
    <# .SYNOPSIS
        Starts loading the background runner. Returns at once; the first Invoke-GuiRunner waits for it.
    #>
    if ($script:GuiRunnerMode -eq 'Inline' -or $script:GuiRunner) { return }
    if (-not $script:ApplicationPath -or -not (Test-Path -LiteralPath $script:ApplicationPath)) { return }
    try {
        $script:GuiRunner = New-GuiRunnerInstance
    } catch {
        Write-LogMessage -Message "Background runner unavailable; window work runs inline: $($_.Exception.Message)" -Level "WARN"
        $script:GuiRunner = $null
    }
}

function Close-GuiRunnerInstance {
    <# .SYNOPSIS
        Disposes one runner, and takes a spare out of the spares. Returns nothing.
    #>
    param ($Runner)
    if (-not $Runner) { return }
    $Runner.Stopped = $true
    if ($script:GuiRunnerSpares) { $script:GuiRunnerSpares = [object[]]@($script:GuiRunnerSpares | Where-Object { $_ -ne $Runner }) }
    try {
        if ($Runner.Loader) { $Runner.Loader.Dispose() }
        $Runner.Runspace.Dispose()
    } catch {
        Write-LogMessage -Message "Background runner cleanup failed: $($_.Exception.Message)" -Level "DEBUG"
    }
}

function Get-GuiFreeRunner {
    <# .SYNOPSIS
        The runner for new work: the main one, or a spare when the main one is busy. A spare is
        loaded when none is free. $null when none can be made (the work then runs inline).
    #>
    $runner = $script:GuiRunner
    if (-not $runner -or -not $runner.InUse) { return $runner }
    # Every request comes from the window's thread, so a runner in use belongs to an outer request
    # that can only finish after this one returns: waiting for it would never end.
    if ($script:GuiRunnerSpares) {
        foreach ($spare in $script:GuiRunnerSpares) { if (-not $spare.InUse -and -not $spare.Stopped) { return $spare } }
    }
    try {
        $spare = New-GuiRunnerInstance
        $script:GuiRunnerSpares = [object[]]@($script:GuiRunnerSpares | Where-Object { $_ }) + [object[]]@(, $spare)
        Write-LogMessage -Message "Background runner busy; another one is loaded ($(@($script:GuiRunnerSpares).Count) spare)" -Level "DEBUG"
        return $spare
    } catch {
        Write-LogMessage -Message "No spare background runner: $($_.Exception.Message)" -Level "DEBUG"
        return $null
    }
}

function Stop-GuiRunner {
    # Runners left behind by a timeout close without waiting for their stuck work.
    # No @() here: Windows PowerShell 5.1 cannot wrap a generic list that holds hashtables.
    if ($script:GuiAbandonedRunners) {
        foreach ($stuck in $script:GuiAbandonedRunners) {
            try { [void]$stuck.Runspace.CloseAsync() } catch { Write-LogMessage -Message "Stuck runner cleanup failed: $($_.Exception.Message)" -Level "DEBUG" }
        }
    }
    $script:GuiAbandonedRunners = $null
    if ($script:GuiRunnerSpares) {
        foreach ($spare in [object[]]$script:GuiRunnerSpares) { Close-GuiRunnerInstance -Runner $spare }
    }
    $script:GuiRunnerSpares = $null
    $runner = $script:GuiRunner
    $script:GuiRunner = $null
    Close-GuiRunnerInstance -Runner $runner
}

function Wait-GuiAsyncResult {
    <# .SYNOPSIS
        Waits for background work while the window keeps handling input and painting. OnPoll runs
        about every 30 ms while it waits. With TimeoutMs it stops waiting after that time; the
        caller sees from AsyncResult.IsCompleted whether the work finished. Returns nothing.
    #>
    param ([Parameter(Mandatory=$true)][System.IAsyncResult]$AsyncResult, [scriptblock]$OnPoll, [int]$TimeoutMs = 0)
    if ($AsyncResult.IsCompleted) { return }
    $deadline = if ($TimeoutMs -gt 0) { [DateTime]::UtcNow.AddMilliseconds($TimeoutMs) } else { [DateTime]::MaxValue }
    if ($script:GuiFlavor -eq 'Fluent') {
        $frame = New-Object System.Windows.Threading.DispatcherFrame
        $poll = New-Object System.Windows.Threading.DispatcherTimer
        $poll.Interval = [TimeSpan]::FromMilliseconds(30)
        $poll.Add_Tick({
            if ($OnPoll) { try { & $OnPoll } catch { Write-LogMessage -Message "Progress update failed: $($_.Exception.Message)" -Level "DEBUG" } }
            if ($AsyncResult.IsCompleted -or [DateTime]::UtcNow -gt $deadline) { $poll.Stop(); $frame.Continue = $false }
        }.GetNewClosure())
        $poll.Start()
        try { [System.Windows.Threading.Dispatcher]::PushFrame($frame) } finally { $poll.Stop() }
    } elseif ($script:GuiFlavor -eq 'WinForms') {
        while (-not $AsyncResult.AsyncWaitHandle.WaitOne(25) -and [DateTime]::UtcNow -lt $deadline) {
            [System.Windows.Forms.Application]::DoEvents()
            if ($OnPoll) { try { & $OnPoll } catch { Write-LogMessage -Message "Progress update failed: $($_.Exception.Message)" -Level "DEBUG" } }
        }
    } elseif ($TimeoutMs -gt 0) {
        [void]$AsyncResult.AsyncWaitHandle.WaitOne($TimeoutMs)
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
    .PARAMETER Skip
        Asked once the runner is free. When it returns $true the work is not started and nothing is
        returned: a newer request replaced it while it waited, such as details of another adapter.
    .PARAMETER TimeoutSeconds
        For reads that Windows normally answers at once, such as the adapter list: when the work
        takes longer, it is stopped and a TimeoutException is thrown, so the window does not stay
        busy while Windows hangs (a broken WMI repository can do that). The stuck runner is left
        behind and later work gets a new one.
    #>
    [Diagnostics.CodeAnalysis.SuppressMessageAttribute('PSAvoidGlobalVars', '', Justification = 'The runner runspace reports state through its own globals.')]
    param (
        [Parameter(Mandatory=$true)][scriptblock]$ScriptBlock,
        [object[]]$ArgumentList = @(),
        [switch]$CaptureHost,
        [scriptblock]$OnLines,
        [switch]$Background,
        [scriptblock]$Skip,
        [int]$TimeoutSeconds = 0
    )
    if ($OnLines) { $CaptureHost = [switch]$true }
    $runner = if ($script:GuiRunnerMode -eq 'Inline') { $null } else { Get-GuiFreeRunner }
    if (-not $runner) {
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
    $abandoned = $false
    try {
        if (-not $runner.Ready) {
            Wait-GuiAsyncResult -AsyncResult $runner.Pending
            if (-not $script:GuiRunner -or $runner.Stopped) { return (Invoke-GuiInline -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -CaptureHost:$CaptureHost) }
            if (-not $runner.Ready) {
                try {
                    [void]$runner.Loader.EndInvoke($runner.Pending)
                    if ($runner.Loader.HadErrors -and $runner.Loader.Streams.Error.Count) { throw $runner.Loader.Streams.Error[0] }
                    $runner.Ready = $true
                    $runner.Loader.Dispose()
                    $runner.Loader = $null
                    Write-LogMessage -Message 'Background runner ready' -Level "DEBUG"
                    # A click while a read runs needs a second runner (see Get-GuiFreeRunner):
                    # load one now, so it is ready by then.
                    if ($runner -eq $script:GuiRunner -and -not $script:GuiRunnerSpares) {
                        try { $script:GuiRunnerSpares = [object[]]@(, (New-GuiRunnerInstance)) }
                        catch { Write-LogMessage -Message "No spare background runner: $($_.Exception.Message)" -Level "DEBUG" }
                    }
                } catch {
                    Write-LogMessage -Message "Background runner failed to load; window work runs inline: $($_.Exception.Message)" -Level "WARN"
                    if ($runner -eq $script:GuiRunner) { Stop-GuiRunner } else { Close-GuiRunnerInstance -Runner $runner }
                    return (Invoke-GuiInline -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -CaptureHost:$CaptureHost)
                }
            }
        }
        # A runner runs one pipeline at a time. Get-GuiFreeRunner chose a free one, but the wait
        # for its loader let other requests run.
        if ($runner.InUse) {
            $runner = Get-GuiFreeRunner
            if (-not $runner) { return (Invoke-GuiInline -ScriptBlock $ScriptBlock -ArgumentList $ArgumentList -CaptureHost:$CaptureHost) }
            if (-not $runner.Ready) {
                Wait-GuiAsyncResult -AsyncResult $runner.Pending
                [void]$runner.Loader.EndInvoke($runner.Pending)
                $runner.Ready = $true
                $runner.Loader.Dispose()
                $runner.Loader = $null
            }
        }
        if ($Skip -and (& $Skip)) { return }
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
        $waitMs = [Math]::Max(0, $TimeoutSeconds) * 1000
        if ($OnLines) { Wait-GuiAsyncResult -AsyncResult $pending -OnPoll { & $runnerFlush $false } -TimeoutMs $waitMs }
        else { Wait-GuiAsyncResult -AsyncResult $pending -TimeoutMs $waitMs }
        if (-not $pending.IsCompleted) {
            # Windows did not answer: stop waiting, leave this runner to its stuck pipeline and
            # give later work a new one.
            $abandoned = $true
            Write-LogMessage -Message "Background task did not finish within $TimeoutSeconds seconds; a new runner takes over" -Level "WARN"
            try { [void]$worker.BeginStop($null, $null) } catch { Write-LogMessage -Message "Could not stop the background task: $($_.Exception.Message)" -Level "DEBUG" }
            if (-not $script:GuiAbandonedRunners) { $script:GuiAbandonedRunners = New-Object System.Collections.Generic.List[object] }
            $script:GuiAbandonedRunners.Add(@{ Runspace = $runner.Runspace; Worker = $worker })
            if ($script:GuiRunner -eq $runner) { $script:GuiRunner = $null; Start-GuiRunner }
            elseif ($script:GuiRunnerSpares) { $script:GuiRunnerSpares = [object[]]@($script:GuiRunnerSpares | Where-Object { $_ -ne $runner }) }
            throw (New-Object System.TimeoutException("Windows did not answer within $TimeoutSeconds seconds."))
        }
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
        # A stopped pipeline that is still stuck would block Dispose; Stop-GuiRunner closes it.
        if ($worker -and -not $abandoned) { $worker.Dispose() }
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
        The adapter's IPv4 addresses (objects with IPAddress, PrefixLength and, from Windows,
        AddressState: Duplicate means another device uses the address and Windows does not).
    .PARAMETER Gateways
        The adapter's default routes (objects with NextHop and RouteMetric).
    .PARAMETER IPv6Addresses
        The adapter's IPv6 addresses. The row keeps the global and unique local ones that are in
        use and not temporary, for Copy IPv6 address.
    #>
    param (
        [Parameter(Mandatory=$true)]$Adapter,
        [object[]]$Addresses = @(),
        [object[]]$Gateways = @(),
        [string[]]$DnsServers = @(),
        $IPInterface,
        [object[]]$IPv6Addresses = @()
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
    # NdisPhysicalMedium: 8 mobile broadband (WWAN), 10 Bluetooth. Bluetooth and phone tethering
    # adapters report Virtual, so they are checked first.
    $medium = [int]$Adapter.NdisPhysicalMedium
    $kind = if (Test-WirelessAdapter -Adapter $Adapter) { 'Wi-Fi' }
        elseif ($medium -eq 10 -or $description -match 'Bluetooth') { 'Bluetooth' }
        elseif ($medium -eq 8 -or $description -cmatch '\b(Mobile Broadband|WWAN|Cellular|LTE|5G)\b') { 'Mobile broadband' }
        elseif ($description -match 'Remote NDIS|RNDIS|USB Tethering|Apple Mobile Device Ethernet') { 'USB tethering' }
        elseif ($Adapter.Virtual -or $description -match 'Virtual|Hyper-V|VPN|TAP-|Tunnel|Loopback|WAN Miniport|vEthernet|VMware|VirtualBox|WireGuard|Tailscale|ZeroTier|Wintun|OpenVPN|Npcap') { 'Virtual' }
        else { 'Ethernet' }
    $addressList = @($Addresses | Where-Object { $_ -and $_.IPAddress } | Sort-Object { $_.IPAddress -like '169.254.*' }, IPAddress |
        ForEach-Object { '{0}/{1}' -f $_.IPAddress, $_.PrefixLength })
    $isApipa = $addressList.Count -gt 0 -and @($addressList | Where-Object { $_ -notlike '169.254.*' }).Count -eq 0
    $conflicts = @($Addresses | Where-Object { $_ -and $_.IPAddress -and [string]$_.AddressState -eq 'Duplicate' } | ForEach-Object { [string]$_.IPAddress })
    $gateway = @($Gateways | Where-Object { $_ -and $_.NextHop -and $_.NextHop -ne '0.0.0.0' } | Sort-Object RouteMetric |
        ForEach-Object { [string]$_.NextHop } | Select-Object -Unique)
    $dns = @($DnsServers | Where-Object { $_ } | Select-Object -Unique)
    $v6List = @($IPv6Addresses | Where-Object {
            $_ -and $_.IPAddress -and ([string]$_.IPAddress) -notmatch '^(fe[89ab][0-9a-f]:|::1$)' -and
            [string]$_.AddressState -in @('', 'Preferred') -and
            -not ([string]$_.PrefixOrigin -eq 'RouterAdvertisement' -and [string]$_.SuffixOrigin -eq 'Random') } |
        Sort-Object { ([string]$_.IPAddress) -match '^f[cd]' }, IPAddress | ForEach-Object { '{0}/{1}' -f $_.IPAddress, $_.PrefixLength })
    $mode = if (-not $IPInterface) { 'IPv4 off' } elseif ([string]$IPInterface.Dhcp -eq 'Enabled') { 'DHCP' } else { 'Static' }
    $addressText = if ($addressList.Count) { $addressList -join ', ' } else { 'No IPv4 address' }
    $summary = if ($state -ne 'Up') { $statusText } elseif ($conflicts.Count) { "$addressText (address conflict)" } elseif ($isApipa) { "$addressText (no DHCP answer)" } else { $addressText }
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
        Conflicts = $conflicts
        HasConflict = ($state -eq 'Up' -and $conflicts.Count -gt 0)
        Gateway = if ($gateway.Count) { $gateway[0] } else { '' }
        GatewayText = if ($gateway.Count) { $gateway -join ', ' } else { 'None' }
        DnsServers = $dns
        DnsText = if ($dns.Count) { $dns -join ', ' } else { 'None' }
        IPv6Addresses = $v6List
        # An address from a DHCPv6 server: Renew lease renews that lease too.
        IPv6FromDhcp = (@($IPv6Addresses | Where-Object { $_ -and [string]$_.PrefixOrigin -eq 'Dhcp' }).Count -gt 0)
        MacAddress = [string]$Adapter.MacAddress
        LinkSpeed = [string]$Adapter.LinkSpeed
        Mtu = if ($Adapter.MtuSize) { [int]$Adapter.MtuSize } else { $null }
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
        foreach ($address in @($new.Conflicts | Where-Object { $_ -notin @($old.Conflicts) })) {
            & $newEvent $name "${name}: another device uses $address (address conflict); Windows does not use it" 'Error'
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

function Get-GuiEmptyListText {
    <#
    .SYNOPSIS
        What the adapter list (List) and the details (Details) say when the list shows no adapter,
        or $null when it shows some. Rows is $null until the adapters were read once; LoadError is
        why reading them failed. Pure function.
    #>
    param ($Rows, [int]$VisibleCount = 0, [string]$LoadError)
    if ($null -eq $Rows) {
        if ($LoadError) {
            return [pscustomobject]@{ List = 'The network adapters could not be read.'
                Details = "Windows did not list the network adapters: $LoadError`n`nRefresh (F5) tries again. If it keeps failing, run Get-NetAdapter in PowerShell as administrator to see what Windows reports, or switch to the console menu." }
        }
        return [pscustomobject]@{ List = 'Reading the network adapters'; Details = 'Reading the network adapters' }
    }
    if (-not @($Rows | Where-Object { $_ }).Count) {
        return [pscustomobject]@{ List = 'No network adapters found.'
            Details = "Windows reports no network adapters. Check Device Manager for a network card without a driver, or one that is turned off in the BIOS. Refresh (F5) reads them again." }
    }
    if ($VisibleCount -le 0) {
        return [pscustomobject]@{ List = 'No connected adapters. Turn off "Connected only" to see all.'; Details = 'Select an adapter to see its settings.' }
    }
    return $null
}

function Get-GuiDetailKey {
    <# .SYNOPSIS
        What the details of an adapter row depend on, as one string: when it changes, the details
        are read again. Pure function.
    #>
    param ($Row)
    if (-not $Row) { return '' }
    return (@($Row.Name, $Row.Status, $Row.Mode, (@($Row.Addresses) -join ','), (@($Row.Conflicts) -join ','), $Row.GatewayText,
        $Row.DnsText, $Row.MacAddress, $Row.LinkSpeed, $Row.Description, $Row.Index) -join '|')
}

function ConvertTo-GuiAdapterDetails {
    <#
    .SYNOPSIS
        The details of one adapter as sections (Title, Rows of Label, Value, Kind). The row alone
        is enough for most of them, so the window shows those at once, with Pending set while
        Get-GuiAdapterDetails reads the rest. Pure function.
    .PARAMETER Extra
        What only Windows can tell: Vendor, NetworkName, NetworkCategory (Public, Private,
        DomainAuthenticated), Connectivity (Windows' own check: Internet, LocalNetwork, Subnet,
        NoTraffic), Lease (Server, Obtained, Expires), Wlan (ConvertFrom-NetshWlanInterfaces;
        $null when not connected; Unavailable with Message and Hint when Windows did not say),
        WlanDriver (ConvertFrom-NetshWlanDrivers), Stats (ReceivedBytes, SentBytes, Errors) and
        IPv6 (ConvertTo-IPv6AdapterInfo).
    #>
    param ([Parameter(Mandatory=$true)]$Row, [hashtable]$Extra = @{}, [switch]$Pending)
    $item = { param($Label, $Value, $Kind = 'Normal') [pscustomobject]@{ Label = $Label; Value = [string]$Value; Kind = $Kind } }
    $up = $Row.State -eq 'Up'
    $sections = New-Object System.Collections.Generic.List[object]

    $statusKind = if ($up) { 'Success' } elseif ($Row.State -eq 'Disabled') { 'Muted' } else { 'Warning' }
    $mac = [string]$Row.MacAddress
    if ($mac -and $Extra.Vendor) { $mac = "$mac ($($Extra.Vendor))" }
    $general = @(
        (& $item 'Status' $Row.StatusText $statusKind),
        (& $item 'Type' $Row.Kind),
        (& $item 'Description' $Row.Description),
        $(if ($mac) { & $item 'MAC address' $mac } else { & $item 'MAC address' 'None' 'Muted' })
    )
    if ($up -and $Row.LinkSpeed) { $general += & $item 'Link speed' $Row.LinkSpeed }
    if ($Row.Mtu) { $general += & $item 'MTU' "$($Row.Mtu) bytes" }
    $general += & $item 'Interface index' $Row.Index
    if ($up -and $Extra.NetworkName) { $general += & $item 'Network' $Extra.NetworkName }
    if ($up -and $Extra.NetworkCategory) {
        $category = switch ([string]$Extra.NetworkCategory) { 'DomainAuthenticated' { 'Domain' } default { [string]$Extra.NetworkCategory } }
        $general += & $item 'Network category' $category
    }
    if ($up -and $Extra.Connectivity) {
        $connectivity = switch ([string]$Extra.Connectivity) {
            'Internet' { @('Internet', 'Success') }
            'LocalNetwork' { @('Local network only (no internet)', 'Warning') }
            'Subnet' { @('Own subnet only (no internet)', 'Warning') }
            'NoTraffic' { @('No traffic', 'Warning') }
            default { @([string]$Extra.Connectivity, 'Normal') }
        }
        $general += & $item 'IPv4 connectivity' $connectivity[0] $connectivity[1]
    }
    $sections.Add([pscustomobject]@{ Title = 'Adapter'; Rows = $general })

    $ipv4 = @((& $item 'Configuration' $(if ($Row.Mode -eq 'DHCP') { 'Automatic (DHCP)' } elseif ($Row.Mode -eq 'Static') { 'Manual (static)' } else { 'IPv4 is turned off' })))
    if (@($Row.Addresses).Count) {
        foreach ($address in $Row.Addresses) {
            $parts = $address -split '/'
            $kind = if ($parts[0] -in @($Row.Conflicts)) { 'Error' } elseif ($address -like '169.254.*') { 'Warning' } else { 'Normal' }
            $ipv4 += & $item 'IPv4 address' $parts[0] $kind
            $ipv4 += & $item 'Subnet mask' ("{0} (/{1})" -f (ConvertTo-SubnetMaskText -PrefixLength ([int]$parts[1])), $parts[1])
        }
        foreach ($conflict in @($Row.Conflicts)) {
            $ipv4 += & $item 'Address conflict' "Another device on the network uses $conflict, so Windows does not use it. Choose another address, or find that device." 'Error'
        }
        if ($Row.IsApipa) { $ipv4 += & $item 'Note' 'No DHCP server answered; Windows chose a temporary 169.254 address.' 'Warning' }
    } else {
        $ipv4 += & $item 'IPv4 address' 'None' 'Muted'
    }
    $ipv4 += & $item 'Default gateway' $Row.GatewayText
    $ipv4 += & $item 'DNS servers' $Row.DnsText
    $lease = $Extra.Lease
    if ($up -and $Row.Mode -eq 'DHCP' -and $lease) {
        if ($lease.Server) { $ipv4 += & $item 'DHCP server' $lease.Server }
        if ($lease.Obtained -is [datetime]) { $ipv4 += & $item 'Lease obtained' $lease.Obtained.ToString('yyyy-MM-dd HH:mm') }
        if ($lease.Expires -is [datetime]) { $ipv4 += & $item 'Lease expires' $lease.Expires.ToString('yyyy-MM-dd HH:mm') }
    }
    $sections.Add([pscustomobject]@{ Title = 'IPv4'; Rows = $ipv4 })

    $v6 = $Extra.IPv6
    if ($up -and $v6) {
        $ipv6 = @()
        if (-not $v6.Enabled) {
            $ipv6 += & $item 'Configuration' 'IPv6 is turned off for this adapter' 'Muted'
        } else {
            $ipv6 += & $item 'Configuration' $(if ($v6.Mode -eq 'Link-local only') { 'Link-local only (the network offers no IPv6)' } else { $v6.Mode })
            foreach ($address in @($v6.Addresses | Where-Object { $_.Scope -ne 'Loopback' })) {
                $label = if ($address.Scope -eq 'Link-local') { 'Link-local address' } elseif ($address.Scope -eq 'Unique local') { 'Unique local address' }
                    elseif ($address.Temporary) { 'Temporary IPv6 address' } else { 'IPv6 address' }
                $value = "$($address.Address)/$($address.PrefixLength)"
                $kind = if ($address.Scope -eq 'Link-local') { 'Muted' } else { 'Normal' }
                switch ($address.State) {
                    'Duplicate' { $value += ' (in use by another device, so Windows does not use it)'; $kind = 'Error' }
                    'Deprecated' { $value += ' (expiring, not used for new connections)'; $kind = 'Muted' }
                    'Tentative' { $value += ' (being checked)'; $kind = 'Muted' }
                    'Invalid' { $value += ' (invalid)'; $kind = 'Warning' }
                }
                $ipv6 += & $item $label $value $kind
            }
            $ipv6 += & $item 'Default gateway' $(if ($v6.Gateway) { $v6.Gateway } else { 'None' })
            $ipv6 += & $item 'DNS servers' $(if (@($v6.DnsServers).Count) { @($v6.DnsServers) -join ', ' } else { 'None' })
            if ($v6.Connectivity) {
                $v6Connectivity = switch ([string]$v6.Connectivity) {
                    'Internet' { @('Internet', 'Success') }
                    'LocalNetwork' { @('Local network only', 'Normal') }
                    'Subnet' { @('Own subnet only', 'Normal') }
                    'NoTraffic' { @('No IPv6 traffic', 'Muted') }
                    default { @([string]$v6.Connectivity, 'Normal') }
                }
                $ipv6 += & $item 'IPv6 connectivity' $v6Connectivity[0] $v6Connectivity[1]
            }
        }
        $sections.Add([pscustomobject]@{ Title = 'IPv6'; Rows = $ipv6 })
    }

    if ($up -and $Row.Kind -eq 'Wi-Fi' -and $Extra.ContainsKey('Wlan')) {
        $wifi = @(Get-WifiDetailRows -Wlan $Extra.Wlan -Driver $Extra.WlanDriver -MacAddress ([string]$Row.MacAddress) -NetworkName ([string]$Extra.NetworkName))
        $sections.Add([pscustomobject]@{ Title = 'Wi-Fi'; Rows = $wifi })
    }

    $stats = $Extra.Stats
    if ($up -and $stats) {
        $errors = [long]$stats.Errors
        $sections.Add([pscustomobject]@{ Title = 'Traffic'; Rows = @(
            (& $item 'Received' (Format-GuiByteCount $stats.ReceivedBytes)),
            (& $item 'Sent' (Format-GuiByteCount $stats.SentBytes)),
            (& $item 'Packet errors' $errors $(if ($errors -gt 0) { 'Warning' } else { 'Normal' }))
        ) })
    }
    return [pscustomobject]@{ Row = $Row; Sections = $sections.ToArray(); Pending = [bool]$Pending }
}

#endregion

#region Actions that run on the background runner

function Get-GuiAdapterSnapshot {
    <#
    .SYNOPSIS
        Reads all adapters, or one with -InterfaceName, with their IPv4 settings in a few calls.
        Runs on the runner.
    #>
    param ([string]$InterfaceName)
    $scope = @{}
    if ($InterfaceName) {
        $adapters = @(Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ErrorAction Stop)
        if (-not $adapters.Count) { return }
        $scope.InterfaceIndex = $adapters[0].ifIndex
    } else {
        $adapters = @(Get-NetAdapter -ErrorAction Stop | Sort-Object @{ Expression = { $_.Status -ne 'Up' } }, Name)
    }
    $addresses = @(Get-NetIPAddress -AddressFamily IPv4 @scope -ErrorAction SilentlyContinue)
    $routes = @(Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' @scope -ErrorAction SilentlyContinue)
    $dns = @(Get-DnsClientServerAddress -AddressFamily IPv4 @scope -ErrorAction SilentlyContinue)
    $interfaces = @(Get-NetIPInterface -AddressFamily IPv4 @scope -ErrorAction SilentlyContinue)
    $v6Addresses = @(Get-NetIPAddress -AddressFamily IPv6 @scope -ErrorAction SilentlyContinue)
    foreach ($adapter in $adapters) {
        $index = $adapter.ifIndex
        ConvertTo-GuiAdapterRow -Adapter $adapter `
            -Addresses @($addresses | Where-Object { $_.InterfaceIndex -eq $index }) `
            -IPv6Addresses @($v6Addresses | Where-Object { $_.InterfaceIndex -eq $index }) `
            -Gateways @($routes | Where-Object { $_.InterfaceIndex -eq $index }) `
            -DnsServers @($dns | Where-Object { $_.InterfaceIndex -eq $index } | ForEach-Object { $_.ServerAddresses }) `
            -IPInterface ($interfaces | Where-Object { $_.InterfaceIndex -eq $index } | Select-Object -First 1)
    }
}

function Get-GuiAdapterDetails {
    <#
    .SYNOPSIS
        Details of one adapter (see ConvertTo-GuiAdapterDetails): the row with what only Windows
        can tell, such as the DHCP lease, Wi-Fi signal and traffic counters. Runs on the runner.
    .PARAMETER Row
        The adapter row the window already has. Without it the adapter is read first.
    #>
    param ([Parameter(Mandatory=$true)][string]$InterfaceName, $Row)
    if (-not $Row) { $Row = @(Get-GuiAdapterSnapshot -InterfaceName $InterfaceName)[0] }
    if (-not $Row) { throw "The adapter '$InterfaceName' was not found." }
    $extra = @{}
    $oui = ([string]$Row.MacAddress -replace '[^0-9A-Fa-f]', '')
    $oui = if ($oui.Length -ge 6) { $oui.Substring(0, 6).ToUpper() } else { '' }
    if ($oui -and $script:MACVendorCache -and $script:MACVendorCache.ContainsKey($oui)) { $extra.Vendor = $script:MACVendorCache[$oui] }
    if ($Row.State -eq 'Up') {
        # Windows can list more than one profile for an adapter; the first is the one it shows.
        $connectionProfile = @(Get-NetConnectionProfile -InterfaceIndex ([int]$Row.Index) -ErrorAction SilentlyContinue)[0]
        if ($connectionProfile) {
            $extra.NetworkName = [string]$connectionProfile.Name
            $extra.NetworkCategory = [string]$connectionProfile.NetworkCategory
            $extra.Connectivity = [string]$connectionProfile.IPv4Connectivity
        }
        $v6Connectivity = if ($connectionProfile) { [string]$connectionProfile.IPv6Connectivity } else { '' }
        try { $extra.IPv6 = Get-IPv6AdapterInfo -InterfaceIndex ([int]$Row.Index) -Connectivity $v6Connectivity }
        catch { Write-LogMessage -Message "IPv6 details unavailable: $($_.Exception.Message)" -Level "DEBUG" }
        if ($Row.Mode -eq 'DHCP') { $extra.Lease = Get-DhcpLeaseInfo -InterfaceIndex ([uint32]$Row.Index) }
        if ($Row.Kind -eq 'Wi-Fi') {
            $extra.Wlan = Get-WlanInterfaceInfo -InterfaceGuid ([string]$Row.Guid)
            $extra.WlanDriver = Get-WlanDriverInfo -InterfaceName ([string]$Row.Name)
        }
        $stats = Get-NetAdapterStatistics -Name ([System.Management.Automation.WildcardPattern]::Escape($InterfaceName)) -ErrorAction SilentlyContinue
        if ($stats) {
            $extra.Stats = @{ ReceivedBytes = $stats.ReceivedBytes; SentBytes = $stats.SentBytes
                Errors = [long]$stats.ReceivedPacketErrors + [long]$stats.OutboundPacketErrors }
        }
    }
    return (ConvertTo-GuiAdapterDetails -Row $Row -Extra $extra)
}

function Get-GuiToolDefinitions {
    <#
    .SYNOPSIS
        The network tools the window offers. Each has fields that the window shows as inputs; the
        window runs Invoke-GuiTool with their values. Pure function.

        Direct: no inputs and a one-line result, so the menu runs it at once and reports in the
        status bar and Activity. Live: quick and local, so the result follows the inputs without a
        button. RunOnOpen: the dialog runs it as it opens; Run repeats it. Height: a smaller
        dialog for a short result.
    #>
    # History: the kind of tool history (see Get-ToolHistory) the field offers and adds to.
    $field = { param($Name, $Label, $Default = '', $Kind = 'Text', $Choices = @(), $Hint = '', $History = '')
        [pscustomobject]@{ Name = $Name; Label = $Label; Default = $Default; Kind = $Kind; Choices = $Choices; Hint = $Hint; History = $History } }
    return @(
        [pscustomobject]@{ Id = 'Ping'; Title = 'Ping'; RunText = 'Ping'; Fields = @(
            (& $field 'Target' 'Host name or IP address' '' 'Text' @() 'For example 192.168.1.1, 2001:db8::1 or example.com' 'Host'),
            (& $field 'Count' 'Number of pings' '4' 'Choice' @('1', '4', '10', '20')))
            Description = 'Sends ICMP echo requests and shows each reply with its response time.' },
        [pscustomobject]@{ Id = 'DnsLookup'; Title = 'DNS lookup'; RunText = 'Look up'; Fields = @(
            (& $field 'Name' 'Host name or IP address' '' 'Text' @() 'For example example.com, or an address for PTR' 'Host'),
            (& $field 'Type' 'Record type' 'A' 'Choice' @('A', 'AAAA', 'CNAME', 'MX', 'NS', 'PTR', 'SOA', 'SRV', 'TXT')),
            (& $field 'Server' 'DNS server (optional)' '' 'Text' @() 'An IPv4 or IPv6 address; empty uses the system DNS servers' 'DnsServer'))
            Description = 'Resolves a name with the system DNS servers or one you choose.' },
        [pscustomobject]@{ Id = 'Traceroute'; Title = 'Traceroute'; RunText = 'Trace'; Fields = @(
            (& $field 'Target' 'Host name or IP address' '' 'Text' @() 'For example 1.1.1.1 or 2606:4700:4700::1111' 'Host'),
            (& $field 'Version' 'IP version for a host name' 'IPv4' 'Choice' @('IPv4', 'IPv6')),
            (& $field 'MaxHops' 'Maximum hops' '30' 'Choice' @('10', '20', '30', '64')),
            (& $field 'Resolve' 'Show host names of the hops (slower)' $false 'Check'))
            Description = 'Shows the routers between this PC and a destination. This can take a minute.' },
        [pscustomobject]@{ Id = 'PortCheck'; Title = 'TCP port check'; RunText = 'Check'; Fields = @(
            (& $field 'Target' 'Host name or IP address' '' 'Text' @() 'For example 192.168.1.10 or 2001:db8::10' 'Host'),
            (& $field 'Ports' 'Ports (comma-separated)' '22,80,443,3389' 'Text' @() '' 'Ports'))
            Description = 'Tries to open a TCP connection to each port. Closed can also mean a firewall drops it.' },
        [pscustomobject]@{ Id = 'Arp'; Title = 'Neighbor table (ARP)'; RunText = 'Show'; Fields = @(
            (& $field 'Family' 'Addresses' 'Both' 'Choice' @('Both', 'IPv4', 'IPv6')),
            (& $field 'SelectedOnly' 'Only the selected adapter' $true 'Check'))
            Description = 'Lists the IPv4 (ARP) and IPv6 neighbors Windows knows, with their MAC addresses.' },
        [pscustomobject]@{ Id = 'Subnet'; Title = 'Subnet calculator'; RunText = 'Calculate'; Fields = @(
            (& $field 'Address' 'IPv4 or IPv6 address' '192.168.1.10'),
            (& $field 'Mask' 'Subnet mask or prefix' '24' 'Text' @() 'For example 255.255.255.0 or 24; for IPv6 a prefix such as 64'))
            Description = 'Shows the network, range and size of an IPv4 or IPv6 network.'; Live = $true; Height = 440 },
        [pscustomobject]@{ Id = 'Vendor'; Title = 'MAC vendor lookup'; RunText = 'Look up'; Fields = @(
            (& $field 'Mac' 'MAC address' '' 'Text' @() 'For example 00-11-22-33-44-55'))
            Description = 'Finds the manufacturer of a network card. Sends the first six digits of the MAC address to api.macvendors.com.'; Height = 380 },
        [pscustomobject]@{ Id = 'FlushDns'; Title = 'Flush DNS cache'; RunText = 'Flush'; Fields = @(); Direct = $true
            Description = 'Clears the Windows DNS cache, so names are looked up again.' },
        [pscustomobject]@{ Id = 'WifiNetworks'; Title = 'Wi-Fi networks'; RunText = 'Scan again'; Fields = @(); RunOnOpen = $true
            Description = 'Scans with the Wi-Fi adapter: the signal, channel, standard and security of each access point nearby, and how busy each channel is.' },
        [pscustomobject]@{ Id = 'WlanReport'; Title = 'Wi-Fi report'; RunText = 'Write'; Fields = @(); Direct = $true
            Description = 'Writes the Windows Wi-Fi report of the last three days, with each connection and why it ended, and opens it in the browser.' }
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
            if (-not $target) { Write-Host '[ERROR] Enter a host name or IP address.' -ForegroundColor Red; return }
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
                if (-not (Test-ValidDnsServerAddress -Address $server)) { Write-Host "[ERROR] $server is not a usable DNS server address (IPv4 or IPv6)." -ForegroundColor Red; return }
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
            if (-not $target) { Write-Host '[ERROR] Enter a host name or IP address.' -ForegroundColor Red; return }
            if ($target -notmatch '^[A-Za-z0-9.\-:%]+$') { Write-Host '[ERROR] Use a host name or IP address without spaces.' -ForegroundColor Red; return }
            $hops = 30
            if (-not [int]::TryParse((& $text 'MaxHops'), [ref]$hops) -or $hops -lt 1 -or $hops -gt 255) { $hops = 30 }
            # An address decides the IP version itself; for a name, the chosen one.
            $version = if (Test-ValidIPv6Address -IPAddress $target) { '-6' } elseif (Test-ValidIPAddress -IPAddress $target) { '-4' } elseif ((& $text 'Version') -eq 'IPv6') { '-6' } else { '-4' }
            $arguments = @($version, '-w', '1000', '-h', [string]$hops)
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
            if (-not $target) { Write-Host '[ERROR] Enter a host name or IP address.' -ForegroundColor Red; return }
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
            $family = & $text 'Family'
            if ($family -notin @('IPv4', 'IPv6')) { $family = 'Both' }
            $adapter = if ([bool]$Values['SelectedOnly']) { $InterfaceName } else { '' }
            $neighbors = @(Get-NeighborEntries -InterfaceName $adapter -Family $family)
            if (-not $neighbors.Count) { Write-Host "[WARN] No neighbors found." -ForegroundColor Yellow; return }
            $width = [Math]::Max(16, (@($neighbors | ForEach-Object { ([string]$_.IPAddress).Length }) | Measure-Object -Maximum).Maximum)
            Write-Host ("{0,-22} {1,-$width} {2,-18} {3}" -f 'Adapter', 'IP address', 'MAC address', 'State') -ForegroundColor Cyan
            foreach ($neighbor in $neighbors) {
                Write-Host ("{0,-22} {1,-$width} {2,-18} {3}" -f $neighbor.InterfaceAlias, $neighbor.IPAddress, $neighbor.LinkLayerAddress, $neighbor.State)
            }
        }
        'Subnet' {
            $address = & $text 'Address'
            $mask = & $text 'Mask'
            if (Test-ValidIPv6Address -IPAddress $address) {
                $v6Prefix = if ($mask) { Get-IPv6PrefixLength -Text $mask } else { 64 }
                if ($null -eq $v6Prefix) { Write-Host '[ERROR] For IPv6, use a prefix length from 0 to 128, such as 64.' -ForegroundColor Red; return }
                Write-IPv6SubnetDetails -IPAddress $address -PrefixLength $v6Prefix
                return
            }
            if (-not (Test-ValidIPAddress -IPAddress $address)) { Write-Host '[ERROR] Enter a valid IPv4 or IPv6 address.' -ForegroundColor Red; return }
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
            if (Test-LocallyAdministeredMac -MACAddress $mac) {
                Write-Host "$mac is a locally administered address: Windows or software chose it (a random Wi-Fi address, or a virtual or VPN adapter), so no vendor is registered. Nothing was looked up online."
                return
            }
            Write-Host "Looking up the vendor of $mac online" -ForegroundColor Cyan
            $vendor = Get-MACVendor -MACAddress $mac
            if ($vendor -and $vendor -notmatch '^(Unknown|Invalid|Lookup failed|Error)') { Write-Host "[OK] $vendor" -ForegroundColor Green }
            else { Write-Host "[WARN] $vendor" -ForegroundColor Yellow }
        }
        'WifiNetworks' {
            $adapter = Get-WifiAdapterForTool -InterfaceName $InterfaceName
            if (-not $adapter) { Write-Host '[WARN] This PC has no Wi-Fi adapter.' -ForegroundColor Yellow; return }
            Write-WlanNetworkList -Adapter $adapter
        }
        'WlanReport' {
            $path = Invoke-WlanReport
            Start-Process -FilePath $path
            Write-Host "[OK] Wi-Fi report opened: $path" -ForegroundColor Green
        }
        'FlushDns' {
            Clear-DnsClientCache -ErrorAction Stop
            Write-Host '[OK] The DNS cache was flushed.' -ForegroundColor Green
            Write-LogMessage -Message 'DNS cache flushed from the window' -Level "INFO"
        }
        default { throw "Unknown tool: $Id" }
    }
}

function Get-GuiToolHistory {
    <# .SYNOPSIS
        The recent values a tool field offers. None while Hide addresses is on, because the list
        would show earlier addresses in full.
    #>
    param ([Parameter(Mandatory=$true)]$Field)
    if (-not $Field.History -or $script:GuiHideAddresses) { return @() }
    return @(Get-ToolHistory -Kind $Field.History)
}

function Save-GuiToolHistory {
    <# .SYNOPSIS
        Remembers the values of a tool run in the tool history (see Get-ToolHistory).
    #>
    param ([Parameter(Mandatory=$true)]$Tool, [hashtable]$Values = @{})
    foreach ($field in @($Tool.Fields | Where-Object { $_.History })) {
        $value = ([string]$Values[$field.Name]).Trim()
        if ($value) { Add-ToolHistory -Kind $field.History -Value $value }
    }
}

function Show-GuiSaveFileDialog {
    <# .SYNOPSIS
        The Save as dialog of the current window, starting in Documents. Returns the chosen path or $null.
    #>
    param ([Parameter(Mandatory=$true)][string]$Title, [Parameter(Mandatory=$true)][string]$FileName, [Parameter(Mandatory=$true)][string]$Filter)
    $saveDialog = if ($script:GuiFlavor -eq 'Fluent') { New-Object Microsoft.Win32.SaveFileDialog } else { New-Object System.Windows.Forms.SaveFileDialog }
    try {
        $saveDialog.Title = $Title
        $saveDialog.FileName = $FileName
        $saveDialog.Filter = $Filter
        $saveDialog.AddExtension = $true
        $saveDialog.OverwritePrompt = $true
        $documents = [Environment]::GetFolderPath('MyDocuments')
        if ($documents) { $saveDialog.InitialDirectory = $documents }
        $shown = $saveDialog.ShowDialog()
        if ([string]$shown -eq 'OK' -or ($shown -is [bool] -and $shown)) { return $saveDialog.FileName }
        return $null
    } finally { if ($saveDialog -is [System.IDisposable]) { $saveDialog.Dispose() } }
}

function Save-GuiToolOutput {
    <# .SYNOPSIS
        Saves the result of a tool as a text file the user picks. Returns the path, or $null.
    #>
    param ([Parameter(Mandatory=$true)]$Tool, [string[]]$Lines = @())
    $name = '{0}_{1}' -f ($Tool.Title -replace '[^A-Za-z0-9]+', ''), (Get-Date -Format 'yyyyMMdd_HHmmss')
    $path = Show-GuiSaveFileDialog -Title "Save the $($Tool.Title.ToLowerInvariant()) result" -FileName $name -Filter 'Text file (*.txt)|*.txt|All files (*.*)|*.*'
    if (-not $path) { return $null }
    try {
        [System.IO.File]::WriteAllLines($path, $Lines, (New-Object System.Text.UTF8Encoding($true)))
        Set-GuiStatus -Message "Result saved to $path"
        return $path
    } catch {
        [void](Show-GuiMessage -Icon Error -Title 'Not saved' -Message "The result could not be saved: $($_.Exception.Message)")
        return $null
    }
}

function Invoke-GuiExportAdapters {
    <# .SYNOPSIS
        Saves the settings of all adapters as a CSV or JSON file the user picks (see Export-AdapterReport).
    #>
    # Read first: with no adapters there is nothing to ask a file name for.
    $exportRows = @(Invoke-GuiRunner -ScriptBlock { Get-GuiAdapterSnapshot } | Where-Object { $_ })
    if (-not $exportRows.Count) {
        [void](Show-GuiMessage -Icon Warning -Title 'Nothing to export' -Message 'Windows reports no network adapters, so there is nothing to export.')
        return
    }
    $path = Show-GuiSaveFileDialog -Title 'Export adapters' -FileName ('NetworkAdapters_{0}' -f (Get-Date -Format 'yyyyMMdd_HHmmss')) `
        -Filter 'CSV file, for Excel (*.csv)|*.csv|JSON file (*.json)|*.json'
    if (-not $path) { return }
    $format = if ([System.IO.Path]::GetExtension($path) -ieq '.json') { 'Json' } else { 'Csv' }
    Set-GuiStatus -Message 'Exporting the adapters' -DurationMs 0
    try {
        $count = Invoke-GuiRunner -ArgumentList @($exportRows, $path, $format) -ScriptBlock {
            param($Rows, $Path, $Format) Export-AdapterReport -Rows $Rows -Path $Path -Format $Format } | Select-Object -Last 1
    } catch {
        Set-GuiStatus -Message 'The adapters were not exported.'
        [void](Show-GuiMessage -Icon Error -Title 'Export failed' -Message "The adapters could not be exported: $($_.Exception.Message)")
        return
    }
    Set-GuiStatus -Message "$count adapter(s) exported."
    $answer = Show-GuiMessage -Title 'Adapters exported' -Buttons YesNo -YesText 'Show the file' -NoText 'Close' `
        -Message "$count adapter(s) were saved, with full addresses, to:`n$path"
    if ($answer -eq 'Yes') { Start-Process -FilePath 'explorer.exe' -ArgumentList "/select,`"$path`"" }
}

function Get-GuiDnsPresetItems {
    <# .SYNOPSIS
        The entries of a "Fill in public DNS servers" list: a first line to choose, then each
        service with its first server for that IP version. Pure function.
    #>
    param ([ValidateSet('IPv4', 'IPv6')][string]$Family = 'IPv4')
    return @(@('Choose a service') + @(Get-DnsServerPresets | ForEach-Object { $servers = if ($Family -eq 'IPv6') { $_.IPv6 } else { $_.IPv4 }; "$($_.Name) ($(@($servers)[0]))" }))
}

function Get-GuiDnsPresetServers {
    <# .SYNOPSIS
        The two servers of the service at an index of Get-GuiDnsPresetItems (1 is the first
        service), or $null for the first line. Pure function.
    #>
    param ([int]$Index, [ValidateSet('IPv4', 'IPv6')][string]$Family = 'IPv4')
    $presets = @(Get-DnsServerPresets)
    if ($Index -lt 1 -or $Index -gt $presets.Count) { return $null }
    if ($Family -eq 'IPv6') { return @($presets[$Index - 1].IPv6) }
    return @($presets[$Index - 1].IPv4)
}

function Get-GuiToolMenuText {
    <# .SYNOPSIS
        A tool's menu text: '...' only when it opens a dialog that asks for input first. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Tool)
    if ($Tool.Direct -or $Tool.RunOnOpen) { return $Tool.Title }
    return ($Tool.Title + '...')
}

function Invoke-GuiDirectTool {
    <#
    .SYNOPSIS
        Runs a tool without a dialog: its lines go to Activity, the last one to the status bar.
    #>
    param ([Parameter(Mandatory=$true)]$Tool, $Row)
    $interfaceName = if ($Row) { $Row.Name } else { '' }
    Add-GuiActivity -Text $Tool.Title -Kind 'Heading'
    try {
        $result = Invoke-GuiRunner -CaptureHost -ArgumentList @($Tool.Id, @{}, $interfaceName) -ScriptBlock {
            param($Id, $Values, $InterfaceName) Invoke-GuiTool -Id $Id -Values $Values -InterfaceName $InterfaceName }
        $lines = @($result.Lines)
        if ($lines.Count) {
            Add-GuiActivity -Lines $lines
            Set-GuiStatus -Message ($lines[$lines.Count - 1].Text -replace '^\s*\[[A-Z]+\]\s*', '')
        }
    } catch {
        Add-GuiActivity -Text "[ERROR] $($_.Exception.Message)" -Kind 'Error'
        Set-GuiStatus -Message "$($Tool.Title) failed: $($_.Exception.Message)" -DurationMs 6000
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
    $summary = if ($History.Down.Count -eq 0) { 'Measuring' } else {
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
    $v6Text = if ($ipProfile.IPv6Address) { ", $($ipProfile.IPv6Address)/$(if ($ipProfile.IPv6PrefixLength) { $ipProfile.IPv6PrefixLength } else { '64' })" } else { '' }
    return [pscustomobject]@{
        Name = [string]$ipProfile.Name
        Environment = if ($ipProfile.Environment) { [string]$ipProfile.Environment } else { 'General' }
        AddressText = "$($ipProfile.IPAddress) / $($ipProfile.SubnetMask)$v6Text"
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
    param ([string]$Name, [string]$Environment, [string]$InterfaceName, [Parameter(Mandatory=$true)]$Values, [hashtable]$IPv6Values = @{})
    $request = @{
        Name = $Name.Trim(); Environment = ([string]$Environment).Trim(); Description = ''; InterfaceName = $InterfaceName
        IPAddress = $Values.IPAddress; SubnetMask = $Values.SubnetMask; Gateway = $Values.Gateway
        PrimaryDNS = $Values.PrimaryDNS; SecondaryDNS = $Values.SecondaryDNS
    }
    foreach ($key in $IPv6Values.Keys) { $request[$key] = [string]$IPv6Values[$key] }
    return $request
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
    # Turning the Windows 11 style back on offers PowerShell 7 again when it is missing.
    if ($Changes['FluentStyle'] -eq $true -and $current.PowerShell7Prompt -ne 'Ask') { Set-NetworkPreference -Name PowerShell7Prompt -Value 'Ask' }
    return $restart
}

function Get-GuiIPDialogNote {
    <# .SYNOPSIS
        The note at the bottom of the Configure IP dialog. Pure function apart from the Remote
        Desktop check.
    #>
    param ($Prefill, $Row)
    $note = "Applying replaces the adapter's IPv4 address, gateway and DNS servers. A backup is made first and restored if something fails."
    if ($Prefill -and $Prefill.IPv6Address) {
        $prefix = if ($Prefill.IPv6PrefixLength) { $Prefill.IPv6PrefixLength } else { '64' }
        $note += " This profile also sets the static IPv6 address $($Prefill.IPv6Address)/$prefix."
    }
    if ($Row -and $Row.Kind -eq 'Wi-Fi') { $note += ' ' + (Get-WifiStaticAddressWarning) }
    return $note + (Get-GuiRemoteSessionWarning)
}

function Get-GuiIPv6DialogDefaults {
    <#
    .SYNOPSIS
        The values the IPv6 settings dialog starts with: earlier input when given, otherwise the
        adapter's current IPv6 settings (see Get-IPv6AdapterInfo). Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Info, $Prefill)
    $fields = @('IPAddress', 'PrefixLength', 'Gateway', 'PrimaryDNS', 'SecondaryDNS')
    $result = @{ Mode = 'Automatic'; IPAddress = ''; PrefixLength = '64'; Gateway = ''; PrimaryDNS = ''; SecondaryDNS = '' }
    if ($Prefill) {
        foreach ($field in $fields) {
            $value = if ($Prefill -is [hashtable]) { $Prefill[$field] } elseif ($Prefill.PSObject.Properties[$field]) { $Prefill.$field } else { $null }
            if ($null -ne $value) { $result[$field] = [string]$value }
        }
        $result.Mode = 'Static'
        return $result
    }
    $manual = @($Info.Addresses | Where-Object { $_.PrefixOrigin -eq 'Manual' -and $_.Scope -ne 'Link-local' })
    if ($manual.Count) {
        $result.Mode = 'Static'
        $result.IPAddress = [string]$manual[0].Address
        $result.PrefixLength = [string]$manual[0].PrefixLength
    }
    $result.Gateway = [string]$Info.Gateway
    $dns = @($Info.DnsServers)
    if ($dns.Count) { $result.PrimaryDNS = [string]$dns[0] }
    if ($dns.Count -gt 1) { $result.SecondaryDNS = [string]$dns[1] }
    return $result
}

function Get-GuiIPv6StateText {
    <# .SYNOPSIS
        One line about an adapter's IPv6 state for the IPv6 settings dialog. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Info)
    if (-not $Info.Enabled) { return 'IPv6 is turned off.' }
    $addresses = @($Info.Addresses | Where-Object { $_.Scope -in @('Global', 'Unique local') -and -not $_.Temporary } | ForEach-Object { "$($_.Address)/$($_.PrefixLength)" })
    if (-not $addresses.Count) { return "Now: $($Info.Mode)" }
    return "Now: $($Info.Mode), $($addresses -join ', ')"
}

function Show-GuiIPv6Dialog {
    param ([Parameter(Mandatory=$true)]$Row, [Parameter(Mandatory=$true)]$Info, $Prefill)
    if ($script:GuiFlavor -eq 'Fluent') { return (Show-FluentIPv6Dialog -Row $Row -Info $Info -Prefill $Prefill) }
    return (Show-WinFormsIPv6Dialog -Row $Row -Info $Info -Prefill $Prefill)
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

function Test-GuiAdapterPresent {
    <#
    .SYNOPSIS
        Whether the adapter of a row is still there, checked just before an action on it: a USB,
        VPN or virtual adapter can disappear after the list was read. When it is gone, says so in
        Activity and the status bar and sets $script:GuiAdapterGone, so the window reads the list
        again. When Windows cannot be asked, the action goes ahead and reports its own error.
    #>
    param ($Row)
    if (-not $Row -or -not [string]$Row.Name) {
        Set-GuiStatus -Message 'Select an adapter first.' -DurationMs 4000
        return $false
    }
    try {
        $found = Invoke-GuiRunner -Background -ArgumentList @([string]$Row.Name) -ScriptBlock {
            param($Name) [bool](Get-NetAdapter -Name ([System.Management.Automation.WildcardPattern]::Escape($Name)) -ErrorAction SilentlyContinue) } | Select-Object -Last 1
    } catch {
        Write-LogMessage -Message "Could not check the adapter before an action: $($_.Exception.Message)" -Level "DEBUG"
        return $true
    }
    if ($found) { return $true }
    $script:GuiAdapterGone = $true
    Add-GuiActivity -Text "The adapter '$($Row.Name)' is no longer there: unplugged, turned off in Device Manager or removed. Nothing was changed." -Kind 'Warning'
    Set-GuiStatus -Message "The adapter '$($Row.Name)' is no longer there." -DurationMs 6000
    Write-LogMessage -Message "Action skipped: adapter '$($Row.Name)' is gone" -Level "WARN"
    return $false
}

function Test-GuiAdapterNameUsable {
    <# .SYNOPSIS
        Says why an adapter's settings cannot be changed under its current name, if so. Returns $true when they can.
    #>
    param ([Parameter(Mandatory=$true)]$Row)
    $problem = Get-AdapterNameProblem -Name $Row.Name
    if (-not $problem) { return $true }
    [void](Show-GuiMessage -Icon Warning -Title 'Rename the adapter first' -Message "$problem`n`nRight-click the adapter and choose Rename, or press F2.")
    return $false
}

function Invoke-GuiEnableDhcp {
    <# .SYNOPSIS
        Asks, then switches an adapter to DHCP. Returns $true when it worked.
    #>
    param ([Parameter(Mandatory=$true)]$Row, [switch]$Confirmed)
    $name = $Row.Name
    if (-not (Test-GuiAdapterNameUsable -Row $Row)) { return $false }
    if (-not $Confirmed) {
        $answer = Show-GuiMessage -Title 'Use automatic settings (DHCP)' -Icon Question -Buttons YesNo -DefaultButton Second `
            -YesText 'Use DHCP' -NoText 'Cancel' -Message ("'$name' then gets its IPv4 address, gateway and DNS servers from the network. " +
            "Its current settings are replaced; a backup is made first. Getting an address can take up to 30 seconds." + (Get-GuiRemoteSessionWarning))
        if ($answer -ne 'Yes') { return $false }
    }
    Set-GuiStatus -Message "Switching $name to DHCP" -DurationMs 0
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
        Set-GuiStatus -Message "Checking whether $($values.IPAddress) is in use" -DurationMs 0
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
    Set-GuiStatus -Message "Applying $summary to $name" -DurationMs 0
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
        Saves settings as a profile, asking before it replaces one. With Original (a saved profile),
        the settings replace that profile, also when its name or group changed. Returns $true when saved,
        or with PassThru the saved file's path (or $null).
    #>
    param ([Parameter(Mandatory=$true)][hashtable]$ipProfile, $Original, [switch]$PassThru)
    try {
        $saved = if ($Original) { Save-IPProfileEdit -Original $Original -Settings $ipProfile } else { Save-IPProfile @ipProfile }
        if ($saved.Status -eq 'Exists') {
            $answer = Show-GuiMessage -Title 'Replace profile?' -Icon Question -Buttons YesNo -DefaultButton Second -YesText 'Replace' -NoText 'Keep the old one' `
                -Message "A profile named '$($saved.Name)' in the group '$($saved.Environment)' already exists. Replace it?"
            if ($answer -ne 'Yes') { if ($PassThru) { return $null }; return $false }
            $saved = if ($Original) { Save-IPProfileEdit -Original $Original -Settings $ipProfile -Replace } else { Save-IPProfile @ipProfile -Replace }
        }
        if ($saved.Status -eq 'NameConflict') {
            [void](Show-GuiMessage -Icon Warning -Title 'Profile not saved' -Message 'Another profile already uses this file name. Choose a different name or group.')
            if ($PassThru) { return $null }
            return $false
        }
        Add-GuiActivity -Text "Profile saved: $($saved.Name) ($($saved.Environment))" -Kind 'Success'
        if ($PassThru) { return [string]$saved.Path }
        return $true
    } catch {
        [void](Show-GuiMessage -Icon Error -Title 'Profile not saved' -Message "The profile could not be saved: $($_.Exception.Message)")
        if ($PassThru) { return $null }
        return $false
    }
}

function Test-GuiProfileInput {
    <#
    .SYNOPSIS
        Checks a profile in the profile editor: a name, and settings as Test-GuiStaticInput checks
        them. Returns Errors, Values, IsValid and Request (the Save-IPProfile parameters when valid).
        Pure function apart from the validators.
    #>
    param ([string]$Name, [string]$Environment, [string]$IPAddress, [string]$SubnetMask, [string]$Gateway, [string]$PrimaryDNS, [string]$SecondaryDNS,
        [string]$IPv6Address, [string]$IPv6PrefixLength, [string]$IPv6Gateway, [string]$IPv6PrimaryDNS, [string]$IPv6SecondaryDNS)
    $check = Test-GuiStaticInput -IPAddress $IPAddress -SubnetMask $SubnetMask -Gateway $Gateway -PrimaryDNS $PrimaryDNS -SecondaryDNS $SecondaryDNS
    $v6Check = Test-ProfileIPv6Input -IPv6Address $IPv6Address -IPv6PrefixLength $IPv6PrefixLength -IPv6Gateway $IPv6Gateway -IPv6PrimaryDNS $IPv6PrimaryDNS -IPv6SecondaryDNS $IPv6SecondaryDNS
    $errors = [ordered]@{}
    if ([string]::IsNullOrWhiteSpace($Name)) { $errors.ProfileName = 'Enter a name for the profile.' }
    foreach ($field in $check.Errors.Keys) { $errors[$field] = $check.Errors[$field] }
    foreach ($field in $v6Check.Errors.Keys) { $errors[$field] = $v6Check.Errors[$field] }
    $valid = $errors.Count -eq 0
    $request = if ($valid) { New-GuiProfileRequest -Name $Name -Environment $Environment -Values $check.Values -IPv6Values $v6Check.Values } else { $null }
    return [pscustomobject]@{ Errors = $errors; Values = $check.Values; IsValid = $valid; Request = $request }
}

function Get-GuiProfileEditorDefaults {
    <#
    .SYNOPSIS
        What the profile editor starts with: the profile's values, or for a new profile the
        adapter's current settings and a name made from them. Pure function.
    #>
    param ($IPProfile, $Row)
    $profileV6Fields = @('IPv6Address', 'IPv6PrefixLength', 'IPv6Gateway', 'IPv6PrimaryDNS', 'IPv6SecondaryDNS')
    if ($IPProfile) {
        $values = Get-GuiIPDialogDefaults -Row ([pscustomobject]@{}) -Prefill $IPProfile
        $values.Name = [string]$IPProfile.Name
        $values.Environment = if ([string]$IPProfile.Environment -eq 'General') { '' } else { [string]$IPProfile.Environment }
        foreach ($field in $profileV6Fields) { $values[$field] = if ($IPProfile.PSObject.Properties[$field] -or $IPProfile -is [hashtable]) { [string]$IPProfile.$field } else { '' } }
        return $values
    }
    if ($Row) {
        $values = Get-GuiIPDialogDefaults -Row $Row
        $values.Name = "$($Row.Name) $($values.IPAddress)".Trim()
    } else {
        $values = @{ IPAddress = ''; SubnetMask = '255.255.255.0'; Gateway = ''; PrimaryDNS = ''; SecondaryDNS = ''; Name = '' }
    }
    $values.Environment = ''
    foreach ($field in $profileV6Fields) { $values[$field] = '' }
    return $values
}

function Get-GuiAdapterChoiceLabel {
    <# .SYNOPSIS
        An adapter as an entry in an adapter list: its name and what it shows now. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Row)
    $summary = if ($Row.State -eq 'Up' -and $Row.Mode) { "$($Row.Mode), $($Row.Summary)" } else { [string]$Row.Summary }
    if (-not $summary) { return [string]$Row.Name }
    return "$($Row.Name)  -  $summary"
}

function Show-GuiProfileEditor {
    <# .SYNOPSIS
        The profile editor of the current window. Returns the Save-IPProfile parameters, or $null.
    #>
    param ($IPProfile, $Row, $Values, $Owner)
    $initial = if ($Values) { $Values } else { Get-GuiProfileEditorDefaults -IPProfile $IPProfile -Row $Row }
    $title = if ($IPProfile) { "Edit profile '$($IPProfile.Name)'" } else { 'New profile' }
    if ($script:GuiFlavor -eq 'Fluent') { return (Show-FluentProfileEditor -Title $title -Values $initial -Owner $Owner) }
    return (Show-WinFormsProfileEditor -Title $title -Values $initial -Owner $Owner)
}

function Invoke-GuiEditProfile {
    <#
    .SYNOPSIS
        Edits a saved profile, or makes a new one when IPProfile is not given. Opens the editor
        again with the typed values when saving is declined or refused. Returns the saved file's
        path, or $null when nothing was saved.
    #>
    param ($IPProfile, $Row, $Owner)
    $values = $null
    while ($true) {
        $request = Show-GuiProfileEditor -IPProfile $IPProfile -Row $Row -Values $values -Owner $Owner
        if (-not $request) { return $null }
        $path = Save-GuiProfile -IPProfile $request -Original $IPProfile -PassThru
        if ($path) { return $path }
        $values = @{}
        foreach ($key in @('Name', 'Environment', 'IPAddress', 'SubnetMask', 'Gateway', 'PrimaryDNS', 'SecondaryDNS',
                'IPv6Address', 'IPv6PrefixLength', 'IPv6Gateway', 'IPv6PrimaryDNS', 'IPv6SecondaryDNS')) { $values[$key] = [string]$request[$key] }
    }
}

function Invoke-GuiProfiles {
    <#
    .SYNOPSIS
        The IP profiles window, then Configure IP for the chosen profile on the chosen adapter.
        Returns $null when no profile was chosen, otherwise $true when settings were changed.
    #>
    param ([object[]]$Rows = @(), $Selected, [string]$Theme)
    $adapters = @($Rows | Where-Object { $_ })
    $choice = if ($script:GuiFlavor -eq 'Fluent') { Show-FluentProfilesDialog -Rows $adapters -Selected $Selected }
        else { Show-WinFormsProfilesDialog -Rows $adapters -Selected $Selected -Theme $Theme }
    if (-not $choice) { return $null }
    $target = @($adapters | Where-Object { $_.Name -eq $choice.AdapterName } | Select-Object -First 1)
    if (-not $target.Count) {
        [void](Show-GuiMessage -Icon Warning -Title 'Adapter not found' -Message "The adapter '$($choice.AdapterName)' is no longer there. Refresh and try again.")
        return $false
    }
    return (Invoke-GuiConfigureAdapter -Row $target[0] -Prefill $choice.Profile)
}

function Invoke-GuiConfigureAdapter {
    <#
    .SYNOPSIS
        The Configure IP flow: the settings dialog, then DHCP or static settings. Returns $true
        when something was changed.
    #>
    param ([Parameter(Mandatory=$true)]$Row, $Prefill)
    if (-not (Test-GuiAdapterNameUsable -Row $Row)) { return $false }
    $initial = $Prefill
    # The profile whose IPv6 part goes with the static settings: the one Configure IP was opened
    # with, or the one last chosen in the dialog's profile list.
    $v6Profile = $Prefill
    while ($true) {
        $choice = Show-GuiIPDialog -Row $Row -Prefill $initial
        if (-not $choice) { return $false }
        if ($choice.SaveProfile) { [void](Save-GuiProfile -IPProfile $choice.SaveProfile) }
        if ($choice.Mode -eq 'IPv6') { return (Invoke-GuiIPv6Settings -Row $Row) }
        if ($choice.Mode -eq 'DHCP') { return (Invoke-GuiEnableDhcp -Row $Row -Confirmed) }
        if ($choice.PSObject.Properties['Profile'] -and $choice.Profile) { $v6Profile = $choice.Profile }
        $outcome = Invoke-GuiApplyStatic -Row $Row -Check $choice.Check
        if ($outcome -eq 'Applied' -and $v6Profile -and $v6Profile.IPv6Address) {
            # A profile with IPv6 sets that too, once IPv4 worked.
            $v6 = Test-IPv6StaticInput -IPAddress $v6Profile.IPv6Address -PrefixLength $v6Profile.IPv6PrefixLength -Gateway $v6Profile.IPv6Gateway `
                -PrimaryDNS $v6Profile.IPv6PrimaryDNS -SecondaryDNS $v6Profile.IPv6SecondaryDNS
            if ($v6.IsValid) { [void](Invoke-GuiIPv6Change -Row $Row -Action Static -Values $v6.Values) }
            else { [void](Show-GuiMessage -Icon Warning -Title 'IPv6 not applied' -Message ("The profile's IPv6 settings are not valid: " + (@($v6.Errors.Values) -join ' '))) }
            return $true
        }
        if ($outcome -ne 'Back') { return ($outcome -eq 'Applied') }
        $initial = $choice.Check.Values
    }
}

function Invoke-GuiIPv6Change {
    <#
    .SYNOPSIS
        Runs one IPv6 change on the runner and reports it. Action is Static (with Values),
        Automatic, On or Off. Returns $true when it worked.
    #>
    param ([Parameter(Mandatory=$true)]$Row, [ValidateSet('Static', 'Automatic', 'On', 'Off')][string]$Action, $Values)
    $name = $Row.Name
    $text = switch ($Action) {
        'Static' { @("Applying static IPv6 $($Values.IPAddress)/$($Values.PrefixLength) to $name", "$name now uses $($Values.IPAddress)/$($Values.PrefixLength).") }
        'Automatic' { @("Switching IPv6 on $name to automatic", "$name gets its IPv6 settings from the network.") }
        'On' { @("Turning IPv6 on for $name", "IPv6 is on for $name.") }
        default { @("Turning IPv6 off for $name", "IPv6 is off for $name.") }
    }
    Set-GuiStatus -Message "$($text[0])" -DurationMs 0
    Add-GuiActivity -Text $text[0] -Kind 'Heading'
    $settings = if ($Values) { @($Values.IPAddress, [string]$Values.PrefixLength, $Values.Gateway, $Values.PrimaryDNS, $Values.SecondaryDNS) } else { @('', '', '', '', '') }
    $result = Invoke-GuiRunner -OnLines { param($Lines) Add-GuiActivity -Lines $Lines } -ArgumentList (@($name, $Action) + $settings) -ScriptBlock {
        param($Name, $Action, $Address, $Prefix, $Gateway, $Primary, $Secondary)
        switch ($Action) {
            'Static' { Set-StaticIPv6 -InterfaceName $Name -IPAddress $Address -PrefixLength $Prefix -Gateway $Gateway -PrimaryDNS $Primary -SecondaryDNS $Secondary -AcceptWarnings -Confirm:$false }
            'Automatic' { Set-IPv6Automatic -InterfaceName $Name -Confirm:$false }
            'On' { Set-IPv6Enabled -InterfaceName $Name -Enabled $true -Confirm:$false }
            default { Set-IPv6Enabled -InterfaceName $Name -Enabled $false -Confirm:$false }
        }
    }
    if (Get-GuiLastResult -Output $result.Output) {
        Set-GuiStatus -Message $text[1]
        return $true
    }
    Set-GuiStatus -Message "The IPv6 settings of $name were not changed."
    [void](Show-GuiMessage -Icon Error -Title 'IPv6 not changed' -Message ("The IPv6 settings of '$name' could not be changed. " +
        "The script tried to restore the previous settings.`n`n" + (Get-GuiFailureText -Lines $result.Lines)))
    return $false
}

function Invoke-GuiIPv6Settings {
    <#
    .SYNOPSIS
        The IPv6 settings flow: reads the adapter's IPv6 state, shows the dialog, confirms, then
        applies static or automatic IPv6, or turns IPv6 on or off. Returns $true when something
        was changed.
    #>
    param ([Parameter(Mandatory=$true)]$Row)
    $name = $Row.Name
    if (-not (Test-GuiAdapterNameUsable -Row $Row)) { return $false }
    Set-GuiStatus -Message "Reading the IPv6 settings of $name" -DurationMs 0
    $info = @(Invoke-GuiRunner -ArgumentList @([int]$Row.Index) -ScriptBlock { param($Index) Get-IPv6AdapterInfo -InterfaceIndex $Index -Connectivity '' })[0]
    Set-GuiStatus -Message ''
    if (-not $info) { return $false }
    if (-not $info.Enabled) {
        $answer = Show-GuiMessage -Title 'IPv6 settings' -Icon Question -Buttons YesNo -DefaultButton First -YesText 'Turn on' -NoText 'Cancel' `
            -Message "IPv6 is turned off for '$name'. Turn it on? The adapter then gets its IPv6 settings from the network."
        if ($answer -ne 'Yes') { return $false }
        return (Invoke-GuiIPv6Change -Row $Row -Action On)
    }
    $initial = $null
    while ($true) {
        $choice = Show-GuiIPv6Dialog -Row $Row -Info $info -Prefill $initial
        if (-not $choice) { return $false }
        switch ($choice.Mode) {
            'Off' {
                $answer = Show-GuiMessage -Title 'Turn IPv6 off' -Icon Warning -Buttons YesNo -DefaultButton Second -YesText 'Turn off' -NoText 'Cancel' `
                    -Message ("IPv4 keeps working. Microsoft advises against turning IPv6 off: Windows prefers it and some features expect it. " +
                    "Do it only when IPv6 on this network causes problems." + (Get-GuiRemoteSessionWarning))
                if ($answer -ne 'Yes') { return $false }
                return (Invoke-GuiIPv6Change -Row $Row -Action Off)
            }
            'Automatic' { return (Invoke-GuiIPv6Change -Row $Row -Action Automatic) }
            default {
                $back = $false
                foreach ($warning in @($choice.Check.Warnings)) {
                    $answer = Show-GuiMessage -Title 'Check the settings' -Icon Warning -Buttons YesNo -DefaultButton Second `
                        -YesText 'Apply anyway' -NoText 'Go back' -Message "$warning`n`nApply these settings anyway?"
                    if ($answer -ne 'Yes') { $back = $true; break }
                }
                if (-not $back) { return (Invoke-GuiIPv6Change -Row $Row -Action Static -Values $choice.Check.Values) }
                Set-GuiStatus -Message 'Nothing was changed.'
                $initial = $choice.Check.Values
            }
        }
    }
}

function Invoke-GuiRenewLease {
    <#
    .SYNOPSIS
        Renews the DHCP lease of an adapter that uses DHCP, and the DHCPv6 lease when it has an IPv6
        address from a DHCPv6 server. Returns $true when a lease was renewed.
    #>
    param ([Parameter(Mandatory=$true)]$Row)
    $name = $Row.Name
    $leases = @()
    if ($Row.Mode -eq 'DHCP') { $leases += 'IPv4' }
    if ($Row.IPv6FromDhcp) { $leases += 'IPv6' }
    if (-not $leases.Count) {
        [void](Show-GuiMessage -Title 'Renew lease' -Message "'$name' uses static settings. Renewing a lease only applies to adapters that use DHCP or DHCPv6.")
        return $false
    }
    Set-GuiStatus -Message "Renewing the lease of $name" -DurationMs 0
    Add-GuiActivity -Text "Renewing the lease of $name" -Kind 'Heading'
    $renewed = @()
    $failures = @()
    foreach ($family in $leases) {
        $label = if ($family -eq 'IPv6') { 'DHCPv6' } else { 'DHCP' }
        try {
            [void](Invoke-GuiRunner -ArgumentList @($name, $family) -ScriptBlock {
                param($Name, $Family)
                if ($Family -eq 'IPv6') { Invoke-IPv6DhcpRenewal -InterfaceName $Name } else { Invoke-InterfaceDHCPRenewal -InterfaceName $Name } })
            Add-GuiActivity -Text "[OK] $label lease renewed on $name" -Kind 'Success'
            Write-LogMessage -Message "$label lease renewed on $name from the window" -Level "INFO"
            $renewed += $label
        } catch {
            Add-GuiActivity -Text "[FAIL] ${label}: $($_.Exception.Message)" -Kind 'Error'
            $failures += "The $label lease could not be renewed: $($_.Exception.Message)"
        }
    }
    if ($failures.Count) {
        Set-GuiStatus -Message $(if ($renewed.Count) { "The $($renewed -join ' and ') lease of $name was renewed; see Activity." } else { "The lease of $name was not renewed." })
        [void](Show-GuiMessage -Icon Warning -Title 'Lease not renewed' -Message ($failures -join "`n`n"))
    } else {
        Set-GuiStatus -Message "$($renewed -join ' and ') lease renewed on $name."
    }
    return ($renewed.Count -gt 0)
}

function Invoke-GuiConnectivityTest {
    param ([Parameter(Mandatory=$true)]$Row, [switch]$Quick)
    $name = $Row.Name
    Set-GuiStatus -Message "Testing the connection of $name" -DurationMs 0
    Add-GuiActivity -Text "Connection test for $name" -Kind 'Heading'
    # The function prints a title line first (the activity list already has one) and ===== rules,
    # which only make sense in the console.
    $result = Invoke-GuiRunner -ArgumentList @($name, [bool]$Quick) -ScriptBlock {
        param($Name, $QuickTest) Test-NetworkConnectivity -InterfaceName $Name -QuickTest $QuickTest } -OnLines {
        param($Lines) Add-GuiActivity -Lines @($Lines | Where-Object { $_.Text -notlike 'Performing network connectivity test*' -and $_.Text -notmatch '^\s*=+\s*$' }) }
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
    Set-GuiStatus -Message 'Checking for updates' -DurationMs 0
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
    Set-GuiStatus -Message "Installing version $($state.Latest)" -DurationMs 0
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
        Hides the last part of IPv4 addresses (192.168.1.xxx, as in the log), the interface part of
        IPv6 addresses (2001:db8:1:2:xxxx:xxxx:xxxx:xxxx, as in the log) and the device part of MAC
        addresses (00-11-22-xx-xx-xx) in a text. Subnet masks stay readable. Pure function.
    #>
    param ([string]$Text)
    if ([string]::IsNullOrEmpty($Text)) { return $Text }
    # IPv6 first: an IPv4-mapped IPv6 address would otherwise be cut in two.
    $masked = [regex]::Replace($Text, '(?<![0-9A-Za-z:.%])(?=[0-9A-Fa-f:.%]*:)[0-9A-Fa-f:.]+(%[0-9A-Za-z]+)?(?![0-9A-Za-z:.%])', {
        param($match)
        $parsed = $null
        if ($match.Value.Length -lt 3 -or -not [System.Net.IPAddress]::TryParse($match.Value, [ref]$parsed) -or
            $parsed.AddressFamily -ne [System.Net.Sockets.AddressFamily]::InterNetworkV6) { return $match.Value }
        $bytes = $parsed.GetAddressBytes()
        $network = for ($i = 0; $i -lt 8; $i += 2) { '{0:x}' -f (([int]$bytes[$i] -shl 8) -bor [int]$bytes[$i + 1]) }
        return (($network -join ':') + ':xxxx:xxxx:xxxx:xxxx')
    })
    $masked = [regex]::Replace($masked, '(?<![\d.])(\d{1,3}\.\d{1,3}\.\d{1,3}\.)(\d{1,3})(?![\d.])', {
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
        What Copy puts on the clipboard for an adapter: its IPv4 or IPv6 addresses, MAC address or
        name. Pure function.
    #>
    param ([Parameter(Mandatory=$true)]$Row, [ValidateSet('IPv4', 'IPv6', 'MAC', 'Name')][string]$What)
    switch ($What) {
        'IPv4' { return (@($Row.Addresses | ForEach-Object { ($_ -split '/')[0] }) -join [Environment]::NewLine) }
        'IPv6' { return (@($Row.IPv6Addresses | ForEach-Object { ($_ -split '/')[0] }) -join [Environment]::NewLine) }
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
    Set-GuiStatus -Message "Renaming $oldName" -DurationMs 0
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
        'Adapter' = @(@('Ctrl+E', 'Configure IP settings'), @('Ctrl+6', 'IPv6 settings'), @('Ctrl+D', 'Use DHCP (asks first)'), @('Ctrl+R', 'Renew the lease'),
            @('Ctrl+T', 'Test the connection'), @('Ctrl+M', 'Traffic monitor'), @('Ctrl+Shift+C', 'Copy the IPv4 address'), @('F2', 'Rename the adapter'), @('F5', 'Refresh'))
        'Window' = @(@('Ctrl+P', 'IP profiles'), @('Ctrl+K', 'Open the Tools menu'), @('Ctrl+S', 'Export adapters'), @('Ctrl+C', 'Copy the selected Activity lines'),
            @('Ctrl+H', 'Hide or show addresses'), @('Ctrl+,', 'Preferences'), @('Ctrl+L', 'Switch to the console menu'), @('F1', 'Keyboard shortcuts'))
        'IP profiles' = @(@('Enter', 'Apply the profile (shows it first)'), @('Ctrl+N', 'New profile'), @('F2', 'Edit the profile'), @('Delete', 'Delete the profile (asks first)'),
            @('Ctrl+O', 'Open the profiles folder'), @('Esc', 'Close'))
        'Right-click' = @(@('Adapter', 'Commands and copy for that adapter'), @('Details', 'Copy one value or all'), @('Activity', 'Copy lines or clear'))
    }
}

#endregion

#endregion
