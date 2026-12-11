#region Window Host and Preferences

# The window comes in three looks, as in Share Manager:
#   Modern with Windows 11 style - WPF with Fluent theming; needs PowerShell 7.5 or later
#   Modern                       - Windows Forms with visual styles (Explorer look)
#   Classic                      - Windows Forms without visual styles
# The standard (Windows Forms) window runs in Windows PowerShell 5.1, the tested baseline.

function Get-NetworkPreferenceDefaults {
    return [ordered]@{
        PreferredMode = 'Prompt'   # Prompt, GUI or CLI
        Theme = 'Modern'           # Modern or Classic
        FluentStyle = $true        # Windows 11 style for Modern, when PowerShell 7.5+ is available
        AutoRefresh = $true        # The window watches adapters for changes
        HideAddresses = $false     # The window hides the last part of IP and MAC addresses
        UpdateRepository = (Get-NetworkScriptDefaultRepository)   # GitHub owner/repository for updates
    }
}

function Test-NetworkPreferenceValue {
    <#
    .SYNOPSIS
        Whether a value is allowed for a preference. Pure function.
    #>
    param ([Parameter(Mandatory=$true)][string]$Name, $Value)
    switch ($Name) {
        'PreferredMode' { return ($Value -is [string] -and $Value -in @('Prompt', 'GUI', 'CLI')) }
        'Theme' { return ($Value -is [string] -and $Value -in @('Modern', 'Classic')) }
        'FluentStyle' { return ($Value -is [bool]) }
        'AutoRefresh' { return ($Value -is [bool]) }
        'HideAddresses' { return ($Value -is [bool]) }
        'UpdateRepository' { return ($Value -is [string] -and (Test-NetworkScriptRepository -Repository $Value)) }
        default { return $false }
    }
}

function Get-NetworkPreferences {
    <#
    .SYNOPSIS
        Reads the preferences. Missing, unknown or invalid values fall back to the defaults, so a
        damaged file never stops the script.
    #>
    param ([string]$Path = $script:PreferencesPath)
    $result = Get-NetworkPreferenceDefaults
    $stored = $null
    if ($Path -and (Test-Path -LiteralPath $Path)) {
        try { $stored = Get-Content -LiteralPath $Path -Raw -ErrorAction Stop | ConvertFrom-Json -ErrorAction Stop }
        catch { Write-LogMessage -Message "Preferences could not be read; using defaults: $($_.Exception.Message)" -Level "WARN" }
    }
    if ($stored) {
        foreach ($name in @($result.Keys)) {
            $property = $stored.PSObject.Properties[$name]
            if ($property -and (Test-NetworkPreferenceValue -Name $name -Value $property.Value)) { $result[$name] = $property.Value }
        }
    }
    return [pscustomobject]$result
}

function Set-NetworkPreference {
    <#
    .SYNOPSIS
        Changes one preference and saves the file. Throws for an unknown name or invalid value.
    #>
    param (
        [Parameter(Mandatory=$true)][string]$Name,
        [Parameter(Mandatory=$true)]$Value,
        [string]$Path = $script:PreferencesPath
    )
    if (-not (Test-NetworkPreferenceValue -Name $Name -Value $Value)) { throw "Invalid value for preference ${Name}: $Value" }
    $preferences = Get-NetworkPreferences -Path $Path
    $preferences.$Name = $Value
    Write-IPProfileFile -Path $Path -Json ($preferences | ConvertTo-Json)
    Write-LogMessage -Message "Preference $Name set to $Value" -Level "INFO"
}

function Get-FluentRequirement {
    <# .SYNOPSIS
        Minimum versions for the Windows 11 style: WPF ThemeMode ships with .NET 9 (PowerShell 7.5).
    #>
    return [pscustomobject]@{ PowerShell = [version]'7.5.0'; WindowsBuild = 17763 }
}

function Get-WindowsBuildNumber {
    try {
        $value = (Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion' -Name CurrentBuildNumber -ErrorAction Stop).CurrentBuildNumber
        $build = 0
        if ([int]::TryParse([string]$value, [ref]$build) -and $build -gt 0) { return $build }
    } catch {
        Write-LogMessage -Message "Windows build lookup failed: $($_.Exception.Message)" -Level "DEBUG"
    }
    return [Environment]::OSVersion.Version.Build
}

function Get-PowerShellHostPath {
    <# .SYNOPSIS
        The executable of the PowerShell that runs this script.
    #>
    $exe = if ($PSVersionTable.PSEdition -eq 'Core') { 'pwsh.exe' } else { 'powershell.exe' }
    return (Join-Path $PSHOME $exe)
}

function Get-WindowsPowerShellPath {
    <# .SYNOPSIS
        Windows PowerShell 5.1, where the standard window and the console menu run. $null when missing.
    #>
    if ($PSVersionTable.PSEdition -ne 'Core') { return (Get-PowerShellHostPath) }
    $root = if ($env:SystemRoot) { $env:SystemRoot } else { 'C:\Windows' }
    $path = Join-Path $root 'System32\WindowsPowerShell\v1.0\powershell.exe'
    if (Test-Path -LiteralPath $path -PathType Leaf) { return $path }
    return $null
}

function ConvertTo-PowerShellReleaseVersion {
    <# .SYNOPSIS
        Parses a stable pwsh ProductVersion such as '7.5.2 SHA: ...'. Previews return $null. Pure function.
    #>
    param ([string]$ProductVersion)
    if ($ProductVersion -notmatch '^(\d+)\.(\d+)\.(\d+)(?:\s|$)') { return $null }
    return [version]('{0}.{1}.{2}' -f $Matches[1], $Matches[2], $Matches[3])
}

function Get-PowerShell7Installation {
    <# .SYNOPSIS
        Finds the newest stable PowerShell 7 without starting it. Returns Path and Version, or $null.
        Covers MSI installs (Program Files, PATH) and the MSIX package that winget installs.
    #>
    $paths = New-Object System.Collections.Generic.List[string]
    if ($PSVersionTable.PSEdition -eq 'Core') { $paths.Add((Join-Path $PSHOME 'pwsh.exe')) }
    foreach ($root in @($env:ProgramFiles, $env:ProgramW6432)) {
        if ($root) { $paths.Add((Join-Path $root 'PowerShell\7\pwsh.exe')) }
    }
    foreach ($command in @(Get-Command -Name 'pwsh.exe' -CommandType Application -All -ErrorAction SilentlyContinue)) {
        if ($command.Source) { $paths.Add($command.Source) }
    }

    $best = $null
    foreach ($path in @($paths | Select-Object -Unique)) {
        try {
            if ($path -like '*\WindowsApps\*') { continue }
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
            $item = Get-Item -LiteralPath $path -ErrorAction Stop
            if ($item.Length -le 0) { continue }
            $itemVersion = ConvertTo-PowerShellReleaseVersion -ProductVersion ([string]$item.VersionInfo.ProductVersion)
            if (-not $itemVersion -or $itemVersion.Major -lt 7) { continue }
            if (-not $best -or $itemVersion -gt $best.Version) { $best = [pscustomobject]@{ Path = $item.FullName; Version = $itemVersion } }
        } catch {
            Write-LogMessage -Message "Skipped PowerShell candidate: $($_.Exception.Message)" -Level "DEBUG"
        }
    }

    # winget installs PowerShell 7.7+ as an MSIX package. Its app execution alias has no version
    # data, so the version comes from the package name.
    if ($env:LOCALAPPDATA) {
        $alias = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\Microsoft.PowerShell_8wekyb3d8bbwe\pwsh.exe'
        if (-not (Test-Path -LiteralPath $alias)) { $alias = Join-Path $env:LOCALAPPDATA 'Microsoft\WindowsApps\pwsh.exe' }
        if (Test-Path -LiteralPath $alias) {
            try {
                $packages = 'HKCU:\Software\Classes\Local Settings\Software\Microsoft\Windows\CurrentVersion\AppModel\Repository\Packages'
                foreach ($name in @(Get-ChildItem -LiteralPath $packages -ErrorAction Stop | ForEach-Object { $_.PSChildName })) {
                    if ($name -notmatch '^Microsoft\.PowerShell_(\d+)\.(\d+)\.(\d+)\.\d+_[^_]+__8wekyb3d8bbwe$') { continue }
                    $packageVersion = [version]('{0}.{1}.{2}' -f $Matches[1], $Matches[2], $Matches[3])
                    if ($packageVersion.Major -ge 7 -and (-not $best -or $packageVersion -gt $best.Version)) {
                        $best = [pscustomobject]@{ Path = $alias; Version = $packageVersion }
                    }
                }
            } catch {
                Write-LogMessage -Message "Could not read installed packages: $($_.Exception.Message)" -Level "DEBUG"
            }
        }
    }
    return $best
}

function Get-GuiHostPlan {
    <#
    .SYNOPSIS
        Decides where the window runs. Pure function; callers gather the facts.
    .OUTPUTS
        Fluent           - the Windows 11 style window, in this process
        Standard         - the Windows Forms window, in this process
        RelaunchFluent   - start the window in the installed PowerShell 7.5+
        RelaunchStandard - start the window in Windows PowerShell 5.1
    #>
    param (
        [string]$Theme,
        [bool]$FluentStyle,
        [string]$Edition,
        [version]$HostVersion,
        [int]$WindowsBuild,
        $PowerShell7,
        [bool]$HasWindowsPowerShell = $true,
        [switch]$NoHostSwitch
    )
    $requirement = Get-FluentRequirement
    $wantsFluent = $Theme -eq 'Modern' -and $FluentStyle -and $WindowsBuild -ge $requirement.WindowsBuild
    if ($wantsFluent) {
        if ($Edition -eq 'Core' -and $HostVersion -ge $requirement.PowerShell) { return 'Fluent' }
        if (-not $NoHostSwitch -and $PowerShell7 -and [version]$PowerShell7.Version -ge $requirement.PowerShell) { return 'RelaunchFluent' }
    }
    if ($Edition -eq 'Core' -and -not $NoHostSwitch -and $HasWindowsPowerShell) { return 'RelaunchStandard' }
    return 'Standard'
}

function Get-FluentAvailability {
    <#
    .SYNOPSIS
        Whether the Windows 11 style can be used on this PC, and why not. For Preferences.
    #>
    $requirement = Get-FluentRequirement
    if ((Get-WindowsBuildNumber) -lt $requirement.WindowsBuild) {
        return [pscustomobject]@{ Available = $false; Reason = 'The Windows 11 style needs Windows 10 version 1809 or later.' }
    }
    if ($PSVersionTable.PSEdition -eq 'Core' -and $PSVersionTable.PSVersion -ge $requirement.PowerShell) {
        return [pscustomobject]@{ Available = $true; Reason = "Runs in PowerShell $($PSVersionTable.PSVersion)." }
    }
    $pwsh = Get-PowerShell7Installation
    if ($pwsh -and $pwsh.Version -ge $requirement.PowerShell) {
        return [pscustomobject]@{ Available = $true; Reason = "Runs in PowerShell $($pwsh.Version)." }
    }
    $found = if ($pwsh) { " PowerShell $($pwsh.Version) is installed." } else { ' PowerShell 7 is not installed.' }
    return [pscustomobject]@{ Available = $false; Reason = "The Windows 11 style needs PowerShell $($requirement.PowerShell.ToString(2)) or later.$found" }
}

function Get-NetworkScriptLaunchArguments {
    <# .SYNOPSIS
        Command line for starting this script again. Pure function.
    #>
    param (
        [ValidateSet('GUI', 'CLI')][string]$Mode = 'GUI',
        [Parameter(Mandatory=$true)][string]$ScriptPath,
        [switch]$NoHostSwitch,
        [string]$StartupSignal
    )
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass')
    if ($Mode -eq 'GUI') { $arguments += '-STA' }
    $arguments += @('-File', ('"{0}"' -f $ScriptPath), '-StartupMode', $Mode)
    if ($NoHostSwitch) { $arguments += '-NoHostSwitch' }
    if ($StartupSignal -match '^[A-Za-z0-9\\._-]+$') { $arguments += @('-StartupSignal', $StartupSignal) }
    return ($arguments -join ' ')
}

function Start-NetworkScriptProcess {
    <#
    .SYNOPSIS
        Starts this script again. The window starts without a visible console; the console menu gets
        its own console window. Runs elevated because this process is.
    #>
    param (
        [ValidateSet('GUI', 'CLI')][string]$Mode = 'GUI',
        [string]$HostPath = (Get-PowerShellHostPath),
        [switch]$NoHostSwitch,
        [string]$StartupSignal
    )
    $argumentLine = Get-NetworkScriptLaunchArguments -Mode $Mode -ScriptPath $script:ApplicationPath -NoHostSwitch:$NoHostSwitch -StartupSignal $StartupSignal
    Write-LogMessage -Message "Starting the $Mode in $(Split-Path -Leaf $HostPath)" -Level "INFO"
    $windowStyle = if ($Mode -eq 'GUI') { 'Hidden' } else { 'Normal' }
    # PowerShell 7 passes its module folders to child processes; Windows PowerShell must use its own.
    $modulePath = $env:PSModulePath
    $resetModulePath = $PSVersionTable.PSEdition -eq 'Core' -and (Split-Path -Leaf $HostPath) -ieq 'powershell.exe'
    try {
        if ($resetModulePath) { Remove-Item -Path Env:PSModulePath -ErrorAction SilentlyContinue }
        $process = Start-Process -FilePath $HostPath -ArgumentList $argumentLine -WindowStyle $windowStyle -PassThru -ErrorAction Stop
    } finally {
        if ($resetModulePath) { $env:PSModulePath = $modulePath }
    }
    if ($process) { Grant-NetworkForeground -ProcessId $process.Id }
    return $process
}

function Initialize-ConsoleApi {
    if ('NetworkConfigNative' -as [type]) { return $true }
    try {
        Add-Type -ErrorAction Stop -TypeDefinition @"
using System;
using System.Runtime.InteropServices;
public static class NetworkConfigNative {
    [DllImport("kernel32.dll")] public static extern IntPtr GetConsoleWindow();
    [DllImport("kernel32.dll", SetLastError = true)] public static extern uint GetConsoleProcessList(uint[] processList, uint processCount);
    [DllImport("user32.dll")] public static extern bool ShowWindow(IntPtr hWnd, int nCmdShow);
    [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool AllowSetForegroundWindow(int processId);
    [DllImport("user32.dll")] public static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] public static extern bool BringWindowToTop(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsIconic(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr hWnd);
    [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr hWnd, IntPtr processId);
    [DllImport("user32.dll")] public static extern bool AttachThreadInput(uint idAttach, uint idAttachTo, bool fAttach);
    [DllImport("kernel32.dll")] public static extern uint GetCurrentThreadId();
}
"@
        return $true
    } catch {
        Write-LogMessage -Message "Console functions unavailable: $($_.Exception.Message)" -Level "DEBUG"
        return $false
    }
}

function Test-OwnConsole {
    <#
    .SYNOPSIS
        Whether this process is alone in its console window (started by a double-click, the UAC
        prompt or this script). A console shared with the user's own shell is never hidden.
    #>
    if (-not (Initialize-ConsoleApi)) { return $false }
    if ([NetworkConfigNative]::GetConsoleWindow() -eq [IntPtr]::Zero) { return $false }
    $list = New-Object 'uint32[]' 8
    $count = [NetworkConfigNative]::GetConsoleProcessList($list, [uint32]$list.Length)
    return ($count -eq 1)
}

function Set-ConsoleWindowVisible {
    param ([Parameter(Mandatory=$true)][bool]$Visible)
    if (-not (Initialize-ConsoleApi)) { return $false }
    $handle = [NetworkConfigNative]::GetConsoleWindow()
    if ($handle -eq [IntPtr]::Zero) { return $false }
    [void][NetworkConfigNative]::ShowWindow($handle, $(if ($Visible) { 5 } else { 0 }))
    if ($Visible) { [void][NetworkConfigNative]::SetForegroundWindow($handle) }
    return $true
}

function Grant-NetworkForeground {
    <# .SYNOPSIS
        Lets a process this one started bring its window to the front.
    #>
    param ([int]$ProcessId)
    if (Initialize-ConsoleApi) {
        try { [void][NetworkConfigNative]::AllowSetForegroundWindow($ProcessId) } catch { Write-Verbose "Foreground grant failed: $_" }
    }
}

function Get-GuiEnvironment {
    <# .SYNOPSIS
        Facts that decide whether a window can be shown here.
    #>
    $formsError = $null
    try { Add-Type -AssemblyName System.Windows.Forms, System.Drawing -ErrorAction Stop }
    catch { $formsError = $_.Exception.Message }
    return [pscustomobject]@{
        Remote = [bool]$PSSenderInfo
        UserInteractive = [Environment]::UserInteractive
        FormsError = $formsError
    }
}

function Test-GuiAvailability {
    <# .SYNOPSIS
        Whether the window can open here. Returns Available and, when it cannot, a Reason.
    #>
    $environment = Get-GuiEnvironment
    $reason = if ($environment.Remote) { 'this is a remote PowerShell session' }
        elseif (-not $environment.UserInteractive) { 'this session has no desktop (for example SSH or a scheduled task)' }
        elseif ($environment.FormsError) { 'Windows Forms is not installed (for example Server Core)' }
        else { $null }
    return [pscustomobject]@{ Available = -not $reason; Reason = $reason }
}

function Set-GuiVisualStyle {
    <# .SYNOPSIS
        Modern: Windows Forms with visual styles. Classic: the flat, pre-theme look.
    #>
    param ([string]$Theme)
    Add-Type -AssemblyName System.Windows.Forms
    try {
        if ($Theme -eq 'Classic') {
            [System.Windows.Forms.Application]::VisualStyleState = [System.Windows.Forms.VisualStyles.VisualStyleState]::NoneEnabled
        } else {
            [System.Windows.Forms.Application]::EnableVisualStyles()
            [System.Windows.Forms.Application]::VisualStyleState = [System.Windows.Forms.VisualStyles.VisualStyleState]::ClientAndNonClientAreasEnabled
        }
    } catch {
        Write-LogMessage -Message "Could not apply theme '$Theme': $($_.Exception.Message)" -Level "DEBUG"
    }
}

function Test-FluentGuiRuntime {
    <# .SYNOPSIS
        Whether WPF with ThemeMode (Fluent) loads in this process.
    #>
    try {
        if ($PSVersionTable.PSEdition -ne 'Core') { return $false }
        Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase -ErrorAction Stop
        return ($null -ne [System.Windows.Window].GetProperty('ThemeMode'))
    } catch {
        Write-LogMessage -Message "Windows 11 style unavailable: $($_.Exception.Message)" -Level "WARN"
        return $false
    }
}

function Initialize-FluentGuiRuntime {
    Add-Type -AssemblyName PresentationFramework, PresentationCore, WindowsBase, System.Windows.Forms, System.Drawing
    try {
        if (-not [System.Windows.Application]::Current) {
            $app = New-Object System.Windows.Application
            $app.ShutdownMode = [System.Windows.ShutdownMode]::OnExplicitShutdown
        }
        [System.Windows.Application]::Current.ThemeMode = [System.Windows.ThemeMode]::System
    } catch {
        Write-LogMessage -Message "Application-wide Fluent theme unavailable: $($_.Exception.Message)" -Level "DEBUG"
    }
    $script:GuiFlavor = 'Fluent'
}

function Initialize-GuiSession {
    <#
    .SYNOPSIS
        First steps of a window session: the privacy choice (asked in a window when it is missing)
        and housekeeping.
    #>
    Write-StartupStep -Text 'Checking the privacy choice'
    if (-not (Import-GDPRConsent)) {
        Complete-StartupSplash
        $answer = Show-GuiMessage -Title 'Privacy and logging' -Icon Question -Buttons YesNo -DefaultButton Second `
            -YesText 'Turn on logging' -NoText 'No logging' -Message (Get-GuiPrivacySummary)
        Set-LoggingConsent -Enabled ($answer -eq 'Yes')
    }
    if (-not $script:HousekeepingDone) {
        Write-StartupStep -Text 'Removing old logs and backups'
        Invoke-StartupHousekeeping
        $script:HousekeepingDone = $true
    }
    Write-LogMessage -Message "Window opened ($script:GuiFlavor, PowerShell $($PSVersionTable.PSVersion))" -Level "INFO"
}

function Get-GuiPrivacySummary {
    return ("Logging helps troubleshoot network changes. When it is on, this script records its actions, errors, " +
        "adapter names and IP settings with the last part of every IP address hidden (192.168.1.xxx).`n`n" +
        "Logs, profiles and backups stay on this PC in $script:AppDataDir. Profiles and backups keep full IP settings " +
        "so they can be applied or restored.`n`n" +
        "Only two actions contact the internet, and only when you choose them: the MAC vendor lookup sends the first " +
        "six digits of a MAC address to api.macvendors.com, and the update check reads the latest release from GitHub.`n`n" +
        "The script works the same without logging. You can change this choice and delete your data at any time under Privacy.")
}

function Read-StartupMode {
    <#
    .SYNOPSIS
        Asks in the console: GUI or CLI. Returns GUI or CLI. A fixed choice is set under Preferences.
    #>
    $availability = Test-GuiAvailability
    if (-not $availability.Available) { return 'CLI' }
    Write-Host ""
    Write-Host "  Network Configuration $script:ScriptVersion" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  [1] GUI   a window with your adapters" -ForegroundColor White
    Write-Host "  [2] CLI   the menu in this console" -ForegroundColor White
    Write-Host ""
    $choice = (Read-Host "  Choose (Enter = 1)").Trim()
    if ($choice -eq '2' -or $choice -eq 'CLI') { return 'CLI' }
    return 'GUI'
}

function Start-GuiMode {
    <#
    .SYNOPSIS
        Opens the window. Returns Closed, SwitchToCli (show the console menu in this process),
        Relaunched (another process shows the window) or Unavailable.
    #>
    param ([switch]$NoHostSwitch)
    $availability = Test-GuiAvailability
    if (-not $availability.Available) {
        Write-Host "  The window is not available: $($availability.Reason). The console menu opens instead." -ForegroundColor Yellow
        Write-LogMessage -Message "Window not available ($($availability.Reason)); using the console menu" -Level "WARN"
        return 'Unavailable'
    }

    if (Test-NetworkFirstRun) {
        # The setup chooses the look, so it runs before the choice of PowerShell, in this one.
        Set-GuiVisualStyle -Theme 'Modern'
        $script:GuiFlavor = 'WinForms'
        if (-not (Show-WinFormsFirstRunDialog)) {
            Write-LogMessage -Message 'First launch setup cancelled' -Level "INFO"
            return 'Closed'
        }
    }
    # A process started by another one shows that one's startup window until its window is ready.
    if (-not $script:StartupSignalName) { Start-StartupSplash }

    # In a process started by another one, the first step also says that this one is running.
    Write-StartupStep -Text $(if ($script:StartupSignalName) { "PowerShell $($PSVersionTable.PSVersion) is running; reading preferences" } else { 'Reading preferences' })
    $preferences = Get-NetworkPreferences
    $windowsPowerShell = Get-WindowsPowerShellPath
    $pwsh = $null
    if ($preferences.Theme -eq 'Modern' -and $preferences.FluentStyle) {
        $needed = (Get-FluentRequirement).PowerShell
        Write-StartupStep -Text "Looking for PowerShell $($needed.Major).$($needed.Minor) or later"
        $pwsh = Get-PowerShell7Installation
    }
    $plan = Get-GuiHostPlan -Theme $preferences.Theme -FluentStyle $preferences.FluentStyle -Edition $PSVersionTable.PSEdition `
        -HostVersion $PSVersionTable.PSVersion -WindowsBuild (Get-WindowsBuildNumber) -PowerShell7 $pwsh `
        -HasWindowsPowerShell ([bool]$windowsPowerShell) -NoHostSwitch:$NoHostSwitch
    Write-LogMessage -Message "Window host plan: $plan" -Level "DEBUG"
    if ($plan -eq 'RelaunchFluent' -or $plan -eq 'RelaunchStandard') {
        $hostPath = if ($plan -eq 'RelaunchFluent') { $pwsh.Path } else { $windowsPowerShell }
        $stepText = if ($plan -eq 'RelaunchFluent') { "Starting PowerShell $($pwsh.Version) for the Windows 11 style" } else { 'Starting Windows PowerShell 5.1 for the standard window' }
        Write-Host "  $stepText" -ForegroundColor Cyan
        Write-StartupStep -Text $stepText
        # The startup window stays until the new process shows its window (or 30 seconds pass).
        $signal = $null
        $signalName = 'Local\NetworkConfiguration-' + [guid]::NewGuid().ToString('N')
        try { $signal = New-Object System.Threading.EventWaitHandle($false, [System.Threading.EventResetMode]::ManualReset, $signalName) }
        catch { Write-LogMessage -Message "Startup signal unavailable: $($_.Exception.Message)" -Level "DEBUG" }
        $process = Start-NetworkScriptProcess -Mode GUI -HostPath $hostPath -NoHostSwitch -StartupSignal $(if ($signal) { $signalName } else { '' })
        if ($signal) {
            # Meanwhile the startup window shows the steps of the new process too.
            $statusPath = Get-StartupStatusPath -SignalName $signalName
            $deadline = (Get-Date).AddSeconds(30)
            while ($process -and -not $process.HasExited -and (Get-Date) -lt $deadline -and -not $signal.WaitOne(100)) {
                [void](Show-StartupChildSteps -Path $statusPath)
            }
            $signal.Dispose()
            Remove-Item -LiteralPath $statusPath -Force -ErrorAction SilentlyContinue
        }
        Complete-StartupStep
        Stop-StartupSplash
        return 'Relaunched'
    }

    # A console window of our own is hidden while the window is open. Windows Terminal keeps its
    # tab when asked to hide, so open the window in a new hidden process instead.
    $ownConsole = Test-OwnConsole
    if ($ownConsole -and $env:WT_SESSION) {
        Stop-StartupSplash
        $null = Start-NetworkScriptProcess -Mode GUI -NoHostSwitch
        return 'Relaunched'
    }
    $consoleHidden = $ownConsole -and (Set-ConsoleWindowVisible -Visible $false)

    $result = 'Closed'
    try {
        if ($plan -eq 'Fluent') { Write-StartupStep -Text 'Loading WPF and the Windows 11 theme' }
        $fluent = $plan -eq 'Fluent' -and (Test-FluentGuiRuntime)
        if ($fluent) { Initialize-FluentGuiRuntime }
        else {
            Write-StartupStep -Text 'Loading Windows Forms'
            Set-GuiVisualStyle -Theme $preferences.Theme
            $script:GuiFlavor = 'WinForms'
        }
        Initialize-GuiSession
        Write-StartupStep -Text 'Loading the script in the background runner'
        Start-GuiRunner
        $result = $null
        if ($fluent) { $result = Show-FluentGUI }
        if ($null -eq $result) {
            if ($fluent) {
                Write-LogMessage -Message 'The Windows 11 style window could not load; using the standard window' -Level "WARN"
                $script:GuiFlavor = 'WinForms'
            }
            $result = Show-WinFormsGUI -Theme $preferences.Theme
        }
    } catch {
        Write-LogMessage -Message "The window failed: $($_.Exception.Message)" -Level "ERROR"
        Complete-StartupSplash
        try {
            [void](Show-GuiMessage -Icon Error -Title 'Network Configuration' -Message ("The window could not open:`n`n$($_.Exception.Message)`n`n" +
                "You can still use the console menu: start the script with -StartupMode CLI."))
        } catch { Write-Host "The window could not open: $($_.Exception.Message)" -ForegroundColor Red }
        $result = 'Closed'
    } finally {
        # The main window closes it when shown; this covers errors and early exits.
        Complete-StartupSplash
        Stop-GuiRunner
    }

    if ($result -eq 'Restart') {
        $null = Start-NetworkScriptProcess -Mode GUI
        return 'Relaunched'
    }
    if ($result -eq 'SwitchToCli') {
        # The console menu is written for Windows PowerShell 5.1.
        if ($PSVersionTable.PSEdition -eq 'Core' -and $windowsPowerShell) {
            $null = Start-NetworkScriptProcess -Mode CLI -HostPath $windowsPowerShell
            return 'Relaunched'
        }
        if ($consoleHidden) { [void](Set-ConsoleWindowVisible -Visible $true) }
        return 'SwitchToCli'
    }
    return 'Closed'
}

function Open-NetworkDocumentation {
    <# .SYNOPSIS
        Opens the online documentation. Returns $false when no browser took it.
    #>
    param ([string]$Page = '')
    try {
        Start-Process -FilePath ($script:DocumentationUrl + $Page) -ErrorAction Stop
        return $true
    } catch {
        Write-LogMessage -Message "Could not open the documentation: $($_.Exception.Message)" -Level "WARN"
        return $false
    }
}

#endregion

#region Startup window, desktop shortcut and first launch

function Set-GuiForeground {
    <# .SYNOPSIS
        Brings a window to the front, so the user does not have to find it on the taskbar. When
        Windows refuses (another app has the focus), joins that app's input queue for a moment,
        which Windows accepts.

        A process started hidden (the desktop shortcut, or the elevated copy for -StartupMode GUI)
        can have Windows hide the first window it shows; on a first launch that is the setup. A
        window that is still hidden is shown here.
    #>
    param ([Parameter(Mandatory=$true)][IntPtr]$Handle)
    if ($Handle -eq [IntPtr]::Zero -or -not (Initialize-ConsoleApi)) { return $false }
    try {
        if ([NetworkConfigNative]::IsIconic($Handle)) { [void][NetworkConfigNative]::ShowWindow($Handle, 9) }
        elseif (-not [NetworkConfigNative]::IsWindowVisible($Handle)) { [void][NetworkConfigNative]::ShowWindow($Handle, 5) }
        if ([NetworkConfigNative]::SetForegroundWindow($Handle) -and [NetworkConfigNative]::GetForegroundWindow() -eq $Handle) { return $true }
        $foreground = [NetworkConfigNative]::GetForegroundWindow()
        $foregroundThread = [NetworkConfigNative]::GetWindowThreadProcessId($foreground, [IntPtr]::Zero)
        $thisThread = [NetworkConfigNative]::GetCurrentThreadId()
        $attached = $false
        if ($foregroundThread -ne 0 -and $foregroundThread -ne $thisThread) {
            $attached = [NetworkConfigNative]::AttachThreadInput($thisThread, $foregroundThread, $true)
        }
        try {
            [void][NetworkConfigNative]::BringWindowToTop($Handle)
            [void][NetworkConfigNative]::SetForegroundWindow($Handle)
        } finally {
            if ($attached) { [void][NetworkConfigNative]::AttachThreadInput($thisThread, $foregroundThread, $false) }
        }
        return ([NetworkConfigNative]::GetForegroundWindow() -eq $Handle)
    } catch {
        Write-LogMessage -Message "Could not bring the window to the front: $($_.Exception.Message)" -Level "DEBUG"
        return $false
    }
}

function Get-StartupSplashSource {
    <# .SYNOPSIS
        C# for the startup window. It draws and animates on its own thread without running
        PowerShell, so it keeps moving while PowerShell loads the window, and ends with the process.
        It lists the startup steps: those done with a check mark and their time, the current one
        with a spinner and the time it has taken so far.
    #>
    return @'
using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.Drawing.Drawing2D;
using System.Globalization;
using System.Threading;
using System.Windows.Forms;

public sealed class NetworkConfigSplash
{
    private readonly IDictionary sync;
    private readonly bool dark;
    private readonly Color accent;
    private readonly ManualResetEvent closed = new ManualResetEvent(false);

    // sync is shared with PowerShell. Status: the current step; StatusStarted: when it started
    // (UTC ticks); Steps: the steps done, as "text<tab>start<tab>milliseconds"; Version: the
    // script version; Close set to true closes the window.
    public NetworkConfigSplash(IDictionary sync, bool dark, int accentRgb)
    {
        this.sync = sync;
        this.dark = dark;
        this.accent = Color.FromArgb(255, (accentRgb >> 16) & 255, (accentRgb >> 8) & 255, accentRgb & 255);
    }

    public void Start()
    {
        Thread thread = new Thread(Run);
        thread.IsBackground = true;
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
    }

    public bool WaitClosed(int timeoutMilliseconds) { return closed.WaitOne(timeoutMilliseconds); }

    internal bool CloseRequested { get { object value = sync["Close"]; return value is bool && (bool)value; } }

    internal string Status { get { return Convert.ToString(sync["Status"]); } }

    internal string Version { get { return Convert.ToString(sync["Version"]); } }

    internal long StatusStarted
    {
        get
        {
            try { return Convert.ToInt64(sync["StatusStarted"], CultureInfo.InvariantCulture); }
            catch (Exception) { return 0; }
        }
    }

    internal List<string[]> Steps
    {
        get
        {
            List<string[]> steps = new List<string[]>();
            IEnumerable values = sync["Steps"] as IEnumerable;
            if (values == null || values is string) { return steps; }
            foreach (object value in values)
            {
                string text = Convert.ToString(value);
                if (!string.IsNullOrEmpty(text)) { steps.Add(text.Split('\t')); }
            }
            return steps;
        }
    }

    private void Run()
    {
        try
        {
            if (!CloseRequested)
            {
                using (SplashForm form = new SplashForm(this, dark, accent)) { Application.Run(form); }
            }
        }
        catch (Exception exception)
        {
            // The startup window is a courtesy: it never stops the script. The reason goes to the log.
            sync["Error"] = exception.Message;
        }
        finally
        {
            closed.Set();
        }
    }

    private sealed class SplashForm : Form
    {
        private const int MaxRows = 8;
        private readonly NetworkConfigSplash owner;
        private readonly Color textColor;
        private readonly Color mutedColor;
        private readonly Color trackColor;
        private readonly Color borderColor;
        private readonly Color accentColor;
        private readonly Font titleFont = new Font("Segoe UI Semibold", 15F);
        private readonly Font textFont = new Font("Segoe UI", 9.5F);
        private readonly Font currentFont = new Font("Segoe UI Semibold", 9.5F);
        private readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
        private int position;

        public SplashForm(NetworkConfigSplash owner, bool dark, Color accent)
        {
            this.owner = owner;
            SetStyle(ControlStyles.AllPaintingInWmPaint | ControlStyles.OptimizedDoubleBuffer | ControlStyles.UserPaint, true);
            Text = "Network Configuration";
            FormBorderStyle = FormBorderStyle.None;
            StartPosition = FormStartPosition.CenterScreen;
            AutoScaleDimensions = new SizeF(96F, 96F);
            AutoScaleMode = AutoScaleMode.Dpi;
            ClientSize = new Size(480, 312);
            ShowInTaskbar = true;
            Icon = SystemIcons.Application;
            BackColor = dark ? Color.FromArgb(32, 32, 32) : Color.FromArgb(243, 243, 243);
            textColor = dark ? Color.White : Color.FromArgb(27, 27, 27);
            mutedColor = dark ? Color.FromArgb(200, 200, 200) : Color.FromArgb(96, 96, 96);
            trackColor = dark ? Color.FromArgb(64, 64, 64) : Color.FromArgb(218, 218, 218);
            borderColor = dark ? Color.FromArgb(60, 60, 60) : Color.FromArgb(205, 205, 205);
            accentColor = accent;
            timer.Interval = 16;
            timer.Tick += OnTick;
            Shown += delegate { timer.Start(); };
        }

        private void OnTick(object sender, EventArgs e)
        {
            if (owner.CloseRequested)
            {
                timer.Stop();
                Close();
                return;
            }
            position += Math.Max(3, ClientSize.Width / 90);
            Invalidate();
        }

        private float GetScale(Graphics graphics)
        {
            // DeviceDpi needs .NET Framework 4.7; older Windows PowerShell 5.1 setups use the drawing DPI.
            System.Reflection.PropertyInfo property = typeof(Control).GetProperty("DeviceDpi");
            if (property != null)
            {
                object value = property.GetValue(this, null);
                if (value is int && (int)value > 0) { return (int)value / 96F; }
            }
            return graphics.DpiX / 96F;
        }

        private static string FormatSeconds(double milliseconds)
        {
            double value = Math.Max(0, milliseconds);
            if (value < 1000) { return Math.Round(value).ToString("0", CultureInfo.InvariantCulture) + " ms"; }
            return (value / 1000.0).ToString("0.0", CultureInfo.InvariantCulture) + " s";
        }

        protected override void OnPaint(PaintEventArgs e)
        {
            Graphics g = e.Graphics;
            float scale = GetScale(g);
            int width = ClientSize.Width;
            int height = ClientSize.Height;
            int left = (int)(24 * scale);
            int right = width - left;
            using (Pen border = new Pen(borderColor)) { g.DrawRectangle(border, 0, 0, width - 1, height - 1); }
            TextRenderer.DrawText(g, "Network Configuration", titleFont, new Point(left, (int)(20 * scale)), textColor, TextFormatFlags.NoPadding);
            string version = owner.Version;
            if (!string.IsNullOrEmpty(version))
            {
                Rectangle versionBox = new Rectangle(left, (int)(20 * scale), right - left, (int)(28 * scale));
                TextRenderer.DrawText(g, "Version " + version, textFont, versionBox, mutedColor, TextFormatFlags.NoPadding | TextFormatFlags.Right | TextFormatFlags.Bottom);
            }

            // The steps: the last few done, then the current one.
            List<string[]> steps = owner.Steps;
            string status = owner.Status;
            bool hasCurrent = !string.IsNullOrEmpty(status);
            int total = steps.Count + (hasCurrent ? 1 : 0);
            int first = Math.Max(0, total - MaxRows);
            int rowHeight = (int)(26 * scale);
            int top = (int)(62 * scale);
            int textLeft = left + (int)(24 * scale);
            int timeWidth = (int)(64 * scale);
            g.SmoothingMode = SmoothingMode.AntiAlias;
            int row = 0;
            for (int i = first; i < steps.Count; i++)
            {
                string[] parts = steps[i];
                int y = top + row * rowHeight;
                DrawCheck(g, left, y, rowHeight, scale);
                TextRenderer.DrawText(g, parts[0], textFont, new Rectangle(textLeft, y, right - textLeft - timeWidth, rowHeight), mutedColor,
                    TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine);
                double milliseconds;
                if (parts.Length >= 3 && double.TryParse(parts[2], NumberStyles.Float, CultureInfo.InvariantCulture, out milliseconds))
                {
                    TextRenderer.DrawText(g, FormatSeconds(milliseconds), textFont, new Rectangle(right - timeWidth, y, timeWidth, rowHeight), mutedColor,
                        TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter | TextFormatFlags.Right);
                }
                row++;
            }
            if (hasCurrent)
            {
                int y = top + row * rowHeight;
                DrawSpinner(g, left, y, rowHeight, scale);
                TextRenderer.DrawText(g, status, currentFont, new Rectangle(textLeft, y, right - textLeft - timeWidth, rowHeight), textColor,
                    TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter | TextFormatFlags.EndEllipsis | TextFormatFlags.SingleLine);
                long started = owner.StatusStarted;
                if (started > 0)
                {
                    double elapsed = (DateTime.UtcNow.Ticks - started) / 10000.0;
                    TextRenderer.DrawText(g, FormatSeconds(elapsed), textFont, new Rectangle(right - timeWidth, y, timeWidth, rowHeight), textColor,
                        TextFormatFlags.NoPadding | TextFormatFlags.VerticalCenter | TextFormatFlags.Right);
                }
            }
            g.SmoothingMode = SmoothingMode.None;

            // An indeterminate bar: a segment that slides along a thin track.
            int barY = height - (int)(22 * scale);
            int barWidth = right - left;
            int barHeight = Math.Max(2, (int)(3 * scale));
            using (SolidBrush track = new SolidBrush(trackColor)) { g.FillRectangle(track, left, barY, barWidth, barHeight); }
            int segment = (int)(barWidth * 0.3);
            int x = left - segment + (position % (barWidth + segment));
            g.SetClip(new Rectangle(left, barY, barWidth, barHeight));
            using (SolidBrush fill = new SolidBrush(accentColor)) { g.FillRectangle(fill, x, barY, segment, barHeight); }
            g.ResetClip();
        }

        private void DrawCheck(Graphics g, int x, int y, int rowHeight, float scale)
        {
            float middle = y + rowHeight / 2F;
            using (Pen pen = new Pen(accentColor, Math.Max(1.5F, 2F * scale)))
            {
                pen.StartCap = LineCap.Round;
                pen.EndCap = LineCap.Round;
                pen.LineJoin = LineJoin.Round;
                g.DrawLines(pen, new PointF[] {
                    new PointF(x + 2 * scale, middle),
                    new PointF(x + 6 * scale, middle + 4 * scale),
                    new PointF(x + 13 * scale, middle - 4 * scale) });
            }
        }

        private void DrawSpinner(Graphics g, int x, int y, int rowHeight, float scale)
        {
            float size = 12 * scale;
            RectangleF box = new RectangleF(x + 1 * scale, y + (rowHeight - size) / 2F, size, size);
            float thickness = Math.Max(1.5F, 2F * scale);
            using (Pen track = new Pen(trackColor, thickness)) { g.DrawEllipse(track, box); }
            using (Pen arc = new Pen(accentColor, thickness))
            {
                arc.StartCap = LineCap.Round;
                arc.EndCap = LineCap.Round;
                g.DrawArc(arc, box, (position * 2) % 360, 100);
            }
        }

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                timer.Dispose();
                titleFont.Dispose();
                textFont.Dispose();
                currentFont.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
'@
}

function Start-StartupSplash {
    <# .SYNOPSIS
        Shows the startup window while the window loads: each step (Write-StartupStep) as it
        happens, with its time. Complete-StartupSplash closes it. Where Add-Type is not allowed
        there is no startup window; the script works the same.
    #>
    if ($script:StartupSplash) { return }
    # Compiling the window takes a moment; another thread does it, so this one keeps loading.
    $starter = {
        param($sync, $source)
        if (-not ('NetworkConfigSplash' -as [type])) {
            Add-Type -AssemblyName System.Windows.Forms, System.Drawing
            $references = if ($PSVersionTable.PSEdition -eq 'Core') {
                # The Windows Forms of PowerShell 7 spans several files; take them from its own folder.
                @(Get-ChildItem -Path $PSHOME -Filter '*.dll' | Where-Object { $_.Name -match '^System\.(Windows\.Forms|Drawing|Private\.Windows|ComponentModel)' } | ForEach-Object { $_.FullName }) +
                    @('System.Threading', 'System.Threading.Thread', 'System.Collections', 'System.Collections.NonGeneric')
            } else {
                @('System.Windows.Forms', 'System.Drawing')
            }
            Add-Type -TypeDefinition $source -ReferencedAssemblies $references -ErrorAction Stop
        }
        # Follow the Windows app mode and accent color, as the Windows 11 style does.
        $dark = $false
        try { $dark = (Get-ItemPropertyValue -Path 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize' -Name 'AppsUseLightTheme') -eq 0 } catch { $dark = $false }
        $accent = 0x0067C0
        try {
            $abgr = [int64](Get-ItemPropertyValue -Path 'HKCU:\Software\Microsoft\Windows\DWM' -Name 'AccentColor')
            $accent = [int]((($abgr -band 255) -shl 16) -bor ((($abgr -shr 8) -band 255) -shl 8) -bor (($abgr -shr 16) -band 255))
        } catch { $accent = 0x0067C0 }
        $splash = New-Object NetworkConfigSplash -ArgumentList $sync, $dark, $accent
        if (-not $sync.Close) {
            $splash.Start()
            $sync.Window = $splash
        }
    }
    try {
        $sync = [hashtable]::Synchronized(@{ Status = ''; StatusStarted = [long]0; Steps = [string[]]@(); Version = [string]$script:ScriptVersion; Close = $false; Window = $null })
        $runspace = [runspacefactory]::CreateRunspace()
        $runspace.Open()
        $shell = [powershell]::Create()
        $shell.Runspace = $runspace
        [void]$shell.AddScript($starter.ToString()).AddArgument($sync).AddArgument((Get-StartupSplashSource))
        $script:StartupSplash = @{ Sync = $sync; Shell = $shell; Runspace = $runspace; Async = $shell.BeginInvoke() }
        Publish-StartupSteps
    } catch {
        Write-LogMessage -Message "Startup window unavailable: $($_.Exception.Message)" -Level "DEBUG"
        $script:StartupSplash = $null
    }
}

function Get-StartupStatusPath {
    <# .SYNOPSIS
        The file in which a process started by another one reports its startup steps, named after
        the startup signal. $null without one.
    #>
    param ([string]$SignalName)
    if (-not $SignalName) { return $null }
    return (Join-Path ([System.IO.Path]::GetTempPath()) (($SignalName -replace '^Local\\', '') + '.status'))
}

function Write-StartupStep {
    <#
    .SYNOPSIS
        Starts a startup step. The startup window shows it with a spinner and its time so far, and
        the steps before it with a check mark and the time each took; the log records each time.
        A process started by another one writes its steps to a file whose startup window shows them.
    #>
    param ([Parameter(Mandatory=$true)][string]$Text)
    $now = [DateTime]::UtcNow.Ticks
    Complete-StartupStep -Now $now
    $script:StartupCurrentStep = @{ Text = $Text; Started = $now }
    if (-not $script:StartupFirstTicks) { $script:StartupFirstTicks = $now }
    Publish-StartupSteps
}

function Complete-StartupStep {
    <# .SYNOPSIS
        Ends the current startup step and logs its time.
    #>
    param ([long]$Now = [DateTime]::UtcNow.Ticks)
    $current = $script:StartupCurrentStep
    if (-not $current) { return }
    $script:StartupCurrentStep = $null
    $milliseconds = [long][Math]::Max(0, ($Now - $current.Started) / 10000)
    if (-not $script:StartupDoneSteps) { $script:StartupDoneSteps = New-Object System.Collections.Generic.List[string] }
    $script:StartupDoneSteps.Add(('{0}{1}{2}{1}{3}' -f $current.Text, "`t", $current.Started, $milliseconds))
    Write-LogMessage -Message "Startup: $($current.Text) ($milliseconds ms)" -Level "DEBUG"
}

function Get-StartupStepLines {
    <# .SYNOPSIS
        The startup steps as lines: those done as text, start (UTC ticks) and milliseconds, the
        current one as text and start, all separated by tabs.
    #>
    $lines = @()
    if ($script:StartupDoneSteps) { $lines += $script:StartupDoneSteps.ToArray() }
    if ($script:StartupCurrentStep) { $lines += ('{0}{1}{2}' -f $script:StartupCurrentStep.Text, "`t", $script:StartupCurrentStep.Started) }
    return [string[]]$lines
}

function ConvertFrom-StartupStepLines {
    <# .SYNOPSIS
        Reads lines of Get-StartupStepLines: Done (lines of the steps done) and Current (Text and
        Started), or $null without steps. Pure function.
    #>
    param ([string[]]$Lines = @())
    $done = @()
    $current = $null
    foreach ($line in $Lines) {
        $parts = ([string]$line).Split("`t")
        $started = [long]0
        if ($parts.Count -lt 2 -or -not $parts[0] -or -not [long]::TryParse($parts[1], [ref]$started)) { continue }
        if ($parts.Count -ge 3) { $done += [string]$line } else { $current = @{ Text = $parts[0]; Started = $started } }
    }
    if (-not $done.Count -and -not $current) { return $null }
    return @{ Done = [string[]]$done; Current = $current }
}

function Publish-StartupSteps {
    <# .SYNOPSIS
        Shows the startup steps in this process's startup window, and writes them to the status
        file when another process started this one.
    #>
    param ([string[]]$ExtraDone = @(), $Current = $script:StartupCurrentStep)
    if ($script:StartupSplash) {
        $sync = $script:StartupSplash.Sync
        $own = @(Get-StartupStepLines | Where-Object { ([string]$_).Split("`t").Count -ge 3 })
        $sync.Steps = [string[]]@($own + $ExtraDone)
        if ($Current) { $sync.StatusStarted = [long]$Current.Started; $sync.Status = [string]$Current.Text }
        else { $sync.Status = '' }
    }
    $path = Get-StartupStatusPath -SignalName $script:StartupSignalName
    if ($path) {
        try { [System.IO.File]::WriteAllLines($path, (Get-StartupStepLines)) }
        catch { Write-LogMessage -Message "Startup status not written: $($_.Exception.Message)" -Level "DEBUG" }
    }
}

function Show-StartupChildSteps {
    <#
    .SYNOPSIS
        Shows the steps of the process this one started (from its status file) after this
        process's own. This process's current step, starting it, ends when that one's first step
        begins. Returns $true when there were steps.
    #>
    param ([string]$Path)
    if (-not $Path -or -not (Test-Path -LiteralPath $Path)) { return $false }
    $lines = @()
    try { $lines = [System.IO.File]::ReadAllLines($Path) } catch { return $false }
    $child = ConvertFrom-StartupStepLines -Lines $lines
    if (-not $child) { return $false }
    if ($script:StartupCurrentStep) {
        $firstLine = if ($child.Done.Count) { $child.Done[0] } else { $null }
        $firstStart = if ($firstLine) { [long]($firstLine.Split("`t")[1]) } else { [long]$child.Current.Started }
        Complete-StartupStep -Now ([Math]::Max($firstStart, $script:StartupCurrentStep.Started))
    }
    Publish-StartupSteps -ExtraDone $child.Done -Current $child.Current
    return $true
}

function Stop-StartupSplash {
    if (-not $script:StartupSplash) { return }
    $splash = $script:StartupSplash
    $script:StartupSplash = $null
    $splash.Sync.Close = $true
    try {
        # The starter finishes once the window runs (or could not be made); then the window closes itself.
        if ($splash.Async.AsyncWaitHandle.WaitOne(5000)) {
            if ($splash.Shell.HadErrors -and $splash.Shell.Streams.Error.Count) {
                Write-LogMessage -Message "Startup window unavailable: $($splash.Shell.Streams.Error[0])" -Level "DEBUG"
            }
            $splash.Shell.Dispose()
            $splash.Runspace.Dispose()
        }
        if ($splash.Sync.Window -and -not $splash.Sync.Window.WaitClosed(3000)) {
            Write-LogMessage -Message 'Startup window did not close in time' -Level "DEBUG"
        }
        if ($splash.Sync.Error) { Write-LogMessage -Message "Startup window failed: $($splash.Sync.Error)" -Level "DEBUG" }
    } catch {
        Write-LogMessage -Message "Startup window cleanup failed: $($_.Exception.Message)" -Level "DEBUG"
    }
}

function Complete-StartupSplash {
    <# .SYNOPSIS
        The window is ready: closes this process's startup window, and tells the process that started
        this one (when it moved to another PowerShell) to close its startup window too.
    #>
    Complete-StartupStep
    if ($script:StartupFirstTicks) {
        $total = [long](([DateTime]::UtcNow.Ticks - $script:StartupFirstTicks) / 10000)
        Write-LogMessage -Message "Startup finished in $total ms" -Level "DEBUG"
        $script:StartupFirstTicks = $null
    }
    Stop-StartupSplash
    if ($script:StartupSignalName) {
        $name = $script:StartupSignalName
        $script:StartupSignalName = $null
        try {
            $signal = [System.Threading.EventWaitHandle]::OpenExisting($name)
            [void]$signal.Set()
            $signal.Dispose()
        } catch {
            Write-LogMessage -Message "Startup signal unavailable: $($_.Exception.Message)" -Level "DEBUG"
        }
    }
}

function Get-DesktopShortcutPath {
    return (Join-Path ([Environment]::GetFolderPath('Desktop')) 'Network Configuration.lnk')
}

function Test-HeadlessShortcutSupported {
    <# .SYNOPSIS
        Whether the desktop shortcut can start the script without a console window: conhost --headless
        needs Windows 10 version 2004 (build 19041) or later.
    #>
    return ((Get-WindowsBuildNumber) -ge 19041 -and (Test-Path -LiteralPath (Join-Path $env:SystemRoot 'System32\conhost.exe')))
}

function Get-DesktopShortcutStatus {
    <# .SYNOPSIS
        Missing, Current (opens this copy), Outdated (opens this copy with a console window where it
        could start without one), Other (opens another copy that exists), Broken (its script is gone)
        or Unreadable.
    #>
    param ([string]$ShortcutPath = (Get-DesktopShortcutPath), [string]$ScriptPath = $script:ApplicationPath)
    if (-not (Test-Path -LiteralPath $ShortcutPath)) { return 'Missing' }
    try {
        $shell = New-Object -ComObject WScript.Shell
        $link = $shell.CreateShortcut($ShortcutPath)
        $arguments = [string]$link.Arguments
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
        $target = if ($arguments -match '-File\s+"([^"]+)"') { $Matches[1] } elseif ($arguments -match '-File\s+(\S+)') { $Matches[1] } else { $null }
        if (-not $target -or -not (Test-Path -LiteralPath $target)) { return 'Broken' }
        if ($ScriptPath -and [string]::Equals([IO.Path]::GetFullPath($target), [IO.Path]::GetFullPath($ScriptPath), [StringComparison]::OrdinalIgnoreCase)) {
            if ($arguments -notmatch '(^|\s)-NoConsole(\s|$)' -and (Test-HeadlessShortcutSupported)) { return 'Outdated' }
            return 'Current'
        }
        return 'Other'
    } catch {
        Write-LogMessage -Message "Could not read the desktop shortcut: $($_.Exception.Message)" -Level "DEBUG"
        return 'Unreadable'
    }
}

function Set-DesktopShortcut {
    <# .SYNOPSIS
        Creates or replaces the desktop shortcut so it opens this copy in Windows PowerShell, which
        every supported system has. Where Windows allows it, the shortcut starts through
        conhost --headless with -NoConsole, so no console window shows before the window. The script
        asks for administrator rights itself. Returns $true on success.
    #>
    param ([string]$ShortcutPath = (Get-DesktopShortcutPath), [string]$ScriptPath = $script:ApplicationPath)
    try {
        $hostPath = Get-WindowsPowerShellPath
        if (-not $hostPath) { $hostPath = Get-PowerShellHostPath }
        $shell = New-Object -ComObject WScript.Shell
        $link = $shell.CreateShortcut($ShortcutPath)
        # No startup mode: the shortcut follows the Preferences setting.
        $arguments = '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $ScriptPath
        if (Test-HeadlessShortcutSupported) {
            $link.TargetPath = Join-Path $env:SystemRoot 'System32\conhost.exe'
            $link.Arguments = '--headless "{0}" {1} -NoConsole' -f $hostPath, $arguments
        } else {
            $link.TargetPath = $hostPath
            $link.Arguments = $arguments
        }
        $link.WorkingDirectory = Split-Path -Parent $ScriptPath
        $link.IconLocation = (Join-Path $env:SystemRoot 'System32\shell32.dll') + ',17'
        $link.Description = 'Network Configuration - view and change network adapter settings'
        $link.Save()
        [void][Runtime.InteropServices.Marshal]::ReleaseComObject($shell)
        Write-LogMessage -Message 'Desktop shortcut saved' -Level "INFO"
        return $true
    } catch {
        Write-LogMessage -Message "Could not save the desktop shortcut: $($_.Exception.Message)" -Level "WARN"
        return $false
    }
}

function Remove-DesktopShortcut {
    param ([string]$ShortcutPath = (Get-DesktopShortcutPath))
    try {
        if (Test-Path -LiteralPath $ShortcutPath) { Remove-Item -LiteralPath $ShortcutPath -Force -ErrorAction Stop }
        Write-LogMessage -Message 'Desktop shortcut removed' -Level "INFO"
        return $true
    } catch {
        Write-LogMessage -Message "Could not remove the desktop shortcut: $($_.Exception.Message)" -Level "WARN"
        return $false
    }
}

function Start-NetworkConsoleWindow {
    <# .SYNOPSIS
        Starts the script again in a visible console window, for the console menu or the startup
        question, when this process has none (the desktop shortcut starts it without one).
    #>
    param ([ValidateSet('', 'CLI')][string]$StartupMode = '')
    $argumentLine = '-NoProfile -ExecutionPolicy Bypass -File "{0}"' -f $script:ApplicationPath
    if ($StartupMode) { $argumentLine += " -StartupMode $StartupMode" }
    Write-LogMessage -Message 'Opening a console window for the console menu' -Level "INFO"
    try {
        Start-Process -FilePath 'cmd.exe' -ArgumentList ('/c start "Network Configuration" "{0}" {1}' -f (Get-PowerShellHostPath), $argumentLine) -WindowStyle Hidden -ErrorAction Stop
    } catch {
        Write-LogMessage -Message "Could not open a console window: $($_.Exception.Message)" -Level "ERROR"
    }
}

function Get-DesktopShortcutAction {
    <# .SYNOPSIS
        What the shortcut command offers for a shortcut state: Label (menu text), Action (Create,
        Update or Remove) and Done (the message afterwards). Pure function.
    #>
    param ([string]$State)
    switch ($State) {
        'Current' { return [pscustomobject]@{ Label = 'Remove desktop shortcut'; Action = 'Remove'; Done = 'Desktop shortcut removed.' } }
        'Missing' { return [pscustomobject]@{ Label = 'Add desktop shortcut'; Action = 'Create'; Done = 'Desktop shortcut added.' } }
        'Outdated' { return [pscustomobject]@{ Label = 'Update desktop shortcut'; Action = 'Update'; Done = 'Desktop shortcut updated. It starts without a console window now.' } }
        default { return [pscustomobject]@{ Label = 'Update desktop shortcut'; Action = 'Update'; Done = 'Desktop shortcut updated. It opens this copy now.' } }
    }
}

function Invoke-DesktopShortcutAction {
    <# .SYNOPSIS
        Runs the shortcut command for the current state. Returns the message for the user.
    #>
    $action = Get-DesktopShortcutAction -State (Get-DesktopShortcutStatus)
    $ok = if ($action.Action -eq 'Remove') { Remove-DesktopShortcut } else { Set-DesktopShortcut }
    if ($ok) { return $action.Done }
    return 'The desktop shortcut could not be changed. The log has the details.'
}

function Test-NetworkFirstRun {
    <# .SYNOPSIS
        A first launch: no logging choice and no preferences saved yet. Users of earlier versions
        have a logging choice, so they do not see the first launch setup.
    #>
    return (-not (Test-Path -LiteralPath $script:ConsentPath) -and -not (Test-Path -LiteralPath $script:PreferencesPath))
}

function Get-FirstRunAdapterChoices {
    <# .SYNOPSIS
        Adapters for the first launch setup, connected ones first. Name and Text for each.
    #>
    $adapters = @(Get-NetAdapter -ErrorAction SilentlyContinue | Where-Object { $_.Status -ne 'Disabled' } |
        Sort-Object @{ Expression = { $_.Status -ne 'Up' } }, Name)
    foreach ($adapter in $adapters) {
        $state = if ($adapter.Status -eq 'Up') { 'connected' } else { 'not connected' }
        [pscustomobject]@{ Name = $adapter.Name; Text = "$($adapter.Name)  ($state, $($adapter.InterfaceDescription))" }
    }
}

function Save-FirstRunChoices {
    <# .SYNOPSIS
        Saves the first launch choices. Returns notes for anything that could not be saved.
    #>
    param (
        [Parameter(Mandatory=$true)][bool]$Logging,
        [ValidateSet('Prompt', 'GUI', 'CLI')][string]$PreferredMode = 'Prompt',
        [ValidateSet('Modern', 'Classic')][string]$Theme = 'Modern',
        [bool]$FluentStyle = $true,
        [string]$InterfaceName,
        [bool]$DesktopShortcut = $false
    )
    $notes = @()
    Set-LoggingConsent -Enabled $Logging
    try {
        Set-NetworkPreference -Name PreferredMode -Value $PreferredMode
        Set-NetworkPreference -Name Theme -Value $Theme
        Set-NetworkPreference -Name FluentStyle -Value $FluentStyle
    } catch { $notes += "The preferences could not be saved: $($_.Exception.Message)" }
    if ($InterfaceName) { Save-SelectedInterface -InterfaceName $InterfaceName }
    if ($DesktopShortcut -and -not (Set-DesktopShortcut)) { $notes += 'The desktop shortcut could not be added.' }
    Write-LogMessage -Message "First launch setup finished (start: $PreferredMode, look: $Theme)" -Level "INFO"
    return $notes
}

function Invoke-FirstRunConsole {
    <# .SYNOPSIS
        The first launch setup in the console.
    #>
    Write-Host ""
    Write-Host "  Welcome to Network Configuration $script:ScriptVersion" -ForegroundColor Cyan
    Write-Host "  First a few choices. You can change all of them later." -ForegroundColor Gray
    Write-Host ""
    Write-Host "  1/4  Logging" -ForegroundColor White
    Write-Host "       Records actions and errors, with IP addresses partly hidden (192.168.1.xxx)." -ForegroundColor Gray
    Write-Host "       Stays on this PC. Nothing goes online unless you ask (vendor lookup, update check)." -ForegroundColor Gray
    Write-Host "       Change it or read more later under P (Privacy)." -ForegroundColor DarkGray
    $logging = Read-YesNo -Prompt "       Keep a log on this PC?" -Default $false
    Write-Host ""
    Write-Host "  2/4  When the script starts" -ForegroundColor White
    Write-Host "       [1] Ask: GUI or CLI   [2] Always the GUI   [3] Always the CLI" -ForegroundColor Gray
    $answer = (Read-Host "       Choose 1, 2 or 3 (Enter = 1)").Trim()
    $mode = switch ($answer) { '2' { 'GUI' } '3' { 'CLI' } default { 'Prompt' } }
    Write-Host ""
    Write-Host "  3/4  Adapter to start with" -ForegroundColor White
    $choices = @(Get-FirstRunAdapterChoices)
    $interfaceName = $null
    if ($choices.Count) {
        for ($i = 0; $i -lt $choices.Count; $i++) { Write-Host ("       [{0}] {1}" -f ($i + 1), $choices[$i].Text) -ForegroundColor Gray }
        $answer = (Read-Host "       Number (Enter = 1)").Trim()
        $number = 1
        if ($answer -and (-not [int]::TryParse($answer, [ref]$number) -or $number -lt 1 -or $number -gt $choices.Count)) { $number = 1 }
        $interfaceName = $choices[$number - 1].Name
    } else {
        Write-Host "       No adapters found. Choose one later with option 6." -ForegroundColor Yellow
    }
    Write-Host ""
    Write-Host "  4/4  Desktop shortcut" -ForegroundColor White
    $shortcut = Read-YesNo -Prompt "       Add a shortcut to the desktop?" -Default $false
    $notes = @(Save-FirstRunChoices -Logging $logging -PreferredMode $mode -InterfaceName $interfaceName -DesktopShortcut $shortcut)
    foreach ($note in $notes) { Write-Host "  [WARN] $note" -ForegroundColor Yellow }
    Write-Host ""
    Write-Host "  [OK] All set." -ForegroundColor Green
}

#endregion
