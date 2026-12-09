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
        [switch]$NoHostSwitch
    )
    $arguments = @('-NoProfile', '-ExecutionPolicy', 'Bypass')
    if ($Mode -eq 'GUI') { $arguments += '-STA' }
    $arguments += @('-File', ('"{0}"' -f $ScriptPath), '-StartupMode', $Mode)
    if ($NoHostSwitch) { $arguments += '-NoHostSwitch' }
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
        [switch]$NoHostSwitch
    )
    $argumentLine = Get-NetworkScriptLaunchArguments -Mode $Mode -ScriptPath $script:ApplicationPath -NoHostSwitch:$NoHostSwitch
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
    if (-not (Import-GDPRConsent)) {
        $answer = Show-GuiMessage -Title 'Privacy and logging' -Icon Question -Buttons YesNo -DefaultButton Second `
            -YesText 'Turn on logging' -NoText 'No logging' -Message (Get-GuiPrivacySummary)
        Set-LoggingConsent -Enabled ($answer -eq 'Yes')
    }
    if (-not $script:HousekeepingDone) {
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
        Asks in the console whether to open the window or the console menu, and whether to
        remember it. Returns GUI or CLI.
    #>
    $availability = Test-GuiAvailability
    if (-not $availability.Available) { return 'CLI' }
    Write-Host ""
    Write-Host "  Network Configuration $script:ScriptVersion" -ForegroundColor Cyan
    Write-Host ""
    Write-Host "  [1] Open the window" -ForegroundColor White
    Write-Host "  [2] Use the console menu" -ForegroundColor White
    Write-Host "  [3] Always open the window" -ForegroundColor Gray
    Write-Host "  [4] Always use the console menu" -ForegroundColor Gray
    Write-Host ""
    Write-Host "  You can change this later under Preferences in the window." -ForegroundColor DarkGray
    $choice = (Read-Host "  Choice (default 1)").Trim()
    $mode = if ($choice -in @('2', '4')) { 'CLI' } else { 'GUI' }
    if ($choice -in @('3', '4')) {
        try { Set-NetworkPreference -Name PreferredMode -Value $mode }
        catch { Write-Host "  The choice could not be saved: $($_.Exception.Message)" -ForegroundColor Yellow }
    }
    return $mode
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

    $preferences = Get-NetworkPreferences
    $windowsPowerShell = Get-WindowsPowerShellPath
    $pwsh = if ($preferences.Theme -eq 'Modern' -and $preferences.FluentStyle) { Get-PowerShell7Installation } else { $null }
    $plan = Get-GuiHostPlan -Theme $preferences.Theme -FluentStyle $preferences.FluentStyle -Edition $PSVersionTable.PSEdition `
        -HostVersion $PSVersionTable.PSVersion -WindowsBuild (Get-WindowsBuildNumber) -PowerShell7 $pwsh `
        -HasWindowsPowerShell ([bool]$windowsPowerShell) -NoHostSwitch:$NoHostSwitch
    Write-LogMessage -Message "Window host plan: $plan" -Level "DEBUG"
    if ($plan -eq 'RelaunchFluent' -or $plan -eq 'RelaunchStandard') {
        $hostPath = if ($plan -eq 'RelaunchFluent') { $pwsh.Path } else { $windowsPowerShell }
        Write-Host "  Opening the window..." -ForegroundColor Cyan
        $null = Start-NetworkScriptProcess -Mode GUI -HostPath $hostPath -NoHostSwitch
        return 'Relaunched'
    }

    # A console window of our own is hidden while the window is open. Windows Terminal keeps its
    # tab when asked to hide, so open the window in a new hidden process instead.
    $ownConsole = Test-OwnConsole
    if ($ownConsole -and $env:WT_SESSION) {
        $null = Start-NetworkScriptProcess -Mode GUI -NoHostSwitch
        return 'Relaunched'
    }
    $consoleHidden = $ownConsole -and (Set-ConsoleWindowVisible -Visible $false)

    $result = 'Closed'
    try {
        $fluent = $plan -eq 'Fluent' -and (Test-FluentGuiRuntime)
        if ($fluent) { Initialize-FluentGuiRuntime }
        else {
            Set-GuiVisualStyle -Theme $preferences.Theme
            $script:GuiFlavor = 'WinForms'
        }
        Initialize-GuiSession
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
        try {
            [void](Show-GuiMessage -Icon Error -Title 'Network Configuration' -Message ("The window could not open:`n`n$($_.Exception.Message)`n`n" +
                "You can still use the console menu: start the script with -StartupMode CLI."))
        } catch { Write-Host "The window could not open: $($_.Exception.Message)" -ForegroundColor Red }
        $result = 'Closed'
    } finally {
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
