#region Main menu

function Write-MenuOption {
    param (
        [Parameter(Mandatory=$true)]
        [string]$Key,

        [Parameter(Mandatory=$true)]
        [string]$Label,

        [string]$Color = "Cyan",

        [int]$Width = 26
    )

    $text = $Label
    if ($text.Length -gt $Width) {
        $text = $text.Substring(0, $Width - 1)
    }

    Write-Host "  [" -NoNewline -ForegroundColor DarkGray
    Write-Host $Key.ToUpper() -NoNewline -ForegroundColor $Color
    Write-Host "] " -NoNewline -ForegroundColor DarkGray
    Write-Host $text.PadRight($Width) -NoNewline -ForegroundColor Gray
}

function Write-MenuSection {
    param (
        [Parameter(Mandatory=$true)]
        [string]$Title,

        [Parameter(Mandatory=$true)]
        [object[]]$Rows
    )

    Write-Host ""
    Write-Host "  $Title" -ForegroundColor DarkCyan
    Write-Host "  $("." * $Title.Length)" -ForegroundColor DarkGray

    foreach ($row in $Rows) {
        foreach ($item in $row) {
            Write-MenuOption -Key $item.Key -Label $item.Label -Color $item.Color
        }
        Write-Host ""
    }
}

function Show-MainMenu {
    param (
        [string]$InterfaceName
    )

    $statusInfo = Get-InterfaceStatus -InterfaceName $InterfaceName
    $adapterText = if ($InterfaceName) { $InterfaceName } else { "No adapter selected" }
    $adapterColor = if ($InterfaceName) { "Cyan" } else { "Yellow" }
    $logText = if ($script:LoggingConsent) { "Logging on" } else { "Logging off" }
    $logColor = if ($script:LoggingConsent) { "Green" } else { "Yellow" }

    Write-Host ""
    Write-Host "  ========================================================================" -ForegroundColor DarkCyan
    Write-Host "  NETWORK CONFIGURATION" -NoNewline -ForegroundColor White
    Write-Host "  v$script:ScriptVersion" -ForegroundColor DarkGray
    Write-Host "  ========================================================================" -ForegroundColor DarkCyan
    Write-Host "  Adapter: " -NoNewline -ForegroundColor DarkGray
    Write-Host $adapterText -NoNewline -ForegroundColor $adapterColor
    Write-Host "    Privacy: " -NoNewline -ForegroundColor DarkGray
    Write-Host $logText -ForegroundColor $logColor
    Write-Host "  Status : " -NoNewline -ForegroundColor DarkGray
    Write-Host $statusInfo -ForegroundColor Yellow
    if (-not $InterfaceName) {
        Write-Host "  Tip    : Select an adapter with [6] before configuring IPv4 or running adapter tests." -ForegroundColor DarkYellow
    }

    Write-MenuSection -Title "Configuration" -Rows @(
        @(
            @{ Key = "1"; Label = "Set static IPv4"; Color = "Cyan" },
            @{ Key = "2"; Label = "Enable DHCP"; Color = "Green" },
            @{ Key = "3"; Label = "View config"; Color = "White" }
        ),
        @(
            @{ Key = "4"; Label = "Save IP profile"; Color = "Cyan" },
            @{ Key = "5"; Label = "IP profiles"; Color = "Cyan" },
            @{ Key = "6"; Label = "Switch adapter"; Color = "Yellow" }
        ),
        @(
            @{ Key = "7"; Label = "IPv6 settings"; Color = "Cyan" }
        )
    )

    Write-MenuSection -Title "Diagnostics" -Rows @(
        @(
            @{ Key = "T"; Label = "Connectivity test"; Color = "Green" },
            @{ Key = "N"; Label = "DNS lookup"; Color = "Cyan" },
            @{ Key = "R"; Label = "Traceroute"; Color = "Cyan" }
        ),
        @(
            @{ Key = "O"; Label = "TCP port check"; Color = "Magenta" },
            @{ Key = "A"; Label = "Neighbor table (ARP)"; Color = "White" },
            @{ Key = "S"; Label = "Subnet calculator"; Color = "Cyan" }
        )
    )

    Write-MenuSection -Title "Tools" -Rows @(
        @(
            @{ Key = "M"; Label = "Live monitor"; Color = "Yellow" },
            @{ Key = "I"; Label = "Adapter details"; Color = "White" },
            @{ Key = "V"; Label = "MAC vendor lookup"; Color = "Magenta" }
        ),
        @(
            @{ Key = "Q"; Label = "Quick DHCP"; Color = "Green" },
            @{ Key = "D"; Label = "Flush DNS"; Color = "Yellow" },
            @{ Key = "L"; Label = "Query logs"; Color = "White" }
        ),
        @(
            @{ Key = "P"; Label = "Privacy"; Color = "Cyan" },
            @{ Key = "U"; Label = "Updates"; Color = "White" },
            @{ Key = "C"; Label = "Refresh"; Color = "White" }
        ),
        @(
            @{ Key = "E"; Label = "Export adapters"; Color = "White" },
            @{ Key = "W"; Label = "Wi-Fi"; Color = "Cyan" }
        )
    )

    Write-Host ""
    Write-Host "  [G] Open the window" -NoNewline -ForegroundColor Cyan
    Write-Host "    [0] Exit" -ForegroundColor Red
    Write-Host ""
    Write-Host "  Choice (Esc refresh): " -NoNewline -ForegroundColor Cyan
}
#endregion
