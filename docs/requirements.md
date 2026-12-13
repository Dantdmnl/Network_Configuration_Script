# Requirements

| Needed | Why |
| --- | --- |
| Windows 10 or 11, or Windows Server 2016 or later | The script uses the built-in `NetTCPIP`, `NetAdapter` and `DnsClient` cmdlets |
| Windows PowerShell 5.1 | Included in Windows. The console menu always runs in it |
| Administrator rights | Windows only lets administrators change adapter settings. The script asks for them at startup |
| An execution policy that allows the script | See [First steps](getting-started.md#download) |

## Optional

| Optional | What it adds |
| --- | --- |
| [PowerShell 7.5 or later](https://learn.microsoft.com/powershell/scripting/install/installing-powershell-on-windows) | The Windows 11 style window: rounded controls, light and dark mode. Without it the window uses the standard Windows style |
| Internet access | Only for the MAC vendor lookup and the update check, and only when you start them |

PowerShell 7 does not replace Windows PowerShell 5.1: both are installed side by side. When the
Windows 11 style is chosen, the script starts the window in PowerShell 7 by itself. When it is
missing, the script offers to install it with winget; without it the standard window opens.

## Adapters

All adapters Windows lists can be selected, including virtual ones (Hyper-V, VMware, VPN
clients). The script changes IPv4 only: IPv6 addresses and IPv6 DNS servers are left as they are.

The main static and DHCP changes are confirmed on a Windows virtual machine; not every network card,
driver and Windows build has been tested. The [live checklist](https://github.com/Dantdmnl/Network_Configuration_Script/blob/main/Debug/TESTING.md)
lists what is confirmed.
