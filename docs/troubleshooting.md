# Troubleshooting

## The script doesn't start

- **"running scripts is disabled on this system"**: allow local scripts for your account with
  `Set-ExecutionPolicy -Scope CurrentUser -ExecutionPolicy RemoteSigned`.
- **Nothing happens after the administrator prompt**: you chose **No**. The script needs
  administrator rights to change adapters.
- **The file is blocked**: right-click it, choose **Properties** and check **Unblock**.

## The window doesn't open

- **"The window is not available"**: the PowerShell session can't show windows, for example over
  remote PowerShell or in Windows Server Core. The console menu opens instead.
- **The Windows 11 style is not used**: it needs PowerShell 7.5 or later. **Preferences** shows
  whether it is found and has **Install PowerShell 7...** when it is not. Without it the standard
  window opens. If winget is missing, install PowerShell 7 from the Microsoft download page.
- **It opened the console menu**: the startup choice is remembered. Start with
  `-StartupMode GUI` and change it under **Preferences**.

## The adapter list is empty

- **"The network adapters could not be read"**: Windows did not answer when asked for its adapters;
  the details show its message, and Activity records it once. When Windows does not answer at all,
  the window stops waiting after 30 seconds and says *Windows did not answer within 30 seconds*.
  **Refresh** (`F5`) tries again, and
  the window reads them by itself when watching is on. If it keeps failing, run `Get-NetAdapter` in
  PowerShell as administrator: the same error there points to Windows (often the WMI repository),
  not to this script. The console menu works without the adapter list.
- **"No network adapters found"**: Windows lists none. Check Device Manager for a network card
  without a driver, or one turned off in the BIOS.
- **"No connected adapters"**: **Connected only** is on and nothing is connected. Turn it off to see
  all adapters.
- **"The adapter ... is no longer there"**: the adapter disappeared after the list was read (a USB
  adapter unplugged, a VPN disconnected, a card turned off). Nothing was changed; the list is read
  again. The console says the same and asks you to choose another adapter with `6`.
- **Several Wi-Fi adapters where you have one**: Windows adds virtual adapters for Wi-Fi Direct
  and Mobile hotspot (*Local Area Connection\* N*). Since 3.2 they get the virtual icon instead of
  the Wi-Fi one, and **Connected only** hides them while they are not in use.

## A change fails

- **"Recovery incomplete"**: see [Backups and recovery](backup-and-recovery.md#recovery).
- **"Possible conflict: neighbor ..."**: another device answers on that address. Choose another
  one, or find the device with the neighbor table (`A`).
- **The gateway check fails**: the gateway must be in the same subnet as the address. Check the
  subnet mask.
- **DHCP gives a 169.254.x.x address**: no DHCP server answered. Check the cable or Wi-Fi, then
  **Renew lease**.

## Diagnostics look wrong

- **Ping fails but the internet works**: many routers and servers don't answer ping. Check the DNS
  results.
- **Port shows closed**: a firewall may drop the connection, or nothing listens on the port.
- **MTU not found**: the gateway doesn't answer unfragmented pings. That is not a fault.

## Report a problem

Open an [issue](https://github.com/Dantdmnl/Network_Configuration_Script/issues) with the steps,
the script version (in **About**), your Windows build and, for adapter problems, the network card.
With logging on, the log in `%APPDATA%\Network_Configuration_Script` helps; IP addresses in it are
already masked.
