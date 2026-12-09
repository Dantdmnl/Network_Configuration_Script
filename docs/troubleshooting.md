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
  whether it is found. Without it the standard window opens.
- **It opened the console menu**: the startup choice is remembered. Start with
  `-StartupMode GUI` and change it under **Preferences**.

## A change fails

- **"Recovery incomplete"**: see [Backups and recovery](backup-and-recovery.md#recovery).
- **"Possible conflict: neighbor ..."**: another device answers on that address. Choose another
  one, or find the device with the ARP table.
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
