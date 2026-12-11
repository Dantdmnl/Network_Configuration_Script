# Network Configuration Script

Change the IPv4 and IPv6 settings of a Windows network adapter, test the connection and see what
changes, from a window or from the console. One PowerShell script, no installation.

[![The window in the Windows 11 style](assets/gui.png#only-light){ loading=lazy }](assets/gui.png){ .glightbox }
[![The window in the Windows 11 style](assets/gui-dark.png#only-dark){ loading=lazy }](assets/gui-dark.png){ .glightbox }

## What it does

- **IP settings**: switch an adapter between DHCP and a static address, gateway and DNS servers.
  Every change is checked before it is applied, backed up first and undone when it fails. IPv6
  has its own settings: static, automatic, or off.
- **IP profiles**: save settings you use often, such as a lab network or a customer site, and
  apply them in one step.
- **Diagnostics**: connectivity test, ping, DNS lookup, traceroute, TCP port check, neighbor table,
  subnet calculator and MAC vendor lookup, for IPv4 and IPv6.
- **Watching**: the window reports adapter changes as they happen and has a traffic monitor with
  a live graph; the console has a live monitor with traffic statistics.
- **Privacy**: logging is off unless you turn it on, and IP addresses in the log are masked.
  Everything stays on your PC except two lookups you start yourself.

## Start here

- [First steps](getting-started.md): download, run and make your first change.
- [Requirements](requirements.md): Windows, PowerShell and administrator rights.
- [The window](window.md) and [the console menu](console.md): the two ways to use the script.
- [Troubleshooting](troubleshooting.md): when something does not work.

## Two ways to use it

The script asks at startup whether to open the window or the console menu; press `3` or `4` to
remember the answer. Both call the same code: validation, backups and recovery are identical.

| | Window | Console menu |
| --- | --- | --- |
| Best for | Day-to-day changes, seeing all adapters at once | Remote shells, keyboard-only work, the live monitor |
| Looks | Windows 11 style, standard or classic | Colored text menu |
| Starts with | `-StartupMode GUI` | `-StartupMode CLI` |
