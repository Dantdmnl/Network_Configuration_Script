# Network Configuration Script

Change the IPv4 and IPv6 settings of a Windows network adapter, test the connection and see what
changes, from a window or from the console. Every change is checked, backed up first and undone
when it fails. It is a single PowerShell script with no installation.

![The window in the Windows 11 style](docs/assets/gui.png#gh-light-mode-only)
![The window in the Windows 11 style](docs/assets/gui-dark.png#gh-dark-mode-only)
![The console menu](docs/assets/cli.png)

- **Version**: 3.3
- **Documentation:** [dantdmnl.github.io/Network_Configuration_Script](https://dantdmnl.github.io/Network_Configuration_Script/)
  (also readable in [`docs/`](docs/index.md))
- **Release history:** [CHANGELOG.md](CHANGELOG.md)

## Features

- **DHCP or static**: switch an adapter between DHCP and a static address, gateway and DNS
  servers. Input is validated, conflicts are checked, and the previous settings are restored when
  a change fails.
- **IPv6**: a static IPv6 address, back to automatic, or IPv6 on or off per adapter; IPv6 in the
  details, the connection test, profiles and every tool, including an IPv6 subnet calculator.
- **IP profiles**: save settings you use often, such as a lab network or a customer site, and
  apply them in one step.
- **A window and a console menu with the same actions**: the window has a Windows 11 style
  (PowerShell 7.5+), a standard and a classic look, right-click menus, adapter renaming and a
  Hide addresses option for screen sharing; the console menu works with single keys.
- **Diagnostics**: connectivity test, ping, DNS lookup, traceroute, TCP port check, neighbor table
  (ARP and IPv6), subnet calculator, MAC vendor lookup and DNS cache flush, with results shown as
  they arrive. The tools remember recent hosts, and results can be saved as text.
- **Wi-Fi**: signal in dBm, channel, access point, Wi-Fi generation, security and rates of the
  connection; the networks nearby with how busy each channel is; the Windows Wi-Fi report of the
  last three days; and what the adapter supports.
- **Export**: the settings of all adapters to a CSV file for Excel or a JSON file.
- **Watching**: the window reports adapter changes as they happen and has a traffic monitor with
  a live graph; the console has a live monitor with diagnostics.
- **Verified updates** from GitHub releases, only when you ask, checked against GitHub's SHA-256
  digest, with a backup of the previous script. The update source can be another GitHub
  repository, such as your organization's fork.
- **Private by default**: logging is off unless you turn it on, and IP addresses in the log are
  masked.

## Quick start

1. Download `Network_Configuration.ps1` from the [latest release](https://github.com/Dantdmnl/Network_Configuration_Script/releases/latest).
2. Right-click it and choose **Run with PowerShell**, then allow the administrator prompt.
3. Press `1` (or Enter) for the window or `2` for the console menu. The first time, a short
   setup asks about logging, the startup choice, the look, your adapter and a desktop shortcut.

Needs Windows 10 or 11 with Windows PowerShell 5.1 and administrator rights; PowerShell 7.5+ is
optional for the Windows 11 style. If scripts are blocked, see
[First steps](docs/getting-started.md).

A change of IP settings can interrupt a remote session. Test changes on a machine you can reach
at its console, and see [Backup and recovery](docs/backup-and-recovery.md) if a change does not
complete.

## Privacy

Logs, profiles, backups, preferences and the tools' recent hosts stay in
`%APPDATA%\Network_Configuration_Script`. Three
actions contact the internet, and only when you start them:

- **MAC vendor lookup** sends the first six digits of the MAC address (the vendor prefix) to
  `api.macvendors.com`.
- **Check for updates** reads the latest release of the update source (the official repository
  by default) from the GitHub API and, when you install, downloads its script from GitHub.
- **Install PowerShell 7** (offered when the Windows 11 style is chosen but PowerShell 7.5+ is
  missing) runs winget, which downloads PowerShell from Microsoft.

See [Privacy and data](docs/privacy.md) for what is stored and how to export or delete it.

## Documentation

| Topic | Page |
| --- | --- |
| Install and first run | [First steps](docs/getting-started.md), [Requirements](docs/requirements.md) |
| Change IP settings | [IP settings](docs/ip-settings.md), [IP profiles](docs/profiles.md) |
| Window and console | [The window](docs/window.md), [The console menu](docs/console.md) |
| Tools and watching | [Diagnostics](docs/diagnostics.md), [Live monitor](docs/monitor.md) |
| Every option | [Preferences](docs/preferences.md) |
| Backups, updates, problems | [Backup and recovery](docs/backup-and-recovery.md), [Updates](docs/updates.md), [Troubleshooting](docs/troubleshooting.md) |
| What is stored and where | [Privacy and data](docs/privacy.md) |

## Contributing

The source lives in `src/` and is built into `Network_Configuration.ps1` with
`scripts/build.ps1`; `scripts/check.ps1` runs the same checks as CI. Automated tests mock all
networking cmdlets and never change real adapters; changes to adapter, route, DNS or DHCP behavior
also need the live checklist in [Debug/TESTING.md](Debug/TESTING.md). See
[CONTRIBUTING.md](CONTRIBUTING.md) and [Development](docs/development.md).

## License

MIT. See [LICENSE](LICENSE). Developed by **Dantdmnl**.
