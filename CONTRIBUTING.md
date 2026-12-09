# Contributing to Network Configuration Script

Bug reports and feature ideas are welcome as
[issues](https://github.com/Dantdmnl/Network_Configuration_Script/issues). Include the steps to
reproduce, the script version, your Windows build and, for adapter problems, the NIC model. Mask
IP addresses you do not want to share.

## Source layout

The script ships as one file, `Network_Configuration.ps1`, because users and the updater download a
single script. The source lives in `src/` as numbered parts. `scripts/build.ps1` joins them in
file name order into `Network_Configuration.ps1`.

| Part | Contents |
| --- | --- |
| `00-header.ps1` | Version line, data paths, migration of old files, elevation, logging and privacy defaults |
| `01-helpers.ps1` | Console prompts (`Read-YesNo`, `Get-ValidatedInput`, `Read-MenuChoice`) and file cleanup |
| `02-privacy.ps1` | Consent, IP masking, privacy menu, data deletion and export |
| `03-logging.ps1` | Log rotation, `Write-LogMessage`, managed backups, log viewer |
| `04-updates.ps1` | Update check and staged script replacement |
| `05-validation.ps1` | IPv4, subnet and DNS validation, IPv4 math, subnet calculator |
| `06-ipv4-transactions.ps1` | Address, route and DNS store operations, backup snapshot and recovery |
| `07-profiles.ps1` | Saved adapter, IP profiles and the settings prompts |
| `08-ipv4-configuration.ps1` | `Set-StaticIP` and `Set-DHCP` |
| `09-diagnostics.ps1` | Connectivity test, DNS lookup, traceroute, port check, ARP, MAC vendor lookup |
| `10-interfaces.ps1` | Adapter details, adapter selection, status line |
| `11-monitor.ps1` | Live interface monitor |
| `12-menu.ps1` | Main menu layout |
| `13-entry-point.ps1` | Startup and the main menu loop |

Parts other than the header and the entry point only define functions. Each of them starts with a
unique `#region Title` line and ends with `#endregion`; the build relies on the first line. A new
part gets a number that puts it in the right place.

## Build

```powershell
.\scripts\build.ps1              # src/ -> Network_Configuration.ps1
.\scripts\build.ps1 -FromScript  # Network_Configuration.ps1 -> src/, after editing the built file
.\scripts\build.ps1 -Check       # fails when the two differ; CI runs this
```

Commit `src/` and the built `Network_Configuration.ps1` together. The build refuses parts that do
not parse or contain non-ASCII characters, and writes CRLF line endings: Windows PowerShell 5.1
reads files without a byte order mark as ANSI. The first line must stay `# Version: x.y`; the
updater reads it.

## Checks

Install the test dependencies listed in [Debug/TESTING.md](Debug/TESTING.md), then run what CI runs:

```powershell
.\scripts\check.ps1
.\scripts\check.ps1 -Only build   # only the build and version checks
```

The regression tests mock all networking cmdlets and never change real adapters. Behavior that
depends on real adapters, drivers or DHCP servers still needs the live checklist in
[Debug/TESTING.md](Debug/TESTING.md).

## Versions

Change the version only with `.\scripts\set-version.ps1 -Version x.y`. It updates the script
header, `README.md` and `CHANGELOG.md` (the **Unreleased** notes become the new release, dated
today) and rebuilds the script. `.\scripts\set-version.ps1 -Check` runs in CI.

## Pull request checklist

- [ ] Changed `src/` and committed the rebuilt `Network_Configuration.ps1`
- [ ] `.\scripts\check.ps1` passes
- [ ] Live-tested on a disposable VM when adapter, route, DNS or DHCP behavior changed
- [ ] Recorded the change under **Unreleased** in `CHANGELOG.md` and updated `README.md` when
      behavior or menu keys changed

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).
