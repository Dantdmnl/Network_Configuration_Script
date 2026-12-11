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
| `04-updates.ps1` | Release check, verified download (SHA-256, size, version) and staged script replacement |
| `05-ipv4-validation.ps1` | IPv4 and DNS validation, IPv4 math, the subnet calculator (both families) |
| `06-ipv6-validation.ps1` | IPv6 validation and math, the checks for static IPv6 and the IPv6 part of a profile |
| `07-ipv4-transactions.ps1` | Address, route and DNS store operations, IPv4 backup snapshot and recovery. The store helpers take `-AddressFamily IPv6` for the IPv6 parts |
| `08-ipv6-transactions.ps1` | IPv6 snapshot for the backup and IPv6 recovery |
| `09-profiles.ps1` | Saved adapter, IP profiles and the settings prompts |
| `10-ipv4-configuration.ps1` | `Set-StaticIP` and `Set-DHCP` |
| `11-ipv6-configuration.ps1` | `Set-StaticIPv6`, `Set-IPv6Automatic`, `Set-IPv6Enabled` and the console's IPv6 settings |
| `12-diagnostics.ps1` | Connectivity test, DNS lookup, traceroute, port check, neighbor table, MAC vendor lookup |
| `13-ipv6-diagnostics.ps1` | The IPv6 state of an adapter, IPv6 pings from a chosen source address, the IPv6 connectivity check |
| `14-interfaces.ps1` | Adapter details, adapter selection, status line |
| `15-wifi.ps1` | Wi-Fi: connection details, nearby networks and channels, adapter capabilities and the Windows Wi-Fi report (netsh, in any display language) |
| `16-monitor.ps1` | Live interface monitor |
| `17-menu.ps1` | Main menu layout |
| `18-gui-host.ps1` | Preferences, the choice between window and console, host detection (PowerShell 7.5+ for the Windows 11 style), relaunching and the startup window with its steps |
| `19-gui-shared.ps1` | Code both windows share: the background runner, view-model functions (adapter rows, change events, input checks) and the actions behind the buttons |
| `20-gui-fluent.ps1` | The Windows 11 style window (WPF with `ThemeMode`, PowerShell 7.5+) |
| `21-gui-winforms.ps1` | The standard window (Windows Forms) with the Modern and Classic looks |
| `22-entry-point.ps1` | Startup and the main menu loop |

Parts other than the header and the entry point only define functions. Each of them starts with a
unique `#region Title` line and ends with `#endregion`; the build relies on the first line. A new
part gets a number that puts it in the right place.

## The window

The window and the console menu call the same functions. Network changes, tools and refreshes run
on a background runspace that loads the script in library mode (`$NetworkConfigLibraryMode`), so
the window stays responsive; the window waits for the result while it keeps pumping messages.
Code that runs there only sees what it is given through `-ArgumentList`.

- Logic that can be tested goes in a pure function in `19-gui-shared.ps1` (see
  `ConvertTo-GuiAdapterRow`, `Compare-GuiAdapterRows`, `Test-GuiStaticInput`) with Pester tests.
- An action both windows offer goes in `19-gui-shared.ps1` as an `Invoke-Gui*` function; the
  window parts only build controls and call it.
- Every change goes through the same backup and recovery as the console menu.
- Show messages with `Show-GuiMessage`, which uses the style of the window that is open.

Start a window directly while you work on it:

```powershell
pwsh -STA -File .\Network_Configuration.ps1 -StartupMode GUI -NoHostSwitch        # Windows 11 style
powershell -STA -File .\Network_Configuration.ps1 -StartupMode GUI -NoHostSwitch  # standard window
```

Window changes need the window checklist in [Debug/TESTING.md](Debug/TESTING.md): the regression
tests cover the view model, not layouts.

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
.\scripts\check.ps1 -Coverage     # also measure command coverage, as CI does (several minutes slower)
```

The regression tests mock all networking cmdlets and never change real adapters. Behavior that
depends on real adapters, drivers or DHCP servers still needs the live checklist in
[Debug/TESTING.md](Debug/TESTING.md).

## Versions

Change the version only with `.\scripts\set-version.ps1 -Version x.y`. It updates the script
header, `README.md` and `CHANGELOG.md` (the **Unreleased** notes become the new release, dated
today) and rebuilds the script. `.\scripts\set-version.ps1 -Check` runs in CI.

## Releases

Releases are published by CI from a pushed version tag; the updater installs only those.

1. Make sure `CHANGELOG.md` lists the changes under **Unreleased**.
2. Run `.\scripts\set-version.ps1 -Version x.y` and `.\scripts\check.ps1`.
3. Commit, push to `main`, and wait until CI passes on that commit.
4. Tag that commit and push the tag:

   ```powershell
   git tag -a v3.1 -m "Network Configuration Script 3.1"
   git push origin v3.1
   ```

CI runs all checks again on the tag. The **Publish GitHub release** job then checks that the tag
is on `main`, that it is `v` plus the script version, and that `CHANGELOG.md` has a dated section
for it (`.\scripts\set-version.ps1 -Notes` shows the notes beforehand). It creates the release
with `Network_Configuration.ps1` as its only asset. GitHub adds the SHA-256 digest that the
updater checks. If a check fails, nothing is published: delete the tag
(`git push origin --delete v3.1` and `git tag -d v3.1`), fix the cause on `main` and tag again.

Do not move a published tag or replace its asset; publish a fix as a new version.

Copies of version 3.0 and earlier update from the `Network_Configuration.ps1` file on `main`
instead of from releases. Bump the version only when you release (step 2), so `main` never
offers those copies an unreleased version.

## Pull request checklist

- [ ] Changed `src/` and committed the rebuilt `Network_Configuration.ps1`
- [ ] `.\scripts\check.ps1` passes
- [ ] Live-tested on a disposable VM when adapter, route, DNS or DHCP behavior changed
- [ ] Recorded the change under **Unreleased** in `CHANGELOG.md` and updated `README.md` when
      behavior or menu keys changed

Please follow the [Code of Conduct](CODE_OF_CONDUCT.md).
