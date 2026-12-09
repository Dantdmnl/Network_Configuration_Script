# Regression testing

## Setup

The application itself needs no third-party PowerShell modules. To run the complete test suite, open Windows PowerShell 5.1 and install the same dependencies pinned in CI from the PowerShell Gallery:

```powershell
$ErrorActionPreference = 'Stop'
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Install-PackageProvider -Name NuGet -MinimumVersion 2.8.5.201 -Scope CurrentUser -Force
Install-Module Pester -RequiredVersion 4.10.1 -Scope CurrentUser -Force -AllowClobber -SkipPublisherCheck
Install-Module PSScriptAnalyzer -RequiredVersion 1.25.0 -Scope CurrentUser -Force
```

These commands install modules for the current user. The tests do not require administrator elevation. The runner supports Pester 3.4 and 4.x and selects the highest compatible installed version; Pester 5 alone will not satisfy the dependency.

The pinned Pester install uses `-SkipPublisherCheck` to allow its older signing certificate chain alongside preinstalled Pester 5. This bypasses PowerShellGet's comparison with the installed module's publisher certificate.

## Run

Run from the repository root:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\Debug\test_regression.ps1
```

`.\scripts\check.ps1` runs this suite together with the build and version checks, like CI. The tests read the built `Network_Configuration.ps1`, so run `.\scripts\build.ps1` after changing `src/`.

The runner uses Windows PowerShell 5.1, Pester 3.4 or 4.x, and PSScriptAnalyzer. CI installs pinned Pester 4.10.1 and PSScriptAnalyzer 1.25.0. Each suite runs in a separate process, with a five-minute timeout and a nonzero exit status on failure. Missing dependencies, missing suites, empty Pester suites, skipped or pending tests, crashes, and timeouts fail the run. The runner continues collecting results after individual failures.

## Coverage

The suite includes existing privacy, updater, network math, export, profiles, and log-query regressions, plus named Pester cases for:

- Static, DHCP, APIPA, empty, asymmetric address stores, multiple addresses, and stale persistent routes.
- Address, gateway, DNS, and final verification failures in each starting state, with rollback comparisons.
- Repeated applies, operation ordering, transient retries, gateway-free profiles, incomplete recovery, snapshot failure, conflict cancellation, and WhatIf.
- Durable route creation with the documented dual-store default, active-route collisions, asymmetric route stores, differing recovery metrics, and visible gateway provider errors. The route mock rejects explicit PersistentStore creation.
- Input validation, subnet arithmetic, narrow subnets, prompt cancellation, corrupt profiles, file retention, unique backups, consent types, MAC cache, DNS and traceroute boundaries, TCP resource cleanup, release metadata rejection (draft, prerelease, tag, asset, digest, size, URL), update rejection, and console guards.
- Runner crash, missing-suite, empty-suite, timeout, and successful-suite reporting.
- The window's view model: console output conversion, adapter rows (DHCP, static, APIPA, disconnected, virtual), change events, static input checks, dialog defaults, the choice of PowerShell host for each look, relaunch arguments, preferences with damaged values, profile saving without prompts, startup signal arguments, the desktop shortcut, first launch detection and choices, hidden addresses, copy text, adapter renaming, and streamed output.

Networking and external-service boundaries are mocked. Tests do not change real adapter settings. Filesystem cases use isolated fixtures beneath the ignored `Debug/test-results` directory.

Results include `summary.json`, per-suite logs, Pester JSON and JUnit XML. Pester command coverage uses a generated function-only copy of the application, preserving original line numbers. Startup and the interactive menu loop are excluded from execution. The two window layouts (`15-gui-fluent.ps1`, `16-gui-winforms.ps1`) are loaded from a separate file that coverage does not measure: they are checked with the window checklist below. Coverage counts describe commands exercised by those Pester suites; they are not a claim of complete behavioral coverage. Standalone regressions exercise additional code without contributing to those counts.

## Release validation

### Observed results

As of 2026-10-06, the latest local Windows PowerShell 5.1 run passed all 11 suites: 62 core Pester cases, 68 transaction Pester cases, seven standalone regression suites, static checks, and runner self-tests. Local Pester was 3.4.0. [GitHub CI with Pester 4.10.1](https://github.com/Dantdmnl/Network_Configuration_Script/actions/runs/37493290959) also passed all 11 suites and 130 named tests, along with PSScriptAnalyzer, workflow analysis, and CodeQL checks.

User-provided Proxmox Windows VM transcripts confirm:

- Profile static reapplication and manual static reapplication with changed DNS.
- Static-to-DHCP conversion, obtaining `192.168.1.59`.
- DHCP-to-static profile application, obtaining `192.168.1.25/24`, gateway `192.168.1.1`, DNS `1.1.1.1, 9.9.9.9`, and DHCP disabled, with final verification passing.
- Successful recovery reported after a failed gateway apply. The transcript does not independently verify the restored state.

Windows build, NIC model, and driver version were not supplied. These observations confirm the reported workflows on that guest; they do not complete the entire checklist below.

### Live validation checklist

Automation cannot cover every Windows driver, timing race, DHCP server, or hypervisor. Use a disposable Windows guest with a VM snapshot and console access. Record Windows build, PowerShell version, NIC model, and driver version; test VirtIO and an emulated NIC where available.

Status reflects user-provided guest transcripts as of 2026-10-06. **Confirmed** means the listed workflow succeeded on that guest; **Partial** means some observations or variants remain unverified; **Pending** means no live evidence has been recorded.

| Check | Status | Evidence or remaining work |
| --- | --- | --- |
| Profile and manual static reapplication | Confirmed | Both succeeded; manual reapplication changed DNS. |
| Changed address and same-address prefix changes | Pending | Exercise both changes and inspect resulting stores. |
| Static-to-DHCP and DHCP-to-static | Confirmed | DHCP acquired `.59`; the static profile restored `.25/24`, gateway, DNS order, and disabled DHCP. |
| Lease origin and address readiness | Partial | Application verification passed; capture raw provider state independently. |
| Multiple adapters with default routes | Pending | Verify the other adapter's addresses, routes, metrics, and DNS remain unchanged. |
| Stale persistent routes and gateway-free profiles | Pending | Verify obsolete defaults disappear and custom routes remain. |
| Reboot persistence | Pending | Inspect address, route, and DNS state after reboot. |
| Recovery after gateway failure | Partial | Successful recovery banner observed; verify exact restored state. |
| Failed DHCP renewal and manual DNS recovery | Pending | Exercise failed renewal and static-apply recovery with a manual DNS override. |
| Duplicate addresses, reconnects, and slow DAD | Pending | Verify failure/recovery and absence of false success banners. |
| IPv6 DNS preservation | Pending | Compare before/after static apply, DHCP conversion, and recovery. |

### Window checklist

Run after changing the window parts, in each look: *Modern* with PowerShell 7.5+ installed (Windows 11 style), *Modern* without it or with Windows 11 style turned off, and *Classic*. Check light and dark mode for the Windows 11 style and at least one display scale above 100%.

| Check | What to look for |
| --- | --- |
| First launch | With no consent or preferences file: the console offers [1] GUI / [2] CLI; GUI opens the setup window (logging, startup, look, adapter, desktop shortcut), CLI walks the same four steps; Cancel saves nothing and the next start asks again |
| Startup choice | Later starts offer [1] GUI / [2] CLI without a follow-up question; 3 and 4 open the GUI or CLI and are remembered; `-StartupMode GUI` and `CLI` skip the question; the console window hides while the window is open and returns with Switch to console |
| Startup window | The small startup window shows while adapters load, stays up across the relaunch into another PowerShell, closes when the main window appears, and the main window comes to the front |
| Host switching | Windows 11 style relaunches in PowerShell 7.5+; Classic started from PowerShell 7 relaunches in Windows PowerShell 5.1; `-NoHostSwitch` stays in the current host |
| Desktop shortcut | The menu item creates `Network Configuration.lnk`, then offers to remove it; with GUI as the saved choice the shortcut shows the UAC prompt and the window with no console window; with Ask or CLI it opens a console; Switch to console from a shortcut start opens a console menu; declining UAC leaves no hidden process; after moving the script, or with an older shortcut, the item offers to update it |
| Adapter list | All adapters listed, Connected only filters them, the selection stays on the current adapter, details match `ipconfig /all` |
| Configure IP | Field errors appear next to the field; the warning for an address ending in .1 asks before applying; the change applies and the list refreshes; the button does not flicker while the window watches for changes |
| Use DHCP and Renew lease | Both ask first, report the result in Activity line by line while they run, and refresh the details |
| Busy state | Buttons disable (clearly faded in the Windows 11 style) and the progress bar shows while a change runs; the window refuses to close until it finishes |
| Watching | Unplugging a cable or changing an address in Windows appears in Activity within ten seconds |
| Tools | Each tool runs, shows its output while it runs, can't run twice at once, and single lines or all output can be copied |
| Traffic monitor | Opens on the selected adapter; a download (for example a large file) shows in the speed, graph and totals within two seconds; switching adapter starts a new graph; Pause stops and Resume restarts without a false dip; closing stops reading; an adapter that disappears shows a message instead of an error |
| Right-click menus | Adapter menu runs each action for the clicked adapter; Copy IPv4, MAC and name copy full values; details, Activity and tool output copy a single line or everything |
| Rename | `F2` or the menu renames an adapter; empty, invalid and duplicate names are refused in the dialog; the new name shows in the list, in Network Connections, and as the saved adapter |
| Hide addresses | `Ctrl+H` masks IPv4 and MAC addresses in the list, details and Activity; copying still gives the full values; the setting is remembered |
| Smaller screens | At 1366x768 and 150% scale the window fits the work area; narrowing it switches to icon buttons and then stacks the details under the list; nothing is cut off |
| Profiles | Save from Configure IP, replace after confirmation, apply, delete |
| Privacy and preferences | Logging toggle takes effect; export, delete logs and delete all data work; a look change offers a restart; an update source other than the official one asks first, a bad one is refused, Official resets it, and Check for updates names the source |
| Keyboard | `Ctrl+E`, `Ctrl+T`, `F5`, `F2`, `Ctrl+C`, `Ctrl+H`, `Ctrl+,`, `Ctrl+L`, `F1` and Esc in dialogs |

Record before/after address, route, DHCP, and DNS state, including ActiveStore and PersistentStore. Version 3.0 is published with the pending checks above documented as limits of live validation; complete them to broaden hardware and recovery coverage.
