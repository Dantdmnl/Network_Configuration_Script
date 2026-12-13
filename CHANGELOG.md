# Changelog

All notable changes to this project are documented in this file.

This project follows a practical changelog format for a single-file Windows PowerShell admin utility.

## [Unreleased]

## [3.3] - 2026-12-13

### Added

- More keyboard shortcuts in the window: `Ctrl+P` IP profiles, `Ctrl+6` IPv6 settings, `Ctrl+D` Use DHCP (still asks first), `Ctrl+R` Renew lease, `Ctrl+M` Traffic monitor, `Ctrl+K` the Tools menu, `Ctrl+S` Export adapters and `Ctrl+Shift+C` to copy the IPv4 address of the selected adapter. The menus and buttons show them, and `F1` lists them.
- **Keyboard shortcuts** (`F1`) in the standard window is a list with a column for the keys, grouped by Adapter, Window and IP profiles, instead of a message whose columns did not line up.
- Keyboard shortcuts in **IP profiles**: `Ctrl+N` New, `F2` (or `Ctrl+E`) Edit and `Ctrl+O` Open folder, next to `Enter` (Apply) and `Delete`. The buttons name their key.
- When the Windows 11 style is chosen but PowerShell 7.5 or later is missing or too old, the script asks once whether to install or update it with winget. **Standard window** opens the standard window and turns the Windows 11 style off; turning it on again under Preferences asks again. If winget is missing or the installation fails, it offers the Microsoft download page.
- **Preferences** has **Install PowerShell 7...** (or **Update PowerShell 7...**) when the Windows 11 style cannot run; after the installation, saving restarts the window in the Windows 11 style.
- The first launch setup has the Windows 11 style on wherever Windows supports it, also when PowerShell 7 is missing, so the offer to install it follows the setup. Before, a PC without PowerShell 7 saved the Windows 11 style as off and never heard of it.
- The log records where the window opens (the Windows 11 style, the standard window or the PowerShell 7 offer) and which PowerShell 7 was found.
- PowerShell 7 is also found where its installer recorded a custom folder, and right after an installation that has not reached PATH yet.

### Fixed

- The window no longer fails to open when the Windows 11 style is saved in the preferences but PowerShell 7 cannot start it (not installed on this PC, removed, or broken). When starting the window in another PowerShell fails, or that PowerShell stops with an error before its window shows, the standard window opens instead.

## [3.2.1] - 2026-12-11

### Fixed

- The details pane kept saying *Reading the lease, network and traffic details* and never showed the network, the DHCP lease or the traffic: each read was taken for one that a newer selection had replaced, and skipped.
- Console key `W` on a PC without a Wi-Fi adapter showed nothing: the menu came back before the message could be read. It now says so, with a tip, and waits for Enter.
- The window could stop answering requests for good, while staying responsive, when you clicked during a read: a tool such as **Wi-Fi networks** then never finished when it was opened during an automatic refresh. A request made while another runs now uses a second background runner instead of waiting for the first, which could only finish after it.

## [3.2] - 2026-12-11

### Added

- IPv6 settings for an adapter: a static IPv6 address with prefix length, gateway and DNS servers; back to automatic (router advertisements and DHCPv6); or IPv6 on or off. In the window: right-click an adapter > **IPv6 settings...**, **Configure IP** > **IPv6 settings...**, or the **Adapter** menu. In the console: `7`. IPv4 is not touched. The IPv6 settings go into the backup first and are restored when a change fails.
- IP profiles can hold an optional static IPv6 address, gateway and DNS servers. Applying such a profile sets IPv6 after IPv4; **Save IP profile** (`4`) includes a static IPv6 address the adapter has.
- Adapter details (window, console `3` and `I`) have an IPv6 section: how the adapter gets IPv6, its addresses (temporary, unique local and link-local marked, duplicates in red), gateway, DNS servers and Windows' IPv6 connectivity. Windows' `fec0:0:0:ffff::` placeholder DNS servers are left out.
- The connection test checks IPv6 from the adapter's own addresses and adds an IPv6 line to the summary. It does not change the overall result; an adapter with only IPv6 is tested over IPv6 and can pass.
- The tools work with IPv6: ping, traceroute (choose IPv4 or IPv6 for a name), TCP port check (tries the IPv6 and IPv4 addresses of a name), DNS lookup (IPv6 DNS servers, SOA and SRV records), the neighbor table (IPv4 and IPv6 neighbors) and the subnet calculator (IPv6 network, range, number of /64 networks and address type).
- **Copy IPv6 address** in the adapter's right-click menu. The live monitor reports changes of the adapter's IPv6 addresses. **Hide addresses** also hides the interface part of IPv6 addresses.
- Edit IP profiles: the name, group and settings, checked as in Configure IP. In the window: **...** > **IP profiles** > **Edit...**, or **New...** for a new profile that starts from the selected adapter. In the console: `5`, then `E`. A renamed profile moves to its new file; a profile that already has the new name and group is only replaced after you confirm.
- Apply an IP profile to any adapter. The IP profiles window has an **Apply to** list (the selected adapter at first); the console asks for the adapter after you choose a profile. The Delete key deletes the selected profile.
- Adapter details show the network name, its category (Public, Private or Domain) and whether it reaches the internet, the MTU, traffic errors and address conflicts (an address Windows marked as a duplicate and does not use). The adapter list marks an adapter with a conflict in red, and Activity reports a new conflict.
- Bluetooth, mobile broadband and USB tethering adapters are recognized and get their own icon. Wintun, OpenVPN and Npcap adapters count as virtual.
- The subnet calculator updates while you type. **Flush DNS cache** runs at once and reports in Activity and the status bar, without a dialog.
- Renew a DHCPv6 lease. **Renew lease** in the window also renews the DHCPv6 lease of an adapter with an IPv6 address from a DHCPv6 server, and works for such an adapter when its IPv4 settings are static. In the console: `7`, then `4`.
- Export the settings of all adapters to a CSV file (for Excel) or a JSON file, with full addresses. In the window: **...** > **Export adapters...** (standard window: **File** > **Export adapters...**). In the console: `E`, which saves to Documents.
- **Save...** in the tool dialogs saves a result as a text file.
- Fill in public DNS servers (Cloudflare, Google, Quad9 or OpenDNS) with one choice in Configure IP and in the IPv6 settings. In the console, type the service's name at the DNS prompt.
- The tools remember the last 10 host names or addresses, DNS servers and port lists you used, and offer them in a list. In the console, a number picks one of the recent values. The history stays on this PC (`tool_history.json`), is not shown while **Hide addresses** is on, and is removed with the other local data.
- Wi-Fi details: the access point (BSSID), channel, Wi-Fi generation (Wi-Fi 4 to 7, 6E), security, receive and send rate, the signal in dBm, the Windows profile, whether a random hardware address is used, and what the adapter supports (generations, bands, WPA3). The labels netsh prints are read in any display language.
- **Wi-Fi networks** (window: **Tools**; console: `W`, then `1`) scans first and lists the access points nearby with signal, band, channel, generation and security, marks the one in use, and counts the access points per channel, with a tip when a 2.4 GHz network uses an overlapping channel.
- **Wi-Fi report** (window: **Tools**; console: `W`, then `2`) has Windows write its report of the last three days, with each connection and why it ended, and opens it.
- Console key `W`: the Wi-Fi connection, nearby networks, the Wi-Fi report and the adapter's driver and capabilities.
- The startup window lists each step while the window loads, with a check mark and the time it took, including the steps of the other PowerShell when the script moves to PowerShell 7 or back. The log records the time of each step.
- Configure IP warns, for a Wi-Fi adapter, that a static address applies on every network the adapter joins.
- Safety nets for an empty or changing adapter list. The window says why its list is empty: still reading, Windows could not list the adapters (with its message and what to try), no adapters at all, or **Connected only** hides them all. A failed read is reported once in Activity, and again when it works. Before an action on an adapter, the window and the console check that it is still there; an adapter that was unplugged or removed is reported, nothing is changed, and the list is read again. Exporting with no adapters says there is nothing to export instead of writing an empty file. When Windows does not answer within 30 seconds, the window stops waiting for the adapter list and says so, instead of staying busy.

### Changed

- The details pane shows the adapter's own values at once and fills in the lease, network and traffic when they are read, instead of staying empty. The adapter list says *Reading the network adapters* while it loads. Refreshing the same adapter keeps the scroll position.
- Progress texts in the window, Activity and the console no longer end in *...*, and menu items have *...* only when a dialog asks for something first: **Traffic monitor**, **Wi-Fi networks** and **Flush DNS cache** run at once.
- The connection test is about the chosen adapter: pings leave from its address, so another adapter can no longer make a disconnected one look fine, the gateway with the lowest metric is used, and names are resolved through the adapter's own DNS servers. A DNS server that answers names but not pings is a warning, not a failure. The window leaves out the console's `====` lines.
- The MAC vendor lookup does not go online for locally administered addresses (random Wi-Fi addresses, virtual and VPN adapters); it says what they are instead.
- **ARP table** is now **Neighbor table (ARP)**, and leaves out multicast, broadcast and unreachable entries.

### Fixed

- Settings are no longer changed on an adapter whose name contains `[`, `]`, `*`, `?` or a backtick. Windows reads such names as patterns, so a change could reach other adapters. The script asks to rename the adapter first, and renaming refuses these characters.
- Wi-Fi Direct and Mobile hotspot virtual adapters (*Local Area Connection\* N*, *Microsoft Wi-Fi Direct Virtual Adapter*) no longer show as extra Wi-Fi adapters next to the real one; they count as virtual.
- Wi-Fi details explain why they are missing when Windows refuses access (location permission on Windows 11 24H2 and later) or the WLAN AutoConfig service is stopped.
- The first launch setup stayed invisible when the script started without a console window: with `-StartupMode GUI` from a normal PowerShell (the copy that runs as administrator starts hidden) or from the desktop shortcut. The script then seemed to do nothing.
- The **Apply to adapter** button in the window's IP profiles list was never enabled.
- The connection test summary counted the reachable DNS servers wrong in Windows PowerShell 5.1 when only one was tested or answered.

## [3.1] - 2026-12-09

### Added

- A window, next to the console menu. It lists the adapters with their status, IPv4 address and mode, shows the details of the selected one, and offers Configure IP, Use DHCP, Renew lease, Test connection, the network tools, IP profiles, privacy controls and preferences. Changes go through the same validation, backup and recovery as the console menu. An Activity pane reports adapter changes while the window is open.
- Three looks: *Modern* in the Windows 11 style (WPF, light and dark mode) when PowerShell 7.5 or later is installed, *Modern* as a standard Windows window otherwise, and *Classic*. The script starts the window in the PowerShell that can show the chosen look.
- At startup the script asks: `[1] GUI` or `[2] CLI` (Enter = GUI). A fixed choice is set under Preferences; `-StartupMode GUI` or `-StartupMode CLI` skips the question; `G` in the console menu opens the window.
- A first launch setup, in the window or the console: logging, what to open at startup, the look, the adapter to start with and a desktop shortcut. It replaces the separate logging question for new users.
- A startup window with a moving bar while the window loads. When the script moves to PowerShell 7 for the Windows 11 style, it stays until the new window shows.
- A desktop shortcut command (and the option in the first launch setup) that adds, updates or removes a **Network Configuration** shortcut. On Windows 10 version 2004 and later the shortcut starts without a console window when the window is the saved choice; the startup question and the console menu open in a console window.
- Right-click menus: on an adapter (the commands, rename, copy IPv4 address, MAC address or name, open Network Connections), on the details (copy one value or all) and on Activity and tool results (copy the selected lines or all, clear). Select a line and press `Ctrl+C` to copy one result.
- Rename an adapter from the window (`F2`). The new name is checked while you type; the console uses the same check.
- **Hide addresses** (`Ctrl+H`) hides the last part of IP and MAC addresses in the window, for screen sharing and screenshots. Copy still gives the full values.
- Tool results and the connection test appear line by line while they run.
- The window fits smaller screens: it opens within the work area, the command buttons show only icons when narrow, the details move below the list when narrower, and Activity gets smaller on low screens.
- Update source: updates can come from another GitHub repository, set under Preferences > Updates or with `U` > `S` in the console. The same release checks apply. The script asks before it saves a source other than the official repository and names that source when it checks.
- Preferences (startup mode, look, adapter watching, hidden addresses, update source) in `preferences.json`, included in the data export and removed with all local data.
- Unavailable buttons in the Windows 11 style are clearly faded.
- Traffic monitor (Tools, or right-click an adapter): live download and upload speed with a two-minute graph, peaks and totals; the adapter can be changed in the dialog.
- A documentation site, published from `docs/` to GitHub Pages.

### Security

- Install updates only from the latest stable GitHub release instead of the `main` branch. The release must have exactly one `Network_Configuration.ps1` asset with a SHA-256 digest and the expected download URL. The download must match that digest and size, parse, carry the release version in its header and be a complete script before it replaces the running script. The script is not replaced when it changes during the download.

### Fixed

- Ask before enabling DHCP from the menu or Quick DHCP, because it replaces the adapters address, gateway and DNS settings; warn when the session is a Remote Desktop session. Quick DHCP makes one attempt.
- Read Wi-Fi details by the adapters GUID and by the shape of the values, and DHCP lease details from CIM, so they work on non-English Windows. Wi-Fi authentication and channel are no longer shown.
- Find the path MTU with a binary search from 576 to 1500 bytes (at most 13 pings) and report when the gateway does not answer unfragmented pings instead of guessing.
- Wait up to 30 seconds for a DHCP lease and keep waiting when the renewal call itself fails.
- Adapter details no longer look up the MAC vendor online by themselves; press V for that.
- Document the monitors P key (traffic statistics).
- When only one gateway is possible, such as on a /31 network, suggest that address instead of its first character.
- Ping with .NET instead of `Test-Connection`, which differs between PowerShell versions. The connectivity test and monitor ping all targets of a round at the same time.

### Changed

- CI publishes a release, with `Network_Configuration.ps1` as its only asset, when a `v<version>` tag on `main` passes all checks.
- Split the source into numbered parts in `src/`. `scripts/build.ps1` joins them into the single `Network_Configuration.ps1` that users download; CI fails when the two differ. Functions are unchanged; startup code that ran between function definitions now runs, in the same order, from one entry point at the end of the script.
- Added `scripts/check.ps1` (runs the same checks as CI) and `scripts/set-version.ps1` (keeps the version in the script header, README and changelog in step).
- Added contributor guidance (`CONTRIBUTING.md`, `AGENTS.md`) and `.gitattributes` to keep PowerShell files in CRLF.
- Saving a profile, installing an update, exporting data and changing logging consent are separate functions that the console menu and the window share.
- The Pester runner keeps the window layouts out of code coverage, which shortens every Pester suite.
- `scripts/docs-screenshots.ps1` makes the documentation screenshots from fictional adapters, without reading or changing real settings.
- The README is shorter, like the documentation home page, and links to the documentation for details.

## [3.0] - 2026-10-06

### Fixed

- Prevent duplicate-gateway failures by configuring IPv4 addresses and default routes separately, reconciling both route stores on the selected adapter, and using the supported dual-store creation default. Gateway-free profiles remove both default-route stores; provider errors appear in the console.
- Handle empty CIM address stores when disabling DHCP removes a lease. Re-read state before retrying partial address creation, preserve a different working address until its replacement is ready, and reject Duplicate or timed-out Tentative addresses.
- Require a readable snapshot before mutation and attempt recovery of previous static or DHCP settings. Restore address stores/prefixes, route stores/metrics, and DNS mode, including manual DHCP DNS overrides; wait for lease readiness and report incomplete recovery.
- Fail configuration when gateway, DNS, or final-state verification fails. Scope DNS changes to IPv4 and verify the requested server order.
- Clear static default routes during DHCP conversion and renew through an adapter-specific CIM method with identity checks, operation timeout, structured result checks, and Preferred DHCP-origin lease verification. Keep formatted failure output out of the returned success value.
- Prevent log rotation or write failures from interrupting configuration and recovery. Reject non-Boolean stored logging consent, including the JSON string `"false"`.
- Include virtual NICs in adapter selection and return when the inventory is empty.

### Changed

- Replace the previous NetBIOS/ARP/TCP conflict-probing sequence with bounded local ownership and selected-interface neighbor checks, followed by Windows address-readiness verification. Negative probes do not prove that an address is unused.
- Refresh documentation for the current menu keys, MAC lookup caching, recovery limits, and user-confirmed Proxmox behavior.

### Added

- A process-isolated test runner with timeouts, failure-reporting self-tests, required static checks, command coverage, JSON/JUnit reports, and CI artifact collection.
- Core and network transaction regressions covering configuration, recovery, CIM failures, asymmetric stores, privacy, and user input, plus a testing guide with dependency setup and live validation tracking.

### Validation

- Local Windows PowerShell 5.1: all 11 suites passed, including 130 named Pester tests and required static analysis.
- User-reported Proxmox Windows VM tests confirm profile and manual static reapplication, static-to-DHCP conversion, and DHCP-to-static profile application with the requested address, prefix, gateway, DNS order, and DHCP disabled.
- A failed gateway apply displayed successful recovery in the guest. Exact restored state and the remaining live checklist, including reboot persistence, still need verification.

## [2.9] - 2026-09-13

### Fixed

- Mask complete IPv6 addresses in logs, including compressed addresses, instead of leaving address segments visible.
- Keep log pseudonymization enabled when reading older consent files that specify otherwise.
- Correct privacy notices and documentation to describe the external MAC vendor lookup and GitHub update check.
- Stage and validate updates before replacing the running script; leave it intact if staging or backup fails.
- Prevent rapid successive backups from using the same filename.
- Reject abbreviated IPv4 addresses and invalid subnet masks before configuration.
- Suggest gateways that are inside the selected subnet, including narrow subnets and addresses outside the last octet.
- Clean up temporary copies and partial ZIP files when data export fails; use the Windows Desktop location even when it is redirected.
- Describe privacy controls in terms of actual script behavior rather than broad compliance claims.
- Save profiles through a validated temporary file, confirm replacement, and protect against different profile names mapping to the same filename.
- Clarify that the syntax checker verifies static quality, while live adapter behavior still needs release validation.
- Update checkout and SARIF upload actions to supported Node 24 versions for CI.

### Added

- Added a paged log viewer with literal message search, severity and date filters, and queries across rotated archives.
- Added an isolated log query regression check and included it in Windows PowerShell CI.
- Added isolated regression checks for IP masking, logging consent, updater failure paths, subnet suggestions, export cleanup, and profile replacement.
- Run these regression checks in CI under Windows PowerShell 5.1.

## [2.8] - 2026-07-04

### Added

- Added clearer non-admin startup messaging before the UAC prompt.
- Added graceful handling when elevation is denied or the elevated launch fails.
- Added PSScriptAnalyzer validation support for Windows PowerShell 5.1.
- Added internal helpers for adapter lookup, IPv4 summaries, safe local deletion, IPv4 address removal, DNS reset, gateway updates, and DHCP rollback.

### Changed

- Kept PSScriptAnalyzer clean with project settings tailored for this interactive console utility.
- Reduced repeated mutation logic in static IP, DHCP, rollback, and cleanup paths.
- Made file deletion behavior more consistent for logs, local data, and profile removal.
- Improved confirmation prompt spacing in high-traffic configuration flows.
- Updated the main status header so the selected adapter name appears only on the adapter line.

### Fixed

- Fixed analyzer findings for empty catch blocks and background job variable scoping.
- Fixed post-configuration DNS diagnostics so successful DNS configurations no longer produce false-positive notes.

## [2.7] - 2026-06

### Added

- Added modern JSON IP profiles with groups, descriptions, adapter metadata, and legacy XML fallback.
- Added DNS lookup, traceroute, TCP port check, and ARP table tools.
- Added managed log rotation with age/count retention.
- Added managed backup folder with capped update and network configuration backups.

### Changed

- Reworked the main menu into grouped Configuration, Diagnostics, and Tools sections.
- Bumped script requirement to PowerShell 5.1 and hardened compatibility-sensitive paths.
- Made DNS reachability checks quiet diagnostics unless action is needed.
- Added consistent `y/yes/n/no` confirmation prompts.
- Improved GDPR/privacy menu wording and behavior.

### Fixed

- Fixed subnet calculator blank/invalid input handling.
- Fixed JSON log escaping.
- Fixed PSScriptAnalyzer `$profile` automatic-variable warnings.

## [2.6] - 2026-01

### Added

- Added MAC vendor lookup with online API integration and local caching.
- Added advanced IP conflict detection with NetBIOS, ARP, ICMP, neighbor cache, TCP, and final ARP verification checks.
- Added multiple IP address cleanup to prevent APIPA address accumulation.

### Changed

- Optimized NetBIOS, ping, TCP, and conflict-detection timings.
- Improved UI/UX messaging, progress indicators, and pause behavior.
- Centralized version management.
- Improved PowerShell 5.1 compatibility.

### Fixed

- Fixed MAC vendor lookup caching failures.
- Fixed IP conflict detection for Windows clients.
- Fixed multiple IP address display issues in `Show-IPInfo`.
- Fixed APIPA addresses persisting after configuration changes.
- Fixed status bar concatenating multiple IP addresses.

## [2.5] - 2026-01

### Added

- Added pre-flight validation for IP, DNS, gateway, and null input checks.
- Added gateway subnet validation.
- Added smart gateway suggestions for broader prefix lengths.
- Added retry mechanisms for IP configuration and DNS setup.
- Added final state verification.
- Added automatic DNS cache clearing.
- Added adapter status warnings before configuration.
- Added enhanced logging with DEBUG, INFO, WARN, ERROR, and CRITICAL levels.

### Changed

- Improved DHCP disable workflow before applying static IP.
- Improved error messages and suggested actions.

### Fixed

- Fixed PolicyStore DHCP conflict errors.
- Added automatic rollback to DHCP when static IP configuration fails.

## [2.4] - 2026-01

### Added

- Added ARP lookup fallback for IP conflict detection.
- Added same-subnet-aware conflict warnings.
- Added validation to prevent setting IP to gateway, network, or broadcast addresses.
- Added warning for suspicious `.1` IP configurations.

### Changed

- Improved status line with interface state, link speed, IP, and configuration type.
- Optimized conflict check timeout.
- Improved menu visual hierarchy and console colors.
- Improved DHCP disable workflow for static IP reliability.

## [2.3] - 2025-12

### Added

- Added activity heartbeat indicator during live monitoring.
- Added MAC address display in status view.
- Added comprehensive event logging with GDPR pseudonymization.

### Changed

- Improved Wi-Fi network switching detection and messaging.
- Improved DHCP lease time calculations.
- Standardized timestamp colors.

### Fixed

- Fixed false DHCP renewal events.
- Fixed duplicate timestamp display.
- Fixed window title reset after monitoring exit.
- Fixed Wi-Fi status variable reference.
- Fixed hardcoded computer name in `Test-Connection`.
- Improved DHCP server change detection and logging.

## [2.2] - 2025

### Added

- Added initial live interface monitoring.
- Added real-time network event tracking.
- Added interactive diagnostics during monitoring.
- Added GDPR-compliant logging system.
