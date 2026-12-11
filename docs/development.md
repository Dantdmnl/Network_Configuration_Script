# Development

The script ships as one file, `Network_Configuration.ps1`, because users and the updater download
a single script. The source is in `src/` as numbered parts that `scripts/build.ps1` joins.

[CONTRIBUTING.md](https://github.com/Dantdmnl/Network_Configuration_Script/blob/main/CONTRIBUTING.md)
has the table of parts, the rules for the window code and the release steps.

## Work on the script

```powershell
.\scripts\build.ps1              # src/ -> Network_Configuration.ps1
.\scripts\build.ps1 -FromScript  # after editing Network_Configuration.ps1 directly
.\scripts\check.ps1              # build check, version check, all tests and analysis, like CI
.\scripts\check.ps1 -Coverage    # the same with command coverage, as CI measures it (slower)
```

Commit `src/` and the built script together. Scripts must stay ASCII with CRLF line endings,
because Windows PowerShell 5.1 reads files without a byte order mark as ANSI.

## Tests

`.\scripts\check.ps1` runs eleven suites at the same time in Windows PowerShell 5.1 with Pester
3.4 or 4.x and PSScriptAnalyzer, in about a minute. They mock every networking cmdlet and never
change a real adapter.

Changes to adapter, route, DNS or DHCP behavior also need the live checklist in
[Debug/TESTING.md](https://github.com/Dantdmnl/Network_Configuration_Script/blob/main/Debug/TESTING.md),
on a disposable virtual machine with console access. Window changes need its window checklist.

## Start a window directly

```powershell
pwsh -STA -File .\Network_Configuration.ps1 -StartupMode GUI -NoHostSwitch        # Windows 11 style
powershell -STA -File .\Network_Configuration.ps1 -StartupMode GUI -NoHostSwitch  # standard window
```

Both ask for administrator rights, like a normal start.
