# Working on Network Configuration Script

These instructions apply to the entire repository.

## Repository map

- `src/` holds the source as numbered parts (see `CONTRIBUTING.md`). `scripts/build.ps1` joins them into `Network_Configuration.ps1`. Edit `src/`, then build; after an edit to `Network_Configuration.ps1`, run `scripts/build.ps1 -FromScript`. Commit both.
- `Network_Configuration.ps1` is the shipped file. Users download it and the updater replaces it, so it stays a single self-contained script whose first line is `# Version: x.y`.
- `Debug/` contains the regression runner (`test_regression.ps1`), the Pester suites, the mock harness and the standalone regressions. `scripts/check.ps1` runs them like CI does (`-Coverage` adds the coverage measurement CI makes).
- `CHANGELOG.md` records changes under `Unreleased`.
- Change the version only with `scripts/set-version.ps1 -Version x.y`; it updates the header, `README.md` and `CHANGELOG.md` together.

## Constraints

- Windows PowerShell 5.1 is the baseline: scripts must be ASCII-only with CRLF line endings (5.1 reads files without a BOM as ANSI).
- Parts other than `00-header.ps1` and `22-entry-point.ps1` only define functions. The tests load functions from the built script's AST, so keep functions at the top level of a part.
- The script runs elevated and changes live network settings. Network changes go through a readable backup first (`Backup-NetworkConfiguration`) and attempt recovery on failure (`Restore-NetworkConfiguration`); keep that order.
- Log with `Write-LogMessage`. It respects logging consent and masks IP addresses; do not write logs any other way.
- Anything sent off the machine (MAC vendor lookup, update check) must be described in the privacy notice and `README.md`.

## Verify

- Run `.\scripts\check.ps1`. Regression tests run in Windows PowerShell 5.1 with Pester 3.4 or 4.x and PSScriptAnalyzer.
- Tests mock all networking cmdlets. Changes to adapter, route, DNS or DHCP behavior also need the live checklist in `Debug/TESTING.md` on a disposable VM with console access.
