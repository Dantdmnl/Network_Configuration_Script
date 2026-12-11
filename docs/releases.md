# Releases and CI

## Checks on every push

The PowerShell workflow runs the same checks as `.\scripts\check.ps1 -Coverage`: the build must match `src/`,
the version must be the same in the script, README and changelog, and all regression suites and
PSScriptAnalyzer must pass in Windows PowerShell 5.1.

The documentation workflow builds this site for every change to `docs/`; see
[Documentation website](documentation.md).

## Make a release

1. Make sure `CHANGELOG.md` lists the changes under **Unreleased**.
2. Run `.\scripts\set-version.ps1 -Version x.y`. It updates the script header, README and
   changelog, and rebuilds the script.
3. Run `.\scripts\docs-screenshots.ps1`, so the screenshots show the new version.
4. Run `.\scripts\check.ps1`.
5. Commit, push to `main` and wait until CI passes on that commit.
6. Tag that commit and push the tag:

    ```powershell
    git tag -a v3.1 -m "Network Configuration Script 3.1"
    git push origin v3.1
    ```

CI checks the tag against the script version, runs all checks again and publishes a GitHub release
with `Network_Configuration.ps1` as its only asset. The [updater](updates.md) installs only such
releases.
