# Updates

**Window:** **...** > **Check for updates**. **Console:** press `U`.

The script reads the latest release on GitHub and compares its version with its own. When a newer
version exists, it links to the release notes and asks before installing.

## What is checked

The script installs only the latest stable release of
[Dantdmnl/Network_Configuration_Script](https://github.com/Dantdmnl/Network_Configuration_Script/releases),
never a draft, a pre-release or the `main` branch. Before it replaces itself, the download must:

- be the release's only `Network_Configuration.ps1` asset, from the expected address;
- match the SHA-256 digest and size GitHub publishes for that asset;
- parse as PowerShell and carry the release's version in its first line.

If anything doesn't match, nothing is replaced. The current script is kept as a backup; the five
newest are kept.

The new version runs the next time the script starts; the window offers to restart right away.

## Privacy

The update check sends a normal web request to the GitHub API and, when you install, downloads the
script from GitHub. Nothing about your network or settings is sent.
