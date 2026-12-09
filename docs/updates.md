# Updates

**Window:** **...** > **Check for updates**. **Console:** press `U`.

The script reads the latest release on GitHub and compares its version with its own. When a newer
version exists, it links to the release notes and asks before installing.

## What is checked

The script installs only the latest stable release of the update source, by default
[Dantdmnl/Network_Configuration_Script](https://github.com/Dantdmnl/Network_Configuration_Script/releases),
never a draft, a pre-release or the `main` branch. Before it replaces itself, the download must:

- be the release's only `Network_Configuration.ps1` asset, at that release's address in the update source;
- match the SHA-256 digest and size GitHub publishes for that asset;
- parse as PowerShell and carry the release's version in its first line.

If anything doesn't match, nothing is replaced. The current script is kept as a backup; the five
newest are kept.

The new version runs the next time the script starts; the window offers to restart right away.

## Update source

Updates can come from another GitHub repository, such as your organization's fork:

- **Window:** **...** > **Preferences** > **Updates**. Enter `owner/repository` or the repository's
  `github.com` address; **Official** returns to the official repository.
- **Console:** press `U`, then `S`. Type `default` for the official repository.

The same checks apply to every source. A release from another repository still has to be a stable
release with a SHA-256 digest from GitHub. That digest proves the file wasn't changed after it
was published there, not who wrote it. An update replaces this script, which runs as
administrator, so use only a repository you trust. The script asks for confirmation before it
saves a source other than the official one, and the update check names that source.

## Privacy

The update check sends a normal web request to the GitHub API for the update source and, when you
install, downloads the script from GitHub. Nothing about your network or settings is sent.
