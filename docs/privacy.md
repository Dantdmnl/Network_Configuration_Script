# Privacy and data

The script keeps its data on your PC. Three actions contact the internet, and only when you start
them.

## What leaves your PC

| Action | What is sent | To |
| --- | --- | --- |
| MAC vendor lookup | The first six digits of the MAC address you look up | `api.macvendors.com` |
| Update check | A request for the latest release of the update source; when you install, the download of the script | GitHub (the official repository unless you choose another) |
| Install PowerShell 7 | winget's request for the `Microsoft.PowerShell` package, and its download | winget's source and Microsoft |

Diagnostics such as ping, DNS lookup and traceroute send network traffic to the addresses you
enter, as those tools always do.

## What is stored

Everything is in `%APPDATA%\Network_Configuration_Script`:

| Data | File | Contains |
| --- | --- | --- |
| Log | `network_config.log` and rotated copies | Actions, errors and adapter names. IP addresses are masked (`192.168.1.xxx`). Only when logging is on |
| Logging choice | `gdpr_consent.txt` | Whether logging is on, and when you chose |
| Profiles | `Profiles\*.json` | Full IP settings, because they are needed to apply them |
| Backups | `Backups\*.json` | Full IP settings of an adapter before a change, and earlier versions of the script |
| Selected adapter | `selected_interface.txt` | The adapter name |
| Preferences | `preferences.json` | Startup mode, look, watching, hidden addresses, update source |
| Tool history | `tool_history.json` | The last 10 host names or addresses, DNS servers and port lists typed in the tools, in full, so you can pick them again. Not shown while **Hide addresses** is on |
| Desktop shortcut | `Network Configuration.lnk` on your desktop | The path to the script. Only when you create it |

Two files are written elsewhere. The **Wi-Fi report** is written by Windows itself to
`C:\ProgramData\Microsoft\Windows\WlanReport` when you ask for it; it lists the Wi-Fi networks of the
last three days and stays on this PC. While the window starts in another PowerShell, a status file
with the names of the startup steps sits in your temporary folder for a few seconds; it is deleted
when the window opens.

## The log

Logging is off unless you turn it on. When it is on, the log is rotated at 5 MB; five older logs
are kept and logs older than 30 days are removed.

**Console:** press `L` to search the current and rotated logs by text, severity and date.
**Window:** **...** > **Privacy and data** > **Open log**.

## Your controls

**Window:** **...** > **Privacy and data**. **Console:** press `P`.

| Control | Effect |
| --- | --- |
| Keep a log | Turns logging on or off. Logs already written stay until deleted |
| Open data folder | Opens the folder in Explorer |
| Export my data | Saves everything above in one ZIP file |
| Delete logs | Deletes the logs and the logging choice; profiles and backups stay |
| Delete all local data | Deletes everything above, including profiles, backups and preferences |
