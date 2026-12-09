# Preferences

Open **Preferences** in the window with **...** > **Preferences** or `Ctrl+,`.

| Setting | Choices | Default |
| --- | --- | --- |
| When the script starts | Ask whether to open the window or the console menu, open the window, open the console menu | Ask |
| Look | Modern or Classic | Modern |
| Windows 11 style | For Modern: use the Windows 11 style when PowerShell 7.5 or later is installed | On |
| Monitoring | Watch adapters and report changes in Activity | On |

A change of look takes effect after a restart of the window; the window offers to restart.

The preferences are stored in `%APPDATA%\Network_Configuration_Script\preferences.json`. A damaged
or edited file never stops the script: values it doesn't recognize fall back to the defaults.

## Startup parameters

| Parameter | Effect |
| --- | --- |
| `-StartupMode GUI` | Open the window, whatever the preference says |
| `-StartupMode CLI` | Open the console menu |
| `-NoHostSwitch` | Stay in the PowerShell that started the script, instead of switching to PowerShell 7 for the Windows 11 style or to Windows PowerShell 5.1 for the standard window |
