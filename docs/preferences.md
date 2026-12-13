# Preferences

Open **Preferences** in the window with **...** > **Preferences** or `Ctrl+,`.

| Setting | Choices | Default |
| --- | --- | --- |
| When the script starts | Ask whether to open the window or the console menu, open the window, open the console menu | Ask |
| Look | Modern or Classic | Modern |
| Windows 11 style | For Modern: use the Windows 11 style when PowerShell 7.5 or later is installed. Without it, **Install PowerShell 7...** (or **Update PowerShell 7...**) installs it with winget | On |
| Monitoring | Watch adapters and report changes in Activity | On |
| Update source | The GitHub repository updates come from, as owner/repository or its github.com address; **Official** returns to the official repository | `Dantdmnl/Network_Configuration_Script` |
| Hide addresses | Mask IPv4 and MAC addresses on screen, for screen sharing. Also in the View or **...** menu and with `Ctrl+H`; it stays on until you turn it off. Copying still gives the full values | Off |

A change of look takes effect after a restart of the window; the window offers to restart.

When the Windows 11 style is on but PowerShell 7.5 or later is missing, for example after the
preferences were copied from another PC or PowerShell 7 was removed, the script asks once whether
to install it. **Standard window** opens the standard window and turns the Windows 11 style off;
turning it on again here asks again. If PowerShell 7 does not start, the standard window opens
instead.

The first launch asks for the startup choice, look and adapter in one setup step; everything it sets can be changed here later. The Windows 11 style is on there wherever Windows supports it; without PowerShell 7.5 or later the offer to install it follows the setup.

The preferences are stored in `%APPDATA%\Network_Configuration_Script\preferences.json`. A damaged
or edited file never stops the script: values it doesn't recognize fall back to the defaults.

## Startup parameters

| Parameter | Effect |
| --- | --- |
| `-StartupMode GUI` | Open the window, whatever the preference says |
| `-StartupMode CLI` | Open the console menu |
| `-NoHostSwitch` | Stay in the PowerShell that started the script, instead of switching to PowerShell 7 for the Windows 11 style or to Windows PowerShell 5.1 for the standard window |
