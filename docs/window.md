# The window

The window shows all network adapters at once, the details of the one you select and what
happened while the window was open.

![The window in the Windows 11 style, dark mode](assets/gui-dark.png)

## Layout

- **Adapter list** (left): every adapter with its IPv4 address and whether it uses DHCP or static
  settings. Turn on **Connected only** to hide adapters without a connection.
- **Details** (right): status, type, MAC address, link speed, IPv4 settings, DHCP lease, Wi-Fi
  signal and traffic for the selected adapter. The copy button copies all of it.
- **Activity** (bottom): the result of every action, and changes Windows reports while the window is
  open, such as a cable unplugged or a new address from DHCP. **Copy** and **Clear** work on the
  whole list.
- **Status bar**: what the window is doing, the script version and the PowerShell it runs in.

## Commands

| Command | What it does |
| --- | --- |
| **Configure IP** | Opens the settings dialog: DHCP, or a static address, gateway and DNS servers. You can start from a saved profile and save the new settings as one. See [IP settings and DHCP](ip-settings.md) |
| **Use DHCP** | Switches the adapter to DHCP after you confirm. Not available when the adapter already uses DHCP |
| **Renew lease** | Asks the DHCP server for a new lease |
| **Test connection** | Tests gateway, DNS servers, name resolution and the path MTU; the result appears in Activity |
| **Refresh** | Reads all adapters again |
| **Tools** | Ping, DNS lookup, traceroute, TCP port check, ARP table, subnet calculator, MAC vendor lookup and DNS cache flush. See [Diagnostics and tools](diagnostics.md) |
| **...** | IP profiles, privacy and data, preferences, documentation, keyboard shortcuts, updates, about, and switching to the console menu |

Commands that change settings ask first, then run in the background: the window stays usable,
a progress bar shows that something runs, and other changes wait. The window can't be closed
while a change is half done, because that would stop the backup and recovery halfway.

## Keyboard

| Key | Action |
| --- | --- |
| `Ctrl+E` | Configure IP |
| `Ctrl+T` | Test connection |
| `F5` | Refresh |
| `Ctrl+,` | Preferences |
| `Ctrl+L` | Switch to the console menu |
| `F1` | Keyboard shortcuts |
| `Esc` | Close a dialog |

## Looks

Choose the look under **Preferences**.

### Modern, Windows 11 style

Needs PowerShell 7.5 or later. Follows the light or dark mode of Windows (see the pictures above).

### Modern, standard

Used when PowerShell 7.5 is not installed, or when **Windows 11 style** is turned off.

![Standard window](assets/gui-standard.png)

### Classic

A compact window with grid lines and a smaller font.

![Classic window](assets/gui-classic.png)

## Watching adapters

While the window is open it reads the adapters every five seconds and reports differences in
Activity: an adapter connecting or disconnecting, a new address, a different gateway or DNS
servers, an adapter added or removed. Turn it off under **Preferences** with **Watch adapters and
report changes in Activity**.

## Back to the console

**...** > **Switch to the console menu** closes the window and opens the console menu. Its `G` key
opens the window again.
