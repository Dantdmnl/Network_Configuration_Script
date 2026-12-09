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
  open, such as a cable unplugged or a new address from DHCP. Results appear line by line while a
  command runs. **Copy** and **Clear** work on the whole list.
- **Status bar**: what the window is doing, the script version and the PowerShell it runs in.

## Commands

| Command | What it does |
| --- | --- |
| **Configure IP** | Opens the settings dialog: DHCP, or a static address, gateway and DNS servers. You can start from a saved profile and save the new settings as one. See [IP settings and DHCP](ip-settings.md) |
| **Use DHCP** | Switches the adapter to DHCP after you confirm. Not available when the adapter already uses DHCP |
| **Renew lease** | Asks the DHCP server for a new lease |
| **Test connection** | Tests gateway, DNS servers, name resolution and the path MTU; each check appears in Activity as it finishes |
| **Refresh** | Reads all adapters again |
| **Tools** | Ping, DNS lookup, traceroute, TCP port check, ARP table, subnet calculator, MAC vendor lookup and DNS cache flush. Results appear as they come. See [Diagnostics and tools](diagnostics.md) |
| **...** | IP profiles, privacy and data, preferences, **Hide addresses**, the desktop shortcut, documentation, keyboard shortcuts, updates, about, and switching to the console menu |

In the standard and classic looks the same commands are in the menu bar: **File**, **Adapter**,
**View**, **Tools** and **Help**.

Commands that change settings ask first, then run in the background: the window stays usable,
a progress bar shows that something runs, and other changes wait. The window can't be closed
while a change is half done, because that would stop the backup and recovery halfway.

## Right-click menus

| Where | What you can do |
| --- | --- |
| An adapter | Configure IP, use DHCP, renew the lease, test the connection, **Rename**, copy its IPv4 address, MAC address or name, and open Windows **Network Connections** |
| Details | **Copy value** copies the value you clicked; **Copy all details** copies everything |
| Activity | **Copy** copies the selected lines, **Copy all** the whole list, **Clear** empties it |
| A tool's result | **Copy** copies the selected lines, **Copy all** the whole result |

To copy one result, select its line (hold `Ctrl` or `Shift` to select more) and press `Ctrl+C`.

## Rename an adapter

Right-click the adapter and choose **Rename**, or press `F2`. The dialog checks the new name while
you type: it can't be empty, longer than 64 characters, contain `\ / : * ? " < > |`, or be the name
of another adapter. If the script remembers this adapter, it remembers the new name. The console
menu renames adapters under option `6`.

## Hide addresses

**...** > **Hide addresses** (or `Ctrl+H`; in the standard and classic looks **View** > **Hide
addresses**) hides the last part of IPv4 addresses (`192.168.1.xxx`) and the last half of MAC
addresses (`00-11-22-xx-xx-xx`) in the adapter list, the details and Activity. Use it when you
share your screen or take a screenshot. Subnet masks stay visible, and **Copy** still copies the
full values. The choice is remembered.

## Keyboard

| Key | Action |
| --- | --- |
| `Ctrl+E` | Configure IP |
| `Ctrl+T` | Test connection |
| `F2` | Rename the adapter |
| `F5` | Refresh |
| `Ctrl+C` | Copy the selected Activity lines (or the selected lines of a tool's result) |
| `Ctrl+H` | Hide or show addresses |
| `Ctrl+,` | Preferences |
| `Ctrl+L` | Switch to the console menu |
| `F1` | Keyboard shortcuts |
| `Esc` | Close a dialog |

## Smaller screens

The window fits the screen it opens on. When it is narrow, the command buttons show only their
icon (point at one to see its name); narrower still, the details move below the adapter list. On a
low screen the Activity pane gets smaller. Drag the dividers to change the sizes.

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
servers, an adapter added or removed. This happens quietly, so the buttons don't flicker. Turn it
off under **Preferences** with **Watch adapters and report changes in Activity**.

## Traffic monitor

**Tools** > **Traffic monitor** (also on the right-click menu of an adapter) shows how fast the
adapter downloads and uploads, refreshed every second, with a graph of the last two minutes. Pick
another adapter in the dialog to watch that one instead. **Pause** stops the graph; the summary
under it shows the peak speeds and how much was received and sent since the monitor opened.

The speeds count all traffic of the adapter, not only that of this script. Nothing is sent
anywhere to measure them: Windows already counts the bytes.

## Desktop shortcut

**...** > **Add desktop shortcut** (in the standard and classic looks **File** > **Add desktop
shortcut**) puts a **Network Configuration** shortcut on your desktop. It starts the script in
Windows PowerShell and follows your choice of GUI or CLI under Preferences.

When the window is your choice, the shortcut opens it without a console window (Windows 10
version 2004 or later). The startup question and the console menu open in a console window, and
so does **Switch to the console menu**.

When the shortcut exists, the same command removes it. When it opens another copy of the script,
or is an older shortcut that still shows a console window, the command updates it.

## Back to the console

**...** > **Switch to the console menu** closes the window and opens the console menu. Its `G` key
opens the window again.
