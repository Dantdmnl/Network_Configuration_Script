# Live monitor

The console's live monitor follows the selected adapter and prints every change with the time:
link up or down, address, gateway, DNS servers, DHCP state and Wi-Fi network. It shows a heartbeat
every 60 seconds when nothing changes and puts the state in the console title.

Press `M` in the console menu to start it.

| Key | Action |
| --- | --- |
| `D` | Diagnose: gateway, DNS and internet |
| `S` | Show the current status |
| `P` | Traffic statistics since the monitor started |
| `C` | Clear the screen |
| `Q` or `Esc` | Stop monitoring |

Monitor events go to the log only when logging is on, with IP addresses masked.

The window reports the same kind of changes in its Activity pane while it is open; see
[Watching adapters](window.md#watching-adapters).
