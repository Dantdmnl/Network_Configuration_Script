# The console menu

The console menu does everything the window does, plus the live monitor and the log viewer. It
works in any console, also over a remote PowerShell session.

[![The console menu](assets/cli.png){ loading=lazy }](assets/cli.png){ .glightbox }

The header shows the selected adapter, whether logging is on, and the adapter's status. Press a
key to choose; `Esc` redraws the menu.

## Keys

| Key | Action |
| --- | --- |
| `1` | Set a static IPv4 address. See [IP settings and DHCP](ip-settings.md) |
| `2` | Enable DHCP (asks first) |
| `3` | View the current configuration, IPv4 and IPv6 |
| `4` | Save the current settings as an [IP profile](profiles.md) |
| `5` | IP profiles: apply to any adapter, edit or delete |
| `6` | Switch to another adapter. The choice is remembered |
| `7` | [IPv6 settings](ip-settings.md#ipv6): static, automatic, or IPv6 on or off; `4` renews a DHCPv6 lease |
| `T` | Connectivity test |
| `N` | DNS lookup |
| `R` | Traceroute |
| `O` | TCP port check |
| `A` | Neighbor table: IPv4 (ARP) and IPv6 neighbors |
| `S` | Subnet calculator |
| `M` | [Live monitor](monitor.md) |
| `I` | Adapter details: MAC address, speed, status, Wi-Fi |
| `V` | MAC vendor lookup (the only action that sends data online, besides the update check) |
| `Q` | Quick DHCP: asks, then switches to DHCP with one renewal attempt |
| `D` | Flush the DNS cache |
| `L` | Query the log. See [Privacy and data](privacy.md#the-log) |
| `P` | Privacy controls |
| `U` | [Updates](updates.md): Enter checks for updates, `S` changes the update source |
| `C` | Refresh the menu |
| `E` | Export the settings of all adapters to a CSV or JSON file in Documents |
| `W` | [Wi-Fi](diagnostics.md#wi-fi): the connection of the Wi-Fi adapter, then nearby networks and channels, the Windows Wi-Fi report, or the adapter's driver and what it supports |
| `G` | Open the [window](window.md) |
| `0` | Exit |

## Prompts

- Questions accept `y`, `yes`, `n` and `no`. An empty answer takes the default, shown in capitals,
  such as `[y/N]`.
- Nothing is changed until the last confirmation; answer `n` to stop there.
- At a DNS server prompt, type `cloudflare`, `google`, `quad9` or `opendns` to fill in both
  servers of that service.
- The DNS lookup, traceroute and port check list your recent host names and DNS servers; type
  the number of one to use it again.

## Without the window

Start with `-StartupMode CLI` to skip the question at startup, or choose **Always open the
console menu**. The console menu needs only Windows PowerShell 5.1.
