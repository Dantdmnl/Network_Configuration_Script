# Diagnostics and tools

In the window the tools are under **Tools**; each opens a dialog that shows the result and can copy
it or save it as a text file (**Save...**). In the console menu they have their own key.

The host name, DNS server and port fields remember the last 10 values you used: open the list to
pick one again. The console lists recent ones with a number. The history stays on this PC and is
not shown while **Hide addresses** is on; see [Privacy and data](privacy.md).

| Tool | Console key | What it shows |
| --- | --- | --- |
| Connectivity test | `T` | Gateway, public and local DNS servers, name resolution, path MTU and IPv6, with a summary |
| Ping | (window only) | Replies and response times, then sent, received, loss, minimum, maximum and average. IPv4 or IPv6 |
| DNS lookup | `N` | Records of a name (A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT), from the system DNS or a server you choose (IPv4 or IPv6) |
| Traceroute | `R` | The routers between this PC and a destination, optionally with their names. For a name you choose IPv4 or IPv6; an address decides itself |
| TCP port check | `O` | Whether each port accepts a connection, over IPv6 or IPv4, whichever address of the name answers. *Closed* can also mean a firewall drops it |
| Neighbor table (ARP) | `A` | The neighbors Windows knows, with their MAC addresses: IPv4 (ARP), IPv6 (neighbor discovery) or both |
| Subnet calculator | `S` | IPv4: network, broadcast, mask, wildcard and host range. IPv6: network, range, number of addresses and /64 networks, and the address type |
| MAC vendor lookup | `V` | The manufacturer of a network card |
| Flush DNS cache | `D` | Clears the Windows DNS cache, so names are looked up again |
| Traffic monitor | (window only; the console has the [live monitor](monitor.md)) | Download and upload speed of an adapter, with a two-minute graph. See [The window](window.md#traffic-monitor) |
| Wi-Fi networks | `W`, then `1` | The Wi-Fi access points nearby: name, access point (BSSID), signal, band, channel, Wi-Fi generation and security, strongest first, and how many use each channel. See [Wi-Fi](#wi-fi) |
| Wi-Fi report | `W`, then `2` | The Windows Wi-Fi report of the last three days, in the browser |

## Wi-Fi

For a Wi-Fi adapter the details show the network, the signal (the percentage Windows gives and the
level in dBm), the Wi-Fi generation (Wi-Fi 4 to 7, and 6E on 6 GHz), band and channel, the access
point it uses (BSSID), the security, the receive and send rate, the Windows profile when its name
differs from the network, whether Windows uses a random hardware address on this network, and what
the adapter supports (Wi-Fi generations, bands and WPA3). The console shows the same under `I` and
`W`.

**Wi-Fi networks** (**Tools** in the window) asks Windows to scan first, so the list is current,
then lists every access point, marks the one you are connected to, and counts the access points per
channel. On 2.4 GHz only channels 1, 6 and 11 do not overlap; when your network uses another one,
the result says so.

**Wi-Fi report** has Windows write its own report (`netsh wlan show wlanreport`) and opens it: every
connection of the last three days, with why each one ended. Windows writes it to
`C:\ProgramData\Microsoft\Windows\WlanReport`; it stays on this PC.

The Wi-Fi tools use the selected adapter when it is a Wi-Fi adapter, otherwise the first Wi-Fi
adapter that is connected.

Since Windows 11 24H2, Windows gives Wi-Fi details (and the list of networks) only to apps with
location access. Without it the details say so, with where to turn it on: **Settings > Privacy &
security > Location**, then *Let desktop apps access your location*. The same happens when the
WLAN AutoConfig service is stopped.

A static IP address on Wi-Fi belongs to the adapter, not to the network: Windows uses it on every
network the adapter joins. Configure IP says so for a Wi-Fi adapter. For a laptop, keep DHCP and
reserve the address in the router instead.

## Connectivity test

**Window:** **Test connection**. **Console:** `T`.

The test pings the gateway, well-known public DNS servers and the adapter's own DNS servers, resolves two
well-known names and finds the largest packet that reaches the gateway unfragmented (the path MTU,
at most 13 pings). The result is **NETWORK OK** when the gateway answers and DNS works.

The test is about the adapter you chose. Pings leave from that adapter's address, so another
adapter (Wi-Fi next to a cable, a VPN) cannot answer for it, and names are resolved through that
adapter's own DNS servers.

Some routers and DNS servers don't answer ping. When a DNS server answers names but not pings, the
result shows a warning, not a failure.

### IPv6 in the test

Step 5 checks IPv6: the gateway from the adapter's link-local address, then two public IPv6 DNS
servers from its own global address. The summary has an IPv6 line:

| Result | Meaning |
| --- | --- |
| `[PASS]` | IPv6 reaches the internet |
| `[WARN]` | The adapter has IPv6, but the internet is not reachable over it. Apps fall back to IPv4, sometimes after a delay |
| `[INFO] local network only` | The adapter has a unique local (`fd00::`) address but no route to the internet |
| `[INFO] not offered` | The network gives no IPv6 address (only the link-local `fe80::` one). Common, and not a problem |
| `[INFO] turned off` | IPv6 is turned off for the adapter |

IPv6 does not change the overall result: many networks have no IPv6. An adapter with only IPv6
(no IPv4 address) is tested over IPv6 alone and passes as **NETWORK OK (IPv6 only)**.

## MAC vendor lookup

The lookup sends the first six hexadecimal digits of the MAC address (the vendor prefix) to
`api.macvendors.com`. Nothing else is sent. Results are kept for the session, so repeating a lookup
does not send it again. The script never looks up vendors by itself.

Addresses that are *locally administered* are not looked up: Windows makes them up for random Wi-Fi
addresses, and virtual and VPN adapters use them. They belong to no manufacturer, so the result says
so without going online.
