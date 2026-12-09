# Diagnostics and tools

In the window the tools are under **Tools**; each opens a dialog that shows the result and can copy
it. In the console menu they have their own key.

| Tool | Console key | What it shows |
| --- | --- | --- |
| Connectivity test | `T` | Gateway, public and local DNS servers, name resolution and path MTU, with a summary |
| Ping | (window only) | Replies and response times, then sent, received, loss, minimum, maximum and average |
| DNS lookup | `N` | Records of a name (A, AAAA, CNAME, MX, NS, PTR, SOA, SRV, TXT), from the system DNS or a server you choose |
| Traceroute | `R` | The routers between this PC and a destination, optionally with their names |
| TCP port check | `O` | Whether each port accepts a connection. *Closed* can also mean a firewall drops it |
| ARP table | `A` | The IPv4 neighbors Windows knows, with their MAC addresses |
| Subnet calculator | `S` | Network, broadcast, mask, wildcard and host range of an address |
| MAC vendor lookup | `V` | The manufacturer of a network card |
| Flush DNS cache | `D` | Clears the Windows DNS cache, so names are looked up again |
| Traffic monitor | (window only; the console has the [live monitor](monitor.md)) | Download and upload speed of an adapter, with a two-minute graph. See [The window](window.md#traffic-monitor) |

## Connectivity test

**Window:** **Test connection**. **Console:** `T`.

The test pings the gateway, well-known public DNS servers and the adapter's own DNS servers, resolves two
well-known names and finds the largest packet that reaches the gateway unfragmented (the path MTU,
at most 13 pings). The result is **NETWORK OK** when the gateway answers and DNS works.

Some routers and DNS servers don't answer ping. A failed ping is then not a fault: check name
resolution in the same result.

## MAC vendor lookup

The lookup sends the first six hexadecimal digits of the MAC address (the vendor prefix) to
`api.macvendors.com`. Nothing else is sent. Results are kept for the session, so repeating a lookup
does not send it again. The script never looks up vendors by itself.
