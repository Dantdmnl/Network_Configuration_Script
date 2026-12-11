# IP settings and DHCP

The script sets an adapter's IPv4 address, subnet, default gateway and DNS servers, or hands them
to DHCP. [IPv6](#ipv6) has its own settings. Other adapters and custom routes stay as they are.

## Set a static address

**Window:** select the adapter, choose **Configure IP**, then **Use these settings**.
**Console:** press `1`.

| Field | Example | Notes |
| --- | --- | --- |
| IPv4 address | `192.168.1.25` | Not the network or broadcast address of its subnet |
| Subnet mask or prefix | `255.255.255.0` or `24` | Both forms work |
| Default gateway | `192.168.1.1` | Optional. Must be in the same subnet, and not the address itself |
| Preferred DNS server | `192.168.1.1` | Required |
| Alternate DNS server | `9.9.9.9` | Optional |

When you choose **Apply**, the window shows what is wrong next to each field. It also warns before
applying when the address ends in `.1` but the gateway is something else, because `.1` is usually
the router.

Before applying, the script:

1. Saves a [backup](backup-and-recovery.md) of the adapter's current settings.
2. Checks whether another device on the network answers on the address, and asks whether to
   continue when one does.
3. Warns when you are in a Remote Desktop session, because the change can end it.

It then applies the address, gateway and DNS servers separately, and checks each result. If one
step fails, it restores the backup and reports whether that worked.

## Switch to DHCP

**Window:** **Use DHCP**, or **Configure IP** > **Get settings automatically (DHCP)**.
**Console:** press `2`, or `Q` for Quick DHCP.

The script asks first, because DHCP replaces the address, gateway and DNS servers. It removes
static addresses and default routes, turns on DHCP for the address and DNS, and waits up to 30
seconds for a lease. When no DHCP server answers, Windows gives the adapter a `169.254.x.x`
address; the window shows **no DHCP answer** next to it.

## Renew a lease

**Window:** **Renew lease**. The adapter must be connected and use DHCP, or have an IPv6 address
from a DHCPv6 server; the script renews each lease the adapter has. The result, with the new
lease times, appears in the details.
**Console:** `7`, then `4`, renews a DHCPv6 lease.

Addresses from router advertisements (most home and office IPv6) have no lease: Windows renews
them by itself.

## Public DNS servers

**Configure IP** and the IPv6 settings have a **Fill in public DNS servers** list: choosing
Cloudflare, Google, Quad9 or OpenDNS fills in both DNS servers of that service. In the console,
type the service's name at the DNS prompt. Nothing is sent anywhere until you apply the settings.

## IPv6

**Window:** right-click the adapter and choose **IPv6 settings...**, or **Configure IP** >
**IPv6 settings...**. In the standard window it is also under **Adapter**.
**Console:** press `7`.

The IPv6 settings show how the adapter gets IPv6 now, then offer three choices. IPv4 does not
change with any of them.

| Choice | What it does |
| --- | --- |
| Get IPv6 settings automatically | Turns on router discovery and DHCPv6, removes static IPv6 addresses, gateway and DNS servers. On a network without IPv6 the adapter keeps only its link-local address; that is not an error |
| Use these settings | A static IPv6 address. Router discovery and DHCPv6 are turned off and the automatic addresses removed, so only your address is used. The link-local `fe80::` address stays |
| Turn IPv6 off for this adapter | Turns off the adapter's IPv6 protocol. When IPv6 is off, the only choice is to turn it on again |

| Field | Example | Notes |
| --- | --- | --- |
| IPv6 address | `fd12:3456:789a:1::10` | A global or unique local (`fd00::/8`) address. Not link-local, multicast or loopback. Without `/64` |
| Prefix length | `64` | Empty means 64. Other lengths are allowed after a warning: networks with devices almost always use /64 |
| Default gateway | `fe80::1` | Optional. A link-local address (what routers announce) or an address inside the prefix |
| DNS servers | `2606:4700:4700::1111` | Optional: IPv4 DNS servers answer IPv6 lookups too |

Microsoft advises against turning IPv6 off: Windows prefers it and some features expect it. Turn
it off only for an adapter whose network has broken IPv6.

Like IPv4 changes, IPv6 changes start with a [backup](backup-and-recovery.md) and restore it when a
step fails. Windows checks a static address for duplicates on the network first; a duplicate
stops the change.

## After a change

- The window refreshes the list and details, and writes the result in Activity.
- Use **Test connection** (window) or `T` (console) to check gateway, DNS and internet access.
- The backup stays in the backups folder; the five newest are kept.

## When it goes wrong

See [Backups and recovery](backup-and-recovery.md) and [Troubleshooting](troubleshooting.md).
