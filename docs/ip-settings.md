# IP settings and DHCP

The script sets an adapter's IPv4 address, subnet, default gateway and DNS servers, or hands them
to DHCP. It changes nothing else: IPv6, other adapters and custom routes stay as they are.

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

**Window:** **Renew lease**. The adapter must use DHCP and be connected. The result, with the new
lease times, appears in the details.

## After a change

- The window refreshes the list and details, and writes the result in Activity.
- Use **Test connection** (window) or `T` (console) to check gateway, DNS and internet access.
- The backup stays in the backups folder; the five newest are kept.

## When it goes wrong

See [Backups and recovery](backup-and-recovery.md) and [Troubleshooting](troubleshooting.md).
