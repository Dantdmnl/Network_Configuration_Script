# Backups and recovery

Every change to an adapter starts with a backup and ends with a check. When a step fails, the
script puts the old settings back.

## What is backed up

Before a static or DHCP change, the script saves the adapter's IPv4 addresses and prefixes, default
routes with their metrics, DNS servers and whether DHCP was on, in both the active and the
persistent store. If it can't read these settings, it doesn't change anything.

Before an [IPv6 change](ip-settings.md#ipv6) the backup also holds whether IPv6 is on, the static
IPv6 addresses and gateways of both stores, router discovery, DHCPv6 and the IPv6 DNS servers.

Backups are JSON files in `%APPDATA%\Network_Configuration_Script\Backups`. The five newest of each
kind are kept and backups older than 30 days are removed.

## Recovery

When an address, gateway, DNS or final check fails, the script:

1. Removes what it applied.
2. Restores the addresses, routes, DNS servers and DHCP state from the backup, and waits for a
   DHCP lease when the adapter used DHCP before. A failed IPv6 change restores the IPv6 settings
   the same way, and IPv6 on or off.
3. Reports whether recovery succeeded.

Recovery is best effort: a driver, cable or DHCP server can stop it. When the report says recovery
is incomplete, open the backup file and restore the settings by hand in **Settings > Network &
internet** or with `Set-NetIPAddress`, from the console of the machine.

## Before you change a remote machine

- Use the console of the machine or virtual machine, not a Remote Desktop session over the adapter
  you are changing.
- On a virtual machine, take a snapshot first.
