# Terms explained

**Adapter**
: A network connection Windows knows: a network card, Wi-Fi, or a virtual one from Hyper-V,
  VMware or a VPN client.

**APIPA address**
: An address from `169.254.0.0/16` that Windows gives itself when no DHCP server answers. With it
  the adapter usually can't reach anything beyond its own cable.

**DHCP**
: A service, usually in the router, that hands out addresses, gateway and DNS servers. A *lease* is
  the time an address is handed out for.

**DNS server**
: The server that turns names such as `example.com` into addresses.

**Default gateway**
: The router that traffic for other networks goes to; usually the address ending in `.1`.

**MAC address**
: The hardware address of an adapter, such as `00-11-22-33-44-55`. The first six digits identify the
  manufacturer.

**MTU**
: The largest packet that passes without being split. Usually 1500 bytes; less over some VPNs and
  DSL lines.

**Prefix length** and **subnet mask**
: Two ways to write the size of a subnet: `/24` is the same as `255.255.255.0`.

**Profile**
: A saved set of static IPv4 settings. See [IP profiles](profiles.md).

**Static address**
: Settings entered by hand instead of received from DHCP.
