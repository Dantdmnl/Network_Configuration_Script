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
: The router that traffic for other networks goes to; usually the address ending in `.1`. For
  IPv6 it is often the router's link-local address, such as `fe80::1`.

**IPv6 address types**
: *Global* addresses work on the internet. *Unique local* addresses (`fd00::/8`) are private, like
  `192.168.x.x`. Every adapter with IPv6 also has a *link-local* address (`fe80::`) that only works
  on its own network. *Temporary* addresses are global addresses Windows changes regularly for
  privacy and uses for outgoing connections.

**MAC address**
: The hardware address of an adapter, such as `00-11-22-33-44-55`. The first six digits identify the
  manufacturer.

**MTU**
: The largest packet that passes without being split. Usually 1500 bytes; less over some VPNs and
  DSL lines.

**Neighbor table**
: The addresses on the local network Windows has seen, with their MAC addresses: ARP for IPv4,
  neighbor discovery for IPv6.

**Prefix length** and **subnet mask**
: Two ways to write the size of a subnet: `/24` is the same as `255.255.255.0`. IPv6 uses only the
  prefix length; a network with devices is almost always a `/64`.

**Profile**
: A saved set of static IPv4 settings, optionally with a static IPv6 address. See
  [IP profiles](profiles.md).

**Router advertisement**
: How an IPv6 router tells devices the network's prefix and itself as the gateway. Windows then
  makes its own addresses (SLAAC); DHCPv6 can add addresses and DNS servers.

**Static address**
: Settings entered by hand instead of received from DHCP.
