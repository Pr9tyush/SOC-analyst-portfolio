# Networking — Network+ & Red Team Foundation

#networking #networkplus #redteam #active-directory

## 1. OSI & TCP/IP Models

| OSI Layer | PDU | Protocols | Devices | Security Relevance |
|---|---|---|---|---|
| 7 Application | Data | HTTP, DNS, SSH, SMTP, Kerberos (88) | — | C2, phishing, SQLi, DNS tunneling, AD auth |
| 6 Presentation | Data | TLS/SSL, ASCII, JPEG | — | Cert issues, encryption |
| 5 Session | Data | NetBIOS, RPC (135) | — | SMB sessions, DCOM |
| 4 Transport | Segment / Datagram | **TCP, UDP** | — | Port scans, SYN floods |
| 3 Network | Packet | **IP, ICMP** | **Router, L3 Switch** | IP spoofing, ping sweeps, routing |
| 2 Data Link | Frame | Ethernet, ARP, VLAN (802.1Q) | **Switch, Bridge, AP** | ARP spoofing, VLAN hopping |
| 1 Physical | Bits | Cables, WiFi radio | **Hub, Repeater, NIC** | Cable cut, RF jamming |

**TCP/IP 4-Layer Model:**
- Application = OSI 5–7
- Transport = OSI 4
- Internet = OSI 3
- Network Interface = OSI 1–2

---

## 2. Media, Cables & Connectors

| Cable | Speed / Distance | Notes |
|---|---|---|
| Cat5e | 1 Gbps / 100m | Common |
| Cat6 | 10 Gbps / 55m (or 1Gbps/100m) | Better shielding |
| Cat6a | 10 Gbps / 100m | Thicker, 10G full run |
| Coax (RG-6) | Cable internet | — |
| Fiber SM | Long distance (km) | Yellow jacket, small core |
| Fiber MM | Short distance (up to 550m) | Orange/aqua jacket, larger core |

- **T568A vs T568B:** RJ45 pinout standards (B more common).
- **Straight-through:** different device types (PC→Switch, Switch→Router).
- **Crossover:** same device types (Switch→Switch, PC→PC, Router→Router).
- **Rollover:** console cable (PC to Router/Switch console port).
- **UTP / STP:** Unshielded vs Shielded Twisted Pair.
- **Plenum:** fire-resistant jacket for air ducts.

---

## 3. Network Devices & Topologies

| Device | Layer | Function |
|---|---|---|
| Hub | L1 | Broadcasts to all ports |
| Switch | L2 | Forwards by MAC table |
| Router | L3 | Routes between networks |
| Access Point | L2 | Wireless to wired bridge |
| Firewall | L3–L7 | Filters traffic |
| Load Balancer | L4–L7 | Distributes traffic |
| Proxy | L7 | Intermediary |
| NIC | L1/L2 | Network interface |

**Topologies:**
- **Star:** all devices to central switch (common LAN)
- **Full Mesh:** every node to every node
- **Partial Mesh:** some redundant links
- **Spine-Leaf:** data center (every leaf to every spine)
- **Three-tier:** Access → Distribution → Core
- **WAN:** point-to-point, hub-and-spoke, full mesh

---

## 4. IP Addressing & Subnetting

### Private Ranges
- `10.0.0.0/8`
- `172.16.0.0/12`
- `192.168.0.0/16`
- `169.254.0.0/16` = APIPA (DHCP failed)
- `127.0.0.0/8` = Loopback

### CIDR / Block Size / Usable Hosts

| CIDR | Mask | Block Size | Usable Hosts |
|---|---|---|---|
| `/24` | 255.255.255.0 | 256 | 254 |
| `/25` | 255.255.255.128 | 128 | 126 |
| `/26` | 255.255.255.192 | 64 | 62 |
| `/27` | 255.255.255.224 | 32 | 30 |
| `/28` | 255.255.255.240 | 16 | 14 |
| `/29` | 255.255.255.248 | 8 | 6 |
| `/30` | 255.255.255.252 | 4 | 2 |

**Formula:**
- Host bits = `32 - CIDR`
- Block size = `2^(host bits)`
- Usable hosts = `block size - 2`
- Magic number = `256 - last mask octet`

### Subnetting Method
1. Find block size.
2. Find which block the last octet falls in.
3. First address = Network, last address = Broadcast.
4. Usable = Network+1 to Broadcast-1.

**Shortcut:**
- `last octet ÷ block size` → drop decimal → multiply back = **Network**
- `Network + block size − 1` = **Broadcast**

### Worked Examples
- `192.168.1.70/26` → block 64 → 64–127 → **Network .64 | Broadcast .127**
- `172.16.10.45/27` → block 32 → 32–63 → **Network .32 | Broadcast .63**
- `192.168.5.222/29` → block 8 → 216–223 → **Network .216 | Broadcast .223**
- `10.0.0.200/28` → block 16 → 192–207 → **Network .192 | Broadcast .207**
- `192.168.1.0/24` → `/30` = 4 addrs → `256 / 4 = 64` `/30` subnets

### IPv6
- 128 bits, hex, colons (`2001:db8::1`)
- **Global Unicast:** `2000::/3`
- **Link-Local:** `fe80::/10`
- **Multicast:** `ff00::/8`
- **Loopback:** `::1`
- **SLAAC:** stateless autoconfig
- **DHCPv6:** stateful assignment

### NAT / PAT
- **NAT:** private ↔ public IPs (1:1)
- **PAT:** many private IPs share one public IP using source ports (NAT overload)

---

## 5. Switching, VLANs & STP

- Switch forwards by **destination MAC** using MAC address table.
- Unknown unicast → **flood within VLAN** (except incoming port).
- **Access port:** one VLAN, untagged (PCs).
- **Trunk port:** multiple VLANs, tagged with **802.1Q**.
- **Native VLAN:** untagged VLAN on trunk (default VLAN 1; change for security).
- **Inter-VLAN routing:** Router-on-a-stick (`encapsulation dot1Q`) or L3 switch.
- **STP:** prevents L2 loops. **Root Bridge** = lowest **Bridge ID = Priority (32768) + MAC**.
- **Port Security:** restrict MACs per port.
- **LACP:** link aggregation.

**Router-on-a-stick:** `encapsulation dot1Q <vlan>` tells the router which VLAN tag belongs to that subinterface.

---

## 6. Routing (Network+)

### Route Codes & Administrative Distance (AD)
| Code | Route | AD |
|---|---|---|
| `C` | Connected | 0 |
| `S` | Static | 1 |
| `S*` | Default static (`0.0.0.0/0`) | 1 |
| `eBGP` | External BGP | 20 |
| `D` | EIGRP | 90 |
| `O` | OSPF | 110 |
| `R` | RIP | 120 |
| `iBGP` | Internal BGP | 200 |

### Route Selection Rules (Order Matters)
1. **Longest Prefix Match** wins (`/16` beats `/8`).
2. Same prefix → **lowest AD** wins.
3. Same AD → **lowest metric** wins.

### Static & Default Route
- Static: manually route a specific network to a next hop.
- Default (`0.0.0.0/0`): catch-all for anything not in the table.
- Cisco syntax: `0.0.0.0/0` = `0.0.0.0 0.0.0.0`.

### Dynamic Routing
- **RIP:** distance-vector, hop count (max 15), AD 120
- **OSPF:** link-state, cost, Area 0, AD 110
- **EIGRP:** Cisco, AD 90
- **BGP:** path-vector, internet backbone, AD 20/200

---

## 7. Network Services

- **DNS:** A, AAAA, CNAME, MX, TXT, SRV; **UDP 53** (TCP 53 for large/zone transfer)
- **DHCP:** **DORA** (Discover, Offer, Request, Ack); **UDP 67** server / **UDP 68** client
- **DHCP relay:** `ip helper-address <DHCP_IP>`
- **NTP:** UDP 123
- **SNMP:** UDP 161/162
- **Syslog:** UDP 514
- **LDAP:** TCP 389 / 636
- **Kerberos:** TCP/UDP 88
- **AD SRV:** `_ldap._tcp.dc._msdcs.domain`

---

## 8. Wireless & Security

- 802.11 a/b/g/n/ac/ax; 2.4/5/6 GHz
- 2.4 GHz non-overlapping channels: **1, 6, 11**
- 802.11ac = WiFi 5; 802.11ax = WiFi 6/6E
- WEP (broken), WPA, WPA2, WPA3
- PSK (home) vs Enterprise (802.1X + RADIUS)
- Firewalls, ACLs, IDS (alert) vs IPS (block inline), VPN (IPsec, SSL/TLS)
- RADIUS (UDP 1812/1813), TACACS+ (TCP 49), AAA = AuthN, AuthZ, Accounting
- Zero Trust

---

## 9. Cloud, WAN & Troubleshooting

### Cloud
- **IaaS:** manage OS/apps (EC2)
- **PaaS:** manage apps only (Azure App Service)
- **SaaS:** use software (Gmail, Office 365)
- **VPC:** isolated private cloud network
- **Hypervisor:** Type 1 bare-metal (ESXi); Type 2 hosted (VirtualBox)
- **Containers:** share OS kernel (Docker)

### WAN
- DSL / Cable / Fiber / Satellite
- MPLS, SD-WAN, 4G/5G

### Troubleshooting Commands
- `ping`, `traceroute`/`tracert`, `ipconfig`/`ip a`, `nslookup`/`dig`, `netstat`/`ss`
- Cisco: `show ip interface brief`, `show ip route`, `show vlan brief`, `show interfaces trunk`

---

## 10. AD Ports & Protocol Map
| Port | Protocol | Use |
|---|---|---|
| 53 | DNS | DC discovery via SRV |
| 88 | Kerberos | TGT/TGS, AS-REP, Kerberoasting |
| 135 | RPC | Enumeration, DCOM |
| 139/445 | SMB | Shares, lateral movement |
| 389/636 | LDAP/LDAPS | User/group/ACL enumeration |
| 3268 | Global Catalog | Domain-wide LDAP |
| 5985/5986 | WinRM | Remote execution |

---

## 11. Key Commands (Linux & Windows)

### Linux
```bash
ip a
ip route
ip neigh
ss -tulnp
ss -tnp
dig google.com +short
journalctl -u ssh --since "5 minutes ago"
