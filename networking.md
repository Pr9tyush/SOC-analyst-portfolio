# 01 — Networking for SOC

#soc #sprint #networking #day1

## Lab Baseline
- Interface: `eth0`
- Host IP: `10.0.2.15/24`
- Default Gateway / DNS Resolver: `172.20.10.1`
- Capture: `sudo tcpdump -i eth0 -w /tmp/capture.pcap -c 200` (15K)

---

## OSI Model (SOC view)

| Layer | PDU | Protocols | SOC relevance |
|---|---|---|---|
| 7 Application | Data | HTTP, DNS, SSH, SMTP | phishing, C2, SQLi, DNS tunneling |
| 6 Presentation | Data | TLS, ASCII, JPEG | cert issues, encryption |
| 5 Session | Data | NetBIOS, RPC | session hijacking, SMB |
| 4 Transport | Segment | TCP, UDP | port scans, SYN floods |
| 3 Network | Packet | IP, ICMP | spoofing, ping sweeps, routing |
| 2 Data Link | Frame | Ethernet, ARP | ARP spoofing, MAC flooding |
| 1 Physical | Bits | cables, WiFi | cable cut, RF jamming |

### TCP vs UDP
- **TCP**: connection-oriented, 3-way handshake (SYN → SYN-ACK → ACK), reliable, ordered.
  - Used by HTTP/HTTPS, SSH (22), SMB (445), RDP (3389).
- **UDP**: connectionless, fire-and-forget, fast.
  - Used by DNS (53), DHCP (67/68), SNMP (161), QUIC/HTTP3.

### DNS Rule
- Normally **UDP 53**.
- If response is too big (>512 bytes / EDNS0) or **zone transfer (AXFR)** → **TCP 53**.
- It does not just fail or reset.

### TCP Flags
- **SYN**: let's connect (handshake start / scan).
- **SYN-ACK**: open, agreed.
- **ACK**: got it.
- **RST**: stop / abort / refused.
  - `SYN → RST-ACK` = port closed.
  - `SYN → SYN-ACK → RST` = port open, then reset by app/ACL/firewall.

---

## Linux Networking Commands

```bash
ip a                          # interfaces + IPs
ip route                      # routing table (look for default via <gw> dev <iface>)
ip neigh                      # ARP/neighbor table (IP ↔ MAC)
ss -tulnp                     # listening TCP/UDP + process
ss -tnp                       # all TCP connections (listen + established)
cat /etc/resolv.conf          # DNS resolver config
dig google.com +short         # DNS lookup
nslookup google.com           # DNS lookup
ping -c 3 8.8.8.8             # reachability
curl -I https://example.com   # HTTP headers
nc -zv 10.0.2.2 53            # port test
