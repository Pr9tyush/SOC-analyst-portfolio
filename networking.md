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


Flags: ss -tulnp
-t TCP

-u UDP

-l listening

-n numeric

-p process (needs sudo to see other users' processes)

ARP Spoofing Indicator
ip neigh shows IP ↔ MAC. If gateway/DNS IP suddenly changes MAC, or one IP has two MACs → ARP spoofing / MITM.

Wireshark Filters
text
ip.addr == 10.0.2.15              # all traffic to/from host
tcp.port == 443                   # HTTPS
tcp.port == 22                    # SSH
dns                               # DNS queries/responses
tcp.flags.syn == 1                # SYN (scans/handshake)
tcp.flags.reset == 1              # RST (closed/aborted)
http.request.method == "GET"      # cleartext HTTP GET
tcp.stream == 0                   # one conversation
!(arp || icmp)                    # hide ARP/ICMP noise
Key Skills
Follow → TCP Stream: reconstruct one conversation.

Useful for: cleartext HTTP data, credentials, malware download, C2 patterns.

HTTPS is encrypted → gibberish.

It is an analysis tool, not an attack tool.

Statistics → Conversations: top talkers.

Color rules: Black = bad TCP, Red = errors, Green = HTTP.

Lab Findings
TCP handshake found on port 443 (SYN → SYN-ACK → ACK).

DNS: google.com resolved via 172.20.10.1 to 192.178.158.138, .100, .113, .139, .102, .101.

SSH was aborted at password prompt → no port 22 packets in capture.

Nmap & Scan Recognition
bash
sudo nmap -sS -p 1-100 10.0.2.2       # SYN scan (half-open, stealthy, root)
nmap -sT -p 22,80,443 10.0.2.2        # TCP connect scan (full handshake, noisy)
sudo nmap -sU -p 53,67,68 10.0.2.2    # UDP scan
sudo nmap -sV -O 10.0.2.2             # version + OS detection
sudo nmap -sn 10.0.2.0/24             # ping sweep
-sS vs -sT
-sS (SYN scan): sends SYN; on SYN-ACK sends RST instead of ACK. Does not complete handshake. Fast, stealthy, needs root.

-sT (connect scan): uses OS connect(), completes full 3-way handshake, then closes. No root needed, noisy, apps/logs see it.

SOC Detection Rules
Pattern	What it is
1 source → 200 different ports in 5 sec	Port scan
1 source → 1 port 500 times in 2 min	Brute force (SSH/RDP)
SYN with no SYN-ACK	filtered/closed
SYN → RST-ACK	port closed
SYN → SYN-ACK → RST	open, then reset
Quiz Corrections
DNS big response → TCP 53 fallback, not reset/not found.

ip route → mention default via <gw> dev <iface>.

ss -tulnp = listening only; ss -tnp = all TCP connections. -p needs sudo for other users' processes.

Many ports = scan. One port many times = brute force.

SYN → RST-ACK = closed. SYN → SYN-ACK → RST = open then reset.

Follow TCP Stream = analysis, shows cleartext exposure, not "hacking."

What I Learned
DNS is UDP 53 normally, TCP 53 for big replies/zone transfers.

TCP handshake = SYN → SYN-ACK → ACK. RST aborts.

ip route default gateway is where internet traffic leaves.

ss -tulnp shows exposed services on my machine.

Wireshark filters isolate handshakes, DNS, HTTP fast.

Nmap -sS half-open, -sT full connect.

200 different ports = scan; 500 hits on port 22 = brute force
