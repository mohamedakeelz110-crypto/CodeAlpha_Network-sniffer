# CodeAlpha_Network-sniffer

**CodeAlpha Cybersecurity Internship — Task: Basic Network Sniffer**

A Python + Scapy based tool that captures live network traffic and analyzes
Ethernet, IP, TCP/UDP/ICMP, and payload layers in real time.

---

## Features

- Live packet capture on any network interface
- Layer-by-layer breakdown: Ethernet → IP → TCP/UDP/ICMP → Payload
- Color-coded terminal output per protocol
- Optional protocol filter (`TCP` / `UDP` / `ICMP`)
- CSV export of captured packet data
- End-of-capture summary report (total + per-protocol counts)
- Graceful handling of permission and interface errors

---

## How It Works

A sniffer puts the network interface into promiscuous mode so it can read
all frames passing through, not just ones addressed to your machine. Each
frame is a stack of layers:

```
Ethernet (MAC addresses)
  └── IP (source/destination IP)
        └── TCP / UDP / ICMP (ports, flags)
              └── Payload (application data)
```

**Scapy** captures raw frames and automatically dissects them into these
layers, so the tool can read fields like `packet[IP].src` directly instead
of parsing raw bytes by hand.

---

## Requirements

- Python 3.8+
- [Scapy](https://scapy.net/)
- [colorama](https://pypi.org/project/colorama/)
- **Windows only:** [Npcap](https://npcap.com/#download) (check "WinPcap
  API-compatible mode" during install)

---

## Installation

```bash
git clone https://github.com/mohamedakeelz110-crypto/CodeAlpha_Network-sniffer.git
cd CodeAlpha_Network-sniffer

python3 -m venv venv
source venv/bin/activate        # Linux/Mac
venv\Scripts\activate           # Windows

pip install -r requirements.txt
```

---

## Usage

Packet sniffing needs elevated privileges (raw sockets).

```bash
# Linux / Mac
sudo python3 network_sniffer.py --count 30

# Windows (run terminal as Administrator)
python network_sniffer.py --count 30
```

| Flag | Description | Example |
|------|-------------|---------|
| `-c`, `--count` | Number of packets to capture (default 20) | `-c 50` |
| `-f`, `--filter` | Only capture one protocol: `TCP`, `UDP`, `ICMP` | `-f TCP` |
| `-i`, `--iface` | Specific network interface | `-i eth0` |
| `-o`, `--output` | Save results to CSV | `-o results.csv` |

Example:

```bash
sudo python3 network_sniffer.py -c 50 -f TCP -o tcp_capture.csv
```

---

## Sample Output

```
----------------------------------------------------------------------
[1] 2026-07-18 14:02:11  |  Protocol: TCP  |  Length: 74 bytes
  Ethernet : MAC aa:bb:cc:dd:ee:ff -> 11:22:33:44:55:66
  IP       : 192.168.1.10  ->  142.250.72.14
  Ports    : 52344  ->  443
----------------------------------------------------------------------

======================================================================
                CAPTURE SUMMARY REPORT
======================================================================
Total Packets Captured : 5
  TCP   Packets        : 3
  UDP   Packets        : 2
  ICMP  Packets        : 0
  Other Packets        : 0
======================================================================
```

---

## Code Structure

| Section | Purpose |
|---------|---------|
| `process_packet()` | Callback per packet — parses layers, filters, logs, prints |
| `save_to_csv()` | Writes captured data to CSV |
| `print_summary()` | Prints total + per-protocol counts |
| `parse_arguments()` | CLI flags: `-c`, `-f`, `-i`, `-o` |
| `main()` | Runs `sniff()`, wraps it in error handling |

---

## Security & Ethical Considerations

- Only run on networks/devices you own or are authorized to test.
- Unauthorized packet capture can violate laws such as India's IT Act 2000,
  the US CFAA, or the UK Computer Misuse Act.
- Unencrypted protocols (HTTP, Telnet, FTP) can leak plaintext credentials —
  handle any captured data responsibly.
- Use an isolated lab/VM/home network for practice.

---

## Future Enhancements

- Save raw `.pcap` files for Wireshark analysis
- Detect port scans / ARP spoofing / SYN floods
- DNS query/response and HTTP header parsing
- Web dashboard (Flask) or GUI front-end
- IPv6 and VLAN tag support

---

**Author:** Mohamed Akeel — [GitHub](https://github.com/mohamedakeelz110-crypto) · [LinkedIn](https://linkedin.com/in/mohamed-akeel-97b9a8328)
**Internship:** CodeAlpha — Cybersecurity Track
