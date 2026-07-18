# Basic Network Sniffer (Python + Scapy)

An educational packet sniffer for a cybersecurity internship/academic project.
It captures live traffic, parses Ethernet/IP/TCP/UDP/ICMP layers, prints
color-coded output, tracks protocol statistics, and can export results to CSV.

---

## 1. How Packet Sniffing Works (Brief Explanation)

Every network interface card (NIC) normally only processes frames addressed
to it. A **sniffer** puts the NIC into **promiscuous mode**, so it captures
*all* frames passing through the network segment, not just ones addressed
to your machine.

Each captured frame is a stack of layers (the OSI/TCP-IP model):

```
Ethernet Frame (Layer 2 - MAC addresses)
   └── IP Packet (Layer 3 - source/destination IP)
          └── TCP / UDP / ICMP Segment (Layer 4 - ports, flags)
                 └── Application Data / Payload (Layer 5-7, e.g. HTTP text)
```

**Scapy** is a Python library that:
- Opens a raw socket / uses libpcap (via Npcap on Windows) to capture frames.
- Automatically **dissects** each frame into its layers (`Ether`, `IP`,
  `TCP`, `UDP`, `ICMP`, `Raw`), so you can access fields like `packet[IP].src`
  directly instead of manually parsing bytes.
- Provides `sniff()`, which handles the capture loop and calls your own
  Python function (a "callback") once per packet.

This project's `process_packet()` function is that callback — it reads the
fields Scapy already parsed and prints/logs them.

---

## 2. Requirements / Dependencies

- Python 3.8+
- [Scapy](https://scapy.net/) — packet capture & dissection
- [colorama](https://pypi.org/project/colorama/) — cross-platform colored terminal text
- **Npcap** (Windows only) — provides the packet-capture driver Scapy needs
  ([download here](https://npcap.com/#download), install with "WinPcap API-compatible mode" checked)
- On Linux/Mac, `libpcap` is normally already present.

---

## 3. Installation (Step by Step)

```bash
# 1. Clone/copy the project folder, then move into it
cd network_sniffer

# 2. (Recommended) create a virtual environment
python3 -m venv venv
source venv/bin/activate        # Linux/Mac
venv\Scripts\activate           # Windows

# 3. Install dependencies
pip install -r requirements.txt

# Windows only: also install Npcap from https://npcap.com/#download
```

---

## 4. Usage

Packet sniffing needs elevated privileges because it opens raw sockets.

```bash
# Linux / Mac (root required)
sudo python3 network_sniffer.py --count 30

# Windows (run terminal "as Administrator")
python network_sniffer.py --count 30
```

### Command-line options

| Flag | Description | Example |
|------|-------------|---------|
| `-c`, `--count` | Number of packets to capture (default 20) | `-c 50` |
| `-f`, `--filter` | Only show one protocol: `TCP`, `UDP`, or `ICMP` | `-f TCP` |
| `-i`, `--iface` | Specific network interface | `-i eth0` |
| `-o`, `--output` | Save results to a CSV file | `-o results.csv` |

Full example:

```bash
sudo python3 network_sniffer.py -c 50 -f TCP -o tcp_capture.csv
```

---

## 5. Sample Output

```
======================================================================
        BASIC NETWORK SNIFFER (Educational Use Only)
======================================================================
Interface     : eth0
Packet Count  : 5
Protocol Filt : None (capture all)
Press Ctrl+C to stop early.

----------------------------------------------------------------------
[1] 2026-07-18 14:02:11  |  Protocol: TCP  |  Length: 74 bytes
  Ethernet : MAC aa:bb:cc:dd:ee:ff -> 11:22:33:44:55:66
  IP       : 192.168.1.10  ->  142.250.72.14
  Ports    : 52344  ->  443
----------------------------------------------------------------------
[2] 2026-07-18 14:02:11  |  Protocol: UDP  |  Length: 62 bytes
  IP       : 192.168.1.10  ->  192.168.1.1
  Ports    : 51820  ->  53
  Payload  : query example.com type A

======================================================================
                CAPTURE SUMMARY REPORT
======================================================================
Total Packets Captured : 5
  TCP   Packets        : 3
  UDP   Packets        : 2
  ICMP  Packets        : 0
  Other Packets        : 0
======================================================================

[INFO] Packet details saved to 'results.csv'
```

(In a real terminal, TCP lines appear green, UDP cyan, ICMP yellow.)

---

## 6. Code Structure

| Section | Purpose |
|---------|---------|
| Imports | Load Scapy, colorama, csv, argparse |
| Global state | `stats` (Counter), `packet_log` (list for CSV), packet counter |
| `process_packet()` | Callback run per packet: parses Ethernet/IP/TCP/UDP/ICMP/payload, filters, logs, prints |
| `save_to_csv()` | Writes `packet_log` to a CSV file |
| `print_summary()` | Prints total + per-protocol counts |
| `parse_arguments()` | Defines `-c`, `-f`, `-i`, `-o` CLI flags |
| `main()` | Wires everything together; wraps `sniff()` in try/except for permission/interface/keyboard errors |

---

## 7. Security & Ethical Considerations

- **Get authorization first.** Only sniff traffic on networks/devices you own
  or have explicit written permission to test. Unauthorized interception can
  violate laws such as India's IT Act 2000 (Sections 43, 66), the US
  Computer Fraud and Abuse Act, or the UK Computer Misuse Act.
- **Sensitive data exposure.** Unencrypted protocols (HTTP, Telnet, FTP) can
  leak credentials in plaintext — handle any captured payload responsibly and
  never store/share it beyond the scope of your authorized test.
- **Use isolated lab environments** (e.g. your own home network, a VM lab,
  or a CTF range) for practice.
- **Encryption is the real defense**: HTTPS/TLS, VPNs, and SSH prevent
  meaningful payload sniffing even if traffic is captured.
- **Promiscuous mode caution**: on shared networks (offices, cafes) sniffing
  can capture other people's traffic — this is generally illegal without
  consent even if technically possible.

---

## 8. Future Enhancements

- Add a live terminal dashboard (e.g. using `rich`) with auto-refreshing stats.
- Detect suspicious patterns (port scans, ARP spoofing, SYN floods).
- Add DNS query/response parsing and HTTP header extraction.
- Support saving raw `.pcap` files (`scapy.utils.wrpcap`) for Wireshark analysis.
- Add a GUI (Tkinter/PyQt) or simple web dashboard (Flask) front-end.
- IPv6 support and VLAN tag parsing.
- Real-time alerting (email/webhook) on defined trigger conditions.

