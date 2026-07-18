#!/usr/bin/env python3
"""
================================================================================
 Basic Network Sniffer using Scapy
================================================================================
Author : Akeel
Purpose: Educational / Academic Cybersecurity Project (CodeAlpha Internship)

DESCRIPTION:
    This tool captures live network packets on a chosen interface, parses
    Ethernet / IP / TCP / UDP / ICMP layers, prints readable, color-coded
    output to the terminal, keeps protocol statistics, and can export the
    captured data to a CSV file for later analysis.

LEGAL / ETHICAL NOTICE:
    Only run this on networks and machines you own or have explicit written
    permission to monitor. Unauthorized packet capture may violate computer
    misuse / wiretapping laws in your country (e.g. India's IT Act, 2000).
================================================================================
"""

# ------------------------------------------------------------------------
# SECTION 1: IMPORTS
# ------------------------------------------------------------------------
import sys
import csv
import argparse
import datetime
from collections import Counter

try:
    # Scapy is the core library used to sniff and dissect packets.
    from scapy.all import sniff, IP, TCP, UDP, ICMP, Ether, Raw, conf
except ImportError:
    print("[ERROR] Scapy is not installed. Install it with: pip install scapy")
    sys.exit(1)

# colorama gives us cross-platform (Windows/Linux/Mac) colored terminal text.
try:
    from colorama import init, Fore, Style
    init(autoreset=True)
    COLOR_ENABLED = True
except ImportError:
    # If colorama isn't installed, we fall back to plain text (no crash).
    COLOR_ENABLED = False

    class _Dummy:
        """Dummy fallback so Fore.XXX / Style.XXX don't break the code."""
        def __getattr__(self, name):
            return ""
    Fore = Style = _Dummy()


# ------------------------------------------------------------------------
# SECTION 2: GLOBAL STATE
# ------------------------------------------------------------------------
# We track statistics and a log of every packet's parsed fields so we can
# print a summary report and/or export to CSV at the end of the capture.
stats = Counter()          # e.g. stats['TCP'] += 1
packet_log = []            # list of dicts, one per packet, for CSV export
PACKET_COUNTER = {"count": 0}   # mutable counter usable inside the callback


# ------------------------------------------------------------------------
# SECTION 3: PACKET PROCESSING CALLBACK
# ------------------------------------------------------------------------
def process_packet(packet, protocol_filter=None):
    """
    This function is called by Scapy for every packet captured.
    It extracts fields layer-by-layer and prints/logs them.

    Layers explained:
        Ethernet (Layer 2) -> IP (Layer 3) -> TCP/UDP/ICMP (Layer 4)
                                            -> Raw payload (Application data)
    """
    PACKET_COUNTER["count"] += 1
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # ---- Ethernet Layer (Layer 2) ----
    # Contains MAC addresses; every packet on a LAN has this layer.
    eth_info = ""
    if packet.haslayer(Ether):
        eth = packet[Ether]
        eth_info = f"MAC {eth.src} -> {eth.dst}"

    # ---- IP Layer (Layer 3) ----
    # Only packets with an IP layer are analyzed for source/destination IP.
    if not packet.haslayer(IP):
        return  # Skip non-IP packets (e.g. ARP) for this basic sniffer

    ip_layer = packet[IP]
    src_ip = ip_layer.src
    dst_ip = ip_layer.dst
    length = len(packet)

    proto_name = "OTHER"
    src_port = dst_port = None
    payload = ""

    # ---- Transport Layer (Layer 4): TCP / UDP / ICMP ----
    if packet.haslayer(TCP):
        proto_name = "TCP"
        src_port = packet[TCP].sport
        dst_port = packet[TCP].dport
    elif packet.haslayer(UDP):
        proto_name = "UDP"
        src_port = packet[UDP].sport
        dst_port = packet[UDP].dport
    elif packet.haslayer(ICMP):
        proto_name = "ICMP"
    else:
        proto_name = "OTHER"

    # ---- Application Layer / Payload ----
    # Raw layer holds whatever data rides on top of TCP/UDP (e.g. HTTP text).
    if packet.haslayer(Raw):
        raw_bytes = bytes(packet[Raw].load)
        # Decode safely; show only printable preview, truncated for readability.
        try:
            payload = raw_bytes.decode("utf-8", errors="replace")
        except Exception:
            payload = str(raw_bytes)
        payload = payload.replace("\n", " ").replace("\r", "")[:80]

    # ---- Optional protocol filter ----
    # If the user requested only TCP/UDP/ICMP, skip everything else.
    if protocol_filter and proto_name != protocol_filter:
        return

    # ---- Update statistics ----
    stats[proto_name] += 1
    stats["TOTAL"] += 1

    # ---- Store record for CSV export ----
    record = {
        "timestamp": timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "protocol": proto_name,
        "src_port": src_port if src_port else "",
        "dst_port": dst_port if dst_port else "",
        "length": length,
        "payload": payload,
    }
    packet_log.append(record)

    # ---- Pick a color per protocol for readability ----
    color = {
        "TCP": Fore.GREEN,
        "UDP": Fore.CYAN,
        "ICMP": Fore.YELLOW,
        "OTHER": Fore.WHITE,
    }.get(proto_name, Fore.WHITE)

    # ---- Print formatted, color-coded packet info ----
    print(color + "-" * 70)
    print(color + f"[{PACKET_COUNTER['count']}] {timestamp}  |  Protocol: {proto_name}  |  Length: {length} bytes")
    if eth_info:
        print(color + f"  Ethernet : {eth_info}")
    print(color + f"  IP       : {src_ip}  ->  {dst_ip}")
    if src_port and dst_port:
        print(color + f"  Ports    : {src_port}  ->  {dst_port}")
    if payload:
        print(color + f"  Payload  : {payload}")
    print(Style.RESET_ALL, end="")


# ------------------------------------------------------------------------
# SECTION 4: CSV EXPORT
# ------------------------------------------------------------------------
def save_to_csv(filename="captured_packets.csv"):
    """Write all logged packet records to a CSV file."""
    if not packet_log:
        print(Fore.YELLOW + "[INFO] No packets to save.")
        return
    fieldnames = ["timestamp", "src_ip", "dst_ip", "protocol",
                  "src_port", "dst_port", "length", "payload"]
    try:
        with open(filename, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(packet_log)
        print(Fore.GREEN + f"[INFO] Packet details saved to '{filename}'")
    except Exception as e:
        print(Fore.RED + f"[ERROR] Failed to save CSV: {e}")


# ------------------------------------------------------------------------
# SECTION 5: SUMMARY REPORT
# ------------------------------------------------------------------------
def print_summary():
    """Print a summary of captured traffic broken down by protocol."""
    print("\n" + "=" * 70)
    print(Fore.MAGENTA + Style.BRIGHT + "                CAPTURE SUMMARY REPORT")
    print("=" * 70)
    total = stats.get("TOTAL", 0)
    print(f"Total Packets Captured : {total}")
    print(f"  TCP   Packets        : {stats.get('TCP', 0)}")
    print(f"  UDP   Packets        : {stats.get('UDP', 0)}")
    print(f"  ICMP  Packets        : {stats.get('ICMP', 0)}")
    print(f"  Other Packets        : {stats.get('OTHER', 0)}")
    print("=" * 70 + "\n")


# ------------------------------------------------------------------------
# SECTION 6: ARGUMENT PARSING
# ------------------------------------------------------------------------
def parse_arguments():
    """Handle command-line options: packet count, filter, interface, output."""
    parser = argparse.ArgumentParser(
        description="Basic Educational Network Sniffer (Scapy-based)"
    )
    parser.add_argument(
        "-c", "--count", type=int, default=20,
        help="Number of packets to capture (default: 20)"
    )
    parser.add_argument(
        "-f", "--filter", choices=["TCP", "UDP", "ICMP"], default=None,
        help="Only capture a specific protocol (TCP, UDP, or ICMP)"
    )
    parser.add_argument(
        "-i", "--iface", default=None,
        help="Network interface to sniff on (default: Scapy's default interface)"
    )
    parser.add_argument(
        "-o", "--output", default=None,
        help="CSV filename to save captured packet data (optional)"
    )
    return parser.parse_args()


# ------------------------------------------------------------------------
# SECTION 7: MAIN ENTRY POINT
# ------------------------------------------------------------------------
def main():
    args = parse_arguments()

    print(Fore.CYAN + Style.BRIGHT + "=" * 70)
    print(Fore.CYAN + Style.BRIGHT + "        BASIC NETWORK SNIFFER (Educational Use Only)")
    print(Fore.CYAN + Style.BRIGHT + "=" * 70)
    print(f"Interface     : {args.iface if args.iface else conf.iface}")
    print(f"Packet Count  : {args.count}")
    print(f"Protocol Filt : {args.filter if args.filter else 'None (capture all)'}")
    print("Press Ctrl+C to stop early.\n")

    try:
        # sniff() is Scapy's core capture function.
        #   count   -> how many packets to capture before stopping
        #   iface   -> which network interface to listen on
        #   prn     -> callback function invoked per captured packet
        #   store   -> False means don't keep packets in memory (we log manually)
        sniff(
            count=args.count,
            iface=args.iface,
            prn=lambda pkt: process_packet(pkt, args.filter),
            store=False,
        )

    except PermissionError:
        print(Fore.RED + "[ERROR] Permission denied. Packet sniffing requires "
                          "administrator/root privileges.")
        print(Fore.YELLOW + "  -> On Linux/Mac: run with 'sudo python3 network_sniffer.py'")
        print(Fore.YELLOW + "  -> On Windows  : run terminal 'As Administrator' and "
                             "ensure Npcap is installed.")
        sys.exit(1)

    except KeyboardInterrupt:
        print(Fore.YELLOW + "\n[INFO] Capture stopped by user (Ctrl+C).")

    except OSError as e:
        print(Fore.RED + f"[ERROR] Network interface error: {e}")
        print(Fore.YELLOW + "  -> Check that the interface name is correct "
                             "(try running without -i to use the default).")
        sys.exit(1)

    except Exception as e:
        print(Fore.RED + f"[ERROR] Unexpected error occurred: {e}")
        sys.exit(1)

    finally:
        # Always show the summary and optionally save results,
        # even if the capture was interrupted or errored out.
        print_summary()
        if args.output:
            save_to_csv(args.output)


if __name__ == "__main__":
    main()
