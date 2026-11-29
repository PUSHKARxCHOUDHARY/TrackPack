
from scapy.all import IP, IPv6, TCP, UDP, ICMP, ARP, DNS, Raw


def analyze_packet(packet):
    source = "N/A"
    destination = "N/A"
    protocol = "OTHER"
    info = ""
    payload = ""

    # Extract IP addresses
    if IP in packet:
        source = packet[IP].src
        destination = packet[IP].dst

    elif IPv6 in packet:
        source = packet[IPv6].src
        destination = packet[IPv6].dst

    # Detect protocols
    if ARP in packet:
        protocol = "ARP"
        source = packet[ARP].psrc
        destination = packet[ARP].pdst
        info = f"ARP {packet[ARP].op}"

    elif DNS in packet:
        protocol = "DNS"
        info = "DNS query/response"

    elif TCP in packet:
        protocol = "TCP"
        info = f"{packet[TCP].sport} -> {packet[TCP].dport}"

    elif UDP in packet:
        protocol = "UDP"
        info = f"{packet[UDP].sport} -> {packet[UDP].dport}"

    elif ICMP in packet:
        protocol = "ICMP"
        info = f"Type {packet[ICMP].type}"

    if Raw in packet:
        try:
            payload = packet[Raw].load[:300].decode(
                "utf-8", errors="replace"
            )
        except Exception:
            payload = repr(packet[Raw].load[:300])

    return {
        "source": source,
        "destination": destination,
        "protocol": protocol,
        "length": len(packet),
        "info": info,
        "payload": payload
    }
