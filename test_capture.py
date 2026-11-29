from scapy.all import sniff, conf

print("PCAP enabled:", conf.use_pcap)
print("Capturing packets for 20 seconds...")
print("Browse the internet during this test.\n")

packets = sniff(
    iface="Wi-Fi",
    timeout=20,
    store=True
)

print("\nPackets captured:", len(packets))

for packet in packets[:10]:
    packet.summary()