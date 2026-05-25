from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP

# Process Packets
def analyze_packet(packet):

    if packet.haslayer(IP):

        print("\nNew Packet Detected")

        print("Source Address:", packet[IP].src)
        print("Destination Address:", packet[IP].dst)

        # Protocol Type
        if packet.haslayer(TCP):
            print("Protocol: TCP")

        elif packet.haslayer(UDP):
            print("Protocol: UDP")

        else:
            print("Protocol: Other")


# Start Sniffing
print("Packet Monitoring Started...")
print("Press CTRL + C to stop\n")

sniff(
    prn=analyze_packet,
    store=False
)