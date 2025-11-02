from scapy.all import *
import time

# Define a rule for detecting SYN flood attacks based on packet count
class SimpleNIDS:
    def __init__(self):
        self.packet_count = {}  # Dictionary to track packet count per IP

    def packet_callback(self, packet):
        # Check if the packet has an IP layer
        if IP in packet:
            ip_src = packet[IP].src
            # Increment the count for this source IP
            self.packet_count[ip_src] = self.packet_count.get(ip_src, 0) + 1

            # Check for SYN packets
            if TCP in packet and packet[TCP].flags == 'S':  # SYN flag is set
                print(f'SYN Packet from {ip_src} detected!')

            # Detect potential SYN flood attack
            if self.packet_count[ip_src] > 1000:
                print(f'Potential SYN flood attack detected from {ip_src}!')

    def start(self):
        sniff(prn=self.packet_callback, store=0)  # Start sniffing packets

# Example usage:
if __name__ == "__main__":
    nids = SimpleNIDS()
    try:
        nids.start()  # Start the NIDS
    except KeyboardInterrupt:
        print('NIDS stopped. Summary:')
        print(nids.packet_count)  # Print summary of traffic by IP
