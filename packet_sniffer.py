# 18-07-2026
# Amaan Sajina
# Prodigy_CS_05 Packet Sniffer Tool

from scapy.all import sniff, IP, TCP, UDP, ICMP

# Analyze each captured packet
def analyze_packet(packet):

    print("\n========== Packet Captured ==========")

    # Check if packet contains IP layer
    if packet.haslayer(IP):

        source_ip = packet[IP].src
        destination_ip = packet[IP].dst

        print("Source IP      :", source_ip)
        print("Destination IP :", destination_ip)


        # Identify protocol

        if packet.haslayer(TCP):
            protocol = "TCP"

        elif packet.haslayer(UDP):
            protocol = "UDP"

        elif packet.haslayer(ICMP):
            protocol = "ICMP"

        else:
            protocol = "Other"


        print("Protocol       :", protocol)


        # Packet size

        print("Packet Size    :", len(packet), "bytes")


        # Display payload if available

        if packet.payload:

            payload = str(packet.payload)

            print("Payload        :", payload[:100])

        else:

            print("Payload        : No payload data")


    else:

        print("Non-IP Packet")


# Start packet capture

def start_sniffer():

    print("""
====================================
       Python Packet Sniffer
====================================

Capturing packets...

Press CTRL + C to stop

""")

    sniff(
        prn=analyze_packet,
        store=False
    )



# Main function

def main():

    start_sniffer()



if __name__ == "__main__":
    main()