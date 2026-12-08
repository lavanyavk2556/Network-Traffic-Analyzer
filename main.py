
from scapy.utils import RawPcapNgReader
from collections import Counter
import struct
import socket
import pandas as pd
import matplotlib.pyplot as plt

print("=" * 50)
print("          NETWORK TRAFFIC ANALYZER")
print("=" * 50)

protocols = Counter()
source_ips = Counter()
destination_ips = Counter()
ports = Counter()
flows = set()

source_destinations = {}
source_ports = {}
syn_only_count = Counter()

total_packets = 0
tcp_count = 0
udp_count = 0

import sys
import os

pcap_file = sys.argv[1] if len(sys.argv) > 1 else "sample.pcapng"

try:
    reader = RawPcapNgReader(pcap_file)
    for packet_data, metadata in reader:
        total_packets += 1
        data = bytes(packet_data)

        if len(data) < 14:
            continue

        eth_type = struct.unpack("!H", data[12:14])[0]
        offset = 14

        # Handle VLAN tags
        while eth_type in (0x8100, 0x88A8):
            if len(data) < offset + 4:
                break
            eth_type = struct.unpack("!H", data[offset + 2:offset + 4])[0]
            offset += 4

        if eth_type != 0x0800:
            protocols["Non-IPv4"] += 1
            continue

        if len(data) < offset + 20:
            continue

        ihl = (data[offset] & 15) * 4

        if ihl < 20 or len(data) < offset + ihl:
            continue

        src = socket.inet_ntoa(data[offset + 12:offset + 16])
        dst = socket.inet_ntoa(data[offset + 16:offset + 20])

        source_ips[src] += 1
        destination_ips[dst] += 1

        if src not in source_destinations:
            source_destinations[src] = set()

        source_destinations[src].add(dst)

        protocol_number = data[offset + 9]
        transport_offset = offset + ihl
         
        if protocol_number == 6:
            protocols["TCP"] += 1
            tcp_count += 1

            if len(data) >= transport_offset + 14:
                tcp_flags = data[transport_offset + 13]

                syn = tcp_flags & 0x02
                ack = tcp_flags & 0x10

                if syn and not ack:
                    syn_only_count[src] += 1
        elif protocol_number == 17:
            protocols["UDP"] += 1
            udp_count += 1
        elif protocol_number == 1:
            protocols["ICMP"] += 1
            continue
        else:
            protocols["Other IP"] += 1
            continue

        if len(data) < transport_offset + 4:
            continue

        src_port, dst_port = struct.unpack(
            "!HH", data[transport_offset:transport_offset + 4]
        )
        if src not in source_ports:
            source_ports[src] = set()

        source_ports[src].add(dst_port)

        ports[src_port] += 1
        ports[dst_port] += 1

        # Bidirectional flow identification
        endpoint1 = (src, src_port)
        endpoint2 = (dst, dst_port)
        flow = tuple(sorted((endpoint1, endpoint2)))
        flows.add((protocol_number, flow))

    reader.close()

    print("\nTotal Packets:", total_packets)

    print("\n--- PROTOCOL SUMMARY ---")
    for name, count in protocols.most_common():
        print(name, ":", count)

    print("\n--- TOP 5 SOURCE IPs ---")
    for ip, count in source_ips.most_common(5):
        print(ip, ":", count)

    print("\n--- TOP 5 DESTINATION IPs ---")
    for ip, count in destination_ips.most_common(5):
        print(ip, ":", count)

    print("\n--- TOP 10 PORTS ---")
    for port, count in ports.most_common(10):
        print(port, ":", count)

    print("\n--- CONNECTION ANALYSIS ---")
    print("TCP Packets:", tcp_count)
    print("UDP Packets:", udp_count)
    print("Unique TCP/UDP Flows:", len(flows))
    
    print("\n--- UNUSUAL TRAFFIC DETECTION ---")

    alerts = []

    # Check destination IP count
    for ip, destinations in source_destinations.items():
        if len(destinations) > 20:
            message = f"Source {ip} contacted {len(destinations)} different destination IPs."
            print("Review:", message)

            alerts.append({
                "Source IP": ip,
                "Alert Type": "Multiple Destination IPs",
                "Details": message,
                "Count": len(destinations)
            })

    # Check destination port count
    for ip, destination_ports in source_ports.items():
        if len(destination_ports) > 15:
            message = f"Source {ip} contacted {len(destination_ports)} different destination ports."
            print("Review:", message)

            alerts.append({
                "Source IP": ip,
                "Alert Type": "Multiple Destination Ports",
                "Details": message,
                "Count": len(destination_ports)
            })

    # Check TCP SYN-only packets
    for ip, count in syn_only_count.items():
        if count > 10:
            message = f"Source {ip} sent {count} TCP SYN-only packets."
            print("Review:", message)

            alerts.append({
                "Source IP": ip,
                "Alert Type": "Excessive TCP SYN-only Packets",
                "Details": message,
                "Count": count
            })

    if not alerts:
        print("No unusual traffic indicators found.")

    # Export unusual traffic alerts
    alerts_df = pd.DataFrame(
        alerts,
        columns=["Source IP", "Alert Type", "Details", "Count"]
    )

    alerts_df.to_csv("output/unusual_traffic.csv", index=False)

    print("Unusual traffic report generated successfully!")
    # Export protocol summary to CSV
    protocol_df = pd.DataFrame(
        list(protocols.items()),
        columns=["Protocol", "Packet Count"]
    )

    protocol_df.to_csv("output/protocol_analysis.csv", index=False)

    # Export source IP summary to CSV
    source_df = pd.DataFrame(
        source_ips.most_common(),
        columns=["Source IP", "Packet Count"]
    )

    source_df.to_csv("output/source_ip_analysis.csv", index=False)

    # Export port summary to CSV
    port_df = pd.DataFrame(
        ports.most_common(),
        columns=["Port", "Occurrences"]
    )

    port_df.to_csv("output/port_analysis.csv", index=False)

    print("\nCSV reports generated successfully!")

    # Generate protocol distribution chart
    plt.figure(figsize=(8, 5))

    bars = plt.bar(
        protocols.keys(),
        protocols.values(),
        color=["skyblue", "orange", "green", "purple"]
    )

    plt.title("Network Protocol Distribution")
    plt.xlabel("Protocol")
    plt.ylabel("Number of Packets")
    plt.xticks(rotation=30)

    plt.bar_label(bars, padding=3)

    plt.tight_layout()
    plt.savefig("output/protocol_chart.png")
    plt.close()

    print("Protocol chart generated successfully!")

    # Generate top 10 ports chart
    top_ports = ports.most_common(10)

    port_names = [str(port) for port, count in top_ports]
    port_counts = [count for port, count in top_ports]

    plt.figure(figsize=(9, 5))

    bars = plt.bar(port_names, port_counts, color="skyblue")

    plt.title("Top 10 Frequently Used Network Ports")
    plt.xlabel("Port Number")
    plt.ylabel("Occurrences")

    plt.bar_label(bars, padding=3)

    plt.tight_layout()
    plt.savefig("output/top_ports.png")
    plt.close()

    print("Top ports chart generated successfully!")
    print("Analysis Completed Successfully!")

except FileNotFoundError:
    print("Error: sample.pcapng not found.")

except Exception as error:
    print("Error:", error)

