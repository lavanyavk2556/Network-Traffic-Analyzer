# Network Traffic Analyzer

A Python-based network traffic analysis tool that reads PCAPNG packet capture files and provides insights into network communication, protocols, IP addresses, ports, connections and unusual traffic patterns.

---

## 1. Project Overview

Network Traffic Analyzer is a lightweight cybersecurity project developed using Python. It analyzes previously captured network traffic and generates structured reports and visualizations.

Network communication involves different protocols, IP addresses and port numbers. Analyzing this information helps understand how devices communicate over a network and identify traffic patterns that may require further investigation.

This project uses Wireshark to capture network traffic and Python to process the saved packet capture file.

The analyzer generates CSV reports, graphical visualizations and basic unusual traffic indicators.

## 2. Project Objectives

The main objectives of this project are:

- Understand the structure of network packet capture files.
- Analyze network protocols such as TCP, UDP and ICMP.
- Identify frequently communicating source and destination IP addresses.
- Analyze commonly observed network ports.
- Identify unique TCP/UDP communication flows.
- Detect unusual traffic patterns using simple heuristics.
- Generate CSV reports for further analysis.
- Visualize network traffic using graphical charts.

## 3. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Wireshark | Network packet capture and inspection |
| Scapy | Reading PCAPNG packet capture files |
| Pandas | Processing data and generating CSV reports |
| Matplotlib | Creating network traffic visualizations |
| Debian WSL | Python development environment |

### Python Libraries

- `scapy`
- `pandas`
- `matplotlib`
- `collections`
- `struct`
- `socket`

The last three are Python standard-library modules.

## 4. Key Features

### 4.1 Packet Capture Analysis

- Reads saved PCAPNG files.
- Processes captured network packets.
- Counts the total number of packets.
- Extracts relevant Ethernet and IPv4 header information.

### 4.2 Protocol Analysis

Classifies supported IPv4 traffic into:

- TCP
- UDP
- ICMP
- Other IP

Non-IPv4 Ethernet traffic is grouped under the Non-IPv4 category.

### 4.3 IP Address Analysis

- Identifies source IP addresses.
- Identifies destination IP addresses.
- Counts packets associated with each IP address.
- Displays the top five source and destination IP addresses.

### 4.4 Port Analysis

- Extracts source and destination port numbers from TCP and UDP packets.
- Counts port occurrences.
- Identifies the top ten frequently observed ports.

### 4.5 Connection Analysis

- Counts TCP packets.
- Counts UDP packets.
- Identifies unique bidirectional TCP/UDP communication flows using IP addresses, port numbers and protocol information.

### 4.6 Unusual Traffic Detection

The analyzer uses simple heuristic-based checks to identify traffic patterns that may deserve further investigation.

It checks:

1. **Multiple destination IP addresses:** Identifies a source contacting more than 20 different destination IP addresses.
2. **Multiple destination ports:** Identifies a source contacting more than 15 different destination ports.
3. **Repeated TCP SYN-only packets:** Identifies a source sending more than 10 TCP SYN-only packets.

These conditions generate review indicators. They do not confirm malicious activity or prove that an attack has occurred.

### 4.7 CSV Report Generation

The analyzer generates three CSV reports:

- Protocol analysis
- Source IP analysis
- Port analysis

These files can be opened using Microsoft Excel or other spreadsheet applications.

### 4.8 Graphical Visualization

Matplotlib is used to generate two graphs:

- Network Protocol Distribution
- Top 10 Frequently Used Network Ports

These visualizations make the analysis easier to understand.

## 5. Project Workflow

The project follows this workflow:

1. Capture network traffic using Wireshark.
2. Save the captured traffic in PCAPNG format.
3. Load the packet capture file using Python and Scapy.
4. Extract Ethernet and IPv4 header information.
5. Analyze protocols, IP addresses and ports.
6. Identify unique TCP/UDP communication flows.
7. Apply heuristic-based unusual traffic checks.
8. Generate CSV reports using Pandas.
9. Generate graphical charts using Matplotlib.
10. Store the results in the output directory.

## 6. Project Architecture

```text
          Wireshark
              |
              v
      Network Traffic Capture
              |
              v
        sample.pcapng
              |
              v
       Python Analyzer
              |
       +------+------+
       |      |      |
       v      v      v
    Protocol  IP    Port
    Analysis Analysis Analysis
       |      |      |
       +------+------+
              |
              v
      Connection Analysis
              |
              v
    Unusual Traffic Detection
              |
              v
       Pandas + Matplotlib
              |
       +------+------+
       |             |
       v             v
   CSV Reports   Graphical Charts
```

## 7. Project Directory Structure

```text
network_traffic_analyzer/
│
├── main.py
├── main_backup.py
├── sample.pcapng
├── README.md
│
├── output/
│   ├── protocol_analysis.csv
│   ├── source_ip_analysis.csv
│   ├── port_analysis.csv
│   ├── protocol_chart.png
│   └── top_ports.png
│
└── venv/
```

Note: The backup file is optional. The virtual environment and personal packet capture should not be uploaded to the public repository.

## 8. Installation and Setup

### Prerequisites

- Python 3
- Wireshark
- Debian or another compatible Linux environment
- PCAPNG packet capture file

### Step 1: Clone the Repository

```bash
git clone YOUR_GITHUB_REPOSITORY_URL
```

```bash
cd network_traffic_analyzer
```

### Step 2: Create a Virtual Environment

```bash
python3 -m venv venv
```

### Step 3: Activate the Environment

```bash
source venv/bin/activate
```

### Step 4: Install Required Libraries

```bash
python -m pip install scapy pandas matplotlib
```

### Step 5: Prepare the Output Directory

```bash
mkdir -p output
```

### Step 6: Add a PCAPNG File

Place your authorized packet capture file in the project directory and name it:

```text
sample.pcapng
```

### Step 7: Execute the Program

```bash
python main.py
```

The analyzer processes the capture file and generates the reports and graphs in the output directory.

## 9. Sample Analysis Results

The following results were obtained from the sample packet capture used during development.

### Total Packets

6,758 packets

### Protocol Summary

| Protocol | Packet Count |
|---|---:|
| Non-IPv4 | 6,345 |
| UDP | 254 |
| TCP | 111 |
| Other IP | 48 |
| **Total** | **6,758** |

### Connection Analysis

| Metric | Result |
|---|---:|
| TCP Packets | 111 |
| UDP Packets | 254 |
| Unique TCP/UDP Flows | 108 |

### Frequently Observed Ports

| Port | Occurrences |
|---|---:|
| 53 | 162 |
| 443 | 139 |
| 137 | 82 |
| 50113 | 33 |
| 52215 | 28 |
| 50100 | 19 |
| 5355 | 18 |
| 50099 | 17 |
| 50108 | 15 |
| 5353 | 8 |

### Unusual Traffic Detection Result

The analyzer identified the following review indicator:

- Source IP: `192.168.29.1`
- Different destination ports contacted: 82
- Detection: More than 15 different destination ports.

This result requires further investigation and does not independently establish malicious activity.

## 10. Generated Output Files

All generated files are stored in the `output/` directory.

| File Name | Description |
|---|---|
| `protocol_analysis.csv` | Protocol names and packet counts |
| `source_ip_analysis.csv` | Source IP addresses and packet counts |
| `port_analysis.csv` | Port numbers and occurrences |
| `protocol_chart.png` | Graph showing protocol distribution |
| `top_ports.png` | Graph showing the top ten observed ports |

## 11. Limitations

- The current implementation primarily analyzes Ethernet and IPv4 packet headers.
- Non-IPv4 traffic is grouped together rather than individually classified.
- TCP and UDP port analysis uses header information.
- The flow count represents unique bidirectional endpoint combinations, not completed TCP connections.
- Port occurrences count source and destination port appearances, not unique sessions.
- Unusual traffic detection uses simple thresholds and may generate false positives.
- Encrypted traffic such as HTTPS/TLS generally prevents inspection of application content without appropriate decryption access.
- The project analyzes saved packet captures and does not implement live packet capture.

## 12. Future Enhancements

The project can be extended with the following features:

- Interactive web dashboard using Streamlit.
- Real-time network traffic monitoring.
- Advanced anomaly detection.
- More detailed protocol classification.
- IP geolocation analysis.
- Improved port scanning detection.
- Network traffic trend analysis.
- Downloadable PDF analysis reports.
- Interactive filtering and searching of captured traffic.

## 13. Applications

- Cybersecurity learning and practice.
- Basic network traffic monitoring.
- Understanding network communication.
- Protocol and port analysis.
- Identifying traffic patterns that need investigation.
- Educational network security demonstrations.

## 14. Conclusion

The Network Traffic Analyzer project demonstrates how Python can be used to process and analyze saved network packet captures.

It provides protocol statistics, IP address analysis, port analysis, connection flow identification and basic unusual traffic indicators.

By combining Scapy, Pandas and Matplotlib, the project converts raw packet capture data into structured reports and meaningful visualizations.

This project provides a foundation for further learning in network security, traffic analysis and cybersecurity monitoring.

