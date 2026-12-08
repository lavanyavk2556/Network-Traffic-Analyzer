# Network Traffic Analyzer

A Python-based network traffic analysis tool with an interactive Streamlit dashboard. It analyzes PCAPNG packet capture files and provides insights into network protocols, IP addresses, ports, communication flows, and unusual traffic patterns.

---

## 1. Project Overview

Network Traffic Analyzer is a lightweight cybersecurity project developed using Python.

It uses Wireshark to capture network traffic and Python to process saved packet capture files. The project generates structured CSV reports, graphical visualizations, and basic unusual traffic indicators.

An interactive Streamlit dashboard allows users to explore the analysis results through charts, tables, metrics, and PCAPNG file uploads.

## 2. Project Objectives

- Understand network packet capture files.
- Analyze TCP, UDP, ICMP, and other network protocols.
- Identify frequently communicating source and destination IP addresses.
- Analyze commonly observed network ports.
- Identify unique TCP/UDP communication flows.
- Detect unusual traffic patterns using simple heuristics.
- Generate CSV reports and graphical visualizations.
- Display network analysis results through an interactive dashboard.

## 3. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Core programming language |
| Wireshark | Network packet capture |
| Scapy | Reading PCAPNG packet capture files |
| Pandas | Data processing and CSV reports |
| Matplotlib | Static graphical visualizations |
| Streamlit | Interactive web dashboard |
| Plotly | Interactive charts |
| Debian WSL | Development environment |

### Python Libraries

- `scapy`
- `pandas`
- `matplotlib`
- `streamlit`
- `plotly`
- `collections`, `struct`, `socket`, `sys` (Python standard-library modules)

## 4. Key Features

### 4.1 Packet Capture Analysis

- Reads saved PCAPNG files.
- Processes captured network packets.
- Counts total packets.
- Extracts relevant Ethernet and IPv4 header information.

### 4.2 Protocol Analysis

Classifies supported traffic into:

- TCP
- UDP
- ICMP
- Other IP
- Non-IPv4

### 4.3 IP Address Analysis

- Identifies source and destination IP addresses.
- Counts packets associated with each IP.
- Displays frequently observed IP addresses.

### 4.4 Port Analysis

- Extracts TCP and UDP source and destination ports.
- Counts port occurrences.
- Identifies the top ten frequently observed ports.

### 4.5 Connection Analysis

- Counts TCP and UDP packets.
- Identifies unique bidirectional TCP/UDP communication flows using IP addresses, port numbers, and protocol information.

### 4.6 Unusual Traffic Detection

Uses simple heuristic-based checks to identify patterns that may require further investigation:

1. A source contacting more than 20 different destination IP addresses.
2. A source contacting more than 15 different destination ports.
3. A source sending more than 10 TCP SYN-only packets.

These indicators do not confirm malicious activity or prove that an attack has occurred.

### 4.7 CSV Report Generation

Generates the following reports:

- `protocol_analysis.csv`
- `source_ip_analysis.csv`
- `port_analysis.csv`
- `unusual_traffic.csv`

### 4.8 Graphical Visualization

Generates graphical charts using Matplotlib:

- Network Protocol Distribution
- Top 10 Frequently Used Network Ports

### 4.9 Interactive Streamlit Dashboard

The dashboard provides five sections:

- **Overview:** Displays dynamic metrics such as total packets, TCP packets, UDP packets, and unusual traffic alerts.
- **Protocol Analysis:** Displays protocol distribution charts and data tables.
- **IP Analysis:** Displays frequently observed source IP addresses.
- **Port Analysis:** Displays the top ten observed ports.
- **Unusual Traffic:** Displays detected review indicators and alert details.

### 4.10 PCAPNG File Upload

- Upload a PCAPNG file through the dashboard.
- Automatically runs the Python analyzer on the uploaded capture.
- Updates CSV reports and dashboard visualizations.
- Displays results based on the newly uploaded capture.

## 5. Project Workflow

1. Capture network traffic using Wireshark.
2. Save the capture in PCAPNG format.
3. Load the capture using the Python analyzer.
4. Extract Ethernet and IPv4 header information.
5. Analyze protocols, IP addresses, and ports.
6. Identify unique TCP/UDP communication flows.
7. Apply heuristic-based unusual traffic checks.
8. Generate CSV reports using Pandas.
9. Generate graphical charts using Matplotlib.
10. Explore the results through the Streamlit dashboard.

## 6. Project Architecture

```text
             Wireshark
                 |
                 v
       Network Traffic Capture
                 |
                 v
           PCAPNG File
                 |
                 v
          Python Analyzer
                 |
        +--------+--------+
        |        |        |
        v        v        v
     Protocol    IP      Port
     Analysis  Analysis Analysis
        |        |        |
        +--------+--------+
                 |
                 v
        Connection Analysis
                 |
                 v
      Unusual Traffic Detection
                 |
                 v
          Pandas Reports
                 |
          +------+------+
          |             |
          v             v
      CSV Reports    Charts
          |             |
          +------+------+
                 |
                 v
        Streamlit Dashboard
                 |
       +---------+----------+
       |         |          |
       v         v          v
    Overview  Analysis   File Upload
              Pages      & Reanalysis
```

## 7. Project Directory Structure

```text
network_traffic_analyzer/
│
├── main.py
├── dashboard.py
├── README.md
├── .gitignore
│
├── output/
│   ├── protocol_analysis.csv
│   ├── source_ip_analysis.csv
│   ├── port_analysis.csv
│   ├── unusual_traffic.csv
│   ├── protocol_chart.png
│   └── top_ports.png
│
├── sample.pcapng
├── uploaded_capture.pcapng
└── venv/
```

Note: The packet capture files, virtual environment, and generated reports containing private network information are kept locally and should not be uploaded to a public repository.

## 8. Installation and Setup

### Prerequisites

- Python 3
- Wireshark
- Debian or another compatible Linux environment
- A PCAPNG packet capture file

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
python -m pip install scapy pandas matplotlib streamlit plotly
```

### Step 5: Prepare the Output Directory

```bash
mkdir -p output
```

### Step 6: Add a PCAPNG File

Place an authorized PCAPNG file in the project directory and name it:

```text
sample.pcapng
```

### Step 7: Run the Network Traffic Analyzer

```bash
python main.py
```

The analyzer processes the capture and generates reports and charts in the `output/` directory.

## 9. Running the Streamlit Dashboard

After running the analyzer, start the dashboard:

```bash
streamlit run dashboard.py
```

Open the following address in your web browser:

```text
http://localhost:8501
```

### Dashboard Sections

| Section | Description |
|---|---|
| Overview | Displays network traffic summary metrics |
| Protocol Analysis | Displays protocol charts and statistics |
| IP Analysis | Displays source IP analysis |
| Port Analysis | Displays frequently observed ports |
| Unusual Traffic | Displays unusual traffic indicators |

### Uploading a New PCAPNG File

1. Open the Streamlit dashboard.
2. Find the PCAPNG upload option in the sidebar.
3. Select a PCAPNG file from your computer.
4. The application runs the analyzer on the uploaded file.
5. The dashboard updates its metrics, charts, and tables with the new results.

Note: Run the analyzer at least once before launching the dashboard so that the required CSV reports are generated.

## 10. Sample Analysis Results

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

## 11. Generated Output Files

| File Name | Description |
|---|---|
| `protocol_analysis.csv` | Protocol names and packet counts |
| `source_ip_analysis.csv` | Source IP addresses and packet counts |
| `port_analysis.csv` | Port numbers and occurrences |
| `unusual_traffic.csv` | Detected unusual traffic indicators |
| `protocol_chart.png` | Network protocol distribution chart |
| `top_ports.png` | Top ten observed ports chart |

## 12. Limitations

- The implementation primarily analyzes Ethernet and IPv4 packet headers.
- Non-IPv4 traffic is grouped together rather than individually classified.
- The flow count represents unique bidirectional endpoint combinations, not completed TCP connections.
- Port occurrences count source and destination port appearances, not unique sessions.
- Unusual traffic detection uses simple thresholds and may generate false positives.
- Encrypted traffic such as HTTPS/TLS generally prevents inspection of application content without appropriate decryption access.
- The project analyzes saved packet captures and does not implement live packet capture.
- The dashboard displays PCAPNG-based analysis results rather than continuous real-time network monitoring.

## 13. Future Enhancements

- Real-time network traffic monitoring.
- Advanced anomaly detection.
- More detailed protocol classification.
- IP geolocation analysis.
- Improved port scanning detection.
- Network traffic trend analysis.
- Downloadable PDF analysis reports.
- Advanced interactive filtering and searching.

## 14. Applications

- Cybersecurity learning and practice.
- Basic network traffic monitoring.
- Understanding network communication.
- Protocol and port analysis.
- Identifying traffic patterns that require investigation.
- Educational network security demonstrations.

## 15. Conclusion

The Network Traffic Analyzer demonstrates how Python can be used to process and analyze saved network packet captures.

It combines protocol analysis, IP address analysis, port analysis, communication flow identification, and heuristic-based unusual traffic detection.

With the addition of an interactive Streamlit dashboard, users can explore network traffic results through dynamic metrics, charts, tables, and PCAPNG file uploads.

This project provides a practical foundation for learning network security, packet analysis, Python programming, and cybersecurity monitoring.
