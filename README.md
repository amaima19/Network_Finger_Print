# Network_Finger_Print
# NetPrint | Network Fingerprint Generator & Behavior Profiler

NetPrint is an academic-grade network analysis tool that generates unique "behavioral fingerprints" for websites. By capturing and analyzing the patterns of packet sizes, timing, and protocols, NetPrint can classify website behavior (Streaming, Social Media, API-Heavy, etc.) even without inspecting the encrypted content of the packets.

## 🚀 Features

- **Real-time Traffic Sniffing**: Uses Scapy to capture live network frames during website visits.
- **Feature Extraction**: Computes total packet count, data volume, protocol distribution, and inter-arrival times.
- **Behavioral Classification**: A rule-based AI engine that labels traffic as *Streaming*, *Social Media*, *Static Content*, or *API-Heavy*.
- **Side-by-Side Comparison**: Compare two websites to see differences in infrastructure, bandwidth usage, and behavioral patterns.
- **Dynamic Visualizations**: Interactive charts powered by Chart.js:
  - **Protocol Pie Charts**: Breakdown of TCP, UDP, DNS, HTTPS, ARP, etc.
  - **Packet Size Histogram**: Visualizes the "conversational style" of the traffic.
  - **Traffic Timeline**: Overlapping line charts showing byte volume over time.
- **Premium Glassmorphism UI**: A modern, responsive dashboard with a high-end aesthetic.

## 🛠️ Technology Stack

- **Backend**: Python 3.x, Flask (REST API)
- **Networking**: Scapy (Packet Sniffing & Parsing)
- **Frontend**: HTML5, Vanilla CSS3 (Glassmorphism), JavaScript (ES6)
- **Charts**: Chart.js
- **Intermediate Data**: PCAP (Raw capture), JSON (Fingerprint exchange)

## 📥 Installation

### 1. Prerequisites
You must have a packet capture driver installed for the sniffer to work:
- **Windows**: Install [Npcap](https://npcap.com/#download). *Note: Ensure you check "Install Npcap in WinPcap API-compatible Mode" during setup.*
- **Linux**: `sudo apt-get install libpcap-dev`

### 2. Setup
Clone the repository and install the Python dependencies:
```bash
git clone https://github.com/yourusername/NetPrint.git
cd NetPrint
pip install -r requirements.txt
