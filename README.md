# TrackPack – Network Packet Analyzer

TrackPack is a Python-based network packet analyzer that captures and monitors live network traffic using Scapy. It provides a graphical interface to inspect packets and understand network communication by displaying source IP, destination IP, protocol, packet size, timestamps, and other packet information.


<img width="1672" height="941" alt="image" src="https://github.com/user-attachments/assets/6ef9f316-39c1-47fd-a0c9-d94c265ca69b" />

## Features

- Live network packet capture
- Network interface selection
- Source and destination IP identification
- Protocol detection (TCP, UDP, ICMP, DNS, ARP)
- Packet size and timestamp analysis
- Interactive packet monitoring table
- Packet details inspection
- Start and stop capture controls
- Network traffic filtering

## Technologies Used

- Python
- Scapy
- Tkinter
- Npcap

## Installation & Setup

**1. Clone the repository**

```bash
git clone https://github.com/your-username/TrackPack.git
```

**2. Navigate to the project directory**

```bash
cd TrackPack
```

**3. Install dependencies**

```bash
pip install -r requirements.txt
```

**4. Install Npcap**

Download and install Npcap for Windows packet capturing:

https://npcap.com/#download

**5. Run the application**

```bash
python main.py
```

## Usage

1. Launch TrackPack.
2. Select the network interface.
3. Enter a capture filter or leave it blank.
4. Start packet capture.
5. Generate network traffic by browsing the internet.
6. Monitor captured packets in real time.
7. Select a packet to inspect its details.
8. Stop the capture when finished.

## Project Structure

```text
TrackPack/
├── main.py
├── packet_analyzer.py
├── requirements.txt
├── README.md
└── screenshots/
```

## Project Objective

The objective of TrackPack is to understand network communication, analyze packet structures, identify protocols, and gain practical experience with network monitoring and packet inspection using Python.

## Disclaimer

This project is developed for educational purposes and authorized network monitoring only. Users are responsible for ensuring they have permission to capture and analyze
