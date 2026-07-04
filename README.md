# 🛡 PyShield – Python Firewall & SOC Monitoring Tool

## Overview
PyShield is a lightweight Python-based firewall and network monitoring system that simulates basic SOC (Security Operations Center) functionality. It captures live network traffic, applies security rules, detects suspicious behavior, and visualizes events through a web-based dashboard.

---

## Features

- Live packet capture using Scapy
- Rule-based firewall (IP, Port, Protocol filtering)
- Automatic logging of security events
- Intrusion detection (basic port scan detection)
- Severity classification (LOW / MEDIUM / HIGH / CRITICAL)
- SOC-style enrichment of network events
- Flask-based real-time dashboard
- REST API for log access

---

## How it Works

1. `main.py` captures network packets
2. Firewall rules are applied
3. Events are logged into JSON format
4. Dashboard reads logs and displays them in real-time

---

## Dashboard

Run the dashboard using:

```bash
python3 dashboard.py
```

Then open:

```
http://127.0.0.1:5000
```

---

## Requirements

- Python 3.x
- Flask
- Scapy

Install dependencies:

```bash
pip install flask scapy
```

---

## How to Run

Terminal 1:
```bash
sudo python3 main.py
```

Terminal 2:
```bash
python3 dashboard.py
```

---

## Project Structure

```
PyShield/
├── main.py
├── dashboard.py
├── logs/
├── rules/
├── modules/
└── README.md
```

---

# 🏗 PyShield Architecture

```
                ┌──────────────────────────────┐
                │      Network Traffic         │
                │ (Incoming / Outgoing Packets)│
                └──────────────┬───────────────┘
                               │
                               ▼
                ┌──────────────────────────────┐
                │        main.py               │
                │  (Packet Capture Engine)     │
                │  - Scapy Sniffer             │
                │  - Rule Engine               │
                │  - IDS Detection             │
                └──────────────┬───────────────┘
                               │
                               ▼
                ┌──────────────────────────────┐
                │     Decision Layer           │
                │  - Allow / Block             │
                │  - Severity Classification   │
                │  - Port Scan Detection       │
                └──────────────┬───────────────┘
                               │
                               ▼
                ┌──────────────────────────────┐
                │      Log Storage             │
                │  firewall_logs.json          │
                │  (SIEM-style event store)    │
                └──────────────┬───────────────┘
                               │
                ┌──────────────┴───────────────┐
                ▼                              ▼
┌──────────────────────────────┐   ┌──────────────────────────────┐
│   dashboard.py               │   │   Future Expansion           │
│   (Flask Web Dashboard)      │   │   - SIEM Integration         │
│   - Live Event View          │   │   - Alerts System            │
│   - Severity Display         │   │   - Threat Intelligence      │
└──────────────────────────────┘   └──────────────────────────────┘
```

## Security Note

This project is for educational and simulation purposes only. It does not replace enterprise-grade firewalls or SIEM systems.

---

## Author

Developed as a cybersecurity learning project focused on SOC analyst skills, network monitoring, and intrusion detection.