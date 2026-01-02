# CLI Local Network Scanner with Device Fingerprinting

## Overview

This project provides a production-quality command-line tool to scan a **local network**, discover connected devices, perform **device fingerprinting** using MAC address vendor lookup, optionally run **TCP port scans** on common ports, and **export results to CSV**.

The scanner is designed to be:

- Lightweight
- Easy to use
- Reasonably safe and robust
- Cross-platform (Linux/macOS; Windows compatibility depends on Scapy support and privileges)

> **Ethical use disclaimer:**  
> **Use only on networks you own or have explicit permission to scan.**  
> Unauthorized scanning can be illegal and unethical.

---

## Features

- **ARP-based network discovery**
  - Detects live hosts on a given subnet
  - Collects IP and MAC addresses
- **Automatic subnet detection**
  - Derives a default `/24` subnet from the local machine’s IP when `--subnet` is not provided
- **Hostname resolution**
  - Reverse DNS lookup per IP (best-effort)
- **Device fingerprinting**
  - MAC vendor lookup via local JSON database
  - Heuristic device type assignment (e.g. `"Apple Device"`)
- **Optional port scanning**
  - Uses Python `socket`
  - Scans common ports: `22, 80, 443, 3389, 8080`
  - Short timeouts to avoid hanging
- **CSV export**
  - Writes to `output/scan_results.csv`
  - Includes a scan timestamp
- **Clean CLI output**
  - Progress messages
  - Aligned table of results
  - Clear marking of unknown vendors
- **Defensive error handling**
  - Handles missing vendor DB, invalid subnets, permission errors, and timeouts gracefully

---

## Usage

Run the scanner from the project root:

```bash
python -m network_scanner --scan

---

## Project structure

```text
network_scanner/
│
├── main.py
├── cli.py
├── __init__.py
│
├── scanner/
│   ├── network_scan.py
|   ├── __init__.py
│   ├── port_scan.py
│   └── fingerprint.py
│
├── data/
│   └── mac_vendors.json
│
├── utils/
|   ├── __init__.py
│   ├── exporter.py
│   └── helpers.py
│
├── output/
│   └── scan_results.csv
│
└── README.md
