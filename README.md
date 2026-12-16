# NetAegis

[![Python checks](https://github.com/beedicks/netaegis/actions/workflows/python-check.yml/badge.svg)](https://github.com/beedicks/netaegis/actions/workflows/python-check.yml) ![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)

A lightweight, portable network and vulnerability scanner written in Python. NetAegis runs from a USB drive with no installation, finds devices on the local network, checks them for commonly exploited open ports, and writes a timestamped CSV report with threat notes.

Built for small businesses, independent sysadmins and security-minded users who need a quick network audit without expensive or complex tools.

## Features

- **Interface detection:** finds active network interfaces with `psutil` and works out each subnet automatically
- **Device discovery:** ARP scan with `scapy` returns every live host's IP and MAC address
- **Port checks:** tests 19 commonly exploited ports (SSH, Telnet, RDP, SMB, HTTP/S, MySQL, VNC and more)
- **Threat notes:** flags risky services, such as open RDP or Telnet, in plain language
- **CSV reporting:** timestamped results saved next to the executable, so nothing is left on the host machine
- **Optional SSID hiding:** cross-platform prompt to reduce Wi-Fi visibility (Windows, macOS, Linux)
- **Portable build:** packaged as a single executable with PyInstaller

## Usage

```bash
pip install -r requirements.txt
python netaegis.py
```

ARP scanning needs administrator or root privileges. On Windows, install [Npcap](https://npcap.com/) first.

### Build the portable executable

```bash
pip install pyinstaller
pyinstaller netaegis.spec
```

Copy `dist/NetAegis.exe` to a USB drive. Scan reports are written to a `scan_results/` folder beside it.

## Example report

| IP Address | MAC Address | Open Ports | Threat Notes |
|---|---|---|---|
| 192.168.1.20 | aa:bb:cc:dd:ee:ff | 22, 445 | SSH port open – check for weak credentials; SMB port open – possible exploit risk |

## Roadmap

- Nmap and Shodan API integration
- Plugin modules for deeper service analysis
- Optional lightweight GUI

## Ethical use

Only scan networks you own or have written permission to test. Unauthorized scanning may be illegal.

## About

Developed by Brian Dixon as the final project for Programming for Cybersecurity (CIS 226), Spring 2025. The commit history follows the tool from v1.0 to v1.4.
