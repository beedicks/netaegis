import scapy.all as scapy
import subprocess
import platform
import socket
import csv
import os
from datetime import datetime
import psutil
import ipaddress

# Detect OS #
def get_os():
    return platform.system().lower()

# Hide SSID broadcasting based on OS #
def hide_ssid():
    os_type = get_os()
    try:
        if os_type == "linux" or os_type == "darwin":
            subprocess.run(["nmcli", "radio", "wifi", "off"], check=True)
            print("[-*-] SSID broadcast disabled (Linux/macOS) [-*-]")
        elif os_type == "windows":
            subprocess.run(["netsh", "wlan", "set", "hostednetwork", "mode=disallow"], check=True)
            print("[-*-] SSID broadcast disabled (Windows) [-*-]")
        else:
            print("[-!-] Unsupported OS. [-!-]")
    except subprocess.CalledProcessError as x:
        print(f"[-!-] Error disabling SSID: {x} [-!-]")

# ARP scan for any active hosts #
def scan_network(ip_range):
    arp_request = scapy.ARP(pdst=ip_range)
    broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
    arp_request_broadcast = broadcast / arp_request
    answered_list = scapy.srp(arp_request_broadcast, timeout=2, verbose=False)[0]

    devices = []
    for element in answered_list:
        devices.append({"ip": element[1].psrc, "mac": element[1].hwsrc})
    return devices

# Common port scan within target IP range using socket #
def port_scan(ip):
    common_ports = [21, 22, 23, 25, 53, 80, 110, 135, 139, 143, 443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080]
    open_ports = []
    for port in common_ports:
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.2)  # Reduced timeout for snappier scans
            result = sock.connect_ex((ip, port))
            if result == 0:
                open_ports.append(port)
            sock.close()
        except socket.error:
            pass
    return open_ports

# Determine base path for export - USB drive root or fallback to script dir #
def get_base_path():
    try:
        # If running from a PyInstaller bundle
        if hasattr(sys, '_MEIPASS'):
            base_path = os.path.dirname(sys.executable)
        else:
            base_path = os.path.dirname(os.path.abspath(__file__))
    except Exception:
        base_path = os.path.dirname(os.path.abspath(__file__))
    return base_path

# Export results to CSV in USB folder/make new folder if not available #
def export_results(devices):
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    base_path = get_base_path()
    directory = os.path.join(base_path, "scan_results")
    if not os.path.exists(directory):
        os.makedirs(directory)

    filename = os.path.join(directory, f"scan_{timestamp}.csv")
    with open(filename, mode="w", newline="") as file:
        writer = csv.writer(file)
        writer.writerow(["IP Address", "MAC Address", "Open Ports", "Threat Notes"])
        for device in devices:
            ip = device['ip']
            mac = device['mac']
            ports = device.get('ports', [])
            port_str = ", ".join(map(str, ports))

            # Improved threat logic
            threat_notes = []
            if 22 in ports:
                threat_notes.append("SSH port open – check for weak credentials")
            if 23 in ports:
                threat_notes.append("Telnet open – insecure protocol")
            if 3389 in ports:
                threat_notes.append("RDP open – remote desktop access")
            if 445 in ports:
                threat_notes.append("SMB port open – possible exploit risk")
            if not ports:
                threat_notes.append("No common vulnerable ports detected")

            threat = "; ".join(threat_notes)
            writer.writerow([ip, mac, port_str, threat])

    print(f"[-*-] Results saved to: {os.path.abspath(filename)} [-*-]")

# Get active network interfaces and connected IP addresses #
def get_active_networks():
    interfaces = psutil.net_if_addrs()
    active_networks = {}
    for interface_name, addrs in interfaces.items():
        for addr in addrs:
            if addr.family == socket.AF_INET and not addr.address.startswith("127."):
                active_networks[interface_name] = addr.address
    return active_networks

# Get subnet information #
def get_network_range(ip):
    network = ipaddress.IPv4Network(ip + '/24', strict=False)
    return str(network)

# Prompt for SSID hiding #
def ssid_prompt():
    print("\n[-?-] Hiding your SSID can improve privacy by making your network less visible to people scanning for open or nearby Wi-Fi networks. This won't stop determined attackers, but can help mitigate the threat by removing your network name from the list of available networks.")
    hide_ssid_choice = input("Would you like to hide your SSID now? (Y/N): ").strip().lower()
    if hide_ssid_choice == "y":
        print("[-*-] Hiding SSID... [-*-]")
        hide_ssid()
    else:
        print("[-*-] Skipping SSID hiding. [-*-]")

# Main function when executing directly, scan/report/hide SSID prompt #
def main():
    print(f"\n[-*-] Scan started: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')} [-*-]\n")
    active_networks = get_active_networks()
    if not active_networks:
        print("[-!-] No active network interfaces detected. Please enter range manually. [-!-]")
        ip_range = input("Enter network range (e.g., 192.168.1.0/24): ")
    else:
        print("[-*-] Detected active network interfaces: [-*-]")
        for i, (iface, ip) in enumerate(active_networks.items(), 1):
            print(f"{i}. Interface: {iface} | IP: {ip} | Network range: {get_network_range(ip)}")

        choice = input(f"\nSelect which interface to scan (1-{len(active_networks)}), or press Enter to scan them all: ").strip()
        if choice.isdigit() and 1 <= int(choice) <= len(active_networks):
            iface = list(active_networks.items())[int(choice) - 1]
            ip_range = get_network_range(iface[1])
        else:
            print("[-*-] Scanning all detected networks in sequence. [-*-]")
            all_devices = []
            for iface, ip in active_networks.items():
                current_range = get_network_range(ip)
                print(f"[-*-] Scanning range {current_range} on interface {iface}... [-*-]")
                devices = scan_network(current_range)
                for device in devices:
                    print(f"Host: {device['ip']} | MAC: {device['mac']}")
                    print("Scanning ports...")
                    open_ports = port_scan(device['ip'])
                    device['ports'] = open_ports
                    if open_ports:
                        print(f"Open ports on {device['ip']}: {open_ports}")
                        if 22 in open_ports or 3389 in open_ports:
                            print("[-!-] Warning: Remote access port is open. This can be a vulnerability. [-!-]")
                    else:
                        print("No open ports found.")
                all_devices.extend(devices)
            export = input("Would you like to export the results to a CSV? (Y/N): ").strip().lower()
            if export == "y":
                export_results(all_devices)
            else:
                print("[-*-] Skipping export. [-*-]")
            ssid_prompt()
            return

    print(f"[-*-] Scanning network: {ip_range} [-*-]")
    devices = scan_network(ip_range)

    for device in devices:
        print(f"Host: {device['ip']} | MAC: {device['mac']}")
        print("Scanning ports...")
        open_ports = port_scan(device['ip'])
        device['ports'] = open_ports
        if open_ports:
            print(f"Open ports on {device['ip']}: {open_ports}")
            if 22 in open_ports or 3389 in open_ports:
                print("[-!-] Warning: Remote access port is open. This can be a vulnerability. [-!-]")
        else:
            print("No open ports found.")

    export = input("Would you like to export the results to a CSV? (Y/N): ").strip().lower()
    if export == "y":
        export_results(devices)
    else:
        print("[-*-] Skipping export. [-*-]")

    ssid_prompt()

if __name__ == "__main__":
    import sys
    main()
