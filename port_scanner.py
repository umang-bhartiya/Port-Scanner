# port_scanner.py

import socket
import threading

# Function to scan a single port
def scan_port(ip, port):
    try:
        # Create a socket object
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(1)  # Set timeout to avoid long delays

        # Try to connect to the port
        result = sock.connect_ex((ip, port))

        # If the result is 0, the port is open
        if result == 0:
            print(f"[+] Port {port} is open.")

        sock.close()  # Always close the socket
    except Exception as e:
        print(f"[-] Error scanning port {port}: {e}")

# Function to manage threads for scanning multiple ports
def run_scanner(ip):
    print(f"\n[*] Starting scan on: {ip}\n")
    for port in range(1, 1025):  # Scan common ports (1-1024)
        thread = threading.Thread(target=scan_port, args=(ip, port))
        thread.start()

# Main entry point for the script
if __name__ == "__main__":
    print("=== Python Port Scanner ===")
    target = input("Enter the IP address or domain to scan (e.g., 127.0.0.1 or scanme.nmap.org): ")

    # Resolve domain to IP
    try:
        ip_address = socket.gethostbyname(target)
        run_scanner(ip_address)
    except socket.gaierror:
        print("[-] Invalid IP address or domain. Please check your input.")
