import socket
import argparse
import json
import csv
import threading
from tqdm import tqdm
from datetime import datetime
from colorama import Fore, Style, init
import requests

init(autoreset=True)

PORT_SERVICES = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP',
    110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 3306: 'MySQL', 3389: 'RDP',
    5900: 'VNC', 8080: 'HTTP-Proxy'
}

results = []

def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except socket.herror:
        return "N/A"

def geoip_lookup(ip):
    try:
        res = requests.get(f"https://ipapi.co/{ip}/json/")
        data = res.json()
        return {
            "ip": ip,
            "city": data.get("city"),
            "region": data.get("region"),
            "country": data.get("country_name"),
            "org": data.get("org")
        }
    except:
        return {}

def banner_grab(ip, port):
    try:
        with socket.socket() as sock:
            sock.settimeout(2)
            sock.connect((ip, port))
            return sock.recv(1024).decode(errors="ignore").strip()
    except:
        return ""

def scan_port(ip, port, pbar):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1)
            result = s.connect_ex((ip, port))
            if result == 0:
                service = PORT_SERVICES.get(port, "Unknown")
                banner = banner_grab(ip, port)
                results.append({"port": port, "service": service, "banner": banner})
                print(f"{Fore.GREEN}[+] Port {port} OPEN ({service})")
    except Exception as e:
        print(f"{Fore.RED}[-] Error scanning port {port}: {e}")
    finally:
        pbar.update(1)

def save_results(target, to_txt, to_json, to_csv):
    timestamp = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    if to_txt:
        with open(to_txt, "w") as f:
            f.write(f"Scan Results for {target} at {timestamp}\n")
            for r in results:
                f.write(f"Port {r['port']} OPEN ({r['service']}) - {r['banner']}\n")
    if to_json:
        data = {
            "target": target,
            "scan_time": timestamp,
            "open_ports": results
        }
        with open(to_json, "w") as f:
            json.dump(data, f, indent=4)
    if to_csv:
        with open(to_csv, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["Port", "Service", "Banner"])
            for r in results:
                writer.writerow([r["port"], r["service"], r["banner"]])

def main():
    parser = argparse.ArgumentParser(description="Advanced Python Port Scanner")
    parser.add_argument("target", help="Target IP or domain")
    parser.add_argument("-sp", "--start-port", type=int, default=1, help="Start port")
    parser.add_argument("-ep", "--end-port", type=int, default=1024, help="End port")
    parser.add_argument("--txt", help="Save results to TXT file")
    parser.add_argument("--json", help="Export results to JSON")
    parser.add_argument("--csv", help="Export results to CSV")
    parser.add_argument("--geoip", action="store_true", help="Include GeoIP lookup")
    parser.add_argument("--dns", action="store_true", help="Include reverse DNS lookup")
    args = parser.parse_args()

    try:
        ip = socket.gethostbyname(args.target)
    except socket.gaierror:
        print(f"{Fore.RED}Invalid target address.")
        return

    print(f"{Fore.CYAN}[*] Scanning {args.target} ({ip}) ports {args.start_port} to {args.end_port}...")

    if args.dns:
        hostname = reverse_dns(ip)
        print(f"{Fore.YELLOW}[*] Reverse DNS: {hostname}")

    if args.geoip:
        geo = geoip_lookup(ip)
        if geo:
            print(f"{Fore.YELLOW}[*] GeoIP: {geo.get('city')}, {geo.get('region')}, {geo.get('country')} | Org: {geo.get('org')}")

    port_range = range(args.start_port, args.end_port + 1)
    pbar = tqdm(total=len(port_range), ncols=70)

    threads = []
    for port in port_range:
        t = threading.Thread(target=scan_port, args=(ip, port, pbar))
        threads.append(t)
        t.start()

    for t in threads:
        t.join()

    pbar.close()
    save_results(args.target, args.txt, args.json, args.csv)

    print(f"{Fore.CYAN}[*] Scan complete. {len(results)} ports open.")

if __name__ == "__main__":
    main()