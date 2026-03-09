import socket
import threading
import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import json
import csv
from datetime import datetime
import requests
import queue

PORT_SERVICES = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP',
    110: 'POP3', 143: 'IMAP', 443: 'HTTPS', 3306: 'MySQL', 3389: 'RDP',
    5900: 'VNC', 8080: 'HTTP-Proxy'
}

results = []
update_queue = queue.Queue()

def reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except socket.herror:
        return "N/A"

def geoip_lookup(ip):
    try:
        res = requests.get(f"https://ipapi.co/{ip}/json/")
        data = res.json()
        return f"{data.get('city')}, {data.get('region')}, {data.get('country_name')} | Org: {data.get('org')}"
    except:
        return "GeoIP lookup failed."

def banner_grab(ip, port):
    try:
        with socket.socket() as sock:
            sock.settimeout(2)
            sock.connect((ip, port))
            return sock.recv(1024).decode(errors="ignore").strip()
    except:
        return ""

def scan_port(ip, port):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
            s.settimeout(1)
            result = s.connect_ex((ip, port))
            if result == 0:
                service = PORT_SERVICES.get(port, "Unknown")
                banner = banner_grab(ip, port)
                port_info = {"port": port, "service": service, "banner": banner}
                results.append(port_info)
                update_queue.put(port_info)
    except:
        pass

def threaded_scan(ip, start_port, end_port, dns_var, geoip_var, tree, status_label):
    if dns_var:
        hostname = reverse_dns(ip)
        update_queue.put({"update_status": f"Reverse DNS: {hostname}"})

    if geoip_var:
        geoip_info = geoip_lookup(ip)
        update_queue.put({"update_status": geoip_info})

    for port in range(start_port, end_port + 1):
        scan_port(ip, port)

    update_queue.put({"update_status": f"Scan complete. {len(results)} ports open."})

def update_gui(tree, status_label):
    while not update_queue.empty():
        item = update_queue.get()
        if "update_status" in item:
            status_label.config(text=item["update_status"])
        else:
            tree.insert("", "end", values=(item["port"], item["service"], item["banner"]))
    tree.after(500, update_gui, tree, status_label)

def start_scan(target_entry, start_entry, end_entry, tree, dns_var, geoip_var, status_label):
    for i in tree.get_children():
        tree.delete(i)
    results.clear()

    target = target_entry.get()
    try:
        ip = socket.gethostbyname(target)
    except socket.gaierror:
        messagebox.showerror("Error", "Invalid target address.")
        return

    try:
        start_port = int(start_entry.get())
        end_port = int(end_entry.get())
    except ValueError:
        messagebox.showerror("Error", "Start and End ports must be integers.")
        return

    status_label.config(text=f"Scanning {ip}...")
    scan_thread = threading.Thread(target=threaded_scan, args=(ip, start_port, end_port, dns_var.get(), geoip_var.get(), tree, status_label))
    scan_thread.start()

def save_results():
    if not results:
        messagebox.showinfo("Info", "No results to save.")
        return

    file_path = filedialog.asksaveasfilename(defaultextension=".json",
                                             filetypes=[("JSON", "*.json"), ("CSV", "*.csv")])
    if file_path.endswith(".json"):
        data = {
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "open_ports": results
        }
        with open(file_path, "w") as f:
            json.dump(data, f, indent=4)
    elif file_path.endswith(".csv"):
        with open(file_path, "w", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["Port", "Service", "Banner"])
            for r in results:
                writer.writerow([r["port"], r["service"], r["banner"]])

    messagebox.showinfo("Success", f"Results saved to {file_path}")

def autofill_safe_test(target_entry, start_entry, end_entry, dns_var, geoip_var):
    target_entry.delete(0, tk.END)
    target_entry.insert(0, "scanme.nmap.org")
    start_entry.delete(0, tk.END)
    start_entry.insert(0, "20")
    end_entry.delete(0, tk.END)
    end_entry.insert(0, "100")
    dns_var.set(False)
    geoip_var.set(False)

def build_gui():
    root = tk.Tk()
    root.title("Python Port Scanner")
    root.geometry("750x500")

    tk.Label(root, text="Target IP/Domain:").grid(row=0, column=0, sticky="w")
    target_entry = tk.Entry(root, width=30)
    target_entry.grid(row=0, column=1)

    tk.Label(root, text="Start Port:").grid(row=1, column=0, sticky="w")
    start_entry = tk.Entry(root, width=10)
    start_entry.grid(row=1, column=1, sticky="w")

    tk.Label(root, text="End Port:").grid(row=2, column=0, sticky="w")
    end_entry = tk.Entry(root, width=10)
    end_entry.grid(row=2, column=1, sticky="w")

    dns_var = tk.BooleanVar()
    geoip_var = tk.BooleanVar()
    tk.Checkbutton(root, text="Reverse DNS", variable=dns_var).grid(row=3, column=0, sticky="w")
    tk.Checkbutton(root, text="GeoIP Lookup", variable=geoip_var).grid(row=3, column=1, sticky="w")

    scan_button = tk.Button(root, text="Start Scan",
                            command=lambda: start_scan(target_entry, start_entry, end_entry, tree, dns_var, geoip_var, status_label))
    scan_button.grid(row=4, column=0, columnspan=1)

    safe_button = tk.Button(root, text="Use Safe Test Target",
                            command=lambda: autofill_safe_test(target_entry, start_entry, end_entry, dns_var, geoip_var))
    safe_button.grid(row=4, column=1, columnspan=1)

    columns = ("Port", "Service", "Banner")
    tree = ttk.Treeview(root, columns=columns, show="headings", height=12)
    for col in columns:
        tree.heading(col, text=col)
    tree.grid(row=5, column=0, columnspan=3, pady=10)

    save_button = tk.Button(root, text="Save Results", command=save_results)
    save_button.grid(row=6, column=0, columnspan=3)

    status_label = tk.Label(root, text="Status: Ready")
    status_label.grid(row=7, column=0, columnspan=3)

    update_gui(tree, status_label)
    root.mainloop()

if __name__ == "__main__":
    build_gui()
