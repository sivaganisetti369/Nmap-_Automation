
import nmap
import datetime
import sys

def run_scan(target_ip):
    
    scanner = nmap.PortScanner()

    print(f"\n[+] Starting SYN scan on {target_ip} ...\n")

    try:
        # -sS : SYN Scan
        # -sV : Service Version Detection
        scanner.scan(hosts=target_ip, arguments='-sS -sV')
    except Exception as e:
        print(f"[-] Error during scan: {e}")
        sys.exit(1)

    return scanner


def generate_report(scanner, target_ip):
    """
    Generate scan_report.txt with timestamp and open ports.
    """
    timestamp = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    with open("scan_report.txt", "w") as report:

        report.write("=========================================\n")
        report.write("        NMAP AUTOMATION REPORT\n")
        report.write("=========================================\n\n")
        report.write(f"Scan Timestamp : {timestamp}\n")
        report.write(f"Target IP      : {target_ip}\n\n")

        if target_ip not in scanner.all_hosts():
            report.write("Host appears down or not reachable.\n")
            return

        report.write("Open Ports and Services:\n")
        report.write("-----------------------------------------\n")

        for protocol in scanner[target_ip].all_protocols():
            ports = sorted(scanner[target_ip][protocol].keys())

            for port in ports:
                port_data = scanner[target_ip][protocol][port]
                state = port_data['state']

                if state == "open":
                    service = port_data.get('name', 'Unknown')
                    product = port_data.get('product', '')
                    version = port_data.get('version', '')

                    report.write(f"Port      : {port}\n")
                    report.write(f"Protocol  : {protocol}\n")
                    report.write(f"Service   : {service}\n")
                    report.write(f"Product   : {product}\n")
                    report.write(f"Version   : {version}\n")
                    report.write("-----------------------------------------\n")

        report.write("\nScan Completed Successfully.\n")

    print("[+] Scan completed. Report saved as scan_report.txt")


def main():
    print("=========================================")
    print("      NMAP SYN SCAN AUTOMATION TOOL     ")
    print("=========================================\n")

    target_ip = input("Enter Target IP Address: ").strip()

    if not target_ip:
        print("[-] No target IP provided.")
        sys.exit(1)

    scanner = run_scan(target_ip)
    generate_report(scanner, target_ip)


if __name__ == "__main__":
    main()
