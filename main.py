import json
from datetime import datetime
from scapy.all import sniff, IP, TCP, UDP

# ----------------------------
# Load rules
# ----------------------------
def load_rules():
    with open("rules/firewall_rules.json", "r") as file:
        return json.load(file)

rules = load_rules()
ip_tracker = {}


# ----------------------------
# Logging function
# ----------------------------
def log_event(data):
    log_file = "logs/firewall_logs.json"

    try:
        with open(log_file, "r") as file:
            logs = json.load(file)
    except:
        logs = []

    logs.append(data)

    with open(log_file, "w") as file:
        json.dump(logs, file, indent=4)


# ----------------------------
# Decision engine
# ----------------------------
def check_packet(src_ip, port, protocol):

    if src_ip in rules["blocked_ips"]:
        return "BLOCKED", "IP MATCH"

    if port in rules["blocked_ports"]:
        return "BLOCKED", "PORT MATCH"

    if protocol in rules["blocked_protocols"]:
        return "BLOCKED", "PROTOCOL MATCH"

    # -----------------------------
    # SOC ENRICHMENT (NEW)
    # -----------------------------
    if port in [22, 3389, 445]:
        return "ALLOWED", "SUSPICIOUS SERVICE PORT"

    if port and port > 10000:
        return "ALLOWED", "HIGH PORT OUTBOUND"

    return "ALLOWED", "NORMAL TRAFFIC"

def get_severity(action, reason, scan_detected):

    if scan_detected:
        return "CRITICAL"

    if action == "BLOCKED" and reason == "IP MATCH":
        return "HIGH"

    if action == "BLOCKED" and reason == "PORT MATCH":
        return "MEDIUM"

    if action == "BLOCKED":
        return "MEDIUM"

    return "LOW"
# ----------------------------
# Packet handler
# ----------------------------
def process_packet(packet):

    if packet.haslayer(IP):

        ip = packet[IP]

        src_ip = ip.src
        dst_ip = ip.dst

        protocol = "OTHER"
        port = None

        # ---------------- TCP ----------------
        if packet.haslayer(TCP):
            protocol = "TCP"
            port = packet[TCP].dport

        # ---------------- UDP ----------------
        elif packet.haslayer(UDP):
            protocol = "UDP"
            port = packet[UDP].dport

        # ---------------- PORT TRACKING ----------------
        if src_ip not in ip_tracker:
            ip_tracker[src_ip] = []

        if port is not None:
            if port not in ip_tracker[src_ip]:
                ip_tracker[src_ip].append(port)

        # ---------------- FIREWALL CHECK ----------------
        action, reason = check_packet(src_ip, port, protocol)

        # ---------------- SCAN DETECTION ----------------
        scan_detected = False

        if len(ip_tracker[src_ip]) >= 5:
            scan_detected = True
            print("\n🚨 ALERT: POSSIBLE PORT SCAN DETECTED FROM", src_ip)

        # ---------------- LOG EVENT ----------------
        event = {
            "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "src_ip": src_ip,
            "dst_ip": dst_ip,
            "protocol": protocol,
            "port": port,
            "action": action,
            "reason": reason,
            "severity": get_severity(action, reason, scan_detected)
        }

        log_event(event)

        # ---------------- OUTPUT ----------------
        print("\n===== PYSHIELD FIREWALL =====")
        print("Source IP:", src_ip)
        print("Destination IP:", dst_ip)
        print("Protocol:", protocol)
        print("Port:", port)
        print("Action:", action)
        print("Reason:", reason)
        print("=============================")


# ----------------------------
# START
# ----------------------------
print("PyShield Firewall Running with Logging... (CTRL+C to stop)")

sniff(prn=process_packet, store=False)