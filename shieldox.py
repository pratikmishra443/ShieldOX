from collections import Counter
import configparser
from datetime import datetime
import json
import os
import re
import shlex
import shutil
import socket
import subprocess
from subprocess import DEVNULL, STDOUT
import sys
import threading
import time
from urllib.parse import urlparse

try:
    import psutil
    import requests
    import dashboard
except ImportError as exc:
    print(f"Missing required dependency: {exc}")
    sys.exit(1)


class TerminalColor:
    BLACK = '\033[30m'
    RED = '\033[91m'
    GREEN = '\033[92m'
    YELLOW = '\033[93m'
    BLUE = '\033[94m'
    MAGENTA = '\033[95m'
    CYAN = '\033[96m'
    WHITE = '\033[97m'
    DARK_GRAY = '\033[90m'
    PURPLE = '\033[35m'
    RESET = '\033[0m'


class ApplicationVersion:
    version = "ShieldOX v2.0"


def get_timestamp():
    return datetime.now().strftime("%d-%m-%y-%H:%M:%S")


def get_filename_timestamp():
    # Colons in filenames fail on Windows/exFAT
    return datetime.now().strftime("%d-%m-%y_%H-%M-%S")


def get_timeonly():
    return datetime.now().strftime("%H:%M:%S")


def get_output_prefix():
    return f"{TerminalColor.WHITE}[{TerminalColor.RED}{ApplicationVersion.version}{TerminalColor.WHITE}][{TerminalColor.PURPLE}{get_timeonly()}{TerminalColor.WHITE}]{TerminalColor.RESET}"


blocked_ips = []
attack_status = "None"
dashboard_state = None
dashboard_server = None
dashboard_stop = None
system_ip = "127.0.0.1"

api_endpoint = ""
auth_method = "none"
auth_token = ""
auth_username = ""
auth_password = ""
additional_headers = "{}"
request_method = "POST"
request_body_template = ""
request_timeout = 10
sending_mode = "batch"
max_ips_per_batch = 10

def _load_or_init_settings():
  global ip_method, firewall_system, webhook_url, detection_threshold, pps_threshold
  global trigger_mode, mitigation_pause, mbps_threshold, packet_count
  global network_interface, filter_arguments, trusted_ips
  global enable_fallback_blocking, block_other_attack_contributors
  global enable_pattern_detection, block_autodetected_patterns
  global contributor_threshold, max_pcap_files
  global enable_api_integration, api_endpoint, auth_method, auth_token
  global auth_username, auth_password, additional_headers, request_method
  global request_body_template, request_timeout, sending_mode, max_ips_per_batch
  global dashboard_enabled, dashboard_host, dashboard_port, dashboard_auth_enabled
  global dashboard_auth_username, dashboard_auth_password
  global dashboard_tls_certfile, dashboard_tls_keyfile
  global https_protection_enabled, https_ports, https_max_conns, https_rate_limit, https_auto_block
  global central_uplink_enabled

  config_template = """
; Please read all comments carefully before modifying values.
; This file controls application behavior, including detection thresholds, notifications, and firewall mitigation.
; Do not remove section headers (e.g., [capture], [triggers]) or field names.

# Your servers displayed IP address method.
[ip_detection]
# Options: google_dns, opendns, ipify, icanhazip, local
ip_method = opendns

########################################
# NETWORK PACKET CAPTURE CONFIGURATION
########################################

[capture]
# The name of your network interface.
# Use `ip a` or `ifconfig` to identify your active interface (e.g., eth0, wlan0, enp3s0).
network_interface = eth0

# Additional filter arguments for tcpdump (advanced).
# Leave empty for full traffic capture.
# Example for SYN/ACK packets only: tcp[tcpflags] & (tcp-syn|tcp-ack) != 0
filter_arguments =

########################################
# NOTIFICATION SETTINGS
########################################

[notification]
# Discord Webhook URL used to send alerts during an attack.
# Set the secret in SHIELDOX_WEBHOOK_URL instead of storing it here.

########################################
# ATTACK DETECTION & MITIGATION SETTINGS
########################################

[triggers]
# What condition should trigger mitigation?
# Options:
#   P  - Packets Per Second threshold
#   M  - Megabytes Per Second threshold
#   MP - Both PPS and MBPS must be exceeded (recommended)
#   MEGABYTES IS NOT THE SAME AS MEGABITS, 1 BYTE = 8 BITS!
trigger_mode = MP

# The minimum number of packets per second to consider an attack.
# Lower this value to make detection more sensitive.
pps_threshold = 15000

# The minimum network speed in megabytes per second to consider an attack.
# Set to 0 to disable MBPS threshold.
# 240 Mbit / 8 = 30 MByte/s
mbps_threshold = 30

# Number of seconds to pause between automatic mitigations.
# Helps reduce repeated action during ongoing attacks.
mitigation_pause = 55

# Number of packets to capture during an attack for analysis.
# Lower this if you experience memory or performance issues.
# Modify this based on your port speed and how much data you expect.
packet_count = 5000

# Number of attack-type occurrences required to confirm an attack.
# If packet_count is modified, this will also need to be modified.
# Acts as a sensitivity filter — higher value = stricter classification.
detection_threshold = 270

########################################
# FIREWALL / BLOCKING SYSTEM CONFIGURATION
########################################

[firewall]
# Select the blocking method for malicious IPs.
# Options:
#   iptables   - Traditional firewall (Linux)
#   ufw        - Ubuntu Firewall wrapper
#   ipset      - Efficient IP list blocking
#   blackhole  - Adds a null route to silently drop traffic (recommended)
firewall_system = blackhole

########################################
# ADVANCED MITIGATION SETTINGS
########################################

[advanced_mitigation]
# Enable fallback blocking when no specific attack signatures are detected
# Set to False to only block when a specific attack signature is identified
enable_fallback_blocking = False

# Block top traffic contributors when dealing with 'other_attacks' category
# WARNING: This may lead to false positives, use with caution
block_other_attack_contributors = False

# Enable automatic pattern detection for unclassified attacks
# This feature will identify common patterns and save them for review
enable_pattern_detection = True

# Block IPs associated with auto-detected patterns
# Set to False if you only want to log patterns without blocking
block_autodetected_patterns = False

# Minimum contribution percentage to consider an IP as malicious (1-100)
# Higher values reduce false positives but may miss some attackers
contributor_threshold = 30

# Maximum number of PCAP files to keep (0 = keep all files)
# Older files will be deleted when this limit is reached
max_pcap_files = 10

########################################
# IP WHITELISTING
########################################

[whitelist]
# List of IPs that should NEVER be blocked, such as your home IP or critical infrastructure.
# Use a comma between entries. Example: 1.1.1.1, 8.8.8.8, 139.99.201.1
trusted_ips = 8.8.8.8, 8.8.4.4, 1.1.0.1, 1.1.1.1

########################################
# EXTERNAL FIREWALL API INTEGRATION
########################################

[external_firewall]
# Enable external firewall API integration to send IPs to third-party services
enable_api_integration = False

# API endpoint URL (must use https://)
api_endpoint = https://api.example.com/firewall/block

# API authentication method (basic, bearer, header, none)
auth_method = bearer

# API authentication credentials
auth_username =
# Set bearer credentials in SHIELDOX_FIREWALL_AUTH_TOKEN instead of storing them here.

# Additional headers (in JSON format)
additional_headers = {"Content-Type": "application/json"}

# Request method (GET, POST, PUT, PATCH, DELETE)
request_method = POST

# Sending mode: single, batch, or all
sending_mode = all

# Maximum IPs per batch (for batch mode)
max_ips_per_batch = 100

# Request body template (JSON)
request_body_template = {"source": "ShieldOX", "timestamp": "{{TIMESTAMP}}", "ips": {{IP_LIST}}}

# Request timeout in seconds
request_timeout = 10

########################################
# WEB DASHBOARD CONFIGURATION
########################################

[dashboard]
dashboard_enabled = True
dashboard_host = 127.0.0.1
dashboard_port = 8080
# Set SHIELDOX_DASHBOARD_USERNAME and SHIELDOX_DASHBOARD_PASSWORD (16+ characters) in env.
auth_enabled = True
auth_username =
tls_certfile =
tls_keyfile =

[central_monitoring]
poll_interval_seconds = 10
auto_propagate_blocks = False

[central_uplink]
enabled = False
central_url =
node_id =
node_name =
heartbeat_interval_seconds = 5

[ssh_protection]
enabled = True
failed_attempts_threshold = 5
detection_window_seconds = 300
auto_block_ssh_brute = True
auth_log_path = /var/log/auth.log

[suspicious_ips]
enabled = True
auto_block = False
auto_block_threshold = 85

[port_monitoring]
enabled = True
port_scan_threshold = 4
port_scan_window_seconds = 60

[server_monitoring]
enabled = True
process_sample_count = 10

[firewall_collector]
enabled = True
firewall_log_path = /var/log/ufw.log

########################################
# HTTPS DDOS PROTECTION CONFIGURATION
########################################

[https_protection]
enabled = True
https_ports = 443, 8443
max_concurrent_connections_per_ip = 50
rate_limit_req_per_sec = 60
auto_block_https_flood = True
tls_handshake_timeout = 10
web_server_log_path = /var/log/nginx/access.log
enable_kernel_syn_protection = True
mitigation_action = block
"""

  config = configparser.ConfigParser()
  if not os.path.exists("settings.ini"):
    with open("settings.ini", "w", encoding="utf-8") as outfile:
      outfile.write(config_template)
    if __name__ == "__main__":
      print(f"{get_output_prefix()} Created default settings.ini. Please configure it then restart the program.")
      sys.exit(0)

  config.read("settings.ini", encoding="utf-8")

  ip_method = config.get("ip_detection", "ip_method", fallback="opendns")
  firewall_system = config.get("firewall", "firewall_system", fallback="blackhole")
  webhook_url = dashboard.get_env("SHIELDOX_WEBHOOK_URL", strip=True)
  detection_threshold = config.getint("triggers", "detection_threshold", fallback=200)
  pps_threshold = config.getint("triggers", "pps_threshold", fallback=1500)
  trigger_mode = config.get("triggers", "trigger_mode", fallback="MP").strip().upper()
  mitigation_pause = config.getint("triggers", "mitigation_pause", fallback=55)
  mbps_threshold = config.getint("triggers", "mbps_threshold", fallback=0)
  packet_count = config.getint("triggers", "packet_count", fallback=5000)
  network_interface = config.get("capture", "network_interface", fallback="eth0")
  filter_arguments = config.get("capture", "filter_arguments", fallback="")
  trusted_ips_raw = config.get("whitelist", "trusted_ips", fallback="8.8.8.8, 8.8.4.4, 1.1.0.1, 1.1.1.1")
  trusted_ips = [ip.strip() for ip in trusted_ips_raw.split(",") if ip.strip()]

  enable_fallback_blocking = config.getboolean("advanced_mitigation", "enable_fallback_blocking", fallback=False)
  block_other_attack_contributors = config.getboolean("advanced_mitigation", "block_other_attack_contributors", fallback=False)
  enable_pattern_detection = config.getboolean("advanced_mitigation", "enable_pattern_detection", fallback=True)
  block_autodetected_patterns = config.getboolean("advanced_mitigation", "block_autodetected_patterns", fallback=False)
  contributor_threshold = config.getint("advanced_mitigation", "contributor_threshold", fallback=30)
  max_pcap_files = config.getint("advanced_mitigation", "max_pcap_files", fallback=10)

  enable_api_integration = config.getboolean("external_firewall", "enable_api_integration", fallback=False)
  if enable_api_integration:
    api_endpoint = config.get("external_firewall", "api_endpoint", fallback="")
    auth_method = config.get("external_firewall", "auth_method", fallback="none")
    auth_token = dashboard.get_env("SHIELDOX_FIREWALL_AUTH_TOKEN")
    auth_username = config.get("external_firewall", "auth_username", fallback="")
    auth_password = dashboard.get_env("SHIELDOX_FIREWALL_PASSWORD")
    additional_headers = config.get("external_firewall", "additional_headers", fallback="{}")
    request_method = config.get("external_firewall", "request_method", fallback="POST")
    request_body_template = config.get("external_firewall", "request_body_template", fallback="")
    request_timeout = config.getint("external_firewall", "request_timeout", fallback=10)
    sending_mode = config.get("external_firewall", "sending_mode", fallback="batch")
    max_ips_per_batch = config.getint("external_firewall", "max_ips_per_batch", fallback=10)

    endpoint = urlparse(api_endpoint)
    if endpoint.scheme != "https" or not endpoint.hostname or endpoint.username or endpoint.password:
      print(f"{get_output_prefix()} {TerminalColor.YELLOW}Warning: External firewall API requires a valid HTTPS endpoint without embedded credentials{TerminalColor.RESET}")
      enable_api_integration = False

  dashboard_enabled = config.getboolean("dashboard", "dashboard_enabled", fallback=True)
  dashboard_host = config.get("dashboard", "dashboard_host", fallback="127.0.0.1")
  dashboard_port = config.getint("dashboard", "dashboard_port", fallback=8080)
  dashboard_auth_enabled = config.getboolean("dashboard", "auth_enabled", fallback=True)
  dashboard_auth_username = dashboard.get_env(
      "SHIELDOX_DASHBOARD_USERNAME",
      strip=True,
  ) or config.get("dashboard", "auth_username", fallback="").strip()
  dashboard_auth_password = dashboard.get_env(
      "SHIELDOX_DASHBOARD_PASSWORD",
  )
  dashboard_tls_certfile = config.get("dashboard", "tls_certfile", fallback="").strip() or None
  dashboard_tls_keyfile = config.get("dashboard", "tls_keyfile", fallback="").strip() or None

  https_protection_enabled = config.getboolean("https_protection", "enabled", fallback=True)
  https_ports_raw = config.get("https_protection", "https_ports", fallback="443, 8443")
  https_ports = [int(p.strip()) for p in https_ports_raw.split(",") if p.strip().isdigit()]
  https_max_conns = config.getint("https_protection", "max_concurrent_connections_per_ip", fallback=50)
  https_rate_limit = config.getint("https_protection", "rate_limit_req_per_sec", fallback=60)
  https_auto_block = config.getboolean("https_protection", "auto_block_https_flood", fallback=True)
  central_uplink_enabled = config.getboolean("central_uplink", "enabled", fallback=False)

_load_or_init_settings()

def get_ip(method):
    candidate = ""
    try:
        if method == "google_dns":
            proc = subprocess.run(
                ["dig", "TXT", "+short", "o-o.myaddr.l.google.com", "@ns1.google.com"],
                capture_output=True, text=True, timeout=5
            )
            if proc.returncode == 0:
                candidate = proc.stdout.replace('"', '').strip().splitlines()[0]
        elif method == "opendns":
            proc = subprocess.run(
                ["dig", "+short", "myip.opendns.com", "@resolver1.opendns.com"],
                capture_output=True, text=True, timeout=5
            )
            if proc.returncode == 0:
                candidate = proc.stdout.strip().splitlines()[0]
        elif method == "ipify":
            candidate = requests.get("https://api.ipify.org", timeout=5).text.strip()
        elif method == "icanhazip":
            candidate = requests.get("https://icanhazip.com", timeout=5).text.strip()
        elif method == "local":
            candidate = socket.gethostbyname(socket.gethostname())
        else:
            raise ValueError(f"Unknown IP detection method: {method}")
        if candidate:
            return dashboard.normalize_ip_address(candidate)
    except ValueError:
        raise
    except Exception:
        pass
    try:
        return dashboard.normalize_ip_address(socket.gethostbyname(socket.gethostname()))
    except Exception:
        return "127.0.0.1"

def dir():
    directories = (
        "./application_data",
        "./application_data/captures",
        "./application_data/ips",
        "./application_data/attack_analysis",
    )
    for directory in directories:
        try:
            os.makedirs(directory, exist_ok=True)
        except Exception:
            pass


def configure_ipset():
    subprocess.run(["ipset", "-N", "blocked_ips", "hash:net", "family", "inet"], stdout=DEVNULL, stderr=STDOUT)
    subprocess.run(["ipset", "-N", "trusted_ips", "hash:net", "family", "inet"], stdout=DEVNULL, stderr=STDOUT)
    subprocess.run(
        ["iptables", "-t", "raw", "-I", "PREROUTING", "-m", "set", "--match-set", "blocked_ips", "src", "-j", "DROP"],
        stdout=DEVNULL,
        stderr=STDOUT,
    )
    subprocess.run(
        ["iptables", "-t", "raw", "-I", "PREROUTING", "-m", "set", "--match-set", "trusted_ips", "src", "-j", "ACCEPT"],
        stdout=DEVNULL,
        stderr=STDOUT,
    )


def is_protected_ip(ip_address):
    if ip_address in blocked_ips or ip_address == system_ip or ip_address in trusted_ips:
        return True
    if dashboard_state:
        if ip_address in getattr(dashboard_state, "whitelisted_ips", ()):
            return True
        detector = getattr(dashboard_state, "suspicious_detector", None)
        if detector and detector.is_whitelisted(ip_address):
            return True
    return False


def format_ip_display(ip_address):
    length = len(ip_address)
    if 6 <= length <= 15:
        return f"{ip_address}{' ' * (15 - length)}"
    return ip_address


def block_ip(ip_address):
    try:
        ip_address = dashboard.normalize_ip_address(ip_address)
        formatted_ip = format_ip_display(ip_address)
        if is_protected_ip(ip_address):
            return False

        dashboard.execute_firewall_command("block", firewall_system, ip_address)
        print(f"{get_output_prefix()} Blocked malicious IP: {TerminalColor.BLUE}[{TerminalColor.RED}{formatted_ip}{TerminalColor.BLUE}]{TerminalColor.RESET}")
        blocked_ips.append(ip_address)
        return True
    except Exception as e:
        print(f"{get_output_prefix()} Error occurred: {TerminalColor.BLUE}[{TerminalColor.RED}{e}{TerminalColor.BLUE}]{TerminalColor.RESET}")
        return False


def unblock_ip(ip_address):
    try:
        ip_address = dashboard.normalize_ip_address(ip_address)
        dashboard.execute_firewall_command("unblock", firewall_system, ip_address)
        while ip_address in blocked_ips:
            blocked_ips.remove(ip_address)
        return True
    except Exception as e:
        print(f"{get_output_prefix()} Error unblocking IP {ip_address}: {TerminalColor.BLUE}[{TerminalColor.RED}{e}{TerminalColor.BLUE}]{TerminalColor.RESET}")
        return False


update_available = False
latest_version_tag = ""


def _parse_version_tuple(version_str):
    parts = [int(p) for p in re.findall(r"\d+", str(version_str or ""))]
    return tuple(parts) if parts else (0,)


def check_for_updates():
    global update_available, latest_version_tag
    try:
        api_url = os.environ.get("SHIELDOX_UPDATE_URL", "").strip()
        if not api_url:
            return

        current_version = ApplicationVersion.version.split("v")[1].strip() if "v" in ApplicationVersion.version else "2.0"
        response = requests.get(api_url, timeout=5)
        if response.status_code != 200:
            return

        release_data = json.loads(response.text)
        latest_version_tag = release_data.get("tag_name", "")
        latest_version = latest_version_tag.replace("v", "").strip()

        if _parse_version_tuple(latest_version) > _parse_version_tuple(current_version):
            update_available = True
    except Exception:
        pass


def manage_pcap_files(max_files=10):
    """Deletes oldest .pcap files once the capture directory exceeds max_files."""
    try:
        pcap_dir = "./application_data/captures/"
        pcap_files = [
            (os.path.join(pcap_dir, name), os.path.getmtime(os.path.join(pcap_dir, name)))
            for name in os.listdir(pcap_dir)
            if name.endswith(".pcap")
        ]
        if len(pcap_files) <= max_files:
            return 0

        pcap_files.sort(key=lambda item: item[1])
        deleted_count = 0
        for file_path, _ in pcap_files[: len(pcap_files) - max_files]:
            try:
                os.remove(file_path)
                print(f"{get_output_prefix()} {TerminalColor.BLUE}Deleted old pcap file: {file_path}{TerminalColor.RESET}")
                deleted_count += 1
            except Exception as e:
                print(f"{get_output_prefix()} {TerminalColor.RED}Error deleting pcap file {file_path}: {str(e)}{TerminalColor.RESET}")
        return deleted_count
    except Exception as e:
        print(f"{get_output_prefix()} {TerminalColor.RED}Error managing pcap files: {str(e)}{TerminalColor.RESET}")
        return 0


def start_update_checker():
    def update_check_worker():
        time.sleep(5)
        check_for_updates()
        while True:
            time.sleep(43200)
            check_for_updates()

    threading.Thread(target=update_check_worker, daemon=True).start()

def display_update_notification():
    global update_available, latest_version_tag
    if update_available:
        print("\n" + "=" * 80)
        print(f"{get_output_prefix()} {TerminalColor.GREEN}Update Available!{TerminalColor.RESET}")
        print(f"{get_output_prefix()} Current Version: {TerminalColor.BLUE}[{TerminalColor.RED}{ApplicationVersion.version}{TerminalColor.BLUE}]{TerminalColor.RESET}")
        print(f"{get_output_prefix()} Latest Version:  {TerminalColor.BLUE}[{TerminalColor.GREEN}{latest_version_tag}{TerminalColor.BLUE}]{TerminalColor.RESET}")
        release_url = os.environ.get("SHIELDOX_RELEASE_URL", "https://example.com/shieldox")
        print(f"{get_output_prefix()} {TerminalColor.BLUE}Download at: {TerminalColor.GREEN}{release_url}{TerminalColor.RESET}")
        print("=" * 80)
        return True
    return False

class AttackVectors:
    spoofed_ip_attacks = {}
    valid_ip_attacks = {}
    other_attacks = {}
    
    @classmethod
    def load_vectors(cls):
        try:
            with open("methods.json", "r", encoding="utf-8") as file:
                data = json.load(file)
            cls.spoofed_ip_attacks = data.get("spoofed_ip_attacks", {})
            cls.valid_ip_attacks = data.get("valid_ip_attacks", {})
            cls.other_attacks = data.get("other_attacks", {})
            return True
        except Exception as e:
            print(f"{get_output_prefix()} Failed to load methods: {str(e)}")
            print(f"{get_output_prefix()} Make sure to have methods.json in the same directory!")
            return False


def _build_api_headers_and_auth():
    headers = parse_json_config(additional_headers)
    auth = None
    mode = auth_method.lower()
    if mode == "basic":
        auth = (auth_username, auth_password)
    elif mode == "bearer":
        headers["Authorization"] = f"Bearer {auth_token}"
    elif mode == "header" and auth_token:
        headers["Authorization"] = auth_token
    return headers, auth


def _render_api_template_body(replacements):
    body = request_body_template
    for placeholder, val in replacements.items():
        body = body.replace(placeholder, val)
    body = body.replace("{{TIMESTAMP}}", get_timestamp()).replace("{{SOURCE}}", "ShieldOX")
    if body.strip().startswith(("{", "[")):
        try:
            return json.loads(body)
        except json.JSONDecodeError:
            pass
    return body


def send_ips_to_external_api(ip_list):
    if not enable_api_integration or not ip_list:
        return True

    try:
        print(f"{get_output_prefix()} {TerminalColor.BLUE}Sending IPs to external firewall API...{TerminalColor.RESET}")
        mode = sending_mode.lower()
        if mode == "single":
            return all([send_single_ip_to_api(ip) for ip in ip_list])
        if mode == "batch":
            batches = [ip_list[i : i + max_ips_per_batch] for i in range(0, len(ip_list), max_ips_per_batch)]
            return all([send_ip_batch_to_api(batch) for batch in batches])
        if mode == "all":
            return send_ip_batch_to_api(ip_list)

        print(f"{get_output_prefix()} {TerminalColor.RED}Unknown sending mode: {sending_mode}{TerminalColor.RESET}")
        return False
    except Exception as e:
        print(f"{get_output_prefix()} {TerminalColor.RED}Error sending IPs to external API: {str(e)}{TerminalColor.RESET}")
        return False


def send_single_ip_to_api(ip):
    try:
        headers, auth = _build_api_headers_and_auth()
        body = _render_api_template_body({"{{IP}}": ip}) if request_body_template else {"ip": ip}
        response = send_api_request(api_endpoint, request_method.upper(), headers, auth, body)
        if response and 200 <= response.status_code < 300:
            print(f"{get_output_prefix()} {TerminalColor.GREEN}Successfully sent IP {ip} to external API{TerminalColor.RESET}")
            return True
        status_code = response.status_code if response else "No response"
        response_text = response.text if response else "No response"
        print(f"{get_output_prefix()} {TerminalColor.RED}Failed to send IP {ip} to external API: {status_code} - {response_text}{TerminalColor.RESET}")
        return False
    except Exception as e:
        print(f"{get_output_prefix()} {TerminalColor.RED}Error sending IP {ip} to external API: {str(e)}{TerminalColor.RESET}")
        return False


def send_ip_batch_to_api(ip_batch):
    try:
        headers, auth = _build_api_headers_and_auth()
        if request_body_template:
            body = _render_api_template_body({
                "{{IP_LIST}}": json.dumps(ip_batch),
                "{{IP_CSV}}": ",".join(ip_batch),
            })
        else:
            body = {"ips": ip_batch}
        response = send_api_request(api_endpoint, request_method.upper(), headers, auth, body)
        if response and 200 <= response.status_code < 300:
            print(f"{get_output_prefix()} {TerminalColor.GREEN}Successfully sent {len(ip_batch)} IPs to external API{TerminalColor.RESET}")
            return True
        status_code = response.status_code if response else "No response"
        response_text = response.text if response else "No response"
        print(f"{get_output_prefix()} {TerminalColor.RED}Failed to send IPs to external API: {status_code} - {response_text}{TerminalColor.RESET}")
        return False
    except Exception as e:
        print(f"{get_output_prefix()} {TerminalColor.RED}Error sending IPs to external API: {str(e)}{TerminalColor.RESET}")
        return False


def send_api_request(url, method, headers, auth, body):
    try:
        request_func = getattr(requests, method.lower(), requests.post)
        kwargs = {
            "headers": headers,
            "timeout": request_timeout,
            "allow_redirects": False,
        }
        if auth:
            kwargs["auth"] = auth
        if method.upper() in ("GET", "DELETE"):
            if isinstance(body, dict):
                kwargs["params"] = body
        else:
            content_type = headers.get("Content-Type", "").lower()
            if "json" in content_type and isinstance(body, (dict, list)):
                kwargs["json"] = body
            else:
                kwargs["data"] = body
        return request_func(url, **kwargs)
    except Exception as e:
        print(f"{get_output_prefix()} {TerminalColor.RED}API request error: {str(e)}{TerminalColor.RESET}")
        return None


def parse_json_config(json_string):
    if not json_string:
        return {}
    try:
        return json.loads(json_string)
    except json.JSONDecodeError as e:
        print(f"{get_output_prefix()} {TerminalColor.RED}Error parsing JSON config: {str(e)}{TerminalColor.RESET}")
        return {}


def get_network_stats():
    def _read_io():
        pernic = psutil.net_io_counters(pernic=True) or {}
        return pernic.get(network_interface) or psutil.net_io_counters()

    io_initial = _read_io()
    bytes_initial = int(io_initial.bytes_recv)
    packets_initial = int(io_initial.packets_recv)
    t_start = time.time()

    time.sleep(1)

    io_current = _read_io()
    t_end = time.time()
    dt = max(t_end - t_start, 0.1)
    packets_current = int(io_current.packets_recv)
    bytes_current = int(io_current.bytes_recv)

    pps = max(0, int(round((packets_current - packets_initial) / dt)))
    mbps = round(max(0, bytes_current - bytes_initial) / (1024 * 1024 * dt), 2)
    cpu_usage = f"{int(round(psutil.cpu_percent()))}%"
    return pps, mbps, cpu_usage


def display_network_stats(pps, mbps, cpu_usage):
    showed_update = display_update_notification()
    print(f"{get_output_prefix()}           IP Address: {TerminalColor.WHITE}[{TerminalColor.RED}{system_ip}{TerminalColor.WHITE}]{TerminalColor.RESET}")
    print(f"{get_output_prefix()}                  CPU: {TerminalColor.WHITE}[{TerminalColor.RED}{cpu_usage}{TerminalColor.WHITE}]{TerminalColor.RESET}")
    print(f"{get_output_prefix()}                 MB/s: {TerminalColor.WHITE}[{TerminalColor.RED}{mbps}{TerminalColor.WHITE}]{TerminalColor.RESET}")
    print(f"{get_output_prefix()}   Packets Per Second: {TerminalColor.WHITE}[{TerminalColor.RED}{pps}{TerminalColor.WHITE}]{TerminalColor.RESET}")
    return showed_update


def extract_common_patterns(capture_file, min_pattern_length=8, min_occurrence=3, top_ips_count=10):
    """Finds recurring hex payload signatures sent by top non-protected contributors."""
    try:
        print(f"{get_output_prefix()} Analyzing capture for common attack patterns...")
        top_contributors = find_top_traffic_contributors(capture_file, top_count=top_ips_count)
        if not top_contributors:
            print(f"{get_output_prefix()} No significant traffic contributors found")
            return None, [], 0

        top_ips = [
            ip for ip, _, percent in top_contributors
            if not is_protected_ip(ip) and percent > 10
        ]
        if not top_ips:
            print(f"{get_output_prefix()} No non-protected traffic contributors found")
            return None, [], 0

        print(f"{get_output_prefix()} Analyzing payloads from {len(top_ips)} source IPs")
        valid_ips = []
        for candidate in top_ips:
            try:
                valid_ips.append(dashboard.normalize_ip_address(candidate))
            except ValueError:
                continue
        if not valid_ips:
            return None, [], 0

        ip_filter = " or ".join(f"ip.src == {ip}" for ip in valid_ips)
        cmd = _tshark_base_cmd() + [
            "-r", capture_file, "-Y",
            f"({ip_filter}) and data", "-T", "fields", "-e", "ip.src", "-e", "data",
        ]
        process = subprocess.run(cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if process.returncode != 0 or not process.stdout.strip():
            print(f"{get_output_prefix()} No payload data found in capture")
            return None, [], 0

        ip_payload_map = {}
        all_payloads = []
        for line in process.stdout.strip().split("\n"):
            if "\t" not in line:
                continue
            parts = line.strip().split("\t")
            if len(parts) != 2:
                continue
            ip, payload = parts[0].strip(), parts[1].strip()
            if len(payload) < min_pattern_length:
                continue
            seen = ip_payload_map.setdefault(ip, [])
            if payload not in seen:
                seen.append(payload)
            all_payloads.append(payload)

        if not all_payloads:
            print(f"{get_output_prefix()} No valid payloads found for analysis")
            return None, [], 0

        payload_counter = Counter(all_payloads)
        common_patterns = {}
        for payload, count in payload_counter.most_common(20):
            ip_count = sum(1 for payloads in ip_payload_map.values() if payload in payloads)
            if ip_count >= min(3, len(top_ips)) and count >= min_occurrence:
                common_patterns[payload] = (count, ip_count)

        if not common_patterns:
            substrings = extract_common_substrings(all_payloads, min_length=min_pattern_length)
            if substrings:
                pattern, (count, _) = max(substrings.items(), key=lambda item: item[1][0])
                unique_ips = list({ip for ip in top_ips if any(pattern in p for p in ip_payload_map.get(ip, []))})
                if len(unique_ips) >= min(3, len(top_ips)) and count >= min_occurrence:
                    print(f"{get_output_prefix()} Found common substring pattern: {pattern} (occurs {count} times across {len(unique_ips)} IPs)")
                    return pattern, unique_ips, count

            print(f"{get_output_prefix()} No common patterns found across multiple source IPs")
            return None, [], 0

        pattern, (count, ip_count) = max(common_patterns.items(), key=lambda item: item[1][0])
        pattern_ips = [ip for ip, payloads in ip_payload_map.items() if pattern in payloads]
        print(f"{get_output_prefix()} Found common pattern: {pattern} (occurs {count} times across {ip_count} IPs)")
        return pattern, pattern_ips, count
    except Exception as e:
        print(f"{get_output_prefix()} Error analyzing for common patterns: {str(e)}")
        return None, [], 0


def extract_common_substrings(payloads, min_length=8):
    if not payloads or len(payloads) < 2:
        return {}

    potential_substrings = set()
    for payload in payloads[: min(20, len(payloads))]:
        length = len(payload)
        for i in range(length - min_length + 1):
            for j in range(i + min_length, min(i + 64, length + 1)):
                potential_substrings.add(payload[i:j])

    return {
        sub: (count, 0)
        for sub in potential_substrings
        if (count := sum(1 for payload in payloads if sub in payload)) >= 3
    }


def save_detected_signature(ip_list, hex_pattern, category="valid_ip_attacks", label=None):
    try:
        if not label:
            label = f"AutoDetect_{hex_pattern[:min(8, len(hex_pattern))]}"

        new_entry = {
            "timestamp": get_timestamp(),
            "source_ips": ip_list,
            "pattern": hex_pattern,
            "category": category,
            "label": label,
        }
        file_path = "./application_data/new_detected_methods.json"
        existing_entries = []
        try:
            if os.path.exists(file_path):
                with open(file_path, "r") as f:
                    existing_entries = json.load(f)
                if any(entry["pattern"] == hex_pattern for entry in existing_entries):
                    print(f"{get_output_prefix()} Pattern {hex_pattern} already exists in database")
                    return False
        except Exception as e:
            print(f"{get_output_prefix()} Error reading existing patterns: {str(e)}")
            existing_entries = []

        existing_entries.append(new_entry)
        with open(file_path, "w") as f:
            json.dump(existing_entries, f, indent=2)

        print(f"{get_output_prefix()} {TerminalColor.GREEN}New attack signature detected and saved:{TerminalColor.RESET}")
        print(f"{get_output_prefix()} {TerminalColor.BLUE}[{TerminalColor.RED}Pattern: {hex_pattern}{TerminalColor.BLUE}]{TerminalColor.RESET}")
        print(f"{get_output_prefix()} {TerminalColor.BLUE}[{TerminalColor.RED}Label: {label}{TerminalColor.BLUE}]{TerminalColor.RESET}")
        print(f"{get_output_prefix()} {TerminalColor.BLUE}[{TerminalColor.RED}Category: {category}{TerminalColor.BLUE}]{TerminalColor.RESET}")
        print(f"{get_output_prefix()} {TerminalColor.BLUE}[{TerminalColor.RED}Source IPs: {len(ip_list)}{TerminalColor.BLUE}]{TerminalColor.RESET}")
        return True
    except Exception as e:
        print(f"{get_output_prefix()} Error saving detected signature: {str(e)}")
        return False


def analyze_unclassified_attack(capture_file):
    result = {
        "pattern_found": False,
        "hex_pattern": None,
        "source_ips": [],
        "category": None,
        "label": None,
    }
    try:
        hex_pattern, source_ips, count = extract_common_patterns(capture_file)
        if not hex_pattern or not source_ips or count < 3:
            print(f"{get_output_prefix()} No significant common patterns found in unclassified traffic")
            return result

        category = "valid"
        label = f"AutoDetect_{hex_pattern[:min(8, len(hex_pattern))]}"
        if save_detected_signature(source_ips, hex_pattern, category, label):
            result.update({
                "pattern_found": True,
                "hex_pattern": hex_pattern,
                "source_ips": source_ips,
                "category": category,
                "label": label,
            })
        return result
    except Exception as e:
        print(f"{get_output_prefix()} Error analyzing unclassified attack: {str(e)}")
        return result


def clear_lines(count=4):
    if update_available:
        count += 6  # Update banner takes 6 lines when visible
    for _ in range(count):
        sys.stdout.write("\x1b[1A")
        sys.stdout.write("\x1b[2K")


def is_under_attack(pps, mbps):
    if trigger_mode == "MP":
        if mbps_threshold > 0:
            return pps > pps_threshold and mbps > mbps_threshold
        return pps > pps_threshold
    if trigger_mode == "P":
        return pps > pps_threshold
    if trigger_mode == "M":
        return mbps_threshold > 0 and mbps > mbps_threshold
    return False


def get_attack_category(signature_name):
    if signature_name in AttackVectors.spoofed_ip_attacks:
        return "spoofed"
    if signature_name in AttackVectors.valid_ip_attacks:
        return "valid"
    if signature_name in AttackVectors.other_attacks:
        return "other"
    return "other"

def _tshark_base_cmd():
    """Returns the tshark command prefix without unnecessary sudo when already root or on Windows."""
    tshark_bin = shutil.which("tshark") or "tshark"
    is_root = getattr(os, "geteuid", lambda: 1)() == 0
    if os.name == "nt" or is_root or not shutil.which("sudo"):
        return [tshark_bin]
    return ["sudo", "-n", tshark_bin]


def _resolve_capture_interface(preferred):
    """Returns preferred NIC if present on host, otherwise falls back to active NIC or 'any'."""
    pref = str(preferred or "").strip()
    try:
        addrs = psutil.net_if_addrs() or {}
        stats = psutil.net_if_stats() or {}
    except Exception:
        addrs, stats = {}, {}

    if pref and (pref in addrs or (os.name != "nt" and pref.lower() == "any")):
        return pref

    for name, iface_addrs in addrs.items():
        if name.lower().startswith("lo"):
            continue
        is_up = stats.get(name).isup if name in stats else True
        if is_up and any(getattr(a, "family", None) == socket.AF_INET and not str(getattr(a, "address", "")).startswith("127.") for a in iface_addrs):
            print(f"{get_output_prefix()} {TerminalColor.YELLOW}Interface '{pref or 'unset'}' not found; capturing on '{name}'{TerminalColor.RESET}")
            return name

    if os.name != "nt":
        if pref and pref != "any":
            print(f"{get_output_prefix()} {TerminalColor.YELLOW}Interface '{pref}' not found; capturing on 'any'{TerminalColor.RESET}")
        return "any"
    return pref or "eth0"


def _build_capture_command(capture_file, pkt_count, iface, filter_args=""):
    """Builds a cross-environment packet capture command using tcpdump or tshark/dumpcap."""
    tcpdump_bin = shutil.which("tcpdump")
    if tcpdump_bin:
        cmd = [
            tcpdump_bin, "-U", "-i", iface, "-n", "-s0", "-B", "8096",
            "-c", str(pkt_count), "-w", capture_file,
        ]
        if filter_args and filter_args.strip():
            cmd.extend(shlex.split(filter_args))
        return cmd

    tshark_bin = shutil.which("tshark") or shutil.which("dumpcap")
    if tshark_bin:
        cmd = [tshark_bin, "-i", iface, "-c", str(pkt_count), "-w", capture_file]
        if filter_args and filter_args.strip():
            cmd.extend(["-f", filter_args.strip()])
        return cmd

    return None


def capture_and_analyze_traffic():
    try:
        dir()
        file_ts = get_filename_timestamp()
        capture_file = os.path.join(".", "application_data", "captures", f"traffic.{file_ts}.pcap")
        unique_ip_file = os.path.join(".", "application_data", "ips", f"unique.{file_ts}.txt")
        attack_data = ""
        target_port = "unknown"
        malicious_ips = []

        capture_iface = _resolve_capture_interface(network_interface)
        cmd = _build_capture_command(capture_file, packet_count, capture_iface, filter_arguments)
        if not cmd:
            print(f"{get_output_prefix()} {TerminalColor.RED}Cannot create PCAP: neither tcpdump nor tshark/dumpcap is installed{TerminalColor.RESET}")
            return capture_file, unique_ip_file, attack_data, target_port, malicious_ips, set(), "", "[Unclassified]"

        stderr_text = ""
        proc = subprocess.Popen(cmd, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
        try:
            _, stderr_bytes = proc.communicate(timeout=28)
            stderr_text = (stderr_bytes or b"").decode("utf-8", errors="replace").strip()
        except subprocess.TimeoutExpired:
            print(f"{get_output_prefix()} Capture timed out after 28 seconds, flushing PCAP and continuing analysis...")
            proc.terminate()
            try:
                _, stderr_bytes = proc.communicate(timeout=3)
            except subprocess.TimeoutExpired:
                proc.kill()
                _, stderr_bytes = proc.communicate(timeout=2)
            stderr_text = (stderr_bytes or b"").decode("utf-8", errors="replace").strip()

        if not os.path.exists(capture_file) or os.path.getsize(capture_file) == 0:
            detail = f" ({stderr_text.splitlines()[-1]})" if stderr_text else ""
            print(f"{get_output_prefix()} No traffic captured or PCAP file not created{detail}")
            return capture_file, unique_ip_file, attack_data, target_port, malicious_ips, set(), "", "[Unclassified]"

        print(f"{get_output_prefix()} {TerminalColor.GREEN}Saved PCAP capture: {capture_file} ({os.path.getsize(capture_file)} bytes){TerminalColor.RESET}")

        try:
            tshark_cmd = _tshark_base_cmd() + [
                "-r", capture_file, "-T", "fields",
                "-E", "header=y", "-e", "ip.proto", "-e", "tcp.flags",
                "-e", "udp.srcport", "-e", "tcp.srcport", "-e", "data",
            ]
            process = subprocess.run(tshark_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if process.returncode != 0:
                print(f"{get_output_prefix()} Error running tshark for attack data: {process.stderr.strip()}")
                return capture_file, unique_ip_file, attack_data, target_port, malicious_ips, set(), "", "[Unclassified]"
            attack_data = process.stdout
        except Exception as e:
            print(f"{get_output_prefix()} Error running tshark for attack data: {str(e)}")
            return capture_file, unique_ip_file, attack_data, target_port, malicious_ips, set(), "", "[Unclassified]"

        try:
            tshark_port_cmd = _tshark_base_cmd() + [
                "-r", capture_file, "-T", "fields",
                "-E", "header=y", "-e", "tcp.dstport", "-e", "udp.dstport",
            ]
            process = subprocess.run(tshark_port_cmd, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            if process.returncode == 0:
                port_lines = process.stdout.strip().split("\n")
                target_port = port_lines[1].strip() if len(port_lines) > 1 else "unknown"
        except Exception:
            target_port = "unknown"

        attack_type, attack_signatures_readable, attack_categories, matched_signatures = analyze_attack_type_detailed(attack_data)
        print(f"{get_output_prefix()} Detected attack type: {attack_type}")
        print(f"{get_output_prefix()} Attack categories: {', '.join(attack_categories) if attack_categories else 'None'}")

        unclassified_analysis_result = {"pattern_found": False, "source_ips": []}
        if not attack_categories and enable_pattern_detection:
            print(f"{get_output_prefix()} {TerminalColor.YELLOW}Unclassified attack detected - analyzing for patterns{TerminalColor.RESET}")
            unclassified_analysis_result = analyze_unclassified_attack(capture_file)
            if unclassified_analysis_result["pattern_found"]:
                label = unclassified_analysis_result["label"]
                attack_categories.add(unclassified_analysis_result["category"])
                attack_type = f"{TerminalColor.BLUE}[{TerminalColor.GREEN}{label} (auto-detected){TerminalColor.BLUE}]{TerminalColor.RESET}"
                attack_signatures_readable = label
                print(f"{get_output_prefix()} {TerminalColor.GREEN}Auto-detected attack pattern: {label}{TerminalColor.RESET}")

        if "spoofed" in attack_categories and len(attack_categories) == 1:
            print(f"{get_output_prefix()} Pure spoofed IP attack detected - no IP blocking will be performed")
        else:
            if "valid" in attack_categories:
                for signature, pattern in AttackVectors.valid_ip_attacks.items():
                    if signature in matched_signatures:
                        print(f"{get_output_prefix()} Looking for valid IP attack sources: {signature}")
                        for ip in find_attack_source_ips(capture_file, signature, pattern):
                            if ip not in malicious_ips and not is_protected_ip(ip):
                                print(f"{get_output_prefix()} Found valid IP attack source: {ip}")
                                malicious_ips.append(ip)

            if "other" in attack_categories and block_other_attack_contributors:
                print(f"{get_output_prefix()} {TerminalColor.YELLOW}Analyzing top contributors for 'other_attacks' category (user enabled){TerminalColor.RESET}")
                for ip, _, percent in find_top_traffic_contributors(capture_file):
                    if percent > contributor_threshold and not is_protected_ip(ip):
                        print(f"{get_output_prefix()} High traffic contributor: {ip} ({percent:.1f}% of traffic)")
                        if ip not in malicious_ips:
                            malicious_ips.append(ip)

            if not attack_categories and not unclassified_analysis_result["pattern_found"] and enable_fallback_blocking:
                print(f"{get_output_prefix()} No known patterns detected - using fallback blocking for top contributors")
                for ip, _, percent in find_top_traffic_contributors(capture_file):
                    if percent > contributor_threshold and not is_protected_ip(ip):
                        print(f"{get_output_prefix()} Fallback blocking high contributor: {ip} ({percent:.1f}% of traffic)")
                        if ip not in malicious_ips:
                            malicious_ips.append(ip)

            if unclassified_analysis_result["pattern_found"] and block_autodetected_patterns:
                print(f"{get_output_prefix()} {TerminalColor.YELLOW}Adding IPs from auto-detected pattern to block list{TerminalColor.RESET}")
                for ip in unclassified_analysis_result.get("source_ips", []):
                    if ip not in malicious_ips and not is_protected_ip(ip):
                        print(f"{get_output_prefix()} Auto-detected pattern source: {ip}")
                        malicious_ips.append(ip)
            elif unclassified_analysis_result["pattern_found"] and not block_autodetected_patterns:
                print(f"{get_output_prefix()} {TerminalColor.YELLOW}Auto-detected pattern IPs will be logged but not blocked (user disabled){TerminalColor.RESET}")

        try:
            with open(unique_ip_file, "w", encoding="utf-8") as f:
                for ip in malicious_ips:
                    f.write(f"{ip}\n")
        except Exception as e:
            print(f"{get_output_prefix()} Error saving IP list: {str(e)}")

        return capture_file, unique_ip_file, attack_data, target_port, malicious_ips, attack_categories, attack_type, attack_signatures_readable
    except Exception as e:
        print(f"{get_output_prefix()} Error in traffic capture: {str(e)}")
        empty_file = os.path.join(".", "application_data", "ips", f"empty.{get_filename_timestamp()}.txt")
        try:
            open(empty_file, "w").close()
        except Exception:
            pass
        return "", empty_file, "", "unknown", [], set(), "", "[Unclassified]"


def find_attack_source_ips(capture_file, signature_name, pattern):
    matched_ips = []

    try:
        pattern = str(pattern or "").strip()[:512]
        display_filter = None
        payload_filter = None
        include_data = False

        if "\t\t" in pattern:
            parts = [part.strip() for part in pattern.split("\t\t")]
            proto_val = parts[0]
            port = parts[1] if len(parts) > 1 else ""
            if port and (not port.isdigit() or not 1 <= int(port) <= 65535):
                return matched_ips
            if re.fullmatch(r"0x[0-9a-fA-F]+", proto_val) and int(proto_val, 16) <= 0xfff:
                display_filter = f"tcp.flags == {proto_val}"
                if port:
                    display_filter += f" and (tcp.dstport == {port} or tcp.srcport == {port})"
            elif proto_val.isdigit() and int(proto_val) <= 255:
                display_filter = f"ip.proto == {proto_val}"
                if port:
                    display_filter += f" and (tcp.port == {port} or udp.port == {port})"
            else:
                payload_filter = proto_val.lower()
                include_data = True
                if port:
                    display_filter = f"tcp.port == {port} or udp.port == {port}"
        elif re.fullmatch(r"0x[0-9a-fA-F]+", pattern) and int(pattern, 16) <= 0xfff:
            display_filter = f"tcp.flags == {pattern}"
        elif "," in pattern:
            proto_num = pattern.split(",", 1)[0].strip()
            if not proto_num.isdigit() or int(proto_num) > 255:
                return matched_ips
            display_filter = f"ip.proto == {proto_num}"
        else:
            payload_filter = pattern[2:].lower() if pattern.lower().startswith("0x") else pattern.lower()
            include_data = True

        command = _tshark_base_cmd() + ["-r", capture_file]
        if display_filter:
            command.extend(["-Y", display_filter])
        command.extend(["-T", "fields", "-e", "ip.src"])
        if include_data:
            command.extend(["-e", "data"])

        process = subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True
        )
        if process.returncode == 0 and process.stdout.strip():
            seen = set()
            for line in process.stdout.splitlines():
                fields = line.split("\t")
                try:
                    ip = dashboard.normalize_ip_address(fields[0].strip())
                except (ValueError, IndexError):
                    continue
                if payload_filter and (
                    len(fields) < 2 or payload_filter not in fields[1].lower()
                ):
                    continue
                if ip not in seen:
                    matched_ips.append(ip)
                    seen.add(ip)
    except Exception as e:
        print(f"{get_output_prefix()} Error matching IPs for {signature_name}: {str(e)}")

    return matched_ips

def find_top_traffic_contributors(capture_file, top_count=5, min_percentage=30):
    try:
        command = _tshark_base_cmd() + ["-r", capture_file, "-T", "fields", "-e", "ip.src"]
        process = subprocess.run(command, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        if process.returncode != 0:
            return []

        counts = Counter()
        for candidate in process.stdout.splitlines():
            try:
                counts[dashboard.normalize_ip_address(candidate.strip())] += 1
            except ValueError:
                continue
        total_packets = sum(counts.values())
        if not total_packets:
            return []
        limit = max(0, min(int(top_count), 100))
        return [(ip, count, count * 100 / total_packets) for ip, count in counts.most_common(limit)]
    except Exception as e:
        print(f"{get_output_prefix()} Error finding top traffic contributors: {str(e)}")
        return []


def analyze_attack_type_detailed(packet_data):
    attack_categories = set()
    attack_signatures = []

    packet_data = "\n".join(
        line for line in packet_data.split("\n")
        if not line.startswith("Running") and line.strip()
    )
    print(f"{get_output_prefix()} Debug: Analyzing {len(packet_data)} bytes of packet data")

    vector_groups = (
        ("spoofed", "spoofed attack", AttackVectors.spoofed_ip_attacks),
        ("valid", "valid IP attack", AttackVectors.valid_ip_attacks),
        ("other", "other attack", AttackVectors.other_attacks),
    )
    for category, debug_label, signatures in vector_groups:
        for signature, pattern in signatures.items():
            try:
                match_count = packet_data.count(pattern)
                if match_count > 0:
                    print(f"{get_output_prefix()} Debug: Found {match_count} matches for {debug_label}: {signature}")
                if match_count > detection_threshold:
                    percentage = min(100.0, (100.0 * float(match_count) / float(packet_count)))
                    attack_signatures.append((signature, category, percentage))
                    attack_categories.add(category)
            except Exception as e:
                print(f"{get_output_prefix()} Error analyzing {category} signature {signature}: {str(e)}")

    matched_signatures = [signature for signature, _, _ in attack_signatures]
    if attack_signatures:
        attack_type = " ".join(
            f"[{signature} ({category}, {percentage:.2f}%)]"
            for signature, category, percentage in attack_signatures
        )
        attack_signatures_readable = ", ".join(matched_signatures)
        print(f"{get_output_prefix()} Found attack signatures: {attack_signatures_readable}")
    else:
        attack_type = f"{TerminalColor.BLUE}[{TerminalColor.RED}Unclassified{TerminalColor.BLUE}]{TerminalColor.RESET}"
        attack_signatures_readable = "[Unclassified]"

    return attack_type, attack_signatures_readable, attack_categories, matched_signatures


def analyze_attack_type(packet_data):
    attack_type, attack_signatures_readable, attack_categories, _ = analyze_attack_type_detailed(packet_data)
    return attack_type, attack_signatures_readable, attack_categories


def block_malicious_ips(unique_ip_file):
    with open(unique_ip_file) as file:
        ip_list = [line.strip() for line in file.readlines() if line.strip()]

    actual_blocked = [ip for ip in ip_list if block_ip(ip)]
    return len(ip_list), len(actual_blocked), actual_blocked


def _print_mitigation_result(volume_label, volume_color, status_label, status_color):
    print(f"{get_output_prefix()}       {TerminalColor.RED}Traffic volume: {TerminalColor.BLUE}[   {volume_color}{volume_label}{TerminalColor.BLUE}]{TerminalColor.RESET}")
    print(f"{get_output_prefix()}        {TerminalColor.RED}Attack Status: {TerminalColor.BLUE}[   {status_color}{status_label}{TerminalColor.BLUE}]{TerminalColor.RESET}")


def evaluate_mitigation(pps, mbps):
    if trigger_mode == "P" or mbps_threshold <= 0:
        if pps <= pps_threshold:
            _print_mitigation_result("Decreased   ", TerminalColor.GREEN, " Mitigated  ", TerminalColor.GREEN)
            return "Decreased (mitigated)"
        _print_mitigation_result("Increased   ", TerminalColor.RED, "Ongoing    ", TerminalColor.RED)
        return "Ongoing Attack"

    if trigger_mode == "M":
        if mbps <= mbps_threshold:
            _print_mitigation_result("Decreased   ", TerminalColor.GREEN, " Mitigated  ", TerminalColor.GREEN)
            return "Decreased (mitigated)"
        _print_mitigation_result("Increased   ", TerminalColor.RED, "Ongoing    ", TerminalColor.RED)
        return "Ongoing Attack"

    if pps <= pps_threshold and mbps <= mbps_threshold:
        _print_mitigation_result("Decreased   ", TerminalColor.GREEN, " Mitigated  ", TerminalColor.GREEN)
        return "Decreased (mitigated)"
    if pps <= pps_threshold or mbps <= mbps_threshold:
        _print_mitigation_result("Decreased   ", TerminalColor.GREEN, "Partially Mitigated", TerminalColor.GREEN)
        return "Decreased (partially mitigated)"
    _print_mitigation_result("Increased   ", TerminalColor.RED, "Ongoing    ", TerminalColor.RED)
    return "Ongoing Attack"


def send_notification(notification_template, attack_id, pps, mbps, cpu_usage, status, total_ips, attack_signatures_readable, attack_categories, auto_detected=False, pattern_label=None, report_file=None):
    if not webhook_url:
        print(f"{get_output_prefix()} {TerminalColor.YELLOW}Notification webhook is not configured; set SHIELDOX_WEBHOOK_URL{TerminalColor.RESET}")
        return False

    attack_category_str = ", ".join(attack_categories) if attack_categories else "Unknown"
    if "spoofed" in attack_categories and len(attack_categories) == 1:
        blocking_strategy = "Logging only"
    elif auto_detected and not block_autodetected_patterns:
        blocking_strategy = "Auto-pattern detection (logging only)"
    elif auto_detected and block_autodetected_patterns:
        blocking_strategy = f"Auto-pattern detection and blocking: {pattern_label}"
    elif "other" in attack_categories and block_other_attack_contributors:
        blocking_strategy = "Other attacks: blocking top contributors"
    else:
        blocking_strategy = "Standard blocking"

    def _json_escape(val):
        return json.dumps(str(val))[1:-1]

    report_path = f"**{report_file or f'./application_data/attack_analysis/{get_filename_timestamp()}.txt'}**"
    replacements = {
        "{{attack_id}}": _json_escape(attack_id),
        "{{pps}}": _json_escape(pps),
        "{{mbps}}": _json_escape(round(mbps * 8, 2)),
        "{{cpu}}": _json_escape(cpu_usage),
        "{{status}}": _json_escape(status),
        "{{block_count}}": _json_escape(total_ips),
        "{{report_file}}": _json_escape(report_path),
        "{{attack_vector}}": _json_escape(attack_signatures_readable),
        "{{attack_category}}": _json_escape(attack_category_str),
        "{{blocking_strategy}}": _json_escape(blocking_strategy),
    }
    notification_json = json.dumps(notification_template)
    for token, escaped in replacements.items():
        notification_json = notification_json.replace(token, escaped)

    try:
        if not webhook_url.startswith("https://"):
            raise ValueError("Webhook URL must use HTTPS")
        requests.post(
            webhook_url,
            notification_json,
            headers={"content-type": "application/json"},
            timeout=3,
            allow_redirects=False,
        )
        print(f"{get_output_prefix()} {TerminalColor.RED}Notification Status: {TerminalColor.BLUE}[{TerminalColor.RED}    Sent    {TerminalColor.BLUE}]{TerminalColor.RESET}")
        return True
    except Exception:
        print(f"{get_output_prefix()} {TerminalColor.RED}Notification Status: {TerminalColor.BLUE}[{TerminalColor.RED}    Failed    {TerminalColor.BLUE}]{TerminalColor.RESET}")
        return False


_DEFAULT_NOTIFICATION_TEMPLATE = {
    "content": None,
    "embeds": [
        {
            "title": "⚠️ DDoS Attack Mitigated: #{{attack_id}}",
            "description": "ShieldOX detected and responded to a potential attack.",
            "color": 16734296,
            "fields": [
                {
                    "name": "📊 Pre-Mitigation Stats",
                    "value": (
                        "• **Packets/s (PPS):** {{pps}}\n"
                        "• **Megabits/s (Mbps):** {{mbps}}\n"
                        "• **CPU Usage:** {{cpu}}"
                    ),
                    "inline": False,
                },
                {
                    "name": "🛡️ Post-Mitigation Results",
                    "value": (
                        "• **Status:** {{status}}\n"
                        "• **IPs Blocked:** {{block_count}}\n"
                        "• **Attack Type:** {{attack_vector}}\n"
                        "• **Attack Category:** {{attack_category}}\n"
                        "• **Blocking Strategy:** {{blocking_strategy}}"
                    ),
                    "inline": False,
                },
                {
                    "name": "📁 Analysis Report",
                    "value": "{{report_file}}",
                    "inline": True,
                },
            ],
            "author": {
                "name": "ShieldOX",
            },
            "footer": {
                "text": "Protected By ShieldOX",
            },
        }
    ],
}


def _load_notification_template():
    try:
        with open("notification_template.json", "r", encoding="utf-8") as webhook:
            return json.load(webhook)
    except Exception:
        with open("notification_template.json", "w", encoding="utf-8") as f:
            json.dump(_DEFAULT_NOTIFICATION_TEMPLATE, f, ensure_ascii=False, indent=4)
        print(f"{get_output_prefix()} Created default notification_template.json")
        return _DEFAULT_NOTIFICATION_TEMPLATE


def _start_dashboard_or_uplink():
    global dashboard_server, dashboard_state, dashboard_stop
    uplink_client = None
    if dashboard_enabled:
        try:
            app_dir = os.path.dirname(os.path.abspath(__file__))
            eff_user, eff_pass, cred_source = dashboard.resolve_cli_dashboard_credentials(
                cfg_username=dashboard_auth_username,
                auth_enabled=dashboard_auth_enabled,
                base_dir=app_dir,
            )
            eff_cert, eff_key, tls_source = dashboard.resolve_cli_dashboard_tls(
                dashboard_host,
                tls_certfile=dashboard_tls_certfile,
                tls_keyfile=dashboard_tls_keyfile,
                base_dir=app_dir,
                extra_san_ips=[system_ip],
            )
            dashboard_server, dashboard_state, dashboard_stop = dashboard.start_dashboard(
                host=dashboard_host,
                port=dashboard_port,
                auth_enabled=dashboard_auth_enabled,
                auth_username=eff_user,
                auth_password=eff_pass,
                tls_certfile=eff_cert,
                tls_keyfile=eff_key,
                pps_threshold=pps_threshold,
                mbps_threshold=mbps_threshold,
                system_ip=system_ip,
                network_interface=network_interface,
                firewall_system=firewall_system,
                block_ip_callback=block_ip,
                unblock_ip_callback=unblock_ip,
            )
            uplink_client = getattr(dashboard_server, "uplink_client", None)
            auth_info = f" (Basic Auth: {eff_user})" if dashboard_auth_enabled else " (No Auth)"
            scheme = "https" if eff_cert else "http"
            print(f"{get_output_prefix()} {TerminalColor.GREEN}Web Dashboard active at: {scheme}://{dashboard_host}:{dashboard_port}{auth_info}{TerminalColor.RESET}")
            if tls_source.startswith(("generated:", "file:")):
                print(f"{get_output_prefix()} {TerminalColor.BLUE}TLS active using self-signed certificate: {tls_source.split(':', 1)[1]}{TerminalColor.RESET}")
            if dashboard_auth_enabled and cred_source.startswith(("generated", "file:")):
                print(f"{get_output_prefix()} {TerminalColor.YELLOW}Dashboard Login -> Username: {eff_user} | Password: {eff_pass}{TerminalColor.RESET}")
                if ":" in cred_source:
                    print(f"{get_output_prefix()} {TerminalColor.BLUE}Credentials saved in: {cred_source.split(':', 1)[1]} (set SHIELDOX_DASHBOARD_PASSWORD or run 'python dashboard.py --set-password' to customize){TerminalColor.RESET}")
        except Exception as e:
            print(f"{get_output_prefix()} {TerminalColor.RED}Error starting Web Dashboard: {str(e)}{TerminalColor.RESET}")
    elif central_uplink_enabled:
        try:
            uplink_client, dashboard_state, dashboard_stop = dashboard.start_headless_uplink(
                pps_threshold=pps_threshold,
                mbps_threshold=mbps_threshold,
                system_ip=system_ip,
                network_interface=network_interface,
                firewall_system=firewall_system,
                block_ip_callback=block_ip,
                unblock_ip_callback=unblock_ip,
            )
        except Exception as e:
            print(f"{get_output_prefix()} {TerminalColor.RED}Error starting Central Uplink: {str(e)}{TerminalColor.RESET}")

    if uplink_client and uplink_client.enabled:
        print(f"{get_output_prefix()} {TerminalColor.GREEN}Central Control Uplink active -> {uplink_client.central_url} (node={uplink_client.node_id}){TerminalColor.RESET}")
    elif uplink_client and uplink_client.last_error:
        print(f"{get_output_prefix()} {TerminalColor.YELLOW}Central Control Uplink disabled: {uplink_client.last_error}{TerminalColor.RESET}")


def _shutdown_dashboard():
    print(f"\n{get_output_prefix()} Shutting down ShieldOX...")
    if dashboard_stop:
        dashboard_stop.set()
    if dashboard_server:
        dashboard_server.shutdown()
        dashboard_server.server_close()


def _save_attack_report(
    pps, mbps, cpu_usage, pps_after, mbps_after, cpu_after,
    total_ips, malicious_ips, actual_blocked, attack_signatures_readable,
    attack_category_str, target_port, attack_status, attack_categories,
    auto_detected, auto_pattern_label, api_success,
):
    if "spoofed" in attack_categories and len(attack_categories) == 1:
        block_strategy = "Logging only (No blocking)"
    elif auto_detected and not block_autodetected_patterns:
        block_strategy = "Auto-detected pattern (Logging only)"
    elif auto_detected and block_autodetected_patterns:
        block_strategy = f"Auto-detected pattern with blocking: {auto_pattern_label}"
    elif "other" in attack_categories and block_other_attack_contributors:
        block_strategy = "Other attacks: blocking top contributors"
    else:
        block_strategy = "Standard blocking"

    if enable_api_integration:
        api_status = "success" if api_success else "failed"
        block_strategy += f" + External API ({api_status})"

    analysis_report = f"""-----   Analysis Report: {get_timestamp()}   -----
        Pre-Mitigation:
          • Packets Per Second: {pps}
          • Megabits Per Second: {round(mbps * 8, 2)}
          • CPU Utilization: {cpu_usage}
        
        Post-Mitigation:
          • Packets Per Second: {pps_after}
          • Megabits Per Second: {round(mbps_after * 8, 2)}
          • CPU Utilization: {cpu_after}
        
        Details:
          • IPs Detected: {total_ips}
          • IPs Found: {' '.join(malicious_ips)}
          • IPs Blocked: {', '.join(actual_blocked) if actual_blocked else "None"} 
          • Attack Type: {attack_signatures_readable}
          • Attack Category: {attack_category_str}
          • Target Port: {target_port}
          • Target IP: {system_ip}
        
        Status:
          • Mitigation Status: {attack_status}
          • Block Strategy: {block_strategy}"""

    if auto_detected:
        analysis_report += f"""
        
        Auto-Detection:
          • Pattern: {auto_pattern_label}
          • Blocking Enabled: {block_autodetected_patterns}
          • Auto-detection entries are stored in: ./application_data/new_detected_methods.json"""

    if enable_api_integration:
        analysis_report += f"""
        
        External API Integration:
          • Endpoint: {api_endpoint}
          • Mode: {sending_mode} ({request_method})
          • Status: {"Success" if api_success else "Failed"}"""

    report_file_path = f"./application_data/attack_analysis/{get_filename_timestamp()}.txt"
    try:
        with open(report_file_path, "w", encoding="utf-8") as report_file:
            report_file.write(analysis_report)
    except Exception as e:
        print(f"{get_output_prefix()} Failed to save analysis report: {str(e)}")
    return report_file_path


def main():
    global blocked_ips, system_ip, pps_threshold, mbps_threshold, network_interface, firewall_system
    dir()
    system_ip = get_ip(ip_method)
    start_update_checker()
    notification_template = _load_notification_template()

    if enable_api_integration:
        print(f"{get_output_prefix()} {TerminalColor.GREEN}External firewall API integration enabled: {api_endpoint}{TerminalColor.RESET}")
        print(f"{get_output_prefix()} {TerminalColor.GREEN}Mode: {sending_mode} ({request_method}){TerminalColor.RESET}")

    _start_dashboard_or_uplink()

    if https_protection_enabled:
        ports_str = ", ".join(map(str, https_ports))
        print(f"{get_output_prefix()} {TerminalColor.GREEN}HTTPS DDoS Defense active on ports: [{ports_str}] (Max {https_max_conns} conns/IP | Limit {https_rate_limit} req/s){TerminalColor.RESET}")

    while True:
        try:
            if dashboard_state:
                with dashboard_state.lock:
                    pps_threshold = dashboard_state.pps_threshold
                    mbps_threshold = dashboard_state.mbps_threshold
                    network_interface = dashboard_state.network_interface
                    firewall_system = dashboard_state.firewall_system

            pps, mbps, cpu_usage = get_network_stats()
            display_network_stats(pps, mbps, cpu_usage)
            clear_lines()
        except KeyboardInterrupt:
            _shutdown_dashboard()
            break
        except Exception as e:
            print(e)
            sys.exit(1)

        if not is_under_attack(pps, mbps):
            continue

        display_network_stats(pps, mbps, cpu_usage)
        print(f"{get_output_prefix()}   {TerminalColor.RED}    Limit Exceeded: {TerminalColor.WHITE}[{TerminalColor.GREEN}MITIGATION ACTIVE{TerminalColor.WHITE}]{TerminalColor.RESET}")
        if dashboard_state:
            dashboard_state.set_mitigation_status("MITIGATION ACTIVE", message=f"Threshold exceeded ({pps} PPS / {mbps} MB/s)")

        try:
            capture_file, unique_ip_file, attack_data, target_port, malicious_ips, attack_categories, attack_type, attack_signatures_readable = capture_and_analyze_traffic()
            if not capture_file or not attack_data:
                print(f"{get_output_prefix()} Failed to capture traffic data, skipping this detection cycle.")
                if dashboard_state:
                    dashboard_state.set_mitigation_status("MONITORING", message="Capture yielded no data. Resumed active traffic monitoring.")
                time.sleep(mitigation_pause)
                continue

            auto_detected = "auto-detected" in attack_type
            auto_pattern_label = attack_signatures_readable if auto_detected else None
            print(f"{get_output_prefix()} Detected attack type: {attack_type}")
            attack_category_str = ", ".join(attack_categories) if attack_categories else "Unknown"
            print(f"{get_output_prefix()} Attack categories: {attack_category_str}")

            total_ips = len(malicious_ips)
            actual_blocked = [ip for ip in malicious_ips if block_ip(ip)]

            if dashboard_state:
                dashboard_state.set_mitigation_status(
                    "MITIGATION ACTIVE",
                    message=f"Mitigating {attack_signatures_readable} ({pps} PPS / {mbps} MB/s)",
                    attack_type=attack_signatures_readable,
                    attack_category=attack_category_str,
                )
                if actual_blocked:
                    dashboard_state.record_blocked_ips(actual_blocked, {
                        "attack_type": attack_signatures_readable,
                        "attack_categories": attack_category_str,
                        "pps": pps,
                        "mbps": round(mbps * 8, 2),
                        "blocked_count": len(actual_blocked),
                    })

            api_success = send_ips_to_external_api(actual_blocked) if (enable_api_integration and actual_blocked) else False
            time.sleep(1)

            pps_after, mbps_after, cpu_after = get_network_stats()
            print(f"{get_output_prefix()} Detected attack type: {attack_type}")
            attack_status = evaluate_mitigation(pps_after, mbps_after)
            attack_id = len(os.listdir("./application_data/captures"))

            report_file_path = _save_attack_report(
                pps, mbps, cpu_usage, pps_after, mbps_after, cpu_after,
                total_ips, malicious_ips, actual_blocked, attack_signatures_readable,
                attack_category_str, target_port, attack_status, attack_categories,
                auto_detected, auto_pattern_label, api_success,
            )
            send_notification(
                notification_template,
                attack_id,
                pps, mbps, cpu_usage,
                attack_status, total_ips,
                attack_signatures_readable,
                attack_categories,
                auto_detected,
                auto_pattern_label,
                report_file=report_file_path,
            )

            print(f"{get_output_prefix()} {TerminalColor.RED}Pausing Mitigation for: {TerminalColor.WHITE}[{TerminalColor.RED}   {mitigation_pause} seconds  {TerminalColor.WHITE}]{TerminalColor.RESET}")
            blocked_ips = []

            if max_pcap_files > 0:
                deleted_files = manage_pcap_files(max_pcap_files)
                if deleted_files > 0:
                    print(f"{get_output_prefix()} {TerminalColor.BLUE}Cleaned up {deleted_files} old pcap files, keeping most recent {max_pcap_files}{TerminalColor.RESET}")

            time.sleep(mitigation_pause)
            if dashboard_state:
                dashboard_state.set_mitigation_status("MONITORING", message="Mitigation cycle complete. Resumed active traffic monitoring.")
        except KeyboardInterrupt:
            _shutdown_dashboard()
            break
        except Exception as e:
            print(f"{get_output_prefix()} Error during attack handling: {str(e)}")
            print(f"{get_output_prefix()} Pausing before next detection cycle")
            if dashboard_state:
                dashboard_state.set_mitigation_status("MONITORING", message="Monitoring resumed.")
            time.sleep(mitigation_pause)

def run_cli():
    """Loads attack vectors, configures firewall sets if needed, and starts ShieldOX monitoring."""
    if os.name == "nt":
        os.system("")
    if not AttackVectors.load_vectors():
        sys.exit(1)

    if firewall_system == 'ipset':
        configure_ipset()

    main()


if __name__ == "__main__":
    dir()
    run_cli()
