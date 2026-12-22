# ShieldOX — DDoS Mitigation, Central Control & SOC Dashboard v2.0

ShieldOX is a real-time DDoS detection, automated attack mitigation, central fleet control, and host observability tool. It captures and classifies traffic spikes, blocks offending IPs across kernel/host firewalls, monitors HTTPS, SSH, and listening ports, and lets you monitor and mitigate across multiple nodes from one dashboard.

---

### Key Features

- **Central Multi-Server Control & Mitigation**: Manage every connected server from one **Fleet** command center and a global header **Target Server** switcher. Switch seamlessly to inspect any node's live telemetry tabs or trigger single-node and fleet-wide mitigations (`Block Across All Servers`, `Unblock All`, `Whitelist All`, `Sync Blocked IPs Across Fleet`, HTTPS controls, and `Auto-Propagate Blocks`).
- **Dual Fleet Topologies (Polled & NAT-Friendly Agent Uplink)**:
  - **Direct Polled & Controlled (`[server:ID]`)**: Central polls remote ShieldOX HTTP/HTTPS instances, proxies telemetry tabs via `?server_id=<id>`, and dispatches mitigation/config updates.
  - **Outbound Agent Uplink (`[central_uplink]`)**: Remote nodes (including headless agents running `[dashboard] dashboard_enabled = False`) connect outbound over HTTPS/HTTP to Central, stream full telemetry via heartbeats, pull queued commands, and execute mitigations locally even behind NAT or strict ingress firewalls.
- **Real-Time Web SOC Dashboard (`dashboard.py` & `dashboard.html`)**: 8-tab HTML5 SOC console with RFC 7617 HTTP Basic Auth, optional TLS (`tls_certfile` / `tls_keyfile`), IPv4/IPv6 support, live Canvas throughput charts, and dark-mode observability:
  1. `Live Telemetry` (PPS, Mbps, blocked IPs table, live attack banner, quick HTTPS status)
  2. `Fleet` (Fleet KPIs, fleet-wide mitigation controls, connected nodes table, central command audit log, onboarding snippets)
  3. `Event Timeline` (searchable, filterable security and mitigation audit feed)
  4. `Server & Hardware` (CPU per-core, RAM/cached/swap, disk usage, top processes, socket summary)
  5. `Threat Intel & SSH` (0–100 suspicious IP scoring, failed SSH login tailer, brute-force alerts)
  6. `Ports & Firewall` (listening port exposure audit, port scan detection, firewall rule & drop log stream)
  7. `HTTPS Defense` (ports 443/8443 monitoring, L7/TLS vector rules, kernel TCP SYN hardening check, live browser simulator)
  8. `Settings` (live config viewer & hot-reloadable thresholds in `settings.ini`, with secrets redacted)
- **HTTPS & TLS DDoS Mitigation**: Detects and mitigates TLS ClientHello floods, handshake (`SYN_RECV`) floods, Slowloris / slow POST over SSL, HTTP/2 Rapid Reset (CVE-2023-44487), and Layer 7 GET/POST floods via socket auditing, access log tailing, `iptables` rule synthesis, and Linux `sysctl` SYN hardening.
- **Multi-Backend Firewall Blocking**: Drops attacker traffic using `blackhole` routing (recommended), `iptables`, `ipset`, or `ufw`, plus optional external firewall webhook/REST batching.
- **Deep IP Intelligence (Check-Host Integration)**: On-demand IP geolocation, ISP/ASN lookup, reverse DNS, and distributed Check-Host global ping latency diagnostics.
- **Auto-Pattern Discovery & Reporting**: Captures `.pcap` samples via `tcpdump`, inspects signatures with `tshark`, identifies recurring unknown hex patterns, stores analysis reports under `./application_data/`, and sends JSON-escaped Discord alerts.

---

### Requirements

- **OS**: Linux (Debian/Ubuntu recommended for `tcpdump`, `tshark`, `iptables`, `ipset`, `ufw`, `sysctl`); SOC dashboard and unit telemetry also run on Windows for local monitoring/development.
- **Runtime**: Python 3.8+ (`psutil`, `requests`)
- **System Packet Tools**: `tcpdump`, `tshark` (`dig` / `dnsutils` optional if using DNS-based `ip_detection`)
- **Firewall Backends (Linux)**: `iproute2` (`blackhole`), `iptables`, `ipset`, or `ufw`

---

### Installation & Quick Start

Run as `root` (or with packet-capture/firewall privileges) inside `screen` or `tmux`:

```bash
# Install system dependencies (Debian/Ubuntu)
sudo apt update && sudo apt install -y tcpdump tshark iproute2 iptables ipset

# Install Python dependencies
pip install psutil requests

# Export required credentials (do not store secrets in settings.ini)
export SHIELDOX_DASHBOARD_USERNAME="admin"
export SHIELDOX_DASHBOARD_PASSWORD="replace-with-a-unique-secret-of-16-or-more-characters"

# First run generates settings.ini if missing, then exits so you can configure your interface
python3 shieldox.py
```

Edit `settings.ini` (for example `network_interface` under `[capture]` and `firewall_system` under `[firewall]`), then start ShieldOX:

```bash
python3 shieldox.py
```

- Dashboard-only testing mode: `python3 dashboard.py` starts the web SOC dashboard and fleet monitor standalone.
- Automatic local credentials: If `SHIELDOX_DASHBOARD_PASSWORD` is not set on startup, ShieldOX generates a random 24-character password, saves it in `./application_data/.dashboard_credentials.json` (`settings.ini` stays secret-free), and displays the active username and password in the terminal. You can also set your own password anytime with `python3 dashboard.py --set-password` or rotate it with `--reset-password`, and log in via either HTTP Basic Auth or the ShieldOX web login form.
- Automatic non-loopback TLS: When `dashboard_host` is non-loopback (for example `0.0.0.0` or your server IP) and `tls_certfile`/`tls_keyfile` are empty, ShieldOX automatically generates and reuses a self-signed certificate in `./application_data/tls/dashboard.{crt,key}` so the dashboard starts over HTTPS.

---

### Environment Variables

All credentials and sensitive URLs are read from environment variables rather than `settings.ini` or `/api/config`:

| Variable | Purpose |
|---|---|
| `SHIELDOX_DASHBOARD_USERNAME` | Web dashboard HTTP Basic Auth username (overrides `auth_username` in `settings.ini`) |
| `SHIELDOX_DASHBOARD_PASSWORD` | Web dashboard HTTP Basic Auth password (minimum 16 characters required) |
| `SHIELDOX_AGENT_TOKEN` | Bearer token expected by Central on `POST /api/fleet/heartbeat` and `/api/fleet/command_result` |
| `SHIELDOX_CENTRAL_TOKEN` | Bearer token sent outbound by `[central_uplink]` agents to Central |
| `SHIELDOX_CENTRAL_USERNAME` / `SHIELDOX_CENTRAL_PASSWORD` | Alternative Basic Auth credentials for `[central_uplink]` agents when Bearer token is unset |
| `SHIELDOX_SERVER_<ID>_PASSWORD` | Recommended naming pattern referenced by `password_env` in `[server:<ID>]` |
| `SHIELDOX_WEBHOOK_URL` | HTTPS Discord webhook URL for attack mitigation notifications |
| `SHIELDOX_FIREWALL_AUTH_TOKEN` | Bearer or header token for `[external_firewall]` API integration |
| `SHIELDOX_FIREWALL_PASSWORD` | Basic Auth password for `[external_firewall]` API integration |
| `SHIELDOX_UPDATE_URL` / `SHIELDOX_RELEASE_URL` | Optional JSON release API URL & download link for background update notifications |

---

### Configuration (`settings.ini`)

On first launch, `shieldox.py` generates `settings.ini` and `notification_template.json` with documented defaults. Core sections include:

- **Packet Capture & Triggers (`[ip_detection]`, `[capture]`, `[triggers]`, `[whitelist]`)**:
  - `ip_method`: `opendns`, `google_dns`, `ipify`, `icanhazip`, or `local`.
  - `network_interface` & `filter_arguments`: Interface and optional `tcpdump` BPF filter.
  - `trigger_mode`: `P` (PPS), `M` (MB/s), or `MP` (both PPS and MB/s; setting `mbps_threshold = 0` disables the bandwidth gate cleanly in `MP` mode).
  - `trusted_ips`: Comma-separated protected IPs excluded from blocking and synced with dashboard whitelisting.
- **Firewall & Advanced Mitigation (`[firewall]`, `[advanced_mitigation]`)**:
  - `firewall_system`: `blackhole` (recommended), `ufw`, `iptables`, or `ipset`.
  - `enable_fallback_blocking`, `block_other_attack_contributors`, `enable_pattern_detection`, `block_autodetected_patterns`, `contributor_threshold`, `max_pcap_files`.
- **External Firewall API (`[external_firewall]`)**:
  - Requires an HTTPS `api_endpoint` with `auth_method` (`bearer`, `basic`, `header`, `none`), `sending_mode` (`single`, `batch`, `all`), `additional_headers`, and `request_body_template` (defaults to `{"source": "ShieldOX", ...}`). Supply credentials via `SHIELDOX_FIREWALL_AUTH_TOKEN` or `SHIELDOX_FIREWALL_PASSWORD`.
- **Web Dashboard (`[dashboard]`)**:
  - `dashboard_enabled`, `dashboard_host` (defaults to `127.0.0.1`; non-loopback binds require TLS), `dashboard_port` (`8080`), `auth_enabled` (cannot be disabled on non-loopback binds), `auth_username`, `tls_certfile`, `tls_keyfile`.
- **Host & Layer 7 Protection (`[ssh_protection]`, `[suspicious_ips]`, `[port_monitoring]`, `[server_monitoring]`, `[firewall_collector]`, `[https_protection]`)**:
  - Configures SSH brute-force detection (`/var/log/auth.log`), automatic high-score threat blocking (`auto_block_threshold`), port scan detection, firewall drop log ingestion (`/var/log/ufw.log`), and HTTPS/L7 defense (`https_ports = 443, 8443`, `max_concurrent_connections_per_ip`, `rate_limit_req_per_sec`, `auto_block_https_flood`, `web_server_log_path`, `enable_kernel_syn_protection`, `mitigation_action`).

---

### Central Multi-Server Control & Mitigation Setup

#### Option A: Outbound Agent Uplink (`[central_uplink]`) — Recommended Behind NAT/Firewalls

Configure the remote server's `settings.ini`:

```ini
[dashboard]
# Set to False for a headless defense + telemetry agent, or True to keep local UI active
dashboard_enabled = False

[central_uplink]
enabled = True
central_url = https://central.example.com:8080
node_id = edge-eu-1
node_name = EU Edge Server 1
heartbeat_interval_seconds = 5
```

Export the shared agent secret on Central and on each agent node:

```bash
# On Central
export SHIELDOX_AGENT_TOKEN="replace-with-shared-agent-secret"

# On Agent node
export SHIELDOX_CENTRAL_TOKEN="replace-with-shared-agent-secret"
```

Non-loopback `central_url` endpoints require HTTPS (`https://`). Agents push telemetry snapshots via `POST /api/fleet/heartbeat`, receive queued actions/config updates, execute mitigations locally (`block_ip`, `unblock_ip`, `whitelist_ip`, `https_mitigate`, `update_config`), and report execution status via `POST /api/fleet/command_result`.

#### Option B: Direct Polled & Proxied Nodes (`[server:ID]`)

Configure Central's `settings.ini` to poll and remotely control directly reachable ShieldOX dashboards:

```ini
[central_monitoring]
poll_interval_seconds = 10
auto_propagate_blocks = False

[server:web-1]
name = Web Server 1
url = https://web-1.example.com:8080
username = dashboard-reader
password_env = SHIELDOX_WEB_1_PASSWORD

[server:db-1]
name = Database Server 1
url = https://db-1.example.com:8080
username = dashboard-reader
password_env = SHIELDOX_DB_1_PASSWORD
```

Set `SHIELDOX_WEB_1_PASSWORD` and `SHIELDOX_DB_1_PASSWORD` in Central's environment. Plain `password` fields inside `[server:ID]` are rejected, `[server:*]` credentials are never exposed by `/api/servers` or `/api/config`, and remote traffic over non-loopback networks requires `https://`.

#### Coordinated Fleet Capabilities
- **Target Server Switcher**: Select any connected node from the header dropdown or click **Control & Monitor** in the **Fleet** tab to view that node's telemetry tabs and issue targeted actions directly.
- **Fleet Broadcast Actions (`POST /api/fleet/broadcast_action`)**: Block, unblock, whitelist an IP, run simulations, or enforce HTTPS SYN cookie / auto-block settings across all connected nodes at once.
- **Threat Sync (`POST /api/fleet/sync_threats`)**: Propagates blocked IPs from every connected node across the entire fleet.
- **Auto-Propagate Blocks (`[central_monitoring] auto_propagate_blocks` / `POST /api/fleet/toggle_auto_propagate`)**: Automatically distributes newly blocked attacker IPs from local detections or incoming heartbeats to all other connected nodes.

---

### Attack Detection Methodology

1. **Signature-Based Detection (`methods.json`)**: Classifies captures into `spoofed` (reflection/amplification), `valid` (direct source flood), and `other` categories.
2. **Volume-Based Detection**: Evaluates live PPS and MB/s against configured `[triggers]`.
3. **Auto-Pattern Discovery**: Extracts recurring unknown hex signatures across high-rate captures and stores discovered signatures in `./application_data/new_detected_methods.json`.
4. **Contributor & Multi-Vector Scoring**: Identifies top offending IPs and tracks SSH brute-force, port scans, firewall drops, and HTTPS/L7 connection floods with 0–100 threat scoring.

#### HTTPS & Layer 7 Attack Vectors
- **TLS ClientHello Flood**: High-rate TLS negotiation attempts exhausting cryptographic workers and `SYN_RECV` queues.
- **HTTP/2 Rapid Reset Flood (CVE-2023-44487)**: Abusive stream multiplexing flooding origin backends on few TCP connections.
- **Slowloris & Slow POST over SSL**: Long-lived partial HTTP/TLS sockets holding worker slots open.
- **Layer 7 GET / POST Floods**: High-rate application requests detected via web access log tailing.
- **HTTPS TCP SYN/ACK Floods**: Socket backlog exhaustion countered with `sysctl` SYN cookies (`enable_kernel_syn_protection`).

---

### Project Structure

```text
ShieldOX/
├── shieldox.py                 # Main DDoS engine, capture analyzer, and CLI entrypoint
├── dashboard.py                # Web SOC HTTP/TLS server, FleetMonitor, CentralUplinkClient, REST APIs
├── dashboard.html              # Single-page SOC & Central Fleet Command UI
├── security_monitor.py         # Timeline, SystemHealth, SSH, SuspiciousIP, Port, Firewall & HTTPS engines
├── settings.ini                # Configuration file (all secrets stay in environment variables)
├── notification_template.json  # Customizable Discord embed notification template
├── methods.json                # Protocol attack signature definitions
├── test_dashboard.py           # 13-suite end-to-end dashboard & HTTPS defense integration runner
├── test_central_control.py     # Multi-node agent uplink, polled remote control & fleet sync tests
├── test_fleet_monitor.py       # FleetMonitor authentication, polling & credential-redaction tests
├── test_security_hardening.py  # Input validation, startup TLS/auth checks & CORS/CSRF hardening tests
├── test_shieldox_fixes.py      # Core engine, firewall stats, HTTPS contract & HTML integrity tests
└── application_data/           # Runtime PCAP captures, attack reports, timelines & auto-detected signatures
```

---

### Verification & Tests

Run the unit and central-control test suites:

```bash
python3 -m unittest test_fleet_monitor.py test_security_hardening.py test_shieldox_fixes.py test_central_control.py -v
```

Run the full 13-suite HTTP dashboard, telemetry, Check-Host, and HTTPS mitigation integration tests (requires socket enumeration permissions and outbound internet for Check-Host live probes):

```bash
python3 test_dashboard.py
```

---

### Running as a Linux `systemd` Service (`systemctl`)

To run ShieldOX automatically in the background and start on boot on Linux servers (replace `/opt/ShieldOX` with your actual project directory):

1. **Create a protected environment file** (optional if you prefer auto-generated local credentials in `application_data/.dashboard_credentials.json`, recommended for production credentials and tokens):

```bash
sudo mkdir -p /etc/shieldox
sudo tee /etc/shieldox/shieldox.env > /dev/null <<'EOF'
SHIELDOX_DASHBOARD_USERNAME=admin
SHIELDOX_DASHBOARD_PASSWORD=replace-with-a-unique-secret-of-16-or-more-characters
# Optional fleet / webhook tokens:
# SHIELDOX_AGENT_TOKEN=shared-agent-secret
# SHIELDOX_CENTRAL_TOKEN=shared-agent-secret
# SHIELDOX_WEBHOOK_URL=https://discord.com/api/webhooks/...
EOF
sudo chmod 600 /etc/shieldox/shieldox.env
```

2. **Verify `settings.ini` already exists** in `/opt/ShieldOX` (run `python3 shieldox.py` once first if `settings.ini` has not been generated yet, then configure `network_interface` and `firewall_system`).

3. **Create `/etc/systemd/system/shieldox.service`**:

```ini
[Unit]
Description=ShieldOX DDoS Mitigation & Central Control Service
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=root
Group=root
WorkingDirectory=/opt/ShieldOX
EnvironmentFile=-/etc/shieldox/shieldox.env
ExecStart=/usr/bin/python3 -u /opt/ShieldOX/shieldox.py
Restart=always
RestartSec=5
StandardOutput=journal
StandardError=journal

[Install]
WantedBy=multi-user.target
```

- `User=root` is required for packet capture (`tcpdump`/`tshark`), kernel `sysctl` SYN hardening, and firewall blocking (`blackhole`, `iptables`, `ipset`, `ufw`).
- `WorkingDirectory` must point to the ShieldOX directory so relative files (`settings.ini`, `methods.json`, `dashboard.html`, `application_data/`) resolve properly.
- `-u` keeps Python stdout unbuffered so logs appear immediately in `journalctl`.
- For a **dashboard-only / Central UI** service (without the packet-capture engine), change `ExecStart` to `/usr/bin/python3 -u /opt/ShieldOX/dashboard.py`.

4. **Reload `systemd`, enable at boot, and start the service**:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now shieldox
sudo systemctl status shieldox
```

5. **Common service management & log commands**:

```bash
# Follow live logs (also displays dashboard URL & login credentials if auto-generated)
sudo journalctl -u shieldox -f

# Restart after editing settings.ini or /etc/shieldox/shieldox.env
sudo systemctl restart shieldox

# Stop or disable the service
sudo systemctl stop shieldox
sudo systemctl disable shieldox
```

---

### Operational Notes & Blackhole Cleanup

- **Review `methods.json`**: Remove legitimate protocol signatures you rely on in production (for example, specific HTTP/1 or DNS patterns on servers hosting those services).
- **Remove All Kernel Blackhole Routes (Linux)**:

```bash
#!/bin/bash
echo "Removing all blackhole routes..."
ip route show | grep blackhole | awk '{print $2}' | while read -r ip; do
    echo "Removing blackhole for $ip"
    sudo ip route del blackhole "$ip"
done
echo "Done."
```
