"""
ShieldOX Security & Observability Subsystem
Provides specialized monitoring engines for:
- Attack / Event Timeline
- Deep Server Hardware & System Monitoring (CPU per-core, RAM, Swap, Disk, Processes, Sockets)
- Failed SSH Login Detection & Brute Force Alerts
- Suspicious IP Detection & Threat Scoring (0-100)
- Listening Port Monitoring & Port Scan Detection
- Firewall Event Collection (ShieldOX actions & system firewall drop logs)
"""

import os
import time
import json
import re
import socket
import platform
import threading
import ipaddress
import itertools
from urllib.parse import quote
from datetime import datetime
import psutil
import requests


def _read_new_log_lines(log_path, last_pos, initial_tail_bytes=20480, skip_initial=False):
    """Reads lines appended to log_path since last_pos, handling log truncation/rotation."""
    file_size = os.path.getsize(log_path)
    if last_pos is not None and file_size < last_pos:
        last_pos = 0

    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        if last_pos is None:
            f.seek(0, os.SEEK_END)
            if skip_initial:
                return [], f.tell()
            size = f.tell()
            f.seek(max(size - initial_tail_bytes, 0), os.SEEK_SET)
        else:
            f.seek(last_pos, os.SEEK_SET)

        lines = f.readlines()
        return lines, f.tell()


COMMON_SERVICES = {
    20: "FTP Data",
    21: "FTP Control",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    143: "IMAP",
    443: "HTTPS",
    465: "SMTPS",
    587: "Submission",
    993: "IMAPS",
    995: "POP3S",
    1433: "MSSQL",
    1521: "Oracle",
    2049: "NFS",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    6379: "Redis",
    8080: "HTTP Alt / ShieldOX",
    8443: "HTTPS Alt",
    9090: "Prometheus",
    9200: "Elasticsearch",
    27017: "MongoDB"
}


class EventTimeline:
    """Thread-safe event registry with persistence for attack and security lifecycle events."""

    def __init__(self, max_events=500, persistence_path="./application_data/event_log.json"):
        self.lock = threading.Lock()
        self.max_events = max_events
        self.persistence_path = persistence_path
        self.events = []
        self._event_counter = itertools.count(1)
        self._load_persisted_events()

    def _load_persisted_events(self):
        """Loads previous events from disk if available."""
        if os.path.exists(self.persistence_path):
            try:
                with open(self.persistence_path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    if isinstance(data, list):
                        self.events = data[-self.max_events:]
            except Exception:
                pass

    def _save_persisted_events(self):
        """Saves current event buffer to disk."""
        try:
            parent_dir = os.path.dirname(os.path.abspath(self.persistence_path))
            os.makedirs(parent_dir, exist_ok=True)
            with open(self.persistence_path, "w", encoding="utf-8") as f:
                json.dump(self.events, f, indent=2)
        except Exception:
            pass

    def add_event(self, event_type, category, severity, title, description, source_ip=None, metadata=None):
        """
        Records a new security/system event.
        - event_type: ATTACK_DETECTED, ATTACK_MITIGATED, IP_BLOCKED, IP_UNBLOCKED,
                      SSH_FAILED, SSH_BRUTE_FORCE, SUSPICIOUS_IP, PORT_SCAN,
                      FIREWALL_DROP, FIREWALL_RULE, SYSTEM_ALERT
        - category: DDoS, SSH, Firewall, Ports, System, Security
        - severity: critical, high, warning, info
        """
        now = datetime.now()
        with self.lock:
            seq = next(self._event_counter)
            event = {
                "id": f"evt-{int(time.time() * 1000)}-{seq}",
                "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
                "time_iso": now.isoformat(),
                "type": event_type,
                "category": category,
                "severity": (severity or "info").lower(),
                "title": title,
                "description": description,
                "source_ip": source_ip or "N/A",
                "metadata": metadata or {}
            }
            self.events.insert(0, event)
            if len(self.events) > self.max_events:
                self.events = self.events[:self.max_events]
            self._save_persisted_events()

        return event

    def get_events(self, category=None, severity=None, search=None, limit=100):
        """Returns filtered list of events."""
        with self.lock:
            result = list(self.events)

        if category and category.lower() != "all":
            result = [e for e in result if e.get("category", "").lower() == category.lower()]

        if severity and severity.lower() != "all":
            result = [e for e in result if e.get("severity", "").lower() == severity.lower()]

        if search:
            q = search.lower()
            result = [
                e for e in result
                if q in e.get("title", "").lower()
                or q in e.get("description", "").lower()
                or q in e.get("source_ip", "").lower()
                or q in e.get("type", "").lower()
            ]

        return result[:limit]


class SystemHealthMonitor:
    """Monitors OS metadata, per-core CPU usage, RAM/Swap, disk capacity, and top processes."""

    def __init__(self, interface_name="eth0", enabled=True, process_sample_count=8):
        self.interface_name = interface_name
        self.enabled = enabled
        self.process_sample_count = max(1, min(int(process_sample_count or 8), 50))
        try:
            self.boot_time = psutil.boot_time()
        except Exception:
            self.boot_time = time.time()
        self._last_disk_io = None
        self._last_disk_time = None
        self._disk_read_speed = 0.0
        self._disk_write_speed = 0.0

    def get_system_specs(self):
        """Returns static & semi-static hardware/OS profile."""
        uname = platform.uname()
        logical_cores = psutil.cpu_count(logical=True) or 1
        physical_cores = psutil.cpu_count(logical=False) or logical_cores

        cpu_freq_mhz = 0.0
        try:
            freq = psutil.cpu_freq()
            if freq and getattr(freq, "current", None):
                cpu_freq_mhz = round(freq.current, 1)
        except Exception:
            pass

        return {
            "hostname": socket.gethostname(),
            "os_name": platform.system(),
            "os_release": platform.release(),
            "os_version": platform.version(),
            "architecture": uname.machine or platform.machine(),
            "kernel": uname.release,
            "python_version": platform.python_version(),
            "logical_cores": logical_cores,
            "physical_cores": physical_cores,
            "cpu_freq_mhz": cpu_freq_mhz,
            "boot_timestamp": datetime.fromtimestamp(self.boot_time).strftime("%Y-%m-%d %H:%M:%S")
        }

    def get_live_metrics(self):
        """Returns instantaneous snapshot of CPU cores, memory, disk, and load averages."""
        now = time.time()
        uptime_seconds = max(0, int(now - self.boot_time))

        load_1m, load_5m, load_15m = 0.0, 0.0, 0.0
        try:
            if hasattr(os, "getloadavg"):
                load_1m, load_5m, load_15m = [round(x, 2) for x in os.getloadavg()]
            elif hasattr(psutil, "getloadavg"):
                load_1m, load_5m, load_15m = [round(x, 2) for x in psutil.getloadavg()]
        except Exception:
            pass

        per_core_cpu = []
        overall_cpu = 0
        try:
            per_core_cpu = psutil.cpu_percent(interval=None, percpu=True)
            overall_cpu = int(round(psutil.cpu_percent(interval=None)))
        except Exception:
            pass

        # Guard against Windows PDH counter errors
        ram_total_gb, ram_used_gb, ram_avail_gb, ram_cached_gb, ram_percent = 0.0, 0.0, 0.0, 0.0, 0.0
        try:
            vmem = psutil.virtual_memory()
            ram_total_gb = round(vmem.total / (1024 ** 3), 2)
            ram_used_gb = round(vmem.used / (1024 ** 3), 2)
            ram_avail_gb = round(vmem.available / (1024 ** 3), 2)
            cached_bytes = getattr(vmem, "cached", 0) or getattr(vmem, "buffers", 0) or 0
            ram_cached_gb = round(cached_bytes / (1024 ** 3), 2)
            ram_percent = round(vmem.percent, 1)
        except Exception:
            pass

        swap_total_gb, swap_used_gb, swap_percent = 0.0, 0.0, 0.0
        try:
            swap = psutil.swap_memory()
            swap_total_gb = round(swap.total / (1024 ** 3), 2)
            swap_used_gb = round(swap.used / (1024 ** 3), 2)
            swap_percent = round(swap.percent, 1)
        except Exception:
            pass

        disk_path = "/" if os.name != "nt" else os.path.splitdrive(os.getcwd())[0] + "\\"
        try:
            disk = psutil.disk_usage(disk_path)
            disk_total_gb = round(disk.total / (1024 ** 3), 2)
            disk_used_gb = round(disk.used / (1024 ** 3), 2)
            disk_free_gb = round(disk.free / (1024 ** 3), 2)
            disk_percent = round(disk.percent, 1)
        except Exception:
            disk_total_gb, disk_used_gb, disk_free_gb, disk_percent = 0.0, 0.0, 0.0, 0.0

        try:
            dio = psutil.disk_io_counters()
            if dio and self._last_disk_io and self._last_disk_time:
                dt = max(now - self._last_disk_time, 0.1)
                read_diff = max(dio.read_bytes - self._last_disk_io.read_bytes, 0)
                write_diff = max(dio.write_bytes - self._last_disk_io.write_bytes, 0)
                self._disk_read_speed = round(read_diff / (1024 * 1024 * dt), 2)
                self._disk_write_speed = round(write_diff / (1024 * 1024 * dt), 2)
            self._last_disk_io = dio
            self._last_disk_time = now
        except Exception:
            pass

        socket_states = {"ESTABLISHED": 0, "LISTEN": 0, "TIME_WAIT": 0, "CLOSE_WAIT": 0, "SYN_SENT": 0, "OTHER": 0}
        total_connections = 0
        try:
            conns = psutil.net_connections(kind="inet")
            total_connections = len(conns)
            for c in conns:
                st = c.status
                socket_states[st if st in socket_states else "OTHER"] += 1
        except Exception:
            pass

        net_drops_in, net_drops_out, net_err_in, net_err_out = 0, 0, 0, 0
        try:
            pernic = psutil.net_io_counters(pernic=True)
            if self.interface_name in pernic:
                nic_stat = pernic[self.interface_name]
                net_drops_in = nic_stat.dropin
                net_drops_out = nic_stat.dropout
                net_err_in = nic_stat.errin
                net_err_out = nic_stat.errout
        except Exception:
            pass

        top_processes = self.get_top_processes(limit=self.process_sample_count) if self.enabled else []

        return {
            "uptime_seconds": uptime_seconds,
            "load_1m": load_1m,
            "load_5m": load_5m,
            "load_15m": load_15m,
            "overall_cpu": overall_cpu,
            "per_core_cpu": per_core_cpu,
            "ram_total_gb": ram_total_gb,
            "ram_used_gb": ram_used_gb,
            "ram_avail_gb": ram_avail_gb,
            "ram_cached_gb": ram_cached_gb,
            "ram_percent": ram_percent,
            "swap_total_gb": swap_total_gb,
            "swap_used_gb": swap_used_gb,
            "swap_percent": swap_percent,
            "disk_total_gb": disk_total_gb,
            "disk_used_gb": disk_used_gb,
            "disk_free_gb": disk_free_gb,
            "disk_percent": disk_percent,
            "disk_read_mb_s": self._disk_read_speed,
            "disk_write_mb_s": self._disk_write_speed,
            "total_connections": total_connections,
            "socket_states": socket_states,
            "net_drops_in": net_drops_in,
            "net_drops_out": net_drops_out,
            "net_err_in": net_err_in,
            "net_err_out": net_err_out,
            "top_processes": top_processes
        }

    def get_top_processes(self, limit=8):
        """Scans running processes and returns top resource consumers."""
        procs = []
        try:
            for p in psutil.process_iter(attrs=["pid", "name", "username", "cpu_percent", "memory_percent", "status"]):
                try:
                    info = p.info
                    procs.append({
                        "pid": info.get("pid"),
                        "name": info.get("name") or "unknown",
                        "user": info.get("username") or "system",
                        "cpu_percent": round(info.get("cpu_percent") or 0.0, 1),
                        "memory_percent": round(info.get("memory_percent") or 0.0, 1),
                        "status": info.get("status") or "running"
                    })
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess, psutil.Error, OSError):
                    continue
        except Exception:
            return []

        procs.sort(key=lambda x: (x["cpu_percent"], x["memory_percent"]), reverse=True)
        return procs[:limit]


class SSHMonitor:
    """Tails host auth logs and flags repeated failed SSH login attempts."""

    AUTH_LOG_PATHS = [
        "/var/log/auth.log",
        "/var/log/secure",
        "/var/log/messages",
    ]

    SSH_PATTERNS = [
        re.compile(r"Failed password for (?:invalid user )?(\S+) from (\d+\.\d+\.\d+\.\d+) port (\d+) ssh2", re.IGNORECASE),
        re.compile(r"Invalid user (\S+) from (\d+\.\d+\.\d+\.\d+) port (\d+)", re.IGNORECASE),
        re.compile(r"Connection closed by authenticating user (\S+) (\d+\.\d+\.\d+\.\d+) port (\d+) \[preauth\]", re.IGNORECASE),
        re.compile(r"authentication failure;.*rhost=(\d+\.\d+\.\d+\.\d+)(?:\s+user=(\S+))?", re.IGNORECASE)
    ]

    def __init__(self, timeline=None, suspicious_detector=None, threshold=5, window_seconds=300,
                 custom_log_path=None, auto_block=False, block_callback=None, enabled=True):
        self.lock = threading.Lock()
        self.timeline = timeline
        self.suspicious_detector = suspicious_detector
        self.threshold = threshold
        self.window_seconds = window_seconds
        self.auto_block = auto_block
        self.block_callback = block_callback
        self.custom_log_path = custom_log_path
        self.enabled = enabled

        self.failed_events = []
        self.ip_attempts = {}
        self.ip_users = {}
        self.brute_force_alerts = []
        self.total_failed_logins = 0

        self._active_log_file = self._find_auth_log()
        self._last_file_pos = None

    def _find_auth_log(self):
        if self.custom_log_path and os.path.exists(self.custom_log_path) and os.access(self.custom_log_path, os.R_OK):
            return self.custom_log_path
        for path in self.AUTH_LOG_PATHS:
            if os.path.exists(path) and os.access(path, os.R_OK):
                return path
        return None

    def record_failed_attempt(self, ip, username="root", port=22, method="password", raw_line=""):
        """Records a detected failed SSH login attempt."""
        if not self.enabled:
            return
        if self.suspicious_detector and self.suspicious_detector.is_whitelisted(ip):
            return

        now = time.time()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        newly_alerted = False
        targeted_users = []

        with self.lock:
            self.total_failed_logins += 1
            if ip not in self.ip_attempts:
                self.ip_attempts[ip] = []
                self.ip_users[ip] = set()

            self.ip_attempts[ip].append(now)
            self.ip_users[ip].add(username)

            cutoff = now - self.window_seconds
            self.ip_attempts[ip] = [t for t in self.ip_attempts[ip] if t >= cutoff]
            attempt_count = len(self.ip_attempts[ip])
            targeted_users = sorted(self.ip_users.get(ip, {username}))

            event_entry = {
                "timestamp": now_str,
                "ip": ip,
                "user": username,
                "port": port,
                "method": method,
                "attempt_count": attempt_count,
                "raw": raw_line,
            }
            self.failed_events.insert(0, event_entry)
            if len(self.failed_events) > 200:
                self.failed_events = self.failed_events[:200]

            is_brute = attempt_count >= self.threshold
            if is_brute:
                existing_alert = next((a for a in self.brute_force_alerts if a["ip"] == ip), None)
                if existing_alert:
                    existing_alert["timestamp"] = now_str
                    existing_alert["attempts"] = attempt_count
                    existing_alert["targeted_users"] = targeted_users
                else:
                    newly_alerted = True
                    self.brute_force_alerts.insert(0, {
                        "timestamp": now_str,
                        "ip": ip,
                        "attempts": attempt_count,
                        "targeted_users": targeted_users,
                        "status": "ALERTED",
                    })
                    if len(self.brute_force_alerts) > 50:
                        self.brute_force_alerts = self.brute_force_alerts[:50]

        if self.suspicious_detector:
            self.suspicious_detector.report_activity(
                ip=ip,
                activity_type="ssh_failed",
                details=f"Failed SSH login on user '{username}' ({attempt_count} attempts)",
                threat_points=10 if not is_brute else 55
            )

        if is_brute and newly_alerted:
            if self.timeline:
                self.timeline.add_event(
                    event_type="SSH_BRUTE_FORCE",
                    category="SSH",
                    severity="critical",
                    title=f"SSH Brute-Force Alarm: {ip}",
                    description=f"{attempt_count} failed login attempts targeting users: {', '.join(targeted_users)}",
                    source_ip=ip,
                    metadata={"attempts": attempt_count, "users": targeted_users}
                )

            if self.auto_block and self.block_callback:
                try:
                    self.block_callback(ip)
                except Exception:
                    pass

        elif not is_brute and attempt_count == 1 and self.timeline:
            self.timeline.add_event(
                event_type="SSH_FAILED",
                category="SSH",
                severity="warning",
                title=f"Failed SSH Login: {username}@{ip}",
                description=f"Authentication failure on port {port}",
                source_ip=ip,
                metadata={"user": username, "port": port}
            )

    def scan_log_file(self):
        if not self.enabled:
            return
        if not self._active_log_file:
            self._active_log_file = self._find_auth_log()
            if not self._active_log_file:
                return

        try:
            lines, self._last_file_pos = _read_new_log_lines(
                self._active_log_file, self._last_file_pos
            )
            for line in lines:
                self._parse_line(line)
        except Exception:
            pass

    def _parse_line(self, line):
        for pattern in self.SSH_PATTERNS:
            match = pattern.search(line)
            if match:
                groups = match.groups()
                if len(groups) >= 3:
                    user, ip, port = groups[0], groups[1], int(groups[2])
                elif len(groups) == 2:
                    ip, user = groups[0], groups[1] or "unknown"
                    port = 22
                else:
                    continue
                self.record_failed_attempt(ip=ip, username=user or "root", port=port, raw_line=line.strip())
                break

    def get_summary(self):
        with self.lock:
            ip_summary = []
            for ip, attempts in self.ip_attempts.items():
                if attempts:
                    ip_summary.append({
                        "ip": ip,
                        "recent_attempts": len(attempts),
                        "targeted_users": list(self.ip_users.get(ip, [])),
                        "last_attempt": datetime.fromtimestamp(attempts[-1]).strftime("%Y-%m-%d %H:%M:%S")
                    })
            ip_summary.sort(key=lambda x: x["recent_attempts"], reverse=True)

            return {
                "total_failed_logins": self.total_failed_logins,
                "active_brute_force_count": len(self.brute_force_alerts),
                "brute_force_alerts": list(self.brute_force_alerts[:15]),
                "recent_failed_events": list(self.failed_events[:25]),
                "top_attackers": ip_summary[:10],
                "log_source": self._active_log_file or "Log Tailer Active (Simulated/Fallback Mode)"
            }


class SuspiciousIPDetector:
    """
    Multi-vector threat-scoring engine (0 to 100).
    Aggregates indicators from DDoS triggers, failed SSH attempts, port scanning,
    and protocol anomalies.
    """

    def __init__(self, timeline=None, auto_block=False, auto_block_threshold=85, block_callback=None, enabled=True):
        self.lock = threading.Lock()
        self.timeline = timeline
        self.auto_block = auto_block
        self.auto_block_threshold = auto_block_threshold
        self.block_callback = block_callback
        self.enabled = enabled
        self.tracked_ips = {}  # {ip: {threat_score, reasons, hits, first_seen, last_seen, status}}
        self.whitelisted_ips = set()

    def is_whitelisted(self, ip):
        with self.lock:
            if ip in self.whitelisted_ips:
                return True
            entry = self.tracked_ips.get(ip)
            return bool(entry and entry.get("status") == "Whitelisted")

    def report_activity(self, ip, activity_type, details, threat_points=10):
        """Feeds suspicious activity from any subsystem into threat scoring."""
        if not self.enabled or not ip or ip in ("127.0.0.1", "::1", "0.0.0.0", "N/A"):
            return

        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        should_block = False
        crossed_timeline = False
        score_snapshot = 0
        hits_snapshot = 0
        reasons_snapshot = []

        with self.lock:
            if ip in self.whitelisted_ips:
                return

            if ip not in self.tracked_ips:
                self.tracked_ips[ip] = {
                    "ip": ip,
                    "threat_score": 0,
                    "score": 0,
                    "reasons": [],
                    "hits": 0,
                    "first_seen": now_str,
                    "last_seen": now_str,
                    "status": "Active"  # Active, Blocked, Whitelisted
                }

            entry = self.tracked_ips[ip]
            if entry.get("status") == "Whitelisted":
                return

            prev_score = entry["threat_score"]
            entry["hits"] += 1
            entry["last_seen"] = now_str
            entry["threat_score"] = min(100, entry["threat_score"] + threat_points)
            entry["score"] = entry["threat_score"]

            reason_str = f"[{activity_type.upper()}] {details}"
            if reason_str not in entry["reasons"]:
                entry["reasons"].append(reason_str)

            if self.auto_block and entry["status"] not in ("Blocked", "Whitelisted"):
                if entry["threat_score"] >= self.auto_block_threshold:
                    entry["status"] = "Blocked"
                    should_block = True

            score_snapshot = entry["threat_score"]
            hits_snapshot = entry["hits"]
            reasons_snapshot = list(entry["reasons"][-2:])
            crossed_timeline = (prev_score < 75 <= score_snapshot) or (prev_score < 85 <= score_snapshot)

        if should_block and self.block_callback:
            try:
                self.block_callback(ip)
            except Exception:
                pass

        if crossed_timeline and self.timeline:
            self.timeline.add_event(
                event_type="SUSPICIOUS_IP",
                category="Security",
                severity="critical" if score_snapshot >= 85 else "high",
                title=f"High-Risk Malicious IP Identified: {ip}",
                description=f"Threat Score: {score_snapshot}/100. Reasons: {'; '.join(reasons_snapshot)}",
                source_ip=ip,
                metadata={"threat_score": score_snapshot, "hits": hits_snapshot}
            )

    def mark_status(self, ip, status):
        """Updates IP status (e.g. Blocked, Whitelisted, Active)."""
        with self.lock:
            if status == "Whitelisted":
                self.whitelisted_ips.add(ip)
                if ip in self.tracked_ips:
                    self.tracked_ips[ip]["status"] = status
                    self.tracked_ips[ip]["threat_score"] = 0
                    self.tracked_ips[ip]["score"] = 0
                return True
            self.whitelisted_ips.discard(ip)
            if ip in self.tracked_ips:
                self.tracked_ips[ip]["status"] = status
                return True
        return False

    def remove_ip(self, ip):
        """Removes IP from suspicious registry."""
        with self.lock:
            return self.tracked_ips.pop(ip, None) is not None

    def get_suspicious_ips(self, min_score=0, status=None, limit=50):
        """Returns scored suspicious IPs sorted by threat score."""
        with self.lock:
            items = list(self.tracked_ips.values())

        filtered = [x for x in items if x["threat_score"] >= min_score]
        if status:
            filtered = [x for x in filtered if x["status"].lower() == status.lower()]

        filtered.sort(key=lambda x: (x["threat_score"], x["hits"]), reverse=True)
        result = []
        for item in filtered[:limit]:
            entry = dict(item)
            entry["score"] = entry.get("score", entry.get("threat_score", 0))
            result.append(entry)
        return result


class PortMonitor:
    """
    Audits listening TCP/UDP sockets, resolves process bindings, determines
    public vs local exposure, and detects inbound multi-port scanning.
    """

    def __init__(self, timeline=None, suspicious_detector=None, scan_threshold=4, scan_window=60, enabled=True):
        self.lock = threading.Lock()
        self.timeline = timeline
        self.suspicious_detector = suspicious_detector
        self.scan_threshold = scan_threshold
        self.scan_window = scan_window
        self.enabled = enabled

        # Port scan detection state: {remote_ip: {port: timestamp}}
        self._remote_probes = {}
        self.detected_scans = []

    def audit_listening_ports(self):
        """Scans active listening sockets across system."""
        if not self.enabled:
            return []
        ports = []
        try:
            conns = psutil.net_connections(kind="inet")
        except Exception:
            conns = []

        established_by_port = {}
        for conn in conns:
            if conn.status == "ESTABLISHED" and conn.laddr:
                cport = conn.laddr.port if hasattr(conn.laddr, "port") else (conn.laddr[1] if len(conn.laddr) >= 2 else None)
                if cport is not None:
                    established_by_port[cport] = established_by_port.get(cport, 0) + 1

        seen_keys = set()
        for c in conns:
            if c.status != "LISTEN" and c.type != socket.SOCK_DGRAM:
                continue

            proto = "TCP" if c.type == socket.SOCK_STREAM else "UDP"
            laddr = c.laddr
            if not laddr:
                continue
            ip = laddr.ip if hasattr(laddr, "ip") else laddr[0]
            port = laddr.port if hasattr(laddr, "port") else laddr[1]

            key = (proto, ip, port)
            if key in seen_keys:
                continue
            seen_keys.add(key)

            proc_name = "Unknown"
            pid = c.pid
            if pid:
                try:
                    proc_name = psutil.Process(pid).name()
                except (psutil.NoSuchProcess, psutil.AccessDenied, psutil.ZombieProcess):
                    proc_name = f"PID {pid}"

            service = COMMON_SERVICES.get(port, "Custom Service")
            is_public = ip in ("0.0.0.0", "::", "") or not (
                ip.startswith("127.") or ip in ("::1", "localhost")
            )
            exposure = "PUBLIC" if is_public else "LOCAL"

            ports.append({
                "port": port,
                "protocol": proto,
                "bind_address": ip,
                "service": service,
                "process_name": proc_name,
                "pid": pid,
                "exposure": exposure,
                "active_connections": established_by_port.get(port, 0)
            })

        ports.sort(key=lambda x: x["port"])
        return ports

    def record_inbound_connection(self, remote_ip, target_port):
        """Analyzes incoming connections to detect rapid multi-port port scans."""
        if not self.enabled or not remote_ip:
            return
        try:
            if ipaddress.ip_address(remote_ip).is_loopback:
                return
        except ValueError:
            return
        if self.suspicious_detector and self.suspicious_detector.is_whitelisted(remote_ip):
            return

        now = time.time()
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        newly_detected = False
        distinct_ports = 0
        probed_list = []

        with self.lock:
            if remote_ip not in self._remote_probes:
                self._remote_probes[remote_ip] = {}

            self._remote_probes[remote_ip][target_port] = now

            cutoff = now - self.scan_window
            self._remote_probes[remote_ip] = {
                p: t for p, t in self._remote_probes[remote_ip].items() if t >= cutoff
            }

            distinct_ports = len(self._remote_probes[remote_ip])
            if distinct_ports >= self.scan_threshold:
                probed_list = sorted(list(self._remote_probes[remote_ip].keys()))
                existing_scan = next((s for s in self.detected_scans if s["ip"] == remote_ip), None)
                if existing_scan:
                    existing_scan["timestamp"] = now_str
                    existing_scan["distinct_ports_count"] = distinct_ports
                    existing_scan["ports"] = probed_list
                else:
                    newly_detected = True
                    self.detected_scans.insert(0, {
                        "timestamp": now_str,
                        "ip": remote_ip,
                        "distinct_ports_count": distinct_ports,
                        "ports": probed_list,
                        "status": "DETECTED"
                    })
                    if len(self.detected_scans) > 50:
                        self.detected_scans = self.detected_scans[:50]

        if newly_detected:
            if self.timeline:
                self.timeline.add_event(
                    event_type="PORT_SCAN",
                    category="Ports",
                    severity="high",
                    title=f"Port Scan Detected from {remote_ip}",
                    description=f"Remote host probed {distinct_ports} distinct ports ({', '.join(map(str, probed_list[:6]))}) in {self.scan_window}s",
                    source_ip=remote_ip,
                    metadata={"ports": probed_list}
                )

            if self.suspicious_detector:
                self.suspicious_detector.report_activity(
                    ip=remote_ip,
                    activity_type="port_scan",
                    details=f"Probed {distinct_ports} ports: {probed_list}",
                    threat_points=40
                )


class FirewallCollector:
    """
    Captures ShieldOX rule operations and parses system firewall logs (UFW/iptables).
    Maintains drop counts and rolling live event audit.
    """

    FIREWALL_LOG_PATHS = [
        "/var/log/ufw.log",
        "/var/log/kern.log",
        "/var/log/syslog",
    ]

    UFW_DROP_REGEX = re.compile(
        r"(?:\[UFW BLOCK\]|IPTables-Dropped:).*?SRC=(\d+\.\d+\.\d+\.\d+).*?DST=(\d+\.\d+\.\d+\.\d+).*?PROTO=(\w+)(?:.*?SPT=(\d+))?(?:.*?DPT=(\d+))?",
        re.IGNORECASE
    )

    def __init__(self, timeline=None, backend="ufw", custom_log_path=None, enabled=True):
        self.lock = threading.Lock()
        self.timeline = timeline
        self.backend = backend
        self.custom_log_path = custom_log_path
        self.enabled = enabled
        self.events = []
        self.total_drops_24h = 0
        self.active_rule_count = 0
        self._active_blocked_ips = set()
        self._counter = itertools.count(1)
        self._last_file_pos = None
        self._log_path = self._find_log_path()

    def _find_log_path(self):
        if self.custom_log_path and os.path.exists(self.custom_log_path) and os.access(self.custom_log_path, os.R_OK):
            return self.custom_log_path
        for p in self.FIREWALL_LOG_PATHS:
            if os.path.exists(p) and os.access(p, os.R_OK):
                return p
        return None

    def record_action(self, action, ip, protocol="ALL", port=None, reason="ShieldOX Rule", rule_id=None):
        """
        Records a firewall rule addition or removal.
        action: BLOCK, DROP, ALLOW, UNBLOCK
        """
        now = datetime.now()
        act_upper = (action or "BLOCK").upper()
        with self.lock:
            seq = next(self._counter)
            entry = {
                "id": rule_id or f"fw-{int(time.time() * 1000)}-{seq}",
                "timestamp": now.strftime("%Y-%m-%d %H:%M:%S"),
                "action": act_upper,
                "source_ip": ip,
                "destination_port": port or "ALL",
                "protocol": (protocol or "ALL").upper(),
                "firewall_backend": self.backend,
                "reason": reason
            }
            self.events.insert(0, entry)
            if act_upper == "BLOCK":
                self._active_blocked_ips.add(ip)
                self.active_rule_count = len(self._active_blocked_ips)
            elif act_upper == "DROP":
                self.total_drops_24h += 1
            elif act_upper == "UNBLOCK":
                self._active_blocked_ips.discard(ip)
                self.active_rule_count = len(self._active_blocked_ips)

            if len(self.events) > 300:
                self.events = self.events[:300]

        if self.timeline:
            self.timeline.add_event(
                event_type="FIREWALL_RULE",
                category="Firewall",
                severity="info" if act_upper == "UNBLOCK" else "warning",
                title=f"Firewall Action: {act_upper} {ip}",
                description=f"Backend: {self.backend.upper()} | Reason: {reason}",
                source_ip=ip,
                metadata={"action": act_upper, "backend": self.backend}
            )

    def scan_log_file(self):
        if not self.enabled:
            return
        if not self._log_path:
            self._log_path = self._find_log_path()
            if not self._log_path:
                return

        try:
            lines, self._last_file_pos = _read_new_log_lines(
                self._log_path, self._last_file_pos
            )
            for line in lines:
                m = self.UFW_DROP_REGEX.search(line)
                if m:
                    src, dst, proto, spt, dpt = m.groups()
                    now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
                    with self.lock:
                        seq = next(self._counter)
                        self.total_drops_24h += 1
                        self.events.insert(0, {
                            "id": f"drop-{int(time.time() * 1000)}-{seq}",
                            "timestamp": now_str,
                            "action": "DROP",
                            "source_ip": src,
                            "destination_port": dpt or "N/A",
                            "protocol": proto.upper(),
                            "firewall_backend": self.backend,
                            "reason": "Firewall Drop Log",
                        })
                        if len(self.events) > 300:
                            self.events = self.events[:300]
        except Exception:
            pass

    def get_summary(self):
        """Returns firewall statistics and event list."""
        with self.lock:
            return {
                "backend": self.backend,
                "active_rule_count": self.active_rule_count,
                "total_drops_24h": self.total_drops_24h,
                "log_source": self._log_path or f"{self.backend.upper()} Command & Action Collector",
                "events": list(self.events[:50])
            }


class CheckHostService:
    """Provides Check-Host API integration and deep IP threat intelligence lookup."""

    def __init__(self):
        self._cache = {}
        self._cache_ttl = 3600  # 1 hour
        self.lock = threading.Lock()

    def is_private_ip(self, ip):
        """Checks if an IP address is a local/private network address."""
        try:
            raw = str(ip or "").strip()
            if raw.lower() == "localhost":
                return True
            addr = ipaddress.ip_address(raw)
            return bool(
                addr.is_private
                or addr.is_loopback
                or addr.is_link_local
                or addr.is_reserved
                or addr.is_multicast
                or addr.is_unspecified
            )
        except ValueError:
            return False

    def get_ip_info(self, ip):
        """Fetches reverse DNS and geolocation intelligence with in-memory caching."""
        ip = str(ip).strip()
        now = time.time()

        with self.lock:
            if ip in self._cache:
                timestamp, cached_data = self._cache[ip]
                if now - timestamp < self._cache_ttl:
                    return cached_data

        is_priv = self.is_private_ip(ip)
        hostname = "N/A"
        try:
            hostname = socket.gethostbyaddr(ip)[0]
        except Exception:
            pass

        encoded_ip = quote(ip, safe=":")
        data = {
            "ip": ip,
            "is_private": is_priv,
            "hostname": hostname,
            "country": "Local / Private Network" if is_priv else "Unknown",
            "country_code": "LOC" if is_priv else "",
            "region": "Internal" if is_priv else "",
            "city": "Internal" if is_priv else "",
            "isp": "Local Area Network" if is_priv else "Unknown",
            "org": "Local Area Network" if is_priv else "Unknown",
            "asn": "N/A",
            "checkhost_url": f"https://check-host.net/ip-info?host={encoded_ip}",
            "status": "success"
        }

        if not is_priv:
            try:
                res = requests.get(f"http://ip-api.com/json/{encoded_ip}", timeout=3.5, headers={"User-Agent": "ShieldOX/2.0"})
                if res.status_code == 200:
                    geo = res.json()
                    if geo.get("status") == "success":
                        data["country"] = geo.get("country", "Unknown")
                        data["country_code"] = geo.get("countryCode", "")
                        data["region"] = geo.get("regionName", "")
                        data["city"] = geo.get("city", "")
                        data["isp"] = geo.get("isp", "Unknown")
                        data["org"] = geo.get("org", "Unknown")
                        data["asn"] = geo.get("as", "N/A")
            except Exception:
                pass

        with self.lock:
            self._cache[ip] = (now, data)

        return data

    def checkhost_ping(self, ip, max_nodes=4):
        """Initiates a Check-Host global node ping check."""
        encoded_ip = quote(str(ip).strip(), safe=":")
        nodes = max(1, min(int(max_nodes), 20))
        web_url = f"https://check-host.net/ip-info?host={encoded_ip}"
        try:
            url = f"https://check-host.net/check-ping?host={encoded_ip}&max_nodes={nodes}"
            headers = {"Accept": "application/json", "User-Agent": "ShieldOX-SOC/2.0"}
            res = requests.get(url, headers=headers, timeout=6)
            if res.status_code == 200:
                data = res.json()
                data["checkhost_web_url"] = web_url
                return data
            return {"ok": 0, "error": f"Check-Host API returned status {res.status_code}", "checkhost_web_url": web_url}
        except Exception as e:
            return {"ok": 0, "error": str(e), "checkhost_web_url": web_url}

    def checkhost_result(self, request_id):
        """Fetches live Check-Host diagnostic results by request_id."""
        req_id = str(request_id or "").strip()
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", req_id):
            return {"ok": 0, "error": "Invalid request_id format"}
        try:
            url = f"https://check-host.net/check-result/{req_id}"
            headers = {"Accept": "application/json", "User-Agent": "ShieldOX-SOC/2.0"}
            res = requests.get(url, headers=headers, timeout=6)
            if res.status_code == 200:
                return {"ok": 1, "result": res.json()}
            return {"ok": 0, "error": f"Check-Host result returned status {res.status_code}"}
        except Exception as e:
            return {"ok": 0, "error": str(e)}


class HTTPSMitigationEngine:
    """Monitors HTTPS socket activity and records suspected flood mitigations."""

    ATTACK_VECTORS = [
        {"id": "clienthello_flood", "name": "TLS ClientHello Flood"},
        {"id": "tls_flood", "name": "TLS Handshake Flood"},
        {"id": "slowloris", "name": "Slow HTTP Connections"},
        {"id": "concurrency_flood", "name": "Connection Concurrency Flood"},
        {"id": "http2_rapid_reset", "name": "HTTP/2 Rapid Reset Flood"}
    ]

    ATTACK_VECTOR_LABELS = {
        "clienthello_flood": "TLS ClientHello Flood",
        "tls_flood": "TLS Handshake / ClientHello Flood",
        "slowloris": "Slowloris & Slow POST over SSL",
        "concurrency_flood": "HTTPS High-Concurrency Flood",
        "l7_flood": "Layer 7 Rapid GET/POST Request Flood",
        "http2_flood": "HTTP/2 Rapid Reset Flood (CVE-2023-44487)",
        "http2_rapid_reset": "HTTP/2 Rapid Reset Flood (CVE-2023-44487)",
    }

    ACCESS_LOG_IP_REGEX = re.compile(r"^(\S+)\s")

    def __init__(self, timeline=None, suspicious_detector=None, block_callback=None,
                 enabled=True, https_ports=None, max_conns_per_ip=50,
                 rate_limit_req_per_sec=60, auto_block=True,
                 enable_kernel_syn_protection=True, web_server_log_path=None,
                 tls_handshake_timeout=10, mitigation_action="block"):
        self.lock = threading.Lock()
        self.timeline = timeline
        self.suspicious_detector = suspicious_detector
        self.block_callback = block_callback
        self.enabled = enabled
        self.https_ports = list(https_ports or [443, 8443])
        self.max_conns_per_ip = max_conns_per_ip
        self.rate_limit_req_per_sec = rate_limit_req_per_sec
        self.auto_block = auto_block
        self.enable_kernel_syn_protection = enable_kernel_syn_protection
        self.web_server_log_path = web_server_log_path
        self.tls_handshake_timeout = int(tls_handshake_timeout or 10)
        self.mitigation_action = str(mitigation_action or "block").lower()
        self.total_https_connections = 0
        self.connection_rate = 0.0
        self.request_rate = 0.0
        self.total_mitigated_count = 0
        self.state_breakdown = {}
        self.active_rules = []
        self.mitigation_events = []
        self.detected_attacks = []
        self.syn_protection_applied = self._probe_kernel_syn_cookies()
        self._last_sample_time = None
        self._last_connection_count = 0
        self._last_attack_time = 0.0
        self._connections_by_ip = {}
        self._per_ip_states = {}
        self._simulated_clients = {}
        self._log_file_pos = None
        self._ip_request_timestamps = {}

    def _probe_kernel_syn_cookies(self):
        """Checks read-only kernel SYN cookie status on Linux."""
        if not self.enable_kernel_syn_protection or platform.system() != "Linux":
            return False
        try:
            with open("/proc/sys/net/ipv4/tcp_syncookies", "r", encoding="utf-8") as f:
                return f.read().strip() == "1"
        except Exception:
            return False

    @property
    def max_concurrent_conns(self):
        """Compatibility alias used by the dashboard's config and tests."""
        return self.max_conns_per_ip

    @max_concurrent_conns.setter
    def max_concurrent_conns(self, value):
        self.max_conns_per_ip = int(value)

    def remove_rule(self, ip):
        """Removes an IP from active HTTPS mitigation tracking when unblocked or whitelisted."""
        with self.lock:
            self.active_rules = [r for r in self.active_rules if r.get("ip") != ip]
            self._simulated_clients.pop(ip, None)
            self.detected_attacks = [a for a in self.detected_attacks if a.get("ip") != ip]

    def _scan_web_server_log(self):
        """Tails web server access log to compute L7 request rate and detect HTTP floods."""
        if not self.enabled or not self.web_server_log_path:
            return
        if not os.path.exists(self.web_server_log_path) or not os.access(self.web_server_log_path, os.R_OK):
            return

        now = time.time()
        cutoff = now - 1.0
        total_recent = 0
        offenders = []

        try:
            was_uninitialized = self._log_file_pos is None
            lines, self._log_file_pos = _read_new_log_lines(
                self.web_server_log_path, self._log_file_pos, skip_initial=True
            )
            if was_uninitialized:
                return

            with self.lock:
                for line in lines:
                    m = self.ACCESS_LOG_IP_REGEX.match(line)
                    if m:
                        candidate = m.group(1)
                        try:
                            ip = str(ipaddress.ip_address(candidate))
                        except ValueError:
                            continue
                        self._ip_request_timestamps.setdefault(ip, []).append(now)

                stale_ips = []
                for ip, timestamps in self._ip_request_timestamps.items():
                    recent = [t for t in timestamps if t >= cutoff]
                    if recent:
                        self._ip_request_timestamps[ip] = recent
                        total_recent += len(recent)
                        if len(recent) > self.rate_limit_req_per_sec:
                            offenders.append((ip, len(recent)))
                    else:
                        stale_ips.append(ip)
                for ip in stale_ips:
                    self._ip_request_timestamps.pop(ip, None)
                self.request_rate = float(total_recent)
        except Exception:
            return

        for ip, rps in offenders:
            self._record_mitigation(
                ip,
                "Layer 7 HTTPS Request Rate Limit Exceeded",
                rps,
                "l7_flood"
            )

    def sample_connections(self):
        """Refreshes HTTPS connection counts from the system socket table."""
        counts_by_ip = {}
        per_ip_states = {}
        state_breakdown = {}
        try:
            connections = psutil.net_connections(kind="inet")
        except (psutil.Error, OSError, RuntimeError):
            connections = []

        for connection in connections:
            local_address = connection.laddr
            if not local_address:
                continue
            port = getattr(local_address, "port", None)
            if port is None and len(local_address) >= 2:
                port = local_address[1]
            if port not in self.https_ports:
                continue

            state = str(connection.status or "UNKNOWN").upper()
            state_breakdown[state] = state_breakdown.get(state, 0) + 1
            if connection.raddr and state != "LISTEN":
                remote_address = connection.raddr
                remote_ip = getattr(remote_address, "ip", None)
                if remote_ip is None and len(remote_address) >= 1:
                    remote_ip = remote_address[0]
                if remote_ip:
                    counts_by_ip[remote_ip] = counts_by_ip.get(remote_ip, 0) + 1
                    ip_states = per_ip_states.setdefault(remote_ip, {})
                    ip_states[state] = ip_states.get(state, 0) + 1

        now = time.time()
        connection_count = sum(counts_by_ip.values())
        with self.lock:
            previous_time = self._last_sample_time
            previous_count = self._last_connection_count
            self._connections_by_ip = counts_by_ip
            self._per_ip_states = per_ip_states
            self.total_https_connections = connection_count
            self.state_breakdown = state_breakdown
            if previous_time is not None and now > previous_time:
                self.connection_rate = max(0.0, (connection_count - previous_count) / (now - previous_time))
            self._last_sample_time = now
            self._last_connection_count = connection_count

        self._scan_web_server_log()

        if self.enabled:
            for remote_ip, count in counts_by_ip.items():
                if self.suspicious_detector and self.suspicious_detector.is_whitelisted(remote_ip):
                    continue
                ip_states = per_ip_states.get(remote_ip, {})
                syn_recv_count = ip_states.get("SYN_RECV", 0)
                if count > self.max_conns_per_ip:
                    self._record_mitigation(
                        remote_ip,
                        "HTTPS connection concurrency limit exceeded",
                        count,
                        "concurrency_flood"
                    )
                elif syn_recv_count > max(10, self.max_conns_per_ip // 2):
                    self._record_mitigation(
                        remote_ip,
                        "TLS Handshake / SYN_RECV flood detected",
                        syn_recv_count,
                        "tls_flood"
                    )

        return connection_count

    def _record_mitigation(self, ip, attack_type, connections, vector_id, allow_repeat=False):
        if self.suspicious_detector and self.suspicious_detector.is_whitelisted(ip):
            return False

        should_block = self.enabled and self.auto_block and self.mitigation_action == "block"
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        action_label = "BLOCKED" if should_block else "MONITORED"
        details = f"{attack_type} (Observed: {connections} conns/rate)"
        event = {
            "timestamp": now_str,
            "ip": ip,
            "attack_type": attack_type,
            "connections": connections,
            "metric_value": connections,
            "action": action_label,
            "vector": vector_id,
            "details": details
        }

        with self.lock:
            already_active = any(rule.get("ip") == ip for rule in self.active_rules)
            if already_active and not allow_repeat:
                return False
            self._last_attack_time = time.time()
            self.mitigation_events.insert(0, event)
            self.mitigation_events = self.mitigation_events[:100]

            atk_entry = {
                "ip": ip,
                "attack_type": attack_type,
                "vector": vector_id,
                "metric_value": connections,
                "timestamp": now_str
            }
            self.detected_attacks = [a for a in self.detected_attacks if a.get("ip") != ip]
            self.detected_attacks.insert(0, atk_entry)
            self.detected_attacks = self.detected_attacks[:50]

            if should_block and not already_active:
                self.total_mitigated_count += 1
                self.active_rules.insert(0, {"ip": ip, "reason": attack_type, "timestamp": now_str})
                self.active_rules = self.active_rules[:100]

        if self.timeline:
            self.timeline.add_event(
                event_type="HTTPS_MITIGATION" if should_block else "HTTPS_ALERT",
                category="DDoS",
                severity="critical" if should_block else "high",
                title=f"HTTPS flood {'mitigated' if should_block else 'detected'} from {ip}",
                description=f"{attack_type}; observed connections: {connections}",
                source_ip=ip,
                metadata={"vector": vector_id, "connections": connections, "mitigated": should_block}
            )

        if self.suspicious_detector:
            self.suspicious_detector.report_activity(
                ip=ip,
                activity_type="https_flood",
                details=attack_type,
                threat_points=100 if should_block else 75
            )
        if should_block and self.block_callback:
            try:
                self.block_callback(ip)
            except Exception:
                pass
        return True

    def simulate_https_attack(self, attack_type, ip, conns=75):
        """Records a simulated HTTPS attack for dashboard demonstrations and tests."""
        raw_vector = str(attack_type or "HTTPS flood").strip()
        vector = self.ATTACK_VECTOR_LABELS.get(raw_vector.lower(), raw_vector)
        ip = str(ip or "").strip()
        if not ip:
            return {"success": False, "error": "Source IP is required"}
        try:
            ip = str(ipaddress.ip_address(ip))
        except ValueError:
            return {"success": False, "error": "A valid IPv4 or IPv6 address is required"}

        conns_val = max(0, int(conns))
        vector_key = raw_vector.lower()
        if "rapid reset" in vector_key or vector_key == "http2_flood":
            vector_id = "http2_rapid_reset"
        elif vector_key in self.ATTACK_VECTOR_LABELS:
            vector_id = vector_key
        else:
            vector_id = "tls_flood"

        mitigated = bool(self.enabled and self.auto_block and self.mitigation_action == "block")
        with self.lock:
            self._simulated_clients[ip] = {
                "ip": ip,
                "connections": conns_val,
                "states": {"SYN_RECV": conns_val} if "tls" in vector_id else {"ESTABLISHED": conns_val},
                "attack_type": vector,
                "status": "Blocked" if mitigated else "Under Attack",
                "timestamp": time.time()
            }
            if vector_id == "l7_flood":
                self.request_rate = max(self.request_rate, float(conns_val))

        self._record_mitigation(ip, vector, conns_val, vector_id, allow_repeat=True)
        return {
            "success": True,
            "message": f"Simulated {vector} from {ip} ({'blocked' if mitigated else 'alerted'})",
            "data": {
                "src_ip": ip,
                "attack_type": vector,
                "connections": conns_val,
                "mitigated": mitigated
            }
        }

    def apply_kernel_syn_protection(self):
        """Reports kernel SYN protection capability without changing host settings."""
        if not self.enable_kernel_syn_protection:
            return {"success": False, "applied": False, "message": "Kernel SYN protection is disabled"}
        if platform.system() != "Linux":
            return {
                "success": True,
                "applied": False,
                "message": "Kernel SYN protection is managed by the operating system on this platform"
            }
        active = self._probe_kernel_syn_cookies()
        with self.lock:
            self.syn_protection_applied = active
        if active:
            return {
                "success": True,
                "applied": True,
                "message": "Kernel TCP SYN cookies (net.ipv4.tcp_syncookies=1) are active"
            }
        return {
            "success": True,
            "applied": False,
            "message": "Kernel SYN protection must be configured by the host administrator (sysctl -w net.ipv4.tcp_syncookies=1)"
        }

    def _generate_mitigation_rules(self):
        """Generates recommended Linux kernel & iptables rules matching active configuration."""
        ports = self.https_ports or [443]
        burst = max(self.rate_limit_req_per_sec * 2, 20)
        rules = [
            "# Kernel TCP/TLS Stack Hardening (sysctl)",
            "sysctl -w net.ipv4.tcp_syncookies=1",
            "sysctl -w net.ipv4.tcp_max_syn_backlog=4096",
            "sysctl -w net.ipv4.tcp_synack_retries=2",
            f"sysctl -w net.ipv4.tcp_fin_timeout={max(5, min(self.tls_handshake_timeout + 5, 60))}",
            "",
            "# Per-IP Concurrency & Burst Rate Limiting (iptables)",
        ]
        for port in ports:
            rules.append(
                f"iptables -A INPUT -p tcp --dport {port} -m connlimit --connlimit-above {self.max_conns_per_ip} --connlimit-mask 32 -j DROP"
            )
            rules.append(
                f"iptables -A INPUT -p tcp --dport {port} -m state --state NEW -m hashlimit --hashlimit-above {self.rate_limit_req_per_sec}/sec --hashlimit-burst {burst} --hashlimit-mode srcip --hashlimit-name https_{port} -j DROP"
            )
        return rules

    def get_summary(self):
        """Returns a thread-safe snapshot of HTTPS monitoring and mitigation state."""
        now = time.time()
        with self.lock:
            active_rules = list(self.active_rules)
            mitigation_events = list(self.mitigation_events)
            state_breakdown = dict(self.state_breakdown)
            total_connections = self.total_https_connections
            connection_rate = self.connection_rate
            request_rate = self.request_rate
            mitigated_count = self.total_mitigated_count
            blocked_ip_set = {r.get("ip") for r in active_rules}
            attack_by_ip = {a.get("ip"): a.get("attack_type") for a in self.detected_attacks}

            top_clients = []
            seen_ips = set()
            for ip, count in sorted(self._connections_by_ip.items(), key=lambda item: item[1], reverse=True)[:25]:
                seen_ips.add(ip)
                states = dict(self._per_ip_states.get(ip, {}))
                if ip in blocked_ip_set:
                    status = "Blocked"
                    atk_label = attack_by_ip.get(ip, "HTTPS Flood")
                elif count > self.max_conns_per_ip:
                    status = "Under Attack"
                    atk_label = "Concurrency Flood"
                elif count >= max(1, int(self.max_conns_per_ip * 0.7)):
                    status = "Elevated"
                    atk_label = "High Concurrency"
                else:
                    status = "Normal"
                    atk_label = "Normal TLS Traffic"
                top_clients.append({
                    "ip": ip,
                    "connections": count,
                    "states": states,
                    "attack_type": atk_label,
                    "status": status
                })

            for ip, sim in list(self._simulated_clients.items()):
                if now - sim.get("timestamp", 0) > 300:
                    self._simulated_clients.pop(ip, None)
                    continue
                if ip not in seen_ips:
                    top_clients.append({
                        "ip": sim["ip"],
                        "connections": sim["connections"],
                        "states": dict(sim["states"]),
                        "attack_type": sim["attack_type"],
                        "status": "Blocked" if ip in blocked_ip_set else sim["status"]
                    })

            recent_attack = (now - self._last_attack_time) < 30
            active_breach = any(
                c["status"] in ("Under Attack",)
                for c in top_clients
            ) or (request_rate > self.rate_limit_req_per_sec)
            syn_recv_total = state_breakdown.get("SYN_RECV", 0)
            if not self.enabled:
                overall_status = "DISABLED"
            elif active_breach or recent_attack or syn_recv_total > max(20, self.max_conns_per_ip):
                overall_status = "UNDER_ATTACK"
            else:
                overall_status = "PROTECTED"

            detected_attacks = list(self.detected_attacks)
            mitigated_ips = [r.get("ip") for r in active_rules if r.get("ip")]

        return {
            "enabled": self.enabled,
            "status": overall_status,
            "https_ports": list(self.https_ports),
            "total_https_connections": total_connections,
            "total_connections": total_connections,
            "connection_rate": round(connection_rate, 1),
            "request_rate": round(request_rate, 1),
            "max_concurrent_connections_per_ip": self.max_conns_per_ip,
            "max_conns_per_ip": self.max_conns_per_ip,
            "rate_limit_req_per_sec": self.rate_limit_req_per_sec,
            "tls_handshake_timeout": self.tls_handshake_timeout,
            "mitigation_action": self.mitigation_action,
            "auto_block": self.auto_block,
            "state_breakdown": state_breakdown,
            "active_rules": active_rules,
            "active_rules_count": len(active_rules),
            "mitigated_ips": mitigated_ips,
            "attack_vectors": list(self.ATTACK_VECTORS),
            "detected_attacks": detected_attacks,
            "syn_protection_applied": self.syn_protection_applied,
            "syn_protection_active": self.syn_protection_applied,
            "total_mitigated_count": mitigated_count,
            "mitigation_events": mitigation_events,
            "recent_events": mitigation_events,
            "top_clients": top_clients,
            "mitigation_rules": self._generate_mitigation_rules()
        }