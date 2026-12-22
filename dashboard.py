"""
ShieldOX Dashboard Module
Provides an embedded, lightweight, multi-threaded HTTP server with HTTP Basic Authentication,
serving a real-time cybersecurity HTML dashboard and JSON API.
Built using standard library Python 3 (zero external web dependencies).
"""

import os
import sys
import re
import time
import json
import base64
import secrets
import socket
import threading
import subprocess
import configparser
import concurrent.futures
import http.client
import ipaddress
import ssl
import shutil
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse, parse_qs, urlencode
from urllib.request import Request, build_opener, HTTPRedirectHandler
from urllib.error import HTTPError, URLError
from http.server import HTTPServer, BaseHTTPRequestHandler
from http.cookies import SimpleCookie
from socketserver import ThreadingMixIn
import psutil

import security_monitor


def normalize_ip_address(value):
    """Validates and canonicalizes an IPv4 or IPv6 address."""
    if not isinstance(value, str):
        raise ValueError("A valid IP address is required")
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise ValueError("A valid IPv4 or IPv6 address is required") from exc


def build_firewall_command(action, firewall_system, address):
    """Builds a firewall command as arguments, never through a shell."""
    address = normalize_ip_address(address)
    if action not in ("block", "unblock"):
        raise ValueError("Unsupported firewall action")
    operation = "add" if action == "block" else "del"
    ip = ipaddress.ip_address(address)
    if firewall_system == "blackhole":
        family = [] if ip.version == 4 else ["-6"]
        return ["ip", *family, "route", operation, "blackhole", address]
    if firewall_system == "ufw":
        return (
            ["sudo", "ufw", "deny", "from", address]
            if action == "block"
            else ["sudo", "ufw", "delete", "deny", "from", address]
        )
    if firewall_system == "ipset":
        if ip.version != 4:
            raise ValueError("The configured ipset backend supports IPv4 only")
        command = "-A" if action == "block" else "-D"
        return ["ipset", command, "blocked_ips", address]
    if firewall_system == "iptables":
        executable = "iptables" if ip.version == 4 else "ip6tables"
        command = "-A" if action == "block" else "-D"
        return [executable, command, "INPUT", "-s", address, "-j", "DROP"]
    raise ValueError("Unsupported firewall backend")


def execute_firewall_command(action, firewall_system, address):
    """Executes a validated firewall command and raises on failure."""
    command = build_firewall_command(action, firewall_system, address)
    subprocess.run(
        command,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.STDOUT,
        timeout=10,
    )


def _is_loopback_host(host):
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.split("%", 1)[0]).is_loopback
    except ValueError:
        return False


def _is_sensitive_config_key(key):
    normalized = key.lower()
    return any(marker in normalized for marker in (
        "password", "token", "secret", "webhook", "api_key",
        "authorization", "additional_headers", "private_key",
        "api_endpoint", "request_body_template",
    ))


class ThreadedHTTPServer(ThreadingMixIn, HTTPServer):
    """Multi-threaded HTTP Server to handle concurrent dashboard client requests."""
    daemon_threads = True
    allow_reuse_address = True


class _NoRedirectHandler(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, new_url):
        return None


def _parse_bool_flag(value, field_name="value"):
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and value in (0, 1):
        return bool(value)
    if isinstance(value, str):
        norm = value.strip().lower()
        if norm in ("true", "1", "yes", "on"):
            return True
        if norm in ("false", "0", "no", "off"):
            return False
    raise ValueError(f"Field '{field_name}' must be a boolean")


def _read_redacted_config_dict(config_path):
    cp = configparser.ConfigParser()
    if os.path.exists(config_path):
        cp.read(config_path, encoding="utf-8")
    sections_dict = {}
    for section in cp.sections():
        if section.startswith("server:"):
            continue
        sections_dict[section] = {
            key: value
            for key, value in cp[section].items()
            if not _is_sensitive_config_key(key)
        }
    return sections_dict


def _write_config_preserving_comments(config_path, new_config):
    """Updates key-value pairs in settings.ini while preserving comments and section layout."""
    if not os.path.exists(config_path):
        cp = configparser.ConfigParser()
        for sec, options in new_config.items():
            cp[sec] = {k: str(v) for k, v in options.items()}
        with open(config_path, "w", encoding="utf-8") as f:
            cp.write(f)
        return

    with open(config_path, "r", encoding="utf-8") as f:
        lines = f.readlines()

    updated_lines = []
    current_sec = None
    seen_keys = {sec: set() for sec in new_config}

    for line in lines:
        stripped = line.strip()
        if stripped.startswith("[") and stripped.endswith("]"):
            current_sec = stripped[1:-1].strip()
            updated_lines.append(line)
            continue

        if current_sec and current_sec in new_config and "=" in line and not stripped.startswith(("#", ";")):
            key = line.split("=", 1)[0].strip()
            if key in new_config[current_sec]:
                val = str(new_config[current_sec][key])
                seen_keys[current_sec].add(key)
                updated_lines.append(f"{key} = {val}\n")
                continue

        updated_lines.append(line)

    for sec, options in new_config.items():
        if sec not in seen_keys:
            updated_lines.append(f"\n[{sec}]\n")
            for k, v in options.items():
                updated_lines.append(f"{k} = {v}\n")
        else:
            missing = set(options.keys()) - seen_keys[sec]
            if missing:
                for i, l in enumerate(updated_lines):
                    if l.strip() == f"[{sec}]":
                        for k in sorted(missing):
                            updated_lines.insert(i + 1, f"{k} = {options[k]}\n")
                        break

    with open(config_path, "w", encoding="utf-8") as f:
        f.writelines(updated_lines)


def get_env(name, default="", strip=False):
    """Reads an environment variable with optional whitespace stripping and default fallback."""
    if not name:
        return default
    val = os.environ.get(name)
    if val is None:
        return default
    if strip:
        stripped = val.strip()
        return stripped if stripped else default
    return val if val != "" else default


def validate_config_payload(new_config):
    """Validates a config update mapping before writing to disk or applying in memory."""
    if not isinstance(new_config, dict) or any(
        not isinstance(options, dict) for options in new_config.values()
    ):
        raise ValueError("Configuration must be a mapping of sections to options")

    for section, options in new_config.items():
        sec_str = str(section)
        if (
            not sec_str
            or sec_str.lower().startswith("server:")
            or any(ch in sec_str for ch in "[]\r\n")
        ):
            raise ValueError(f"Invalid configuration section: {sec_str}")
        sensitive_options = [
            key for key in options if _is_sensitive_config_key(str(key))
        ]
        if sensitive_options:
            raise ValueError(
                "Secret settings must be supplied through environment variables"
            )
        for key, val in options.items():
            key_str = str(key)
            val_str = str(val)
            if not key_str or any(ch in key_str for ch in "=\r\n[]"):
                raise ValueError(f"Invalid configuration key: {key_str}")
            if any(ch in val_str for ch in "\r\n"):
                raise ValueError(f"Configuration value for {key_str} cannot contain newlines")

    dashboard_options = new_config.get("dashboard", {})
    if (
        "auth_enabled" in dashboard_options
        and str(dashboard_options["auth_enabled"]).strip().lower() != "true"
    ):
        raise ValueError("Dashboard authentication cannot be disabled at runtime")
    if (
        "auth_username" in dashboard_options
        and not str(dashboard_options["auth_username"]).strip()
        and not get_env("SHIELDOX_DASHBOARD_USERNAME", strip=True)
    ):
        raise ValueError("Dashboard username cannot be empty")
    if "dashboard_port" in dashboard_options:
        port_val = int(dashboard_options["dashboard_port"])
        if port_val < 1 or port_val > 65535:
            raise ValueError("dashboard_port must be between 1 and 65535")

    if "firewall" in new_config and "firewall_system" in new_config["firewall"]:
        fw_val = str(new_config["firewall"]["firewall_system"]).strip().lower()
        if fw_val not in ("blackhole", "ufw", "ipset", "iptables"):
            raise ValueError("firewall_system must be blackhole, ufw, ipset, or iptables")

    if "triggers" in new_config:
        trig_v = new_config["triggers"]
        if "pps_threshold" in trig_v and int(trig_v["pps_threshold"]) < 0:
            raise ValueError("pps_threshold must be >= 0")
        if "mbps_threshold" in trig_v and int(trig_v["mbps_threshold"]) < 0:
            raise ValueError("mbps_threshold must be >= 0")
        if "trigger_mode" in trig_v and str(trig_v["trigger_mode"]).strip().upper() not in ("MP", "P", "M"):
            raise ValueError("trigger_mode must be MP, P, or M")

    if "https_protection" in new_config:
        hsec_v = new_config["https_protection"]
        if "max_concurrent_connections_per_ip" in hsec_v and int(hsec_v["max_concurrent_connections_per_ip"]) < 1:
            raise ValueError("max_concurrent_connections_per_ip must be >= 1")
        if "rate_limit_req_per_sec" in hsec_v and int(hsec_v["rate_limit_req_per_sec"]) < 1:
            raise ValueError("rate_limit_req_per_sec must be >= 1")
        if "tls_handshake_timeout" in hsec_v and int(hsec_v["tls_handshake_timeout"]) < 1:
            raise ValueError("tls_handshake_timeout must be >= 1")
        if "mitigation_action" in hsec_v and str(hsec_v["mitigation_action"]).strip().lower() not in ("block", "rate_limit", "alert"):
            raise ValueError("mitigation_action must be block, rate_limit, or alert")
        if "https_ports" in hsec_v:
            parsed_ports = [int(p.strip()) for p in str(hsec_v["https_ports"]).split(",") if p.strip().isdigit()]
            if not parsed_ports or any(p < 1 or p > 65535 for p in parsed_ports):
                raise ValueError("https_ports must contain valid TCP port numbers (1-65535)")


def apply_local_config_update(state, new_config, config_path, server=None):
    """Validates, writes settings.ini, and hot-reloads local DashboardState."""
    validate_config_payload(new_config)
    _write_config_preserving_comments(config_path, new_config)

    with state.lock:
        if "triggers" in new_config:
            trig = new_config["triggers"]
            if "pps_threshold" in trig:
                state.pps_threshold = int(trig["pps_threshold"])
            if "mbps_threshold" in trig:
                state.mbps_threshold = int(trig["mbps_threshold"])
        if "capture" in new_config and "network_interface" in new_config["capture"]:
            state.network_interface = str(new_config["capture"]["network_interface"]).strip()
            state.system_health.interface_name = state.network_interface
        if "firewall" in new_config and "firewall_system" in new_config["firewall"]:
            state.firewall_system = str(new_config["firewall"]["firewall_system"]).strip().lower()
            state.firewall_collector.backend = state.firewall_system
        if "whitelist" in new_config and "trusted_ips" in new_config["whitelist"]:
            updated_wl = set()
            for raw_ip in str(new_config["whitelist"]["trusted_ips"]).split(","):
                candidate = raw_ip.strip()
                if candidate:
                    try:
                        norm_ip = normalize_ip_address(candidate)
                        updated_wl.add(norm_ip)
                        state.suspicious_detector.mark_status(norm_ip, "Whitelisted")
                    except ValueError:
                        pass
            state.whitelisted_ips = updated_wl

    def _bool_opt(section, key):
        return str(section[key]).strip().lower() == "true"

    if server is not None and "dashboard" in new_config:
        dash = new_config["dashboard"]
        if "auth_username" in dash and str(dash["auth_username"]).strip():
            server.auth_username = str(dash["auth_username"]).strip()
        if "auth_enabled" in dash:
            server.auth_enabled = _bool_opt(dash, "auth_enabled")

    if "ssh_protection" in new_config:
        ssh_sec = new_config["ssh_protection"]
        if "enabled" in ssh_sec:
            state.ssh_monitor.enabled = _bool_opt(ssh_sec, "enabled")
        if "failed_attempts_threshold" in ssh_sec:
            state.ssh_monitor.threshold = int(ssh_sec["failed_attempts_threshold"])
        if "detection_window_seconds" in ssh_sec:
            state.ssh_monitor.window_seconds = int(ssh_sec["detection_window_seconds"])
        if "auto_block_ssh_brute" in ssh_sec:
            state.ssh_monitor.auto_block = _bool_opt(ssh_sec, "auto_block_ssh_brute")

    if "suspicious_ips" in new_config:
        susp_sec = new_config["suspicious_ips"]
        if "enabled" in susp_sec:
            state.suspicious_detector.enabled = _bool_opt(susp_sec, "enabled")
        if "auto_block_threshold" in susp_sec:
            state.suspicious_detector.auto_block_threshold = int(susp_sec["auto_block_threshold"])
        if "auto_block" in susp_sec:
            state.suspicious_detector.auto_block = _bool_opt(susp_sec, "auto_block")

    if "port_monitoring" in new_config:
        port_sec = new_config["port_monitoring"]
        if "enabled" in port_sec:
            state.port_monitor.enabled = _bool_opt(port_sec, "enabled")
        if "port_scan_threshold" in port_sec:
            state.port_monitor.scan_threshold = int(port_sec["port_scan_threshold"])
        if "port_scan_window_seconds" in port_sec:
            state.port_monitor.scan_window = int(port_sec["port_scan_window_seconds"])

    if "server_monitoring" in new_config:
        srv_sec = new_config["server_monitoring"]
        if "enabled" in srv_sec:
            state.system_health.enabled = _bool_opt(srv_sec, "enabled")
        if "process_sample_count" in srv_sec:
            state.system_health.process_sample_count = max(1, min(int(srv_sec["process_sample_count"]), 50))

    if "firewall_collector" in new_config:
        fwc_sec = new_config["firewall_collector"]
        if "enabled" in fwc_sec:
            state.firewall_collector.enabled = _bool_opt(fwc_sec, "enabled")

    if "https_protection" in new_config and getattr(state, "https_monitor", None):
        https_sec = new_config["https_protection"]
        if "enabled" in https_sec:
            state.https_monitor.enabled = _bool_opt(https_sec, "enabled")
        if "max_concurrent_connections_per_ip" in https_sec:
            state.https_monitor.max_conns_per_ip = int(https_sec["max_concurrent_connections_per_ip"])
        if "rate_limit_req_per_sec" in https_sec:
            state.https_monitor.rate_limit_req_per_sec = int(https_sec["rate_limit_req_per_sec"])
        if "auto_block_https_flood" in https_sec:
            state.https_monitor.auto_block = _bool_opt(https_sec, "auto_block_https_flood")
        if "tls_handshake_timeout" in https_sec:
            state.https_monitor.tls_handshake_timeout = int(https_sec["tls_handshake_timeout"])
        if "mitigation_action" in https_sec:
            state.https_monitor.mitigation_action = str(https_sec["mitigation_action"]).strip().lower()
        if "web_server_log_path" in https_sec:
            state.https_monitor.web_server_log_path = str(https_sec["web_server_log_path"]).strip() or None
        if "https_ports" in https_sec:
            ports_raw = str(https_sec["https_ports"])
            state.https_monitor.https_ports = [int(p.strip()) for p in ports_raw.split(",") if p.strip().isdigit()]

    state.timeline.add_event(
        event_type="CONFIG_CHANGED",
        category="System",
        severity="info",
        title="Configuration Updated",
        description="settings.ini modified and runtime thresholds hot-reloaded"
    )
    return {"success": True, "message": "Configuration successfully saved to settings.ini"}


def execute_local_action(state, action_path, body):
    """Executes a validated local dashboard mitigation or simulation action."""
    if action_path == "/api/action/block_ip":
        ip = normalize_ip_address(body.get("ip"))
        reason = body.get("reason", "Manual Block via SOC Dashboard")
        if not isinstance(reason, str):
            raise ValueError("Reason must be a string")
        reason = reason[:256]
        success = state.block_ip(ip, reason=reason)
        status = 200 if success else 500
        message = f"IP {ip} successfully blocked" if success else "Firewall block failed; see the event timeline"
        return status, {"success": success, "ip": ip, "message": message}

    if action_path == "/api/action/unblock_ip":
        ip = normalize_ip_address(body.get("ip"))
        success = state.unblock_ip(ip)
        status = 200 if success else 500
        message = f"IP {ip} unblocked" if success else "Firewall unblock failed; see the event timeline"
        return status, {"success": success, "ip": ip, "message": message}

    if action_path == "/api/action/whitelist_ip":
        ip = normalize_ip_address(body.get("ip"))
        success = state.whitelist_ip(ip)
        return 200, {"success": success, "ip": ip, "message": f"IP {ip} added to trusted whitelist"}

    if action_path == "/api/action/dismiss_suspicious":
        ip = normalize_ip_address(body.get("ip"))
        success = state.suspicious_detector.remove_ip(ip)
        return 200, {"success": success, "ip": ip, "message": f"Suspicious IP {ip} dismissed"}

    if action_path == "/api/action/simulate_event":
        event_category = str(body.get("category", "ssh") or "ssh").strip().lower()
        if event_category == "ssh":
            test_ip = normalize_ip_address(body.get("ip", "198.51.100.88"))
            user = str(body.get("user", "root") or "root")[:64]
            for _ in range(5):
                state.ssh_monitor.record_failed_attempt(ip=test_ip, username=user, port=22)
            return 200, {"success": True, "message": f"Simulated 5 failed SSH logins from {test_ip}"}
        if event_category == "port_scan":
            test_ip = normalize_ip_address(body.get("ip", "203.0.113.44"))
            for p in [21, 22, 80, 443, 3306, 8080]:
                state.port_monitor.record_inbound_connection(test_ip, p)
            return 200, {"success": True, "message": f"Simulated port scan from {test_ip}"}
        if event_category == "firewall":
            test_ip = normalize_ip_address(body.get("ip", "192.0.2.77"))
            state.firewall_collector.record_action("DROP", test_ip, protocol="TCP", port=445, reason="Simulated Firewall Drop")
            return 200, {"success": True, "message": f"Simulated firewall drop on {test_ip}"}
        if event_category in ("https", "https_flood", "tls_flood", "slowloris", "concurrency_flood", "http2_flood", "l7_flood"):
            test_ip = normalize_ip_address(body.get("src_ip", body.get("ip", "203.0.113.150")))
            try:
                conns = int(body.get("conns", 75))
            except (TypeError, ValueError) as exc:
                raise ValueError("Connection count must be an integer") from exc
            if conns < 0 or conns > 100000:
                raise ValueError("Connection count must be between 0 and 100000")
            atk_type = str(body.get("attack_vector", body.get("attack_type", event_category if event_category != "https" else "tls_flood")))[:128]
            res = state.https_monitor.simulate_https_attack(attack_type=atk_type, ip=test_ip, conns=conns)
            return (200 if res.get("success") else 400), res
        raise ValueError("Unknown simulation category")

    if action_path == "/api/action/https_mitigate":
        action_type = str(body.get("action", "apply_syn_protection") or "").strip()
        if action_type == "apply_syn_protection":
            res = state.https_monitor.apply_kernel_syn_protection()
            return 200, {"success": res["success"], "data": res, "message": res["message"]}
        if action_type == "toggle_auto_block":
            raw_val = body.get("enabled", body.get("value", True))
            enabled_val = _parse_bool_flag(raw_val, "enabled")
            state.https_monitor.auto_block = enabled_val
            return 200, {
                "success": True,
                "auto_block": state.https_monitor.auto_block,
                "message": f"HTTPS auto-block set to {state.https_monitor.auto_block}",
            }
        if action_type == "set_limits":
            if "max_conns" not in body and "rate_limit" not in body:
                raise ValueError("max_conns or rate_limit is required")
            if "max_conns" in body:
                max_c = int(body["max_conns"])
                if max_c < 1 or max_c > 100000:
                    raise ValueError("max_conns must be between 1 and 100000")
                state.https_monitor.max_conns_per_ip = max_c
            if "rate_limit" in body:
                rl = int(body["rate_limit"])
                if rl < 1 or rl > 100000:
                    raise ValueError("rate_limit must be between 1 and 100000")
                state.https_monitor.rate_limit_req_per_sec = rl
            return 200, {"success": True, "message": "HTTPS thresholds updated"}
        raise ValueError("Unknown action type")

    raise ValueError("Unsupported action path")


class FleetMonitor:
    """Central fleet controller managing polled nodes and outbound-connected agent servers."""

    def __init__(self, config_path=None, timeout=4):
        self.config_path = config_path or os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "settings.ini"
        )
        self.timeout = timeout
        self.poll_interval = 10
        self.agent_timeout = 35
        self.auto_propagate = False
        self.lock = threading.RLock()
        self.servers = []
        self._definitions = {}
        self.agent_servers = {}
        self.agent_telemetry = {}
        self.command_queues = {}
        self.command_history = []
        self._seen_propagated_ips = set()
        self.configuration_error = None

    def _load_configuration(self):
        cfg = configparser.RawConfigParser()
        if os.path.exists(self.config_path):
            cfg.read(self.config_path, encoding="utf-8")

        interval = 10
        if cfg.has_section("central_monitoring"):
            interval = cfg.getint(
                "central_monitoring", "poll_interval_seconds", fallback=10
            )
            if "auto_propagate_blocks" in cfg["central_monitoring"]:
                self.auto_propagate = cfg.getboolean(
                    "central_monitoring", "auto_propagate_blocks", fallback=self.auto_propagate
                )
        self.poll_interval = max(5, min(interval, 300))

        definitions = []
        for section in cfg.sections():
            if not section.startswith("server:"):
                continue
            server_id = section.split(":", 1)[1].strip()
            options = cfg[section]
            url = options.get("url", "").strip().rstrip("/")
            username = options.get("username", "")
            password_env = options.get("password_env", "").strip()
            if "password" in options:
                raise ValueError(
                    f"Use password_env instead of storing a password in [{section}]"
                )
            password = os.environ.get(password_env) if password_env else None
            parsed = urlparse(url)
            try:
                parsed.port
            except ValueError as exc:
                raise ValueError(f"Invalid URL in [{section}]") from exc
            if (
                not server_id
                or server_id.lower() in ("local", "all")
                or parsed.scheme not in ("http", "https")
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.query
                or parsed.fragment
                or (parsed.scheme == "http" and not _is_loopback_host(parsed.hostname or ""))
                or not username
                or not password
            ):
                raise ValueError(
                    f"Invalid URL or missing username/password environment variable in [{section}]"
                )
            definitions.append({
                "id": server_id,
                "name": options.get("name", server_id).strip() or server_id,
                "url": url,
                "username": username,
                "password": password,
            })
        return definitions

    def _fetch_json(self, url, username, password):
        credentials = base64.b64encode(
            f"{username}:{password}".encode("utf-8")
        ).decode("ascii")
        request = Request(url, headers={
            "Authorization": f"Basic {credentials}",
            "Accept": "application/json",
            "User-Agent": "ShieldOX-Fleet/1.0",
        })
        opener = build_opener(_NoRedirectHandler())
        with opener.open(request, timeout=self.timeout) as response:
            data = response.read(1_048_577)
        if len(data) > 1_048_576:
            raise ValueError("Remote response exceeds 1 MiB")
        result = json.loads(data.decode("utf-8"))
        if not isinstance(result, (dict, list)):
            raise ValueError("Remote API returned an invalid JSON payload")
        return result

    def _post_json(self, url, username, password, body):
        credentials = base64.b64encode(
            f"{username}:{password}".encode("utf-8")
        ).decode("ascii")
        payload_bytes = json.dumps(body).encode("utf-8")
        request = Request(
            url,
            data=payload_bytes,
            headers={
                "Authorization": f"Basic {credentials}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": "ShieldOX-Fleet/1.0",
            },
            method="POST",
        )
        opener = build_opener(_NoRedirectHandler())
        try:
            with opener.open(request, timeout=self.timeout) as response:
                raw = response.read(1_048_577)
                return response.status, json.loads(raw.decode("utf-8"))
        except HTTPError as exc:
            raw = exc.read(65536)
            try:
                parsed = json.loads(raw.decode("utf-8"))
            except Exception:
                parsed = {"success": False, "error": f"HTTP {exc.code} {exc.reason}"}
            return exc.code, parsed

    def _poll_server(self, definition):
        base_url = definition["url"]
        username = definition["username"]
        password = definition["password"]
        try:
            stats = self._fetch_json(
                f"{base_url}/api/stats", username, password
            )
            hardware = self._fetch_json(
                f"{base_url}/api/server", username, password
            )
            if (
                not isinstance(stats, dict)
                or not isinstance(hardware, dict)
                or "status" not in stats
                or not any(key in stats for key in ("pps_total", "pps_in", "mbps_total"))
                or not isinstance(hardware.get("specs"), dict)
                or not isinstance(hardware.get("live"), dict)
                or hardware.get("success") is not True
            ):
                raise ValueError("Remote server returned incomplete telemetry")

            # Optional HTTPS summary (best effort so minimal remote endpoints remain compatible)
            https_summary = None
            try:
                https_resp = self._fetch_json(f"{base_url}/api/https_protection", username, password)
                if isinstance(https_resp, dict):
                    https_summary = https_resp.get("data", https_resp)
            except Exception:
                pass

            return {
                "id": definition["id"],
                "name": definition["name"],
                "connection_mode": "polled",
                "status": "online",
                "last_seen": datetime.now().isoformat(timespec="seconds"),
                "stats": stats,
                "system": hardware,
                "https": https_summary,
                "error": None,
            }
        except HTTPError as exc:
            error = f"HTTP {exc.code} {exc.reason}"
        except (URLError, TimeoutError, OSError, http.client.HTTPException) as exc:
            error = f"Connection failed: {exc}"
        except ValueError as exc:
            error = f"Invalid telemetry: {exc}"

        with self.lock:
            previous = next(
                (server for server in self.servers if server["id"] == definition["id"]),
                None,
            )
        return {
            "id": definition["id"],
            "name": definition["name"],
            "connection_mode": "polled",
            "status": "offline",
            "last_seen": previous.get("last_seen") if previous else None,
            "stats": None,
            "system": None,
            "https": None,
            "error": error,
        }

    def poll_once(self, local_state=None):
        """Refreshes each configured server concurrently and stores a safe snapshot."""
        try:
            definitions = self._load_configuration()
        except (OSError, configparser.Error, ValueError) as exc:
            with self.lock:
                self.configuration_error = str(exc)
                self.servers = []
                self._definitions = {}
            return

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(max(len(definitions), 1), 16)
        ) as executor:
            results = list(executor.map(self._poll_server, definitions))
        with self.lock:
            self.servers = results
            self._definitions = {d["id"]: d for d in definitions}
            self.configuration_error = None

        if self.auto_propagate:
            for server in results:
                if server.get("status") == "online" and isinstance(server.get("stats"), dict):
                    self._maybe_propagate_blocked_ips(
                        server["id"],
                        server["stats"].get("blocked_ips", []),
                        local_state=local_state,
                    )

    def _record_command_audit(self, server_id, server_name, mode, action, payload, status, message, cmd_id=None):
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        entry = {
            "id": cmd_id or f"cmd-{secrets.token_hex(6)}",
            "timestamp": now_str,
            "server_id": server_id,
            "server_name": server_name,
            "mode": mode,
            "action": action,
            "target": payload.get("ip") or payload.get("action") or payload.get("category") or "config",
            "status": status,
            "message": message,
            "completed_at": now_str if status in ("executed", "failed") else None,
        }
        with self.lock:
            self.command_history.insert(0, entry)
            self.command_history = self.command_history[:200]
        return entry

    def _maybe_propagate_blocked_ips(self, source_server_id, blocked_items, local_state=None):
        if not self.auto_propagate or not blocked_items:
            return
        new_ips = []
        with self.lock:
            for item in blocked_items:
                raw_ip = item.get("ip") if isinstance(item, dict) else item
                try:
                    ip = normalize_ip_address(raw_ip)
                except ValueError:
                    continue
                if ip not in self._seen_propagated_ips:
                    self._seen_propagated_ips.add(ip)
                    if len(self._seen_propagated_ips) > 2000:
                        self._seen_propagated_ips = set(list(self._seen_propagated_ips)[-1000:])
                    new_ips.append(ip)

        for ip in new_ips:
            reason = f"Fleet Auto-Propagate (from {source_server_id})"
            if local_state is not None and source_server_id != "local":
                try:
                    local_state.block_ip(ip, reason=reason)
                except Exception:
                    pass
            with self.lock:
                peer_ids = [
                    sid for sid in list(self._definitions.keys()) + list(self.agent_servers.keys())
                    if sid != source_server_id
                ]
            for peer_id in peer_ids:
                self.send_node_action(
                    peer_id,
                    "/api/action/block_ip",
                    {"ip": ip, "reason": reason},
                    local_state=None,
                )

    def register_heartbeat(self, payload, local_state=None):
        """Registers or refreshes an outbound-connected agent server and returns pending commands."""
        if not isinstance(payload, dict):
            raise ValueError("Heartbeat payload must be a JSON object")
        node_id = str(payload.get("node_id", "")).strip()
        if (
            not node_id
            or node_id.lower() in ("local", "all")
            or not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", node_id)
        ):
            raise ValueError("A valid node_id (1-64 chars: A-Z, a-z, 0-9, ., _, -) is required")

        stats = payload.get("stats")
        system = payload.get("system")
        if (
            not isinstance(stats, dict)
            or not isinstance(system, dict)
            or not isinstance(system.get("specs"), dict)
            or not isinstance(system.get("live"), dict)
        ):
            raise ValueError("Heartbeat requires valid stats and system telemetry objects")

        node_name = str(payload.get("node_name") or system["specs"].get("hostname") or node_id).strip()[:128]
        now_ts = time.time()
        now_iso = datetime.now().isoformat(timespec="seconds")

        with self.lock:
            self.agent_servers[node_id] = {
                "id": node_id,
                "name": node_name,
                "connection_mode": "agent",
                "status": "online",
                "last_seen": now_iso,
                "last_seen_ts": now_ts,
                "stats": stats,
                "system": system,
                "https": payload.get("https_protection"),
                "error": None,
            }
            self.agent_telemetry[node_id] = {
                "stats": stats,
                "system": system,
                "history": payload.get("history", []) if isinstance(payload.get("history"), list) else [],
                "timeline": payload.get("timeline", []) if isinstance(payload.get("timeline"), list) else [],
                "ssh_events": payload.get("ssh_events") if isinstance(payload.get("ssh_events"), dict) else {},
                "suspicious_ips": payload.get("suspicious_ips", []) if isinstance(payload.get("suspicious_ips"), list) else [],
                "ports": payload.get("ports") if isinstance(payload.get("ports"), dict) else {"listening_ports": [], "detected_scans": []},
                "firewall_events": payload.get("firewall_events") if isinstance(payload.get("firewall_events"), dict) else {},
                "https_protection": payload.get("https_protection") if isinstance(payload.get("https_protection"), dict) else {},
                "config": payload.get("config") if isinstance(payload.get("config"), dict) else {},
            }
            pending = list(self.command_queues.pop(node_id, []))

        if self.auto_propagate:
            self._maybe_propagate_blocked_ips(
                node_id,
                stats.get("blocked_ips", []),
                local_state=local_state,
            )

        return pending

    def record_command_result(self, node_id, command_id, success, message=""):
        """Updates command audit history when an agent reports execution completion."""
        now_str = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        with self.lock:
            for item in self.command_history:
                if item.get("id") == command_id and item.get("server_id") == node_id:
                    item["status"] = "executed" if success else "failed"
                    item["message"] = str(message or ("Executed" if success else "Failed"))[:512]
                    item["completed_at"] = now_str
                    return True
        return False

    def fetch_node_endpoint(self, server_id, path, query_params=None, raw_query=""):
        """Fetches telemetry for a specific remote server (polled proxy or agent cache)."""
        query_params = query_params or {}
        with self.lock:
            definition = self._definitions.get(server_id)
            agent_info = self.agent_servers.get(server_id)
            telemetry = self.agent_telemetry.get(server_id)

        if definition:
            suffix = f"?{raw_query}" if raw_query else ""
            try:
                data = self._fetch_json(
                    f"{definition['url']}{path}{suffix}",
                    definition["username"],
                    definition["password"],
                )
                return 200, data
            except HTTPError as exc:
                return exc.code, {"success": False, "error": f"Remote HTTP {exc.code} {exc.reason}"}
            except Exception as exc:
                return 502, {"success": False, "error": f"Failed to reach server '{server_id}': {exc}"}

        if agent_info and telemetry:
            if path == "/api/stats":
                return 200, telemetry.get("stats", {})
            if path == "/api/history":
                return 200, telemetry.get("history", [])
            if path == "/api/server":
                return 200, telemetry.get("system", {"success": True, "specs": {}, "live": {}})
            if path == "/api/timeline":
                events = list(telemetry.get("timeline", []))
                category = query_params.get("category", ["all"])[0]
                severity = query_params.get("severity", ["all"])[0]
                search = query_params.get("search", [None])[0]
                limit = int(query_params.get("limit", [100])[0])
                if category and category.lower() != "all":
                    events = [e for e in events if e.get("category", "").lower() == category.lower()]
                if severity and severity.lower() != "all":
                    events = [e for e in events if e.get("severity", "").lower() == severity.lower()]
                if search:
                    q = search.lower()
                    events = [
                        e for e in events
                        if q in e.get("title", "").lower()
                        or q in e.get("description", "").lower()
                        or q in e.get("source_ip", "").lower()
                        or q in e.get("type", "").lower()
                    ]
                events = events[:limit]
                return 200, {"success": True, "events": events, "count": len(events)}
            if path == "/api/ssh_events":
                return 200, {"success": True, "data": telemetry.get("ssh_events", {})}
            if path == "/api/suspicious_ips":
                items = list(telemetry.get("suspicious_ips", []))
                min_score = int(query_params.get("min_score", [0])[0])
                status_filter = query_params.get("status", [None])[0]
                limit = int(query_params.get("limit", [100])[0])
                items = [x for x in items if x.get("threat_score", 0) >= min_score]
                if status_filter:
                    items = [x for x in items if str(x.get("status", "")).lower() == status_filter.lower()]
                return 200, {"success": True, "suspicious_ips": items[:limit], "count": len(items[:limit])}
            if path == "/api/ports":
                ports_obj = telemetry.get("ports", {})
                listening = ports_obj.get("listening_ports", [])
                return 200, {
                    "success": True,
                    "listening_ports": listening,
                    "detected_scans": ports_obj.get("detected_scans", []),
                    "count": len(listening),
                }
            if path == "/api/firewall_events":
                return 200, {"success": True, "data": telemetry.get("firewall_events", {})}
            if path == "/api/https_protection":
                https_data = telemetry.get("https_protection")
                if not https_data:
                    return 503, {"success": False, "error": "HTTPS telemetry not reported by agent"}
                return 200, {"success": True, "data": https_data, **https_data}
            if path == "/api/config":
                return 200, {"success": True, "config": telemetry.get("config", {})}

        return 404, {"success": False, "error": f"Unknown server '{server_id}'"}

    def send_node_action(self, server_id, action_path, body, local_state=None, local_config_path=None, local_server=None):
        """Dispatches a mitigation or configuration action to local, polled, or agent server."""
        if server_id == "local":
            if local_state is None:
                return 500, {"success": False, "error": "Local state unavailable"}
            try:
                if action_path == "/api/config":
                    new_cfg = body.get("config", body)
                    res = apply_local_config_update(local_state, new_cfg, local_config_path, server=local_server)
                    self._record_command_audit("local", "Local server", "local", action_path, body, "executed", res["message"])
                    return 200, res
                status_code, res = execute_local_action(local_state, action_path, body)
                self._record_command_audit(
                    "local",
                    "Local server",
                    "local",
                    action_path,
                    body,
                    "executed" if res.get("success") else "failed",
                    res.get("message") or res.get("error") or "",
                )
                return status_code, res
            except ValueError as exc:
                return 400, {"success": False, "error": str(exc)}

        with self.lock:
            definition = self._definitions.get(server_id)
            agent_info = self.agent_servers.get(server_id)

        if definition:
            clean_body = {k: v for k, v in body.items() if k != "server_id"}
            status_code, res = self._post_json(
                f"{definition['url']}{action_path}",
                definition["username"],
                definition["password"],
                clean_body,
            )
            ok = 200 <= status_code < 300 and bool(res.get("success", True))
            msg = res.get("message") or res.get("error") or f"HTTP {status_code}"
            self._record_command_audit(
                server_id,
                definition["name"],
                "polled",
                action_path,
                clean_body,
                "executed" if ok else "failed",
                msg,
            )
            if ok:
                refreshed = self._poll_server(definition)
                with self.lock:
                    self.servers = [refreshed if s.get("id") == server_id else s for s in self.servers]
            return status_code, res

        if agent_info:
            clean_body = {k: v for k, v in body.items() if k != "server_id"}
            cmd_id = f"cmd-{secrets.token_hex(6)}"
            cmd = {
                "id": cmd_id,
                "path": action_path,
                "body": clean_body,
                "timestamp": datetime.now().isoformat(timespec="seconds"),
            }
            with self.lock:
                self.command_queues.setdefault(server_id, []).append(cmd)
                self.command_queues[server_id] = self.command_queues[server_id][-100:]
            self._record_command_audit(
                server_id,
                agent_info["name"],
                "agent",
                action_path,
                clean_body,
                "queued",
                "Queued for execution on next heartbeat",
                cmd_id=cmd_id,
            )
            return 200, {
                "success": True,
                "queued": True,
                "command_id": cmd_id,
                "server_id": server_id,
                "message": f"Command queued for server '{agent_info['name']}'",
            }

        return 404, {"success": False, "error": f"Unknown server '{server_id}'"}

    def broadcast_action(self, local_state, action_path, body, server_ids=None, local_config_path=None, local_server=None):
        """Dispatches an action across all (or specified) connected servers."""
        with self.lock:
            known_remote = list(self._definitions.keys()) + [
                sid for sid in self.agent_servers.keys() if sid not in self._definitions
            ]
        targets = list(server_ids) if server_ids else (["local"] + known_remote)
        # Preserve order and deduplicate
        seen = set()
        ordered_targets = []
        for t in targets:
            if t not in seen:
                seen.add(t)
                ordered_targets.append(t)

        def _dispatch(target_id):
            code, resp = self.send_node_action(
                target_id,
                action_path,
                dict(body),
                local_state=local_state,
                local_config_path=local_config_path,
                local_server=local_server,
            )
            return {
                "server_id": target_id,
                "status_code": code,
                "success": bool(resp.get("success")) and 200 <= code < 300,
                "queued": bool(resp.get("queued")),
                "message": resp.get("message") or resp.get("error") or "",
            }

        with concurrent.futures.ThreadPoolExecutor(
            max_workers=min(max(len(ordered_targets), 1), 16)
        ) as executor:
            results = list(executor.map(_dispatch, ordered_targets))

        succeeded = sum(1 for r in results if r["success"] and not r["queued"])
        queued = sum(1 for r in results if r["queued"])
        failed = sum(1 for r in results if not r["success"])
        return {
            "success": (succeeded + queued) > 0 or len(results) == 0,
            "total": len(results),
            "succeeded": succeeded,
            "queued": queued,
            "failed": failed,
            "results": results,
            "message": f"Dispatched across {len(results)} servers ({succeeded} executed, {queued} queued, {failed} failed)",
        }

    def sync_blocked_ips(self, local_state, local_config_path=None):
        """Collects blocked attacker IPs across the fleet and synchronizes them to every server."""
        all_ips = set()
        with local_state.lock:
            for item in local_state.blocked_ips:
                raw = item.get("ip") if isinstance(item, dict) else item
                try:
                    all_ips.add(normalize_ip_address(raw))
                except ValueError:
                    pass

        with self.lock:
            all_remote = list(self.servers) + list(self.agent_servers.values())
        for srv in all_remote:
            stats = srv.get("stats") or {}
            for item in stats.get("blocked_ips", []):
                raw = item.get("ip") if isinstance(item, dict) else item
                try:
                    all_ips.add(normalize_ip_address(raw))
                except ValueError:
                    pass

        if not all_ips:
            return {"success": True, "synced_ips": 0, "message": "No blocked IPs to synchronize across fleet"}

        synced = 0
        for ip in sorted(all_ips):
            res = self.broadcast_action(
                local_state,
                "/api/action/block_ip",
                {"ip": ip, "reason": "Fleet Threat Sync"},
                local_config_path=local_config_path,
            )
            if res["success"]:
                synced += 1
        return {
            "success": True,
            "synced_ips": synced,
            "message": f"Synchronized {synced} blocked IP(s) across connected fleet nodes",
        }

    def get_commands(self, limit=50):
        with self.lock:
            return list(self.command_history[:limit])

    def get_snapshot(self, local_state, local_system_health):
        """Returns the local server and the latest remote telemetry without credentials."""
        local_system = {
            "success": True,
            "specs": local_system_health.get_system_specs(),
            "live": local_system_health.get_live_metrics(),
        }
        local_stats = local_state.get_snapshot()
        local_server = {
            "id": "local",
            "name": local_system["specs"].get("hostname", "Local server"),
            "connection_mode": "local",
            "status": "online",
            "last_seen": datetime.now().isoformat(timespec="seconds"),
            "stats": local_stats,
            "system": local_system,
            "error": None,
        }
        now_ts = time.time()
        with self.lock:
            polled_servers = list(self.servers)
            polled_ids = {s["id"] for s in polled_servers}
            agent_list = []
            for nid, info in self.agent_servers.items():
                if nid in polled_ids:
                    continue
                is_online = (now_ts - info.get("last_seen_ts", 0)) <= self.agent_timeout
                agent_list.append({
                    "id": info["id"],
                    "name": info["name"],
                    "connection_mode": "agent",
                    "status": "online" if is_online else "offline",
                    "last_seen": info["last_seen"],
                    "stats": info["stats"] if is_online else None,
                    "system": info["system"] if is_online else None,
                    "https": info.get("https") if is_online else None,
                    "pending_commands": len(self.command_queues.get(nid, [])),
                    "error": None if is_online else "Agent heartbeat timed out",
                })
            configuration_error = self.configuration_error
            auto_propagate = self.auto_propagate
            cmd_count = len(self.command_history)

        servers = [local_server] + polled_servers + agent_list
        total_pps = sum((s.get("stats") or {}).get("pps_total", 0) for s in servers if s["status"] == "online")
        total_mbps = round(sum(float((s.get("stats") or {}).get("mbps_total", 0) or 0) for s in servers if s["status"] == "online"), 2)
        total_blocked = sum((s.get("stats") or {}).get("blocked_count", 0) for s in servers if s["status"] == "online")
        attacking_nodes = sum(
            1 for s in servers
            if s["status"] == "online" and (
                (s.get("stats") or {}).get("status") == "MITIGATION ACTIVE"
                or (s.get("stats") or {}).get("https_status") == "UNDER_ATTACK"
            )
        )
        return {
            "success": True,
            "servers": servers,
            "count": len(servers),
            "online_count": sum(server["status"] == "online" for server in servers),
            "offline_count": sum(server["status"] != "online" for server in servers),
            "auto_propagate": auto_propagate,
            "command_count": cmd_count,
            "fleet_summary": {
                "total_pps": total_pps,
                "total_mbps": total_mbps,
                "total_blocked": total_blocked,
                "attacking_nodes": attacking_nodes,
            },
            "configuration_error": configuration_error,
        }

    def run(self, stop_event, local_state=None):
        """Polls immediately, then refreshes at the configured interval."""
        while not stop_event.is_set():
            self.poll_once(local_state=local_state)
            if stop_event.wait(self.poll_interval):
                break


class CentralUplinkClient:
    """Connects a ShieldOX node outbound to a Central Control Dashboard and executes remote commands."""

    def __init__(self, state, config_path=None, timeout=5):
        self.state = state
        self.config_path = config_path or os.path.join(
            os.path.dirname(os.path.abspath(__file__)), "settings.ini"
        )
        self.timeout = timeout
        self.enabled = False
        self.central_url = ""
        self.node_id = ""
        self.node_name = ""
        self.heartbeat_interval = 5
        self.last_error = None
        self.last_sync = None
        self._load_config()

    def _load_config(self):
        cfg = configparser.ConfigParser()
        if os.path.exists(self.config_path):
            try:
                cfg.read(self.config_path, encoding="utf-8")
            except Exception:
                return
        if not cfg.has_section("central_uplink"):
            return
        sec = cfg["central_uplink"]
        self.enabled = sec.getboolean("enabled", fallback=False)
        self.central_url = sec.get("central_url", fallback="").strip().rstrip("/")
        raw_id = sec.get("node_id", fallback="").strip() or socket.gethostname()
        self.node_id = re.sub(r"[^A-Za-z0-9._-]", "-", raw_id)[:64] or "node-1"
        self.node_name = sec.get("node_name", fallback="").strip() or socket.gethostname()
        interval = sec.getint("heartbeat_interval_seconds", fallback=5)
        self.heartbeat_interval = max(2, min(interval, 60))

        if self.enabled:
            parsed = urlparse(self.central_url)
            if (
                parsed.scheme not in ("http", "https")
                or not parsed.hostname
                or parsed.username is not None
                or parsed.password is not None
                or parsed.query
                or parsed.fragment
                or (parsed.scheme == "http" and not _is_loopback_host(parsed.hostname or ""))
            ):
                self.last_error = "Invalid central_url in [central_uplink] (HTTPS required for remote hosts)"
                self.enabled = False

    def _auth_headers(self):
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json",
            "User-Agent": "ShieldOX-Agent/2.0",
        }
        token = get_env("SHIELDOX_CENTRAL_TOKEN", strip=True)
        if token:
            headers["Authorization"] = f"Bearer {token}"
            return headers
        user = get_env("SHIELDOX_CENTRAL_USERNAME", strip=True)
        pw = get_env("SHIELDOX_CENTRAL_PASSWORD")
        if user and pw:
            encoded = base64.b64encode(f"{user}:{pw}".encode("utf-8")).decode("ascii")
            headers["Authorization"] = f"Basic {encoded}"
        return headers

    def _post_central(self, path, payload):
        req = Request(
            f"{self.central_url}{path}",
            data=json.dumps(payload).encode("utf-8"),
            headers=self._auth_headers(),
            method="POST",
        )
        opener = build_opener(_NoRedirectHandler())
        with opener.open(req, timeout=self.timeout) as resp:
            return json.loads(resp.read(1_048_577).decode("utf-8"))

    def _build_heartbeat_payload(self):
        specs = self.state.system_health.get_system_specs()
        live = self.state.system_health.get_live_metrics()
        https_summary = self.state.https_monitor.get_summary() if getattr(self.state, "https_monitor", None) else {}
        return {
            "node_id": self.node_id,
            "node_name": self.node_name,
            "stats": self.state.get_snapshot(),
            "system": {"success": True, "specs": specs, "live": live},
            "history": self.state.get_history_snapshot(),
            "timeline": self.state.timeline.get_events(limit=100),
            "ssh_events": self.state.ssh_monitor.get_summary(),
            "suspicious_ips": self.state.suspicious_detector.get_suspicious_ips(limit=100),
            "ports": {
                "listening_ports": self.state.port_monitor.audit_listening_ports(),
                "detected_scans": list(self.state.port_monitor.detected_scans),
            },
            "firewall_events": self.state.firewall_collector.get_summary(),
            "https_protection": https_summary,
            "config": _read_redacted_config_dict(self.config_path),
        }

    def _execute_command(self, cmd):
        cmd_id = cmd.get("id")
        path = cmd.get("path", "")
        body = cmd.get("body") if isinstance(cmd.get("body"), dict) else {}
        try:
            if path == "/api/config":
                new_cfg = body.get("config", body)
                res = apply_local_config_update(self.state, new_cfg, self.config_path)
                return cmd_id, True, res.get("message", "Configuration updated")
            status_code, res = execute_local_action(self.state, path, body)
            ok = 200 <= status_code < 300 and bool(res.get("success", True))
            return cmd_id, ok, res.get("message") or res.get("error") or f"HTTP {status_code}"
        except Exception as exc:
            return cmd_id, False, str(exc)

    def sync_once(self):
        """Sends one telemetry heartbeat to Central and executes any queued control commands."""
        if not self.enabled or not self.central_url:
            return False
        try:
            payload = self._build_heartbeat_payload()
            response = self._post_central("/api/fleet/heartbeat", payload)
            self.last_error = None
            self.last_sync = datetime.now().isoformat(timespec="seconds")
            commands = response.get("commands", []) if isinstance(response, dict) else []
            for cmd in commands:
                cmd_id, ok, msg = self._execute_command(cmd)
                if cmd_id:
                    try:
                        self._post_central("/api/fleet/command_result", {
                            "node_id": self.node_id,
                            "command_id": cmd_id,
                            "success": ok,
                            "message": msg,
                        })
                    except Exception:
                        pass
            return True
        except Exception as exc:
            self.last_error = str(exc)
            return False

    def run(self, stop_event):
        while not stop_event.is_set():
            self.sync_once()
            if stop_event.wait(self.heartbeat_interval):
                break


class DashboardState:
    """Thread-safe state container for real-time network telemetry and defense logs."""

    def __init__(self, pps_threshold=None, mbps_threshold=None, system_ip="127.0.0.1",
                 network_interface=None, firewall_system=None, block_ip_callback=None,
                 unblock_ip_callback=None):
        self.lock = threading.RLock()
        self.start_time = time.time()

        user_provided_pps = pps_threshold is not None
        user_provided_mbps = mbps_threshold is not None
        user_provided_interface = network_interface is not None
        user_provided_firewall = firewall_system is not None

        if pps_threshold is None:
            pps_threshold = 1500
        if mbps_threshold is None:
            mbps_threshold = 0
        if network_interface is None:
            network_interface = "eth0"
        if firewall_system is None:
            firewall_system = "blackhole"

        # Read settings.ini if present on disk
        cfg = configparser.ConfigParser()
        cfg_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "settings.ini")
        if os.path.exists(cfg_path):
            try:
                cfg.read(cfg_path, encoding='utf-8')
            except Exception:
                pass

        # Apply config values only when the caller did not explicitly provide a value.
        if "triggers" in cfg:
            if not user_provided_pps and "pps_threshold" in cfg["triggers"]:
                try: pps_threshold = int(cfg["triggers"]["pps_threshold"])
                except Exception: pass
            if not user_provided_mbps and "mbps_threshold" in cfg["triggers"]:
                try: mbps_threshold = int(cfg["triggers"]["mbps_threshold"])
                except Exception: pass

        if "capture" in cfg and not user_provided_interface:
            network_interface = cfg["capture"].get("network_interface", network_interface)

        if "firewall" in cfg and not user_provided_firewall:
            firewall_system = cfg["firewall"].get("firewall_system", firewall_system)

        self.system_ip = system_ip
        self.network_interface = network_interface
        self.firewall_system = firewall_system
        self.pps_threshold = pps_threshold
        self.mbps_threshold = mbps_threshold
        self.block_ip_callback = block_ip_callback
        self.unblock_ip_callback = unblock_ip_callback
        self.whitelisted_ips = set()

        self.status = "MONITORING"
        self.status_message = "All traffic within normal thresholds"
        self.attack_type = "None"
        self.attack_category = "None"

        self.packets_in_total = 0
        self.packets_out_total = 0
        self.packets_combined_total = 0
        self.bytes_in_total = 0
        self.bytes_out_total = 0

        self.pps_in = 0
        self.pps_out = 0
        self.pps_total = 0
        self.mbps_in = 0.0
        self.mbps_out = 0.0
        self.mbps_total = 0.0
        self.mb_per_sec_in = 0.0
        self.mb_per_sec_out = 0.0
        self.cpu_usage = 0
        self.memory_usage = 0

        self.peak_pps = 0
        self.peak_mbps = 0.0

        self.blocked_ips = []
        self.recent_attacks = []

        self.history = []
        self.max_history_len = 60

        self.timeline = security_monitor.EventTimeline()

        srv_enabled = True
        srv_procs = 8
        if "server_monitoring" in cfg:
            srv_enabled = cfg["server_monitoring"].getboolean("enabled", fallback=True)
            try:
                srv_procs = int(cfg["server_monitoring"].get("process_sample_count", fallback="8"))
            except Exception:
                srv_procs = 8
        self.system_health = security_monitor.SystemHealthMonitor(
            interface_name=self.network_interface,
            enabled=srv_enabled,
            process_sample_count=srv_procs,
        )

        # 1. Suspicious IP Detector
        susp_enabled = True
        susp_auto_block = False
        susp_thresh = 85
        if "suspicious_ips" in cfg:
            susp_enabled = cfg["suspicious_ips"].getboolean("enabled", fallback=True)
            susp_auto_block = cfg["suspicious_ips"].getboolean("auto_block", fallback=False)
            susp_thresh = int(cfg["suspicious_ips"].get("auto_block_threshold", fallback="85"))

        self.suspicious_detector = security_monitor.SuspiciousIPDetector(
            timeline=self.timeline,
            auto_block=susp_auto_block,
            auto_block_threshold=susp_thresh,
            block_callback=self.block_ip,
            enabled=susp_enabled,
        )

        if "whitelist" in cfg and "trusted_ips" in cfg["whitelist"]:
            for raw_ip in cfg["whitelist"]["trusted_ips"].split(","):
                candidate = raw_ip.strip()
                if not candidate:
                    continue
                try:
                    norm_ip = normalize_ip_address(candidate)
                    self.whitelisted_ips.add(norm_ip)
                    self.suspicious_detector.mark_status(norm_ip, "Whitelisted")
                except ValueError:
                    pass

        ssh_enabled = True
        ssh_thresh = 5
        ssh_window = 300
        ssh_auto_block = False
        ssh_log_path = None
        if "ssh_protection" in cfg:
            ssh_enabled = cfg["ssh_protection"].getboolean("enabled", fallback=True)
            ssh_thresh = int(cfg["ssh_protection"].get("failed_attempts_threshold", fallback="5"))
            ssh_window = int(cfg["ssh_protection"].get("detection_window_seconds", fallback="300"))
            ssh_auto_block = cfg["ssh_protection"].getboolean("auto_block_ssh_brute", fallback=False)
            ssh_log_path = cfg["ssh_protection"].get("auth_log_path", fallback=None)

        self.ssh_monitor = security_monitor.SSHMonitor(
            timeline=self.timeline,
            suspicious_detector=self.suspicious_detector,
            threshold=ssh_thresh,
            window_seconds=ssh_window,
            custom_log_path=ssh_log_path,
            auto_block=ssh_auto_block,
            block_callback=self.block_ip,
            enabled=ssh_enabled,
        )

        port_enabled = True
        port_thresh = 4
        port_window = 60
        if "port_monitoring" in cfg:
            port_enabled = cfg["port_monitoring"].getboolean("enabled", fallback=True)
            port_thresh = int(cfg["port_monitoring"].get("port_scan_threshold", fallback="4"))
            port_window = int(cfg["port_monitoring"].get("port_scan_window_seconds", fallback="60"))

        self.port_monitor = security_monitor.PortMonitor(
            timeline=self.timeline,
            suspicious_detector=self.suspicious_detector,
            scan_threshold=port_thresh,
            scan_window=port_window,
            enabled=port_enabled,
        )

        fw_enabled = True
        fw_log_path = None
        if "firewall_collector" in cfg:
            fw_enabled = cfg["firewall_collector"].getboolean("enabled", fallback=True)
            fw_log_path = cfg["firewall_collector"].get("firewall_log_path", fallback=None)

        self.firewall_collector = security_monitor.FirewallCollector(
            timeline=self.timeline,
            backend=self.firewall_system,
            custom_log_path=fw_log_path,
            enabled=fw_enabled,
        )
        self.checkhost_service = security_monitor.CheckHostService()

        https_enabled = True
        https_ports = [443, 8443]
        https_max_conns = 50
        https_rate_limit = 60
        https_auto_block = True
        https_syn_protection = True
        https_web_log = None
        https_hs_timeout = 10
        https_action = "block"
        if "https_protection" in cfg:
            hsec = cfg["https_protection"]
            https_enabled = hsec.getboolean("enabled", fallback=True)
            ports_raw = hsec.get("https_ports", fallback="443, 8443")
            https_ports = [int(p.strip()) for p in ports_raw.split(",") if p.strip().isdigit()]
            https_max_conns = int(hsec.get("max_concurrent_connections_per_ip", fallback="50"))
            https_rate_limit = int(hsec.get("rate_limit_req_per_sec", fallback="60"))
            https_auto_block = hsec.getboolean("auto_block_https_flood", fallback=True)
            https_syn_protection = hsec.getboolean("enable_kernel_syn_protection", fallback=True)
            https_web_log = hsec.get("web_server_log_path", fallback=None)
            https_hs_timeout = int(hsec.get("tls_handshake_timeout", fallback="10"))
            https_action = hsec.get("mitigation_action", fallback="block")

        self.https_monitor = security_monitor.HTTPSMitigationEngine(
            timeline=self.timeline,
            suspicious_detector=self.suspicious_detector,
            block_callback=self.block_ip,
            enabled=https_enabled,
            https_ports=https_ports,
            max_conns_per_ip=https_max_conns,
            rate_limit_req_per_sec=https_rate_limit,
            auto_block=https_auto_block,
            enable_kernel_syn_protection=https_syn_protection,
            web_server_log_path=https_web_log,
            tls_handshake_timeout=https_hs_timeout,
            mitigation_action=https_action,
        )

        self._last_sample_time = None
        self._last_bytes_recv = None
        self._last_bytes_sent = None
        self._last_packets_recv = None
        self._last_packets_sent = None

        self._seed_initial_telemetry()

    def _seed_initial_telemetry(self):
        """Adds initial baseline events if timeline is empty so UI displays immediately."""
        with self.timeline.lock:
            if not self.timeline.events:
                self.timeline.add_event(
                    event_type="SYSTEM_ALERT",
                    category="System",
                    severity="info",
                    title="ShieldOX Core Engine Initialized",
                    description=f"Active interface: {self.network_interface} | Firewall: {self.firewall_system.upper()} | PPS Threshold: {self.pps_threshold}",
                    source_ip=self.system_ip,
                    metadata={"engine": "ShieldOX v2.0", "firewall": self.firewall_system}
                )

    def update_sample(self):
        """Samples network counters and computes live rates."""
        # Scan system auth logs, firewall drop logs, and HTTPS sockets first so history includes latest values
        try:
            self.ssh_monitor.scan_log_file()
            self.firewall_collector.scan_log_file()
            if getattr(self, "https_monitor", None):
                self.https_monitor.sample_connections()
        except Exception:
            pass

        try:
            # Interface-specific counters or global fallback
            pernic = psutil.net_io_counters(pernic=True) or {}
            io = pernic.get(self.network_interface) or psutil.net_io_counters()
            now = time.time()
            
            bytes_recv = int(io.bytes_recv)
            bytes_sent = int(io.bytes_sent)
            packets_recv = int(io.packets_recv)
            packets_sent = int(io.packets_sent)
            
            cpu = int(round(psutil.cpu_percent()))
            mem = int(round(psutil.virtual_memory().percent))
            
            with self.lock:
                self.cpu_usage = cpu
                self.memory_usage = mem
                self.packets_in_total = packets_recv
                self.packets_out_total = packets_sent
                self.packets_combined_total = packets_recv + packets_sent
                self.bytes_in_total = bytes_recv
                self.bytes_out_total = bytes_sent
                
                if self._last_sample_time is not None:
                    dt = max(now - self._last_sample_time, 0.001)
                    
                    diff_pkt_recv = max(packets_recv - self._last_packets_recv, 0)
                    diff_pkt_sent = max(packets_sent - self._last_packets_sent, 0)
                    diff_bytes_recv = max(bytes_recv - self._last_bytes_recv, 0)
                    diff_bytes_sent = max(bytes_sent - self._last_bytes_sent, 0)
                    
                    self.pps_in = int(round(diff_pkt_recv / dt))
                    self.pps_out = int(round(diff_pkt_sent / dt))
                    self.pps_total = self.pps_in + self.pps_out
                    
                    # Megabits per second = bytes * 8 / (1024 * 1024)
                    self.mbps_in = round((diff_bytes_recv * 8) / (1024 * 1024 * dt), 2)
                    self.mbps_out = round((diff_bytes_sent * 8) / (1024 * 1024 * dt), 2)
                    self.mbps_total = round(self.mbps_in + self.mbps_out, 2)
                    
                    self.mb_per_sec_in = round(diff_bytes_recv / (1024 * 1024 * dt), 2)
                    self.mb_per_sec_out = round(diff_bytes_sent / (1024 * 1024 * dt), 2)

                    if self.pps_total > self.peak_pps:
                        self.peak_pps = self.pps_total
                    if self.mbps_total > self.peak_mbps:
                        self.peak_mbps = self.mbps_total

                    time_label = datetime.now().strftime("%H:%M:%S")
                    history_point = {
                        "time": time_label,
                        "timestamp": now,
                        "pps_in": self.pps_in,
                        "pps_out": self.pps_out,
                        "pps_total": self.pps_total,
                        "mbps_in": self.mbps_in,
                        "mbps_out": self.mbps_out,
                        "mbps_total": self.mbps_total,
                        "cpu": self.cpu_usage,
                        "ram": self.memory_usage,
                        "https_conns": getattr(self, "https_monitor", None).total_https_connections if getattr(self, "https_monitor", None) else 0
                    }
                    self.history.append(history_point)
                    if len(self.history) > self.max_history_len:
                        self.history.pop(0)
                        
                self._last_sample_time = now
                self._last_bytes_recv = bytes_recv
                self._last_bytes_sent = bytes_sent
                self._last_packets_recv = packets_recv
                self._last_packets_sent = packets_sent
                
        except Exception:
            pass

    def set_mitigation_status(self, status, message="", attack_type="", attack_category=""):
        """Updates DDoS defense mitigation status and records to timeline."""
        with self.lock:
            self.status = status
            if message:
                self.status_message = message
            if attack_type:
                self.attack_type = attack_type
            if attack_category:
                self.attack_category = attack_category

        if status == "MITIGATION ACTIVE":
            self.timeline.add_event(
                event_type="ATTACK_DETECTED",
                category="DDoS",
                severity="critical",
                title=f"DDoS Attack Detected ({attack_type or 'High PPS Spike'})",
                description=message or f"Traffic exceeded mitigation limits on interface {self.network_interface}",
                source_ip="Multiple Sources",
                metadata={"attack_type": attack_type, "category": attack_category}
            )
        elif status == "MONITORING" and message and "complete" in message.lower():
            self.timeline.add_event(
                event_type="ATTACK_MITIGATED",
                category="DDoS",
                severity="info",
                title="DDoS Mitigation Cycle Concluded",
                description=message,
                source_ip=self.system_ip,
                metadata={"status": status}
            )

    def _record_blocked_entry(self, ip, reason, timestamp):
        with self.lock:
            existing_ips = [item.get("ip") if isinstance(item, dict) else item for item in self.blocked_ips]
            if ip not in existing_ips:
                self.blocked_ips.insert(0, {
                    "ip": ip,
                    "timestamp": timestamp,
                    "attack_type": reason,
                    "status": "Blocked",
                })
            if len(self.blocked_ips) > 500:
                self.blocked_ips = self.blocked_ips[:500]

    def record_blocked_ips(self, ips, attack_info=None):
        """Records newly blocked IPs, fires timeline events and registers to firewall collector."""
        if isinstance(ips, str):
            ips = [ips]
        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        atk_type = (attack_info.get("attack_type") if attack_info else None) or self.attack_type or "Generic DDoS"
        for ip in ips:
            if not ip or not isinstance(ip, str):
                continue
            ip = ip.strip()
            self._record_blocked_entry(ip, atk_type, timestamp)

            self.firewall_collector.record_action("BLOCK", ip, protocol="ALL", reason=atk_type)
            self.suspicious_detector.report_activity(ip, "ddos_attack", f"Participated in {atk_type}", threat_points=60)
            self.suspicious_detector.mark_status(ip, "Blocked")

            self.timeline.add_event(
                event_type="IP_BLOCKED",
                category="Firewall",
                severity="warning",
                title=f"Malicious IP Blocked: {ip}",
                description=f"Blocked via {self.firewall_system.upper()} due to {atk_type}",
                source_ip=ip,
                metadata={"attack_type": atk_type}
            )

            fleet = getattr(self, "fleet_monitor", None)
            if fleet and getattr(fleet, "auto_propagate", False) and not str(atk_type).startswith("Fleet "):
                fleet._maybe_propagate_blocked_ips("local", [ip], local_state=None)
                
        if attack_info:
            with self.lock:
                attack_info["timestamp"] = timestamp
                self.recent_attacks.insert(0, attack_info)
                if len(self.recent_attacks) > 50:
                    self.recent_attacks = self.recent_attacks[:50]

    def block_ip(self, ip, reason="Manual Block via Dashboard"):
        """Admin action: blocks an IP across ShieldOX, firewall, and state."""
        ip = normalize_ip_address(ip)

        with self.lock:
            existing_ips = [item.get("ip") if isinstance(item, dict) else item for item in self.blocked_ips]
            already_blocked = ip in existing_ips

        if already_blocked:
            return True

        whitelist_set = getattr(self, "whitelisted_ips", None)
        if whitelist_set is not None and ip in whitelist_set:
            whitelist_set.discard(ip)

        try:
            if self.block_ip_callback:
                if not self.block_ip_callback(ip):
                    raise RuntimeError("Firewall callback rejected the block action")
            else:
                execute_firewall_command("block", self.firewall_system, ip)
        except Exception as exc:
            self.timeline.add_event(
                event_type="SYSTEM_ALERT",
                category="Firewall",
                severity="error",
                title=f"Failed to block {ip}",
                description=f"Firewall block action failed: {exc}",
                source_ip=ip,
            )
            return False

        timestamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._record_blocked_entry(ip, reason, timestamp)

        self.firewall_collector.record_action("BLOCK", ip, reason=reason)
        self.suspicious_detector.mark_status(ip, "Blocked")
        self.timeline.add_event(
            event_type="IP_BLOCKED",
            category="Firewall",
            severity="warning",
            title=f"Host Blocked: {ip}",
            description=f"Action: Firewall Block | Reason: {reason}",
            source_ip=ip,
            metadata={"reason": reason}
        )
        fleet = getattr(self, "fleet_monitor", None)
        if fleet and getattr(fleet, "auto_propagate", False) and not str(reason).startswith("Fleet "):
            fleet._maybe_propagate_blocked_ips("local", [ip], local_state=None)
        return True

    def unblock_ip(self, ip):
        """Admin action: unblocks an IP."""
        ip = normalize_ip_address(ip)
        unblock_cb = getattr(self, "unblock_ip_callback", None)
        try:
            if unblock_cb:
                if not unblock_cb(ip):
                    raise RuntimeError("Firewall callback rejected the unblock action")
            else:
                execute_firewall_command("unblock", self.firewall_system, ip)
        except Exception as exc:
            self.timeline.add_event(
                event_type="SYSTEM_ALERT",
                category="Firewall",
                severity="error",
                title=f"Failed to unblock {ip}",
                description=f"Firewall unblock action failed: {exc}",
                source_ip=ip,
            )
            return False

        with self.lock:
            self.blocked_ips = [item for item in self.blocked_ips if (item.get("ip") if isinstance(item, dict) else item) != ip]

        https_mon = getattr(self, "https_monitor", None)
        if https_mon and hasattr(https_mon, "remove_rule"):
            https_mon.remove_rule(ip)

        self.firewall_collector.record_action("UNBLOCK", ip, reason="Manual Unblock via Dashboard")
        self.suspicious_detector.mark_status(ip, "Active")
        self.timeline.add_event(
            event_type="IP_UNBLOCKED",
            category="Firewall",
            severity="info",
            title=f"Host Unblocked: {ip}",
            description="IP address removed from active firewall block list",
            source_ip=ip
        )
        return True

    def whitelist_ip(self, ip):
        """Adds an IP to the trusted whitelist."""
        ip = normalize_ip_address(ip)
        with self.lock:
            if not hasattr(self, "whitelisted_ips"):
                self.whitelisted_ips = set()
            self.whitelisted_ips.add(ip)
            was_blocked = any(
                (item.get("ip") if isinstance(item, dict) else item) == ip
                for item in self.blocked_ips
            )

        if was_blocked:
            unblocked = self.unblock_ip(ip)
            if not unblocked and self.block_ip_callback and not getattr(self, "unblock_ip_callback", None):
                with self.lock:
                    self.blocked_ips = [
                        item for item in self.blocked_ips
                        if (item.get("ip") if isinstance(item, dict) else item) != ip
                    ]
                https_mon = getattr(self, "https_monitor", None)
                if https_mon and hasattr(https_mon, "remove_rule"):
                    https_mon.remove_rule(ip)

        self.suspicious_detector.mark_status(ip, "Whitelisted")
        self.timeline.add_event(
            event_type="CONFIG_CHANGED",
            category="Security",
            severity="info",
            title=f"IP Whitelisted: {ip}",
            description="IP added to trusted whitelist",
            source_ip=ip
        )
        return True

    def get_snapshot(self):
        """Returns a serializable dictionary snapshot of current telemetry & summary KPIs."""
        with self.lock:
            uptime = int(time.time() - self.start_time)
            blocked_count = len(self.blocked_ips)
            blocked_subset = list(self.blocked_ips[:50])
            attacks_subset = list(self.recent_attacks[:10])

        ssh_summary = self.ssh_monitor.get_summary()
        fw_summary = self.firewall_collector.get_summary()
        https_mon = getattr(self, "https_monitor", None)
        https_summary = https_mon.get_summary() if https_mon else None

        return {
            "system_ip": self.system_ip,
            "interface": self.network_interface,
            "firewall": self.firewall_system,
            "status": self.status,
            "status_message": self.status_message,
            "attack_type": self.attack_type,
            "attack_category": self.attack_category,
            "uptime_seconds": uptime,
            "cpu_usage": self.cpu_usage,
            "memory_usage": self.memory_usage,
            "pps_threshold": self.pps_threshold,
            "mbps_threshold": self.mbps_threshold,
            "packets_in_total": self.packets_in_total,
            "packets_out_total": self.packets_out_total,
            "packets_combined_total": self.packets_combined_total,
            "pps_in": self.pps_in,
            "pps_out": self.pps_out,
            "pps_total": self.pps_total,
            "peak_pps": self.peak_pps,
            "bytes_in_total": self.bytes_in_total,
            "bytes_out_total": self.bytes_out_total,
            "mbps_in": self.mbps_in,
            "mbps_out": self.mbps_out,
            "mbps_total": self.mbps_total,
            "mb_per_sec_in": self.mb_per_sec_in,
            "mb_per_sec_out": self.mb_per_sec_out,
            "peak_mbps": self.peak_mbps,
            "blocked_count": blocked_count,
            "blocked_ips": blocked_subset,
            "recent_attacks": attacks_subset,
            "server_time": datetime.now().strftime("%H:%M:%S"),
            "timeline_count": len(self.timeline.events),
            "suspicious_count": len(self.suspicious_detector.tracked_ips),
            "ssh_failed_count": ssh_summary["total_failed_logins"],
            "brute_force_count": ssh_summary["active_brute_force_count"],
            "firewall_drops_count": fw_summary["total_drops_24h"],
            "active_rules_count": fw_summary["active_rule_count"],
            "https_enabled": https_summary["enabled"] if https_summary else False,
            "https_status": https_summary["status"] if https_summary else "DISABLED",
            "https_ports": https_summary["https_ports"] if https_summary else [],
            "https_connections": https_summary["total_https_connections"] if https_summary else 0,
            "https_connection_rate": https_summary["connection_rate"] if https_summary else 0.0,
            "https_mitigated_count": https_summary["total_mitigated_count"] if https_summary else 0,
        }

    def get_history_snapshot(self):
        """Returns the rolling time-series points for charts."""
        with self.lock:
            return list(self.history)


def _resolve_handler_config_path(handler):
    """Returns active settings.ini path (or test-injected server.config_path)."""
    server_obj = getattr(handler, "server", None)
    cfg_path = getattr(server_obj, "config_path", None) if server_obj else None
    return cfg_path or os.path.join(os.path.dirname(os.path.abspath(__file__)), "settings.ini")


class DashboardHandler(BaseHTTPRequestHandler):
    """HTTP Request Handler implementing RFC 7617 Basic Authentication and REST APIs."""
    
    server_version = "ShieldOX-Dashboard/2.0"
    sys_version = ""
    
    def log_message(self, format, *args):
        return

    def _send_security_headers(self):
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")
        if getattr(self.server, "tls_enabled", False):
            self.send_header("Strict-Transport-Security", "max-age=31536000")

    def _send_not_found(self):
        self.send_response(404)
        self.send_header("Content-Type", "text/plain")
        self.end_headers()
        self.wfile.write(b"404 Not Found")

    def _extract_session_cookie(self):
        raw_cookie = self.headers.get("Cookie", "")
        if not raw_cookie:
            return None
        try:
            jar = SimpleCookie()
            jar.load(raw_cookie)
            morsel = jar.get("shieldox_session")
            return morsel.value if morsel else None
        except Exception:
            return None

    def _is_valid_session(self, token):
        if not token:
            return False
        sessions = getattr(self.server, "sessions", None)
        lock = getattr(self.server, "sessions_lock", None)
        if sessions is None:
            return False
        now = time.time()
        if lock:
            with lock:
                exp = sessions.get(token)
                if exp and exp > now:
                    return True
                if token in sessions:
                    sessions.pop(token, None)
                return False
        exp = sessions.get(token)
        return bool(exp and exp > now)

    def _create_session(self):
        sessions = getattr(self.server, "sessions", None)
        lock = getattr(self.server, "sessions_lock", None)
        if sessions is None:
            self.server.sessions = {}
            sessions = self.server.sessions
        if lock is None:
            self.server.sessions_lock = threading.Lock()
            lock = self.server.sessions_lock
        token = secrets.token_urlsafe(32)
        now = time.time()
        with lock:
            expired = [k for k, v in sessions.items() if v <= now]
            for k in expired:
                sessions.pop(k, None)
            if len(sessions) >= 200:
                oldest = sorted(sessions.items(), key=lambda kv: kv[1])[: len(sessions) - 199]
                for k, _ in oldest:
                    sessions.pop(k, None)
            sessions[token] = now + 86400
        return token

    def _revoke_session(self, token):
        sessions = getattr(self.server, "sessions", None)
        lock = getattr(self.server, "sessions_lock", None)
        if not token or sessions is None:
            return
        if lock:
            with lock:
                sessions.pop(token, None)
        else:
            sessions.pop(token, None)

    def _build_session_cookie_header(self, token, max_age=86400):
        parts = [
            f"shieldox_session={token}",
            "Path=/",
            f"Max-Age={int(max_age)}",
            "HttpOnly",
            "SameSite=Strict",
        ]
        if getattr(self.server, "tls_enabled", False):
            parts.append("Secure")
        return "; ".join(parts)

    def _check_basic_auth(self):
        """Verifies session cookie or HTTP Basic Authentication."""
        if not getattr(self.server, "auth_enabled", True):
            return True

        session_token = self._extract_session_cookie()
        if self._is_valid_session(session_token):
            return True

        auth_header = self.headers.get("Authorization")
        if not auth_header or not auth_header.startswith("Basic "):
            self._send_auth_required()
            return False
            
        try:
            encoded_creds = auth_header.split(" ", 1)[1].strip()
            decoded_creds = base64.b64decode(encoded_creds).decode("utf-8")
            username, password = decoded_creds.split(":", 1)
            
            valid_user = secrets.compare_digest(username, self.server.auth_username)
            valid_pass = secrets.compare_digest(password, self.server.auth_password)
            
            if valid_user and valid_pass:
                return True
        except Exception:
            pass
            
        self._send_auth_required()
        return False

    def _send_auth_required(self):
        """Sends HTTP 401 Unauthorized with WWW-Authenticate header and interactive web login UI."""
        unauth_html = """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Sign In | ShieldOX SOC Dashboard</title>
    <link href="https://fonts.googleapis.com/css2?family=Inter:wght@400;600;700;800&family=JetBrains+Mono:wght@400;700&display=swap" rel="stylesheet">
    <style>
        * { box-sizing: border-box; margin: 0; padding: 0; }
        body {
            background: radial-gradient(circle at top, #0f172a 0%, #080c14 70%);
            color: #e2e8f0;
            font-family: 'Inter', -apple-system, BlinkMacSystemFont, sans-serif;
            display: flex;
            align-items: center;
            justify-content: center;
            min-height: 100vh;
            padding: 20px;
        }
        .card {
            background: rgba(15, 23, 42, 0.9);
            border: 1px solid rgba(6, 182, 212, 0.35);
            box-shadow: 0 0 50px rgba(6, 182, 212, 0.14);
            border-radius: 16px;
            padding: 36px 32px;
            max-width: 440px;
            width: 100%;
        }
        .icon {
            width: 58px;
            height: 58px;
            background: rgba(6, 182, 212, 0.15);
            border: 2px solid #06b6d4;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            margin: 0 auto 18px;
            color: #22d3ee;
            font-size: 24px;
            font-weight: 800;
        }
        h1 { font-size: 22px; font-weight: 800; color: #ffffff; margin-bottom: 8px; text-align: center; }
        p { font-size: 13px; color: #94a3b8; line-height: 1.55; margin-bottom: 20px; text-align: center; }
        .form-group { margin-bottom: 14px; text-align: left; }
        label { display: block; font-size: 12px; font-weight: 600; color: #cbd5e1; margin-bottom: 6px; }
        input {
            width: 100%;
            padding: 10px 12px;
            border-radius: 8px;
            border: 1px solid rgba(148, 163, 184, 0.3);
            background: #0b1120;
            color: #f8fafc;
            font-size: 14px;
            font-family: 'JetBrains Mono', monospace;
        }
        input:focus { outline: none; border-color: #06b6d4; }
        .error-box {
            display: none;
            background: rgba(239, 68, 68, 0.15);
            border: 1px solid rgba(239, 68, 68, 0.45);
            color: #fca5a5;
            border-radius: 8px;
            padding: 9px 12px;
            font-size: 12px;
            margin-bottom: 14px;
        }
        .btn {
            width: 100%;
            background: linear-gradient(135deg, #06b6d4, #2563eb);
            color: #ffffff;
            border: none;
            padding: 12px 20px;
            border-radius: 8px;
            font-weight: 700;
            font-size: 14px;
            cursor: pointer;
            transition: all 0.2s ease;
        }
        .btn:hover { box-shadow: 0 0 20px rgba(6, 182, 212, 0.4); transform: translateY(-1px); }
        .hint {
            margin-top: 16px;
            padding-top: 12px;
            border-top: 1px solid rgba(148, 163, 184, 0.16);
            font-size: 11px;
            color: #64748b;
            line-height: 1.5;
        }
        code { color: #cbd5e1; font-family: 'JetBrains Mono', monospace; }
    </style>
</head>
<body>
    <div class="card">
        <div class="icon">S</div>
        <h1>ShieldOX SOC Login</h1>
        <p>Authenticate to access real-time DDoS mitigation &amp; fleet control.</p>
        <div class="error-box" id="login-error"></div>
        <form id="login-form">
            <div class="form-group">
                <label for="login-username">Username</label>
                <input id="login-username" name="username" type="text" value="admin" autocomplete="username" required>
            </div>
            <div class="form-group">
                <label for="login-password">Password</label>
                <input id="login-password" name="password" type="password" placeholder="Enter dashboard password" autocomplete="current-password" required>
            </div>
            <button class="btn" id="login-submit" type="submit">Sign In</button>
        </form>
        <div class="hint">
            Credentials are read from <code>SHIELDOX_DASHBOARD_USERNAME</code> / <code>SHIELDOX_DASHBOARD_PASSWORD</code>,
            or auto-generated in <code>application_data/.dashboard_credentials.json</code> and shown in the server terminal.
        </div>
    </div>
    <script>
        document.getElementById('login-form').addEventListener('submit', async function (ev) {
            ev.preventDefault();
            const errEl = document.getElementById('login-error');
            const btn = document.getElementById('login-submit');
            errEl.style.display = 'none';
            btn.disabled = true;
            btn.textContent = 'Signing in...';
            try {
                const res = await fetch('/api/login', {
                    method: 'POST',
                    headers: { 'Content-Type': 'application/json' },
                    body: JSON.stringify({
                        username: document.getElementById('login-username').value.trim(),
                        password: document.getElementById('login-password').value
                    })
                });
                const data = await res.json().catch(() => ({}));
                if (res.ok && data.success) {
                    window.location.replace('/');
                    return;
                }
                errEl.textContent = data.error || 'Invalid username or password';
                errEl.style.display = 'block';
            } catch (e) {
                errEl.textContent = 'Connection error while signing in';
                errEl.style.display = 'block';
            } finally {
                btn.disabled = false;
                btn.textContent = 'Sign In';
            }
        });
    </script>
</body>
</html>"""
        unauth_bytes = unauth_html.encode("utf-8")
        try:
            self.send_response(401)
            self.send_header("WWW-Authenticate", 'Basic realm="ShieldOX Protected Dashboard"')
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(unauth_bytes)))
            self._send_security_headers()
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(unauth_bytes)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _read_json_body(self, max_bytes=65536):
        """Safely reads and decodes JSON from request body."""
        try:
            content_length = int(self.headers.get("Content-Length", 0))
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if content_length <= 0:
            return {}
        if content_length > max_bytes:
            raise ValueError(f"Request body exceeds {max_bytes} bytes")
        try:
            raw = self.rfile.read(content_length).decode("utf-8")
            parsed = json.loads(raw)
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError("Invalid JSON request body") from exc
        return parsed

    def _check_agent_auth(self):
        """Authenticates remote agent heartbeats via Bearer agent token or dashboard Basic Auth."""
        expected_token = get_env("SHIELDOX_AGENT_TOKEN", strip=True)
        auth_header = self.headers.get("Authorization", "")
        if auth_header.startswith("Bearer "):
            provided = auth_header.split(" ", 1)[1].strip()
            if expected_token and secrets.compare_digest(provided, expected_token):
                return True
            self._send_auth_required()
            return False
        if expected_token and not auth_header:
            self._send_auth_required()
            return False
        return self._check_basic_auth()

    @staticmethod
    def _parse_int_param(query_params, name, default, minimum=None, maximum=None):
        raw = query_params.get(name, [str(default)])[0]
        try:
            val = int(raw)
        except (TypeError, ValueError) as exc:
            raise ValueError(f"Parameter '{name}' must be an integer") from exc
        if minimum is not None:
            val = max(minimum, val)
        if maximum is not None:
            val = min(maximum, val)
        return val

    @staticmethod
    def _parse_bool_value(value, field_name="value"):
        return _parse_bool_flag(value, field_name=field_name)

    def _maybe_proxy_remote_get(self, path, query_params):
        """If server_id query parameter targets a remote node, serves remote telemetry."""
        server_id = query_params.get("server_id", ["local"])[0].strip() or "local"
        if server_id == "local":
            return False
        fleet = getattr(self.server, "fleet_monitor", None)
        if not fleet:
            self._serve_json({"success": False, "error": "Fleet monitor not initialized"}, status=503)
            return True
        filtered_params = {k: v for k, v in query_params.items() if k != "server_id"}
        raw_query = urlencode(filtered_params, doseq=True)
        status, payload = fleet.fetch_node_endpoint(server_id, path, query_params=filtered_params, raw_query=raw_query)
        self._serve_json(payload, status=status)
        return True

    def do_GET(self):
        if not self._check_basic_auth():
            return

        parsed_url = urlparse(self.path)
        path = parsed_url.path
        query_params = parse_qs(parsed_url.query)

        if path in ("/", "/index.html"):
            self._serve_dashboard_html()

        elif path == "/api/stats":
            if self._maybe_proxy_remote_get(path, query_params):
                return
            self._serve_json(self.server.state.get_snapshot())

        elif path == "/api/history":
            if self._maybe_proxy_remote_get(path, query_params):
                return
            self._serve_json(self.server.state.get_history_snapshot())

        elif path == "/api/servers":
            self._serve_json(self.server.fleet_monitor.get_snapshot(
                self.server.state, self.server.state.system_health
            ))

        elif path == "/api/fleet/commands":
            try:
                limit = self._parse_int_param(query_params, "limit", 50, minimum=1, maximum=200)
            except ValueError as exc:
                self._serve_json({"success": False, "error": str(exc)}, status=400)
                return
            fleet = getattr(self.server, "fleet_monitor", None)
            if not fleet:
                self._serve_json({"success": True, "commands": [], "auto_propagate": False})
                return
            self._serve_json({
                "success": True,
                "commands": fleet.get_commands(limit=limit),
                "auto_propagate": fleet.auto_propagate,
            })

        elif path == "/api/config":
            if self._maybe_proxy_remote_get(path, query_params):
                return
            self._handle_get_config()

        elif path == "/api/timeline":
            if self._maybe_proxy_remote_get(path, query_params):
                return
            category = query_params.get("category", ["all"])[0]
            severity = query_params.get("severity", ["all"])[0]
            search = query_params.get("search", [None])[0]
            try:
                limit = self._parse_int_param(query_params, "limit", 100, minimum=1, maximum=500)
            except ValueError as exc:
                self._serve_json({"success": False, "error": str(exc)}, status=400)
                return
            events = self.server.state.timeline.get_events(category=category, severity=severity, search=search, limit=limit)
            self._serve_json({"success": True, "events": events, "count": len(events)})

        elif path == "/api/server":
            if self._maybe_proxy_remote_get(path, query_params):
                return
            specs = self.server.state.system_health.get_system_specs()
            live = self.server.state.system_health.get_live_metrics()
            self._serve_json({"success": True, "specs": specs, "live": live})

        elif path == "/api/ssh_events":
            if self._maybe_proxy_remote_get(path, query_params):
                return
            summary = self.server.state.ssh_monitor.get_summary()
            self._serve_json({"success": True, "data": summary})

        elif path == "/api/suspicious_ips":
            if self._maybe_proxy_remote_get(path, query_params):
                return
            try:
                min_score = self._parse_int_param(query_params, "min_score", 0, minimum=0, maximum=100)
                limit = self._parse_int_param(query_params, "limit", 100, minimum=1, maximum=500)
            except ValueError as exc:
                self._serve_json({"success": False, "error": str(exc)}, status=400)
                return
            status = query_params.get("status", [None])[0]
            suspicious = self.server.state.suspicious_detector.get_suspicious_ips(min_score=min_score, status=status, limit=limit)
            self._serve_json({"success": True, "suspicious_ips": suspicious, "count": len(suspicious)})

        elif path == "/api/ports":
            if self._maybe_proxy_remote_get(path, query_params):
                return
            ports = self.server.state.port_monitor.audit_listening_ports()
            scans = self.server.state.port_monitor.detected_scans
            self._serve_json({"success": True, "listening_ports": ports, "detected_scans": scans, "count": len(ports)})

        elif path == "/api/firewall_events":
            if self._maybe_proxy_remote_get(path, query_params):
                return
            summary = self.server.state.firewall_collector.get_summary()
            self._serve_json({"success": True, "data": summary})

        elif path == "/api/checkhost/info":
            target_ip = query_params.get("ip", [""])[0].strip()
            try:
                target_ip = normalize_ip_address(target_ip)
            except ValueError as exc:
                self._serve_json({"success": False, "error": str(exc)}, status=400)
                return
            info = self.server.state.checkhost_service.get_ip_info(target_ip)
            with self.server.state.lock:
                is_blocked = any(target_ip == (b.get("ip") if isinstance(b, dict) else b) for b in self.server.state.blocked_ips)
                susp_entry = self.server.state.suspicious_detector.tracked_ips.get(target_ip)
                ssh_fails = len(self.server.state.ssh_monitor.ip_attempts.get(target_ip, []))
                ssh_users = list(self.server.state.ssh_monitor.ip_users.get(target_ip, []))

            info["local_context"] = {
                "is_blocked": is_blocked,
                "threat_score": susp_entry.get("threat_score", 0) if susp_entry else 0,
                "reasons": susp_entry.get("reasons", []) if susp_entry else [],
                "status": susp_entry.get("status", "Normal") if susp_entry else ("Blocked" if is_blocked else "Normal"),
                "failed_ssh_attempts": ssh_fails,
                "targeted_ssh_users": ssh_users,
            }
            self._serve_json({"success": True, "data": info})

        elif path == "/api/checkhost/ping":
            target_ip = query_params.get("ip", [""])[0].strip()
            try:
                target_ip = normalize_ip_address(target_ip)
                max_nodes = self._parse_int_param(query_params, "max_nodes", 4, minimum=1, maximum=20)
            except ValueError as exc:
                self._serve_json({"success": False, "error": str(exc)}, status=400)
                return
            ping_data = self.server.state.checkhost_service.checkhost_ping(target_ip, max_nodes=max_nodes)
            self._serve_json({"success": True, "data": ping_data})

        elif path == "/api/checkhost/result":
            request_id = query_params.get("request_id", [""])[0].strip()
            if not request_id or not re.fullmatch(r"[A-Za-z0-9._-]{1,128}", request_id):
                self._serve_json({"success": False, "error": "A valid request_id parameter is required"}, status=400)
                return
            res_data = self.server.state.checkhost_service.checkhost_result(request_id)
            self._serve_json({"success": True, "data": res_data})

        elif path == "/api/https_protection":
            if self._maybe_proxy_remote_get(path, query_params):
                return
            if getattr(self.server.state, "https_monitor", None):
                self.server.state.https_monitor.sample_connections()
                summary = self.server.state.https_monitor.get_summary()
                self._serve_json({"success": True, "data": summary, **summary})
            else:
                self._serve_json({"success": False, "error": "HTTPS Monitor not initialized"}, status=503)

        else:
            self._send_not_found()

    def do_POST(self):
        """Handles POST requests for updating configuration and executing remediation actions."""
        path = self.path.split("?", 1)[0]
        is_agent_uplink = path in ("/api/fleet/heartbeat", "/api/fleet/command_result")
        is_login = path == "/api/login"

        if is_agent_uplink:
            if not self._check_agent_auth():
                return
        elif not is_login:
            if not self._check_basic_auth():
                return

        content_type = self.headers.get("Content-Type", "").split(";", 1)[0].strip().lower()
        if content_type != "application/json":
            self._serve_json(
                {"success": False, "error": "Content-Type must be application/json"},
                status=415,
            )
            return
        if not is_agent_uplink:
            origin = self.headers.get("Origin")
            if origin:
                origin_host = urlparse(origin).netloc
                request_host = self.headers.get("Host", "")
                if not origin_host or origin_host.lower() != request_host.lower():
                    self._serve_json(
                        {"success": False, "error": "Cross-origin request rejected"},
                        status=403,
                    )
                    return
        if self.headers.get("Sec-Fetch-Site", "").lower() == "cross-site":
            self._serve_json(
                {"success": False, "error": "Cross-origin request rejected"},
                status=403,
            )
            return

        if path == "/api/config":
            self._handle_post_config()
            return

        try:
            max_body = 1_048_576 if path == "/api/fleet/heartbeat" else 65536
            body = self._read_json_body(max_bytes=max_body)
        except ValueError as exc:
            self._serve_json({"success": False, "error": str(exc)}, status=400)
            return

        if not isinstance(body, dict):
            self._serve_json({"success": False, "error": "A JSON object is required"}, status=400)
            return

        if path == "/api/login":
            if not getattr(self.server, "auth_enabled", True):
                self._serve_json({"success": True, "username": "public"})
                return
            username = str(body.get("username", ""))
            password = str(body.get("password", ""))
            valid_user = secrets.compare_digest(username, str(getattr(self.server, "auth_username", "")))
            valid_pass = secrets.compare_digest(password, str(getattr(self.server, "auth_password", "")))
            if not (valid_user and valid_pass):
                self._serve_json({"success": False, "error": "Invalid username or password"}, status=401)
                return
            token = self._create_session()
            cookie_hdr = self._build_session_cookie_header(token, max_age=86400)
            self._serve_json(
                {"success": True, "username": username},
                status=200,
                extra_headers={"Set-Cookie": cookie_hdr},
            )
            return

        if path == "/api/logout":
            self._revoke_session(self._extract_session_cookie())
            clear_hdr = self._build_session_cookie_header("", max_age=0)
            self._serve_json(
                {"success": True, "message": "Logged out"},
                status=200,
                extra_headers={"Set-Cookie": clear_hdr},
            )
            return

        if path == "/api/fleet/heartbeat":
            fleet = getattr(self.server, "fleet_monitor", None)
            if not fleet:
                self._serve_json({"success": False, "error": "Fleet monitor not initialized"}, status=503)
                return
            try:
                commands = fleet.register_heartbeat(body, local_state=self.server.state)
            except ValueError as exc:
                self._serve_json({"success": False, "error": str(exc)}, status=400)
                return
            self._serve_json({
                "success": True,
                "commands": commands,
                "fleet_auto_propagate": fleet.auto_propagate,
            })
            return

        if path == "/api/fleet/command_result":
            fleet = getattr(self.server, "fleet_monitor", None)
            if not fleet:
                self._serve_json({"success": False, "error": "Fleet monitor not initialized"}, status=503)
                return
            node_id = str(body.get("node_id", "")).strip()
            cmd_id = str(body.get("command_id", "")).strip()
            ok = bool(body.get("success", False))
            msg = str(body.get("message", ""))
            if not node_id or not cmd_id:
                self._serve_json({"success": False, "error": "node_id and command_id are required"}, status=400)
                return
            updated = fleet.record_command_result(node_id, cmd_id, ok, msg)
            self._serve_json({"success": updated})
            return

        if path == "/api/fleet/broadcast_action":
            fleet = getattr(self.server, "fleet_monitor", None)
            if not fleet:
                self._serve_json({"success": False, "error": "Fleet monitor not initialized"}, status=503)
                return
            action_name = str(body.get("action", "") or "").strip()
            action_map = {
                "block_ip": "/api/action/block_ip",
                "unblock_ip": "/api/action/unblock_ip",
                "whitelist_ip": "/api/action/whitelist_ip",
                "simulate_event": "/api/action/simulate_event",
                "https_mitigate": "/api/action/https_mitigate",
            }
            if action_name not in action_map:
                self._serve_json({"success": False, "error": "Unsupported fleet broadcast action"}, status=400)
                return
            payload = body.get("payload")
            if not isinstance(payload, dict):
                payload = {k: v for k, v in body.items() if k not in ("action", "server_ids")}
            server_ids = body.get("server_ids")
            if server_ids is not None and not isinstance(server_ids, list):
                self._serve_json({"success": False, "error": "server_ids must be a list"}, status=400)
                return
            # Pre-validate payload locally before broadcasting
            try:
                if action_name in ("block_ip", "unblock_ip", "whitelist_ip"):
                    normalize_ip_address(payload.get("ip"))
            except ValueError as exc:
                self._serve_json({"success": False, "error": str(exc)}, status=400)
                return
            config_path = _resolve_handler_config_path(self)
            result = fleet.broadcast_action(
                self.server.state,
                action_map[action_name],
                payload,
                server_ids=server_ids,
                local_config_path=config_path,
                local_server=self.server,
            )
            self._serve_json(result, status=200 if result.get("success") else 400)
            return

        if path == "/api/fleet/sync_threats":
            fleet = getattr(self.server, "fleet_monitor", None)
            if not fleet:
                self._serve_json({"success": False, "error": "Fleet monitor not initialized"}, status=503)
                return
            config_path = _resolve_handler_config_path(self)
            result = fleet.sync_blocked_ips(self.server.state, local_config_path=config_path)
            self._serve_json(result)
            return

        if path == "/api/fleet/toggle_auto_propagate":
            fleet = getattr(self.server, "fleet_monitor", None)
            if not fleet:
                self._serve_json({"success": False, "error": "Fleet monitor not initialized"}, status=503)
                return
            try:
                raw_val = body.get("enabled", body.get("value", not fleet.auto_propagate))
                enabled_val = self._parse_bool_value(raw_val, "enabled")
            except ValueError as exc:
                self._serve_json({"success": False, "error": str(exc)}, status=400)
                return
            fleet.auto_propagate = enabled_val
            config_path = _resolve_handler_config_path(self)
            _write_config_preserving_comments(
                config_path,
                {"central_monitoring": {"auto_propagate_blocks": str(enabled_val)}},
            )
            self._serve_json({
                "success": True,
                "auto_propagate": fleet.auto_propagate,
                "message": f"Fleet auto-propagation {'enabled' if fleet.auto_propagate else 'disabled'}",
            })
            return

        if path in (
            "/api/action/block_ip",
            "/api/action/unblock_ip",
            "/api/action/whitelist_ip",
            "/api/action/dismiss_suspicious",
            "/api/action/simulate_event",
            "/api/action/https_mitigate",
        ):
            target_server = str(body.get("server_id", "local") or "local").strip()
            fleet = getattr(self.server, "fleet_monitor", None)

            if target_server == "all":
                if not fleet:
                    self._serve_json({"success": False, "error": "Fleet monitor not initialized"}, status=503)
                    return
                res = fleet.broadcast_action(self.server.state, path, body)
                self._serve_json(res, status=200 if res.get("success") else 400)
                return

            if target_server != "local":
                if not fleet:
                    self._serve_json({"success": False, "error": "Fleet monitor not initialized"}, status=503)
                    return
                status, res = fleet.send_node_action(target_server, path, body, local_state=self.server.state)
                self._serve_json(res, status=status)
                return

            try:
                status, res = execute_local_action(self.server.state, path, body)
                if fleet:
                    fleet._record_command_audit(
                        "local",
                        "Local server",
                        "local",
                        path,
                        body,
                        "executed" if res.get("success") else "failed",
                        res.get("message") or res.get("error") or "",
                    )
                self._serve_json(res, status=status)
            except ValueError as exc:
                self._serve_json({"success": False, "error": str(exc)}, status=400)
            return

        self._send_not_found()

    def _handle_get_config(self):
        config_path = _resolve_handler_config_path(self)
        self._serve_json({"success": True, "config": _read_redacted_config_dict(config_path)})

    def _handle_post_config(self):
        """Validates, updates settings.ini on disk, and hot-reloads running state."""
        try:
            payload = self._read_json_body()
            if not isinstance(payload, dict):
                raise ValueError("A JSON object is required")
            new_config = payload.get("config", payload)
            validate_config_payload(new_config)

            target_server = str(payload.get("server_id", "local") or "local").strip()
            config_path = _resolve_handler_config_path(self)
            server_obj = getattr(self, "server", None)
            fleet = getattr(server_obj, "fleet_monitor", None) if server_obj else None

            if target_server == "all" and fleet:
                res = fleet.broadcast_action(
                    server_obj.state,
                    "/api/config",
                    {"config": new_config},
                    local_config_path=config_path,
                    local_server=server_obj,
                )
                self._serve_json(res, status=200 if res.get("success") else 400)
                return

            if target_server != "local":
                if not fleet:
                    raise ValueError("Fleet monitor not initialized")
                status, res = fleet.send_node_action(
                    target_server,
                    "/api/config",
                    {"config": new_config},
                    local_state=server_obj.state,
                    local_config_path=config_path,
                    local_server=server_obj,
                )
                self._serve_json(res, status=status)
                return

            res = apply_local_config_update(
                server_obj.state,
                new_config,
                config_path,
                server=server_obj,
            )
            self._serve_json(res)
        except Exception as e:
            self._serve_json({"success": False, "error": str(e)}, status=400)

    def _serve_json(self, data, status=200, extra_headers=None):
        """Encodes and sends JSON response."""
        json_bytes = json.dumps(data).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(json_bytes)))
            self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
            self._send_security_headers()
            if extra_headers:
                for hdr_name, hdr_val in extra_headers.items():
                    self.send_header(hdr_name, hdr_val)
            self.end_headers()
            self.wfile.write(json_bytes)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _serve_dashboard_html(self):
        html_file = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html")
        if os.path.exists(html_file):
            try:
                with open(html_file, "r", encoding="utf-8") as f:
                    content = f.read()
            except Exception:
                content = get_embedded_dashboard_html()
        else:
            content = get_embedded_dashboard_html()

        html_bytes = content.encode("utf-8")
        try:
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(html_bytes)))
            self.send_header("Cache-Control", "no-cache, no-store, must-revalidate")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(html_bytes)
        except (BrokenPipeError, ConnectionResetError):
            pass


def stats_sampler_worker(state, stop_event):
    """Background thread that continuously samples network stats and monitors logs every second."""
    while not stop_event.is_set():
        state.update_sample()
        if stop_event.wait(1):
            break


def _prepare_dashboard_state(state=None, pps_threshold=None, mbps_threshold=None,
                             system_ip="127.0.0.1", network_interface=None,
                             firewall_system=None, block_ip_callback=None,
                             unblock_ip_callback=None):
    """Creates or enriches a DashboardState with optional mitigation callbacks."""
    if state is None:
        return DashboardState(
            pps_threshold=pps_threshold,
            mbps_threshold=mbps_threshold,
            system_ip=system_ip,
            network_interface=network_interface,
            firewall_system=firewall_system,
            block_ip_callback=block_ip_callback,
            unblock_ip_callback=unblock_ip_callback,
        )
    if block_ip_callback and not state.block_ip_callback:
        state.block_ip_callback = block_ip_callback
    if unblock_ip_callback and not getattr(state, "unblock_ip_callback", None):
        state.unblock_ip_callback = unblock_ip_callback
    return state


def start_headless_uplink(state=None, pps_threshold=None, mbps_threshold=None, system_ip="127.0.0.1",
                          network_interface=None, firewall_system=None, block_ip_callback=None,
                          unblock_ip_callback=None, config_path=None):
    """Runs local telemetry sampling and outbound Central Control Uplink without an HTTP listener."""
    state = _prepare_dashboard_state(
        state=state,
        pps_threshold=pps_threshold,
        mbps_threshold=mbps_threshold,
        system_ip=system_ip,
        network_interface=network_interface,
        firewall_system=firewall_system,
        block_ip_callback=block_ip_callback,
        unblock_ip_callback=unblock_ip_callback,
    )
    uplink_client = CentralUplinkClient(state, config_path=config_path)
    stop_event = threading.Event()
    sampler_thread = threading.Thread(
        target=stats_sampler_worker, args=(state, stop_event), daemon=True
    )
    sampler_thread.start()
    if uplink_client.enabled:
        uplink_thread = threading.Thread(
            target=uplink_client.run, args=(stop_event,), daemon=True
        )
        uplink_thread.start()
    return uplink_client, state, stop_event


def set_cli_dashboard_credentials(username, password, base_dir=None):
    """Validates and saves dashboard credentials in application_data/.dashboard_credentials.json."""
    username = str(username or "").strip() or "admin"
    password = str(password or "")
    if len(password) < 16 or password.strip().lower() in ("shieldox", "password", "change-me"):
        raise ValueError("Password must be at least 16 characters and not a default placeholder")
    root_dir = base_dir or os.path.dirname(os.path.abspath(__file__))
    app_data_dir = os.path.join(root_dir, "application_data")
    creds_path = os.path.join(app_data_dir, ".dashboard_credentials.json")
    os.makedirs(app_data_dir, exist_ok=True)
    with open(creds_path, "w", encoding="utf-8") as f:
        json.dump({"username": username, "password": password}, f, indent=2)
    try:
        os.chmod(creds_path, 0o600)
    except OSError:
        pass
    return creds_path


def resolve_cli_dashboard_credentials(cfg_username="", auth_enabled=True, base_dir=None):
    """
    Resolves dashboard (username, password, source) for CLI startup.

    Respects SHIELDOX_DASHBOARD_* environment variables first. If auth_enabled
    is True and no password env var is configured, loads or generates a strong
    random local password in application_data/.dashboard_credentials.json.
    """
    username = (
        get_env("SHIELDOX_DASHBOARD_USERNAME", strip=True)
        or (cfg_username or "").strip()
        or "admin"
    )
    env_password = get_env("SHIELDOX_DASHBOARD_PASSWORD")
    if not auth_enabled or env_password:
        return username, env_password, "environment"

    root_dir = base_dir or os.path.dirname(os.path.abspath(__file__))
    app_data_dir = os.path.join(root_dir, "application_data")
    creds_path = os.path.join(app_data_dir, ".dashboard_credentials.json")

    if os.path.exists(creds_path):
        try:
            with open(creds_path, "r", encoding="utf-8") as f:
                saved = json.load(f)
            saved_pw = str(saved.get("password", ""))
            saved_user = str(saved.get("username", "")).strip()
            if (
                len(saved_pw) >= 16
                and saved_pw.strip().lower() not in ("shieldox", "password", "change-me")
            ):
                effective_user = (
                    get_env("SHIELDOX_DASHBOARD_USERNAME", strip=True)
                    or (cfg_username or "").strip()
                    or saved_user
                    or "admin"
                )
                return effective_user, saved_pw, f"file:{creds_path}"
        except Exception:
            pass

    generated_pw = secrets.token_urlsafe(18)
    source = "generated_ephemeral"
    try:
        saved_path = set_cli_dashboard_credentials(username, generated_pw, base_dir=root_dir)
        source = f"generated:{saved_path}"
    except OSError:
        pass
    return username, generated_pw, source


def _collect_tls_san_entries(host, extra_san_ips=None):
    """Collects deduplicated DNS names and IP addresses for dashboard TLS SANs."""
    dns_names = []
    ip_addrs = []

    def _add_dns(name):
        name = str(name or "").strip()
        if name and name not in dns_names:
            dns_names.append(name)

    def _add_ip(raw_ip):
        raw_ip = str(raw_ip or "").strip().split("%", 1)[0]
        if not raw_ip:
            return
        try:
            ip_obj = ipaddress.ip_address(raw_ip)
            if not ip_obj.is_unspecified and ip_obj not in ip_addrs:
                ip_addrs.append(ip_obj)
        except ValueError:
            pass

    _add_dns("localhost")
    _add_ip("127.0.0.1")
    _add_ip("::1")
    try:
        hostname = socket.gethostname()
        _add_dns(hostname)
        for info in socket.getaddrinfo(hostname, None):
            _add_ip(info[4][0])
    except OSError:
        pass

    clean_host = str(host or "").strip()
    if clean_host:
        try:
            ip_obj = ipaddress.ip_address(clean_host.split("%", 1)[0])
            if not ip_obj.is_unspecified:
                _add_ip(str(ip_obj))
        except ValueError:
            _add_dns(clean_host)

    for extra_ip in extra_san_ips or ():
        _add_ip(extra_ip)

    return dns_names, ip_addrs


def _generate_self_signed_tls_cert(cert_path, key_path, host, extra_san_ips=None):
    """Generates a self-signed RSA-2048 X.509 certificate for non-loopback HTTPS binds."""
    tls_dir = os.path.dirname(os.path.abspath(cert_path))
    os.makedirs(tls_dir, exist_ok=True)
    dns_names, ip_addrs = _collect_tls_san_entries(host, extra_san_ips=extra_san_ips)

    try:
        from cryptography import x509
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.x509.oid import NameOID

        private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        subject = issuer = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, "ShieldOX Dashboard"),
        ])
        san_entries = [x509.DNSName(name) for name in dns_names] + [
            x509.IPAddress(ip_obj) for ip_obj in ip_addrs
        ]
        now = datetime.now(timezone.utc)
        cert = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(private_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(days=1))
            .not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(x509.SubjectAlternativeName(san_entries), critical=False)
            .sign(private_key, hashes.SHA256())
        )
        with open(key_path, "wb") as kf:
            kf.write(
                private_key.private_bytes(
                    encoding=serialization.Encoding.PEM,
                    format=serialization.PrivateFormat.PKCS8,
                    encryption_algorithm=serialization.NoEncryption(),
                )
            )
        with open(cert_path, "wb") as cf:
            cf.write(cert.public_bytes(serialization.Encoding.PEM))
    except ImportError:
        openssl_bin = shutil.which("openssl")
        if not openssl_bin:
            raise RuntimeError(
                "Non-loopback bindings require TLS; set tls_certfile/tls_keyfile in settings.ini "
                "or install 'cryptography' or 'openssl' for automatic self-signed TLS"
            )
        san_value = ",".join(
            [f"DNS:{name}" for name in dns_names] + [f"IP:{ip_obj}" for ip_obj in ip_addrs]
        )
        base_cmd = [
            openssl_bin, "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", key_path, "-out", cert_path, "-days", "3650",
            "-subj", "/CN=ShieldOX-Dashboard",
        ]
        try:
            subprocess.run(
                base_cmd + ["-addext", f"subjectAltName={san_value}"],
                check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=20,
            )
        except subprocess.CalledProcessError:
            subprocess.run(
                base_cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=20,
            )

    try:
        os.chmod(key_path, 0o600)
    except OSError:
        pass


def resolve_cli_dashboard_tls(host, tls_certfile=None, tls_keyfile=None, base_dir=None, extra_san_ips=None):
    """
    Resolves dashboard (tls_certfile, tls_keyfile, source) for CLI startup.

    On non-loopback bindings without configured cert/key paths, automatically provisions
    and reuses a self-signed TLS certificate in application_data/tls/ so HTTPS works out of the box.
    """
    cert = (tls_certfile or "").strip() or None
    key = (tls_keyfile or "").strip() or None
    if cert and key:
        return cert, key, "configured"
    if bool(cert) != bool(key):
        return cert, key, "partial"
    if _is_loopback_host(str(host or "127.0.0.1")):
        return None, None, "none"

    root_dir = base_dir or os.path.dirname(os.path.abspath(__file__))
    tls_dir = os.path.join(root_dir, "application_data", "tls")
    cert_path = os.path.join(tls_dir, "dashboard.crt")
    key_path = os.path.join(tls_dir, "dashboard.key")

    if os.path.exists(cert_path) and os.path.exists(key_path):
        try:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(cert_path, key_path)
            return cert_path, key_path, f"file:{cert_path}"
        except Exception:
            pass

    _generate_self_signed_tls_cert(cert_path, key_path, host, extra_san_ips=extra_san_ips)
    return cert_path, key_path, f"generated:{cert_path}"


def start_dashboard(host="127.0.0.1", port=8080, auth_enabled=True, auth_username=None, auth_password=None,
                    state=None, pps_threshold=None, mbps_threshold=None, system_ip="127.0.0.1", network_interface=None,
                    firewall_system=None, block_ip_callback=None, unblock_ip_callback=None,
                    tls_certfile=None, tls_keyfile=None, config_path=None):
    """
    Initializes and starts the ShieldOX Web Dashboard server in a background daemon thread.
    
    Returns:
        tuple: (server_instance, state_instance, stop_event)
    """
    loopback_only = _is_loopback_host(host)
    if bool(tls_certfile) != bool(tls_keyfile):
        raise ValueError("Both TLS certificate and private key paths are required")
    if not loopback_only and not tls_certfile:
        raise ValueError("Non-loopback dashboard bindings require TLS")
    if not auth_enabled and not loopback_only:
        raise ValueError("Dashboard authentication cannot be disabled on a network binding")
    if auth_enabled and (
        not isinstance(auth_username, str)
        or not auth_username.strip()
        or not isinstance(auth_password, str)
        or len(auth_password) < 16
        or auth_password.strip().lower() in ("shieldox", "password", "change-me")
    ):
        raise ValueError(
            "Set SHIELDOX_DASHBOARD_USERNAME and a unique password of at least 16 characters"
        )

    state = _prepare_dashboard_state(
        state=state,
        pps_threshold=pps_threshold,
        mbps_threshold=mbps_threshold,
        system_ip=system_ip,
        network_interface=network_interface,
        firewall_system=firewall_system,
        block_ip_callback=block_ip_callback,
        unblock_ip_callback=unblock_ip_callback,
    )

    # Initialize multi-threaded HTTP server (supporting IPv4 or IPv6 binds)
    server_cls = ThreadedHTTPServer
    try:
        if ipaddress.ip_address(host.split("%", 1)[0]).version == 6:
            class ThreadedIPv6HTTPServer(ThreadedHTTPServer):
                address_family = socket.AF_INET6
            server_cls = ThreadedIPv6HTTPServer
    except ValueError:
        pass
    server = server_cls((host, port), DashboardHandler)
    server.tls_enabled = bool(tls_certfile)
    if tls_certfile:
        try:
            tls_context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            tls_context.minimum_version = ssl.TLSVersion.TLSv1_2
            tls_context.load_cert_chain(tls_certfile, tls_keyfile)
            server.socket = tls_context.wrap_socket(server.socket, server_side=True)
        except Exception:
            server.server_close()
            raise

    server.state = state
    server.auth_enabled = auth_enabled
    server.auth_username = auth_username
    server.auth_password = auth_password
    server.sessions = {}
    server.sessions_lock = threading.Lock()
    server.config_path = config_path
    server.fleet_monitor = FleetMonitor(config_path=config_path)
    state.fleet_monitor = server.fleet_monitor
    server.uplink_client = CentralUplinkClient(state, config_path=config_path)

    stop_event = threading.Event()
    sampler_thread = threading.Thread(
        target=stats_sampler_worker, args=(state, stop_event), daemon=True
    )
    sampler_thread.start()

    fleet_thread = threading.Thread(
        target=server.fleet_monitor.run, args=(stop_event, state), daemon=True
    )
    fleet_thread.start()

    if server.uplink_client.enabled:
        uplink_thread = threading.Thread(
            target=server.uplink_client.run, args=(stop_event,), daemon=True
        )
        uplink_thread.start()
    
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    
    return server, state, stop_event


def get_embedded_dashboard_html():
    """Embedded fallback HTML dashboard if dashboard.html is not on disk."""
    return """<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <title>ShieldOX SOC Dashboard</title>
</head>
<body style="background:#080c14;color:#fff;font-family:sans-serif;padding:20px;">
    <h1>ShieldOX Dashboard</h1>
    <p>Loading dashboard.html...</p>
</body>
</html>"""


if __name__ == "__main__":
    cfg_dir = os.path.dirname(os.path.abspath(__file__))
    if len(sys.argv) > 1 and sys.argv[1] in ("--set-password", "--reset-password"):
        import getpass
        if sys.argv[1] == "--reset-password":
            creds_file = os.path.join(cfg_dir, "application_data", ".dashboard_credentials.json")
            if os.path.exists(creds_file):
                os.remove(creds_file)
            user_val, pass_val, _ = resolve_cli_dashboard_credentials(base_dir=cfg_dir)
            print(f"[ShieldOX] Reset local dashboard login -> User: {user_val} | Password: {pass_val}")
        else:
            user_in = input("Dashboard username [admin]: ").strip() or "admin"
            pw1 = getpass.getpass("New dashboard password (16+ characters): ")
            pw2 = getpass.getpass("Confirm password: ")
            if pw1 != pw2:
                print("[ShieldOX] Passwords did not match.")
                sys.exit(1)
            try:
                saved_to = set_cli_dashboard_credentials(user_in, pw1, base_dir=cfg_dir)
                print(f"[ShieldOX] Saved dashboard credentials for '{user_in}' to {saved_to}")
            except ValueError as exc:
                print(f"[ShieldOX] Invalid password: {exc}")
                sys.exit(1)
        sys.exit(0)

    cfg = configparser.ConfigParser()
    cfg_path = os.path.join(cfg_dir, "settings.ini")
    if os.path.exists(cfg_path):
        cfg.read(cfg_path, encoding='utf-8')
    
    host = cfg.get("dashboard", "dashboard_host", fallback="127.0.0.1")
    port = int(cfg.get("dashboard", "dashboard_port", fallback="8080"))
    auth_enabled = cfg.getboolean("dashboard", "auth_enabled", fallback=True)
    auth_user, auth_pass, cred_source = resolve_cli_dashboard_credentials(
        cfg_username=cfg.get("dashboard", "auth_username", fallback=""),
        auth_enabled=auth_enabled,
        base_dir=cfg_dir,
    )
    tls_certfile = cfg.get("dashboard", "tls_certfile", fallback="").strip() or None
    tls_keyfile = cfg.get("dashboard", "tls_keyfile", fallback="").strip() or None
    eff_cert, eff_key, tls_source = resolve_cli_dashboard_tls(
        host,
        tls_certfile=tls_certfile,
        tls_keyfile=tls_keyfile,
        base_dir=cfg_dir,
    )
    pps_thresh = int(cfg.get("triggers", "pps_threshold", fallback="1500"))
    mbps_thresh = int(cfg.get("triggers", "mbps_threshold", fallback="0"))
    iface = cfg.get("capture", "network_interface", fallback="eth0")
    fw_sys = cfg.get("firewall", "firewall_system", fallback="blackhole")

    try:
        server, state, stop_event = start_dashboard(
            host=host,
            port=port,
            auth_enabled=auth_enabled,
            auth_username=auth_user,
            auth_password=auth_pass,
            pps_threshold=pps_thresh,
            mbps_threshold=mbps_thresh,
            network_interface=iface,
            firewall_system=fw_sys,
            tls_certfile=eff_cert,
            tls_keyfile=eff_key,
        )
    except Exception as exc:
        print(f"[ShieldOX] Failed to start dashboard: {exc}")
        sys.exit(1)

    print("\n" + "=" * 68)
    print("  [ShieldOX] SOC Observability & Defense Dashboard v2.0")
    print("=" * 68)
    scheme = "https" if eff_cert else "http"
    print(f"  Web Dashboard: {scheme}://{host}:{port}")
    if tls_source.startswith(("generated:", "file:")):
        print(f"  TLS: Auto-provisioned self-signed cert ({tls_source.split(':', 1)[1]})")
    elif tls_source == "configured":
        print(f"  TLS: Enabled ({eff_cert})")
    if auth_enabled:
        print(f"  Authentication: Web Login + Basic Auth Enabled (User: {auth_user})")
        if cred_source.startswith(("generated", "file:")):
            print(f"  Login Username: {auth_user}")
            print(f"  Login Password: {auth_pass}")
            if ":" in cred_source:
                print(f"  Saved to: {cred_source.split(':', 1)[1]}")
            print("  (Customize anytime: python dashboard.py --set-password or SHIELDOX_DASHBOARD_PASSWORD)")
    else:
        print("  Authentication: None (Public)")
    print(f"  Monitored Interface: {iface} | Active Firewall: {fw_sys.upper()}")
    print(f"  Thresholds: PPS={pps_thresh} | Mbps={mbps_thresh}")
    print("=" * 68)
    print("  Press Ctrl+C to stop dashboard server.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nStopping dashboard server...")
        stop_event.set()
        server.shutdown()
        server.server_close()
        print("Dashboard shut down cleanly.")
