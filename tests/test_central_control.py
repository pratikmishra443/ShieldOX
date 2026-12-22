import base64
import json
import os
import tempfile
import unittest
from urllib.error import HTTPError
from urllib.request import Request, urlopen

import dashboard


def _basic_auth_header(username, password):
    token = base64.b64encode(f"{username}:{password}".encode("utf-8")).decode("ascii")
    return f"Basic {token}"


def _api_request(url, method="GET", body=None, auth_header=None):
    headers = {"Accept": "application/json"}
    data = None
    if body is not None:
        data = json.dumps(body).encode("utf-8")
        headers["Content-Type"] = "application/json"
    if auth_header:
        headers["Authorization"] = auth_header
    req = Request(url, data=data, headers=headers, method=method)
    try:
        with urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw)
        except Exception:
            parsed = {"raw": raw}
        return exc.code, parsed


class CentralControlSystemTests(unittest.TestCase):
    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.central_user = "central-admin"
        self.central_pass = "CentralStrongPass!2026"
        self.central_auth = _basic_auth_header(self.central_user, self.central_pass)

        self.polled_user = "polled-admin"
        self.polled_pass = "PolledStrongPass!2026"
        self.polled_env = "SHIELDOX_TEST_POLLED_PASSWORD"

        self.agent_token = "AgentSharedSecretToken!2026"
        self.env_backup = {
            k: os.environ.get(k)
            for k in (
                self.polled_env,
                "SHIELDOX_AGENT_TOKEN",
                "SHIELDOX_CENTRAL_TOKEN",
            )
        }
        os.environ[self.polled_env] = self.polled_pass
        os.environ["SHIELDOX_AGENT_TOKEN"] = self.agent_token
        os.environ["SHIELDOX_CENTRAL_TOKEN"] = self.agent_token

        self.servers_to_stop = []

    def tearDown(self):
        for srv, stop_ev in reversed(self.servers_to_stop):
            if stop_ev is not None:
                stop_ev.set()
            if srv is not None:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass
        for key, prev in self.env_backup.items():
            if prev is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = prev
        self.temp_dir.cleanup()

    def _start_node(self, cfg_path, username, password, blocked_log, unblocked_log):
        srv, state, stop_ev = dashboard.start_dashboard(
            host="127.0.0.1",
            port=0,
            auth_enabled=True,
            auth_username=username,
            auth_password=password,
            system_ip="127.0.0.1",
            network_interface="lo",
            firewall_system="blackhole",
            block_ip_callback=lambda ip: (blocked_log.append(ip) or True),
            unblock_ip_callback=lambda ip: (unblocked_log.append(ip) or True),
            config_path=cfg_path,
        )
        self.servers_to_stop.append((srv, stop_ev))
        return srv, state, stop_ev

    def test_headless_agent_uplink_telemetry_and_remote_mitigation(self):
        central_cfg = os.path.join(self.temp_dir.name, "central.ini")
        with open(central_cfg, "w", encoding="utf-8") as f:
            f.write("[triggers]\npps_threshold = 1500\nmbps_threshold = 0\n\n[central_monitoring]\npoll_interval_seconds = 5\nauto_propagate_blocks = False\n")

        central_blocked, central_unblocked = [], []
        central_srv, _, _ = self._start_node(
            central_cfg, self.central_user, self.central_pass, central_blocked, central_unblocked
        )
        base_url = f"http://127.0.0.1:{central_srv.server_port}"

        agent_cfg = os.path.join(self.temp_dir.name, "agent.ini")
        with open(agent_cfg, "w", encoding="utf-8") as f:
            f.write(
                "[triggers]\npps_threshold = 1500\nmbps_threshold = 0\n"
                "[capture]\nnetwork_interface = eth0\n"
                "[firewall]\nfirewall_system = blackhole\n"
                "[https_protection]\nenabled = True\nhttps_ports = 443, 8443\nauto_block_https_flood = True\n"
                "[central_uplink]\n"
                "enabled = True\n"
                f"central_url = {base_url}\n"
                "node_id = edge-eu-1\n"
                "node_name = EU Edge Node\n"
                "heartbeat_interval_seconds = 5\n"
            )

        agent_blocked, agent_unblocked = [], []
        uplink_client, agent_state, agent_stop = dashboard.start_headless_uplink(
            system_ip="192.0.2.10",
            network_interface="eth0",
            firewall_system="blackhole",
            block_ip_callback=lambda ip: (agent_blocked.append(ip) or True),
            unblock_ip_callback=lambda ip: (agent_unblocked.append(ip) or True),
            config_path=agent_cfg,
        )
        self.servers_to_stop.append((None, agent_stop))

        # Verify heartbeat auth rejects bad Bearer token
        bad_code, _ = _api_request(
            f"{base_url}/api/fleet/heartbeat",
            method="POST",
            body={"node_id": "rogue"},
            auth_header="Bearer wrong-token",
        )
        self.assertEqual(bad_code, 401)

        # Agent registers outbound via heartbeat
        self.assertTrue(uplink_client.sync_once())

        code, fleet_data = _api_request(f"{base_url}/api/servers", auth_header=self.central_auth)
        self.assertEqual(code, 200)
        node_ids = [s["id"] for s in fleet_data["servers"]]
        self.assertIn("local", node_ids)
        self.assertIn("edge-eu-1", node_ids)
        edge = next(s for s in fleet_data["servers"] if s["id"] == "edge-eu-1")
        self.assertEqual(edge["connection_mode"], "agent")
        self.assertEqual(edge["status"], "online")

        # Verify proxied GET monitoring endpoints work for agent node
        for ep in (
            "/api/stats?server_id=edge-eu-1",
            "/api/history?server_id=edge-eu-1",
            "/api/server?server_id=edge-eu-1",
            "/api/timeline?server_id=edge-eu-1",
            "/api/ssh_events?server_id=edge-eu-1",
            "/api/suspicious_ips?server_id=edge-eu-1",
            "/api/ports?server_id=edge-eu-1",
            "/api/firewall_events?server_id=edge-eu-1",
            "/api/https_protection?server_id=edge-eu-1",
            "/api/config?server_id=edge-eu-1",
        ):
            sc, payload = _api_request(f"{base_url}{ep}", auth_header=self.central_auth)
            self.assertEqual(sc, 200, f"GET {ep} failed: {payload}")

        # Queue remote attack mitigation, HTTPS defense toggle, and config update on agent
        sc_blk, blk_res = _api_request(
            f"{base_url}/api/action/block_ip",
            method="POST",
            body={"server_id": "edge-eu-1", "ip": "198.51.100.77", "reason": "Central Block"},
            auth_header=self.central_auth,
        )
        self.assertEqual(sc_blk, 200)
        self.assertTrue(blk_res["queued"])

        sc_https, https_res = _api_request(
            f"{base_url}/api/action/https_mitigate",
            method="POST",
            body={"server_id": "edge-eu-1", "action": "toggle_auto_block", "enabled": False},
            auth_header=self.central_auth,
        )
        self.assertEqual(sc_https, 200)
        self.assertTrue(https_res["queued"])

        sc_cfg, cfg_res = _api_request(
            f"{base_url}/api/config",
            method="POST",
            body={"server_id": "edge-eu-1", "config": {"triggers": {"pps_threshold": "4321"}}},
            auth_header=self.central_auth,
        )
        self.assertEqual(sc_cfg, 200)
        self.assertTrue(cfg_res["queued"])

        # Agent executes queued commands and pushes updated state back to Central
        self.assertTrue(uplink_client.sync_once())
        self.assertTrue(uplink_client.sync_once())

        self.assertIn("198.51.100.77", agent_blocked)
        self.assertFalse(agent_state.https_monitor.auto_block)
        self.assertEqual(agent_state.pps_threshold, 4321)

        sc_stats, edge_stats = _api_request(
            f"{base_url}/api/stats?server_id=edge-eu-1", auth_header=self.central_auth
        )
        self.assertEqual(sc_stats, 200)
        self.assertIn("198.51.100.77", [b["ip"] for b in edge_stats["blocked_ips"]])

        sc_cmds, cmds_res = _api_request(
            f"{base_url}/api/fleet/commands", auth_header=self.central_auth
        )
        self.assertEqual(sc_cmds, 200)
        self.assertTrue(all(c["status"] == "executed" for c in cmds_res["commands"][:3]))

    def test_polled_remote_node_control_and_fleet_wide_mitigation(self):
        # Start a direct polled remote ShieldOX node
        polled_cfg = os.path.join(self.temp_dir.name, "polled.ini")
        with open(polled_cfg, "w", encoding="utf-8") as f:
            f.write("[triggers]\npps_threshold = 2000\nmbps_threshold = 0\n")

        polled_blocked, polled_unblocked = [], []
        polled_srv, polled_state, _ = self._start_node(
            polled_cfg, self.polled_user, self.polled_pass, polled_blocked, polled_unblocked
        )

        # Configure Central with [server:polled-1]
        central_cfg = os.path.join(self.temp_dir.name, "central_fleet.ini")
        with open(central_cfg, "w", encoding="utf-8") as f:
            f.write(
                "[triggers]\npps_threshold = 1500\nmbps_threshold = 0\n"
                "[central_monitoring]\npoll_interval_seconds = 5\nauto_propagate_blocks = False\n\n"
                "[server:polled-1]\n"
                "name = Polled Edge\n"
                f"url = http://127.0.0.1:{polled_srv.server_port}\n"
                f"username = {self.polled_user}\n"
                f"password_env = {self.polled_env}\n"
            )

        central_blocked, central_unblocked = [], []
        central_srv, central_state, _ = self._start_node(
            central_cfg, self.central_user, self.central_pass, central_blocked, central_unblocked
        )
        central_srv.fleet_monitor.poll_once(local_state=central_state)
        base_url = f"http://127.0.0.1:{central_srv.server_port}"

        # Also connect an outbound agent node simultaneously
        agent_cfg = os.path.join(self.temp_dir.name, "agent2.ini")
        with open(agent_cfg, "w", encoding="utf-8") as f:
            f.write(
                "[triggers]\npps_threshold = 1500\nmbps_threshold = 0\n"
                "[central_uplink]\n"
                "enabled = True\n"
                f"central_url = {base_url}\n"
                "node_id = agent-us-1\n"
                "node_name = US Agent\n"
                "heartbeat_interval_seconds = 5\n"
            )
        agent_blocked, agent_unblocked = [], []
        uplink_client, agent_state, agent_stop = dashboard.start_headless_uplink(
            system_ip="192.0.2.20",
            firewall_system="blackhole",
            block_ip_callback=lambda ip: (agent_blocked.append(ip) or True),
            unblock_ip_callback=lambda ip: (agent_unblocked.append(ip) or True),
            config_path=agent_cfg,
        )
        self.servers_to_stop.append((None, agent_stop))
        self.assertTrue(uplink_client.sync_once())

        # Direct control of polled node from Central
        sc_blk, res_blk = _api_request(
            f"{base_url}/api/action/block_ip",
            method="POST",
            body={"server_id": "polled-1", "ip": "203.0.113.88", "reason": "Direct Polled Block"},
            auth_header=self.central_auth,
        )
        self.assertEqual(sc_blk, 200)
        self.assertTrue(res_blk["success"])
        self.assertIn("203.0.113.88", polled_blocked)
        self.assertNotIn("203.0.113.88", central_blocked)

        # Remote config update on polled node
        sc_cfg, _ = _api_request(
            f"{base_url}/api/config",
            method="POST",
            body={"server_id": "polled-1", "config": {"triggers": {"pps_threshold": "7777"}}},
            auth_header=self.central_auth,
        )
        self.assertEqual(sc_cfg, 200)
        self.assertEqual(polled_state.pps_threshold, 7777)

        # Unblock on polled node
        sc_unblk, res_unblk = _api_request(
            f"{base_url}/api/action/unblock_ip",
            method="POST",
            body={"server_id": "polled-1", "ip": "203.0.113.88"},
            auth_header=self.central_auth,
        )
        self.assertEqual(sc_unblk, 200)
        self.assertTrue(res_unblk["success"])
        self.assertIn("203.0.113.88", polled_unblocked)

        # Fleet-wide broadcast mitigation across local + polled-1 + agent-us-1
        sc_bc, res_bc = _api_request(
            f"{base_url}/api/fleet/broadcast_action",
            method="POST",
            body={"action": "block_ip", "payload": {"ip": "203.0.113.200", "reason": "Global DDoS"}},
            auth_header=self.central_auth,
        )
        self.assertEqual(sc_bc, 200)
        self.assertTrue(res_bc["success"])
        self.assertIn("203.0.113.200", central_blocked)
        self.assertIn("203.0.113.200", polled_blocked)
        self.assertTrue(uplink_client.sync_once())
        self.assertIn("203.0.113.200", agent_blocked)

        # Sync threats discovered locally on polled-1 to the rest of the fleet
        self.assertTrue(polled_state.block_ip("198.51.100.199", "Local Flood"))
        central_srv.fleet_monitor.poll_once(local_state=central_state)
        sc_sync, res_sync = _api_request(
            f"{base_url}/api/fleet/sync_threats",
            method="POST",
            body={},
            auth_header=self.central_auth,
        )
        self.assertEqual(sc_sync, 200)
        self.assertGreaterEqual(res_sync["synced_ips"], 1)
        self.assertIn("198.51.100.199", central_blocked)
        self.assertTrue(uplink_client.sync_once())
        self.assertIn("198.51.100.199", agent_blocked)

        # Toggle auto-propagate ON and verify a new local block propagates to polled & agent nodes
        sc_ap, res_ap = _api_request(
            f"{base_url}/api/fleet/toggle_auto_propagate",
            method="POST",
            body={"enabled": True},
            auth_header=self.central_auth,
        )
        self.assertEqual(sc_ap, 200)
        self.assertTrue(res_ap["auto_propagate"])

        self.assertTrue(central_state.block_ip("192.0.2.55", "SYN Flood"))
        self.assertIn("192.0.2.55", polled_blocked)
        self.assertTrue(uplink_client.sync_once())
        self.assertIn("192.0.2.55", agent_blocked)

    def test_dashboard_html_exposes_central_control_ui(self):
        html_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "dashboard.html")
        with open(html_path, "r", encoding="utf-8") as f:
            html = f.read()
        for expected in (
            'id="active-server-select"',
            'id="fleet-commands-body"',
            'id="btn-fleet-auto-propagate"',
            'function selectServer(',
            'function apiUrl(',
            'function broadcastFleetAction(',
            'function syncFleetThreats(',
            'function loadFleetCommands(',
        ):
            self.assertIn(expected, html)

    def test_shieldox_env_resolution(self):
        os.environ.pop("SHIELDOX_AGENT_TOKEN", None)
        self.assertEqual(
            dashboard.get_env("SHIELDOX_AGENT_TOKEN", default="fallback", strip=True),
            "fallback",
        )
        os.environ["SHIELDOX_AGENT_TOKEN"] = "  PrimaryShieldOXSecret!  "
        self.assertEqual(
            dashboard.get_env("SHIELDOX_AGENT_TOKEN", strip=True),
            "PrimaryShieldOXSecret!",
        )


if __name__ == "__main__":
    unittest.main()
