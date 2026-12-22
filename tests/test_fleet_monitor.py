import base64
import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.request import urlopen

from dashboard import DashboardHandler, FleetMonitor


class _RemoteDashboardHandler(BaseHTTPRequestHandler):
    expected_authorization = ""

    def do_GET(self):
        if self.headers.get("Authorization") != self.expected_authorization:
            self.send_response(401)
            self.end_headers()
            return

        if self.path == "/api/stats":
            payload = {"status": "MONITORING", "pps_total": 42, "mbps_total": 1.5}
        elif self.path == "/api/server":
            payload = {
                "success": True,
                "specs": {"hostname": "remote-node"},
                "live": {"overall_cpu": 7, "ram_percent": 12},
            }
        else:
            self.send_response(404)
            self.end_headers()
            return

        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, format, *args):
        return


class FleetMonitorTests(unittest.TestCase):
    def setUp(self):
        self.username = "reader"
        self.password = "p%ass"
        self.password_env = "SHIELDOX_TEST_SERVER_PASSWORD"
        self.previous_password = os.environ.get(self.password_env)
        os.environ[self.password_env] = self.password
        encoded = base64.b64encode(
            f"{self.username}:{self.password}".encode("utf-8")
        ).decode("ascii")
        _RemoteDashboardHandler.expected_authorization = f"Basic {encoded}"
        self.remote = ThreadingHTTPServer(
            ("127.0.0.1", 0), _RemoteDashboardHandler
        )
        self.remote_thread = threading.Thread(
            target=self.remote.serve_forever, daemon=True
        )
        self.remote_thread.start()
        self.temp_dir = tempfile.TemporaryDirectory()
        self.config_path = os.path.join(self.temp_dir.name, "settings.ini")
        self._write_config()

    def tearDown(self):
        self.remote.shutdown()
        self.remote.server_close()
        self.remote_thread.join(timeout=2)
        self.temp_dir.cleanup()
        if self.previous_password is None:
            os.environ.pop(self.password_env, None)
        else:
            os.environ[self.password_env] = self.previous_password

    def _write_config(self):
        with open(self.config_path, "w", encoding="utf-8") as config_file:
            config_file.write(
                "[central_monitoring]\n"
                "poll_interval_seconds = 1\n\n"
                "[server:node-1]\n"
                "name = Test node\n"
                f"url = http://127.0.0.1:{self.remote.server_port}\n"
                f"username = {self.username}\n"
                f"password_env = {self.password_env}\n"
            )

    def test_polls_authenticated_remote_and_returns_safe_snapshot(self):
        monitor = FleetMonitor(config_path=self.config_path, timeout=1)
        monitor.poll_once()

        class LocalState:
            def get_snapshot(self):
                return {"status": "MONITORING"}

        class LocalHealth:
            def get_system_specs(self):
                return {"hostname": "central"}

            def get_live_metrics(self):
                return {"overall_cpu": 2, "ram_percent": 3}

        snapshot = monitor.get_snapshot(LocalState(), LocalHealth())
        remote = snapshot["servers"][1]
        self.assertEqual(snapshot["online_count"], 2)
        self.assertEqual(remote["status"], "online")
        self.assertEqual(remote["stats"]["pps_total"], 42)
        self.assertEqual(remote["system"]["live"]["ram_percent"], 12)
        self.assertNotIn("password", remote)
        self.assertNotIn("url", remote)

    def test_authentication_failure_marks_server_offline(self):
        os.environ[self.password_env] = "wrong-password"
        monitor = FleetMonitor(config_path=self.config_path, timeout=1)
        monitor.poll_once()

        self.assertEqual(len(monitor.servers), 1)
        self.assertEqual(monitor.servers[0]["status"], "offline")
        self.assertIn("HTTP 401", monitor.servers[0]["error"])
        self.assertIsNone(monitor.servers[0]["stats"])

    def test_invalid_configuration_clears_stale_server_status(self):
        monitor = FleetMonitor(config_path=self.config_path, timeout=1)
        monitor.poll_once()
        self.assertEqual(monitor.servers[0]["status"], "online")

        with open(self.config_path, "w", encoding="utf-8") as config_file:
            config_file.write(
                "[server:node-1]\n"
                "url = http://127.0.0.1:not-a-port\n"
                f"username = {self.username}\n"
                f"password_env = {self.password_env}\n"
            )
        monitor.poll_once()

        self.assertEqual(monitor.servers, [])
        self.assertIn("Invalid URL", monitor.configuration_error)

    def test_servers_api_returns_local_and_remote_without_credentials(self):
        monitor = FleetMonitor(config_path=self.config_path, timeout=1)
        monitor.poll_once()

        class LocalState:
            system_health = None

            def get_snapshot(self):
                return {"status": "MONITORING"}

        class LocalHealth:
            def get_system_specs(self):
                return {"hostname": "central"}

            def get_live_metrics(self):
                return {"overall_cpu": 2, "ram_percent": 3}

        state = LocalState()
        state.system_health = LocalHealth()
        server = ThreadingHTTPServer(("127.0.0.1", 0), DashboardHandler)
        server.state = state
        server.fleet_monitor = monitor
        server.auth_enabled = False
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            with urlopen(f"http://127.0.0.1:{server.server_port}/api/servers") as response:
                payload = json.loads(response.read().decode("utf-8"))
            self.assertEqual(payload["count"], 2)
            self.assertEqual(payload["servers"][0]["id"], "local")
            self.assertEqual(payload["servers"][1]["id"], "node-1")
            self.assertNotIn(self.password, json.dumps(payload))
        finally:
            server.shutdown()
            server.server_close()
            thread.join(timeout=2)


if __name__ == "__main__":
    unittest.main()
